"""Synthetic recorder contracts only; these tests never execute either product."""
from __future__ import annotations

import contextlib
from copy import deepcopy
from datetime import timedelta
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "workbench-evaluation.py"
SPEC = importlib.util.spec_from_file_location("workbench_evaluation", SCRIPT)
WB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WB)


class WorkbenchTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.hooksPath=/dev/null", "-C", str(self.repo), *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout.decode().strip()

    def save(self, path, document):
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "change.py").write_text("# baseline\n")
        (self.repo / "AGENTS.md").write_text("Preserve these instructions.\n")
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")
        self.base = self.git("rev-parse", "HEAD")
        self.plan = {
            "schema": "workbench_plan_v1", "experiment_id": "synthetic-recorder-test",
            "evidence_kind": "fixture", "repository_base_snapshot": self.base,
            "environment": "synthetic unit test, no product execution",
            "role_models": {role: {"model": "fixture-model", "effort": "high"}
                            for role in ("coordinator", "implementation", "review")},
            "limits": {"wall_time_seconds": 60, "max_dispatches": 8,
                       "max_tokens": 1000, "max_cost_usd": None},
            "budget_note": "Synthetic token limits; USD unavailable.",
            "repetitions": 1, "arm_order": ["maco", "orca"],
            "tasks": [{"id": "bounded", "prompt": "Synthetic fixture change.", "scope": ["change.py"],
                       "acceptance_tests": [{"id": "check", "command": ["python3", "change.py"]}],
                       "quality_criteria": ["source and scope reviewed"]}],
        }
        self.plan_path = self.save(self.root / "plan.json", self.plan)
        self.starts = {}
        for arm in WB.ARMS:
            checkout = self.root / arm
            self.git("worktree", "add", "--detach", str(checkout), self.base)
            ctx = WB.context(self.plan, self.plan_path, "bounded", arm, 1)
            self.starts[arm] = self.save(self.root / f"{arm}-start.json", {
                "schema": "workbench_start_v1", "context": ctx,
                "snapshot": WB.snapshot(checkout, self.plan),
            })
        (self.repo / "change.py").write_text("# synthetic candidate\n")
        self.git("add", ".")
        self.git("commit", "-qm", "candidate")
        self.candidate = self.git("rev-parse", "HEAD")
        self.source = self.save(self.root / "synthetic-source.json", {
            "evidence_kind": "fixture", "notice": "Synthetic assertions, no measured outcomes."})

    def run_document(self, arm="maco", status="completed"):
        run = WB.draft_run(self.plan, self.plan_path, "bounded", arm, 1)
        run["start"] = WB.reference(self.starts[arm])
        started = WB.timestamp(WB.load(self.starts[arm])["snapshot"]["captured_at"]) + timedelta(seconds=1)
        execution = run["execution"]
        execution.update({
            "product_version": "fixture-only", "started_at": started.isoformat().replace("+00:00", "Z"),
            "finished_at": (started + timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
            "elapsed_seconds": 10, "dispatches": 2, "tokens": 100, "status": status,
            "candidate_commit": self.candidate, "author_id": "fixture-worker",
            "failure_reasons": [] if status == "completed" else ["synthetic timeout"],
        })
        for identity in execution["role_models"].values():
            identity.update(eligible=True, eligibility_reason="synthetic membership only")
        run["interventions"] = {"complete": True, "events": [
            {"at": execution["started_at"], "kind": "redirect", "reason": "synthetic prompt"}]}
        run["validation"]["candidate_commit"] = self.candidate
        for result in run["validation"]["tests"] + run["validation"]["quality"]:
            result.update(status="pass", reason="synthetic pass")
        run["review"].update(candidate_commit=self.candidate, reviewer_id="fixture-reviewer",
                             independent=True, verdict="accepted", reason="synthetic review")
        for section in run["sources"]:
            run["sources"][section] = [WB.reference(self.source)]
        return run

    def check(self, run):
        return WB.validate_run(run, self.plan, self.plan_path, self.root, self.repo)

    def record(self, run, suffix=""):
        path = self.save(self.root / f'{run["product"]}{suffix}-run.json', run)
        index = {"schema": "workbench_record_v1",
                 "context": WB.context(self.plan, self.plan_path, run["task_id"], run["product"], 1),
                 "record": WB.reference(path)}
        return self.save(self.root / f'{run["product"]}{suffix}-record.json', index)

    def report(self, *records):
        return WB.report(self.plan, self.plan_path, records, self.repo)

    def test_valid_fixture_pair_has_no_superiority_or_measured_claim(self):
        result = self.report(*(self.record(self.run_document(arm)) for arm in WB.ARMS))
        self.assertEqual(result["matched_pairs"], 1)
        self.assertEqual(result["evidence_kind"], "fixture")
        self.assertFalse(result["superiority_established"])
        self.assertFalse(result["eligible_for_production_or_default_decisions"])
        self.assertEqual(result["summaries"]["maco"]["completed_over_attempted"],
                         {"numerator": 1, "denominator": 1})
        self.assertIsNone(result["summaries"]["maco"]["total_cost_usd"])

    def test_failed_attempt_and_interventions_stay_in_denominator(self):
        self.plan["repetitions"] = 2
        self.save(self.plan_path, self.plan)
        # Rebind synthetic snapshots to the newly frozen plan, before making records.
        for arm in WB.ARMS:
            start = WB.load(self.starts[arm])
            start["context"] = WB.context(self.plan, self.plan_path, "bounded", arm, 1)
            self.save(self.starts[arm], start)
        records = []
        for arm in WB.ARMS:
            first = self.run_document(arm)
            records.append(self.record(first))
            second = deepcopy(first)
            second["repetition"] = 2
            second["execution"].update(status="timeout", failure_reasons=["synthetic timeout"])
            second["review"].update(verdict="rejected", reason="synthetic incomplete change")
            start = WB.load(self.starts[arm])
            start["context"]["repetition"] = 2
            second_start = self.save(self.root / f"{arm}-start-2.json", start)
            second["start"] = WB.reference(second_start)
            path = self.save(self.root / f"{arm}-run-2.json", second)
            records.append(self.save(self.root / f"{arm}-record-2.json", {
                "schema": "workbench_record_v1", "context": start["context"], "record": WB.reference(path)}))
        result = self.report(*records)
        summary = result["summaries"]["maco"]
        self.assertEqual(summary["completed_over_attempted"], {"numerator": 1, "denominator": 2})
        self.assertEqual(summary["human_interventions_per_accepted_change"], {"numerator": 2, "denominator": 1})
        self.assertEqual(summary["total_elapsed_seconds"], 20)
        self.assertEqual(result["pairs"][1]["arms"]["maco"]["status"], "timeout")

    def test_missing_arm_stays_visible_and_unknown_is_not_zero(self):
        result = self.report(self.record(self.run_document()))
        self.assertEqual(result["matched_pairs"], 0)
        self.assertEqual(result["pairs"][0]["arms"]["orca"]["status"], "missing")
        summary = result["summaries"]["orca"]
        self.assertEqual(summary["scheduled"], 1)
        self.assertEqual(summary["attempted_verified"], 0)
        self.assertIsNone(summary["total_elapsed_seconds"])
        self.assertIsNone(summary["total_cost_usd"])
        self.assertIsNone(summary["human_interventions_per_accepted_change"])

    def test_unknown_cost_and_zero_accepted_have_no_ratio(self):
        run = self.run_document(status="failed")
        run["review"].update(verdict="rejected", reason="synthetic failure")
        result = self.report(self.record(run))
        self.assertIsNone(result["summaries"]["maco"]["human_interventions_per_accepted_change"])
        self.assertEqual(result["summaries"]["maco"]["observed_elapsed_seconds"], 10)

    def test_rejects_model_effort_limits_environment_and_test_mismatches(self):
        mutations = [
            lambda r: r["execution"]["role_models"]["implementation"].update(model="other"),
            lambda r: r["execution"]["role_models"]["review"].update(effort="low"),
            lambda r: r["execution"]["role_models"]["review"].update(eligible=False),
            lambda r: r["execution"]["limits"].update(max_tokens=999),
            lambda r: r["execution"].update(environment="different host"),
            lambda r: r["validation"]["tests"][0].update(command=["true"]),
            lambda r: r["validation"]["tests"].clear(),
            lambda r: r["validation"]["quality"].clear(),
            lambda r: r["execution"].update(elapsed_seconds=0),
            lambda r: r["interventions"].update(complete=False),
            lambda r: r["review"].update(reviewer_id="fixture-worker"),
            lambda r: r["review"].update(candidate_commit=self.base),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                run = deepcopy(self.run_document())
                mutate(run)
                with self.assertRaises(ValueError):
                    self.check(run)

    def test_over_limit_attempt_is_retained_but_not_accepted(self):
        run = self.run_document()
        run["execution"]["tokens"] = 1001
        cell = self.check(run)
        self.assertFalse(cell["accepted"])
        self.assertIn("exceeded max_tokens", cell["failure_reasons"])

    def test_missing_tests_or_quality_are_not_acceptance(self):
        for key in ("tests", "quality"):
            run = self.run_document()
            run["validation"][key][0].update(status="unavailable", reason="not observed")
            self.assertFalse(self.check(run)["accepted"])

    def test_cost_needs_complete_nonnegative_supported_basis(self):
        for amount, complete, basis in ((-1, True, "synthetic"), (float("nan"), True, "synthetic"),
                                        (0, False, "synthetic"), (1, True, "catalog_placeholder")):
            run = self.run_document()
            run["cost"] = {"status": "available", "amount_usd": amount, "complete": complete, "basis": basis}
            with self.assertRaises(ValueError):
                self.check(run)
        run = self.run_document()
        run["cost"] = {"status": "available", "amount_usd": 0, "complete": True, "basis": "synthetic"}
        self.assertEqual(self.check(run)["cost_usd"], 0)

    def test_changed_or_missing_artifacts_reject_pair_without_dropping_cell(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                run = self.run_document()
                record = self.record(run)
                if remove:
                    self.source.unlink()
                else:
                    self.source.write_text("changed")
                result = self.report(record)
                self.assertEqual(result["matched_pairs"], 0)
                self.assertEqual(result["pairs"][0]["arms"]["maco"]["status"], "unverifiable")
                self.assertTrue(result["rejected_records"])
                self.save(self.source, {"evidence_kind": "fixture"})

    def test_duplicate_cells_are_all_rejected(self):
        record = self.record(self.run_document())
        result = self.report(record, record)
        self.assertEqual(result["pairs"][0]["arms"]["maco"]["status"], "unverifiable")
        self.assertIn("duplicate cell", result["rejected_records"][-1]["reason"])

    def test_wrong_base_dirty_start_and_reused_checkout_rejected(self):
        run = self.run_document()
        start = WB.load(self.starts["maco"])
        for field, value in (("commit", self.candidate), ("status_porcelain", " M change.py\n")):
            wrong = deepcopy(start)
            wrong["snapshot"][field] = value
            path = self.save(self.root / "wrong-start.json", wrong)
            run["start"] = WB.reference(path)
            with self.assertRaises(ValueError):
                self.check(run)
        other = WB.load(self.starts["orca"])
        other["snapshot"]["checkout"] = start["snapshot"]["checkout"]
        self.save(self.starts["orca"], other)
        result = self.report(*(self.record(self.run_document(arm)) for arm in WB.ARMS))
        self.assertFalse(result["pairs"][0]["matched"])

    def test_snapshot_refuses_wrong_head_untracked_and_ignored_overlays(self):
        with self.assertRaises(ValueError):
            WB.snapshot(self.repo, self.plan)
        checkout = self.root / "maco"
        (checkout / "overlay.py").write_text("untracked")
        with self.assertRaises(ValueError):
            WB.snapshot(checkout, self.plan)
        (checkout / "overlay.py").unlink()
        (self.repo / ".git/info/exclude").write_text("overlay.py\n")
        (checkout / "overlay.py").write_text("ignored")
        with self.assertRaises(ValueError):
            WB.snapshot(checkout, self.plan)

    def test_source_instructions_and_out_of_scope_edits_rejected(self):
        for name in ("AGENTS.md", "unregistered.py"):
            (self.repo / name).write_text("changed\n")
            self.git("add", ".")
            self.git("commit", "-qm", "out of scope")
            run = self.run_document()
            candidate = self.git("rev-parse", "HEAD")
            run["execution"]["candidate_commit"] = candidate
            run["validation"]["candidate_commit"] = candidate
            run["review"]["candidate_commit"] = candidate
            with self.assertRaises(ValueError):
                self.check(run)

    def test_relabeling_fixture_cannot_make_real_record(self):
        run = self.run_document()
        run["evidence_kind"] = "real"
        with self.assertRaises(ValueError):
            self.check(run)
        with self.assertRaisesRegex(ValueError, "fixture source"):
            WB.checked_reference(WB.reference(self.source), self.root, "real")
        source = self.save(self.root / "rust-fixture.json", {
            "evidence": {"kind": "provisional_deterministic_fake_only", "real_provider_executed": False}})
        with self.assertRaisesRegex(ValueError, "fixture source"):
            WB.checked_reference(WB.reference(source), self.root, "real")

    def test_strict_json_and_blank_template_refused(self):
        bad = self.root / "bad.json"
        for text in ('{"a": 1, "a": 2}', '{"a": NaN}'):
            bad.write_text(text)
            with self.assertRaises(ValueError):
                WB.load(bad)
        with self.assertRaises(ValueError):
            self.check(WB.draft_run(self.plan, self.plan_path, "bounded", "maco", 1))
        unknown = deepcopy(self.plan)
        unknown["production_eligible"] = True
        with self.assertRaises(ValueError):
            WB.validate_plan(unknown, self.repo)

    def test_record_cli_retains_terminal_failure_and_reports_changed_record(self):
        run = self.run_document(status="cancelled")
        run["review"].update(verdict="unavailable", reviewer_id=None,
                             independent=False, reason="synthetic cancellation before review")
        path = self.save(self.root / "cancelled.json", run)
        index = self.root / "cancelled-index.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(WB.main(["record", str(self.plan_path), str(path),
                                      "--repo", str(self.repo), "--output", str(index)]), 0)
        cell = self.report(index)["pairs"][0]["arms"]["maco"]
        self.assertEqual(cell["status"], "cancelled")
        self.assertFalse(cell["accepted"])
        run["execution"]["failure_reasons"] = ["changed evidence"]
        self.save(path, run)
        self.assertEqual(self.report(index)["pairs"][0]["arms"]["maco"]["status"], "unverifiable")

    def test_unverifiable_usage_keeps_reported_terminal_failure(self):
        run = self.run_document(status="timeout")
        run["execution"]["tokens"] = None
        cell = self.report(self.record(run))["pairs"][0]["arms"]["maco"]
        self.assertEqual(cell["status"], "unverifiable")
        self.assertEqual(cell["reported_status"], "timeout")
        self.assertEqual(cell["reported_failure_reasons"], ["synthetic timeout"])

    def test_start_refuses_hidden_tracked_changes(self):
        checkout = self.root / "maco"
        WB.git(checkout, "update-index", "--assume-unchanged", "change.py")
        (checkout / "change.py").write_text("hidden dirty content")
        with self.assertRaisesRegex(ValueError, "assume-unchanged"):
            WB.snapshot(checkout, self.plan)

    def test_plan_bytes_are_frozen_and_unregistered_cells_refused(self):
        run = self.run_document()
        self.plan_path.write_text(json.dumps(self.plan, indent=2))
        with self.assertRaisesRegex(ValueError, "binding mismatch"):
            self.check(run)
        for task, arm, repetition in (("unknown", "maco", 1), ("bounded", "other", 1),
                                      ("bounded", "maco", 2)):
            with self.assertRaises(ValueError):
                WB.context(self.plan, self.plan_path, task, arm, repetition)

    def test_cli_help_validate_missing_report_and_refuse_overwrite(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(WB.main(["validate", str(self.plan_path), "--repo", str(self.repo)]), 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(WB.main(["report", str(self.plan_path), "--repo", str(self.repo)]), 1)
        self.assertEqual(json.loads(output.getvalue())["matched_pairs"], 0)
        with self.assertRaises(FileExistsError):
            WB.write(self.plan_path, self.plan)
        result = subprocess.run(["python3", str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("snapshot", result.stdout)
        self.assertIn("no superiority", result.stdout)


if __name__ == "__main__":
    unittest.main()
