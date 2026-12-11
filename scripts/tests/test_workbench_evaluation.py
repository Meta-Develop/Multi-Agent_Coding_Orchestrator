"""Synthetic recorder contracts only; these tests never execute either product."""
from __future__ import annotations

import contextlib
from copy import deepcopy
from datetime import timedelta
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "workbench-evaluation.py"
SPEC = importlib.util.spec_from_file_location("workbench_evaluation", SCRIPT)
WB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WB)


class WorkbenchTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.hooksPath=" + os.devnull, "-C", str(self.repo), *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout.decode().strip()

    def save(self, path, document):
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # No developer Git configuration, credential helpers or credentials are
        # used by these fixtures. Preserve only process-launch essentials.
        env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "SystemRoot", "TMPDIR", "TEMP", "TMP")
               if key in os.environ}
        env.update(HOME=str(self.root), USERPROFILE=str(self.root),
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_TERMINAL_PROMPT="0")
        self.env_patch = mock.patch.dict(os.environ, env, clear=True)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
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
            "repetitions": 1, "arm_order": ["mars", "orca"],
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

    def run_document(self, arm="mars", status="completed"):
        run = WB.draft_run(self.plan, self.plan_path, "bounded", arm, 1)
        run["start"] = WB.reference(self.starts[arm])
        started = WB.timestamp(WB.load(self.starts[arm])["snapshot"]["captured_at"]) + timedelta(
            seconds=1 + self.plan["arm_order"].index(arm) * 20)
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

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output, \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            status = WB.main([str(arg) for arg in args])
        return status, output.getvalue(), errors.getvalue()

    def retime(self, run, started):
        execution = run["execution"]
        execution["started_at"] = started.isoformat().replace("+00:00", "Z")
        execution["finished_at"] = (started + timedelta(seconds=execution["elapsed_seconds"])
                                    ).isoformat().replace("+00:00", "Z")
        for event in run["interventions"]["events"]:
            event["at"] = execution["started_at"]

    def test_valid_fixture_pair_has_no_superiority_or_measured_claim(self):
        result = self.report(*(self.record(self.run_document(arm)) for arm in WB.ARMS))
        self.assertEqual(result["matched_pairs"], 1)
        self.assertEqual(result["evidence_kind"], "fixture")
        self.assertFalse(result["superiority_established"])
        self.assertFalse(result["eligible_for_production_or_default_decisions"])
        self.assertEqual(result["summaries"]["mars"]["completed_over_attempted"],
                         {"numerator": 1, "denominator": 1})
        self.assertIsNone(result["summaries"]["mars"]["total_cost_usd"])

    def test_pair_requires_registered_order_and_serial_execution(self):
        for order in (["mars", "orca"], ["orca", "mars"]):
            self.plan["arm_order"] = order
            self.save(self.plan_path, self.plan)
            for arm in WB.ARMS:
                start = WB.load(self.starts[arm])
                start["context"] = WB.context(self.plan, self.plan_path, "bounded", arm, 1)
                self.save(self.starts[arm], start)
            first = self.run_document(order[0])
            second = self.run_document(order[1], status="failed")
            began = WB.timestamp(first["execution"]["started_at"]) + timedelta(seconds=30)
            self.retime(first, began)
            # Equality at the boundary is serial; reversed and overlapping
            # windows remain visible but cannot qualify as a matched pair.
            for offset, reason in ((10, None), (-20, "registered arm_order"),
                                   (5, "overlap"), (0, "overlap")):
                with self.subTest(order=order, offset=offset):
                    self.retime(second, began + timedelta(seconds=offset))
                    result = self.report(self.record(first), self.record(second))
                    pair = result["pairs"][0]
                    self.assertEqual(pair["matched"], reason is None)
                    self.assertEqual(result["matched_pairs"], int(reason is None))
                    if reason:
                        self.assertIn(reason, pair["pair_rejection_reason"])
                    else:
                        self.assertIsNone(pair["pair_rejection_reason"])
                    for run in (first, second):
                        cell = pair["arms"][run["product"]]
                        for key in ("started_at", "finished_at"):
                            self.assertEqual(cell[key], run["execution"][key])
                    self.assertEqual(pair["arms"][order[1]]["status"], "failed")
                    self.assertFalse(pair["arms"][order[1]]["accepted"])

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
        summary = result["summaries"]["mars"]
        self.assertEqual(summary["completed_over_attempted"], {"numerator": 1, "denominator": 2})
        self.assertEqual(summary["human_interventions_per_accepted_change"], {"numerator": 2, "denominator": 1})
        self.assertEqual(summary["total_elapsed_seconds"], 20)
        self.assertEqual(result["pairs"][1]["arms"]["mars"]["status"], "timeout")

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
        self.assertIsNone(result["summaries"]["mars"]["human_interventions_per_accepted_change"])
        self.assertEqual(result["summaries"]["mars"]["observed_elapsed_seconds"], 10)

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
                self.assertEqual(result["pairs"][0]["arms"]["mars"]["status"], "unverifiable")
                self.assertTrue(result["rejected_records"])
                self.save(self.source, {"evidence_kind": "fixture"})

    def test_duplicate_cells_are_all_rejected(self):
        record = self.record(self.run_document())
        result = self.report(record, record)
        self.assertEqual(result["pairs"][0]["arms"]["mars"]["status"], "unverifiable")
        self.assertIn("duplicate cell", result["rejected_records"][-1]["reason"])

    def test_wrong_base_dirty_start_and_reused_checkout_rejected(self):
        run = self.run_document()
        start = WB.load(self.starts["mars"])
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
        checkout = self.root / "mars"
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

    def test_repository_fixture_only_notice_cannot_support_real_evidence(self):
        source = SCRIPT.parents[1] / "tests/fixtures/model_mix_evaluation/supervisor-final-execution-v2.json"
        ref = WB.reference(source)
        self.assertEqual(WB.checked_reference(ref, self.root, "fixture"), source)
        with self.assertRaisesRegex(ValueError, "fixture source"):
            WB.checked_reference(ref, self.root, "real")
        for document in ({"evidence_notice": "fixture only"},
                         {"nested": [{"evidence_notice": "fixture only"}]}):
            notice = self.save(self.root / "notice.json", document)
            with self.assertRaisesRegex(ValueError, "fixture source"):
                WB.checked_reference(WB.reference(notice), self.root, "real")
        fixture_run = self.run_document()
        fixture_run["sources"]["execution"] = [ref]
        fixture_path = self.save(self.root / "notice-fixture-run.json", fixture_run)
        fixture_index = self.root / "notice-fixture-index.json"
        status, output, errors = self.cli("record", self.plan_path, fixture_path,
                                          "--repo", self.repo, "--output", fixture_index)
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(json.loads(output)["context"]["evidence_kind"], "fixture")
        fixture_report = self.report(fixture_index)
        self.assertEqual(fixture_report["evidence_kind"], "fixture")
        self.assertTrue(fixture_report["pairs"][0]["arms"]["mars"]["accepted"])
        # Real/fixture here are classification inputs to synthetic tests only.
        self.plan["evidence_kind"] = "real"
        self.save(self.plan_path, self.plan)
        start = WB.load(self.starts["mars"])
        start["context"] = WB.context(self.plan, self.plan_path, "bounded", "mars", 1)
        start["snapshot"]["captured_at"] = "2000-01-01T00:00:00Z"
        self.save(self.starts["mars"], start)
        run = self.run_document()
        run["sources"]["execution"] = [ref]
        path = self.save(self.root / "notice-run.json", run)
        index = self.root / "notice-index.json"
        status, _, errors = self.cli("record", self.plan_path, path,
                                     "--repo", self.repo, "--output", index)
        self.assertEqual(status, 2)
        self.assertIn("fixture source", errors)
        self.assertFalse(index.exists())
        cell = self.report(self.record(run))["pairs"][0]["arms"]["mars"]
        self.assertEqual(cell["status"], "unverifiable")
        self.assertIn("fixture source", cell["failure_reasons"][0])
        ordinary = self.save(self.root / "ordinary.json", {
            "evidence_notice": "operator observation; execution evidence retained separately"})
        self.assertEqual(WB.checked_reference(WB.reference(ordinary), self.root, "real"), ordinary)
        self.assertEqual(WB.checked_reference(WB.reference(ordinary), self.root, "fixture"), ordinary)

    def test_strict_json_and_blank_template_refused(self):
        bad = self.root / "bad.json"
        for text in ('{"a": 1, "a": 2}', '{"a": NaN}'):
            bad.write_text(text)
            with self.assertRaises(ValueError):
                WB.load(bad)
        with self.assertRaises(ValueError):
            self.check(WB.draft_run(self.plan, self.plan_path, "bounded", "mars", 1))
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
        cell = self.report(index)["pairs"][0]["arms"]["mars"]
        self.assertEqual(cell["status"], "cancelled")
        self.assertFalse(cell["accepted"])
        run["execution"]["failure_reasons"] = ["changed evidence"]
        self.save(path, run)
        self.assertEqual(self.report(index)["pairs"][0]["arms"]["mars"]["status"], "unverifiable")

    def test_unverifiable_usage_keeps_reported_terminal_failure(self):
        run = self.run_document(status="timeout")
        run["execution"]["tokens"] = None
        cell = self.report(self.record(run))["pairs"][0]["arms"]["mars"]
        self.assertEqual(cell["status"], "unverifiable")
        self.assertEqual(cell["reported_status"], "timeout")
        self.assertEqual(cell["reported_failure_reasons"], ["synthetic timeout"])

    def test_record_report_cli_preserves_unknown_failure_accounting(self):
        keys = ("started_at", "finished_at", "elapsed_seconds", "dispatches", "tokens")
        for terminal in ("failed", "timeout", "cancelled"):
            for unknown in [(key,) for key in keys] + [keys]:
                with self.subTest(terminal=terminal, unknown=unknown):
                    run = self.run_document(status=terminal)
                    reason = "fixture telemetry lost after attempted dispatch: " + ", ".join(unknown)
                    run["execution"]["failure_reasons"] = [reason]
                    for key in unknown:
                        run["execution"][key] = None
                    path = self.save(self.root / "unknown-run.json", run)
                    index = self.root / "unknown-index.json"
                    status, output, errors = self.cli("record", self.plan_path, path,
                                                      "--repo", self.repo, "--output", index)
                    self.assertEqual((status, errors), (0, ""))
                    self.assertEqual(json.loads(output)["record"], WB.reference(path))
                    status, output, errors = self.cli("report", self.plan_path, index, "--repo", self.repo)
                    self.assertEqual((status, errors), (1, ""))
                    report = json.loads(output)
                    self.assertEqual(report["matched_pairs"], 0)
                    cell = report["pairs"][0]["arms"]["mars"]
                    self.assertEqual(cell["status"], "unverifiable")
                    self.assertEqual(cell["reported_status"], terminal)
                    self.assertEqual(cell["reported_failure_reasons"], [reason])
                    self.assertIn(reason, cell["failure_reasons"])
                    self.assertIn("unknown execution fields: " + ", ".join(unknown), cell["failure_reasons"])
                    self.assertFalse(cell["accepted"])
                    for key in unknown:
                        self.assertIsNone(cell[key])
                    summary = report["summaries"]["mars"]
                    self.assertEqual(summary["attempted_verified"], 0)
                    self.assertEqual(summary["unverifiable"], 1)
                    self.assertIsNone(summary["total_elapsed_seconds"])
                    self.assertIsNone(summary["total_cost_usd"])
                    self.assertEqual(report["pairs"][0]["arms"]["orca"]["status"], "missing")
                    # Sealing incomplete telemetry still binds the original bytes.
                    run["execution"]["failure_reasons"] = ["altered"]
                    self.save(path, run)
                    changed = self.report(index)["pairs"][0]["arms"]["mars"]
                    self.assertIn("changed evidence", changed["failure_reasons"][0])
                    index.unlink()

    def test_unknown_accounting_does_not_bypass_other_record_checks(self):
        mutations = [
            lambda r: r["execution"].update(status="completed"),
            lambda r: r["execution"].update(failure_reasons=[]),
            lambda r: r["execution"].update(dispatches=-1),
            lambda r: r["execution"].update(elapsed_seconds="unknown"),
            lambda r: r["sources"]["execution"].clear(),
            lambda r: r["execution"]["role_models"]["review"].update(eligible=False),
        ]
        for mutate in mutations:
            run = self.run_document(status="failed")
            run["execution"]["tokens"] = None
            mutate(run)
            path = self.save(self.root / "invalid-run.json", run)
            index = self.root / "invalid-index.json"
            status, _, _ = self.cli("record", self.plan_path, path,
                                    "--repo", self.repo, "--output", index)
            self.assertEqual(status, 2)
            self.assertFalse(index.exists())

    def test_git_inspection_forces_offline_environment(self):
        with mock.patch.dict(os.environ, {"GIT_ALLOW_PROTOCOL": "https:ssh:file:fixture",
                                          "GIT_NO_LAZY_FETCH": "0", "GIT_TERMINAL_PROMPT": "1"}):
            with mock.patch.object(WB.subprocess, "run", return_value=mock.Mock(stdout=b"")) as run:
                WB.git(self.root / "mars", "cat-file", "-p", self.base)
        env = run.call_args.kwargs["env"]
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")

    def test_snapshot_uses_named_checkout_despite_ambient_git_state(self):
        checkout = self.root / "mars"
        decoy = self.root / "orca"
        _, decoy_git, _, _ = WB.repository_roots(decoy)
        ambient_config = self.root / "ambient-config"
        ambient_config.write_text("[core]\nworktree = fixture-unused\n")
        pollution = {
            "GIT_DIR": str(decoy_git), "GIT_WORK_TREE": str(decoy),
            "GIT_COMMON_DIR": str(self.repo / ".git"),
            "GIT_INDEX_FILE": str(decoy_git / "index"),
            "GIT_OBJECT_DIRECTORY": str(self.root / "unused-objects"),
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(self.root / "unused-alternates"),
            "GIT_CONFIG": str(ambient_config), "GIT_CONFIG_SYSTEM": str(ambient_config),
            "GIT_CONFIG_GLOBAL": str(ambient_config), "GIT_CONFIG_NOSYSTEM": "0",
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.bare",
            "GIT_CONFIG_VALUE_0": "true", "GIT_CONFIG_PARAMETERS": "'core.bare=true'",
            "GIT_EXEC_PATH": str(self.root), "GIT_NAMESPACE": "fixture",
            "GIT_CEILING_DIRECTORIES": str(self.root), "GIT_DISCOVERY_ACROSS_FILESYSTEM": "1",
            "GIT_ASKPASS": "fixture-unused-prompt", "SSH_ASKPASS": "fixture-unused-prompt",
            "GIT_TERMINAL_PROMPT": "1", "PATH": str(self.root),
        }
        real_run = subprocess.run

        def inspect_command(args, **kwargs):
            env = kwargs["env"]
            for key in pollution.keys() - {"GIT_OBJECT_DIRECTORY", "GIT_CONFIG_GLOBAL",
                                           "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT", "PATH"}:
                self.assertNotIn(key, env)
            self.assertEqual(env["GIT_OBJECT_DIRECTORY"], str(self.repo / ".git/objects"))
            self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
            self.assertTrue(Path(args[0]).is_absolute())
            self.assertNotEqual(Path(args[args.index("--git-dir") + 1]), decoy_git)
            return real_run(args, **kwargs)

        with mock.patch.dict(os.environ, pollution), \
                mock.patch.object(WB.subprocess, "run", side_effect=inspect_command):
            observed = WB.snapshot(checkout, self.plan)
            self.assertEqual(observed["checkout"], str(checkout))
            (checkout / "change.py").write_text("# actual checkout has unstaged content\n")
            with self.assertRaisesRegex(ValueError, "must be clean"):
                WB.snapshot(checkout, self.plan)
            # A clean decoy must never hide a staged change or untracked file.
        self.git("-C", str(checkout), "add", "change.py")
        with mock.patch.dict(os.environ, pollution):
            with self.assertRaisesRegex(ValueError, "must be clean"):
                WB.snapshot(checkout, self.plan)
        self.git("-C", str(checkout), "reset", "--hard", self.base)
        (checkout / "untracked.txt").write_text("fixture overlay\n")
        with mock.patch.dict(os.environ, pollution):
            with self.assertRaisesRegex(ValueError, "must be clean"):
                WB.snapshot(checkout, self.plan)

    def test_snapshot_rejects_filter_attributes_before_status_without_running_drivers(self):
        # Names are inert metadata, never executable fixtures or shell payloads.
        for setting in ("filter.fixture.clean", "filter.fixture.process", "core.fsmonitor",
                        "core.hooksPath", "diff.external", "credential.helper"):
            self.git("config", setting, "fixture-unused-helper")
        attributes = self.repo / ".git/info/attributes"
        attributes.write_text("change.py filter=fixture\n")
        real_run = subprocess.run
        commands = []
        reject_before_status = True

        def inspect_command(args, **kwargs):
            commands.append(args)
            if reject_before_status:
                self.assertNotIn("status", args)
            private = Path(args[args.index("--git-dir") + 1])
            self.assertFalse((private / "config").exists())
            self.assertFalse((private / "hooks").exists())
            return real_run(args, **kwargs)

        with mock.patch.object(WB.subprocess, "run", side_effect=inspect_command):
            with self.assertRaisesRegex(ValueError, "filter attributes"):
                WB.snapshot(self.root / "mars", self.plan)
            attributes.unlink()
            reject_before_status = False
            self.assertEqual(WB.snapshot(self.root / "mars", self.plan)["status_porcelain"], "")
        self.assertTrue(any("check-attr" in command for command in commands))
        self.assertTrue(any("status" in command for command in commands))

    def test_normal_attributes_and_linked_index_are_inspected(self):
        checkout = self.root / "mars"
        (checkout / ".gitattributes").write_text("*.py text eol=lf\n")
        self.git("-C", str(checkout), "add", ".gitattributes")
        self.git("-C", str(checkout), "commit", "-qm", "fixture attributes")
        plan = {**self.plan, "repository_base_snapshot": self.git("-C", str(checkout), "rev-parse", "HEAD")}
        self.assertEqual(WB.snapshot(checkout, plan)["status_porcelain"], "")
        (checkout / "change.py").write_text("# modified file with text attributes\n")
        with self.assertRaisesRegex(ValueError, "must be clean"):
            WB.snapshot(checkout, plan)

    def test_snapshot_rechecks_same_size_content_near_index_timestamp(self):
        normal = self.root / "timestamp-repo"
        self.git("init", "-q", "--object-format=sha1", str(normal))
        (normal / "source.txt").write_bytes(b"alpha\n")
        self.git("-C", str(normal), "add", "source.txt")
        self.git("-C", str(normal), "commit", "-qm", "timestamp fixture")
        base = self.git("-C", str(normal), "rev-parse", "HEAD")
        linked = self.root / "timestamp-linked"
        self.git("-C", str(normal), "worktree", "add", "--detach", str(linked), base)
        plan = {**self.plan, "repository_base_snapshot": base}
        # Historical, equal timestamps ensure a newly written private index is
        # strictly newer, without sleeps or dependence on wall-clock granularity.
        near_ns = 1_600_000_000_123_456_789
        for checkout in (normal, linked):
            self.git("-C", str(checkout), "update-index", "--index-version=2")
            _, gitdir, _, _ = WB.repository_roots(checkout)
            index = gitdir / "index"
            original = index.read_bytes()
            self.assertEqual(struct.unpack_from(">4sII", original), (b"DIRC", 2, 1))
            self.assertEqual(original[74:85], b"source.txt\0")
            for content in (b"alpha\n", b"bravo\n"):
                with self.subTest(checkout=checkout.name, content=content):
                    source = checkout / "source.txt"
                    source.write_bytes(content)
                    os.utime(source, ns=(near_ns, near_ns))
                    observed = source.stat()
                    # Reproduce matching cached stats on a coarse filesystem:
                    # keep the committed blob ID, but match ctime/mtime to the
                    # current file so only Git's racy content check sees the edit.
                    raw = bytearray(original)
                    struct.pack_into(">4I", raw, 12,
                                     *divmod(observed.st_ctime_ns, 1_000_000_000),
                                     *divmod(observed.st_mtime_ns, 1_000_000_000))
                    raw[-20:] = hashlib.sha1(raw[:-20]).digest()
                    index.write_bytes(raw)
                    os.utime(index, ns=(near_ns, near_ns))
                    source_index_stat = index.stat()
                    self.assertEqual(source_index_stat.st_mtime_ns, observed.st_mtime_ns)
                    # Native Git must see the exact same clean/dirty state.
                    status = self.git("--no-optional-locks", "-C", str(checkout),
                                      "status", "--porcelain=v1")
                    self.assertEqual(status, "" if content == b"alpha\n" else "M source.txt")
                    if content == b"alpha\n":
                        self.assertEqual(WB.snapshot(checkout, plan)["status_porcelain"], "")
                    else:
                        with self.assertRaisesRegex(ValueError, "must be clean"):
                            WB.snapshot(checkout, plan)
                    self.assertEqual(index.read_bytes(), raw)
                    self.assertEqual(index.stat().st_mtime_ns, source_index_stat.st_mtime_ns)

    def test_project_index_rejects_change_during_read(self):
        source = self.root / "source-index"
        target = self.root / "projected-index"
        source.write_bytes(b"benign index fixture")
        real_fstat = os.fstat
        calls = 0

        def change_before_second_stat(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                observed = real_fstat(fd)
                os.utime(fd, ns=(observed.st_atime_ns, observed.st_mtime_ns + 1_000_000_000))
            return real_fstat(fd)

        with mock.patch.object(WB.os, "fstat", side_effect=change_before_second_stat):
            with self.assertRaisesRegex(ValueError, "index changed during read"):
                WB.project_index(source, target)
        self.assertEqual(calls, 2)
        self.assertFalse(target.exists())

    def test_project_index_timestamp_belongs_to_opened_contents(self):
        source = self.root / "source-index"
        replacement = self.root / "replacement-index"
        target = self.root / "projected-index"
        source.write_bytes(b"original benign fixture")
        replacement.write_bytes(b"replacement fixture")
        old_ns = 1_600_000_000_123_456_789
        os.utime(source, ns=(old_ns, old_ns))
        expected_ns = source.stat().st_mtime_ns
        real_fstat = os.fstat
        calls = 0

        def replace_after_verified_read(fd):
            nonlocal calls
            calls += 1
            observed = real_fstat(fd)
            if calls == 2:
                os.replace(replacement, source)
            return observed

        with mock.patch.object(WB.os, "fstat", side_effect=replace_after_verified_read):
            WB.project_index(source, target)
        self.assertEqual(calls, 2)
        self.assertEqual(target.read_bytes(), b"original benign fixture")
        self.assertEqual(target.stat().st_mtime_ns, expected_ns)
        self.assertEqual(source.read_bytes(), b"replacement fixture")
        self.assertNotEqual(source.stat().st_mtime_ns, expected_ns)

    def test_explicit_repository_roots_and_unsupported_forms_fail_closed(self):
        plan = {**self.plan, "repository_base_snapshot": self.candidate}
        self.assertEqual(WB.snapshot(self.repo, plan)["checkout"], str(self.repo))
        nested = self.root / "mars/nested"
        nested.mkdir()
        with self.assertRaisesRegex(ValueError, "actual checkout root"):
            WB.snapshot(nested, self.plan)
        alternate = self.repo / ".git/objects/info/alternates"
        alternate.write_text(str(self.root / "unused-objects") + "\n")
        with self.assertRaisesRegex(ValueError, "alternate object stores"):
            WB.snapshot(self.root / "orca", self.plan)
        alternate.unlink()
        self.git("config", "include.path", str(self.root / "unused-config"))
        with self.assertRaisesRegex(ValueError, "config includes"):
            WB.snapshot(self.root / "orca", self.plan)

    def test_linked_worktree_requires_matching_backlink(self):
        checkout = self.root / "mars"
        _, gitdir, _, _ = WB.repository_roots(checkout)
        (gitdir / "gitdir").write_text(str(self.root / "orca/.git") + "\n")
        with self.assertRaisesRegex(ValueError, "does not bind --repo"):
            WB.snapshot(checkout, self.plan)

    def test_relative_linked_worktree_metadata_is_supported(self):
        checkout = self.root / "mars"
        _, gitdir, _, _ = WB.repository_roots(checkout)
        (checkout / ".git").write_text("gitdir: " + os.path.relpath(gitdir, checkout) + "\n")
        (gitdir / "gitdir").write_text(os.path.relpath(checkout / ".git", gitdir) + "\n")
        self.git("config", "core.repositoryformatversion", "1")
        self.git("config", "extensions.relativeWorktrees", "true")
        self.assertEqual(WB.snapshot(checkout, self.plan)["commit"], self.base)

    def test_linked_worktree_private_head_refs_are_refused(self):
        checkout = self.root / "mars"
        _, gitdir, _, _ = WB.repository_roots(checkout)
        (gitdir / "HEAD").write_text("ref: refs/worktree/fixture\n")
        with self.assertRaisesRegex(ValueError, "outside shared branch refs"):
            WB.snapshot(checkout, self.plan)

    def test_separate_gitdir_is_refused_without_repository_discovery(self):
        checkout = self.root / "mars"
        (checkout / ".git").write_text("gitdir: " + str(self.repo / ".git") + "\n")
        with self.assertRaisesRegex(ValueError, "separate Git directories"):
            WB.snapshot(checkout, self.plan)

    def test_packed_refs_and_bare_object_verification(self):
        self.git("pack-refs", "--all")
        plan = {**self.plan, "repository_base_snapshot": self.candidate}
        self.assertEqual(WB.snapshot(self.repo, plan)["commit"], self.candidate)
        bare = self.root / "bare.git"
        shutil.copytree(self.repo / ".git", bare)
        self.git("config", "--file", str(bare / "config"), "core.bare", "true")
        self.assertEqual(WB.commit_tree(bare, self.candidate), WB.commit_tree(self.repo, self.candidate))
        with self.assertRaisesRegex(ValueError, "actual checkout root"):
            WB.snapshot(bare, plan)

    def test_sha256_checkout_and_worktree_config_remain_isolated(self):
        checkout = self.root / "sha256"
        self.git("init", "-q", "--object-format=sha256", str(checkout))
        (checkout / "source.txt").write_text("fixture content\n")
        self.git("-C", str(checkout), "add", ".")
        self.git("-C", str(checkout), "commit", "-qm", "fixture sha256")
        base = self.git("-C", str(checkout), "rev-parse", "HEAD")
        self.assertEqual(len(base), 64)
        self.git("-C", str(checkout), "config", "extensions.worktreeConfig", "true")
        (checkout / ".git/config.worktree").write_text(
            "[core]\nfsmonitor = fixture-unused-helper\n"
            "[filter \"fixture\"]\nprocess = fixture-unused-helper\n")
        self.assertEqual(WB.snapshot(checkout, {**self.plan, "repository_base_snapshot": base})["commit"], base)
        self.git("-C", str(checkout), "config", "core.repositoryformatversion", "0")
        with self.assertRaisesRegex(ValueError, "SHA-256 requires repository format"):
            WB.snapshot(checkout, {**self.plan, "repository_base_snapshot": base})

    def test_partial_clone_missing_objects_never_invoke_transport_or_credentials(self):
        # Inert fixture metadata only: no helper program or transport is run.
        self.git("config", "core.repositoryformatversion", "1")
        self.git("config", "extensions.partialClone", "origin")
        self.git("config", "remote.origin.promisor", "true")
        self.git("config", "remote.origin.partialCloneFilter", "blob:none")
        self.git("config", "remote.origin.url", "fixture::no-server-or-credentials")
        for protocol in ("fixture", "https", "ssh", "file"):
            self.git("config", f"protocol.{protocol}.allow", "always")
        self.git("config", "credential.helper", "fixture-unavailable-helper")
        missing = self.repo / ".git/objects" / self.candidate[:2] / self.candidate[2:]
        missing.unlink()
        real_run = subprocess.run

        def inspect_command(args, **kwargs):
            env = kwargs["env"]
            self.assertEqual(Path(args[0]), Path(WB.trusted_git()))
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
            private = Path(args[args.index("--git-dir") + 1])
            self.assertNotEqual(private, self.repo / ".git")
            self.assertNotIn("remote", (private / "config").read_text()
                             if (private / "config").exists() else "")
            # Also exercise the transport whitelist as on older Git versions
            # that do not implement GIT_NO_LAZY_FETCH.
            if old_git:
                kwargs["env"] = {key: value for key, value in env.items()
                                 if key != "GIT_NO_LAZY_FETCH"}
            return real_run(args, **kwargs)

        for old_git in (False, True):
            with self.subTest(old_git=old_git), \
                    mock.patch.object(WB.subprocess, "run", side_effect=inspect_command):
                with self.assertRaises(subprocess.CalledProcessError):
                    WB.commit_tree(self.repo, self.candidate)
                run = self.run_document()
                path = self.save(self.root / "missing-object.json", run)
                index = self.root / "missing-object-index.json"
                status, _, _ = self.cli("record", self.plan_path, path,
                                        "--repo", self.repo, "--output", index)
                self.assertEqual(status, 2)
                self.assertFalse(index.exists())
                cell = self.report(self.record(run))["pairs"][0]["arms"]["mars"]
                self.assertEqual(cell["status"], "unverifiable")

    def test_start_refuses_hidden_tracked_changes(self):
        checkout = self.root / "mars"
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("-C", str(checkout), "update-index", "--" + flag, "change.py")
                (checkout / "change.py").write_text("hidden dirty content")
                with self.assertRaisesRegex(ValueError, "assume-unchanged or skip-worktree"):
                    WB.snapshot(checkout, self.plan)
                self.git("-C", str(checkout), "update-index", "--no-" + flag, "change.py")

    def test_plan_bytes_are_frozen_and_unregistered_cells_refused(self):
        run = self.run_document()
        self.plan_path.write_text(json.dumps(self.plan, indent=2))
        with self.assertRaisesRegex(ValueError, "binding mismatch"):
            self.check(run)
        for task, arm, repetition in (("unknown", "mars", 1), ("bounded", "other", 1),
                                      ("bounded", "mars", 2)):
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
