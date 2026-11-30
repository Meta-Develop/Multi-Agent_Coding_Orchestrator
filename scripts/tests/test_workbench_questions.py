"""Controlled host contract tests. No agents, accounts, services or acceptance.

Optional native tests query an operator-provided existing run, read-only. They
never answer/start a live run. Fixture evidence exercises adapter policy only;
MACO remains responsible for authenticating real finalized artifacts.
"""
import copy
import concurrent.futures
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from scripts.tests import test_workbench_session as session_tests

SESSION = session_tests.SESSION


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class QuestionTests(unittest.TestCase):
    setUp = session_tests.ServiceTests.setUp
    request = session_tests.ServiceTests.request
    start = session_tests.ServiceTests.start
    db = session_tests.ServiceTests.db
    await_phase = session_tests.ServiceTests.await_phase
    observation_race_before_dispatch = session_tests.ServiceTests.observation_race_before_dispatch

    def prepare(self, limited="no", verification="yes"):
        self.run = self.start()
        self.host.units[self.run["unit"]].update(ActiveState="failed", SubState="failed",
                                                ExecMainCode="1", ExecMainStatus="1", Result="exit-code")
        self.message = ("pre-claim viability parked 'plan-1': verdict=park, limited_scope=" + limited
                        + ", clear_verification_path=" + verification + ", autonomously_completable=yes; "
                        + "reason: deterministic viability dimensions: limited_scope=" + limited
                        + ", clear_verification_path=" + verification + ", autonomously_completable=yes")
        self.final = {"run_id": self.run["run_id"], "runtime": "codex", "run_lifecycle": "finalized",
                      "success": False, "accepted": False, "publishable": False, "rejected": True,
                      "status": "failed", "role_economics_profile": {"execution": {
                          "started_assignment_count": 0, "completed_assignment_count": 0}},
                      "run_budget": {"active_reservations": 0, "charges": [],
                                     **{k: {"tokens": 0, "cost_usd": None}
                                        for k in ("consumed", "reserved", "committed")}},
                      "assignment_traceability": [{"assignment_id": "plan-1", "report_status": None,
                                                   "produced_changed_paths": []}],
                      "findings": [{"severity": "error", "message": self.message, "paths": ["src/lib.rs"]}]}
        for key in ("commands_run", "orchestrator_reports", "claim_tokens", "files_changed", "released_claims",
                    "semantic_intent_tokens", "released_semantic_intents", "environment_failures",
                    "release_errors", "semantic_release_errors"):
            self.final[key] = []
        self.host.statuses[self.run["run_id"]] = {
            "lifecycle": "finalized", "final_report_exists": True, "final_report": self.final}
        self.answer_data = {"confirmed": True, "paths": ["src/lib.rs", "tests/test_parser.py"],
                            "verification_target": "tests/test_parser.py", "task": "Fix the bounded parser regression"}
        for path in self.answer_data["paths"]:
            full = self.repo / path
            full.parent.mkdir(exist_ok=True)
            full.write_text("existing tracked test or implementation\n")
        self.head, self.branch, self.dirty = "b" * 40, "refs/heads/workbench/task", ""
        self.plan = self.verified_plan(self.answer_data["paths"])
        self.plan_calls = 0
        self.planner_goal_bytes = []
        self.on_plan = None
        self.plan_failure = False
        original = self.host.respond

        def respond(argv):
            def result(value, code=0):
                raw = value if isinstance(value, str) else json.dumps(value)
                return subprocess.CompletedProcess(argv, code, raw.encode())
            if argv[0] == SESSION.GIT:
                if "--verify" in argv:
                    return result(self.head)
                if "symbolic-ref" in argv:
                    return result(self.branch)
                if "--porcelain=v1" in argv:
                    return result(self.dirty)
                if "ls-files" in argv:
                    paths = argv[argv.index("--") + 1:]
                    return result("".join("100644 " + "a" * 40 + " 0\t" + p + "\0"
                                          for p in paths if (self.repo / p).exists()))
            if argv[0] == str(self.maco):
                if argv[1:] == ["--help"]:
                    return result("Commands:\n  supervise  runs\n")
                if argv[1:] == ["supervise", "plan", "--help"]:
                    return result("typed bounded_code_change request" if getattr(self, "bounded_support", False) else "ordinary goals only")
                if argv[1:] == ["supervise", "--help"]:
                    return result("Commands:\n  plan  plan\n  run  run\n  status  status\n")
                if argv[1:3] == ["supervise", "plan"]:
                    self.plan_calls += 1
                    # Native plan accepts --from-goal/--repo/--json, never run-id,
                    # machine-global binding or an operator-supplied command.
                    if getattr(self, "bounded_code", False):
                        self.assertEqual(argv[4:], ["--repo", str(self.repo), "--json"])
                        typed = json.loads(Path(argv[3]).read_bytes())
                        self.assertEqual(typed, {"kind": "bounded_code_change", "version": 1,
                            **{k: self.answer_data[k] for k in ("paths", "verification_target", "task")},
                            "command_sha256": self.answer_data["check"]["command_sha256"],
                            "validation_policy": str(self.policy)})
                        self.planner_goal_bytes.append(typed["task"].encode())
                    else:
                        self.assertEqual(argv[3], "--from-goal")
                        self.assertEqual(argv[5:], ["--repo", str(self.repo), "--json"])
                        self.assertTrue(Path(argv[4]).is_file())
                        self.planner_goal_bytes.append(Path(argv[4]).read_bytes())
                    if self.on_plan:
                        self.on_plan()
                    return result(self.plan, 1 if self.plan_failure else 0)
            if (argv[0] == SESSION.SYSTEMD_RUN and "--scope" not in argv and len(self.host.submissions) == 1
                    and not getattr(self, "bounded_scoped_start", False)):
                db = self.db()
                run = db["runs"][self.run["run_id"]]
                self.assertEqual(len(run["attempts"]), 2)
                q = next(iter(db["planning_questions"].values()))
                self.assertEqual(q["answer_attempt"], 2)
                self.assertTrue(q["answer_fingerprint"])
                self.fsync.assert_called()
            return original(argv)
        self.host.respond = respond

    def verified_plan(self, paths, task=None, direct=False):
        """Wire evidence from plan_api.rs; this fixture never invokes a model."""
        assignments = []
        for index, path in enumerate(paths):
            worker = {"id": "worker-%d" % index, "phase": "execution", "role": "worker",
                      "role_category": "non_delegating_terminal_worker", "assigned_paths": [path],
                      "task": task or ("Update `" + path + "`: append one final line that reads exactly "
                                       "`Verified.`. Do not change any other file."),
                      "worker_assignments": []}
            planning = {"id": worker["id"] + "-planning", "phase": "planning", "role": "child_orchestrator",
                        "role_category": "delegating_coordinator", "assigned_paths": [path],
                        "task": ("Read-only planning gate for workstream '" + worker["id"]
                                 + "'. Review the proposed scope and implementation task without editing files or delegating implementation. "
                                 + "Confirm whether the execution child can proceed safely.\n\nExecution task:\n" + worker["task"]),
                        "worker_assignments": []}
            def binding(assignment):
                return {**{k: assignment[k] for k in ("id", "phase", "role", "role_category")},
                        "task_sha256": hashlib.sha256(assignment["task"].encode()).hexdigest()}
            contract = {"kind": ("direct_" if direct else "") + "existing_git_visible_regular_file_edit",
                        "assigned_path": path, "execution_assignment": binding(worker)}
            if not direct:
                contract["planning_assignment"] = binding(planning)
            worker["notes"] = planning["notes"] = "maco-preclaim-v1:" + json.dumps({"verification_contract": contract})
            assignments.append(worker)
            if not direct:
                assignments.append(planning)
        return {"version": 1, "assignments": assignments}

    def question(self):
        code, response = self.request("questions", run_id=self.run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertTrue(response["result"]["available"], response)
        return response["result"]["questions"][0]

    def prepare_native_hierarchy(self):
        """Reported operator wire shape; native Rust determines the provenance.

        plan_api.rs emits a depth-2 planning root and depth-3 execution child.
        Both can be pre-assessed as parked, but only the ready root is scheduled:
        scheduler.rs deduplicates each parked assignment's selection ledger.
        Optional Rust fields are omitted here, not filled with fixture nulls.
        """
        self.prepare()
        parent, child = "assignment-001-planning", "assignment-001-execution"
        self.message = (
            "pre-claim viability parked 'assignment-001-planning': verdict=park, limited_scope=no, "
            "clear_verification_path=yes, autonomously_completable=yes; reason: "
            "assignment 'assignment-001-planning' parked before path claim: deterministic viability "
            "dimensions: limited_scope=no, clear_verification_path=yes, autonomously_completable=yes")
        self.final["findings"] = [
            {"severity": "error", "message": self.message, "paths": ["src/lib.rs"]},
            {"severity": "error", "message":
             "supervisor scheduler could not select a hierarchy-ready pending assignment", "paths": []},
            {"severity": "warning", "paths": [], "message":
             "separate process usage is unavailable for one or more authored Workers (unlaunched or "
             "without verified complete settlements); observed Worker settlements remain included in totals"}]
        self.final["assignment_traceability"] = [
            {"assignment_id": parent, "depth": 2, "flattened_index": 0,
             "assigned_paths": ["src/lib.rs"], "produced_changed_paths": [], "spec_fragment_ids": []},
            {"assignment_id": child, "parent_assignment_id": parent, "depth": 3, "flattened_index": 1,
             "assigned_paths": ["src/lib.rs"], "produced_changed_paths": [], "spec_fragment_ids": []}]
        budget = self.final["run_budget"]
        del budget["charges"]
        budget.update(action="continue", new_dispatch_allowed=True, usage_complete=True,
                      limits={}, remaining={}, elapsed_seconds=0)
        for amount in ("consumed", "reserved", "committed"):
            del budget[amount]["cost_usd"]
        execution = self.final["role_economics_profile"]["execution"]
        execution.update(assignment_count=2, assignment_effort_bindings=[], budget_degradations=[], concurrency={
            "configured_max_concurrent_children": 2, "policy_input_observation": "scheduler_observed",
            "achieved_max_concurrent_children": 0, "achieved_mean_concurrent_children": None,
            "achieved_mean_observation": "not_process_observable"}, usage={
                "total_usage": None, "total_cost_usd": None, "usage_complete": True,
                "observation": "not_process_observable"}, assignment_selection_ledger=[
                    {"assignment_id": assignment, "attempt": 0, "role": "child_orchestrator",
                     "selection_source": "automatic", "selected_runtime": None, "selected_model": None,
                     "selected_reasoning_effort": None, "catalog_source": "none",
                     "catalog_snapshot_digest": None, "catalog_revisions": [], "rejected_candidates": [],
                     "evidence_gap": "assignment parked by the pre-claim viability gate before model or effort selection"}
                    for assignment in (parent, child)])
        self.final["supervisor_own_usage"] = {
            "observation": "process_observed", "usage": {"input_tokens": 0, "output_tokens": 0,
                                                         "total_tokens": 0},
            "provenance": "process_observed: the supervising process has no provider client and made no provider call"}

    def configured_lens(self):
        # Native producer shape, using invented identifiers only. This is a
        # configured placeholder with unavailable attribution, never approval.
        return {"lens_id": "configured-review", "backend_id": "provider", "model": "configured-model",
                "observation": "not_process_observable", "unavailable_reason":
                "no reliable process-observable usage sample was attributed to this configured review lens; usage and cost are not heuristically allocated"}

    def test_configured_unobserved_lens_with_authenticated_zero_launch_hierarchy(self):
        self.prepare_native_hierarchy()
        lens = self.configured_lens()
        self.final["review_lens_usage"] = [lens]
        self.final["role_economics_profile"]["execution"]["concurrency"]["configured_max_concurrent_children"] = 4
        for amount in ("consumed", "reserved", "committed"):
            self.final["run_budget"][amount]["cost_usd"] = 0.0
        first = self.question()
        self.assertEqual(first, self.question())
        self.assertEqual(len(self.host.submissions), 1)
        # Attribution is authenticated report content, so it binds the ID too.
        lens["unavailable_reason"] += "."
        self.assertNotEqual(first["question_id"], self.question()["question_id"])

    def test_measured_unknown_or_ambiguous_lens_and_execution_are_ineligible(self):
        self.prepare_native_hierarchy()
        baseline = copy.deepcopy(self.final)
        changes = [
            {"observation": value} for value in ("process_observed", "synthetic_fake", "unknown", None)
        ] + [{"usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}},
             {"usage": {"total_tokens": 1}}, {"cost_usd": 0}, {"cost_usd": 0.1},
             {"unavailable_reason": ""}, {"unavailable_reason": None}]
        for change in changes:
            with self.subTest(change=change):
                self.final.clear(); self.final.update(copy.deepcopy(baseline))
                self.final["review_lens_usage"] = [dict(self.configured_lens(), **change)]
                self.assert_ineligible()
        for row in (None, "untrusted", {}):
            self.final["review_lens_usage"] = [row]
            self.assert_ineligible()
        for field, value in (("started_assignment_count", 1), ("completed_assignment_count", 1)):
            self.final.clear(); self.final.update(copy.deepcopy(baseline))
            self.final["review_lens_usage"] = [self.configured_lens()]
            self.final["role_economics_profile"]["execution"][field] = value
            self.assert_ineligible()
        for denial in ("gate_denials", "sandbox_denials", "environment_failures"):
            self.final.clear(); self.final.update(copy.deepcopy(baseline))
            self.final["review_lens_usage"] = [self.configured_lens()]
            self.final[denial] = [{"reason": "account or containment refused"}]
            self.assert_ineligible()
        self.assertEqual(len(self.host.submissions), 1)

    def assert_ineligible(self):
        code, response = self.request("questions", run_id=self.run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertFalse(response["result"]["available"], response)

    def answer(self, question, request_id="answer-1", **fields):
        return self.request("answer", **dict({"run_id": self.run["run_id"], "request_id": request_id,
                            "question_id": question["question_id"], "answer": self.answer_data}, **fields))

    def test_happy_path_exact_observation_authored_plan_and_same_logical_run(self):
        self.prepare()
        question = self.question()
        self.assertEqual(question["kind"], "planning_clarification")
        self.assertEqual(question["observations"][0]["message"], self.message)
        self.assertEqual(question["native_run_id"], self.run["run_id"])
        self.assertEqual(self.question(), question)
        code, response = self.answer(question)
        self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertEqual(result["run_id"], self.run["run_id"])
        self.assertNotEqual(result["native_run_id"], result["run_id"])
        self.assertEqual(result["attempt"], 2)
        self.assertEqual(result["state"], "running")
        self.assertTrue(result["answer_recorded"])
        self.assertFalse(result["maco"]["available"])
        argv = self.host.submissions[-1]
        native = argv[argv.index(str(self.maco)) + 1:]
        self.assertEqual(native[:2], ["supervise", "run"])
        self.assertEqual(json.loads(Path(native[2]).read_text()), self.plan)
        self.assertEqual(native[3:], ["--repo", str(self.repo), "--run-id", result["native_run_id"],
                                     "--machine-global-config", str(self.config),
                                     "--machine-global-runtime-root-id", "runtime", "--json"])
        for flag in ("--runtime", "--model", "--force-live-run", "--allow-dirty-primary",
                     "--allow-primary-worktree", "--from-goal", "--scope", "--wait"):
            self.assertNotIn(flag, argv)
        self.assertEqual(len(self.db()["runs"]), 1)
        # Reconnect routes status and cancellation to the current exact attempt.
        status = self.request("status", run_id=self.run["run_id"])[1]["result"]
        self.assertEqual(status["native_run_id"], result["native_run_id"])
        self.assertEqual(self.request("cancel", run_id=self.run["run_id"])[0], 0)
        self.assertIn([SESSION.SYSTEMCTL, "--user", "stop", "--", result["unit"]], self.host.calls)
        self.assertIn(self.run["unit"], self.host.units)

    def test_supported_literal_goal_is_sent_verbatim_and_submits_intact_native_plan(self):
        self.prepare()
        path = "docs/reconnect.md"
        (self.repo / "docs").mkdir()
        (self.repo / path).write_text("Reconnect using the saved run.\n")
        task = ("Update `docs/reconnect.md`: append one final line that reads exactly "
                "`Use the saved run ID to read status.`. Do not change any other file.")
        self.answer_data = {"confirmed": True, "paths": [path], "verification_target": path, "task": task}
        self.plan = self.verified_plan([path], task=task, direct=True)
        authored = copy.deepcopy(self.plan)
        question = self.question()
        code, response = self.answer(question)
        self.assertEqual(code, 0, response)
        self.assertEqual(self.planner_goal_bytes, [task.encode("utf-8")])
        self.assertEqual(response["capabilities"]["answer_verification"],
                         "native_typed_existing_file_contracts_required")
        self.assertEqual(response["result"]["admission"], "native_maco_gates_no_acceptance_inferred")
        record = self.db()["planning_questions"][question["question_id"]]
        self.assertEqual(record["confirmed_answer"], self.answer_data)
        argv = self.host.submissions[-1]
        saved_plan = Path(argv[argv.index("run") + 1])
        self.assertEqual(json.loads(saved_plan.read_text()), authored)
        self.assertEqual(record["plan_sha256"], SESSION.fingerprint(authored))
        self.assertEqual(self.answer(question, request_id="reconnect")[0], 0)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 2)

    def test_goal_bytes_preserve_whitespace_unicode_and_no_shell_interpretation(self):
        self.prepare()
        task = "\tFix café.\nKeep this text: `id` $(touch /tmp/never-run)\n\n"
        self.answer_data["task"] = task
        self.assertEqual(self.answer(self.question())[0], 0)
        self.assertEqual(self.planner_goal_bytes, [task.encode("utf-8")])
        self.assertNotIn(task, self.host.submissions[-1])

    def test_native_verification_is_required_for_every_worker_and_exact_inputs(self):
        self.prepare()
        question, original = self.question(), copy.deepcopy(self.plan)
        mutations = {
            "missing notes": lambda w: w.pop("notes"),
            "ordinary notes": lambda w: w.update(notes="verified by tests"),
            "bad JSON": lambda w: w.update(notes="maco-preclaim-v1:{"),
            "wrong task hash": lambda w: w.update(task=w["task"] + " changed"),
            "wrong phase": lambda w: w.update(phase="planning"),
            "wrong category": lambda w: w.update(role_category="delegating_coordinator"),
            "semantic scope": lambda w: w.update(semantic_symbols=["outside"]),
            "nested worker": lambda w: w.update(worker_assignments=[{"assigned_paths": ["outside.rs"]}]),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.plan = copy.deepcopy(original)
                mutation(self.plan["assignments"][2])  # target Worker, not just the first one
                code, response = self.answer(question)
                self.assertEqual(code, 1, response)
                self.assertEqual(response["error"]["code"], "planning_verification_missing")
                self.assertNotIn("result", response)
        self.assertEqual(len(self.host.submissions), 1)
        self.assertNotIn("answer_fingerprint", self.db()["planning_questions"][question["question_id"]])

    def test_verbatim_goal_outside_confirmed_scope_is_refused_without_submission(self):
        self.prepare()
        task = ("Update `docs/outside.md`: append one final line that reads exactly "
                "`Outside scope.`. Do not change any other file.")
        self.answer_data["task"] = task
        self.plan = self.verified_plan(["docs/outside.md"], task=task, direct=True)
        question = self.question()
        code, response = self.answer(question)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "planning_scope_mismatch")
        self.assertEqual(response["capabilities"]["answer_verification"],
                         "native_typed_existing_file_contracts_required")
        self.assertEqual(self.planner_goal_bytes, [task.encode("utf-8")])
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 1)
        self.assertNotIn("answer_fingerprint", self.db()["planning_questions"][question["question_id"]])

    def test_verified_plan_cannot_expand_scope_or_bypass_existing_admission_checks(self):
        self.prepare()
        question, original = self.question(), copy.deepcopy(self.plan)
        mutations = {
            "primary target": lambda p: p.update(execution_target={"kind": "primary_worktree"}),
            "reaudit": lambda p: p.update(evidence_only_reaudit={"source_run_id": "old"}),
            "environment": lambda p: p["assignments"][0].update(environment_requirements=[{"kind": "network"}]),
            "breakage": lambda p: p["assignments"][0].update(licensed_breakage={"reason": "bypass"}),
            "duplicate identity": lambda p: p["assignments"][1].update(id=p["assignments"][0]["id"]),
            "malformed paths": lambda p: p["assignments"][0].update(assigned_paths=[{}]),
            "nested outside": lambda p: p["assignments"][0].update(child_assignments=[
                {"id": "outside", "assigned_paths": ["outside.rs"]}]),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.plan = copy.deepcopy(original)
                mutation(self.plan)
                self.assertEqual(self.answer(question)[1]["error"]["code"], "planning_scope_mismatch")
        self.assertEqual(len(self.host.submissions), 1)

    def test_unbound_contract_scope_override_and_forged_identity_are_refused(self):
        self.prepare()
        question, original = self.question(), copy.deepcopy(self.plan)
        mutations = {
            "wrong file": lambda c: c.update(assigned_path="outside.rs"),
            "new file": lambda c: c.update(kind="explicit_new_file_creation"),
            "wrong execution identity": lambda c: c["execution_assignment"].update(id="foreign"),
            "wrong planning identity": lambda c: c["planning_assignment"].update(id="foreign"),
            "unknown binding field": lambda c: c["execution_assignment"].update(approved=True),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.plan = copy.deepcopy(original)
                worker = self.plan["assignments"][0]
                directive = json.loads(worker["notes"].split(":", 1)[1])
                mutation(directive["verification_contract"])
                worker["notes"] = "maco-preclaim-v1:" + json.dumps(directive)
                self.assertEqual(self.answer(question)[1]["error"]["code"], "planning_verification_missing")
        self.plan = copy.deepcopy(original)
        worker = self.plan["assignments"][0]
        directive = json.loads(worker["notes"].split(":", 1)[1])
        directive["operator_override"] = {"disposition": "admit", "rationale": "confirmed"}
        worker["notes"] = "maco-preclaim-v1:" + json.dumps(directive)
        self.assertEqual(self.answer(question)[1]["error"]["code"], "planning_verification_missing")
        self.assertEqual(len(self.host.submissions), 1)

    def test_answer_preserves_partial_dispatch_persistence_failure_without_replay(self):
        self.prepare()
        question = self.question()
        write = SESSION.Store.write
        def full(store, name, value, limit=SESSION.MAX_STATE):
            if len(self.host.submissions) == 2 and ".attempt-" in name:
                raise OSError(errno.ENOSPC, "fixture disk full")
            return write(store, name, value, limit)
        with patch.object(SESSION.Store, "write", full):
            code, response = self.answer(question)
        self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertTrue(result["answer_recorded"])
        self.assertEqual(result["state"], "unknown")
        self.assertFalse(result["maco"]["available"])
        self.assertEqual(result["persistence"], {"saved": False, "stage": "dispatch_outcome",
                                                "error": "disk_full", "execution_saved": False})
        self.assertEqual(self.answer(question)[0], 0)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 2)

    def test_idempotency_other_ids_conflicts_and_stale_ids(self):
        self.prepare(verification="unknown")
        question = self.question()
        self.assertEqual(self.answer(question)[0], 0)
        self.assertEqual(self.answer(question)[0], 0)
        self.assertEqual(self.answer(question, request_id="same-answer")[0], 0)
        changed = dict(self.answer_data, task="Different task")
        self.assertEqual(self.answer(question, answer=changed)[1]["error"]["code"], "idempotency_conflict")
        self.assertEqual(self.answer(question, request_id="conflict", answer=changed)[1]["error"]["code"], "already_answered")
        stale = dict(question, question_id="pq-" + "0" * 64)
        self.assertEqual(self.answer(stale, request_id="stale")[1]["error"]["code"], "stale_question")
        self.assertEqual(len(self.host.submissions), 2)
        self.assertEqual(self.plan_calls, 1)

    def test_answer_losing_observation_keeps_durable_dispatch_reservation(self):
        self.prepare()
        question = self.question()
        with self.observation_race_before_dispatch(self.run) as reservations:
            code, response = self.answer(question)
            self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertEqual(reservations[0]["attempt"]["native_run_id"], result["native_run_id"])
        self.assertEqual(result["attempt"], 2)
        self.assertEqual(result["state"], "running")
        saved = self.db()["runs"][self.run["run_id"]]
        self.assertEqual(saved["snapshot"]["kind"], saved["kind"])
        self.assertNotIn("answer_recorded", saved["snapshot"])
        self.assertEqual(self.answer(question)[0], 0)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 2)

    def check_answer_enrichment_releases_lease(self, replay):
        self.prepare()
        question = self.question()
        if replay:
            self.assertEqual(self.answer(question)[0], 0)
        entered, release = threading.Event(), threading.Event()

        def invoke(argv, timeout=30):
            if (threading.current_thread().name == "answer-enrichment"
                    and argv[:3] == [str(self.maco), "supervise", "status"]
                    and argv[3] != self.run["run_id"]):
                entered.set()
                release.wait()
                return 0, json.dumps({"run_id": argv[3], "lifecycle": "finalized"})
            return self.host.invoke(argv, timeout)

        def answer():
            threading.current_thread().name = "answer-enrichment"
            return self.answer(question)

        with patch.object(SESSION, "invoke", invoke), patch.object(SESSION, "LOCK_TIMEOUT", 0.2):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                pending = pool.submit(answer)
                try:
                    self.await_phase(entered, pending)
                    current = self.db()["runs"][self.run["run_id"]]
                    native_id = current["attempts"][-1]["native_run_id"]
                    code, stopped = pool.submit(self.request, "cancel", run_id=self.run["run_id"]).result()
                    self.assertEqual(code, 0, stopped)
                    self.assertTrue(stopped["result"]["stop_confirmed"])
                    self.assertFalse(pending.done())
                    self.host.statuses[native_id] = {"lifecycle": "resumable"}
                    code, retried = pool.submit(self.request, "retry", run_id=self.run["run_id"],
                                                request_id="after-answer-stop").result()
                    self.assertEqual(code, 0, retried)
                    self.assertEqual(retried["result"]["attempt"], 3)
                    before = (self.state / (self.run["run_id"] + ".attempt-3.json")).read_bytes()
                finally:
                    release.set()
                code, response = pending.result()
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["attempt"], 3)
        self.assertEqual(response["result"]["state"], "running")
        self.assertEqual(response["result"]["enrichment_discarded"], "observation_changed")
        self.assertEqual(response["result"]["question_id"], question["question_id"])
        self.assertTrue(response["result"]["answer_recorded"])
        self.assertEqual((self.state / (self.run["run_id"] + ".attempt-3.json")).read_bytes(), before)
        historical = self.answer(question, request_id="historical-replay")[1]["result"]
        self.assertEqual(historical["attempt"], 2)
        self.assertEqual(historical["native_run_id"], native_id)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 3)

    def test_answer_enrichment_allows_stop_and_cannot_change_new_attempt(self):
        self.check_answer_enrichment_releases_lease(replay=False)

    def test_answer_replay_enrichment_allows_stop_and_cannot_change_new_attempt(self):
        self.check_answer_enrichment_releases_lease(replay=True)

    def test_timeout_and_missing_receipt_reconnect_never_resubmits(self):
        self.prepare()
        question = self.question()
        self.host.timeout_after_submission = True
        code, response = self.answer(question)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["run_id"], self.run["run_id"])
        self.assertEqual(self.answer(question)[1]["result"]["state"], "running")
        self.host.units.clear()
        response = self.answer(question, request_id="reconnect")[1]
        self.assertEqual(response["result"]["state"], "unknown")
        self.assertFalse(response["result"]["terminal"])
        self.assertFalse(response["result"]["maco"]["available"])
        self.assertEqual(len(self.host.submissions), 2)
        self.assertEqual(self.plan_calls, 1)

    def test_definitely_unsubmitted_and_lost_receipts_are_not_replayed(self):
        self.prepare()
        question = self.question()
        self.host.reject_submission = True
        result = self.answer(question)[1]["result"]
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["submission_exit_code"], 1)
        self.host.reject_submission = False
        self.assertEqual(self.answer(question)[1]["result"]["state"], "unknown")
        self.assertEqual(len(self.host.submissions), 2)

    def test_historical_answer_and_safe_retry_keep_precise_native_identity(self):
        self.prepare()
        question = self.question()
        result = self.answer(question)[1]["result"]
        native_id = result["native_run_id"]
        self.host.units[result["unit"]].update(ActiveState="failed", SubState="failed")
        self.host.statuses[native_id] = {"lifecycle": "resumable", "final_report_exists": False}
        code, response = self.request("retry", run_id=self.run["run_id"], request_id="finalize")
        self.assertEqual(code, 0, response)
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.maco)) + 1:][:3], ["supervise", "resume", native_id])
        self.assertEqual(response["result"]["native_run_id"], native_id)
        historical = self.answer(question, request_id="reconnected")[1]["result"]
        self.assertEqual(historical["attempt"], 2)
        self.assertEqual(historical["unit"], result["unit"])
        self.assertEqual(len(self.host.submissions), 3)

    def test_stale_evidence_before_and_during_plan_does_not_submit(self):
        self.prepare()
        question = self.question()
        self.final["findings"][0]["paths"] = ["changed.rs"]
        self.assertEqual(self.answer(question)[1]["error"]["code"], "stale_question")
        question = self.question()
        self.on_plan = lambda: self.final.update(remaining_risk="changed authenticated report")
        self.assertEqual(self.answer(question)[1]["error"]["code"], "stale_question")
        self.assertEqual(len(self.host.submissions), 1)

    def test_head_branch_and_dirty_rechecks(self):
        self.prepare()
        question = self.question()
        self.head = "c" * 40
        self.assertEqual(self.answer(question)[1]["error"]["code"], "stale_question")
        question = self.question()
        self.branch = "refs/heads/main"
        self.assertEqual(self.answer(question)[1]["error"]["code"], "stale_question")
        question = self.question()
        self.dirty = " M src/lib.rs"
        self.assertEqual(self.answer(question)[1]["error"]["code"], "changed_repository")
        self.assertEqual(len(self.host.submissions), 1)

    def test_native_denials_and_broad_plan_are_not_overridden(self):
        self.prepare()
        question = self.question()
        self.plan["assignments"][0]["assigned_paths"] = ["outside.rs"]
        self.assertEqual(self.answer(question)[1]["error"]["code"], "planning_scope_mismatch")
        self.plan_failure = True
        self.assertEqual(self.answer(question)[1]["error"]["code"], "native_unavailable")
        self.assertEqual(len(self.host.submissions), 1)
        self.assertNotIn("answer_fingerprint", next(iter(self.db()["planning_questions"].values())))

    def test_running_unknown_executed_older_and_denied_reports_never_become_questions(self):
        self.prepare()
        original = copy.deepcopy(self.final)
        mutations = [lambda f: f["role_economics_profile"]["execution"].update(started_assignment_count=1),
                     lambda f: f.pop("role_economics_profile"),
                     lambda f: f.pop("commands_run"),
                     lambda f: f.update(gate_denials=[{"reason": "account_authority"}]),
                     lambda f: f.update(sandbox_denials=[{"reason": "containment"}]),
                     lambda f: f.update(environment_failures=[{"reason": "privilege"}]),
                     lambda f: f.update(commands_run=[{"status": "failed"}]),
                     lambda f: f.update(files_changed=["src/lib.rs"]),
                     lambda f: f["run_budget"].update(dispatch_bindings=[{"state": "admitted"}]),
                     lambda f: f["role_economics_profile"]["execution"].update(
                         assignment_selection_ledger=[{"attempt": 1, "selected_model": "executed"}]),
                     lambda f: f["findings"][0].update(message=self.message.replace(
                         "autonomously_completable=yes", "autonomously_completable=no")),
                     lambda f: f["findings"][0].update(message=self.message + "; account denial"),
                     lambda f: f["findings"][0].update(message=self.message.replace(
                         "deterministic viability dimensions:", "missing map, risk, runtime:")),
                     lambda f: f.update(runtime="fake")]
        for mutation in mutations:
            self.final.clear()
            self.final.update(copy.deepcopy(original))
            mutation(self.final)
            code, response = self.request("questions", run_id=self.run["run_id"])
            self.assertEqual(code, 0, response)
            self.assertFalse(response["result"]["available"], mutation)
        self.final.clear()
        self.final.update(original)
        # A cached stop cannot override a later verified live observation.
        data = self.db()
        data["runs"][self.run["run_id"]]["attempts"][-1]["stop_confirmed"] = True
        (self.state / "registry.json").write_text(json.dumps(data))
        self.host.units[self.run["unit"]].update(ActiveState="active", SubState="running")
        self.assertFalse(self.request("questions", run_id=self.run["run_id"])[1]["result"]["available"])
        self.host.units.clear()
        self.assertFalse(self.request("questions", run_id=self.run["run_id"])[1]["result"]["available"])
        self.assertEqual(len(self.host.submissions), 1)

    def test_structured_answer_paths_confirmation_and_program_fields(self):
        self.prepare()
        question = self.question()
        answers = [dict(self.answer_data, confirmed=False), dict(self.answer_data, confirmed=1),
                   dict(self.answer_data, paths=["../outside"]),
                   dict(self.answer_data, paths=[".git/config"]),
                   dict(self.answer_data, paths=["src/./lib.rs"]),
                   dict(self.answer_data, paths=["src/lib.rs"] * 2),
                   dict(self.answer_data, paths=["$(touch /tmp/no)"]),
                   dict(self.answer_data, command=["sh", "-c", "true"]),
                   dict(self.answer_data, verification_target="python -m unittest"),
                   dict(self.answer_data, paths=["absent.py"], verification_target="absent.py")]
        for answer in answers:
            self.assertEqual(self.answer(question, answer=answer)[0], 1, answer)
        link = self.repo / "tests/test_parser.py"
        link.unlink()
        link.symlink_to(self.repo / "src/lib.rs")
        self.assertEqual(self.answer(question)[1]["error"]["code"], "invalid_scope")
        link.unlink()
        link.write_text("existing target")
        self.answer_data["task"] = "Fix parser; $(touch /tmp/never-run) `id`"
        self.assertEqual(self.answer(question)[0], 0)
        self.assertNotIn(self.answer_data["task"], self.host.submissions[-1])
        self.assertEqual(len(self.host.submissions), 2)

    def test_legacy_cli_help_probe_and_old_run_state(self):
        self.prepare(limited="yes", verification="unknown")
        question = self.question()
        original = self.host.respond
        def old_help(argv):
            if argv == [str(self.maco), "supervise", "--help"]:
                return subprocess.CompletedProcess(argv, 0, b"Commands:\n  status  status\n")
            return original(argv)
        self.host.respond = old_help
        self.assertEqual(self.answer(question)[1]["error"]["code"], "native_unsupported")
        self.assertEqual(self.plan_calls, 0)
        self.assertEqual(self.run["native_run_id"], self.run["run_id"])
        self.assertNotIn("native_run_id", self.db()["runs"][self.run["run_id"]]["attempts"][0])
        self.assertEqual(len(self.host.submissions), 1)

    def test_native_preselection_does_not_masquerade_as_execution(self):
        self.prepare()
        self.final["role_economics_profile"]["execution"]["assignment_selection_ledger"] = [
            {"assignment_id": "plan-1", "attempt": 0, "selected_runtime": "codex",
             "selected_model": "native-preselection"}]
        self.assertEqual(self.answer(self.question())[0], 0)
        self.assertEqual(len(self.host.submissions), 2)

    def test_real_wrapped_park_omitted_charges_hierarchy_is_read_only_and_reconnects(self):
        self.prepare_native_hierarchy()
        question = self.question()
        self.assertEqual(question["observations"], [{"assignment_id": "assignment-001-planning",
                                                    "message": self.message, "paths": ["src/lib.rs"]}])
        self.assertEqual(self.question(), question)
        # An explicit native empty vector is equivalent eligibility, but still a
        # different authenticated report and therefore a different question ID.
        self.final["run_budget"]["charges"] = []
        self.assertNotEqual(self.question()["question_id"], question["question_id"])
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual(self.plan_calls, 0)

    def test_native_unselected_downstream_roles_are_not_dispatch_or_denial(self):
        self.prepare_native_hierarchy()
        ledger = self.final["role_economics_profile"]["execution"]["assignment_selection_ledger"]
        child = ledger.pop()
        for role in ("child_orchestrator", "worker", "gate_classifier", "auditor"):
            ledger.append(dict(child, role=role, selected_runtime="codex",
                               evidence_gap="no selector decision was recorded for this assignment role"))
        self.question()
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual(self.plan_calls, 0)

    def test_wrapped_park_binds_both_assignment_ids_and_legacy_format_survives(self):
        self.prepare()
        self.final["findings"][0]["message"] = self.message.replace(
            "reason: ", "reason: assignment 'plan-1' parked before path claim: ")
        self.question()
        self.final["findings"][0]["message"] = self.final["findings"][0]["message"].replace(
            "reason: assignment 'plan-1'", "reason: assignment 'different-id'")
        self.assert_ineligible()
        self.final["findings"][0]["message"] = self.message
        self.question()
        del self.final["run_budget"]["charges"]
        self.assert_ineligible()  # no global missing-vector relaxation

    def test_real_hierarchy_requires_exact_causal_topology_and_error_set(self):
        self.prepare_native_hierarchy()
        original = copy.deepcopy(self.final)
        mutations = {
            "reason ID mismatch": lambda f: f["findings"][0].update(message=self.message.replace(
                "reason: assignment 'assignment-001-planning'", "reason: assignment 'assignment-001-execution'")),
            "unrelated park": lambda f: f["findings"][0].update(message=self.message.replace(
                "assignment-001-planning", "different-id")),
            "park child instead": lambda f: f["findings"][0].update(message=self.message.replace(
                "assignment-001-planning", "assignment-001-execution")),
            "ambiguous scope": lambda f: f["findings"][0].update(message=self.message.replace(
                "limited_scope=no", "limited_scope=unknown")),
            "ambiguous verification": lambda f: f["findings"][0].update(message=self.message.replace(
                "clear_verification_path=yes", "clear_verification_path=unknown")),
            "safety": lambda f: f["findings"][0].update(message=self.message.replace(
                "autonomously_completable=yes", "autonomously_completable=no")),
            "appended denial": lambda f: f["findings"][0].update(message=self.message + "; quota denial"),
            "other error": lambda f: f["findings"].append({"severity": "error", "message": "containment denied"}),
            "duplicate scheduler error": lambda f: f["findings"].append(copy.deepcopy(f["findings"][1])),
            "different scheduler error": lambda f: f["findings"][1].update(message=SESSION.QUESTIONS.HIERARCHY_PENDING + ": quota"),
            "scheduler paths": lambda f: f["findings"][1].update(paths=["src/lib.rs"]),
            "scope mismatch": lambda f: f["findings"][0].update(paths=["other.rs"]),
            "invalid verification suffix": lambda f: f["findings"][0].update(message=self.message +
                "; no typed existing-file verification contract was generated; quota denied"),
            "no scheduler error": lambda f: f["findings"].pop(1),
            "two roots": lambda f: f["assignment_traceability"][1].pop("parent_assignment_id"),
            "wrong parent": lambda f: f["assignment_traceability"][1].update(parent_assignment_id="foreign"),
            "cycle": lambda f: f["assignment_traceability"][0].update(parent_assignment_id="assignment-001-execution"),
            "duplicate ID": lambda f: f["assignment_traceability"][1].update(assignment_id="assignment-001-planning"),
            "wrong depth": lambda f: f["assignment_traceability"][1].update(depth=2),
            "missing depth": lambda f: f["assignment_traceability"][0].pop("depth"),
            "wrong order": lambda f: f["assignment_traceability"].reverse(),
            "wrong index": lambda f: f["assignment_traceability"][1].update(flattened_index=2),
            "reported child": lambda f: f["assignment_traceability"][1].update(report_status="failed"),
            "child changes": lambda f: f["assignment_traceability"][1].update(produced_changed_paths=["src/lib.rs"]),
            "child binding": lambda f: f["assignment_traceability"][1].update(produced_diff_binding={"sha": "a" * 40}),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.final.clear()
                self.final.update(copy.deepcopy(original))
                mutation(self.final)
                self.assert_ineligible()
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual(self.plan_calls, 0)

    def test_real_hierarchy_requires_native_scheduler_and_ledger_provenance(self):
        self.prepare_native_hierarchy()
        original = copy.deepcopy(self.final)
        mutations = {
            "missing started": lambda e: e.pop("started_assignment_count"),
            "missing completed": lambda e: e.pop("completed_assignment_count"),
            "boolean started": lambda e: e.update(started_assignment_count=False),
            "started": lambda e: e.update(started_assignment_count=1),
            "completed": lambda e: e.update(completed_assignment_count=1),
            "wrong count": lambda e: e.update(assignment_count=3),
            "missing count": lambda e: e.pop("assignment_count"),
            "old schema": lambda e: e.pop("concurrency"),
            "serial schedule": lambda e: e["concurrency"].update(configured_max_concurrent_children=1),
            "unobserved scheduler": lambda e: e["concurrency"].update(policy_input_observation="not_process_observable"),
            "achieved dispatch": lambda e: e["concurrency"].update(achieved_max_concurrent_children=1),
            "missing achieved": lambda e: e["concurrency"].pop("achieved_max_concurrent_children"),
            "budget halt": lambda e: e.update(budget_degradations=[{"action": "halt"}]),
            "effort binding": lambda e: e.update(assignment_effort_bindings=[{"role": "worker"}]),
            "selector decision": lambda e: e.update(selection_decisions=[{"provenance": {"status": "fail_closed"}}]),
            "missing ledger": lambda e: e.pop("assignment_selection_ledger"),
            "empty ledger": lambda e: e.update(assignment_selection_ledger=[]),
            "foreign assignment": lambda e: e["assignment_selection_ledger"][1].update(assignment_id="foreign"),
            "missing downstream": lambda e: e["assignment_selection_ledger"].pop(),
            "duplicate parked entry": lambda e: e["assignment_selection_ledger"].append(copy.deepcopy(e["assignment_selection_ledger"][1])),
            "attempt": lambda e: e["assignment_selection_ledger"][1].update(attempt=1),
            "missing attempt": lambda e: e["assignment_selection_ledger"][1].pop("attempt"),
            "unknown gap": lambda e: e["assignment_selection_ledger"][1].update(evidence_gap="unknown"),
            "quota gap": lambda e: e["assignment_selection_ledger"][1].update(evidence_gap="quota exhausted"),
            "selected model": lambda e: e["assignment_selection_ledger"][1].update(selected_model="model"),
            "missing model fact": lambda e: e["assignment_selection_ledger"][1].pop("selected_model"),
            "missing runtime fact": lambda e: e["assignment_selection_ledger"][1].pop("selected_runtime"),
            "selected runtime": lambda e: e["assignment_selection_ledger"][1].update(selected_runtime="codex"),
            "override": lambda e: e["assignment_selection_ledger"][1].update(selection_source="operator_override"),
            "quota evidence": lambda e: e["assignment_selection_ledger"][1].update(quota_evidence={"exhausted": True}),
            "candidate denial": lambda e: e["assignment_selection_ledger"][1].update(rejected_candidates=[{"reasons": ["containment"]}]),
            "missing usage": lambda e: e.pop("usage"),
            "missing usage counts": lambda e: e["usage"].pop("total_usage"),
            "nonzero usage": lambda e: e["usage"].update(total_usage={"input_tokens": 1, "output_tokens": 0, "total_tokens": 1}),
        }
        for label, mutation in mutations.items():
            with self.subTest(label=label):
                self.final.clear()
                self.final.update(copy.deepcopy(original))
                mutation(self.final["role_economics_profile"]["execution"])
                self.assert_ineligible()
        self.assertEqual(len(self.host.submissions), 1)

    def test_real_hierarchy_never_masks_missing_required_arrays_or_protection_denials(self):
        self.prepare_native_hierarchy()
        original = copy.deepcopy(self.final)
        mutations = [lambda f, key=key: f.pop(key) for key in (
            "commands_run", "orchestrator_reports", "claim_tokens", "files_changed", "released_claims",
            "semantic_intent_tokens", "released_semantic_intents", "environment_failures",
            "release_errors", "semantic_release_errors")]
        mutations += [lambda f, key=key: f.update({key: [{"reason": "denied"}]}) for key in (
            "gate_denials", "sandbox_denials", "environment_failures", "gate_correction_outcomes",
            "generated_follow_up_tasks", "breaker_trip", "evidence_only_reaudit")]
        mutations += [lambda f, key=key, value=value: f["run_budget"].update({key: value}) for key, value in (
            ("charges", None), ("charges", [{"tokens": 1}]), ("active_reservations", 1),
            ("dispatch_bindings", [{"state": "admitted"}]), ("roles", [{"role": "worker"}]),
            ("action", "owner_escalation"), ("new_dispatch_allowed", False),
            ("reasons", ["hard_token_ceiling_reached"]), ("reasons", ["missing_pricing"]))]
        mutations += [lambda f, key=key: f["run_budget"][key].update(tokens=1)
                      for key in ("consumed", "reserved", "committed")]
        mutations += [lambda f: f["supervisor_own_usage"]["usage"].update(input_tokens=1),
                      lambda f: f.update(total_usage={"input_tokens": 0, "output_tokens": 1, "total_tokens": 1}),
                      lambda f: f.update(total_cost_usd=0.01),
                      lambda f: f.update(review_lens_total_usage={"input_tokens": 1, "output_tokens": 0, "total_tokens": 1}),
                      lambda f: f.update(role_usage={"worker": {"usage": {"total_tokens": 1}}})]
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                self.final.clear()
                self.final.update(copy.deepcopy(original))
                mutation(self.final)
                self.assert_ineligible()
        self.assertEqual(len(self.host.submissions), 1)


@unittest.skipUnless(os.environ.get("WORKBENCH_QUESTIONS_LIVE_CONFIG"),
                     "set WORKBENCH_QUESTIONS_LIVE_CONFIG for read-only existing native run checks")
class LiveQuestionsTests(unittest.TestCase):
    def test_existing_native_preclaim_question_and_real_plan_shape(self):
        """Opt-in legitimate operator host; no start/answer/agent launch here.

        Config JSON has argv (service configuration), run_id, and optionally
        goal_file for a read-only native plan check. State must already exist.
        """
        config = json.loads(Path(os.environ["WORKBENCH_QUESTIONS_LIVE_CONFIG"]).read_text())
        argv, run_id = config["argv"], config["run_id"]
        service = SESSION.Service(SESSION.parser().parse_args(argv))
        try:
            existing = service.store.read("registry.json")
            self.assertIn(run_id, existing["runs"])
            result = service.dispatch({"version": 1, "command": "questions", "run_id": run_id})
            self.assertTrue(result["available"], result)
            question = result["questions"][0]
            self.assertEqual(question["kind"], "planning_clarification")
            again = service.dispatch({"version": 1, "command": "questions", "run_id": run_id})
            self.assertEqual(again, result)
            self.assertEqual(len(existing["runs"][run_id]["attempts"]),
                             len(service.db["runs"][run_id]["attempts"]))
            if config.get("goal_file"):
                helper = SESSION.QUESTIONS.Questions(service, SESSION.ACTIONS)
                helper.support()
                _, plan = helper.native(["supervise", "plan", "--from-goal", config["goal_file"]])
                helper.validate_plan(plan, helper.validate_answer(config["answer"]))
        finally:
            service.store.close()


@unittest.skipUnless(os.environ.get("WORKBENCH_TEST_MACO"), "set WORKBENCH_TEST_MACO for native CLI shape checks")
class NativeCommandShapeTests(unittest.TestCase):
    def test_real_native_service_and_planning_command_contract(self):
        maco = os.environ["WORKBENCH_TEST_MACO"]
        def help_text(*args):
            result = subprocess.run([maco, *args, "--help"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
            self.assertEqual(result.returncode, 0)
            return result.stdout.decode()
        self.assertIn("supervise", help_text())
        supervise = help_text("supervise")
        for word in ("  status ", "  run ", "  plan "):
            self.assertIn(word, supervise)
        run = help_text("supervise", "run")
        for flag in ("SUPERVISOR_PLAN", "--repo", "--run-id", "--machine-global-config",
                     "--machine-global-runtime-root-id", "--json"):
            self.assertIn(flag, run)
        plan = help_text("supervise", "plan")
        for flag in ("--from-goal", "--repo", "--json"):
            self.assertIn(flag, plan)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class BoundedCodeQuestionTests(unittest.TestCase):
    setUp = session_tests.ServiceTests.setUp
    request = session_tests.ServiceTests.request
    start = session_tests.ServiceTests.start
    db = session_tests.ServiceTests.db
    await_phase = session_tests.ServiceTests.await_phase
    verified_plan = QuestionTests.verified_plan
    question = QuestionTests.question

    def prepare_code(self):
        self.policy = self.base / "validation-policy.json"
        self.command = "/usr/bin/python3 -I -B tests/test_parser.py"
        self.policy.write_text(json.dumps({"version": 1, "commands": [self.command]}))
        self.policy.chmod(0o600)
        self.argv += ["--validation-policy", str(self.policy)]
        QuestionTests.prepare(self, limited="yes", verification="unknown")
        self.bounded_code = self.bounded_support = True
        self.answer_data["check"] = {"kind": "operator_policy_command",
            "command_sha256": hashlib.sha256(self.command.encode()).hexdigest()}
        worker = {"id": "bounded-code-change", "phase": "execution", "role": "worker",
                  "role_category": "non_delegating_terminal_worker", "assigned_paths": self.answer_data["paths"],
                  "task": self.answer_data["task"], "worker_assignments": []}
        binding = {**{k: worker[k] for k in ("id", "phase", "role", "role_category")},
                   "task_sha256": hashlib.sha256(worker["task"].encode()).hexdigest()}
        self.contract = {"paths": self.answer_data["paths"], "verification_target": self.answer_data["verification_target"],
                         "base_head": self.head, "base_tree": self.head, "validation_policy": str(self.policy),
                         "policy_sha256": hashlib.sha256(self.policy.read_bytes()).hexdigest(),
                         "command_sha256": self.answer_data["check"]["command_sha256"],
                         "argv": [str(Path("/usr/bin/python3").resolve()), "-I", "-B", "tests/test_parser.py"],
                         "executable_sha256": "a" * 64, "execution_assignment": binding, "planning_assignment": None}
        worker["notes"] = "maco-preclaim-v1:" + json.dumps({"verification_contract": {
            "kind": "bounded_code_change", "contract": self.contract}})
        self.plan = {"version": 1, "assignments": [worker], "review_lenses": [{"id": "parent-acceptance"}],
                     "bounded_code_change": self.contract}
        return self.question()

    def submit_answer(self, question, **extra):
        return self.request("answer", run_id=self.run["run_id"], question_id=question["question_id"],
                            request_id="bounded-answer", answer=self.answer_data, **extra)

    def test_bounded_code_answer_dispatches_exact_typed_plan_and_duplicate_does_not_dispatch(self):
        question = self.prepare_code()
        code, response = self.submit_answer(question)
        self.assertEqual(code, 0, response)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(self.planner_goal_bytes, [self.answer_data["task"].encode()])
        submissions = len(self.host.submissions)
        code, duplicate = self.submit_answer(question)
        self.assertEqual(code, 0, duplicate)
        self.assertEqual(len(self.host.submissions), submissions)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(duplicate["result"]["attempt"], response["result"]["attempt"])

    def test_bounded_scoped_issue_start_uses_exact_task_and_frozen_snapshot(self):
        from scripts.tests.test_workbench_issues import document
        self.prepare_code()
        self.bounded_scoped_start = True
        snapshot = SESSION.ISSUES.snapshot(json.dumps(document()).encode(), "example/project", 43)
        before = self.plan_calls
        with patch.object(SESSION.ISSUES, "lookup", return_value=snapshot) as lookup:
            code, response = self.request("start", request_id="bounded-scoped-start",
                issue={"owner": "Example", "repo": "Project", "number": 43}, scope=self.answer_data)
        self.assertEqual(code, 0, response)
        lookup.assert_called_once_with("example/project", 43)
        self.assertEqual(self.plan_calls, before + 1)
        run = self.db()["runs"][response["result"]["run_id"]]
        self.assertEqual(run["issue_snapshot"], snapshot)
        self.assertEqual(run["scope"], self.answer_data)
        self.assertEqual(self.planner_goal_bytes, [self.answer_data["task"].encode()])
        submitted = self.host.submissions[-1]
        self.assertNotIn("--from-goal", submitted)
        self.assertNotIn("--runtime", submitted)

    def test_bounded_code_missing_support_refuses_before_planning(self):
        question = self.prepare_code()
        self.bounded_support = False
        code, response = self.submit_answer(question)
        self.assertNotEqual(code, 0)
        self.assertEqual(response["error"]["code"], "native_unsupported")
        self.assertEqual(self.plan_calls, 0)
        self.assertEqual(len(self.host.submissions), 1)

    def test_bounded_code_mismatched_command_role_base_paths_and_missing_contract_deny(self):
        self.prepare_code()
        service = object.__new__(SESSION.Questions)
        service.require = SESSION.require
        service.s = type("Fixture", (), {"args": type("Args", (), {"validation_policy": str(self.policy)})(),
            "binding": {"validation_policy": {"sha256": self.contract["policy_sha256"]}},
            "validation_commands": [self.command]})()
        service.snapshot = lambda: {"head": self.head, "branch": self.branch}
        service.git = lambda *args: self.head
        service.validate_code_plan(self.plan, self.answer_data)
        for mutation in ("command", "argv", "role", "base", "tree", "paths", "target", "missing", "marker", "phase"):
            plan = copy.deepcopy(self.plan)
            worker = plan["assignments"][0]
            contract = json.loads(worker["notes"].split(":", 1)[1])["verification_contract"]["contract"]
            if mutation == "command": contract["command_sha256"] = "f" * 64
            elif mutation == "argv": contract["argv"] = ["/bin/true"]
            elif mutation == "role": worker["role"] = "researcher"
            elif mutation == "base": contract["base_head"] = "f" * 40
            elif mutation == "tree": contract["base_tree"] = "f" * 40
            elif mutation == "paths": worker["assigned_paths"] = ["src/lib.rs"]
            elif mutation == "target": contract["verification_target"] = "src/lib.rs"
            elif mutation == "phase": worker["phase"] = "foreign"
            if mutation == "missing": worker["notes"] = None
            else: worker["notes"] = "maco-preclaim-v1:" + json.dumps({"verification_contract": {"kind": "bounded_code_change", "contract": contract}})
            if mutation == "marker": plan.pop("bounded_code_change")
            with self.subTest(mutation=mutation), self.assertRaises(SESSION.Refusal):
                service.validate_code_plan(plan, self.answer_data)


if __name__ == "__main__":
    unittest.main()
