"""Native wire and owner-state fixtures; no models, services or network writes."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.tests import test_workbench_session as sessions
from scripts.tests import test_workbench_actions as action_tests
from scripts.tests import test_workbench_questions as question_tests
from scripts.tests.test_workbench_issues import document

S = sessions.SESSION


def evidence():
    # OperatorEvidence's real serde wire shape (src/supervise/operator_evidence.rs).
    return {"version": 1, "progress": {"source": "authenticated_checkpoint", "assignments": [
        {"assignment_id": "worker-1", "checkpoint_state": "uncertain", "report_status": None}]},
        "independent_review": [], "truncated": False}


def denial(run_id, cause="integrity_failure"):
    return {"version": 1, "denial_id": "a" * 64, "correction_correlation_id": run_id,
            "reason": {"family": "resume_checkpoint", "denial": cause},
            "context": {"owner": run_id, "source": "authenticated_checkpoint", "paths": []},
            "retryability": "not_retryable", "route": "planner_parent",
            "next_safe_operation": "inspect_authenticated_checkpoint"}


class WeeklyQuotaEvidenceTests(unittest.TestCase):
    def test_bounded_native_warning_is_projected_without_raw_report_fields(self):
        message = (
            "Weekly account allowance exhausted for runtime codex, role worker. "
            "Reset: unknown. Withheld the launch on that allowance."
        )
        source = dict(evidence(), weekly_quota_warnings=[message, message], logs=["PRIVATE"])
        self.assertEqual(S.operator_evidence(source), dict(evidence(), weekly_quota_warnings=[message]))
        with self.assertRaises(S.Refusal):
            S.operator_evidence(dict(source, weekly_quota_warnings=[message + "\nPRIVATE"]))


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class OperatorTests(unittest.TestCase):
    setUp = sessions.ServiceTests.setUp
    request = sessions.ServiceTests.request
    start = sessions.ServiceTests.start
    db = sessions.ServiceTests.db
    prepare = action_tests.ActionTests.prepare
    calls = action_tests.ActionTests.calls

    def live(self):
        self.prepare()
        self.host.statuses[self.run["run_id"]] = {"lifecycle": "active", "final_report_exists": False,
                                                 "operator_evidence": evidence()}
        return self.status()

    def status(self):
        code, response = self.request("status", run_id=self.run["run_id"])
        self.assertEqual(code, 0, response)
        return response["result"]

    def correct(self, target, **changes):
        fields = dict(run_id=self.run["run_id"], assignment_id="worker-1", request_id="correct", text="Fix scope",
                      target=target)
        fields.update(changes)
        return self.request("correction", **fields)

    def test_terminal_without_final_retains_native_refusal_progress_and_no_review(self):
        self.prepare()
        native = self.host.statuses[self.run["run_id"]] = {
            "lifecycle": "interrupted", "final_report_exists": False,
            "resume_gate_denial": denial(self.run["run_id"]), "operator_evidence": evidence(),
            "goal": "SECRET", "logs": ["SECRET"], "credentials": "SECRET"}
        self.host.units[self.run["unit"]].update(ActiveState="failed", SubState="failed")
        result = self.status()
        self.assertTrue(result["terminal"])
        self.assertEqual(result["mars"]["resume_gate_denial"]["reason"], native["resume_gate_denial"]["reason"])
        self.assertEqual(result["mars"]["supported_next_action"], "inspect_authenticated_checkpoint")
        self.assertEqual(result["mars"]["operator_evidence"], evidence())
        self.assertFalse(result["correction"]["available"])
        self.assertEqual(result["correction"]["assignments"], [])
        self.assertIsNone(result["mars"]["source_report_success"])
        before = len(self.host.submissions)
        self.assertEqual(self.request("retry", run_id=self.run["run_id"], request_id="retry")[0], 1)
        self.assertEqual(len(self.host.submissions), before)
        self.host.units[self.run["unit"]].update(ActiveState="active", SubState="exited",
                                                Result="success", ExecMainStatus="0")
        exited = self.status()
        self.assertEqual(exited["state"], "exited")
        self.assertIsNone(exited["mars"]["source_report_success"])
        self.assertEqual(exited["mars"]["operator_evidence"]["independent_review"], [])
        self.assertFalse(exited["correction"]["available"])

    def test_active_targets_are_bounded_current_and_never_echo_argv_or_process_identity(self):
        self.live()
        self.agents.extend([
            dict(self.agents[0], run_id="foreign", task_id="foreign"),
            dict(self.agents[0], task_id="stale", identity="stale"),
            dict(self.agents[0], task_id="unsupported", role="auditor"),
            dict(self.agents[0], task_id="unverified", process_start_time=None)])
        result = self.status()
        rows = {r["assignment_id"]: r for r in result["correction"]["assignments"]}
        self.assertNotIn("foreign", rows)
        self.assertTrue(rows["worker-1"]["eligible"])
        for assignment in ("stale", "unsupported", "unverified"):
            self.assertFalse(rows[assignment]["eligible"])
        self.assertNotIn("argv", json.dumps(result))
        self.assertNotIn("process_start_time", json.dumps(result))
        self.assertEqual(result["correction_target"]["attempt"], 1)
        self.assertEqual(result["correction_target"]["snapshot_generation"], result["snapshot_generation"])
        self.assertNotEqual(result["snapshot_generation"], self.status()["snapshot_generation"])

    def test_live_long_auditor_id_preserves_worker_status_and_correction(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        assignment = "w" * 107
        auditor_id = assignment + "-review-auditor-lens-0"
        self.assertEqual(len(auditor_id), 129)
        # A real mixed-role registry row, with Auditor authority rather than
        # Worker authority copied onto an Auditor role.
        auditor = {"run_id": self.run["run_id"], "task_id": auditor_id, "role": "auditor",
                   "launch_authority": {"category": "read_only_review_auditor", "probe_only": False},
                   "argv": ["/opt/bin/codex", "exec", "--model", "gpt-6.1-sol",
                            "-c", 'model_reasoning_effort="xhigh"', "--sandbox", "read-only"],
                   "repo": str(self.repo), "pid": 2345, "process_start_time": "6789",
                   "launch_timestamp_ms": 2000}
        self.agents.insert(0, auditor)
        self.agents.append(dict(worker, task_id="w" * 128, pid=3456))
        value = evidence()
        value["progress"]["assignments"].append({
            "assignment_id": assignment, "checkpoint_state": "pending", "report_status": None})
        self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
        result = self.status()
        self.assertEqual(result["state"], "running")
        self.assertTrue(result["mars"]["available"])
        self.assertEqual(result["mars"]["lifecycle"], "active")
        self.assertEqual(result["mars"]["operator_evidence"], value)
        self.assertTrue(result["correction"]["available"])
        rows = {row["assignment_id"]: row for row in result["correction"]["assignments"]}
        self.assertEqual(set(rows), {"worker-1", "w" * 128})
        self.assertTrue(all(row["eligible"] for row in rows.values()))
        target = result["correction_target"]
        self.assertEqual(self.correct(target, assignment_id=auditor_id, request_id="auditor")[1]["error"]["code"],
                         "invalid_assignment")
        self.assertFalse(self.calls("steer", "submit"))
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["assignment_id"], "worker-1")
        self.assertEqual(reply["result"]["outcome"], "delivered")
        calls = self.calls("steer", "submit")
        self.assertEqual(len(calls), 1)
        native = json.loads(Path(calls[0][3]).read_text())
        self.assertEqual(native["action"]["expected_process"], {
            key: worker[key] for key in ("pid", "process_start_time", "launch_timestamp_ms")})

    def test_native_role_id_boundaries_preserve_distinct_addressable_workers(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        # AgentRole wire names plus the native lifecycle coordinator aliases.
        roles = {
            "worker": "non_delegating_terminal_worker",
            "supervisor": "delegating_coordinator", "child_orchestrator": "delegating_coordinator",
            "orchestrator": "delegating_coordinator", "root": "delegating_coordinator",
            "supervise": "delegating_coordinator", "autopilot": "delegating_coordinator",
            "researcher": "read_only_researcher", "gate_classifier": "read_only_review_auditor",
            "auditor": "read_only_review_auditor"}
        # All long IDs share the exact prefix of a distinct addressable Worker.
        # Truncation would make that Worker's identity ambiguous.
        prefix = "w" * 128
        self.agents = [dict(worker, task_id=prefix, pid=2345)]
        expected = {"worker-1": True, prefix: True}
        long_ids, oversized = [], []
        for index, (role, category) in enumerate(roles.items()):
            row = dict(worker, role=role, launch_authority={"category": category, "probe_only": False})
            if role != "worker":
                row["argv"] = ["/opt/bin/codex", "exec", "--model", "gpt-6.1-sol", "--sandbox", "read-only"]
            bounded_id = role + "w" * (128 - len(role))
            expected[bounded_id] = role == "worker"
            for size, assignment in ((128, bounded_id), (129, prefix + str(index)),
                                     (512, prefix + str(index) + "x" * 383)):
                self.assertEqual(len(assignment.encode()), size)
                self.agents.append(dict(row, task_id=assignment, pid=3000 + len(self.agents)))
                if size > 128:
                    long_ids.append((role, assignment))
            oversized.append(dict(row, task_id=prefix + str(index) + "x" * 384, pid=4000 + index))
        self.agents.append(worker)
        result = self.status()
        self.assertEqual(result["state"], "running")
        self.assertTrue(result["mars"]["available"])
        self.assertEqual(result["mars"]["lifecycle"], "active")
        self.assertEqual(result["mars"]["operator_evidence"], evidence())
        self.assertNotIn("persistence", result)
        self.assertTrue(result["correction"]["available"])
        self.assertEqual({r["assignment_id"]: r["eligible"] for r in result["correction"]["assignments"]}, expected)
        target = result["correction_target"]
        for role, assignment in long_ids:
            with self.subTest(role=role, size=len(assignment)):
                code, reply = self.correct(target, assignment_id=assignment)
                self.assertEqual(code, 1, reply)
                self.assertEqual(reply["error"]["code"], "invalid_assignment")
        self.assertFalse(self.calls("steer", "submit"))
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["outcome"], "delivered")
        calls = self.calls("steer", "submit")
        self.assertEqual(len(calls), 1)
        native = json.loads(Path(calls[0][3]).read_text())
        self.assertEqual(native["assignment_id"], "worker-1")
        self.assertEqual(native["action"]["expected_process"], {
            key: worker[key] for key in ("pid", "process_start_time", "launch_timestamp_ms")})
        for row in oversized:
            with self.subTest(role=row["role"], size=513):
                self.assertEqual(len(row["task_id"].encode()), 513)
                self.agents.insert(0, row)
                result = self.status()
                self.assertTrue(result["mars"]["available"])
                self.assertFalse(result["correction"]["available"])
                self.assertEqual(result["correction"]["assignments"], [])
                target = result["correction_target"]
                self.assertEqual(self.correct(target, request_id="oversized-" + row["role"])[1]["error"]["code"],
                                 "steering_unavailable")
                self.assertEqual(self.correct(target, assignment_id=row["task_id"])[1]["error"]["code"],
                                 "invalid_assignment")
                self.agents.pop(0)
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_corrupt_and_mixed_authority_rows_remain_ineligible_individually(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        invalid = [dict(worker, launch_authority=authority) for authority in (
            None, [], "worker", {}, {"category": "read_only_review_auditor", "probe_only": False},
            {"category": "non_delegating_terminal_worker", "probe_only": True})]
        invalid.append(dict(worker, role="auditor"))
        invalid.append(dict(worker, argv=["/opt/bin/grok", "--version"]))
        self.agents.extend(dict(row, task_id="unsupported-" + str(i), pid=2000+i)
                           for i, row in enumerate(invalid))
        result = self.status()
        self.assertTrue(result["correction"]["available"])
        rows = {row["assignment_id"]: row for row in result["correction"]["assignments"]}
        self.assertTrue(rows["worker-1"]["eligible"])
        for i in range(len(invalid)):
            with self.subTest(row=i):
                assignment = "unsupported-" + str(i)
                self.assertFalse(rows[assignment]["eligible"])
                self.assertEqual(rows[assignment]["reason"], "unsupported_runtime_or_role")
                code, reply = self.correct(result["correction_target"], assignment_id=assignment,
                                           request_id="unsupported-" + str(i))
                self.assertEqual(code, 1, reply)
                self.assertEqual(reply["error"]["code"], "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_native_identifier_grammar_projects_addressable_subset_for_every_role(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        roles = {
            "worker": "non_delegating_terminal_worker",
            "supervisor": "delegating_coordinator", "child_orchestrator": "delegating_coordinator",
            "orchestrator": "delegating_coordinator", "root": "delegating_coordinator",
            "supervise": "delegating_coordinator", "autopilot": "delegating_coordinator",
            "researcher": "read_only_researcher", "gate_classifier": "read_only_review_auditor",
            "auditor": "read_only_review_auditor"}
        cases = (
            ("a", True), ("0", True), ("Z", True),
            ("a.b", True), ("a_b", True), ("a-b", True),
            ("a.", True), ("a_", True), ("a-", True),
            ("a" + "_.-" * 42 + ".", True),
            ("_research", False), (".research", False), ("-research", False),
            ("_", False), ("-", False), ("...", False),
            ("_" + "w" * 127, False), ("w" * 129, False),
            ("_" + "w" * 128, False), ("w" * 512, False), ("-" + "w" * 511, False))
        neighbors = [worker, dict(worker, task_id="research", pid=2345),
                     dict(worker, task_id="w" * 128, pid=3456)]
        service = S.Service(S.parser().parse_args(self.argv))
        self.addCleanup(service.store.close)
        run = self.db()["runs"][self.run["run_id"]]
        for role, category in roles.items():
            with self.subTest(role=role):
                row = dict(worker, role=role, launch_authority={"category": category, "probe_only": False})
                if role != "worker":
                    row["argv"] = ["/opt/bin/codex", "exec", "--model", "gpt-6.1-sol", "--sandbox", "read-only"]
                # Put nonaddressable rows first and keep exact valid neighbors:
                # neither prefix stripping nor truncation may alias their IDs.
                self.agents = [dict(row, task_id=assignment, pid=4000 + i)
                               for i, (assignment, _) in enumerate(reversed(cases))] + neighbors
                value = evidence()
                value["progress"]["assignments"] = [
                    {"assignment_id": agent["task_id"], "checkpoint_state": "pending", "report_status": None}
                    for agent in self.agents]
                self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
                mars = service.mars_status(self.run["run_id"])
                self.assertTrue(mars["available"])
                self.assertEqual(mars["operator_evidence"], value)
                correction = service.correction_targets(run, {"state": "running"}, mars)
                self.assertTrue(correction["available"])
                expected = {agent["task_id"]: True for agent in neighbors}
                expected.update({assignment: role == "worker" for assignment, addressable in cases if addressable})
                self.assertEqual({r["assignment_id"]: r["eligible"]
                                  for r in correction["assignments"]}, expected)
                for assignment, addressable in cases:
                    if not addressable:
                        with self.subTest(assignment=assignment):
                            with self.assertRaises(S.Refusal) as refused:
                                S.identifier(assignment)
                            self.assertEqual(refused.exception.code, "invalid_assignment")
        self.assertFalse(self.calls("steer", "submit"))
        # Exercise the durable request path with these neighbors still present.
        code, reply = self.correct(self.status()["correction_target"])
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["outcome"], "delivered")
        self.assertEqual(len(self.calls("steer", "submit")), 1)
        native = json.loads(Path(self.calls("steer", "submit")[0][3]).read_text())
        self.assertEqual(native["assignment_id"], "worker-1")
        self.assertEqual(native["action"]["expected_process"], {
            key: worker[key] for key in ("pid", "process_start_time", "launch_timestamp_ms")})

    def test_ineligible_duplicate_still_makes_worker_identity_ambiguous(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        for changes in ({"role": "auditor"}, {"launch_authority": None}, {"argv": []},
                        {"identity": "stale"}, {"process_start_time": None}):
            with self.subTest(changes=changes):
                self.agents = [dict(worker, task_id="_research", pid=2345),
                               dict(worker, task_id="w" * 129, pid=3456),
                               worker, dict(worker, **changes)]
                result = self.status()
                self.assertEqual(result["correction"]["assignments"], [{
                    "assignment_id": "worker-1", "eligible": False,
                    "reason": "unverified_or_ambiguous_identity", "identity_sha256": None}])
                self.assertEqual(self.correct(result["correction_target"])[1]["error"]["code"],
                                 "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_invalid_worker_identity_still_fails_closed(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        for changes in ({"task_id": None}, {"task_id": "w" * 513}, {"task_id": "a/b"},
                        {"task_id": None, "role": None}):
            with self.subTest(changes=changes):
                self.agents = [worker, dict(worker, **changes, pid=2345)]
                result = self.status()
                self.assertFalse(result["correction"]["available"])
                self.assertEqual(result["correction"]["assignments"], [])
                self.assertEqual(self.correct(result["correction_target"])[1]["error"]["code"],
                                 "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_nonaddressable_progress_requires_valid_native_rows_and_unique_ids(self):
        for source, checkpoint, report in (("authenticated_checkpoint", "pending", None),
                                           ("authenticated_final_report", None, "succeeded")):
            for assignment in ("_research", ".research", "-research", "w" * 129, "w" * 512):
                row = {"assignment_id": assignment, "checkpoint_state": checkpoint, "report_status": report}
                neighbor = dict(row, assignment_id="worker-1")
                value = evidence()
                value["progress"] = {"source": source, "assignments": [row, neighbor]}
                with self.subTest(source=source, assignment=assignment):
                    self.assertEqual(S.operator_evidence(value), value)
                malformed = (
                    [dict(row, checkpoint_state="unknown"), neighbor],
                    [neighbor, dict(row, report_status="unknown")],
                    [dict(row, checkpoint_state=None, report_status="succeeded"), neighbor]
                    if checkpoint is not None else [dict(row, checkpoint_state="pending"), neighbor],
                    [row, neighbor, copy.deepcopy(row)])
                for index, rows in enumerate(malformed):
                    with self.subTest(source=source, assignment=assignment, malformed=index):
                        value["progress"]["assignments"] = rows
                        with self.assertRaises(S.Refusal) as refused:
                            S.operator_evidence(value)
                        self.assertEqual(refused.exception.code, "invalid_status")

    def test_malformed_ids_and_registry_structure_still_refuse_with_long_rows(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        long_worker = dict(worker, task_id="w" * 512, pid=2345)
        malformed = (None, 123, [], {}, "", ".", "..", "a/b", "a b", "雪", ":research", "research:",
                     "_research\n", "_research\0", "w" * 128 + "/",
                     "w" * 128 + "\n", "w" * 128 + "\0")
        roles = ("worker", "auditor", "supervisor", "child_orchestrator", "researcher", "gate_classifier")
        for index, assignment in enumerate(malformed):
            role = roles[index % len(roles)]
            with self.subTest(role=role, assignment=assignment):
                self.agents = [long_worker, worker, dict(worker, role=role, task_id=assignment, pid=3456)]
                result = self.status()
                self.assertTrue(result["mars"]["available"])
                self.assertFalse(result["correction"]["available"])
                self.assertEqual(result["correction"]["assignments"], [])
                target = result["correction_target"]
                self.assertEqual(self.correct(target)[1]["error"]["code"], "steering_unavailable")
                self.assertEqual(self.correct(target, assignment_id=assignment)[1]["error"]["code"],
                                 "invalid_assignment")
        for agents in (None, {}, [long_worker, worker, None], [None, worker, long_worker],
                       [long_worker, worker, []], [worker] * 64 + [long_worker],
                       *([worker, dict(long_worker, task_id=assignment, role=role)]
                         for assignment in ("worker-2", "_research", "w" * 512)
                         for role in (None, "", [], {}))):
            with self.subTest(agents=agents):
                self.agents = agents
                result = self.status()
                self.assertFalse(result["correction"]["available"])
                self.assertEqual(result["correction"]["assignments"], [])
                self.assertEqual(self.correct(result["correction_target"])[1]["error"]["code"],
                                 "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_long_rows_do_not_bypass_reused_process_or_forged_native_evidence(self):
        self.live()
        worker = copy.deepcopy(self.agents[0])
        # Native registry inspection labels both gone and reused PIDs stale.
        self.agents = [dict(worker, task_id="w" * 129, pid=2345),
                       dict(worker, identity="stale"), dict(worker, task_id="w" * 512, pid=3456)]
        result = self.status()
        self.assertEqual(result["correction"]["assignments"], [{
            "assignment_id": "worker-1", "eligible": False,
            "reason": "unverified_or_ambiguous_identity", "identity_sha256": None}])
        self.assertEqual(self.correct(result["correction_target"])[1]["error"]["code"], "steering_unavailable")
        self.agents[1] = worker
        invalid_progress = evidence()
        invalid_progress["progress"]["assignments"] = [None]
        for changes in ({"final_report": {"run_id": "wb-" + "f" * 32}, "final_report_exists": True},
                        {"resume_gate_denial": denial("wb-" + "f" * 32)},
                        {"operator_evidence": invalid_progress}):
            with self.subTest(changes=changes):
                self.host.statuses[self.run["run_id"]] = {
                    "lifecycle": "active", "final_report_exists": False, **changes}
                result = self.status()
                self.assertFalse(result["mars"]["available"])
                self.assertFalse(result["correction"]["available"])
                self.assertEqual(result["correction"]["assignments"], [])
                self.assertEqual(self.correct(result["correction_target"])[1]["error"]["code"],
                                 "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_missing_and_changed_bindings_refuse_before_dispatch(self):
        initial = self.live()["correction_target"]
        self.assertEqual(self.correct(None)[1]["error"]["code"], "stale_correction_target")
        for field, value in (("run_id", "wb-" + "f" * 32), ("native_run_id", "wb-" + "f" * 32),
                             ("attempt", 2), ("issue_sha256", "c" * 64), ("snapshot_generation", "sg-" + "d" * 64)):
            with self.subTest(field=field):
                self.assertEqual(self.correct(dict(initial, **{field: value}))[0], 1)
        self.agents[0]["process_start_time"] = "replacement"
        self.assertEqual(self.correct(initial)[1]["error"]["code"], "stale_correction_target")
        self.assertFalse(self.calls("steer", "submit"))

    def test_older_snapshot_is_stale_even_when_native_facts_are_unchanged(self):
        initial = self.live()["correction_target"]
        refreshed = self.status()["correction_target"]
        self.assertNotEqual(initial["snapshot_generation"], refreshed["snapshot_generation"])
        self.assertEqual(self.correct(initial)[1]["error"]["code"], "stale_correction_target")
        self.assertFalse(self.calls("steer", "submit"))
        self.assertEqual(self.correct(refreshed)[0], 0)

    def test_eligible_delivery_requires_authoritative_ack_and_replay_never_redispatches(self):
        target = self.live()["correction_target"]
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["outcome"], "delivered")
        self.assertEqual(reply["result"]["assignment_id"], "worker-1")
        self.assertFalse(reply["result"]["steered"])
        # A foreign action/actor is not the receipt for this correction.
        self.evidence.append(dict(self.evidence[-1], actor_id="foreign", event="ack", outcome="acknowledged", steered=True))
        self.assertFalse(self.correct(target)[1]["result"]["steered"])
        self.evidence.append(dict(self.evidence[0], event="ack", outcome="acknowledged", steered=True))
        self.assertTrue(self.correct(target)[1]["result"]["steered"])
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_native_request_keeps_generation_after_recheck_and_reservation(self):
        target = self.live()["correction_target"]
        generation = {key: self.agents[0][key] for key in (
            "pid", "process_start_time", "launch_timestamp_ms")}
        original = self.host.respond

        def respond(argv):
            if argv[0] == str(self.mars) and argv[1:3] == ["steer", "submit"]:
                # This interval was previously uncovered: Workbench has already
                # rechecked and durably reserved, but native dispatch is pending.
                self.assertTrue(any(row["state"] == "dispatch_uncertain" for row in self.db()["actions"].values()))
                self.agents[0]["process_start_time"] = "replacement-after-reservation"
                native = json.loads(Path(argv[3]).read_text())
                self.assertIn("--require-process-generation", argv)
                self.assertEqual(native["action"]["expected_process"], generation)
                result = original(argv)
                # Model the native generation guard, never a provider receipt.
                self.evidence.append(dict(self.evidence[-1], event="refuse", outcome="refused", steered=False))
                result.returncode = 1
                return result
            return original(argv)

        self.host.respond = respond
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["outcome"], "refused")
        self.assertFalse(reply["result"]["steered"])
        self.assertNotIn("process_start_time", json.dumps(reply))
        self.assertEqual(self.correct(target)[1]["result"], reply["result"])
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_older_native_binary_cannot_ignore_generation_and_fabricate_receipt(self):
        target = self.live()["correction_target"]
        original = self.host.respond

        def respond(argv):
            if argv[0] == str(self.mars) and argv[1:3] == ["steer", "submit"]:
                self.assertIn("--require-process-generation", argv)
                # Older clap rejects the flag before reading/submitting JSON.
                return action_tests.subprocess.CompletedProcess(argv, 2, b"")
            return original(argv)

        self.host.respond = respond
        self.assertEqual(self.correct(target)[1]["error"]["code"], "native_unavailable")
        code, replay = self.correct(target)
        self.assertEqual(code, 0, replay)
        self.assertEqual(replay["result"]["outcome"], "unknown")
        self.assertFalse(replay["result"]["steered"])
        self.assertFalse(replay["result"]["evidence_available"])
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_generated_auditor_ids_follow_native_consumer_bound_and_preserve_status(self):
        self.prepare()
        cases = json.loads((Path(__file__).resolve().parents[2] /
                           "fixtures/operator-evidence/auditor-id-bounds.json").read_text())
        for case in cases:
            with self.subTest(case=case):
                assignment = "w" * case["assignment_bytes"]
                auditor = assignment + "-review-auditor-lens-" + str(case["lens_index"])
                self.assertEqual(len(auditor), case["auditor_bytes"])
                value = evidence()
                value["progress"] = {"source": "authenticated_final_report", "assignments": [
                    {"assignment_id": assignment, "checkpoint_state": None, "report_status": "succeeded"}]}
                row = {"assignment_id": assignment, "auditor_id": auditor, "qualified": True,
                       "status": "succeeded", "outcome": "accept", "rejection_kind": None}
                value["independent_review"] = [row]
                self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
                # Independently accepted review is descriptive; source failure
                # and native lifecycle remain authoritative.
                self.final.update(success=False, accepted=False, rejected=True, status="failed")
                result = self.status()
                self.assertTrue(result["mars"]["available"])
                self.assertEqual(result["mars"]["lifecycle"], "finalized")
                self.assertIs(result["mars"]["source_report_success"], False)
                projected = result["mars"]["operator_evidence"]
                self.assertEqual(projected["independent_review"], [row] if case["native_consumer_accepts"] else [])
                self.assertEqual(projected["progress"]["assignments"],
                                 value["progress"]["assignments"] if len(assignment) <= 512 else [])
                self.assertEqual(projected["truncated"], not case["native_consumer_accepts"])
                self.assertNotIn("persistence", result)

    def test_unsupported_evidence_ids_preserve_denial_and_other_rows(self):
        self.prepare()
        value = evidence()
        valid = {"assignment_id": "worker-1", "auditor_id": "_native-auditor",
                 "qualified": True, "status": "succeeded", "outcome": "accept", "rejection_kind": None}
        value["independent_review"] = [valid] + [dict(valid, auditor_id=bad) for bad in (
            ".", "..", "a/b", "a b", "雪", "a" * 513, None)]
        self.host.statuses[self.run["run_id"]] = {"lifecycle": "interrupted", "final_report_exists": False,
            "resume_gate_denial": denial(self.run["run_id"]), "operator_evidence": value}
        result = self.status()
        self.assertTrue(result["mars"]["available"])
        self.assertEqual(result["mars"]["lifecycle"], "interrupted")
        self.assertEqual(result["mars"]["resume_gate_denial"]["reason"]["denial"], "integrity_failure")
        self.assertEqual(result["mars"]["supported_next_action"], "inspect_authenticated_checkpoint")
        projected = result["mars"]["operator_evidence"]
        self.assertEqual(projected["progress"], evidence()["progress"])
        self.assertEqual(projected["independent_review"], [valid])
        self.assertTrue(projected["truncated"])
        self.assertFalse(result["correction"]["available"])
        self.assertIsNone(result["mars"]["source_report_success"])

    def test_native_refusal_stays_refused_even_after_eligible_target_and_synchronous_ack(self):
        target = self.live()["correction_target"]
        original = self.host.respond
        def respond(argv):
            response = original(argv)
            if argv[0] == str(self.mars) and argv[1:3] == ["steer", "submit"]:
                self.evidence.append(dict(self.evidence[-1], event="refuse", outcome="refused", steered=False))
                response.returncode = 1
            return response
        self.host.respond = respond
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["outcome"], "refused")
        self.assertFalse(reply["result"]["steered"])
        self.assertEqual(self.correct(target)[1]["result"]["outcome"], "refused")
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_receipt_replay_keeps_original_attempt_after_native_attempt_changes(self):
        target = self.live()["correction_target"]
        self.assertEqual(self.correct(target)[0], 0)
        path = self.state / (self.run["run_id"] + ".attempt-1.json")
        saved = json.loads(path.read_text())
        saved["attempt"]["native_run_id"] = "wb-" + "f" * 32
        store = S.Store(str(self.state))
        try:
            store.write(path.name, saved, S.MAX_ATTEMPT)
        finally:
            store.close()
        code, reply = self.correct(target)
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["result"]["native_run_id"], target["native_run_id"])
        self.assertEqual(reply["result"]["target"], target)
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_full_bounded_evidence_persists_and_reconnects(self):
        self.prepare()
        value = evidence()
        value["progress"]["source"] = "authenticated_final_report"
        value["progress"]["assignments"] = [
            {"assignment_id": "w" + str(i) + "a" * (488 - len(str(i))), "checkpoint_state": None,
             "report_status": "succeeded"} for i in range(64)]
        value["independent_review"] = [
            {"assignment_id": row["assignment_id"], "auditor_id": row["assignment_id"] + "-review-auditor-lens-" + str(i),
             "qualified": False, "status": "succeeded", "outcome": None, "rejection_kind": None}
            for i, row in enumerate(value["progress"]["assignments"])]
        self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
        result = self.status()
        self.assertNotIn("persistence", result)
        saved = self.db()["runs"][self.run["run_id"]]["snapshot"]
        self.assertEqual(saved["mars"]["operator_evidence"], value)
        self.assertGreater(len(json.dumps(saved)), 16 * 1024)
        self.assertLess(len(json.dumps(saved)), S.MAX_ATTEMPT)
        self.host.statuses[self.run["run_id"]] = {"lifecycle": "active", "final_report_exists": False}
        self.agents = [dict(self.agents[0], task_id="w" + str(i) + "a" * 120, pid=1000+i) for i in range(64)]
        result = self.status()
        self.assertNotIn("persistence", result)
        self.assertEqual(len(result["correction"]["assignments"]), 64)

    def test_ineligible_duplicate_and_native_terminal_targets_never_dispatch(self):
        self.live()
        self.agents.append(copy.deepcopy(self.agents[0]))
        target = self.status()["correction_target"]
        self.assertEqual(self.correct(target)[1]["error"]["code"], "steering_unavailable")
        self.agents.pop()
        target = self.status()["correction_target"]
        self.host.statuses[self.run["run_id"]]["lifecycle"] = "interrupted"
        self.assertEqual(self.correct(target)[1]["error"]["code"], "stale_correction_target")
        self.assertFalse(self.calls("steer", "submit"))

    def test_foreign_final_and_unsupported_projection_have_no_indicators(self):
        self.prepare()
        self.final["run_id"] = "wb-" + "f" * 32
        result = self.status()
        self.assertFalse(result["mars"]["available"])
        self.assertFalse(result["correction"]["available"])
        self.final["run_id"] = self.run["run_id"]
        result = self.status()
        self.assertIsNone(result["mars"]["operator_evidence"])
        # The adapter does not reconstruct independent acceptance from raw bits.
        self.assertNotIn("independent_review", result["mars"])

    def test_malformed_native_projection_preserves_terminal_execution_without_indicators(self):
        self.prepare()
        self.host.units[self.run["unit"]].update(ActiveState="failed", SubState="failed")
        value = evidence()
        value["progress"]["assignments"] = [None]
        self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
        result = self.status()
        self.assertTrue(result["terminal"])
        self.assertFalse(result["mars"]["available"])
        self.assertFalse(result["correction"]["available"])

    def test_fake_runtime_has_no_task_success_or_qualified_review_indicator(self):
        self.prepare()
        self.final["runtime"] = "fake"
        value = evidence()
        value["independent_review"] = [{"assignment_id": "worker-1", "auditor_id": "fake-audit",
            "qualified": False, "status": "succeeded", "outcome": None, "rejection_kind": None}]
        self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
        result = self.status()
        self.assertIsNone(result["mars"]["source_report_success"])
        self.assertFalse(result["mars"]["operator_evidence"]["independent_review"][0]["qualified"])
        value["independent_review"][0].update(qualified=True, outcome="accept")
        self.assertFalse(self.status()["mars"]["available"])

    def test_review_wire_is_projected_as_recorded_status_without_approval(self):
        self.prepare()
        value = evidence()
        value["progress"] = {"source": "authenticated_final_report", "assignments": [
            {"assignment_id": "worker-1", "checkpoint_state": None, "report_status": "succeeded"}]}
        value["independent_review"] = [
            {"assignment_id": "worker-1", "auditor_id": "worker-1-review-auditor",
             "qualified": True, "status": "succeeded", "outcome": "reject", "rejection_kind": "evidence_quality", "logs": "SECRET"},
            {"assignment_id": "worker-1", "auditor_id": "unqualified", "qualified": False,
             "status": "succeeded", "rejection_kind": None}]
        self.host.statuses[self.run["run_id"]]["operator_evidence"] = value
        projected = self.status()["mars"]["operator_evidence"]["independent_review"]
        self.assertTrue(projected[0]["qualified"])
        self.assertEqual(projected[0]["status"], "succeeded")
        self.assertEqual(projected[0]["outcome"], "reject")
        self.assertFalse(projected[1]["qualified"])
        self.assertNotIn("accepted", json.dumps(projected))
        self.assertNotIn("logs", projected[0])

    def test_observation_race_before_reservation_refuses(self):
        target = self.live()["correction_target"]
        original = S.Service.correction_targets
        def raced(service, run, observation, mars, processes=None):
            value = original(service, run, observation, mars, processes)
            path = self.state / (run["run_id"] + ".attempt-1.json")
            saved = json.loads(path.read_text())
            saved["revision"] = "new-observation"
            store = S.Store(str(self.state))
            try:
                store.write(path.name, saved, S.MAX_ATTEMPT)
            finally:
                store.close()
            return value
        with patch.object(S.Service, "correction_targets", raced):
            self.assertEqual(self.correct(target)[1]["error"]["code"], "stale_correction_target")
        self.assertFalse(self.calls("steer", "submit"))


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class ScopedIntakeTests(unittest.TestCase):
    setUp = sessions.ServiceTests.setUp
    request = sessions.ServiceTests.request
    start = sessions.ServiceTests.start
    db = sessions.ServiceTests.db
    prepare = question_tests.QuestionTests.prepare
    verified_plan = question_tests.QuestionTests.verified_plan

    def test_free_goal_bytes_preserved_exactly(self):
        task = ("Update `README.md`: append one final line that reads exactly `Verified.`. "
                "Do not change any other file.\n\t")
        run = self.start(task=task)
        self.assertEqual((self.state / (run["run_id"] + ".goal")).read_bytes(), task.encode())

    def scoped_fixture(self):
        self.prepare()
        self.host.submissions.clear()
        self.task = ("Update `src/lib.rs`: append one final line that reads exactly "
                     "`Verified.`. Do not change any other file.")
        self.scope = {"confirmed": True, "paths": ["src/lib.rs"], "verification_target": "src/lib.rs", "task": self.task}
        self.plan = self.verified_plan(self.scope["paths"], task=self.task, direct=True)
        value = S.ISSUES.snapshot(json.dumps(document()).encode(), "example/project", 43)
        lookup = patch.object(S.ISSUES, "lookup", return_value=value)
        lookup.start()
        self.addCleanup(lookup.stop)
        return value

    def submit_issue(self, **changes):
        fields = dict(request_id="scoped", issue={"owner": "Example", "repo": "Project", "number": 43}, scope=self.scope)
        fields.update(changes)
        return self.request("start", **fields)

    def test_ordinary_scoped_issue_uses_exact_goal_intact_verified_plan_frozen_provenance(self):
        issue = self.scoped_fixture()
        # QuestionTests' submission hook is specific to its second-attempt fixture.
        # Clear that hook after retaining the native planner/git responders.
        original = self.host.respond
        def respond(argv):
            if argv[0] == S.SYSTEMD_RUN and "--scope" not in argv:
                return sessions.Host.respond(self.host, argv)
            return original(argv)
        self.host.respond = respond
        code, response = self.submit_issue()
        self.assertEqual(code, 0, response)
        run_id = response["result"]["run_id"]
        run = self.db()["runs"][run_id]
        self.assertEqual(run["issue_snapshot"], issue)
        self.assertEqual(response["result"]["issue"]["sha256"], issue["sha256"])
        self.assertEqual(self.planner_goal_bytes[-1], self.task.encode())
        self.assertEqual((self.state / (run_id + ".goal")).read_bytes(), self.task.encode())
        self.assertEqual(json.loads((self.state / (run_id + ".plan.json")).read_text()), self.plan)
        argv = self.host.submissions[-1]
        self.assertNotIn("--from-goal", argv)
        self.assertIn(str(self.state / (run_id + ".plan.json")), argv)
        self.assertNotIn("task", response["result"])
        with patch.object(S.ISSUES, "lookup", side_effect=AssertionError("frozen issue must not be refetched")):
            code, replay = self.submit_issue(request_id="scoped-reconnect")
        self.assertEqual(code, 0, replay)
        self.assertEqual(replay["result"]["run_id"], run_id)
        self.assertEqual(self.db()["runs"][run_id]["issue_snapshot"], issue)
        self.assertEqual(self.plan_calls, 1)
        self.assertEqual(len(self.host.submissions), 1)

    def test_unqualified_scoped_plan_refuses_without_dispatch(self):
        self.scoped_fixture()
        del self.plan["assignments"][0]["notes"]
        code, reply = self.submit_issue()
        self.assertEqual(code, 1, reply)
        self.assertEqual(reply["error"]["code"], "planning_verification_missing")
        self.assertFalse(self.host.submissions)

    def test_repository_change_during_scoped_planning_refuses_before_submit(self):
        self.scoped_fixture()
        self.on_plan = lambda: setattr(self, "dirty", " M src/lib.rs\n")
        code, reply = self.submit_issue()
        self.assertEqual(code, 1, reply)
        self.assertEqual(reply["error"]["code"], "changed_repository")
        self.assertFalse(self.host.submissions)


@unittest.skipUnless(os.environ.get("WORKBENCH_TEST_MARS"), "optional existing native deterministic planner")
class NativeIntakeTests(unittest.TestCase):
    run_cli = action_tests.RealCliTests.run_cli
    git = action_tests.RealCliTests.git

    def setUp(self):
        # The deterministic planner needs Git inventory, not a MARS runtime,
        # account configuration or initialized authenticated run-artifact store.
        owner = tempfile.TemporaryDirectory(prefix="workbench-intake-")
        self.addCleanup(owner.cleanup)
        self.base = Path(owner.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.mars = str(Path(os.environ["WORKBENCH_TEST_MARS"]).resolve())
        self.env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                    "TMPDIR": str(self.base)}
        self.git("init", "--initial-branch=workbench/intake")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@invalid")
        (self.repo / "unit.txt").write_text("old\n")
        self.git("add", "unit.txt")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                 "commit", "-m", "fixture")

    def test_exact_free_goal_has_native_single_file_verification(self):
        help_text = self.run_cli([self.mars, "supervise", "--help"]).stdout.decode()
        self.assertIn("plan", help_text)
        task = ("Update `unit.txt`: append one final line that reads exactly "
                "`Verified.`. Do not change any other file.")
        # Exercise ordinary free-task intake, with only the service boundary
        # replaced. The native planner then consumes its real persisted bytes.
        service = S.Service.__new__(S.Service)
        from types import SimpleNamespace
        service.args = SimpleNamespace(repo=str(self.repo), machine_global_config="unused",
                                       machine_global_runtime_root_id="unused")
        # Match the administrator UID mapping used by the existing service
        # fixtures in managed sandboxes. Production ownership checks are intact.
        with patch.object(S, "ADMIN_UID", os.stat("/").st_uid):
            service.store = S.Store(str(self.base / "owner-state"))
        self.addCleanup(service.store.close)
        service.db = {"runs": {}}
        service.preflight = lambda: None
        service.remember = lambda *args: None
        service.submit = lambda run, argv: argv
        run_id = "wb-" + "1" * 32
        argv = service.launch_new({"kind": "task", "task": task}, "key", "fp", run_id)
        goal = argv[argv.index("--from-goal") + 1]
        self.assertEqual(Path(goal).read_bytes(), task.encode())
        planned = self.run_cli([self.mars, "supervise", "plan", "--from-goal", goal,
                                "--repo", str(self.repo), "--json"])
        self.assertEqual(planned.returncode, 0, planned.stderr.decode(errors="replace")[:1000])
        plan = json.loads(planned.stdout)
        questions = S.QUESTIONS.Questions(service, S.ACTIONS)
        questions.validate_plan(plan, {"confirmed": True, "task": task,
            "paths": ["unit.txt"], "verification_target": "unit.txt"})
