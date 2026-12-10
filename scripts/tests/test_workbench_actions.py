"""Contract fixtures for workbench actions; no models, real sessions, or network.

Native JSON is simulated here. These fixtures test the adapter's trust boundary,
not MARS's cryptography. Optional real CLI checks use only a disposable repository.
"""
import copy
import concurrent.futures
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REAL_POPEN = subprocess.Popen

from scripts.tests import test_workbench_session as session_tests

SESSION = session_tests.SESSION
REAL_INVOKE = SESSION.invoke
GROK_ACP_ARGV = ["/opt/bin/grok", "--no-auto-update", "--sandbox", "strict", "--disable-web-search",
                 "agent", "--always-approve", "--no-leader", "-m", "grok-code-fast-1",
                 "--reasoning-effort", "high", "stdio"]


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class ActionTests(unittest.TestCase):
    setUp = session_tests.ServiceTests.setUp
    request = session_tests.ServiceTests.request

    def correction_request(self, command, **fields):
        # Existing action fixtures now exercise an explicit live status binding.
        if not hasattr(self, "expected_native_id"):
            return self.request(command, **fields)
        native_id = self.expected_native_id
        old = self.host.statuses.get(native_id)
        self.host.statuses[native_id] = {"lifecycle": "active", "final_report_exists": False}
        try:
            cache = self.__dict__.setdefault("correction_bindings", {})
            cache_key = (fields["run_id"], native_id, fields.get("assignment_id"), fields.get("text"))
            if "target" not in fields:
                if cache_key in cache:
                    fields["target"] = cache[cache_key]
                else:
                    code, status = self.request("status", run_id=fields["run_id"])
                    if code:
                        return code, status
                    fields["target"] = status["result"]["correction_target"]
            code, reply = self.request(command, **fields)
            if code == 0 or reply.get("error", {}).get("code") == "command_timeout":
                cache[cache_key] = fields["target"]
            return code, reply
        finally:
            if old is None:
                self.host.statuses.pop(native_id, None)
            else:
                self.host.statuses[native_id] = old

    start = session_tests.ServiceTests.start
    db = session_tests.ServiceTests.db

    def prepare(self, configure_apply=True):
        if configure_apply:
            self.argv += ["--apply-branch", "workbench/integration"]
        self.policy = self.base / "validation-policy.json"
        self.policy.write_text(json.dumps({"version": 1, "commands": ["python3 -m unittest"]}))
        self.policy.chmod(0o600)
        self.argv += ["--validation-policy", str(self.policy)]
        self.run = self.start()
        self.expected_native_id = self.run["run_id"]
        self.binding = {"version": 1, "agent_id": "worker-1", "primary_head": "a" * 40,
                        "agent_head": "b" * 40, "merge_base": "a" * 40, "diff_oid": "c" * 40}
        worker = {"id": "worker-1", "role": "worker", "accepted": True, "rejected": False,
                  "status": "succeeded", "commands_run": [{
                      "command": ["python3", "-m", "unittest"], "status": "succeeded", "exit_code": 0,
                      "timed_out": False, "journal_record": {"line": 1, "start_timestamp": "2026-11-30T00:00:00Z"}}],
                  "validation_results": [{"name": "unit", "status": "succeeded",
                                          "command": ["python3", "-m", "unittest"]}]}
        child = dict(worker, worker_reports=[worker])
        self.final = {"version": 1, "run_id": self.run["run_id"], "runtime": "codex",
                      "publishable": True, "success": True, "accepted": True, "rejected": False,
                      "status": "succeeded", "orchestrator_reports": [child],
                      "assignment_traceability": [{"assignment_id": "worker-1", "assigned_paths": ["src/lib.rs"],
                          "report_status": "succeeded", "produced_diff_binding": self.binding}]}
        self.host.statuses[self.run["run_id"]] = {
            "lifecycle": "finalized", "final_report_exists": True, "final_report": self.final}
        self.preview_report = {
            "review_intent": {"candidate_validation_commands": ["python3 -m unittest"], "require_validation_after_candidate": True,
                              "auto_reap_merged": False, "trunk_ref": None, "apply_auto_reap": False},
            "candidate": {"metadata": {"agent_id": "worker-1", "primary_repo_root": str(self.repo)},
                          "validation_binding": copy.deepcopy(self.binding), "changed_paths": ["src/lib.rs"],
                          "diff": {"full": "diff --git a/src/lib.rs b/src/lib.rs\n-old\n+new\n"}},
            "safety": {"readiness": {"status": "safe", "blockers": []},
                       "validation_required": True, "validation": {"status": "passed"},
                       "validation_evidence": {"status": "passed", "binding_status": "bound"}},
            "freshness_watermark": {"version": 2, "primary": {"head": "a" * 40},
                                    "source": {"agent_id": "worker-1", "head": "b" * 40},
                                    "candidate": {"snapshot_tree": "d" * 40, "diff_oid": "c" * 40}}}
        self.branch = "refs/heads/workbench/integration"
        self.head = "a" * 40
        self.primary = "old"
        self.evidence = []
        self.agents = [{"run_id": self.run["run_id"], "task_id": "worker-1", "role": "worker",
                        "launch_authority": {"category": "non_delegating_terminal_worker", "probe_only": False},
                        "argv": GROK_ACP_ARGV.copy(), "repo": str(self.repo), "pid": 1234,
                        "process_start_time": "5678", "launch_timestamp_ms": 1000}]
        self.legacy = False
        self.steer_timeout = False
        self.apply_timeout = False
        self.malformed_apply = False
        self.missing_evidence = False
        self.use_real_spawn = False
        self.validation_fails = False
        original = self.host.respond

        def respond(argv):
            def result(value, code=0):
                text = value if isinstance(value, str) else json.dumps(value)
                return subprocess.CompletedProcess(argv, code, text.encode())
            if argv[:3] == [SESSION.GIT, "-C", str(self.repo)]:
                if "symbolic-ref" in argv:
                    return result(self.branch or "", 0 if self.branch else 1)
                if argv[-1] == "HEAD":
                    return result(self.head)
            if argv[0] == str(self.mars):
                if argv[1:] == ["--help"]:
                    return result("Commands:\n  merge  gates\n  supervise  runs\n" + (
                        "" if self.legacy else "  steer  steering\n  agents  agents\n"))
                if argv[1:] == ["merge", "apply", "--help"]:
                    return result("--require-validation --block-megafiles --local-git-timeout-seconds " + (
                        "" if self.legacy else "--reviewed-watermark --validation-command"))
                if argv[1:3] == ["merge", "preview"]:
                    self.assertEqual(argv[3], "worker-1")
                    self.assertIn("--claim=src/lib.rs", argv)
                    report = copy.deepcopy(self.preview_report)
                    self.assertFalse(any(a.startswith("--validation-report") for a in argv))
                    if "--validation-command=python3 -m unittest" not in argv:
                        report["safety"]["readiness"] = {"status": "blocked", "blockers": ["validation"]}
                    report["safety"]["validation_required"] = False
                    report["safety"]["validation"]["status"] = "skipped"
                    report["safety"]["validation_evidence"] = {"status": "skipped", "binding_status": "not_required"}
                    return result(report)
                if argv[1:3] == ["merge", "apply"]:
                    actions = self.db()["actions"].values()
                    self.assertTrue(any(a["state"] == "dispatch_uncertain" for a in actions))
                    self.assertTrue((self.gitdir / "HEAD.lock").exists())
                    self.fsync.assert_called()
                    reviewed = json.loads(Path(argv[argv.index("--reviewed-watermark") + 1]).read_text())
                    self.assertIn("--require-validation", argv)
                    self.assertIn("--block-megafiles", argv)
                    self.assertFalse(any(a.startswith("--force") for a in argv))
                    if reviewed["freshness_watermark"] != self.preview_report["freshness_watermark"]:
                        return result({"version": 2, "status": "refused", "applied": False, "review_bound": False,
                                       "review_binding_status": "stale",
                                       "refusal": {"kind": "reviewed_preview_evidence", "axes": ["candidate_snapshot"]}}, 1)
                    if not self.validation_fails:
                        self.primary = "new"
                    if self.apply_timeout:
                        raise subprocess.TimeoutExpired(argv, 30)
                    if self.malformed_apply:
                        return result({"unexpected": "report"})
                    actual = copy.deepcopy(self.preview_report)
                    # Native apply serializes MergeApplyPreview directly;
                    # the preview-only freshness watermark is absent.
                    actual.pop("freshness_watermark")
                    if self.validation_fails:
                        actual["safety"]["validation"]["status"] = "failed"
                        actual["safety"]["readiness"]["status"] = "blocked"
                    return result({"status": "blocked" if self.validation_fails else "applied",
                                   "applied": not self.validation_fails, "review_bound": True,
                                   "review_binding_status": "matched", "preview": actual},
                                  1 if self.validation_fails else 0)
                if argv[1:3] == ["agents", "list"]:
                    self.assertEqual(argv[argv.index("--run-id") + 1], self.expected_native_id)
                    return result({"agents": self.agents})
                if argv[1:3] == ["steer", "evidence"]:
                    return result(self.evidence, 1 if self.missing_evidence else 0)
                if argv[1:3] == ["steer", "submit"]:
                    request = json.loads(Path(argv[3]).read_text())
                    self.assertEqual(request["run_id"], self.expected_native_id)
                    self.assertEqual(request["assignment_id"], "worker-1")
                    self.assertEqual(request["action"]["type"], "inject_corrective_input")
                    self.evidence.append({"sequence": len(self.evidence) + 1,
                        "action_id": request["action_id"], "assignment_id": "worker-1", "event": "deliver",
                        "outcome": "delivered", "steered": False, "action": "inject_corrective_input",
                        "actor_id": request["actor"]["agent_id"]})
                    if self.steer_timeout:
                        raise subprocess.TimeoutExpired(argv, 30)
                    # Even a claimed synchronous ack cannot replace native evidence.
                    return result({"outcome": "acknowledged", "steered": True})
            return original(argv)

        self.host.respond = respond
        case = self

        def mutate(argv, **options):
            if case.use_real_spawn:
                # Prove the pre-spawn failure with an actual invalid executable,
                # without contacting a real user manager from a contract fixture.
                return REAL_INVOKE([str(case.mars)], mutation=True, **options)
            return case.host.invoke(argv, **options)

        mutation = patch.object(SESSION.Service, "action_mutate", staticmethod(mutate))
        mutation.start()
        self.addCleanup(mutation.stop)

    def preview(self):
        code, reply = self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1")
        self.assertEqual(code, 0, reply)
        return reply["result"]

    def apply(self, preview, request_id="apply-1", **fields):
        return self.request("apply", **dict(run_id=self.run["run_id"],
                           preview_id=preview["preview_id"], request_id=request_id, **fields))

    def calls(self, first, second):
        return [a for a in self.host.calls if a[0] == str(self.mars)
                and a[1:3] == [first, second] and "--help" not in a]

    def test_supported_preview_apply_and_dedupe_exact_review(self):
        self.prepare()
        preview = self.preview()
        self.assertTrue(preview["apply_available"])
        self.assertTrue(preview["source_matches_candidate"])
        self.assertEqual(preview["source_diff"]["text"], preview["diff"])
        self.assertEqual(preview["validation_facts"][0]["status"], "historical_success")
        self.assertFalse(preview["validation_facts"][0]["validates_candidate"])
        self.assertEqual(preview["candidate_validation_status"], "pending")
        self.assertEqual(self.primary, "old")
        self.assertEqual(self.preview()["preview_id"], preview["preview_id"])
        code, result = self.apply(preview)
        self.assertEqual(code, 0, result)
        self.assertTrue(result["result"]["applied"])
        self.assertEqual(self.primary, "new")
        self.apply(preview)
        self.apply(preview, request_id="another-apply")
        self.assertEqual(len(self.calls("merge", "apply")), 1)
        self.assertEqual(len(self.calls("merge", "preview")), 2)

    def test_new_native_attempt_routes_correction_evidence_and_reaudit_precisely(self):
        self.prepare()
        native_id = "wb-" + "f" * 32
        self.expected_native_id = native_id
        path = self.state / (self.run["run_id"] + ".attempt-1.json")
        saved = json.loads(path.read_text())
        saved["attempt"]["native_run_id"] = native_id
        store = SESSION.Store(str(self.state))
        try:
            store.write(path.name, saved, SESSION.MAX_ATTEMPT)
        finally:
            store.close()
        self.agents[0]["run_id"] = native_id
        self.host.statuses[native_id] = {"lifecycle": "finalized", "final_report_exists": True,
                                        "final_report": dict(self.final, run_id=native_id)}
        request = {"run_id": self.run["run_id"], "assignment_id": "worker-1",
                   "request_id": "correct-native", "text": "Fix parser"}
        code, response = self.correction_request("correction", **request)
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["native_run_id"], native_id)
        self.assertEqual(self.correction_request("correction", **request)[0], 0)
        self.assertEqual(len(self.calls("steer", "submit")), 1)
        self.assertTrue(self.calls("steer", "evidence"))
        self.assertTrue(all(argv[3] == native_id for argv in self.calls("steer", "evidence")))
        code, response = self.request("review", run_id=self.run["run_id"],
                                      assignment_id="worker-1", request_id="review-native")
        self.assertEqual(code, 0, response)
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.mars)) + 1:][:3], ["supervise", "re-audit", native_id])

    def test_full_registry_refuses_before_apply_and_safe_same_request_recovery(self):
        self.prepare()
        preview = self.preview()
        session_tests.ServiceTests.fill_registry(self)
        code, response = self.apply(preview)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "state_limit")
        self.assertFalse(self.calls("merge", "apply"))
        self.assertEqual(self.primary, "old")
        self.assertFalse((self.gitdir / "HEAD.lock").exists())
        data = self.db(raw=True)
        data.pop("capacity_padding")
        store = SESSION.Store(str(self.state))
        try:
            store.write("registry.json", data)
        finally:
            store.close()
        self.assertTrue(self.apply(preview)[1]["result"]["applied"])
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_previews_for_concurrent_runs_preserve_both_metadata_records(self):
        self.prepare()
        first = self.run
        second = self.start(request_id="other-run", task="Fix separate parser")
        self.host.statuses[second["run_id"]] = {
            "lifecycle": "finalized", "final_report_exists": True,
            "final_report": dict(self.final, run_id=second["run_id"])}
        def preview(run):
            return self.request("preview", run_id=run["run_id"], assignment_id="worker-1")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(preview, (first, second)))
        for code, response in results:
            if code:
                self.assertEqual(response["error"]["code"], "state_busy", response)
        for run in (first, second):
            self.assertEqual(preview(run)[0], 0)
        saved = self.db()
        self.assertEqual({p["run_id"] for p in saved["previews"].values()},
                         {first["run_id"], second["run_id"]})
        self.assertEqual(len(saved["requests"]), 2)
        self.assertFalse(self.calls("merge", "apply"))
        # A start request ID cannot be borrowed by an apply/correction command.
        self.assertEqual(self.correction_request("correction", run_id=first["run_id"], assignment_id="worker-1",
                                      request_id="start-1", text="Fix parser")[1]["error"]["code"],
                         "idempotency_conflict")

    def test_native_queries_and_mutations_hold_no_state_write_locks(self):
        import contextlib
        self.prepare()
        lock = SESSION.Store.lock
        held = []
        original = self.host.invoke

        @contextlib.contextmanager
        def tracked(store, name="lock", shared=False):
            state_write = not shared and (name == "lock" or
                name.startswith("wb-") and name.endswith(".lock") and not name.endswith(".operation.lock"))
            with lock(store, name, shared):
                if state_write:
                    held.append(name)
                try:
                    yield
                finally:
                    if state_write:
                        held.pop()

        def query(argv, **options):
            self.assertFalse(held, (held, argv[:3]))
            return original(argv, **options)

        with patch.object(SESSION.Store, "lock", tracked), patch.object(SESSION, "invoke", query), \
                patch.object(self.host, "invoke", query):
            preview = self.preview()
            self.assertTrue(self.apply(preview)[1]["result"]["applied"])
            code, response = self.correction_request("correction", run_id=self.run["run_id"],
                                          assignment_id="worker-1", request_id="correction", text="Fix parser")
            self.assertEqual(code, 0, response)
        scopes = [a for a in self.host.calls if a[0] == SESSION.SYSTEMD_RUN and "--scope" in a]
        self.assertEqual(len(scopes), 2)
        for argv in scopes:
            self.assertIn("--property=Delegate=yes", argv)
            self.assertIn("--expand-environment=no", argv)
            unit = next(a.split("=", 1)[1] for a in argv if a.startswith("--unit="))
            self.assertIn([SESSION.SYSTEMCTL, "--user", "stop", "--", unit], self.host.calls)

    def test_scoped_native_refusal_without_json_is_uncertain_and_not_replayed(self):
        self.prepare()
        preview = self.preview()
        respond = self.host.respond

        def no_json(argv):
            if argv[:3] == [str(self.mars), "merge", "apply"] and "--help" not in argv:
                return subprocess.CompletedProcess(argv, 1, b"PRIVATE containment refusal")
            return respond(argv)
        self.host.respond = no_json
        code, response = self.apply(preview)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "native_unavailable")
        self.assertEqual(self.primary, "old")
        self.assertTrue((self.gitdir / "HEAD.lock").exists())
        replay = self.apply(preview, request_id="reconnect")[1]["result"]
        self.assertEqual(replay["state"], "dispatch_uncertain")
        self.assertNotIn("applied", replay)
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_unknown_scope_stop_keeps_mutation_uncertain_and_never_replays(self):
        self.prepare()
        preview = self.preview()
        respond = self.host.respond

        def uncertain_stop(argv):
            if argv[0] == SESSION.SYSTEMCTL and argv[-1].endswith(".scope"):
                raw = b"LoadState=loaded\nActiveState=active" if "show" in argv else b""
                return subprocess.CompletedProcess(argv, 1, raw)
            return respond(argv)
        self.host.respond = uncertain_stop
        code, response = self.apply(preview)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "scope_uncertain")
        self.assertTrue((self.gitdir / "HEAD.lock").exists())
        self.assertEqual(self.apply(preview)[1]["result"]["state"], "dispatch_uncertain")
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_validate_then_later_edit_is_pending_and_native_failure_blocks(self):
        self.prepare()
        # The source report's test command succeeded before a later final edit.
        # Even a matching FINAL source/diff binding cannot rebind that command.
        self.preview_report["candidate"]["diff"]["full"] += "+broken after tests\n"
        self.validation_fails = True
        preview = self.preview()
        self.assertEqual(preview["candidate_validation_status"], "pending")
        self.assertEqual(preview["validation_facts"][0]["status"], "historical_success")
        code, reply = self.apply(preview)
        self.assertEqual(code, 0, reply)
        self.assertFalse(reply["result"]["applied"])
        self.assertEqual(reply["result"]["candidate_validation_status"], "failed")
        self.assertEqual(self.primary, "old")
        self.assertFalse(list(self.state.glob("validation-*.json")))

    def test_without_operator_validation_policy_historical_success_cannot_apply(self):
        self.prepare()
        # Establish a new state domain before any preview.
        self.argv = self.argv[:self.argv.index("--validation-policy")]
        self.argv[self.argv.index("--state-dir") + 1] = str(self.base / "no-policy-state")
        self.run = self.start(request_id="no-policy")
        self.host.statuses[self.run["run_id"]] = {
            "lifecycle": "finalized", "final_report_exists": True,
            "final_report": dict(self.final, run_id=self.run["run_id"])}
        preview = self.preview()
        self.assertFalse(preview["apply_available"])
        self.assertEqual(preview["candidate_validation_status"], "unavailable")
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "apply_unavailable")

    def test_real_process_creation_failure_releases_owned_lock_and_can_retry(self):
        self.prepare()
        preview = self.preview()
        self.use_real_spawn = True
        code, response = self.apply(preview)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "command_not_started")
        self.assertFalse((self.gitdir / "HEAD.lock").exists())
        action = next(iter(self.db()["actions"].values()))
        self.assertEqual(action["state"], "not_started")
        self.assertFalse(action["applied"])
        self.assertEqual(self.primary, "old")
        self.assertFalse(self.calls("merge", "apply"))
        self.use_real_spawn = False
        result = self.apply(preview, request_id="recovery-alias")[1]["result"]
        self.assertTrue(result["applied"])
        self.assertTrue(self.apply(preview)[1]["result"]["applied"])
        self.assertNotEqual(result["attempt_id"], action["attempt_id"])
        self.apply(preview, request_id="recovered-again")
        self.assertEqual(len(self.calls("merge", "apply")), 1)
        receipt = json.loads((self.state / result["receipt"]).read_text())
        self.assertEqual(receipt["preview"]["candidate"]["validation_binding"], self.binding)

    def check_unstarted_preflight_recovery(self, failure, lock_change=None):
        self.prepare()
        preview = self.preview()
        lock = self.gitdir / "HEAD.lock"
        scopes_before = [a for a in self.host.calls if a[0] == SESSION.SYSTEMD_RUN and "--scope" in a]
        failed = []

        def invoke(argv, timeout=30):
            at_manager = argv == [SESSION.SYSTEMCTL, "--user", "show", "--property=Version"]
            at_linger = argv[0] == SESSION.LOGINCTL
            if (at_manager if failure == "manager" else at_linger):
                self.assertTrue(lock.exists())
                action = next(iter(self.db()["actions"].values()))
                self.assertEqual(action["state"], "dispatch_uncertain")
                self.assertEqual(action["preview_id"], preview["preview_id"])
                self.fsync.assert_called()
                failed.append(action)
                if lock_change:
                    lock.unlink()
                    if lock_change == "replace":
                        lock.write_text("replacement owner")
                if failure == "timeout":
                    raise SESSION.Refusal("command_timeout", "SECRET preflight diagnostic")
                if failure == "os_error":
                    raise OSError(errno.EMFILE, "SECRET private OS diagnostic")
                if failure == "interrupted":
                    raise KeyboardInterrupt("SECRET interrupted preflight")
                return (1, "PRIVATE PROVIDER diagnostic") if failure == "manager" else (0, "no")
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", invoke), patch.object(
                SESSION.Service, "action_mutate", side_effect=AssertionError("scope must not start")) as spawn:
            code, response = self.apply(preview)
            spawn.assert_not_called()
        self.assertEqual(code, 1, response)
        self.assertEqual(len(failed), 1)
        action = next(iter(self.db()["actions"].values()))
        self.assertEqual(action["state"], "not_started")
        self.assertFalse(action["applied"])
        self.assertEqual(action["attempt_id"], failed[0]["attempt_id"])
        self.assertEqual(response["error"]["code"], "command_not_started")
        self.assertEqual(response["error"]["stage"], "preflight")
        self.assertLess(len(json.dumps(response["error"])), 512)
        self.assertFalse(self.calls("merge", "apply"))
        self.assertEqual(self.primary, "old")
        self.assertEqual([a for a in self.host.calls if a[0] == SESSION.SYSTEMD_RUN and "--scope" in a], scopes_before)
        if lock_change == "replace":
            self.assertEqual(lock.read_text(), "replacement owner")
            self.assertEqual(self.apply(preview)[1]["error"]["code"], "head_locked")
            lock.unlink()  # the fixture owner releases its replacement
        else:
            self.assertFalse(lock.exists())
        recovered = self.apply(preview, request_id="preflight-recovery")[1]["result"]
        self.assertTrue(recovered["applied"])
        self.assertNotEqual(recovered["attempt_id"], action["attempt_id"])
        self.assertEqual(self.apply(preview)[1]["result"], recovered)
        self.assertEqual(len(self.calls("merge", "apply")), 1)
        self.assertFalse(lock.exists())
        receipt = json.loads((self.state / recovered["receipt"]).read_text())
        self.assertEqual(receipt["preview"]["candidate"]["validation_binding"], self.binding)

    def test_apply_preflight_linger_refusal_is_unstarted_and_recoverable(self):
        self.check_unstarted_preflight_recovery("linger")

    def test_apply_preflight_manager_refusal_is_unstarted_and_recoverable(self):
        self.check_unstarted_preflight_recovery("manager")

    def test_apply_preflight_timeout_is_unstarted_and_recoverable(self):
        self.check_unstarted_preflight_recovery("timeout")

    def test_apply_preflight_os_failure_is_unstarted_and_recoverable(self):
        self.check_unstarted_preflight_recovery("os_error")

    def test_apply_preflight_interruption_is_unstarted_and_recoverable(self):
        self.check_unstarted_preflight_recovery("interrupted")

    def test_apply_preflight_failure_preserves_replacement_lock(self):
        self.check_unstarted_preflight_recovery("linger", lock_change="replace")

    def test_apply_preflight_failure_tolerates_removed_owned_lock(self):
        self.check_unstarted_preflight_recovery("linger", lock_change="remove")

    def test_unstarted_outcome_write_failure_releases_lock_but_preserves_durable_uncertainty(self):
        self.prepare()
        preview = self.preview()
        write = SESSION.Store.write
        self.host.linger = "no"

        def fail_unstarted(store, name, value, limit=SESSION.MAX_STATE):
            if (name.endswith(".metadata.json")
                    and any(a.get("state") == "not_started" for a in value.get("actions", {}).values())):
                raise OSError(errno.ENOSPC, "SECRET disk diagnostic")
            return write(store, name, value, limit)

        with patch.object(SESSION.Store, "write", fail_unstarted):
            code, response = self.apply(preview)
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "command_not_started")
        self.assertEqual(response["error"]["stage"], "preflight")
        self.assertEqual(response["error"]["persistence"], {
            "saved": False, "stage": "not_started", "error": "disk_full", "execution_saved": False})
        self.assertFalse((self.gitdir / "HEAD.lock").exists())
        self.assertEqual(next(iter(self.db()["actions"].values()))["state"], "dispatch_uncertain")
        self.host.linger = "yes"
        replay = self.apply(preview, request_id="after-write-failure")[1]["result"]
        self.assertEqual(replay["state"], "dispatch_uncertain")
        self.assertNotIn("applied", replay)
        self.assertFalse(self.calls("merge", "apply"))
        self.assertEqual(self.primary, "old")

    def test_spawn_failure_preserves_replacement_lock(self):
        self.prepare()
        preview = self.preview()
        lock = self.gitdir / "HEAD.lock"

        def failed_spawn(argv, **kwargs):
            # Another actor replaced our lock. Only the inode we opened is ours.
            lock.unlink()
            lock.write_text("another owner's lock")
            return REAL_POPEN(argv, **kwargs)  # real exec-format failure

        self.use_real_spawn = True
        with patch.object(SESSION.subprocess, "Popen", failed_spawn):
            self.assertEqual(self.apply(preview)[1]["error"]["code"], "command_not_started")
        self.assertEqual(lock.read_text(), "another owner's lock")
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "head_locked")
        self.assertEqual(lock.read_text(), "another owner's lock")

    def test_mismatched_attempt_registry_is_refused(self):
        self.prepare()
        preview = self.preview()
        self.assertTrue(self.apply(preview)[1]["result"]["applied"])
        path = self.state / (self.run["run_id"] + ".metadata.json")
        data = json.loads(path.read_text())
        next(iter(data["actions"].values()))["fingerprint"] = "f" * 64
        path.write_text(json.dumps(data))
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "idempotency_conflict")
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_policy_is_operator_owned_pinned_and_not_request_input(self):
        self.prepare()
        preview = self.preview()
        for field in ("validation_command", "validation_commands", "validation_policy"):
            self.assertEqual(self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1",
                                          **{field: "echo injected"})[1]["error"]["code"], "invalid_request")
        self.policy.write_text(json.dumps({"version": 1, "commands": ["echo changed"]}))
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "stale_identity")
        self.assertFalse(self.calls("merge", "apply"))
        self.policy.chmod(0o666)
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "unsafe_file")
        self.policy.chmod(0o600)
        inside = self.repo / "policy.json"
        inside.write_text(self.policy.read_text())
        self.argv[self.argv.index("--validation-policy") + 1] = str(inside)
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "unsafe_file")

    def test_mismatched_native_candidate_cannot_confirm_attempt(self):
        self.prepare()
        preview = self.preview()
        # Return an otherwise passed receipt for another candidate, while the
        # reviewed watermark stays identical. Do not release/replay on this.
        self.preview_report["candidate"]["validation_binding"]["diff_oid"] = "f" * 40
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "native_unavailable")
        self.assertTrue((self.gitdir / "HEAD.lock").exists())
        self.assertEqual(self.apply(preview)[1]["result"]["state"], "dispatch_uncertain")
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_changed_candidate_native_refusal_and_no_new_preview(self):
        self.prepare()
        preview = self.preview()
        self.preview_report["freshness_watermark"]["candidate"]["snapshot_tree"] = "e" * 40
        code, result = self.apply(preview)
        self.assertEqual(code, 0, result)
        self.assertFalse(result["result"]["applied"])
        self.assertEqual(result["result"]["command_exit_code"], 1)
        self.assertEqual(self.primary, "old")
        self.assertEqual(len(self.calls("merge", "preview")), 1)
        self.apply(preview, request_id="same-candidate")
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_missing_unbound_or_failed_evidence_never_promoted(self):
        self.prepare()
        worker = self.final["orchestrator_reports"][0]["worker_reports"][0]
        original = copy.deepcopy(worker)
        for mutation in (lambda w: w.update(validation_results=[]),
                         lambda w: w["commands_run"][0].pop("journal_record"),
                         lambda w: w["commands_run"][0].update(exit_code=1),
                         lambda w: w["validation_results"][0].update(status="failed")):
            worker.clear()
            worker.update(copy.deepcopy(original))
            mutation(worker)
            preview = self.preview()
            # Historical records confer no validation authority either way.
            # The known operator policy still schedules exact native validation.
            self.assertTrue(preview["apply_available"])
            self.assertEqual(preview["candidate_validation_status"], "pending")
        self.assertFalse(list(self.state.glob("validation-*.json")))

    def test_changed_binding_and_missing_source_scope(self):
        self.prepare()
        self.preview_report["candidate"]["validation_binding"]["diff_oid"] = "f" * 40
        preview = self.preview()
        self.assertFalse(preview["source_matches_candidate"])
        self.assertFalse(preview["source_diff"]["available"])
        self.assertIsNone(preview["source_diff"]["text"])
        self.assertFalse(preview["apply_available"])
        self.final["assignment_traceability"].clear()
        code, result = self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1")
        self.assertEqual(result["error"]["code"], "source_unavailable")

    def test_changed_evidence_head_and_protected_branch(self):
        self.prepare()
        preview = self.preview()
        self.branch = "refs/heads/main"
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "protected_head")
        self.branch = "refs/heads/workbench/integration"
        self.head = "f" * 40
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "changed_head")
        self.head = "a" * 40
        self.final["publishable"] = False
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "changed_evidence")
        self.assertFalse(self.calls("merge", "apply"))

    def test_bounded_preview_large_diff_cannot_apply(self):
        self.prepare()
        self.preview_report["candidate"]["diff"]["full"] = "あ" * 40000
        preview = self.preview()
        self.assertLessEqual(len(preview["diff"].encode()), SESSION.ACTIONS.MAX_DIFF)
        self.assertTrue(preview["diff_truncated"])
        self.assertFalse(preview["apply_available"])

    def test_apply_disabled_by_default_and_head_lock_refuses_without_dispatch(self):
        self.prepare(configure_apply=False)
        self.assertFalse(self.preview()["apply_available"])
        self.assertFalse(self.calls("merge", "apply"))

    def test_existing_git_head_lock_is_preserved(self):
        self.prepare()
        preview = self.preview()
        lock = self.gitdir / "HEAD.lock"
        lock.write_text("another Git writer")
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "head_locked")
        self.assertEqual(lock.read_text(), "another Git writer")
        self.assertFalse(self.calls("merge", "apply"))
        lock.unlink()
        self.assertTrue(self.apply(preview)[1]["result"]["applied"])
        self.assertFalse(lock.exists())

    def test_scoping_unknown_fields_and_configuration(self):
        self.prepare()
        preview = self.preview()
        for field in ("path", "command_argv", "ref", "validation_report", "runtime", "actor"):
            code, _ = self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1", **{field: "bad"})
            self.assertEqual(code, 1)
        unknown = "wb-" + "f" * 32
        self.assertEqual(self.request("preview", run_id=unknown, assignment_id="worker-1")[1]["error"]["code"], "unknown_run")
        other = self.start(request_id="task-2", task="another")
        self.assertEqual(self.request("apply", run_id=other["run_id"], preview_id=preview["preview_id"],
                                     request_id="cross-run")[1]["error"]["code"], "unknown_preview")
        state_index = self.argv.index("--state-dir") + 1
        self.argv[state_index] = str(self.base / "another-state")
        self.assertEqual(self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1")[1]["error"]["code"], "unknown_run")

    def test_changed_operator_binding_refuses_before_native_action(self):
        self.prepare()
        data = self.db()
        data["binding"]["uid"] = os.getuid() + 1
        (self.state / "registry.json").write_text(json.dumps(data))
        self.host.calls.clear()
        code, result = self.correction_request("correction", run_id=self.run["run_id"], assignment_id="worker-1",
                                    request_id="operator-scope", text="fix parser")
        self.assertEqual(code, 1)
        self.assertEqual(result["error"]["code"], "stale_identity")
        self.assertFalse(any(a[0] == str(self.mars) for a in self.host.calls))

    def test_uncertain_apply_never_replays(self):
        self.prepare()
        preview = self.preview()
        self.apply_timeout = True
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "command_timeout")
        code, response = self.apply(preview)
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["state"], "dispatch_uncertain")
        self.assertNotIn("applied", response["result"])
        self.assertTrue((self.gitdir / "HEAD.lock").exists())
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_malformed_apply_report_does_not_claim_failure_or_repeat(self):
        self.prepare()
        preview = self.preview()
        self.malformed_apply = True
        self.assertEqual(self.apply(preview)[1]["error"]["code"], "native_unavailable")
        response = self.apply(preview)[1]["result"]
        self.assertEqual(response["state"], "dispatch_uncertain")
        self.assertNotIn("applied", response)
        self.assertTrue((self.gitdir / "HEAD.lock").exists())
        self.assertEqual(len(self.calls("merge", "apply")), 1)

    def test_correction_delivery_ack_and_answer_dedupe(self):
        self.prepare()
        args = dict(run_id=self.run["run_id"], assignment_id="worker-1", request_id="correct-1",
                    text="Answer: use the existing parser. $(this is goal data)")
        code, response = self.correction_request("correction", **args)
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["outcome"], "delivered")
        self.assertFalse(response["result"]["steered"])
        self.correction_request("answer", **dict(args, request_id="answer-1"))
        self.assertEqual(len(self.calls("steer", "submit")), 1)
        self.evidence.append(dict(self.evidence[-1], sequence=2, event="ack", outcome="acknowledged", steered=True))
        response = self.correction_request("answer", **args)[1]
        self.assertTrue(response["result"]["steered"])
        self.assertEqual(self.correction_request("correction", **dict(args, text="changed"))[1]["error"]["code"], "idempotency_conflict")

    def test_correction_requires_supported_live_scope_and_evidence(self):
        self.prepare()
        args = dict(run_id=self.run["run_id"], assignment_id="worker-1", request_id="correct-1", text="fix parser")
        self.agents[0]["argv"] = ["/opt/bin/codex", "exec"]
        self.assertEqual(self.correction_request("correction", **args)[1]["error"]["code"], "steering_unavailable")
        self.agents[0]["argv"] = GROK_ACP_ARGV.copy()
        self.missing_evidence = True
        self.assertEqual(self.correction_request("correction", **args)[1]["error"]["code"], "steering_unavailable")
        self.missing_evidence = False
        self.agents[0]["run_id"] = "other-run"
        self.assertEqual(self.correction_request("correction", **args)[1]["error"]["code"], "steering_unavailable")
        self.assertFalse(self.calls("steer", "submit"))

    def test_uncertain_correction_reconciles_native_evidence_without_resubmission(self):
        self.prepare()
        self.steer_timeout = True
        args = dict(run_id=self.run["run_id"], assignment_id="worker-1", request_id="correct-1", text="fix parser")
        self.assertEqual(self.correction_request("correction", **args)[1]["error"]["code"], "command_timeout")
        code, response = self.correction_request("correction", **args)
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["outcome"], "delivered")
        self.assertFalse(response["result"]["steered"])
        self.assertEqual(len(self.calls("steer", "submit")), 1)

    def test_questions_unavailable_and_legacy_cli_never_falls_through(self):
        self.prepare()
        code, response = self.request("questions", run_id=self.run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertFalse(response["result"]["available"])
        self.assertNotIn("questions", response["result"])
        self.legacy = True
        self.assertEqual(self.request("preview", run_id=self.run["run_id"], assignment_id="worker-1")[1]["error"]["code"], "native_unsupported")
        self.assertFalse(self.calls("merge", "preview"))
        self.assertEqual(self.correction_request("correction", run_id=self.run["run_id"], assignment_id="worker-1",
                                      request_id="correct", text="fix")[1]["error"]["code"], "native_unsupported")
        self.assertFalse(self.calls("steer", "submit"))


@unittest.skipUnless(sys.platform == 'linux' and os.getuid() != 0, 'non-root Linux operator tests')
class InboxRevisionTests(unittest.TestCase):
    request = ActionTests.request
    start = ActionTests.start
    db = ActionTests.db
    prepare = ActionTests.prepare
    calls = ActionTests.calls

    def setUp(self):
        ActionTests.setUp(self)
        # These are protocol fixtures; existing session tests cover real fsync.
        self.fsync.side_effect = lambda _: None
        self.prepare()
        # Native InboxScanReport/InboxItem DTOs (src/inbox.rs), including the
        # deliberate public_repo_path() marker rather than the invocation root.
        snapshot = {
            'version': 2, 'provider': 'github', 'repository_host': 'github.com',
            'repository_selector': 'example/project', 'repository_identity': '1' * 64,
            'kind': 'pull_request', 'number': 12, 'source_key': 'github_pr:12',
            'updated_at': '2026-11-30T00:00:00Z', 'state': 'OPEN',
            'head_oid': 'b' * 40, 'base_oid': 'a' * 40,
            'content_digest': '2' * 64, 'action_revision_digest': '3' * 64}
        # Native deterministic_digest: stable_checksum(domain + ordered DTO JSON).
        snapshot['digest'] = 'mars-v1-024dd1094518572e4a5656a63e2a5dda-620'
        self.item = {'item_id': 'pr-12', 'source_key': 'github_pr:12',
            'kind': 'pull_request', 'title': 'Repair failed check', 'source_snapshot': snapshot,
            'pull_request': {'number': 12, 'title': 'Repair failed check', 'labels': [],
                'updated_at': snapshot['updated_at'], 'head_ref': 'mars/fix', 'base_ref': 'main',
                'is_draft': False, 'source_trust': 'trusted_target_repository',
                'head_repository': 'example/project', 'changed_files': ['src/lib.rs'],
                'checks': [{'name': 'unit', 'status': 'completed', 'conclusion': 'failure', 'summary': 'unit failed'}],
                'review_feedback': {'requested_changes': False, 'reviewer_logins': [], 'summaries': []},
                'body_summary': '', 'body_truncated': False},
            'privacy': {'safe': True, 'reasons': [], 'redactions': {'total_replacements': 0, 'by_label': {}},
                'body_summary': '', 'body_truncated': False},
            'duplicate': {'duplicate': False, 'key': 'github_pr:12'}, 'selected': True}
        self.scan_report = {'version': 1, 'repo': '.', 'action_policy': 'github',
            'success': True, 'refused': False, 'github_enabled': True,
            'permission_mode': 'github_read', 'refusals': [], 'candidate_count': 1,
            'selected_count': 1, 'items': [self.item],
            'next_action': 'run mars inbox run with a stable run id'}
        self.repo_info = {'id': 99, 'full_name': 'example/project', 'permissions': {'push': True}, 'default_branch': 'main'}
        self.pr = {'number': 12, 'state': 'open', 'merged': False, 'draft': False,
                   'base': {'repo': {'id': 99}}, 'head': {'repo': {'id': 99}, 'sha': 'b' * 40, 'ref': 'mars/fix'}}
        self.branch_info = {'name': 'mars/fix', 'protected': False, 'commit': {'sha': 'b' * 40}}
        self.checks = {'total_count': 1, 'check_runs': [{'id': 321, 'head_sha': 'b' * 40, 'status': 'completed',
                        'conclusion': 'failure', 'name': 'PRIVATE PROVIDER', 'details_url': 'https://evil.invalid/execute'}]}
        self.scan_permission = 'github_read'
        original = self.host.respond

        def respond(argv):
            def result(value, code=0):
                return subprocess.CompletedProcess(argv, code, (value if isinstance(value, str) else json.dumps(value)).encode())
            if argv == [str(self.mars), '--help']:
                return result('Commands:\n  inbox  read\n  supervise  runs\n  merge  gates\n  steer  steer\n  agents  agents\n')
            if argv[0] == str(self.mars) and argv[1:3] == ['inbox', 'scan']:
                self.assertEqual(argv[3:], ['--github', '--permission', 'github_read', '--repo', str(self.repo), '--json'])
                return result(dict(self.scan_report, permission_mode=self.scan_permission))
            if argv[0] == '/usr/bin/gh':
                self.assertEqual(argv[1:7], ['api', '--hostname', 'github.com', '--method', 'GET', argv[-1]])
                prefix = 'repos/example/project'
                endpoint = argv[-1]
                if endpoint == prefix: return result(self.repo_info)
                if endpoint == prefix + '/pulls/12': return result(self.pr)
                if endpoint == prefix + '/branches/mars%2Ffix': return result(self.branch_info)
                if endpoint == prefix + '/commits/' + 'b' * 40 + '/check-runs?per_page=100': return result(self.checks)
                self.fail('Unexpected endpoint: ' + endpoint)
            return original(argv)
        self.host.respond = respond

    def scan(self):
        code, result = self.request('inbox_scan', project_path=str(self.repo))
        self.assertEqual(code, 0, result)
        return result['result']['items'][0]

    def revision(self, row, key='rev-1', **extra):
        return self.request('inbox_revision', **dict(dict(project_path=str(self.repo),
                            observation_id=row['observation_id'], request_id=key), **extra))

    def write_state(self, name, value, limit=SESSION.MAX_STATE):
        # New Path.write_text files inherit umask (0644 under hosted 022).
        # Use the real atomic writer so semantic refusals see valid private state.
        store = SESSION.Store(str(self.state))
        try:
            store.write(name, value, limit)
            self.assertEqual(store.read(name, limit), value)
        finally:
            store.close()
        info = (self.state / name).lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(info.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_nlink, 1)
        self.assertLessEqual(info.st_size, limit)
        self.assertFalse(list(self.state.glob('.new-*')))

    def test_exact_bound_read_and_click_uses_normal_admission_not_remote_update(self):
        row = self.scan()
        self.assertTrue(row['requestable'], row)
        self.assertEqual((row['run_id'], row['native_run_id'], row['attempt'], row['assignment_id']),
                         (self.run['run_id'], self.run['run_id'], 1, 'worker-1'))
        self.assertEqual(row['checks'], [{'id': 321, 'conclusion': 'failure'}])
        self.assertEqual(len(self.host.submissions), 1)
        code, result = self.revision(row)
        self.assertEqual(code, 0, result)
        self.assertEqual(result['result']['state'], 'submitted_unconfirmed')
        self.assertEqual(result['result']['run']['state'], 'running')
        launch = self.host.submissions[-1]
        self.assertIn('supervise', launch)
        self.assertIn('--from-goal', launch)
        self.assertNotIn('--runtime', launch)
        self.assertFalse(self.calls('inbox', 'resume-repair'))
        self.assertFalse(self.calls('steer', 'submit'))
        self.assertFalse(self.calls('merge', 'apply'))
        for argv in self.host.calls:
            self.assertFalse(any('evil.invalid' in a for a in argv))

    def test_native_public_repo_marker_is_exact_and_inventory_shape_is_required(self):
        self.assertTrue(self.scan()['requestable'])
        original = copy.deepcopy(self.scan_report)
        for patch in [
            {'repo': str(self.repo)}, {'repo': '/unrelated'}, {'repo': './'},
            {'repo': '../project'}, {'repo': None}, {'version': True},
            {'refusals': None}, {'candidate_count': 0}, {'candidate_count': True},
            {'selected_count': 0}, {'items': [None]},
            {'items': [dict(self.item, source_snapshot=[])]},
            {'items': [dict(self.item, pull_request=None)]},
            {'items': [dict(self.item, selected=1)]},
            {'action_policy': 'fake'}, {'next_action': None},
        ]:
            with self.subTest(patch=patch):
                self.scan_report = dict(original, **patch)
                code, response = self.request('inbox_scan', project_path=str(self.repo))
                self.assertEqual(code, 1, response)
                self.assertEqual(response['error']['code'], 'ci_read_unavailable')
        self.scan_report = original
        self.assertEqual(len(self.host.submissions), 1)

    def test_revision_service_identity_is_checked_before_any_host_command(self):
        code, scan = self.request('inbox_scan', project_path=str(self.repo))
        self.assertEqual(code, 0, scan)
        row = scan['result']['items'][0]
        identity = scan['service_id']
        self.assertRegex(identity, r'^s-[0-9a-f]{64}$')
        before = list(self.host.calls)
        for foreign in ('unsafe', 's-' + '0' * 64):
            code, response = self.revision(row, expected_service_id=foreign)
            self.assertEqual(code, 1, response)
            self.assertEqual(response['error']['code'], 'service_mismatch')
            self.assertEqual(response['service_id'], identity)
            self.assertEqual(self.host.calls, before)
        code, response = self.revision(row, expected_service_id=identity)
        self.assertEqual(code, 0, response)
        self.assertEqual(response['service_id'], identity)
        self.assertEqual(response['result']['observation_id'], row['observation_id'])
        self.assertEqual(len(self.host.submissions), 2)

    def test_replay_new_request_id_and_transport_failure_never_repeat_dispatch(self):
        row = self.scan()
        self.host.timeout_after_submission = True
        self.assertEqual(self.revision(row)[1]['error']['code'], 'command_timeout')
        self.pr['head']['sha'] = 'd' * 40  # Replay reconciles old reservation, not a new head.
        code, first = self.revision(row)
        self.assertEqual(code, 0, first)
        code, second = self.revision(row, 'rev-2')
        self.assertEqual(code, 0, second)
        self.assertEqual(first['result']['run']['run_id'], second['result']['run']['run_id'])
        self.assertEqual(len(self.host.submissions), 2)  # original + one revision

    def test_stale_check_head_permissions_protection_and_owner_refuse_before_submission(self):
        for change, expected in [
            (lambda: self.pr['head'].update(sha='d' * 40), 'ci_stale_head'),
            (lambda: self.checks['check_runs'][0].update(head_sha='d' * 40), 'ci_identity_mismatch'),
            (lambda: self.repo_info['permissions'].update(push=False), 'ci_permission_denied'),
            (lambda: self.branch_info.update(protected=True), 'ci_protected_ref'),
            (lambda: self.repo_info.pop('default_branch'), 'ci_protected_ref'),
            (lambda: self.checks.update(total_count=101), 'ci_read_unavailable'),
        ]:
            saved = copy.deepcopy((self.pr, self.repo_info, self.branch_info, self.checks))
            row = self.scan()
            change()
            response = self.revision(row)[1]
            self.assertEqual(response['error']['code'], expected, response)
            self.assertFalse(self.scan()['requestable'])
            self.pr, self.repo_info, self.branch_info, self.checks = saved
        row = self.scan()
        self.final['publishable'] = False
        self.assertEqual(self.revision(row)[1]['error']['code'], 'ci_ownership_unavailable')
        self.assertEqual(len(self.host.submissions), 1)

    def test_github_read_failure_has_an_explicit_unavailable_reason(self):
        original = self.host.respond
        def unavailable(argv):
            if argv[0] == '/usr/bin/gh':
                raise SESSION.Refusal('command_unavailable', 'PRIVATE PROVIDER')
            return original(argv)
        self.host.respond = unavailable
        row = self.scan()
        self.assertFalse(row['requestable'])
        self.assertEqual(row['reason'], 'ci_read_unavailable')
        self.assertEqual(len(self.host.submissions), 1)

    def test_cross_workspace_unknown_fields_and_unverified_backend_mode(self):
        row = self.scan()
        response = self.revision(row, project_path='/other/workspace')[1]
        self.assertEqual(response['error']['code'], 'repository_mismatch')
        self.assertEqual(self.revision(row, text='execute this')[1]['error']['code'], 'invalid_request')
        self.assertEqual(self.revision(dict(row, observation_id='ci-' + '0' * 64))[1]['error']['code'], 'ci_unknown_observation')
        self.scan_permission = 'github_full'
        response = self.request('inbox_scan', project_path=str(self.repo))[1]
        self.assertEqual(response['error']['code'], 'ci_read_unavailable')
        self.assertEqual(len(self.host.submissions), 1)

    def test_source_attempt_change_and_opaque_workspace_copy_are_refused(self):
        row = self.scan()
        binding_path = self.state / (row['observation_id'] + '.json')
        bound = json.loads(binding_path.read_text())
        bound['owner']['attempt'] = 2
        # A copied/tampered binding cannot keep its old digest identity.
        self.write_state(binding_path.name, bound)
        self.assertEqual(self.revision(row)[1]['error']['code'], 'ci_unknown_observation')
        self.assertEqual(len(self.host.submissions), 1)

    def test_attempt_generation_change_refuses_admission(self):
        row = self.scan()
        run_id = self.run['run_id']
        saved = json.loads((self.state / (run_id + '.attempt-1.json')).read_text())
        saved['number'] = 2
        self.write_state(run_id + '.attempt-2.json', saved, SESSION.MAX_ATTEMPT)
        self.write_state(run_id + '.head.json', {'attempt': 2}, SESSION.MAX_HEAD)
        self.assertEqual(self.revision(row)[1]['error']['code'], 'ci_stale_owner')
        self.assertEqual(len(self.host.submissions), 1)

    def test_explicit_operator_windows_root_mapping_is_pinned_and_workspace_scoped(self):
        self.state = self.base / 'mapped-state'
        self.argv += ['--state-dir', str(self.state), '--inbox-project-root', 'C:/code/project']
        run = self.start(request_id='mapped-source')
        final = copy.deepcopy(self.final)
        final['run_id'] = run['run_id']
        self.host.statuses[run['run_id']] = dict(self.host.statuses[self.run['run_id']], final_report=final)
        code, response = self.request('inbox_scan', project_path='C:/code/project')
        self.assertEqual(code, 0, response)
        row = response['result']['items'][0]
        self.assertTrue(row['requestable'], row)
        self.assertEqual(response['result']['project_path'], 'C:/code/project')
        self.assertEqual(self.request('inbox_scan', project_path='C:/code/other')[1]['error']['code'], 'repository_mismatch')
        self.assertEqual(self.request('inbox_scan', project_path=str(self.repo))[1]['error']['code'], 'repository_mismatch')
        code, response = self.request('inbox_revision', project_path='C:/code/project', observation_id=row['observation_id'], request_id='mapped-revision')
        self.assertEqual(code, 0, response)
        self.assertEqual(response['result']['project_path'], 'C:/code/project')
        self.argv += ['--inbox-project-root', 'C:/code/other']
        self.assertEqual(self.request('inbox_revision', project_path='C:/code/other', observation_id=row['observation_id'], request_id='mapped-revision')[1]['error']['code'], 'ci_unknown_observation')

    def test_valid_digest_from_foreign_service_domain_cannot_admit(self):
        row = self.scan()
        bound = json.loads((self.state / (row['observation_id'] + '.json')).read_text())
        bound['domain']['runtime_root_id'] = 'foreign'
        foreign_id = 'ci-' + SESSION.digest(bound)
        self.write_state(foreign_id + '.json', bound)
        retained = json.loads((self.state / (foreign_id + '.json')).read_text())
        self.assertEqual(foreign_id, 'ci-' + SESSION.digest(retained))
        self.assertNotEqual(foreign_id, row['observation_id'])
        self.assertEqual(self.revision(dict(row, observation_id=foreign_id))[1]['error']['code'], 'ci_unknown_observation')
        self.assertEqual(len(self.host.submissions), 1)

    def test_unsafe_observation_permissions_and_hardlinks_refuse_admission(self):
        row = self.scan()
        path = self.state / (row['observation_id'] + '.json')
        original = path.read_bytes()
        alias = self.base / 'observation-hardlink'
        for unsafe in ('permissions', 'hardlink'):
            with self.subTest(unsafe=unsafe):
                if unsafe == 'permissions':
                    path.chmod(0o644)
                else:
                    os.link(path, alias)
                    self.assertEqual(path.stat().st_nlink, 2)
                try:
                    code, response = self.revision(row)
                    self.assertEqual(code, 1, response)
                    self.assertEqual(response['error']['code'], 'unsafe_state', response)
                    self.assertEqual(path.read_bytes(), original)
                    self.assertEqual(len(self.host.submissions), 1)
                finally:
                    if unsafe == 'permissions':
                        path.chmod(0o600)
                    else:
                        alias.unlink()

    def test_ineligible_or_ambiguous_source_does_not_offer_revision(self):
        self.final['assignment_traceability'].append(copy.deepcopy(self.final['assignment_traceability'][0]))
        self.assertEqual(self.scan()['reason'], 'ci_ownership_unavailable')
        self.assertEqual(len(self.host.submissions), 1)


@unittest.skipUnless(os.environ.get("WORKBENCH_TEST_MARS"), "set WORKBENCH_TEST_MARS to an existing native executable")
class RealCliTests(unittest.TestCase):
    """Exercise native evidence refusals in an isolated disposable repository.

    No runtime, account, model, network, host configuration, or credential access.
    Successful production apply requires an already-authenticated Worker run;
    these tests never create fake acceptance or manufacture signing material.
    """
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="workbench-native-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "repo"
        self.mars = str(Path(os.environ["WORKBENCH_TEST_MARS"]).resolve())
        self.env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                    "TMPDIR": str(self.base)}
        for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            if name in os.environ:
                self.env[name] = os.environ[name]
        self.run_cli([self.mars, "init", "--repo", str(self.repo),
                      "--initial-branch", "workbench/integration", "--json"])
        self.file = self.repo / "unit.txt"
        self.file.write_text("old\n")
        exclude = self.repo / ".git/info/exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        exclude.write_text(".mars/\n")
        self.git("add", "--all")
        self.git("-c", "user.name=Workbench Fixture", "-c", "user.email=fixture@invalid",
                 "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-m", "fixture")

    def run_cli(self, argv):
        try:
            result = subprocess.run(argv, cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False)
        except subprocess.TimeoutExpired:
            self.skipTest("native prerequisite command unavailable: local I/O exceeded 45 seconds")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[:1000])
        return result

    def git(self, *args):
        return self.run_cli(["/usr/bin/git", "-C", str(self.repo), *args])

    def native(self, operation, extra=(), success=True):
        argv = [self.mars, "merge", operation, "worker-1", "--repo", str(self.repo),
                "--claim=unit.txt", "--require-validation", "--block-megafiles",
                "--local-git-timeout-seconds", "10", "--json", *extra]
        result = subprocess.run(argv, cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode(errors="replace")[:1000])
        return json.loads(result.stdout)

    def test_real_native_merge_gates_or_environment_refusal(self):
        result = subprocess.run([self.mars, "worktree", "create", "worker-1", "--repo", str(self.repo),
                                 "--worktree-root", str(self.base / "lanes"), "--json"],
                                cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
        if result.returncode:
            self.assertTrue(any(reason in result.stderr for reason in (
                b"no trusted root-owned, non-writable executable",
                b"not inside a delegated systemd user manager",
                b"worktree status exhausted its total time budget")), result.stderr.decode(errors="replace")[:1000])
            self.assertEqual(self.file.read_text(), "old\n")
            self.assertEqual(self.git("status", "--porcelain").stdout, b"")
            reason = ("trusted Git unavailable" if b"no trusted root-owned" in result.stderr
                      else "delegated systemd user manager unavailable" if b"not inside a delegated systemd user manager" in result.stderr
                      else "bounded worktree-status budget exhausted")
            print("native merge unavailable: " + reason, file=sys.stderr)
            # Some sandboxes lack user delegation, remap UIDs, or exhaust the
            # bounded-status scratch bootstrap budget. Preserve these native
            # gates; an environment refusal is not a successful merge/apply test.
            self.skipTest("native merge prerequisite refused: " + reason)
        self.lane = Path(json.loads(result.stdout)["path"])
        (self.lane / "unit.txt").write_text("new\n")
        preview = self.native("preview")
        self.assertEqual(preview["freshness_watermark"]["version"], 2)
        self.assertEqual(preview["candidate"]["validation_binding"]["agent_id"], "worker-1")
        self.assertEqual(preview["safety"]["readiness"]["status"], "blocked")
        reviewed = self.base / "reviewed.json"
        reviewed.write_text(json.dumps(preview))
        lock = self.repo / ".git/HEAD.lock"
        lock.write_text("")
        try:
            report = self.native("apply", ["--reviewed-watermark", str(reviewed)], success=False)
        finally:
            lock.unlink()
        self.assertFalse(report["applied"])
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(self.file.read_text(), "old\n")
        (self.lane / "unit.txt").write_text("changed after review\n")
        refused = self.native("apply", ["--reviewed-watermark", str(reviewed)], success=False)
        self.assertFalse(refused["applied"])
        self.assertEqual(refused["status"], "refused")
        self.assertEqual(refused["review_binding_status"], "substituted")
        self.assertIn("candidate_snapshot", refused["refusal"]["axes"])
        self.assertEqual(self.file.read_text(), "old\n")
        self.assertEqual(self.git("status", "--porcelain").stdout, b"")
        print("native merge exercised: missing validation and changed candidate refusals", file=sys.stderr)

    def test_real_native_policy_validation_apply_and_later_edit(self):
        """Real merge component: no fabricated supervise/reviewer acceptance.

        Full adapter apply additionally needs an existing authenticated accepted
        Worker run. This fixture exercises its real native command/receipt path.
        """
        from types import SimpleNamespace
        command = '/usr/bin/test "$(/usr/bin/cat unit.txt)" = new'
        service = SimpleNamespace(
            args=SimpleNamespace(mars=self.mars, repo=str(self.repo), apply_branch="workbench/integration"),
            validation_commands=[command], action_decode=SESSION.decode,
            action_directory=SESSION.directory,
            binding={"repository": {"gitdir": str(self.repo / ".git")}})

        def invoke(argv, **options):
            result = subprocess.run(argv, cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=options.get("timeout", 45), check=False)
            return result.returncode, result.stdout.decode()

        service.action_invoke = invoke
        def mutate(argv, **options):
            with patch.dict(os.environ, self.env, clear=True):
                return SESSION.invoke_mutation(argv, **options)
        service.action_mutate = mutate
        service.preflight = lambda: SESSION.Service.preflight(service)
        service.native_command = lambda argv, **options: SESSION.Service.native_command(service, argv, **options)
        actions = SESSION.ACTIONS.Actions(service)
        result = subprocess.run([self.mars, "worktree", "create", "worker-1", "--repo", str(self.repo),
                                 "--worktree-root", str(self.base / "lanes"), "--json"],
                                cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
        if result.returncode:
            reasons = (b"no trusted root-owned, non-writable executable",
                       b"not inside a delegated systemd user manager",
                       b"worktree status exhausted its total time budget")
            self.assertTrue(any(r in result.stderr for r in reasons), result.stderr.decode(errors="replace")[:1000])
            self.assertEqual(self.file.read_text(), "old\n")
            self.assertEqual(self.git("status", "--porcelain").stdout, b"")
            self.skipTest("native positive component prerequisite refused: " + result.stderr.decode(errors="replace")[:240])
        lane = Path(json.loads(result.stdout)["path"])
        (lane / "unit.txt").write_text("new\n")

        def preview():
            return actions.native(actions.merge_argv("preview", "worker-1", ["unit.txt"]))[1]

        def apply(review):
            reviewed = self.base / "native-reviewed.json"
            reviewed.write_text(json.dumps(review))
            argv = actions.merge_argv("apply", "worker-1", ["unit.txt"])
            argv += ["--reviewed-watermark", str(reviewed)]
            with actions.head_lock() as lease:
                actions.guard("refs/heads/workbench/integration", review["candidate"]["validation_binding"]["primary_head"])
                lease["dispatched"] = True
                code, receipt = actions.native(argv, allow_failure=True, mutation=True)
                # Check the unmodified native receipt, including candidate and
                # known-command intent; never manufacture a passed envelope.
                actions.check_apply_report(code, receipt, {"preview": review})
                receipt_path = self.base / "native-receipt.json"
                receipt_path.write_text(json.dumps(receipt))
                self.assertEqual(json.loads(receipt_path.read_text()), receipt)
                lease["confirmed"] = True
            return code, receipt

        review = preview()
        self.assertEqual(review["review_intent"]["candidate_validation_commands"], [command])
        self.assertFalse(review["safety"]["validation_required"])
        head = self.git("rev-parse", "HEAD").stdout
        code, receipt = apply(review)
        self.assertEqual(code, 0)
        self.assertTrue(receipt["applied"])
        self.assertEqual(receipt["preview"]["safety"]["validation_evidence"]["binding_status"], "bound")
        self.assertTrue(all(r["status"] == "passed" for r in receipt["preview"]["candidate"]["validations"]))
        self.assertEqual(self.file.read_text(), "new\n")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, head)
        self.assertFalse((self.repo / ".git/HEAD.lock").exists())
        # Reset only this disposable fixture, then edit after real validation.
        self.git("reset", "--hard", "HEAD")
        (lane / "unit.txt").write_text("broken after validation\n")
        _, stale = apply(review)
        self.assertEqual(stale["review_binding_status"], "stale")
        self.assertFalse(stale["applied"])
        self.assertEqual(self.file.read_text(), "old\n")
        # A fresh preview of the edited snapshot cannot reuse the old pass:
        # native reruns the known command and refuses the failing candidate.
        code, failed = apply(preview())
        self.assertNotEqual(code, 0)
        self.assertFalse(failed["applied"])
        self.assertEqual(failed["status"], "blocked")
        self.assertEqual(failed["preview"]["safety"]["validation"]["status"], "failed")
        self.assertEqual(self.file.read_text(), "old\n")
        self.assertFalse((self.repo / ".git/HEAD.lock").exists())
        print("native positive component: isolated validation/apply, stale receipt refusal, later edit fails validation", file=sys.stderr)

    def test_real_steer_unknown_target_refusal_when_advertised(self):
        help_text = self.run_cli([self.mars, "--help"]).stdout.decode()
        if "\n  steer " not in help_text:
            self.skipTest("installed native CLI does not advertise steer; do not invoke an unknown command")
        import time
        run_id = "wb-" + "2" * 32
        request = {"version": 1, "action_id": "fixture-correction", "run_id": run_id,
                   "assignment_id": "absent-worker", "actor": {"kind": "operator", "agent_id": "fixture-operator"},
                   "action": {"type": "inject_corrective_input", "message": "fixture correction"},
                   "deadline_unix_ms": int(time.time() * 1000) + 60000}
        path = self.base / "request.json"
        path.write_text(json.dumps(request))
        try:
            result = subprocess.run([self.mars, "steer", "submit", str(path), "--repo", str(self.repo), "--json"],
                                    cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, check=False)
        except subprocess.TimeoutExpired:
            self.skipTest("native steering evidence unavailable: local state I/O exceeded 90 seconds")
        self.assertNotEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertEqual(report["refusal"], "unknown_target")
        self.assertFalse(report["steered"])
        evidence = json.loads(self.run_cli([self.mars, "steer", "evidence", run_id,
                                            "--repo", str(self.repo), "--json"]).stdout)
        self.assertTrue(any(e["action_id"] == request["action_id"] and e["event"] == "refuse" for e in evidence))

    def test_real_unsigned_source_report_is_not_authenticated_evidence(self):
        run_id = "wb-" + "1" * 32
        report_path = self.repo / ".mars/o2/runs" / run_id / "reports/supervisor-final.json"
        report_path.parent.mkdir(parents=True)
        report_path.write_text(json.dumps({"run_id": run_id, "accepted": True, "success": True}))
        result = subprocess.run([self.mars, "supervise", "status", run_id,
                                 "--repo", str(self.repo), "--json"], cwd=self.base, env=self.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=False)
        if result.returncode == 0:
            status = json.loads(result.stdout)
            self.assertFalse(status["final_report_exists"])
            self.assertIsNone(status.get("final_report"))
        else:
            self.assertNotEqual(result.returncode, 0)

    def test_real_git_head_lock_blocks_protected_branch_switch(self):
        lock = self.repo / ".git/HEAD.lock"
        lock.write_text("")
        try:
            result = subprocess.run(["/usr/bin/git", "-C", str(self.repo), "symbolic-ref", "HEAD", "refs/heads/main"],
                                    cwd=self.base, env=self.env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.git("symbolic-ref", "HEAD").stdout.strip(), b"refs/heads/workbench/integration")
        finally:
            lock.unlink()


if __name__ == "__main__":
    unittest.main()
