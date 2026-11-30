"""Integration regressions use real private state and in-process OS command fixtures.

No systemd units, agent CLIs, accounts, network, or other sessions are touched.
"""
import concurrent.futures
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "workbench_session", Path(__file__).resolve().parents[1] / "workbench-session.py")
SESSION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SESSION)


class Host:
    def __init__(self, repo, gitdir, maco):
        self.repo, self.gitdir, self.maco = str(repo), str(gitdir), str(maco)
        self.units = {}
        self.calls = []
        self.submissions = []
        self.statuses = {}
        self.timeout_after_submission = False
        self.reject_submission = False
        self.linger = "yes"
        self.guard = threading.Lock()

    def run(self, argv, **kwargs):
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert "shell" not in kwargs
        with self.guard:
            self.calls.append(argv)
            return self.respond(argv)

    def respond(self, argv):
        def result(code=0, text=""):
            return subprocess.CompletedProcess(argv, code, text.encode())
        if argv[0] == SESSION.GIT:
            if "--show-toplevel" in argv:
                return result(text=self.repo)
            if "--absolute-git-dir" in argv:
                return result(text=self.gitdir)
            if "get-url" in argv:
                return result(text="git@github.com:Example/Project.git")
        if argv[0] == SESSION.LOGINCTL:
            return result(text=self.linger)
        if argv[0] == SESSION.SYSTEMD_RUN:
            self.submissions.append(argv)
            if self.reject_submission:
                return result(1, "PRIVATE PROVIDER ERROR")
            unit = next(a.split("=", 1)[1] for a in argv if a.startswith("--unit="))
            desc = next(a.split("=", 1)[1] for a in argv if a.startswith("--description="))
            self.units[unit] = {
                "Description": desc, "Transient": "yes", "LoadState": "loaded",
                "ActiveState": "active", "SubState": "running", "Result": "success",
                "ExecMainCode": "0", "ExecMainStatus": "0",
                "ExecMainStartTimestampMonotonic": "12345", "InvocationID": "a" * 32,
            }
            if self.timeout_after_submission:
                self.timeout_after_submission = False
                raise subprocess.TimeoutExpired(argv, 45, output=b"SECRET")
            return result()
        if argv[0] == SESSION.SYSTEMCTL:
            if "--property=Version" in argv:
                return result(text="Version=256")
            unit = argv[-1]
            if "stop" in argv:
                self.units.pop(unit, None)  # transient units may be GC'd after stop
                return result()
            props = self.units.get(unit, {"LoadState": "not-found"})
            return result(text="\n".join(k + "=" + v for k, v in props.items()))
        if argv[0] == self.maco and argv[1:3] == ["supervise", "status"]:
            run_id = argv[3]
            status = self.statuses.get(run_id)
            if status is None:
                return result(1, "SECRET DIAGNOSTIC")
            return result(text=json.dumps(dict(status, run_id=run_id)))
        raise AssertionError("Unexpected command: %r" % argv)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Some sandbox fixtures remap the filesystem administrator's UID.
        admin = patch.object(SESSION, "ADMIN_UID", os.stat("/").st_uid)
        admin.start()
        self.addCleanup(admin.stop)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.gitdir = self.repo / ".git"
        self.gitdir.mkdir()
        self.maco = self.base / "maco"
        self.maco.write_text("trusted installed fixture, never executed")
        self.maco.chmod(0o700)
        self.config = self.base / "machine-global.json"
        self.config.write_text('{"reviewed":true}')
        self.config.chmod(0o600)
        self.state = self.base / "state"
        self.argv = ["--repo", str(self.repo), "--github-repo", "Example/Project",
                     "--maco", str(self.maco), "--state-dir", str(self.state),
                     "--machine-global-config", str(self.config),
                     "--machine-global-runtime-root-id", "runtime"]
        self.host = Host(self.repo, self.gitdir, self.maco)
        self.mock = patch.object(SESSION.subprocess, "run", self.host.run)
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def request(self, command, **fields):
        output = io.StringIO()
        code = SESSION.main(self.argv, io.StringIO(json.dumps(
            dict(version=1, command=command, **fields))), output)
        raw = output.getvalue()
        self.assertNotIn("SECRET", raw)
        self.assertNotIn("PRIVATE PROVIDER", raw)
        return code, json.loads(raw)

    def start(self, **fields):
        code, response = self.request("start", **dict({"request_id": "start-1", "task": "Fix parser"}, **fields))
        self.assertEqual(code, 0, response)
        return response["result"]

    def db(self):
        return json.loads((self.state / "registry.json").read_text())

    def test_reconnect_and_duplicate_starts_never_launch_second_attempt(self):
        first = self.start()
        second = self.start()
        third = self.start(request_id="another-id")
        self.assertEqual(first["run_id"], second["run_id"])
        self.assertEqual(first["run_id"], third["run_id"])
        self.assertEqual(len(self.host.submissions), 1)
        code, listed = self.request("list")
        self.assertEqual(code, 0)
        self.assertEqual(len(listed["result"]["runs"]), 1)
        argv = self.host.submissions[0]
        for prop in ("Delegate=yes", "RemainAfterExit=yes", "Restart=no", "KillMode=control-group"):
            self.assertIn("--property=" + prop, argv)
        self.assertNotIn("--scope", argv)
        self.assertNotIn("--runtime", argv)
        self.assertNotIn("--allow-primary-worktree", argv)
        self.assertNotIn("--force-live-run", argv)
        self.assertNotIn("--wait", argv)

    def test_concurrent_clients_share_atomic_idempotency(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.start(), range(2)))
        self.assertEqual(results[0]["run_id"], results[1]["run_id"])
        self.assertEqual(len(self.host.submissions), 1)

    def test_disconnect_after_submission_reconciles_without_relaunch(self):
        self.host.timeout_after_submission = True
        code, response = self.request("start", request_id="lost", task="Fix parser")
        self.assertEqual(code, 1)
        self.assertEqual(response["error"]["code"], "command_timeout")
        self.assertEqual(len(self.db()["runs"]), 1)
        self.assertIn(response["error"]["run_id"], self.db()["runs"])
        run = self.start(request_id="lost")
        self.assertEqual(run["state"], "running")
        self.assertEqual(len(self.host.submissions), 1)

    def test_unsubmitted_crash_and_manager_loss_are_uncertain_never_replayed(self):
        self.host.reject_submission = True
        run = self.start()
        self.assertEqual(run["state"], "unknown")
        self.assertFalse(run["terminal"])
        self.host.reject_submission = False
        self.start()
        self.assertEqual(len(self.host.submissions), 1)
        code, response = self.request("retry", run_id=run["run_id"], request_id="retry")
        self.assertEqual(code, 1)
        self.assertEqual(response["error"]["code"], "retry_unavailable")

    def test_failure_is_real_exit_and_durable_after_unit_gc(self):
        run = self.start()
        props = self.host.units[run["unit"]]
        props.update(ActiveState="failed", SubState="failed", Result="exit-code", ExecMainCode="1", ExecMainStatus="7")
        code, status = self.request("status", run_id=run["run_id"])
        self.assertEqual(code, 0)
        self.assertEqual(status["result"]["state"], "failed")
        self.assertTrue(status["result"]["terminal"])
        self.assertEqual(status["result"]["exec_main_status"], "7")
        self.assertFalse(status["result"]["maco"]["available"])
        self.host.units.clear()
        self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "failed")

    def test_cancel_only_owned_verified_unit_without_pid_or_shell(self):
        run = self.start()
        code, status = self.request("cancel", run_id=run["run_id"])
        self.assertEqual(code, 0)
        self.assertTrue(status["result"]["stop_confirmed"])
        self.assertEqual(status["result"]["state"], "stopped")
        stops = [a for a in self.host.calls if "stop" in a]
        self.assertEqual(stops, [[SESSION.SYSTEMCTL, "--user", "stop", "--", run["unit"]]])
        self.request("cancel", run_id=run["run_id"])
        self.assertEqual(len([a for a in self.host.calls if "stop" in a]), 1)
        code, response = self.request("cancel", run_id="wb-" + "0" * 32)
        self.assertEqual(response["error"]["code"], "unknown_run")

    def test_stale_unit_invocation_and_description_are_never_stopped(self):
        run = self.start()
        props = self.host.units[run["unit"]]
        for field, value in (("InvocationID", "b" * 32), ("Description", "different run")):
            before = dict(props)
            props[field] = value
            code, response = self.request("cancel", run_id=run["run_id"])
            self.assertEqual(code, 1)
            self.assertEqual(response["error"]["code"], "stale_unit")
            props.clear()
            props.update(before)
        self.assertFalse(any("stop" in a for a in self.host.calls))

    def test_input_scoping_injection_conflict_and_operator_text(self):
        for issue in ({"owner": "Other", "repo": "Project", "number": 1},
                      {"owner": "Example", "repo": "Project", "number": True},
                      {"owner": "Example", "repo": "../bad", "number": 1},
                      {"owner": "Example", "repo": "Project", "number": "1; touch /tmp/x"}):
            code, _ = self.request("start", request_id="issue", issue=issue)
            self.assertEqual(code, 1)
        self.assertEqual(len(self.host.submissions), 0)
        text = "--runtime fake; $(touch /tmp/DO-NOT-CREATE) `id`\nhello"
        run = self.start(task=text)
        self.assertNotIn(text, self.host.submissions[0])
        self.assertIn(text, (self.state / (run["run_id"] + ".goal")).read_text())
        code, response = self.request("start", request_id="start-1", task="different")
        self.assertEqual(response["error"]["code"], "idempotency_conflict")
        code, _ = self.request("start", request_id="argv", task="x", argv=["/bin/sh"])
        self.assertEqual(code, 1)
        self.assertEqual(len(self.host.submissions), 1)
        code, issue = self.request("start", request_id="issue", issue={"owner": "example", "repo": "project", "number": 42})
        self.assertEqual(code, 0)
        self.assertIn("https://github.com/example/project/issues/42", (
            self.state / (issue["result"]["run_id"] + ".goal")).read_text())

    def test_state_symlinks_hardlinks_permissions_and_ancestor_symlinks(self):
        self.state.mkdir(mode=0o700)
        target = self.base / "untouched"
        target.write_text("intact")
        registry = self.state / "registry.json"
        registry.symlink_to(target)
        self.assertEqual(self.request("list")[0], 1)
        registry.unlink()
        os.link(target, registry)
        self.assertEqual(self.request("list")[0], 1)
        self.assertEqual(target.read_text(), "intact")
        registry.unlink()
        self.state.chmod(0o755)
        self.assertEqual(self.request("list")[0], 1)
        self.state.chmod(0o700)
        alias = self.base / "alias"
        alias.symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            SESSION.Store(str(alias / "state"))

    def test_stale_repository_executable_and_config_identity(self):
        self.start()
        self.maco.write_text("different installed build")
        code, response = self.request("list")
        self.assertEqual(response["error"]["code"], "stale_identity")
        self.maco.write_text("trusted installed fixture, never executed")
        self.config.write_text("different config")
        self.assertEqual(self.request("list")[1]["error"]["code"], "stale_identity")
        self.config.write_text('{"reviewed":true}')
        self.gitdir.rename(self.repo / ".git-old")
        self.gitdir.mkdir()
        self.assertEqual(self.request("list")[1]["error"]["code"], "stale_identity")
        self.assertEqual(len(self.host.submissions), 1)

    def test_no_linger_refuses_before_side_effect(self):
        self.host.linger = "no"
        code, response = self.request("start", request_id="start", task="x")
        self.assertEqual(response["error"]["code"], "persistence_unavailable")
        self.assertFalse(self.host.submissions)
        self.assertFalse(self.db()["runs"])

    def test_untrusted_installation_and_lock_files_refuse_before_dispatch(self):
        for path in ("/tmp/${HOME}/maco", "/tmp/%n/maco", "/tmp/control\n/maco"):
            with self.assertRaises(SESSION.Refusal):
                SESSION.identity(path, executable=True)
        self.base.chmod(0o777)
        self.assertEqual(self.request("list")[0], 1)
        self.base.chmod(0o700)
        actual = self.base / "actual-maco"
        self.maco.rename(actual)
        self.maco.symlink_to(actual)
        self.assertEqual(self.request("list")[0], 1)
        self.maco.unlink()
        actual.rename(self.maco)
        self.state.mkdir(mode=0o700)
        target = self.base / "untouched-lock"
        target.write_text("intact")
        (self.state / "lock").symlink_to(target)
        self.assertEqual(self.request("list")[0], 1)
        self.assertEqual(target.read_text(), "intact")
        self.assertFalse(self.host.submissions)

    def test_reboot_without_terminal_observation_never_guesses_completion(self):
        run = self.start()
        data = self.db()
        data["runs"][run["run_id"]]["attempts"][-1]["boot_id"] = "old-boot"
        (self.state / "registry.json").write_text(json.dumps(data))
        code, response = self.request("status", run_id=run["run_id"])
        self.assertEqual(code, 0)
        self.assertEqual(response["result"]["state"], "unknown")
        self.assertFalse(response["result"]["terminal"])
        self.start()
        self.assertEqual(len(self.host.submissions), 1)

    def test_retry_only_native_safe_finalization_and_deduplicates(self):
        run = self.start()
        self.host.statuses[run["run_id"]] = {"lifecycle": "resumable", "final_report_exists": False}
        self.assertEqual(self.request("retry", run_id=run["run_id"], request_id="retry")[0], 1)
        self.host.units[run["unit"]].update(ActiveState="failed", SubState="failed", Result="exit-code")
        code, response = self.request("retry", run_id=run["run_id"], request_id="retry")
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["attempt"], 2)
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.maco)) + 1:][:3], ["supervise", "resume", run["run_id"]])
        self.assertNotIn("run", argv)
        self.assertEqual(self.request("retry", run_id=run["run_id"], request_id="retry")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)

    def test_review_is_native_exact_source_assignment_not_fake_pr_review(self):
        run = self.start()
        self.assertEqual(self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")[0], 1)
        self.host.statuses[run["run_id"]] = {"lifecycle": "finalized", "final_report_exists": True,
                                               "final_report": {"runtime": "codex", "success": False}}
        code, response = self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")
        self.assertEqual(code, 0, response)
        self.assertNotEqual(response["result"]["run_id"], run["run_id"])
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.maco)) + 1:][:6],
                         ["supervise", "re-audit", run["run_id"], "worker-1", "--runtime", "codex"])
        self.assertNotIn("review", argv)
        self.assertEqual(self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)
        code, response = self.request("correction", run_id=run["run_id"], text="change target")
        self.assertEqual(response["error"]["code"], "unsupported")

    def test_duplicate_json_keys_rejected_without_os_commands(self):
        output = io.StringIO()
        code = SESSION.main(self.argv, io.StringIO('{"version":1,"command":"list","command":"start"}'), output)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "invalid_json")
        self.assertFalse(self.host.calls)


if __name__ == "__main__":
    unittest.main()
