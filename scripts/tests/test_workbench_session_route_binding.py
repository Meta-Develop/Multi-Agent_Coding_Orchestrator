"""Integration regressions use real private state and in-process OS command fixtures.

No systemd units, agent CLIs, accounts, network, or other sessions are touched.
"""
import concurrent.futures
import contextlib
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "workbench_session", Path(__file__).resolve().parents[1] / "workbench-session.py")
SESSION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SESSION)


class Host:
    def __init__(self, repo, gitdir, mars):
        self.repo, self.gitdir, self.mars = str(repo), str(gitdir), str(mars)
        self.units = {}
        self.calls = []
        self.submissions = []
        self.statuses = {}
        self.timeout_after_submission = False
        self.reject_submission = False
        self.linger = "yes"
        self.guard = threading.Lock()

    def invoke(self, argv, timeout=30):
        with self.guard:
            self.calls.append(argv)
            try:
                result = self.respond(argv)
            except subprocess.TimeoutExpired:
                raise SESSION.Refusal("command_timeout", "Local command timed out; dispatch may be uncertain.")
        SESSION.require(len(result.stdout) <= SESSION.MAX_BYTES, "output_limit", "Output exceeded limit.")
        return result.returncode, result.stdout.decode()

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
        if argv[0] == SESSION.SYSTEMD_RUN and "--scope" in argv:
            self.calls.append(argv[argv.index("--") + 1:])
            return self.respond(argv[argv.index("--") + 1:])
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
        if argv[0] == self.mars and argv[1:] == ["--help"]:
            return result(text="Commands:\n  supervise  runs\n")
        if argv[0] == self.mars and argv[1:3] == ["supervise", "status"]:
            run_id = argv[3]
            status = self.statuses.get(run_id)
            if status is None:
                return result(1, "SECRET DIAGNOSTIC")
            return result(text=json.dumps(dict(status, run_id=run_id)))
        raise AssertionError("Unexpected command: %r" % argv)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class RouteBindingTests(unittest.TestCase):
    def setUp(self):
        # These protocol fixtures use real private state; crash durability is tested
        # by the producer storage suite, independently of route admission.
        fsync = patch.object(SESSION.os, "fsync", return_value=None)
        self.fsync = fsync.start()
        self.addCleanup(fsync.stop)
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
        self.mars = self.base / "mars"
        self.mars.write_text("trusted installed fixture, never executed")
        self.mars.chmod(0o700)
        self.config = self.base / "machine-global.json"
        self.config.write_text('{"reviewed":true}')
        self.config.chmod(0o600)
        self.state = self.base / "state"
        self.argv = ["--repo", str(self.repo), "--github-repo", "Example/Project",
                     "--mars", str(self.mars), "--state-dir", str(self.state),
                     "--machine-global-config", str(self.config),
                     "--machine-global-runtime-root-id", "runtime"]
        self.host = Host(self.repo, self.gitdir, self.mars)
        self.mock = patch.object(SESSION, "invoke", self.host.invoke)
        self.mock.start()
        self.addCleanup(self.mock.stop)
        network = patch.object(SESSION.http.client, "HTTPSConnection",
                               side_effect=AssertionError("ordinary service tests cannot access the network"))
        network.start()
        self.addCleanup(network.stop)
        spawn = patch.object(SESSION.subprocess, "Popen", side_effect=AssertionError("route fixtures cannot launch host commands"))
        spawn.start()
        self.addCleanup(spawn.stop)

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

    def test_verified_service_binding_is_stable_and_checked_before_host_dispatch(self):
        code, initial = self.request("list", limit=1)
        self.assertEqual(code, 0, initial)
        identity = initial["service_id"]
        self.assertRegex(identity, r"^s-[0-9a-f]{64}$")
        self.assertEqual(self.host.calls, [])
        run = self.start(expected_service_id=identity)
        # Replaying the exact bound payload resolves the existing run.
        self.assertEqual(self.start(expected_service_id=identity)["run_id"], run["run_id"])
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual(self.request("list")[1]["service_id"], identity)
        prior_calls = len(self.host.calls)
        code, refused = self.request("start", request_id="start-1", task="Fix parser",
                                     expected_service_id="s-" + "f" * 64)
        self.assertEqual(code, 1)
        self.assertEqual(refused["error"]["code"], "service_mismatch")
        self.assertEqual(len(self.host.calls), prior_calls)
        self.assertEqual(len(self.host.submissions), 1)

    def test_different_state_domain_or_configuration_refuses_uncertain_start(self):
        _, initial = self.request("list")
        identity = initial["service_id"]
        self.host.timeout_after_submission = True
        code, uncertain = self.request("start", request_id="uncertain", task="Fix parser",
                                       expected_service_id=identity)
        self.assertEqual(code, 1, uncertain)
        self.assertEqual(len(self.host.submissions), 1)
        state_index = self.argv.index("--state-dir") + 1
        original = self.argv[state_index]
        self.argv[state_index] = str(self.base / "other-domain")
        code, refused = self.request("start", request_id="uncertain", task="Fix parser",
                                     expected_service_id=identity)
        self.assertEqual((code, refused["error"]["code"]), (1, "service_mismatch"))
        self.assertFalse((self.base / "other-domain" / "registry.json").exists())
        self.argv[state_index] = original
        self.config.write_text('{"reviewed":"changed"}')
        code, refused = self.request("start", request_id="uncertain", task="Fix parser",
                                     expected_service_id=identity)
        self.assertEqual((code, refused["error"]["code"]), (1, "service_mismatch"))
        self.assertEqual(len(self.host.submissions), 1)

    def test_two_real_v1_pages_preserve_cursor_and_limit(self):
        _, initial = self.request("list", limit=1)
        identity = initial["service_id"]
        first_run = self.start(expected_service_id=identity)
        second_run = self.start(request_id="second", task="A different task", expected_service_id=identity)
        first_code, first = self.request("list", limit=1, expected_service_id=identity)
        self.assertEqual(first_code, 0, first)
        cursor = first["result"]["next_after"]
        self.assertEqual(cursor, first["result"]["runs"][-1]["run_id"])
        second_code, second = self.request("list", after=cursor, limit=1, expected_service_id=identity)
        self.assertEqual(second_code, 0, second)
        self.assertIsNone(second["result"]["next_after"])
        self.assertEqual({first["result"]["runs"][0]["run_id"], second["result"]["runs"][0]["run_id"]},
                         {first_run["run_id"], second_run["run_id"]})
        self.assertEqual(len(self.host.submissions), 2)
        if os.environ.get("SESSION_ROUTE_PAGES_FIXTURE"):
            Path(os.environ["SESSION_ROUTE_PAGES_FIXTURE"]).write_text(json.dumps({"first": first, "second": second}, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
