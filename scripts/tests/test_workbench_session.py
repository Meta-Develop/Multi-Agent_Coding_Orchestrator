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
            return result(text=getattr(self, "help_text", "Commands:\n  supervise  runs\n"))
        if argv[0] == self.mars and argv[1] == "status":
            argv = [argv[0], "supervise", *argv[1:]]
        if argv[0] == self.mars and argv[1:3] == ["supervise", "status"]:
            run_id = argv[3]
            status = self.statuses.get(run_id)
            if status is None:
                return result(1, "SECRET DIAGNOSTIC")
            return result(text=json.dumps(dict(status, run_id=run_id)))
        raise AssertionError("Unexpected command: %r" % argv)


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux operator tests")
class ServiceTests(unittest.TestCase):
    def setUp(self):
        # Observe real fsync, including the file and parent-directory writes.
        fsync = patch.object(SESSION.os, "fsync", wraps=os.fsync)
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

    def db(self, raw=False):
        db = json.loads((self.state / "registry.json").read_text())
        if not raw:
            for run_id, run in db["runs"].items():
                head = self.state / (run_id + ".head.json")
                if head.exists():
                    number = json.loads(head.read_text())["attempt"]
                    saved = json.loads((self.state / (run_id + ".attempt-%d.json" % number)).read_text())
                    attempts = []
                    for n in range(1, number + 1):
                        prior = self.state / (run_id + ".attempt-%d.json" % n)
                        attempts.append(json.loads(prior.read_text())["attempt"] if prior.exists()
                                        else run["attempts"][n - 1])
                    run.update(attempts=attempts, attempt_number=number, snapshot=saved["snapshot"])
            for path in self.state.glob("*.metadata.json"):
                meta = json.loads(path.read_text())
                for table in SESSION.Service.METADATA_TABLES:
                    db.setdefault(table, {}).update(meta.get(table, {}))
        return db

    def write_legacy(self, db):
        for pattern in ("*.head.json", "*.attempt-*.json"):
            for path in self.state.glob(pattern):
                path.unlink()
        for run in db["runs"].values():
            run.pop("attempt_number", None)
        (self.state / "registry.json").write_text(SESSION.canonical(db))

    def fill_registry(self, legacy=False):
        data = self.db(raw=not legacy)
        if legacy:
            self.write_legacy(data)
        data["capacity_padding"] = ""
        data["capacity_padding"] = "x" * (SESSION.MAX_STATE - len(SESSION.canonical(data).encode()))
        store = SESSION.Store(str(self.state))
        try:
            store.write("registry.json", data)
        finally:
            store.close()
        raw = (self.state / "registry.json").read_bytes()
        self.assertEqual(len(raw), SESSION.MAX_STATE)
        return raw

    def assert_bounded_files(self):
        for path in self.state.glob("*.json"):
            cap = (SESSION.MAX_ATTEMPT if ".attempt-" in path.name else
                   SESSION.MAX_HEAD if path.name.endswith(".head.json") else SESSION.MAX_STATE)
            self.assertLessEqual(path.stat().st_size, cap, path.name)
        self.assertFalse(list(self.state.glob(".new-*")))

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
            results = list(pool.map(lambda _: self.request(
                "start", request_id="start-1", task="Fix parser"), range(2)))
        for code, response in results:
            if code:
                self.assertEqual(response["error"]["code"], "state_busy", response)
        replay = self.start()
        for code, response in results:
            if not code:
                self.assertEqual(response["result"]["run_id"], replay["run_id"])
        self.assertEqual(self.start()["run_id"], replay["run_id"])
        self.assertEqual(len(self.host.submissions), 1)

    def test_concurrent_different_payloads_cannot_claim_same_request_id(self):
        ready = threading.Barrier(2)
        launch = SESSION.Service.launch

        def synchronized_launch(service, request, payload):
            # Rendezvous before registry initialization/fsync and every lock.
            # This proves concurrent input without imposing a disk-speed limit.
            ready.wait()
            return launch(service, request, payload)

        with patch.object(SESSION.Service, "launch", synchronized_launch):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda task: self.request(
                    "start", request_id="shared", task=task), ("first", "second")))
        self.assertEqual(sorted(code for code, _ in results), [0, 1])
        refused = next(response for code, response in results if code)
        self.assertIn(refused["error"]["code"], ("idempotency_conflict", "state_busy"))
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual(len(self.db()["runs"]), 1)
        losing_task = next(task for task, (code, _) in zip(("first", "second"), results) if code)
        code, response = self.request("start", request_id="shared", task=losing_task)
        self.assertEqual(code, 1)
        self.assertEqual(response["error"]["code"], "idempotency_conflict")

    def test_busy_replay_after_durable_start_and_retry_reservation_dispatches_once(self):
        entered, release = threading.Event(), threading.Event()
        original = self.host.invoke

        def held_dispatch(argv, timeout=30):
            if argv[0] == SESSION.SYSTEMD_RUN:
                entered.set()
                release.wait()
            return original(argv, timeout)

        with patch.object(SESSION, "invoke", held_dispatch), patch.object(SESSION, "LOCK_TIMEOUT", 0):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(self.request, "start", request_id="reserved", task="Fix parser")
                try:
                    self.await_phase(entered, pending)
                    run_id = next(iter(self.db()["runs"]))
                    self.assertFalse(self.host.submissions)
                    code, response = self.request("start", request_id="reserved", task="Fix parser")
                    self.assertEqual(code, 1, response)
                    self.assertEqual(response["error"]["code"], "state_busy")
                finally:
                    release.set()
                self.assertEqual(pending.result()[0], 0)
        self.assertEqual(self.start(request_id="reserved")["run_id"], run_id)
        self.assertEqual(len(self.host.submissions), 1)
        self.host.units[next(a.split("=", 1)[1] for a in self.host.submissions[0] if a.startswith("--unit="))].update(
            ActiveState="failed", SubState="failed")
        self.host.statuses[run_id] = {"lifecycle": "resumable"}
        entered.clear(); release.clear()
        with patch.object(SESSION, "invoke", held_dispatch), patch.object(SESSION, "LOCK_TIMEOUT", 0):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(self.request, "retry", run_id=run_id, request_id="reserved-retry")
                try:
                    self.await_phase(entered, pending)
                    self.assertEqual(self.db()["runs"][run_id]["attempt_number"], 2)
                    code, response = self.request("retry", run_id=run_id, request_id="reserved-retry")
                    self.assertEqual(code, 1, response)
                    self.assertEqual(response["error"]["code"], "state_busy")
                finally:
                    release.set()
                self.assertEqual(pending.result()[0], 0)
        self.assertEqual(self.request("retry", run_id=run_id, request_id="reserved-retry")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)

    def test_late_manager_query_cannot_restore_stopped_snapshot_or_previous_generation(self):
        run = self.start()
        entered, release = threading.Event(), threading.Event()
        original = self.host.invoke

        def delayed_manager(argv, timeout=30):
            answer = original(argv, timeout)
            if (threading.current_thread().name == "late-manager" and argv[0] == SESSION.SYSTEMCTL
                    and "--no-pager" in argv):
                entered.set()
                release.wait()
            return answer

        def status():
            threading.current_thread().name = "late-manager"
            return self.request("status", run_id=run["run_id"])

        for operation in ("cancel", "retry"):
            with self.subTest(operation=operation):
                if operation == "retry":
                    self.host.statuses[run["run_id"]] = {"lifecycle": "resumable"}
                entered.clear(); release.clear()
                with patch.object(SESSION, "invoke", delayed_manager):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        pending = pool.submit(status)
                        try:
                            self.await_phase(entered, pending)
                            fields = {"request_id": "new-generation"} if operation == "retry" else {}
                            code, response = self.request(operation, run_id=run["run_id"], **fields)
                            self.assertEqual(code, 0, response)
                        finally:
                            release.set()
                        code, late = pending.result()
                self.assertEqual(code, 0, late)
                expected = "stopped" if operation == "cancel" else "running"
                self.assertEqual(late["result"]["state"], expected)
                self.assertEqual(self.db()["runs"][run["run_id"]]["snapshot"]["state"], expected)
        self.assertEqual(late["result"]["attempt"], 2)
        self.assertEqual(len(self.host.submissions), 2)

    def test_cached_stop_is_not_new_cancellation_authority_during_status_race(self):
        run = self.start()
        live = dict(self.host.units[run["unit"]])
        self.assertEqual(self.request("cancel", run_id=run["run_id"])[0], 0)
        entered, release = threading.Event(), threading.Event()
        original = self.host.invoke

        def delayed_absence(argv, timeout=30):
            answer = original(argv, timeout)
            if (threading.current_thread().name == "cached-stop" and argv[0] == SESSION.SYSTEMCTL
                    and "--no-pager" in argv):
                entered.set()
                release.wait()
            return answer

        def status():
            threading.current_thread().name = "cached-stop"
            return self.request("status", run_id=run["run_id"])

        with patch.object(SESSION, "invoke", delayed_absence):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(status)
                try:
                    self.await_phase(entered, pending)
                    self.host.units[run["unit"]] = live
                    current = self.request("status", run_id=run["run_id"])
                    self.assertEqual(current[0], 0, current)
                    self.assertEqual(current[1]["result"]["state"], "running")
                finally:
                    release.set()
                late = pending.result()
        self.assertEqual(late[0], 0, late)
        self.assertEqual(late[1]["result"]["state"], "running")
        self.host.units.clear()
        self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "unknown")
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
        self.assertFalse(status["result"]["mars"]["available"])
        self.host.units.clear()
        self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "failed")

    def test_optional_status_errors_cannot_block_stop_or_erase_terminal_facts(self):
        for error in ("command_timeout", "output_limit", "command_unavailable", "invalid_command_output"):
            with self.subTest(error=error):
                run = self.start(request_id=error, task=error)

                def unavailable(argv, timeout=30):
                    if argv[:3] == [str(self.mars), "supervise", "status"]:
                        # Stop confirmation and terminal facts must already be
                        # durable when this optional command starts.
                        saved = self.db()["runs"][run["run_id"]]["attempts"][-1]
                        self.assertTrue(saved["stop_confirmed"])
                        self.assertTrue(saved["last_terminal"]["terminal"])
                        raise SESSION.Refusal(error, "SECRET")
                    return self.host.invoke(argv, timeout)

                with patch.object(SESSION, "invoke", unavailable):
                    code, response = self.request("cancel", run_id=run["run_id"])
                    self.assertEqual(code, 0, response)
                    self.assertEqual(response["result"]["state"], "stopped")
                    self.assertEqual(response["result"]["mars"], {"available": False, "error": error})
                    # The fixture garbage-collects the unit during stop.
                    self.assertNotIn(run["unit"], self.host.units)
                    self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "stopped")

    def test_terminal_facts_saved_before_status_timeout_and_gc(self):
        run = self.start()
        self.host.units[run["unit"]].update(
            ActiveState="failed", SubState="failed", Result="exit-code", ExecMainCode="1", ExecMainStatus="23")

        def timeout_and_gc(argv, timeout=30):
            if argv[:3] == [str(self.mars), "supervise", "status"]:
                saved = self.db()["runs"][run["run_id"]]
                self.assertEqual(saved["attempts"][-1]["last_terminal"]["exec_main_status"], "23")
                self.assertEqual(saved["snapshot"]["state"], "failed")
                self.host.units.pop(run["unit"])
                raise SESSION.Refusal("command_timeout", "SECRET")
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", timeout_and_gc):
            code, response = self.request("status", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["exec_main_status"], "23")
        self.assertEqual(response["result"]["mars"]["error"], "command_timeout")
        restored = self.request("status", run_id=run["run_id"])[1]["result"]
        self.assertEqual(restored["state"], "failed")
        self.assertEqual(restored["exec_main_status"], "23")

    def test_list_pages_saved_snapshots_without_any_subprocess_and_status_refreshes_exact_run(self):
        runs = [self.start(request_id=str(i), task="task-%d" % i) for i in range(3)]
        changed = runs[1]
        self.host.units[changed["unit"]].update(ActiveState="failed", SubState="failed", ExecMainStatus="9")
        found = []
        after = None
        with patch.object(SESSION, "invoke", side_effect=AssertionError("list invoked a child")):
            for _ in runs:
                code, response = self.request("list", limit=1, **({"after": after} if after else {}))
                self.assertEqual(code, 0, response)
                page = response["result"]
                self.assertEqual(page["freshness"], "saved_snapshot")
                self.assertEqual(len(page["runs"]), 1)
                item = page["runs"][0]
                self.assertEqual(item["state"], "running")
                self.assertIsInstance(item["observed_at"], float)
                found.append(item["run_id"])
                after = page["next_after"]
            self.assertIsNone(after)
        self.assertEqual(found, sorted(run["run_id"] for run in runs))
        self.host.calls.clear()
        code, response = self.request("status", run_id=changed["run_id"])
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["state"], "failed")
        self.assertEqual(response["result"]["freshness"], "refreshed")
        self.assertEqual([a[-1] for a in self.host.calls if a[0] == SESSION.SYSTEMCTL], [changed["unit"]])
        mars = str(self.mars)
        capability_probe = [mars, "--help"]
        self.assertEqual(
            [argv for argv in self.host.calls if argv[0] == mars and argv != capability_probe],
            [[mars, "supervise", "status", changed["run_id"], "--repo", str(self.repo), "--json"]],
        )
        for limit in (0, 101, True, "1"):
            self.assertEqual(self.request("list", limit=limit)[0], 1)

    def test_list_default_page_bound_and_legacy_terminal_snapshot(self):
        run = self.start()
        self.host.units[run["unit"]].update(ActiveState="failed", SubState="failed", ExecMainStatus="17")
        self.request("status", run_id=run["run_id"])
        data = self.db()
        original = data["runs"][run["run_id"]]
        original.pop("snapshot")  # Registry from before saved list snapshots.
        data["runs"] = {}
        for index in range(105):
            item = json.loads(json.dumps(original))
            item["run_id"] = "wb-%032x" % index
            data["runs"][item["run_id"]] = item
        (self.state / "registry.json").write_text(json.dumps(data))
        with patch.object(SESSION, "invoke", side_effect=AssertionError("list invoked a child")):
            code, response = self.request("list")
            self.assertEqual(code, 0, response)
            page = response["result"]
            self.assertEqual(len(page["runs"]), 100)
            self.assertEqual(page["next_after"], "wb-%032x" % 99)
            self.assertLess(len(SESSION.canonical(response).encode()), SESSION.MAX_BYTES)
            self.assertTrue(all(item["state"] == "failed" and item["exec_main_status"] == "17"
                                and item["observed_at"] is None for item in page["runs"]))
            code, response = self.request("list", after=page["next_after"])
            self.assertEqual(code, 0, response)
            self.assertEqual(len(response["result"]["runs"]), 5)
            self.assertIsNone(response["result"]["next_after"])

    def test_same_run_lock_contention_is_bounded_without_stopping_or_resubmitting(self):
        run = self.start()
        store = SESSION.Store(str(self.state))
        try:
            with store.lock(run["run_id"] + ".lock"), patch.object(SESSION, "LOCK_TIMEOUT", 0.03):
                code, response = self.request("cancel", run_id=run["run_id"])
                self.assertEqual(code, 1, response)
                self.assertEqual(response["error"]["code"], "state_busy")
        finally:
            store.close()
        self.assertFalse(any("stop" in call for call in self.host.calls))
        self.assertEqual(len(self.host.submissions), 1)

    def test_list_byte_budget_returns_progress_or_explicit_oversize_error(self):
        run = self.start()
        data = self.db()
        original = data["runs"].pop(run["run_id"])
        for index in range(3):
            item = json.loads(json.dumps(original))
            item["run_id"] = "wb-%032x" % index
            item["snapshot"]["run_id"] = item["run_id"]
            item["snapshot"]["padding"] = "x" * (SESSION.MAX_BYTES // 4)
            data["runs"][item["run_id"]] = item
        registry = self.state / "registry.json"
        registry.write_text(json.dumps(data))
        with patch.object(SESSION, "invoke", side_effect=AssertionError("list invoked a child")):
            after = None
            for index in range(3):
                code, response = self.request("list", **({"after": after} if after else {}))
                self.assertEqual(code, 0, response)
                self.assertLess(len(SESSION.canonical(response).encode()), SESSION.MAX_BYTES)
                self.assertEqual(len(response["result"]["runs"]), 1)
                self.assertEqual(response["result"]["runs"][0]["run_id"], "wb-%032x" % index)
                after = response["result"]["next_after"]
            self.assertIsNone(after)
            snapshot = data["runs"]["wb-%032x" % 0]["snapshot"]
            snapshot["padding"] = "x" * (SESSION.MAX_BYTES // 2)
            registry.write_text(json.dumps(data))
            code, response = self.request("list")
            self.assertEqual(code, 1)
            self.assertEqual(response["error"]["code"], "output_limit")

    def await_phase(self, event, pending):
        pending.add_done_callback(lambda _: event.set())
        event.wait()
        self.assertFalse(pending.done(), pending.result() if pending.done() else None)

    @contextlib.contextmanager
    def observation_race_before_dispatch(self, run):
        """Another reader wins after this caller's manager query, before CAS.

        Inspect the real files at the systemd boundary, before the host fixture
        can accept the submission. All writes retain real file/directory fsync.
        """
        raced, reserved = [], []

        def invoke(argv, timeout=30):
            if (not raced and argv[0] == SESSION.SYSTEMCTL and "show" in argv
                    and argv[-1] == run["unit"]):
                observed = self.host.invoke(argv, timeout)
                raced.append(True)
                code, winner = self.request("status", run_id=run["run_id"])
                self.assertEqual(code, 0, winner)
                return observed
            if argv[0] == SESSION.SYSTEMD_RUN and "--scope" not in argv:
                head = json.loads((self.state / (run["run_id"] + ".head.json")).read_text())
                self.assertEqual(head["attempt"], 2)
                saved = json.loads((self.state / (run["run_id"] + ".attempt-2.json")).read_text())
                unit = next(a.split("=", 1)[1] for a in argv if a.startswith("--unit="))
                nonce = next(a.split("=", 1)[1] for a in argv if a.startswith("--description="))
                self.assertEqual(saved["number"], 2)
                self.assertEqual(saved["run_id"], run["run_id"])
                self.assertEqual(saved["attempt"]["unit"], unit)
                self.assertEqual(saved["attempt"]["description"], nonce)
                self.assertNotEqual(nonce, self.db()["runs"][run["run_id"]]["attempts"][0]["description"])
                self.assertEqual(saved["attempt"]["phase"], "dispatch_uncertain")
                self.assertEqual(saved["snapshot"]["unit"], unit)
                self.assertEqual(saved["snapshot"]["attempt"], 2)
                self.assertTrue(saved["revision"])
                self.fsync.assert_called()
                reserved.append(saved)
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", invoke):
            yield reserved
        self.assertEqual(len(raced), 1)
        self.assertEqual(len(reserved), 1)

    def test_retry_losing_observation_keeps_durable_dispatch_reservation(self):
        run = self.start()
        self.host.units[run["unit"]].update(ActiveState="failed", SubState="failed")
        self.host.statuses[run["run_id"]] = {"lifecycle": "resumable"}
        with self.observation_race_before_dispatch(run):
            code, response = self.request("retry", run_id=run["run_id"], request_id="racing-retry")
            self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertEqual(result["attempt"], 2)
        self.assertEqual(result["state"], "running")
        self.assertEqual(self.request("retry", run_id=run["run_id"], request_id="racing-retry")[0], 0)
        self.assertEqual(self.request("cancel", run_id=run["run_id"])[1]["result"]["unit"], result["unit"])
        self.assertEqual(len(self.host.submissions), 2)

    def test_slow_status_and_concurrent_list_do_not_starve_other_run_cancel_or_lose_updates(self):
        slow = self.start()
        other = self.start(request_id="other", task="other task")
        status_entered, list_entered, release = threading.Event(), threading.Event(), threading.Event()
        list_calls = []
        canonical = SESSION.canonical

        def invoke(argv, timeout=30):
            if threading.current_thread().name == "snapshot-list":
                list_calls.append(argv)
            if argv[:4] == [str(self.mars), "supervise", "status", slow["run_id"]]:
                status_entered.set()
                release.wait()
            return self.host.invoke(argv, timeout)

        def encode(value):
            if (threading.current_thread().name == "snapshot-list" and isinstance(value, dict)
                    and value.get("freshness") == "saved_snapshot"):
                list_entered.set()
                release.wait()
            return canonical(value)

        def listing():
            threading.current_thread().name = "snapshot-list"
            return self.request("list")

        with patch.object(SESSION, "invoke", invoke), patch.object(SESSION, "canonical", encode):
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                try:
                    status = pool.submit(self.request, "status", run_id=slow["run_id"])
                    self.await_phase(status_entered, status)
                    listed = pool.submit(listing)
                    self.await_phase(list_entered, listed)
                    cancelled = pool.submit(self.request, "cancel", run_id=other["run_id"])
                    code, response = cancelled.result()
                    self.assertEqual(code, 0, response)
                    self.assertTrue(response["result"]["stop_confirmed"])
                finally:
                    release.set()
                self.assertEqual(status.result()[0], 0)
                self.assertEqual(listed.result()[0], 0)
        self.assertFalse(list_calls)
        saved = self.db()
        self.assertTrue(saved["runs"][other["run_id"]]["attempts"][-1]["stop_confirmed"])
        self.assertEqual(saved["runs"][other["run_id"]]["snapshot"]["state"], "stopped")
        self.assertEqual(len(saved["requests"]), 2)
        self.assertEqual(len(self.host.submissions), 2)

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

    def test_blocked_same_run_status_does_not_starve_cancel_or_restore_running_snapshot(self):
        run = self.start()
        entered, release = threading.Event(), threading.Event()

        def invoke(argv, timeout=30):
            if (argv[:4] == [str(self.mars), "supervise", "status", run["run_id"]]
                    and threading.current_thread().name == "blocked-status"):
                entered.set()
                release.wait()
                return 0, json.dumps({"run_id": run["run_id"], "lifecycle": "active"})
            return self.host.invoke(argv, timeout)

        def status():
            threading.current_thread().name = "blocked-status"
            return self.request("status", run_id=run["run_id"])

        with patch.object(SESSION, "invoke", invoke), patch.object(SESSION, "LOCK_TIMEOUT", 0.2):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                pending = pool.submit(status)
                try:
                    self.await_phase(entered, pending)
                    code, cancelled = pool.submit(self.request, "cancel", run_id=run["run_id"]).result()
                    self.assertEqual(code, 0, cancelled)
                    self.assertTrue(cancelled["result"]["stop_confirmed"])
                    self.assertFalse(pending.done())
                    self.assertEqual(self.db()["runs"][run["run_id"]]["snapshot"]["state"], "stopped")
                finally:
                    release.set()
                code, observed = pending.result()
        self.assertEqual(code, 0, observed)
        self.assertEqual(observed["result"]["state"], "stopped")
        self.assertEqual(observed["result"]["enrichment_discarded"], "observation_changed")
        self.assertNotEqual(observed["result"]["mars"].get("lifecycle"), "active")
        self.assertEqual(self.db()["runs"][run["run_id"]]["snapshot"]["state"], "stopped")
        self.assertEqual(len(self.host.submissions), 1)

    def test_blocked_status_enrichment_cannot_overwrite_new_retry_generation(self):
        run = self.start()
        self.host.units[run["unit"]].update(ActiveState="failed", SubState="failed")
        self.host.statuses[run["run_id"]] = {"lifecycle": "resumable"}
        entered, release = threading.Event(), threading.Event()

        def invoke(argv, timeout=30):
            if (argv[:4] == [str(self.mars), "supervise", "status", run["run_id"]]
                    and threading.current_thread().name == "old-generation"):
                entered.set()
                release.wait()
                return 0, json.dumps({"run_id": run["run_id"], "lifecycle": "finalized"})
            return self.host.invoke(argv, timeout)

        def status():
            threading.current_thread().name = "old-generation"
            return self.request("status", run_id=run["run_id"])

        with patch.object(SESSION, "invoke", invoke):
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                pending = pool.submit(status)
                try:
                    self.await_phase(entered, pending)
                    code, retried = pool.submit(self.request, "retry", run_id=run["run_id"],
                                                request_id="retry").result()
                    self.assertEqual(code, 0, retried)
                    self.assertEqual(retried["result"]["attempt"], 2)
                finally:
                    release.set()
                code, observed = pending.result()
        self.assertEqual(code, 0, observed)
        self.assertEqual(observed["result"]["attempt"], 2)
        self.assertEqual(observed["result"]["state"], "running")
        self.assertEqual(observed["result"]["enrichment_discarded"], "observation_changed")
        saved = self.db()["runs"][run["run_id"]]
        self.assertEqual(saved["attempt_number"], 2)
        self.assertNotEqual(saved["snapshot"]["mars"].get("lifecycle"), "finalized")
        self.assertEqual(len(self.host.submissions), 2)

    def check_capacity_after_reservation(self, legacy):
        full_index = []

        def invoke(argv, timeout=30):
            if argv[0] == SESSION.SYSTEMD_RUN:
                full_index.append(self.fill_registry(legacy=legacy))
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", invoke):
            run = self.start()
        self.assertEqual(run["submission_exit_code"], 0)
        self.assertNotIn("persistence", run)
        self.assertEqual(self.db()["runs"][run["run_id"]]["attempts"][-1]["submission_exit_code"], 0)
        self.host.units[run["unit"]].update(
            ActiveState="failed", SubState="failed", ExecMainCode="1", ExecMainStatus="19")
        code, response = self.request("status", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["exec_main_status"], "19")
        self.assertNotIn("persistence", response["result"])
        self.host.units.clear()
        self.assertEqual(self.start()["state"], "failed")
        # Neither a new task nor a new retry can launch without reserving its ID.
        code, response = self.request("start", request_id="new", task="new task")
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["persistence"]["error"], "state_limit")
        self.host.statuses[run["run_id"]] = {"lifecycle": "resumable"}
        code, response = self.request("retry", run_id=run["run_id"], request_id="retry")
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["persistence"]["stage"], "reservation")
        self.assertEqual(self.start()["attempt"], 1)
        self.assertEqual(len(self.host.submissions), 1)
        self.assertEqual((self.state / "registry.json").read_bytes(), full_index[0])
        self.assert_bounded_files()

    def test_current_registry_full_after_reservation_retains_dispatch_and_terminal_facts(self):
        self.check_capacity_after_reservation(legacy=False)

    def test_legacy_registry_full_after_reservation_retains_dispatch_and_terminal_facts(self):
        self.check_capacity_after_reservation(legacy=True)

    def check_cancel_full_index(self, legacy):
        run = self.start()
        if legacy:
            data = self.db()
            data["runs"][run["run_id"]].pop("snapshot")
            self.write_legacy(data)
        full_index = self.fill_registry()
        code, response = self.request("cancel", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertTrue(response["result"]["stop_confirmed"])
        self.assertNotIn("persistence", response["result"])
        self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "stopped")
        self.assertEqual(self.start()["state"], "stopped")
        self.assertEqual(self.request("list")[1]["result"]["runs"][0]["state"], "stopped")
        self.assertEqual((self.state / "registry.json").read_bytes(), full_index)
        self.assertEqual(len(self.host.submissions), 1)
        self.assert_bounded_files()

    def test_current_full_index_still_allows_verified_cancel_and_reconnect(self):
        self.check_cancel_full_index(legacy=False)

    def test_legacy_full_index_without_snapshot_still_allows_verified_cancel_and_reconnect(self):
        self.check_cancel_full_index(legacy=True)

    def test_full_legacy_index_preserves_multiple_attempts_and_terminal_history(self):
        run = self.start()
        data = self.db()
        legacy = data["runs"][run["run_id"]]
        previous = json.loads(json.dumps(legacy["attempts"][-1]))
        previous["last_terminal"] = {"state": "failed", "terminal": True, "exec_main_status": "31"}
        legacy["attempts"].insert(0, previous)
        current_unit = run["unit"].replace("-1.service", "-2.service")
        legacy["attempts"][-1]["unit"] = current_unit
        legacy.pop("snapshot")
        self.host.units[current_unit] = self.host.units.pop(run["unit"])
        self.write_legacy(data)
        full_index = self.fill_registry()
        code, response = self.request("cancel", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["attempt"], 2)
        self.assertTrue(response["result"]["stop_confirmed"])
        self.assertNotIn("persistence", response["result"])
        self.assertEqual((self.state / "registry.json").read_bytes(), full_index)
        history = self.db(raw=True)["runs"][run["run_id"]]["attempts"]
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["last_terminal"]["exec_main_status"], "31")
        self.assertEqual(self.start()["attempt"], 2)
        self.assertEqual(len(self.host.submissions), 1)
        self.assert_bounded_files()

    def test_retry_outcome_at_full_index_preserves_previous_attempt_history(self):
        run = self.start()
        self.host.units[run["unit"]].update(ActiveState="failed", SubState="failed", ExecMainStatus="23")
        self.host.statuses[run["run_id"]] = {"lifecycle": "resumable"}
        full_index = []

        def invoke(argv, timeout=30):
            if argv[0] == SESSION.SYSTEMD_RUN:
                full_index.append(self.fill_registry())
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", invoke):
            code, response = self.request("retry", run_id=run["run_id"], request_id="retry")
        self.assertEqual(code, 0, response)
        self.assertEqual(response["result"]["attempt"], 2)
        self.assertEqual(response["result"]["submission_exit_code"], 0)
        first = json.loads((self.state / (run["run_id"] + ".attempt-1.json")).read_text())
        self.assertEqual(first["attempt"]["last_terminal"]["exec_main_status"], "23")
        self.assertEqual(self.request("retry", run_id=run["run_id"], request_id="retry")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)
        self.assertEqual((self.state / "registry.json").read_bytes(), full_index[0])
        self.assert_bounded_files()

    def test_cancel_reports_disk_full_after_verified_stop_without_optional_query(self):
        run = self.start()
        write = SESSION.Store.write
        self.host.calls.clear()

        def full(store, name, value, limit=SESSION.MAX_STATE):
            if ".attempt-" in name:
                self.assertNotIn(run["unit"], self.host.units, "persistence preceded stop")
                raise OSError(errno.ENOSPC, "fixture disk full")
            return write(store, name, value, limit)

        with patch.object(SESSION.Store, "write", full):
            code, response = self.request("cancel", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(result["persistence"], {"saved": False, "stage": "execution",
                                                "error": "disk_full", "execution_saved": False})
        self.assertFalse(any(a[0] == str(self.mars) for a in self.host.calls))
        self.assertEqual(self.start()["state"], "unknown")  # No durable stop fact: never guess.
        self.assertEqual(len(self.host.submissions), 1)

    def test_cancel_optional_merge_full_reports_failure_and_retains_durable_stop(self):
        run = self.start()
        write = SESSION.Store.write
        queried = threading.Event()

        def invoke(argv, timeout=30):
            if argv[:3] == [str(self.mars), "supervise", "status"]:
                queried.set()
            return self.host.invoke(argv, timeout)

        def full(store, name, value, limit=SESSION.MAX_STATE):
            if queried.is_set() and ".attempt-" in name:
                raise SESSION.Refusal("state_limit", "fixture full")
            return write(store, name, value, limit)

        with patch.object(SESSION, "invoke", invoke), patch.object(SESSION.Store, "write", full):
            code, response = self.request("cancel", run_id=run["run_id"])
        self.assertEqual(code, 0, response)
        self.assertTrue(response["result"]["stop_confirmed"])
        self.assertEqual(response["result"]["persistence"], {"saved": False, "stage": "enrichment",
                                                            "error": "state_limit", "execution_saved": True})
        self.assertEqual(self.request("status", run_id=run["run_id"])[1]["result"]["state"], "stopped")

    def test_dispatch_outcome_is_durable_before_failing_manager_query_at_full_index(self):
        def invoke(argv, timeout=30):
            if argv[0] == SESSION.SYSTEMD_RUN:
                self.fill_registry()
            if argv[0] == SESSION.SYSTEMCTL and "--no-pager" in argv:
                raise SESSION.Refusal("manager_unavailable", "fixture unavailable")
            return self.host.invoke(argv, timeout)

        with patch.object(SESSION, "invoke", invoke):
            code, response = self.request("start", request_id="start-1", task="Fix parser")
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["code"], "manager_unavailable")
        run_id = response["error"]["run_id"]
        self.assertEqual(self.db()["runs"][run_id]["attempts"][-1]["submission_exit_code"], 0)
        self.assertEqual(self.start()["run_id"], run_id)
        self.assertEqual(len(self.host.submissions), 1)

    def test_failed_dispatch_outcome_persistence_reports_run_and_never_resubmits(self):
        submitted = threading.Event()
        write = SESSION.Store.write

        def invoke(argv, timeout=30):
            result = self.host.invoke(argv, timeout)
            if argv[0] == SESSION.SYSTEMD_RUN:
                submitted.set()
            return result

        def full(store, name, value, limit=SESSION.MAX_STATE):
            if submitted.is_set() and ".attempt-" in name:
                raise OSError(errno.ENOSPC, "fixture disk full")
            return write(store, name, value, limit)

        with patch.object(SESSION, "invoke", invoke), patch.object(SESSION.Store, "write", full):
            code, response = self.request("start", request_id="start-1", task="Fix parser")
        self.assertEqual(code, 0, response)
        result = response["result"]
        self.assertEqual(result["submission_exit_code"], 0)
        self.assertEqual(result["persistence"], {"saved": False, "stage": "dispatch_outcome",
                                                "error": "disk_full", "execution_saved": False})
        self.assertNotIn("submission_exit_code", self.db()["runs"][result["run_id"]]["attempts"][-1])
        self.assertEqual(self.start()["run_id"], result["run_id"])
        self.assertEqual(len(self.host.submissions), 1)

    def test_reservation_write_failure_prevents_dispatch_and_reports_precise_failure(self):
        write = SESSION.Store.write

        def full(store, name, value, limit=SESSION.MAX_STATE):
            if ".attempt-" in name:
                raise OSError(errno.ENOSPC, "fixture disk full")
            return write(store, name, value, limit)

        with patch.object(SESSION.Store, "write", full):
            code, response = self.request("start", request_id="start-1", task="Fix parser")
        self.assertEqual(code, 1, response)
        self.assertEqual(response["error"]["persistence"]["error"], "disk_full")
        self.assertEqual(response["error"]["persistence"]["stage"], "reservation")
        self.assertFalse(self.host.submissions)
        self.assertFalse(self.db()["runs"])
        self.start()
        self.start()
        self.assertEqual(len(self.host.submissions), 1)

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
        with patch.object(SESSION.ISSUES, "lookup", side_effect=SESSION.ISSUES.IssueRefusal(
                "issue_content_unavailable", "Controlled public issue reader refusal.")):
            code, issue = self.request("start", request_id="issue", issue={"owner": "example", "repo": "project", "number": 42})
        self.assertEqual(code, 1)
        self.assertEqual(issue["error"]["code"], "issue_content_unavailable")
        self.assertEqual(len(self.host.submissions), 1)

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
        self.mars.write_text("different installed build")
        code, response = self.request("list")
        self.assertEqual(response["error"]["code"], "stale_identity")
        self.mars.write_text("trusted installed fixture, never executed")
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
        for path in ("/tmp/${HOME}/mars", "/tmp/%n/mars", "/tmp/control\n/mars"):
            with self.assertRaises(SESSION.Refusal):
                SESSION.identity(path, executable=True)
        self.base.chmod(0o777)
        self.assertEqual(self.request("list")[0], 1)
        self.base.chmod(0o700)
        actual = self.base / "actual-mars"
        self.mars.rename(actual)
        self.mars.symlink_to(actual)
        self.assertEqual(self.request("list")[0], 1)
        self.mars.unlink()
        actual.rename(self.mars)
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
        self.write_legacy(data)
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
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.request(
                "retry", run_id=run["run_id"], request_id="retry"), range(2)))
        for code, response in results:
            if code:
                self.assertEqual(response["error"]["code"], "state_busy", response)
            else:
                self.assertEqual(response["result"]["attempt"], 2)
        replay = self.request("retry", run_id=run["run_id"], request_id="retry")
        self.assertEqual(replay[0], 0, replay)
        self.assertEqual(replay[1]["result"]["attempt"], 2)
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.mars)) + 1:][:3], ["supervise", "resume", run["run_id"]])
        self.assertNotIn("run", argv)
        self.assertEqual(self.request("retry", run_id=run["run_id"], request_id="retry")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)

    PUBLIC_HELP = ("Commands:\n  run  start\n  plan  plan\n  status  status\n  collect  collect\n"
                   "  resume  resume\n  re-audit  audit\n  machine-global  config\n")

    def test_public_flat_help_migrates_run_and_reaudit_without_supervise(self):
        self.host.help_text = self.PUBLIC_HELP
        run = self.start()
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.mars)) + 1], "run")
        self.assertNotIn("supervise", argv)
        self.host.statuses[run["run_id"]] = {"lifecycle": "finalized", "final_report_exists": True,
                                               "final_report": {"run_id": run["run_id"], "runtime": "codex", "success": False}}
        code, response = self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")
        self.assertEqual(code, 0, response)
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.mars)) + 1:][:5],
                         ["re-audit", run["run_id"], "worker-1", "--runtime", "codex"])
        self.assertNotIn("supervise", argv)
        self.assertFalse(any("supervise" in a for a in self.host.calls if a[0] == str(self.mars)))

    def test_flat_detection_requires_every_public_word(self):
        # A legacy binary that merely lists some overlapping words stays on supervise.
        legacy = "Commands:\n  supervise  runs\n  run  other\n  status  other\n"
        self.assertFalse(SESSION.PUBLIC_RUN_COMMANDS <= SESSION.advertised_commands(legacy))
        self.assertTrue(SESSION.PUBLIC_RUN_COMMANDS <= SESSION.advertised_commands(self.PUBLIC_HELP))

    def test_review_is_native_exact_source_assignment_not_fake_pr_review(self):
        run = self.start()
        self.assertEqual(self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")[0], 1)
        self.host.statuses[run["run_id"]] = {"lifecycle": "finalized", "final_report_exists": True,
                                               "final_report": {"run_id": run["run_id"], "runtime": "codex", "success": False}}
        code, response = self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")
        self.assertEqual(code, 0, response)
        self.assertNotEqual(response["result"]["run_id"], run["run_id"])
        argv = self.host.submissions[-1]
        self.assertEqual(argv[argv.index(str(self.mars)) + 1:][:6],
                         ["supervise", "re-audit", run["run_id"], "worker-1", "--runtime", "codex"])
        self.assertNotIn("review", argv)
        self.assertEqual(self.request("review", run_id=run["run_id"], request_id="review", assignment_id="worker-1")[0], 0)
        self.assertEqual(len(self.host.submissions), 2)
        code, response = self.request("correction", run_id=run["run_id"], text="change target")
        self.assertEqual(response["error"]["code"], "invalid_assignment")

    def test_final_response_is_bounded_by_encoded_bytes(self):
        self.assertEqual(SESSION.MAX_BYTES, 1024 * 1024)
        # Keep dispatch and its durable identity setup on the production path.
        # Only replace the listing payload to reach the final envelope limit.
        # canonical() escapes each Japanese character as six ASCII bytes.
        payload = {"text": "日" * (SESSION.MAX_BYTES // 8)}
        with patch.object(SESSION.Service, "listing", return_value=payload) as listing:
            code, success = self.request("list")
            listing.assert_called_once_with({"version": 1, "command": "list"})
        self.assertEqual(code, 0, success)
        self.assertTrue(success["ok"])
        self.assertEqual(success["result"], payload)
        self.assertRegex(success["service_id"], r"^s-[0-9a-f]{64}$")
        self.assertLessEqual(len((SESSION.canonical(success) + "\n").encode()), SESSION.MAX_BYTES)
        identity_path = self.state / "service-identity.json"
        identity_bytes = identity_path.read_bytes()
        self.assertRegex(json.loads(identity_bytes)["nonce"], r"^[0-9a-f]{32}$")
        payload = {"text": "日" * (SESSION.MAX_BYTES // 2)}
        # Source character count fits; serialized bytes exceed the 1 MiB cap.
        self.assertLess(len(payload["text"]), SESSION.MAX_BYTES)
        self.assertGreater(len(SESSION.canonical(payload).encode()), SESSION.MAX_BYTES)
        with patch.object(SESSION.Service, "listing", return_value=payload) as listing:
            code, response = self.request("list", expected_service_id=success["service_id"])
            listing.assert_called_once_with({"version": 1, "command": "list"})
        self.assertEqual(code, 1, response)
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "output_limit")
        self.assertLess(len(SESSION.canonical(response).encode()), SESSION.MAX_BYTES)
        self.assertLessEqual(len((SESSION.canonical(response) + "\n").encode()), SESSION.MAX_BYTES)
        # The minimal overflow envelope intentionally carries no binding.
        self.assertNotIn("service_id", response)
        self.assertEqual(identity_path.read_bytes(), identity_bytes)
        self.assertEqual(self.request("list")[1]["service_id"], success["service_id"])
        self.assertEqual(self.host.calls, [])

    def test_duplicate_json_keys_rejected_without_os_commands(self):
        output = io.StringIO()
        code = SESSION.main(self.argv, io.StringIO('{"version":1,"command":"list","command":"start"}'), output)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "invalid_json")
        self.assertFalse(self.host.calls)


@unittest.skipUnless(sys.platform == "linux", "Linux command process groups")
class InvokeTests(unittest.TestCase):
    def child(self, script, timeout=3, cap=4096):
        children = []
        popen = subprocess.Popen

        def spawn(argv, **kwargs):
            self.assertEqual(argv, [sys.executable, "-c", script])
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertNotIn("shell", kwargs)
            proc = popen(argv, **kwargs)
            children.append(proc)
            return proc

        started = time.monotonic()
        with patch.object(SESSION.subprocess, "Popen", spawn), patch.object(SESSION, "MAX_BYTES", cap):
            try:
                return SESSION.invoke([sys.executable, "-c", script], timeout=timeout)
            finally:
                self.assertLess(time.monotonic() - started, timeout + 2)
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll())
                with self.assertRaises(ChildProcessError):
                    os.waitpid(children[0].pid, os.WNOHANG)

    def test_actual_streaming_child_is_killed_and_reaped_at_cap_before_deadline(self):
        script = "import os\nwhile True: os.write(1, b'SECRET' * 1024)"
        with self.assertRaises(SESSION.Refusal) as error:
            self.child(script)
        self.assertEqual(error.exception.code, "output_limit")
        self.assertNotIn("SECRET", error.exception.message)

    def test_actual_child_deadline_kills_and_reaps_with_open_or_closed_stdout(self):
        for script in ("import os,time; os.write(1,b'SECRET'); time.sleep(10)",
                       "import os,time; os.close(1); time.sleep(10)"):
            with self.subTest(script=script), self.assertRaises(SESSION.Refusal) as error:
                self.child(script, timeout=0.2)
            self.assertEqual(error.exception.code, "command_timeout")
            self.assertNotIn("SECRET", error.exception.message)

    def test_actual_child_exact_cap_and_exit_code_and_invalid_utf8(self):
        self.assertEqual(self.child("import os; os.write(1,b'x' * 4096); raise SystemExit(7)"), (7, "x" * 4096))
        with self.assertRaises(SESSION.Refusal) as error:
            self.child("import os; os.write(1,b'\\xff')")
        self.assertEqual(error.exception.code, "invalid_command_output")


if __name__ == "__main__":
    unittest.main()
