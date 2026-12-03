"""Read-only WSL readiness probe.

Most suites inject an in-memory Linux host, so ready/not-ready decisions,
permission trust, symlink resolution and tmpfs warnings run identically on
Windows and Linux. Linux-only suites exercise the real bounded runner and real
symlinks in a disposable directory; nothing outside it is written.
"""
import importlib.util
import io
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock


SCRIPTS = Path(__file__).absolute().parents[1]
SOURCE = SCRIPTS / "workbench-wsl-readiness.py"


def load():
    spec = importlib.util.spec_from_file_location("workbench_wsl_readiness", SOURCE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["workbench_wsl_readiness"] = module
    spec.loader.exec_module(module)
    return module


PROBE = load()
UID = 1000
HOME = "/home/testuser"
REVISION = "e026d157" + "0" * 32
MACO_STORE = "/nix/store/" + "a" * 32 + "-maco-0.3.0"
MACO = MACO_STORE + "/bin/maco"
OLD_STORE = "/nix/store/" + "b" * 32 + "-maco-0.2.0"
OLD = OLD_STORE + "/bin/maco"
USER_ENV = "/nix/store/" + "c" * 32 + "-user-environment"
MAIN_HELP = """Usage: maco <COMMAND>

Commands:
  supervise       Run supervised work
  machine-global  Machine-global config
  merge           Merge preview and apply
  steer           Submit steering
  help            Print help
"""
RUN_HELP = "  --run-id <ID>\n  --machine-global-config <PATH>\n  --machine-global-runtime-root-id <ID>\n"
APPLY_HELP = "  --reviewed-watermark <PATH>\n  --json\n"


class FakeHost(object):
    """Deterministic in-memory Linux host. It records every executed argv."""

    def __init__(self):
        self.nodes = {}
        self.outputs = {}
        self.calls = []
        self.mount_table = [("/", "ext4"), ("/run/user/1000", "tmpfs")]
        self.uid_value = UID
        self.euid_value = UID
        self.group_values = [UID]
        self.platform_value = "linux"
        self.budget = 100.0
        for path in ("/", "/usr", "/usr/bin", "/etc", "/run", "/run/user", "/home",
                     "/nix", "/nix/var", "/nix/var/nix", "/nix/var/nix/profiles"):
            self.directory(path)
        self.directory("/nix/store", mode=0o1775)
        self.directory("/run/user/1000", mode=0o700, uid=UID)
        self.directory(HOME, uid=UID)
        for path in (".config", ".config/maco", ".local", ".local/bin", ".local/share",
                     ".local/share/maco", ".local/share/maco/workbench"):
            self.directory(posixpath.join(HOME, path), uid=UID, mode=0o700)
        self.file("/etc/wsl.conf", b"[boot]\nsystemd = true  # enabled by setup\n", mode=0o644)
        self.file("/usr/bin/python3.12", mode=0o755)
        self.link("/usr/bin/python3", "python3.12")
        for name in ("git", "bwrap", "systemctl", "systemd-run", "loginctl"):
            self.file("/usr/bin/" + name, mode=0o755)
        self.install_maco(MACO_STORE, "maco 0.3.0", REVISION)
        self.directory(USER_ENV, mode=0o555)
        self.directory(USER_ENV + "/bin", mode=0o555)
        self.link(USER_ENV + "/bin/maco", MACO)
        self.link("/nix/var/nix/profiles/default", USER_ENV)
        self.link(HOME + "/.nix-profile", "/nix/var/nix/profiles/default", uid=UID)
        self.outputs[("/usr/bin/systemctl", "--user", "show", "--property=Version")] = (0, "Version=255.4\n")
        self.outputs[("/usr/bin/systemd-run", "--help")] = (0, "  --scope\n  --expand-environment=BOOL\n")
        self.outputs[("/usr/bin/loginctl", "show-user", "1000", "--property=Linger", "--value")] = (0, "yes\n")

    def node(self, path, mode, uid, **extra):
        self.nodes[path] = dict(mode=mode, uid=uid, gid=extra.pop("gid", 0),
                               nlink=extra.pop("nlink", 1), **extra)

    def directory(self, path, mode=0o755, uid=0):
        self.node(path, stat.S_IFDIR | mode, uid)

    def file(self, path, content=b"", mode=0o555, uid=0, nlink=1):
        self.node(path, stat.S_IFREG | mode, uid, content=content, nlink=nlink)

    def link(self, path, target, uid=0):
        self.node(path, stat.S_IFLNK | 0o777, uid, target=target)

    def install_maco(self, store, version, revision, help_text=MAIN_HELP, mode=0o555, uid=0):
        self.directory(store, mode=0o555)
        self.directory(store + "/bin", mode=0o555)
        physical = store + "/bin/maco"
        self.file(physical, mode=mode, uid=uid)
        self.outputs[(physical, "--version")] = (
            0, "%s\npackage_version=%s\nsource_revision=%s\nsource_state=clean\n"
            % (version, version.split()[-1], revision))
        self.outputs[(physical, "--help")] = (0, help_text)
        self.outputs[(physical, "supervise", "run", "--help")] = (0, RUN_HELP)
        self.outputs[(physical, "merge", "apply", "--help")] = (0, APPLY_HELP)

    def platform(self):
        return self.platform_value

    def uid(self):
        return self.uid_value

    def euid(self):
        return self.euid_value

    def groups(self):
        return self.group_values

    def accessible(self, path, mode):
        # Mode permissions are checked by the probe; no additional kernel denial.
        return True

    def account(self, uid):
        return "testuser", HOME

    def walk(self, path, follow_last, hops=0):
        """Like the kernel: intermediate links are followed, the last only on request."""
        if hops > 40 or not path.startswith("/"):
            return None
        current = "/"
        parts = [p for p in path.split("/") if p]
        for index, part in enumerate(parts):
            if part == ".":
                continue
            if part == "..":
                current = posixpath.dirname(current)
                continue
            current = posixpath.join(current, part)
            node = self.nodes.get(current)
            if node is None:
                return None
            if "target" in node and (index < len(parts) - 1 or follow_last):
                target = posixpath.join(posixpath.dirname(current), node["target"])
                current = self.walk(target, True, hops + 1)
                if current is None:
                    return None
        return current

    def lstat(self, path):
        node = self.nodes.get(self.walk(path, False) or "")
        if node is None:
            return None
        return types.SimpleNamespace(st_mode=node["mode"], st_uid=node["uid"],
                                     st_gid=node["gid"], st_nlink=node["nlink"])

    def readlink(self, path):
        node = self.nodes.get(self.walk(path, False) or "")
        if node is None or "target" not in node:
            raise OSError("not a link")
        return node["target"]

    def xattrs(self, path):
        return []

    def listdir(self, path):
        prefix = path.rstrip("/") + "/"
        return sorted({p[len(prefix):].split("/")[0] for p in self.nodes
                       if p.startswith(prefix) and len(p) > len(prefix)})

    def read(self, path, limit=PROBE.MAX_FILE):
        node = self.nodes.get(self.walk(path, False) or "")
        if node is None or not stat.S_ISREG(node["mode"]) or len(node["content"]) > limit:
            return None
        return node["content"]

    def run(self, argv, env, timeout):
        self.calls.append((tuple(argv), dict(env), timeout))
        return self.outputs.get(tuple(argv))

    def mounts(self):
        return list(self.mount_table)

    def executed(self, path):
        return [call for call in self.calls if call[0][0] == path]


def run(host):
    stdout = io.StringIO()
    code = PROBE.main(host, stdout)
    raw = stdout.getvalue()
    return code, raw, json.loads(raw)


class ReadyTests(unittest.TestCase):
    def test_corrupt_deep_oversized_and_non_object_doctor_are_unknown(self):
        valid = json.dumps({'schema_version': 2, 'checks': [], 'storage': {
            'has_failures': False, 'checks': [], 'observations': {'note': 'valid'}}})
        for raw in (valid.replace('valid', '\ufffd').encode('utf-8').replace(b'\xef\xbf\xbd', b'\xff'),
                    '{"nested":' + '[' * 10000 + '0' + ']' * 10000 + '}',
                    valid + ' ' * PROBE.MAX_OUTPUT, '[]', 'null', 'false', '1'):
            with self.subTest(raw=repr(raw)[:80]):
                host = FakeHost()
                host.outputs[(MACO, 'doctor', '--json', '--repo', HOME)] = (0, raw)
                result = PROBE.probe(host)
                self.assertTrue(result['ready'])
                self.assertIsNone(result['storage'])
                self.assertIsNone(result['doctor_checks'])

    def test_v1_cannot_supply_v2_storage_evidence(self):
        host = FakeHost()
        host.outputs[(MACO, 'doctor', '--json', '--repo', HOME)] = (0, json.dumps({
            'schema_version': 1, 'checks': [],
            'storage': {'has_failures': False, 'checks': [], 'observations': {}}}))
        self.assertIsNone(PROBE.probe(host)['storage'])

    def test_stdin_rejects_invalid_json_without_probing_or_tracebacks(self):
        for raw in (b'\xff', b'{', b'[]', b'null', b'true', b'1', b'"text"',
                    b'{"repo":[]}', b'{"repo":"relative"}',
                    b'{"nested":' + b'[' * 10000 + b'0' + b']' * 10000 + b'}',
                    b'{}' + b' ' * PROBE.MAX_REQUEST,
                    b'{"repo":"/' + b'a' * PROBE.MAX_REQUEST + b'"}'):
            with self.subTest(raw=repr(raw)[:80]):
                host, stdout = FakeHost(), io.StringIO()
                code = PROBE.main(host, stdout, stdin=io.BytesIO(raw))
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(stdout.getvalue()), {
                    'version': 1, 'ok': False, 'error': {'code': 'probe_failed'}})
                self.assertEqual(stdout.getvalue().count('\n'), 1)
                self.assertEqual(host.calls, [])

    def test_json_recursion_failure_is_caught_at_stdin_and_doctor_boundaries(self):
        host, stdout = FakeHost(), io.StringIO()
        host.outputs[(MACO, 'doctor', '--json', '--repo', HOME)] = (0, '{}')
        with mock.patch.object(PROBE.json, 'loads', side_effect=RecursionError) as loads:
            code = PROBE.main(host, stdout, stdin=io.BytesIO(b'{}'))
            self.assertEqual(PROBE.inspect_doctor(host, MACO, {}, HOME), {
                'storage': None, 'doctor_checks': None})
            self.assertEqual(loads.call_count, 2)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stdout.getvalue())['ok'], False)

    def test_stdin_utf8_repository_is_preserved_and_empty_request_is_supported(self):
        for request, expected in (({}, HOME), ({'repo': '/project-\u65e5\u672c'}, '/project-\u65e5\u672c')):
            host, stdout = FakeHost(), io.StringIO()
            raw = json.dumps(request, ensure_ascii=False).encode('utf-8')
            self.assertEqual(PROBE.main(host, stdout, stdin=io.BytesIO(raw)), 0)
            self.assertEqual(json.loads(stdout.getvalue())['result']['storage_repo'], expected)
        self.assertEqual(PROBE.main(FakeHost(), io.StringIO(), stdin=io.BytesIO()), 0)

    def test_v2_storage_failures_do_not_change_host_or_live_qualification(self):
        host = FakeHost()
        storage = {"has_failures": True, "checks": [
            {"id": "drvfs_permissions", "status": "FAIL", "reason": "metadata missing", "remedy": "verify separately"}],
            "observations": {"wsl_detected": True, "root_budget": {"budget_bytes": 5368709120,
                "used_bytes": 6000000000, "total_bytes": None, "available_bytes": None,
                "exceeds_budget": True, "error": None}}}
        host.outputs[(MACO, "doctor", "--json", "--repo", "/project space")] = (
            1, json.dumps({"schema_version": 2, "storage": storage, "checks": []}))
        with mock.patch.object(os, 'chmod', side_effect=AssertionError('mutation')), \
                mock.patch.object(os, 'mkdir', side_effect=AssertionError('mutation')):
            result = PROBE.probe(host, "/project space")
        self.assertTrue(result['ready'])
        self.assertEqual(result['storage'], storage)
        self.assertEqual(result['storage_repo'], '/project space')
        self.assertEqual(result['live_execution']['status'], 'unknown')
        # This is the complete command allowlist: no prepare, live run or repair.
        for argv, _, _ in host.calls:
            self.assertTrue(argv[1:] in (
                ('--version',), ('--help',), ('supervise', 'run', '--help'),
                ('merge', 'apply', '--help'), ('doctor', '--json', '--repo', '/project space'),
                ('--user', 'show', '--property=Version'),
                ('show-user', '1000', '--property=Linger', '--value')))

    def test_v1_unsupported_and_incomplete_doctor_are_unknown(self):
        for output in ((0, '{"schema_version":1,"checks":[]}'),
                       (0, '{"schema_version":3,"storage":{}}'),
                       (1, 'older binary has no doctor'),
                       (0, '{"schema_version":2,"storage":{}}'), None):
            host = FakeHost()
            host.outputs[(MACO, 'doctor', '--json', '--repo', HOME)] = output
            result = PROBE.probe(host)
            self.assertTrue(result['ready'])
            self.assertIsNone(result['storage'])
            self.assertEqual(result['live_execution']['status'], 'unknown')

    def test_ready_host_emits_one_strict_json_line_and_recommends_physical_maco(self):
        host = FakeHost()
        code, raw, envelope = run(host)
        self.assertEqual(code, 0)
        self.assertTrue(raw.endswith("\n"))
        self.assertEqual(raw.count("\n"), 1)
        self.assertEqual(set(envelope), {"version", "ok", "result"})
        self.assertEqual((envelope["version"], envelope["ok"]), (1, True))
        result = envelope["result"]
        self.assertEqual(set(result), {
            "ready", "user", "uid", "wsl_conf_systemd", "systemd_user_manager", "linger",
            "runtime_dir_private", "tools", "recommended_maco", "maco_candidates",
            "machine_global_tmpfs_warning", "workbench_prepared", "missing",
            "storage", "storage_repo", "doctor_checks", "live_execution"})
        self.assertTrue(result["ready"])
        self.assertEqual(result["missing"], [])
        self.assertEqual((result["user"], result["uid"]), ("testuser", UID))
        self.assertTrue(all(result["tools"].values()))
        self.assertEqual(set(result["tools"]),
                         {"python3", "git", "bwrap", "systemctl", "systemd_run", "loginctl"})
        self.assertEqual(result["recommended_maco"], MACO)
        self.assertFalse(result["machine_global_tmpfs_warning"])
        self.assertFalse(result["workbench_prepared"])

    def test_symlinked_profiles_resolve_to_one_physical_store_executable_inspected_once(self):
        host = FakeHost()
        result = PROBE.probe(host)
        by_path = {c["path"]: c for c in result["maco_candidates"]}
        self.assertEqual(set(by_path), {HOME + "/.nix-profile/bin/maco",
                                        "/nix/var/nix/profiles/default/bin/maco", MACO})
        profile = by_path[HOME + "/.nix-profile/bin/maco"]
        self.assertTrue(profile["is_symlink"])  # user-environment/bin/maco is itself a link
        self.assertEqual(profile["physical_path"], MACO)
        self.assertFalse(by_path[MACO]["is_symlink"])
        for candidate in by_path.values():
            self.assertTrue(candidate["compatible"])
            self.assertTrue(candidate["trusted"])
            self.assertEqual(candidate["version"], "maco 0.3.0")
            self.assertEqual(candidate["source_revision"], REVISION)
            self.assertTrue(candidate["has_steer"] and candidate["has_merge_preview"])
        # Identity/help probes and doctor run once for the selected physical file.
        self.assertEqual(sorted(c[0][1:] for c in host.executed(MACO)),
                         sorted([("--version",), ("--help",), ("supervise", "run", "--help"),
                                 ("merge", "apply", "--help"), ("doctor", "--json", "--repo", HOME)]))
        for argv, env, timeout in host.calls:
            self.assertEqual(env["LC_ALL"], "C.UTF-8")
            self.assertEqual(env["PATH"], "/usr/bin:/bin")
            self.assertLessEqual(timeout, 10)
            self.assertTrue(argv[0].startswith("/"))

    def test_final_symlink_is_reported_and_resolved(self):
        host = FakeHost()
        host.link(HOME + "/.local/bin/maco", "../../.nix-profile/bin/maco", uid=UID)
        candidate = PROBE.probe(host)["maco_candidates"][0]
        self.assertEqual(candidate["path"], HOME + "/.local/bin/maco")
        self.assertTrue(candidate["is_symlink"])
        self.assertEqual(candidate["physical_path"], MACO)
        self.assertTrue(candidate["compatible"])

    def test_prepared_entry_is_reported_without_changing_readiness(self):
        host = FakeHost()
        host.file(HOME + "/.local/share/maco/workbench/prepared.json", b"{}", mode=0o600, uid=UID)
        result = PROBE.probe(host)
        self.assertTrue(result["workbench_prepared"] and result["ready"])

    def test_prepared_entry_with_group_or_world_access_is_ignored(self):
        host = FakeHost()
        host.file(HOME + "/.local/share/maco/workbench/prepared.json", b"{}", mode=0o644, uid=UID)
        result = PROBE.probe(host)
        self.assertFalse(result["workbench_prepared"])
        self.assertTrue(result["ready"])

    def test_highest_compatible_version_is_recommended(self):
        host = FakeHost()
        host.install_maco(OLD_STORE, "maco 0.2.0", "f" * 40)
        host.link(HOME + "/.local/bin/maco", OLD, uid=UID)
        result = PROBE.probe(host)
        self.assertEqual(result["maco_candidates"][0]["physical_path"], OLD)
        self.assertTrue(result["maco_candidates"][0]["compatible"])
        self.assertEqual(result["recommended_maco"], MACO)


class NotReadyTests(unittest.TestCase):
    def test_systemd_run_without_expand_environment_blocks_readiness(self):
        host = FakeHost()
        host.outputs[("/usr/bin/systemd-run", "--help")] = (0, "  --scope\n")
        result = PROBE.probe(host)
        self.assertFalse(result["ready"])
        self.assertFalse(result["tools"]["systemd_run"])
        self.assertIn("systemd_run", result["missing"])
        self.assertEqual(host.executed("/usr/bin/systemd-run"), [
            (("/usr/bin/systemd-run", "--help"), PROBE.scrubbed_env(HOME, UID), 10.0)])

    def test_missing_bwrap_is_named_and_blocks_readiness(self):
        host = FakeHost()
        del host.nodes["/usr/bin/bwrap"]
        result = PROBE.probe(host)
        self.assertFalse(result["ready"])
        self.assertFalse(result["tools"]["bwrap"])
        self.assertEqual(result["missing"], ["bwrap"])
        self.assertEqual(result["recommended_maco"], MACO)

    def test_root_private_tool_blocks_readiness(self):
        host = FakeHost()
        host.file("/usr/bin/bwrap", mode=0o100700, uid=0)
        result = PROBE.probe(host)
        self.assertFalse(result["tools"]["bwrap"])
        self.assertFalse(result["ready"])
        self.assertEqual(result["missing"], ["bwrap"])

    def test_root_private_ancestor_blocks_readiness_cleanly(self):
        for path in ("/", "/usr", "/usr/bin"):
            for mode in (0o750, 0o700):
                with self.subTest(path=path, mode=oct(mode)):
                    host = FakeHost()
                    host.directory(path, mode=mode, uid=0)
                    code, _, envelope = run(host)
                    self.assertEqual(code, 0)
                    self.assertTrue(envelope["ok"])
                    result = envelope["result"]
                    self.assertFalse(result["tools"]["bwrap"])
                    self.assertFalse(result["ready"])
                    self.assertIn("bwrap", result["missing"])
                    self.assertFalse(any(call[0][0].startswith("/usr/bin/") for call in host.calls))

    def test_systemd_linger_runtime_and_user_manager_gaps(self):
        host = FakeHost()
        host.file("/etc/wsl.conf", b"[boot]\nsystemd=false\n", mode=0o644)
        host.outputs[("/usr/bin/loginctl", "show-user", "1000", "--property=Linger", "--value")] = (0, "no\n")
        host.outputs[("/usr/bin/systemctl", "--user", "show", "--property=Version")] = (1, "")
        host.directory("/run/user/1000", mode=0o755, uid=UID)
        result = PROBE.probe(host)
        self.assertFalse(result["ready"])
        self.assertEqual(result["missing"], ["wsl_conf_systemd", "systemd_user_manager", "linger",
                                             "runtime_dir_private"])

    def test_absent_or_malformed_wsl_conf_is_not_systemd(self):
        for content in (None, b"systemd=true\n", b"[boot\nsystemd=true", b"[network]\nsystemd=true\n"):
            host = FakeHost()
            if content is None:
                del host.nodes["/etc/wsl.conf"]
            else:
                host.file("/etc/wsl.conf", content, mode=0o644)
            self.assertFalse(PROBE.wsl_conf_systemd(host), content)

    def test_untrusted_tool_owner_or_mode_is_refused_without_execution(self):
        host = FakeHost()
        host.file("/usr/bin/systemctl", mode=0o775)
        host.file("/usr/bin/loginctl", mode=0o755, uid=UID)
        result = PROBE.probe(host)
        self.assertFalse(result["tools"]["systemctl"] or result["tools"]["loginctl"])
        self.assertFalse(result["systemd_user_manager"] or result["linger"])
        self.assertEqual(host.executed("/usr/bin/systemctl") + host.executed("/usr/bin/loginctl"), [])

    def test_privileged_tools_are_untrusted_and_never_executed(self):
        for mode, xattrs in ((0o104755, []), (0o102755, []),
                             (0o100755, ["security.capability"])):
            for name, path in PROBE.TOOLS:
                with self.subTest(mode=oct(mode), xattrs=xattrs, tool=name):
                    host = FakeHost()
                    physical = PROBE.resolve(host, path)
                    host.file(physical, mode=mode)
                    host.xattrs = lambda candidate: xattrs if candidate == physical else []
                    result = PROBE.probe(host)
                    self.assertFalse(result["tools"][name])
                    self.assertFalse(result["ready"])
                    self.assertIn(name, result["missing"])
                    self.assertEqual(host.executed(physical), [])

    def test_no_compatible_maco_is_missing(self):
        host = FakeHost()
        host.outputs[(MACO, "--help")] = (0, MAIN_HELP.replace("  steer ", "  other "))
        result = PROBE.probe(host)
        self.assertIsNone(result["recommended_maco"])
        self.assertEqual(result["missing"], ["maco"])
        candidate = result["maco_candidates"][-1]
        self.assertTrue(candidate["trusted"] and candidate["has_supervise"])
        self.assertFalse(candidate["has_steer"] or candidate["compatible"])

    def test_no_installation_reports_no_candidates(self):
        host = FakeHost()
        for path in list(host.nodes):
            if path.startswith(("/nix/store/", "/nix/var/nix/profiles/default", HOME + "/.nix-profile")):
                del host.nodes[path]
        result = PROBE.probe(host)
        self.assertEqual(result["maco_candidates"], [])
        self.assertIsNone(result["recommended_maco"])
        self.assertIn("maco", result["missing"])

    def test_failed_or_timed_out_help_is_incompatible(self):
        host = FakeHost()
        del host.outputs[(MACO, "supervise", "run", "--help")]
        candidate = PROBE.probe(host)["maco_candidates"][-1]
        self.assertFalse(candidate["has_supervise"] or candidate["has_machine_global"]
                         or candidate["compatible"])


class TrustTests(unittest.TestCase):
    def assert_untrusted(self, host, physical):
        result = PROBE.probe(host)
        candidate = [c for c in result["maco_candidates"] if c["path"] == MACO][0]
        self.assertFalse(candidate["trusted"] or candidate["compatible"])
        self.assertIsNone(candidate["version"])
        self.assertEqual(host.executed(physical), [])
        self.assertIsNone(result["recommended_maco"])
        self.assertIn("maco", result["missing"])

    def test_execute_permission_uses_owner_then_group_then_other(self):
        for uid, gid, mode, allowed in ((UID, 0, 0o701, True),
                                        (UID, 0, 0o011, False),
                                        (0, UID, 0o750, True),
                                        (0, UID, 0o701, False),
                                        (0, 0, 0o750, False),
                                        (0, 0, 0o701, True)):
            for path in (MACO, MACO_STORE + "/bin"):
                with self.subTest(uid=uid, gid=gid, mode=oct(mode), path=path):
                    host = FakeHost()
                    if path == MACO:
                        host.file(path, mode=mode, uid=uid)
                    else:
                        host.directory(path, mode=mode, uid=uid)
                    host.nodes[path]["gid"] = gid
                    self.assertEqual(PROBE.trusted_executable(host, MACO, UID), allowed)

    def test_host_access_denial_blocks_file_and_ancestor(self):
        for denied in (MACO, MACO_STORE + "/bin", "/"):
            with self.subTest(denied=denied):
                host = FakeHost()
                host.accessible = lambda path, mode: path != denied
                self.assert_untrusted(host, MACO)

    def test_group_or_world_writable_executable_is_never_run(self):
        for mode in (0o575, 0o557, 0o777):
            host = FakeHost()
            host.file(MACO, mode=mode)
            self.assert_untrusted(host, MACO)

    def test_setuid_or_setgid_executable_is_never_run(self):
        for mode in (0o104755, 0o102755):
            with self.subTest(mode=oct(mode)):
                host = FakeHost()
                host.file(MACO, mode=mode)
                self.assert_untrusted(host, MACO)

    def test_capability_executable_is_never_run(self):
        host = FakeHost()
        host.xattrs = lambda path: ["security.capability"] if path == MACO else []
        self.assert_untrusted(host, MACO)

    def test_foreign_owner_non_executable_hardlinked_or_misnamed_is_never_run(self):
        for change in ({"uid": 1001}, {"mode": 0o444}, {"nlink": 2}):
            host = FakeHost()
            host.file(MACO, **dict({"mode": 0o555}, **change))
            self.assert_untrusted(host, MACO)
        host = FakeHost()
        host.file(MACO_STORE + "/bin/maco-real", mode=0o555)
        host.link(MACO, "maco-real")
        self.assert_untrusted(host, MACO_STORE + "/bin/maco-real")

    def test_writable_non_sticky_ancestor_is_refused_but_sticky_store_is_trusted(self):
        host = FakeHost()
        host.directory(MACO_STORE + "/bin", mode=0o777)
        self.assert_untrusted(host, MACO)
        host = FakeHost()
        host.directory("/nix/store", mode=0o775)
        self.assert_untrusted(host, MACO)
        host = FakeHost()
        host.directory(HOME + "/.local/bin", mode=0o1777, uid=UID)  # sticky only trusted for root
        host.file(HOME + "/.local/bin/maco", mode=0o700, uid=UID)
        candidate = PROBE.probe(host)["maco_candidates"][0]
        self.assertFalse(candidate["trusted"])
        self.assertEqual(host.executed(HOME + "/.local/bin/maco"), [])

    def test_user_owned_private_install_is_trusted(self):
        host = FakeHost()
        host.file(HOME + "/.local/bin/maco", mode=0o700, uid=UID)
        for args in (("--version",), ("--help",), ("supervise", "run", "--help"), ("merge", "apply", "--help")):
            host.outputs[(HOME + "/.local/bin/maco",) + args] = host.outputs[(MACO,) + args]
        candidate = PROBE.probe(host)["maco_candidates"][0]
        self.assertTrue(candidate["trusted"] and candidate["compatible"])
        self.assertFalse(candidate["is_symlink"])

    def test_dangling_looping_and_relative_links_resolve_to_none(self):
        host = FakeHost()
        host.link(HOME + "/.local/bin/maco", "/opt/missing/maco", uid=UID)
        self.assertIsNone(PROBE.resolve(host, HOME + "/.local/bin/maco"))
        host.link("/usr/bin/loop-a", "loop-b")
        host.link("/usr/bin/loop-b", "loop-a")
        self.assertIsNone(PROBE.resolve(host, "/usr/bin/loop-a"))
        self.assertIsNone(PROBE.resolve(host, "relative/maco"))
        self.assertIsNone(PROBE.resolve(host, "/usr/bin/\nmaco"))
        candidate = PROBE.probe(host)["maco_candidates"][0]
        self.assertEqual((candidate["path"], candidate["physical_path"], candidate["is_symlink"],
                          candidate["trusted"]), (HOME + "/.local/bin/maco", None, True, False))

    def test_parent_components_resolve_physically(self):
        host = FakeHost()
        host.link("/usr/bin/tool", "../../nix/store/" + posixpath.basename(MACO_STORE) + "/bin/./maco")
        self.assertEqual(PROBE.resolve(host, "/usr/bin/tool"), MACO)
        self.assertEqual(PROBE.resolve(host, "/usr/bin/python3"), "/usr/bin/python3.12")

    def test_store_scan_is_bounded_ordered_and_ignores_foreign_names(self):
        host = FakeHost()
        for index in range(40):
            host.directory("/nix/store/%032d-maco-0.1.%d" % (index, index), mode=0o555)
        host.directory("/nix/store/" + "d" * 32 + "-maco", mode=0o555)
        host.directory("/nix/store/" + "e" * 32 + "-not-maco-9.9.9", mode=0o555)
        host.directory("/nix/store/" + "f" * 32 + "-maco-unified-da96110f0f64", mode=0o555)
        self.assertEqual(PROBE.version_key("unified-da96110f0f64"), ())
        self.assertEqual(PROBE.version_key("maco 0.3.0"), (0, 3, 0))
        paths = PROBE.store_candidates(host)
        self.assertEqual(len(paths), PROBE.MAX_STORE_CANDIDATES)
        self.assertEqual(paths[:2], [MACO, "/nix/store/%032d-maco-0.1.39/bin/maco" % 39])
        self.assertTrue(all("-maco-" in p and "not-maco" not in p for p in paths))

    def test_mars_store_binary_is_preferred_and_trusted_with_legacy_present(self):
        host = FakeHost()
        mars = MACO_STORE + '/bin/mars'
        host.file(mars, mode=0o555)
        host.link(USER_ENV + '/bin/mars', mars)
        for argv, output in list(host.outputs.items()):
            if argv[0] == MACO:
                host.outputs[(mars,) + argv[1:]] = output
        self.assertEqual(PROBE.store_candidates(host), [mars, MACO])
        result = PROBE.probe(host)
        self.assertEqual(result['recommended_maco'], mars)
        candidate = next(c for c in result['maco_candidates'] if c['path'] == mars)
        self.assertTrue(candidate['trusted'] and candidate['compatible'])

    def test_store_derivation_files_and_non_directories_do_not_consume_candidate_cap(self):
        for binary in ('mars', 'maco'):
            with self.subTest(binary=binary):
                host = FakeHost()
                del host.nodes[USER_ENV + '/bin/maco']
                valid = MACO_STORE + '/bin/' + binary
                if binary == 'mars':
                    host.nodes[valid] = host.nodes.pop(MACO)
                    for argv, output in list(host.outputs.items()):
                        if argv[0] == MACO:
                            host.outputs[(valid,) + argv[1:]] = output
                for index in range(40):
                    host.file('/nix/store/%032d-mars-9.%d.drv' % (index, index), mode=0o644)
                    host.file('/nix/store/%032d-maco-9.%d' % (index, index), mode=0o644)
                self.assertEqual(PROBE.store_candidates(host), [valid])
                self.assertEqual(PROBE.probe(host)['recommended_maco'], valid)

    def test_store_legacy_binary_survives_unusable_mars_sibling(self):
        for failure in ('non-executable', 'untrusted', 'loop', 'incompatible'):
            with self.subTest(failure=failure):
                host = FakeHost()
                del host.nodes[USER_ENV + '/bin/maco']
                mars = MACO_STORE + '/bin/mars'
                host.file(mars, mode=0o644 if failure == 'non-executable' else
                          0o777 if failure == 'untrusted' else 0o555)
                if failure == 'loop':
                    host.link(mars, 'mars')
                if failure == 'incompatible':
                    host.outputs[(mars, '--version')] = (0, 'mars 9.0.0')
                    host.outputs[(mars, '--help')] = (0, 'incompatible commands')
                self.assertEqual(PROBE.store_candidates(host), [mars, MACO])
                result = PROBE.probe(host)
                self.assertEqual(result['recommended_maco'], MACO)
                primary = next(c for c in result['maco_candidates'] if c['path'] == mars)
                self.assertFalse(primary['compatible'])
                if failure != 'incompatible':
                    self.assertEqual(host.executed(mars), [])

    def test_store_candidate_cap_counts_both_sibling_binaries(self):
        host = FakeHost()
        for index in range(20):
            package = '/nix/store/%032d-mars-1.%d' % (index, index)
            host.install_maco(package, 'maco 1.%d' % index, REVISION)
            host.file(package + '/bin/mars', mode=0o555)
        paths = PROBE.store_candidates(host)
        self.assertEqual(len(paths), 32)
        self.assertEqual(paths[:2], ['/nix/store/%032d-mars-1.19/bin/%s' % (19, binary)
                                    for binary in ('mars', 'maco')])
        self.assertLessEqual(len(PROBE.candidate_paths(host, HOME)), 42)

    def test_fixed_mars_candidates_precede_all_legacy_paths(self):
        paths = PROBE.candidate_paths(FakeHost(), HOME)
        primary = [HOME + '/.local/bin/mars', HOME + '/.nix-profile/bin/mars',
                   '/usr/local/bin/mars', '/usr/bin/mars',
                   '/nix/var/nix/profiles/default/bin/mars']
        self.assertEqual(paths[:5], primary)
        self.assertEqual(paths[5:10], [p.replace('/mars', '/maco') for p in primary])
        self.assertLessEqual(len(paths), 64)

    def test_store_scan_finds_mars_only_package_compatibility_binary(self):
        host = FakeHost()
        host.nodes = {path: node for path, node in host.nodes.items()
                      if not path.startswith(MACO_STORE)}
        mars_store = "/nix/store/" + "d" * 32 + "-mars-0.4.0"
        host.install_maco(mars_store, "maco 0.4.0", REVISION)
        self.assertEqual(PROBE.store_candidates(host), [mars_store + "/bin/maco"])
        self.assertEqual(PROBE.probe(host)["recommended_maco"], mars_store + "/bin/maco")

    def test_store_scan_sorts_mixed_package_names_by_numeric_version_then_name(self):
        host = FakeHost()
        names = ["d" * 32 + "-mars-0.9.0", "e" * 32 + "-maco-0.10.0",
                 "f" * 32 + "-mars-0.10.0", "9" * 32 + "-mars-unified-da96110f0f64"]
        for name in names:
            host.directory("/nix/store/" + name, mode=0o555)
        expected = [names[2], names[1], names[0], posixpath.basename(MACO_STORE), names[3]]
        self.assertEqual(PROBE.store_candidates(host),
                         ["/nix/store/" + name + "/bin/maco" for name in expected])


class TmpfsTests(unittest.TestCase):
    def config(self, host, state_root, mode=0o600, uid=UID, nlink=1):
        host.file(HOME + "/.config/maco/machine-global.json",
                  json.dumps({"version": 1, "state_root": state_root, "roots": []}).encode(),
                  mode=mode, uid=uid, nlink=nlink)

    def test_run_user_state_root_warns(self):
        host = FakeHost()
        self.config(host, "/run/user/1000/maco/state")
        result = PROBE.probe(host)
        self.assertTrue(result["machine_global_tmpfs_warning"])
        self.assertTrue(result["ready"])

    def test_owned_single_link_readable_config_with_0644_warns(self):
        host = FakeHost()
        self.config(host, "/run/user/1000/maco-state", mode=0o644)
        self.assertTrue(PROBE.probe(host)["machine_global_tmpfs_warning"])

    def test_tmpfs_mount_warns_and_disk_does_not(self):
        host = FakeHost()
        host.mount_table.append(("/var/tmp/maco state", "tmpfs"))
        self.config(host, "/var/tmp/maco state/root")
        self.assertTrue(PROBE.probe(host)["machine_global_tmpfs_warning"])
        self.config(host, HOME + "/.local/state/maco")
        self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])

    def test_untrusted_config_is_ignored(self):
        for change in ({"mode": 0o664}, {"uid": 1001}, {"nlink": 2}, {"mode": 0o244}):
            with self.subTest(change=change):
                host = FakeHost()
                self.config(host, "/run/user/1000/maco-state", **change)
                self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])
        host = FakeHost()
        self.config(host, "/run/user/1000/maco-state")
        path = HOME + "/.config/maco/machine-global.json"
        host.file(path + ".target", host.read(path), mode=0o600, uid=UID)
        host.link(path, "machine-global.json.target", uid=UID)
        self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])

    def test_config_under_untrusted_directory_is_ignored(self):
        for change in ({"mode": 0o770, "uid": UID}, {"mode": 0o700, "uid": 1001},
                       {"mode": 0o600, "uid": UID}):
            with self.subTest(change=change):
                host = FakeHost()
                self.config(host, "/run/user/1000/maco-state", mode=0o644)
                host.directory(HOME + "/.config/maco", **change)
                self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])

    def test_malformed_config_is_ignored(self):
        host = FakeHost()
        host.file(HOME + "/.config/maco/machine-global.json", b"{not json", mode=0o600, uid=UID)
        self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])
        self.config(host, "relative/state")
        self.assertFalse(PROBE.probe(host)["machine_global_tmpfs_warning"])

    def test_mountinfo_parsing_unescapes_and_picks_longest_prefix(self):
        text = ("22 1 8:1 / / rw - ext4 /dev/sdc rw\n"
                "40 22 0:5 / /run/user/1000 rw shared:9 - tmpfs tmpfs rw\n"
                "41 22 0:6 / /var/tmp/maco\\040state rw - tmpfs tmpfs rw\n"
                "garbage\n")
        mounts = PROBE.parse_mountinfo(text)
        self.assertIn(("/var/tmp/maco state", "tmpfs"), mounts)
        self.assertEqual(PROBE.filesystem_type(mounts, "/run/user/1000/x"), "tmpfs")
        self.assertEqual(PROBE.filesystem_type(mounts, "/run/user/10000"), "ext4")
        self.assertEqual(PROBE.filesystem_type(mounts, "/home/testuser"), "ext4")


class RefusalTests(unittest.TestCase):
    def test_root_setuid_or_non_linux_is_refused_with_structured_error(self):
        for change in ({"uid_value": 0}, {"euid_value": 0}, {"platform_value": "win32"}):
            host = FakeHost()
            for key, value in change.items():
                setattr(host, key, value)
            code, raw, envelope = run(host)
            self.assertEqual(code, 1)
            self.assertEqual(envelope, {"version": 1, "ok": False, "error": {"code": "operator_required"}})
            self.assertEqual(host.calls, [])

    def test_unexpected_host_failure_is_generic(self):
        host = FakeHost()
        host.account = lambda uid: (_ for _ in ()).throw(KeyError(uid))
        self.assertEqual(run(host)[2], {"version": 1, "ok": False, "error": {"code": "probe_failed"}})

    def test_embedded_isolated_source_runs_without_arguments_or_shell(self):
        source = SOURCE.read_text(encoding="utf-8")
        completed = subprocess.run([sys.executable, "-I", "-c", source], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                                   cwd=tempfile.gettempdir())
        lines = completed.stdout.decode().splitlines()
        self.assertEqual(len(lines), 1, completed.stderr)
        envelope = json.loads(lines[0])
        self.assertEqual(envelope["version"], 1)
        if sys.platform == "linux" and os.getuid() != 0:
            self.assertEqual(completed.returncode, 0 if envelope["ok"] else 1)
            self.assertIn("ready" if envelope["ok"] else "error",
                          envelope["result"] if envelope["ok"] else envelope)
        else:
            self.assertEqual((completed.returncode, envelope["error"]["code"]), (1, "operator_required"))

    def test_embedded_stdin_errors_emit_one_json_envelope_without_traceback(self):
        source = SOURCE.read_text(encoding='utf-8')
        for raw in (b'\xff', b'[]', b'{', b'{}' + b' ' * PROBE.MAX_REQUEST):
            with self.subTest(raw=repr(raw)[:40]):
                completed = subprocess.run([sys.executable, '-I', '-c', source], input=raw,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stderr, b'')
                self.assertEqual(completed.stdout.count(b'\n'), 1)
                self.assertEqual(json.loads(completed.stdout.decode('utf-8')), {
                    'version': 1, 'ok': False, 'error': {'code': 'probe_failed'}})

    def test_source_is_stdlib_only_never_writes_and_fits_one_windows_command_line(self):
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(?<![\w.])open\(", source))
        for forbidden in ("O_WRONLY", "O_RDWR", "O_CREAT", "mkdir", "unlink", "rename", "chmod",
                          "symlink(", "shell=True", "urllib", "socket", "http"):
            self.assertNotIn(forbidden, source, forbidden)
        # Reject inherited environment access, not the --expand-environment= flag.
        self.assertIsNone(re.search(r"\benviron\b", source))
        imports = set(re.findall(r"^\s*import (\w+)", source, re.M))
        self.assertLessEqual(imports, {"configparser", "errno", "json", "os", "posixpath", "re", "stat", "sys",
                                       "time", "pwd", "selectors", "signal", "subprocess"})
        # wsl.exe receives the source as one CreateProcess argument (32767 UTF-16 units).
        self.assertLess(len(source) + source.count(chr(10)) + source.count('"') * 2, 24000)


class HostXattrTests(unittest.TestCase):
    def test_lists_attributes_without_following_symlinks(self):
        with mock.patch.object(PROBE.os, "listxattr", create=True,
                               return_value=("user.note", "security.capability")) as listing:
            self.assertEqual(PROBE.Host().xattrs(MACO), ["user.note", "security.capability"])
            listing.assert_called_once_with(MACO, follow_symlinks=False)

    def test_missing_listxattr_returns_empty_list(self):
        with mock.patch.object(PROBE, "os", types.SimpleNamespace()):
            self.assertEqual(PROBE.Host().xattrs(MACO), [])

    def test_unsupported_xattrs_return_empty_list(self):
        for code in {PROBE.errno.ENOTSUP, PROBE.errno.EOPNOTSUPP, PROBE.errno.ENOSYS}:
            with self.subTest(errno=code):
                with mock.patch.object(PROBE.os, "listxattr", create=True,
                                       side_effect=OSError(code, "unsupported")):
                    self.assertEqual(PROBE.Host().xattrs(MACO), [])

    def test_other_xattr_errors_are_not_ignored(self):
        with mock.patch.object(PROBE.os, "listxattr", create=True,
                               side_effect=OSError(PROBE.errno.EACCES, "denied")):
            with self.assertRaises(OSError):
                PROBE.Host().xattrs(MACO)


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "getuid") and os.getuid() != 0,
                     "non-root Linux host")
class RealHostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(os.path.realpath(temporary.name))
        os.chmod(self.base, 0o700)
        self.host = PROBE.Host()

    def script(self, name, body, mode=0o700):
        path = self.base / name
        path.write_text("#!%s\nimport sys, time\n%s\n" % (sys.executable, body))
        path.chmod(mode)
        return path

    def test_real_symlinks_resolve_and_trust_checks_use_lstat(self):
        bin_dir = self.base / "bin"
        bin_dir.mkdir(mode=0o700)
        maco = self.script("bin/maco", "print('maco 9.9.9')")
        (self.base / "link").symlink_to("bin/maco")
        physical = PROBE.resolve(self.host, str(self.base / "link"))
        self.assertEqual(physical, str(maco))
        self.assertTrue(stat.S_ISLNK(self.host.lstat(str(self.base / "link")).st_mode))
        own = (0, os.getuid())
        # Disposable ancestors such as /tmp are sticky world-writable root dirs.
        self.assertEqual(PROBE.trusted_executable(self.host, physical, os.getuid(), own),
                         PROBE.trusted_directories(self.host, physical, os.getuid()))
        maco.chmod(0o770)
        self.assertFalse(PROBE.trusted_executable(self.host, physical, os.getuid(), own))

    def test_bounded_runner_scrubs_environment_and_enforces_limits(self):
        echo = self.script("env", "import os; print(os.environ.get('LC_ALL'), os.environ.get('SECRET'),"
                                  " sys.stdin.read() == '')")
        os.environ["SECRET"] = "leak"
        self.addCleanup(os.environ.pop, "SECRET", None)
        env = PROBE.scrubbed_env(str(self.base), os.getuid())
        self.assertEqual(self.host.run([str(echo)], env, 5), (0, "C.UTF-8 None True\n"))
        slow = self.script("slow", "time.sleep(30)")
        started = PROBE.time.monotonic()
        self.assertIsNone(self.host.run([str(slow)], env, 0.5))
        self.assertLess(PROBE.time.monotonic() - started, 5)
        noisy = self.script("noisy", "sys.stdout.write('x' * (%d + 1))" % PROBE.MAX_OUTPUT)
        self.assertIsNone(self.host.run([str(noisy)], env, 5))
        corrupt = self.script("corrupt", "sys.stdout.buffer.write(b'\\xff')")
        self.assertIsNone(self.host.run([str(corrupt)], env, 5))
        self.assertIsNone(self.host.run([str(self.base / "absent")], env, 5))

    def test_real_files_are_read_without_following_final_links(self):
        target = self.base / "config.json"
        target.write_text("{}")
        (self.base / "alias.json").symlink_to(target)
        self.assertEqual(self.host.read(str(target)), b"{}")
        self.assertIsNone(self.host.read(str(self.base / "alias.json")))
        self.assertIsNone(self.host.read(str(target), limit=1))


if __name__ == "__main__":
    unittest.main()
