"""In-memory path translation tests; no real host access or WSL invocation."""
import importlib.util
import io
import json
from pathlib import Path
import stat
import types
import unittest


SOURCE = Path(__file__).absolute().parents[1] / "workbench-wsl-path.py"
SPEC = importlib.util.spec_from_file_location("workbench_wsl_path", SOURCE)
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


class FakeHost(object):
    def __init__(self):
        self.platform_value = "linux"
        self.uid_value = self.euid_value = 1000
        self.nodes = {"/": self.node(stat.S_IFDIR | 0o755, 0),
                      "/usr": self.node(stat.S_IFDIR | 0o755, 0),
                      "/usr/bin": self.node(stat.S_IFDIR | 0o755, 0),
                      PROBE.WSLPATH: self.node(stat.S_IFREG | 0o755, 0),
                      "/mnt/i/repo": self.node(stat.S_IFDIR | 0o755, 1000)}
        self.links = {}
        self.resolved = {}
        self.denied = set()
        self.outputs = {(PROBE.WSLPATH, "-a", "-u", "I:\\repo"): (0, "/mnt/i/repo\n"),
                        (PROBE.WSLPATH, "-w", "/mnt/i/repo"): (0, "I:\\repo\n")}
        self.calls = []

    @staticmethod
    def node(mode, uid):
        return types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=0)

    def platform(self):
        return self.platform_value

    def uid(self):
        return self.uid_value

    def euid(self):
        return self.euid_value

    def groups(self):
        return {1000}

    def account(self, uid):
        return "operator", "/home/operator"

    def lstat(self, path):
        if path in self.denied:
            raise PermissionError(path)
        return self.nodes.get(path)

    def readlink(self, path):
        if path in self.denied or path not in self.links:
            raise OSError(path)
        return self.links[path]

    def realpath(self, path):
        value = self.resolved.get(path, path)
        if isinstance(value, OSError):
            raise value
        return value

    def accessible(self, path, mode):
        return path not in self.denied

    def run(self, argv, env, timeout):
        self.calls.append((argv, env, timeout))
        return self.outputs.get(tuple(argv))


class PathTests(unittest.TestCase):
    def invoke(self, path="I:\\repo", kind="windows", host=None, raw=None):
        host = host or FakeHost()
        stdout = io.StringIO()
        raw = json.dumps({"path": path, "kind": kind}).encode() if raw is None else raw
        code = PROBE.main(host, stdout, io.BytesIO(raw))
        envelope = json.loads(stdout.getvalue())
        self.assertEqual(code, 0 if envelope["ok"] else 1)
        self.assertEqual(envelope["version"], 1)
        return envelope

    def refused(self, code, **kwargs):
        self.assertEqual(self.invoke(**kwargs),
                         {"version": 1, "ok": False, "error": {"code": code}})

    def test_local_drive_spaces_unicode_custom_mount_and_drive_casing(self):
        for windows, linux, canonical, changed in [
                ("I:\\repo", "/mnt/i/repo", "I:\\repo", False),
                ("i:\\repo", "/mnt/i/repo", "I:\\repo", True),
                ("I:\\repo with spaces", "/mnt/i/repo with spaces", "I:\\repo with spaces", False),
                ("I:\\作業\\プロジェクト", "/mnt/i/作業/プロジェクト", "I:\\作業\\プロジェクト", False),
                ("I:\\repo", "/custom/i/repo", "I:\\repo", False)]:
            with self.subTest(windows=windows, linux=linux):
                host = FakeHost()
                host.outputs[(PROBE.WSLPATH, "-a", "-u", windows)] = (0, linux + "\n")
                host.outputs[(PROBE.WSLPATH, "-w", linux)] = (0, canonical + "\n")
                host.nodes[linux] = host.node(stat.S_IFDIR | 0o755, 1000)
                self.assertEqual(self.invoke(windows, host=host)["result"], {
                    "linux_path": linux, "windows_path": canonical, "drive_letter": "I",
                    "canonical_changed": changed})
                self.assertEqual([call[0] for call in host.calls], [
                    [PROBE.WSLPATH, "-a", "-u", windows], [PROBE.WSLPATH, "-w", linux]])
                for _, env, timeout in host.calls:
                    self.assertEqual(env, PROBE.scrubbed_env("/home/operator", 1000))
                    self.assertEqual(timeout, 10.0)

    def test_same_drive_link_and_cross_drive_link(self):
        for drive in ("I", "J"):
            host = FakeHost()
            host.nodes["/mnt/i/repo"] = host.node(stat.S_IFLNK | 0o777, 1000)
            target = "/mnt/" + drive.lower() + "/target"
            host.resolved["/mnt/i/repo"] = target
            host.nodes[target] = host.node(stat.S_IFDIR | 0o755, 1000)
            host.outputs[(PROBE.WSLPATH, "-w", target)] = (0, drive + ":\\target\n")
            if drive == "J":
                self.refused("cross_drive_junction", host=host)
            else:
                result = self.invoke(host=host)["result"]
                self.assertEqual(result["linux_path"], target)
                self.assertEqual(result["windows_path"], "I:\\target")
                self.assertTrue(result["canonical_changed"])

    def test_missing_denied_dangling_and_non_file_targets(self):
        for condition in ("missing", "denied", "dangling", "bad_realpath", "socket"):
            host = FakeHost()
            if condition == "missing":
                del host.nodes["/mnt/i/repo"]
            elif condition == "denied":
                host.denied.add("/mnt/i/repo")
            elif condition == "dangling":
                host.resolved["/mnt/i/repo"] = OSError("missing")
            elif condition == "bad_realpath":
                host.resolved["/mnt/i/repo"] = "//network/repo"
            else:
                host.nodes["/mnt/i/repo"] = host.node(stat.S_IFSOCK | 0o755, 1000)
            self.refused("path_inaccessible", host=host)

    def test_forward_conversion_failure_or_unusable_output(self):
        for output in (None, (1, "PRIVATE"), (0, ""), (0, "relative\n"),
                       (0, "//network/repo\n"), (0, "/repo\n/extra\n"),
                       (0, "/" + "x" * 4096), (0, "x" * (PROBE.MAX_OUTPUT + 1))):
            host = FakeHost()
            host.outputs[(PROBE.WSLPATH, "-a", "-u", "I:\\repo")] = output
            self.refused("path_inaccessible", host=host)

    def test_round_trip_network_and_device_paths_are_refused(self):
        for path in ("\\\\wsl.localhost\\Guest\\repo", "\\\\wsl$\\Guest\\repo",
                     "\\\\server\\share\\repo", "\\\\?\\I:\\repo", "\\\\.\\disk", "//server/repo"):
            host = FakeHost()
            host.outputs[(PROBE.WSLPATH, "-w", "/mnt/i/repo")] = (0, path + "\n")
            self.refused("unsupported_network_path", host=host)

    def test_network_input_and_invalid_local_paths_do_not_execute(self):
        for path in ("\\\\server\\share\\repo", "//server/share", "\\\\?\\UNC\\server\\share",
                     "\\\\.\\disk", "file://server/repo"):
            host = FakeHost()
            self.refused("unsupported_network_path", path=path, host=host)
            self.assertFalse(host.calls)
        for path in ("", "I:repo", "relative", "I:\\repo\\..\\other", "I:\\.\\repo",
                     "I:\\repo\x00", "I:\\repo\n", "I:\\repo\x85", "I:\\" + "x" * 4096):
            self.refused("invalid_path", path=path)

    def test_operator_identity_required(self):
        for platform, uid, euid in (("win32", 1000, 1000), ("linux", 0, 0), ("linux", 1000, 0)):
            host = FakeHost()
            host.platform_value, host.uid_value, host.euid_value = platform, uid, euid
            self.refused("operator_required", host=host)
            self.assertFalse(host.calls)

    def test_standard_wsl_symlink_to_init_is_accepted_and_untrusted_links_refused(self):
        host = FakeHost()
        host.nodes[PROBE.WSLPATH] = host.node(stat.S_IFLNK | 0o777, 0)
        host.links[PROBE.WSLPATH] = "/init"
        host.nodes["/init"] = host.node(stat.S_IFREG | 0o755, 0)
        result = self.invoke(host=host)
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"]["linux_path"], "/mnt/i/repo")

        # Relative parent-escape symlink resolving to a root-owned multi-call binary also works.
        host = FakeHost()
        host.nodes[PROBE.WSLPATH] = host.node(stat.S_IFLNK | 0o777, 0)
        host.links[PROBE.WSLPATH] = "../../init"
        host.nodes["/init"] = host.node(stat.S_IFREG | 0o555, 0)
        self.assertTrue(self.invoke(host=host)["ok"])

        # Dangling, foreign-owned symlink, writable target dir, and writable target binary fail closed.
        for case in ("dangling", "foreign_link", "writable_dir", "loop"):
            host = FakeHost()
            host.nodes[PROBE.WSLPATH] = host.node(stat.S_IFLNK | 0o777, 2000 if case == "foreign_link" else 0)
            if case == "dangling":
                host.links[PROBE.WSLPATH] = "/missing/init"
            elif case == "foreign_link":
                host.links[PROBE.WSLPATH] = "/init"
                host.nodes["/init"] = host.node(stat.S_IFREG | 0o755, 0)
            elif case == "writable_dir":
                host.links[PROBE.WSLPATH] = "/tmp/wslpath"
                host.nodes["/tmp"] = host.node(stat.S_IFDIR | 0o777, 0)
                host.nodes["/tmp/wslpath"] = host.node(stat.S_IFREG | 0o755, 0)
            else:
                host.links[PROBE.WSLPATH] = "/usr/bin/wslpath"
            self.refused("wslpath_unavailable", host=host)
            self.assertFalse(host.calls)

    def test_missing_untrusted_or_non_executable_tool(self):
        for mode, uid in ((None, 0), (stat.S_IFREG | 0o644, 0),
                          (stat.S_IFREG | 0o777, 0), (stat.S_IFREG | 0o4755, 0),
                          (stat.S_IFREG | 0o755, 2000), (stat.S_IFDIR | 0o755, 0)):
            host = FakeHost()
            host.nodes[PROBE.WSLPATH] = None if mode is None else host.node(mode, uid)
            self.refused("wslpath_unavailable", host=host)
            self.assertFalse(host.calls)

    def test_operator_owned_executable_and_regular_file_target(self):
        host = FakeHost()
        host.nodes[PROBE.WSLPATH] = host.node(stat.S_IFREG | 0o700, 1000)
        host.nodes["/mnt/i/repo"] = host.node(stat.S_IFREG | 0o600, 1000)
        self.assertTrue(self.invoke(host=host)["ok"])
        host.denied.add(PROBE.WSLPATH)
        self.refused("wslpath_unavailable", host=host)

    def test_linux_pass_through_with_optional_drive_mapping(self):
        for output, windows in (((0, "I:\\repo\n"), "I:\\repo"), (None, None),
                                ((1, "PRIVATE"), None), ((0, "\\\\wsl$\\Guest\\repo\n"), None),
                                ((0, "\\\\wsl.localhost\\Guest\\repo\n"), None),
                                ((0, "\\\\server\\share\n"), None), ((0, "relative\n"), None)):
            host = FakeHost()
            host.outputs[(PROBE.WSLPATH, "-w", "/repo")] = output
            result = self.invoke("/repo", "linux", host)["result"]
            self.assertEqual(result, {"linux_path": "/repo", "windows_path": windows,
                                     "drive_letter": "I" if windows else None,
                                     "canonical_changed": False})
            self.assertEqual(len(host.calls), 1)
        for path in ("//network/repo", "relative", "/repo\n", "/" + "x" * 4096):
            self.refused("invalid_path", path=path, kind="linux")

    def test_bounded_single_object_request(self):
        for raw in (b" " * (PROBE.MAX_REQUEST + 1), b"[]", b"null", b"{} {}",
                    b'{"path":"/repo","kind":"linux","extra":true}',
                    b'{"path":"/a","path":"/b","kind":"linux"}', b"\xff"):
            self.assertFalse(self.invoke(raw=raw)["ok"])
        self.assertTrue(self.invoke(raw=b'  {"path":"/repo","kind":"linux"}\n')["ok"])


if __name__ == "__main__":
    unittest.main()
