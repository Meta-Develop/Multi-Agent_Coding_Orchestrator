"""Real disposable Git/filesystem/package setup; no accounts, units or models.

Only existing user-manager/login responses and the OS passwd home are fixtures.
Git, the installed-MACO help fixture, package creation, permissions and fsync are
real. Source-service suites separately exercise the established protocol.
"""
import importlib.util
import errno
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile


SCRIPTS = Path(__file__).absolute().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SERVICE = load("workbench_session", "workbench-session.py")
PREPARE = load("workbench_prepare", "workbench-prepare.py")
PACKAGE = load("workbench_package", "workbench-package.py")
WSL = load("workbench_wsl", "workbench-wsl.py")


def snapshot(root):
    return {str(path.relative_to(root)): (path.stat().st_ino, path.stat().st_mtime_ns,
            path.stat().st_mode, path.read_bytes() if path.is_file() else None)
            for path in [root, *sorted(root.rglob("*"))]}


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux fixtures")
class PrepareTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.user_home = self.base / "home"
        self.user_home.mkdir(mode=0o700)
        self.root = self.user_home / PREPARE.RELATIVE_ROOT
        self.repo = self.base / "project with spaces"
        subprocess.run(["/usr/bin/git", "-c", "init.defaultBranch=workbench/test", "init", "--quiet", str(self.repo)], check=True)
        self.git("remote", "add", "origin", "https://github.com/Example/Project.git")
        self.maco = self.base / "maco"
        self.maco.write_text('''#!/usr/bin/python3
import sys
if sys.argv[1:] == ["--help"]:
    print("  supervise  Supervise\\n  machine-global  Claims")
elif sys.argv[1:] == ["supervise", "run", "--help"]:
    print("--run-id --machine-global-config --machine-global-runtime-root-id")
else:
    raise SystemExit("FIXTURE: command would start work")
''')
        self.maco.chmod(0o700)
        self.bundle = self.base / "maco-workbench.pyz"
        PACKAGE.build(self.bundle)
        self.args = ["prepare", "--repo", str(self.repo), "--github-repo", "Example/Project", "--maco", str(self.maco)]
        self.calls = []
        self.linger = "yes"
        self.manager = True
        self.start_patch(patch.object(SERVICE, "ADMIN_UID", os.stat("/").st_uid))
        self.start_patch(patch.object(WSL, "ADMIN_UID", os.stat("/").st_uid))
        self.start_patch(patch.object(PREPARE, "home", return_value=self.user_home))
        self.start_patch(patch.object(sys, "argv", [str(self.bundle)]))
        original_directory = PREPARE.check_directory
        def directories(path, **options):
            if str(path) == "/run/user/%d" % os.getuid():
                return {"device": 1, "inode": 2}
            return original_directory(path, **options)
        self.start_patch(patch.object(PREPARE, "check_directory", side_effect=directories))
        original_command = PREPARE.command
        def command(argv):
            self.calls.append(argv)
            if argv[0] == SERVICE.LOGINCTL:
                return self.linger
            if argv[0] == SERVICE.SYSTEMCTL:
                SERVICE.require(self.manager, "prerequisite_failed", "Fixture user manager unavailable")
                return "Version=256"
            if argv[0] == SERVICE.SYSTEMD_RUN:
                self.assertEqual(argv[1:], ["--help"])
                return "--expand-environment=BOOL --scope"
            return original_command(argv)
        self.start_patch(patch.object(PREPARE, "command", side_effect=command))

    def start_patch(self, item):
        item.start()
        self.addCleanup(item.stop)

    def git(self, *argv):
        subprocess.run(["/usr/bin/git", "-C", str(self.repo), *argv], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def request(self, argv=None, stdin=None):
        output = io.StringIO()
        code = PREPARE.main(self.args if argv is None else argv, io.StringIO(stdin or ""), output)
        response = json.loads(output.getvalue())
        self.assertEqual(code == 0, response["ok"], response)
        return response

    def prepared(self):
        preview = self.request()
        self.assertTrue(preview["ok"], preview)
        argv = self.args + ["--confirm", preview["result"]["preview_id"]]
        result = self.request(argv)
        self.assertTrue(result["ok"], result)
        return argv

    def error(self, code, argv=None):
        response = self.request(argv)
        self.assertFalse(response["ok"], response)
        self.assertEqual(response["error"]["code"], code, response)

    def test_real_dry_setup_confirmation_duplicate_and_readonly_list(self):
        before_home, before_repo = snapshot(self.user_home), snapshot(self.repo)
        preview = self.request()
        self.assertTrue(preview["ok"], preview)
        self.assertFalse(preview["result"]["writes"])
        self.assertEqual(snapshot(self.user_home), before_home)
        self.assertEqual(snapshot(self.repo), before_repo)
        argv = self.args + ["--confirm", preview["result"]["preview_id"]]
        self.assertTrue(self.request(argv)["result"]["prepared"])
        before = snapshot(self.root)
        duplicate = self.request(argv)
        self.assertTrue(duplicate["ok"], duplicate)
        self.assertFalse(duplicate["result"]["writes"])
        self.assertEqual(snapshot(self.root), before)
        self.calls.clear()
        with patch.object(SERVICE, "invoke", side_effect=AssertionError("list cannot execute a process")):
            listed = self.request([], '{"version":1,"command":"list"}')
        self.assertTrue(listed["ok"], listed)
        self.assertEqual(listed["result"]["runs"], [])
        self.assertRegex(listed["service_id"], r"^s-[0-9a-f]{64}$")
        repeated_list = self.request([], '{"version":1,"command":"list"}')
        self.assertEqual(repeated_list["service_id"], listed["service_id"])
        refused = self.request([], json.dumps({"version": 1, "command": "list", "expected_service_id": "s-" + "0" * 64}))
        self.assertEqual(refused["error"]["code"], "service_mismatch")
        self.assertEqual(snapshot(self.root), before)
        self.assertEqual(snapshot(self.repo), before_repo)
        self.assertEqual(self.calls, [])
        for name in ("state", "runtime", "claims"):
            self.assertEqual((self.root / name).stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / "machine-global.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "entry.pyz").read_bytes(), self.bundle.read_bytes())

    def test_project_scripts_git_environment_hooks_and_filters_are_never_run(self):
        marker = self.base / "PROJECT_CODE_RAN"
        hook = self.repo / "evil"
        hook.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\n")
        hook.chmod(0o700)
        self.git("config", "core.fsmonitor", str(hook))
        self.git("config", "core.hooksPath", str(self.repo))
        (self.repo / "workbench-session.py").write_text("raise Exception('PROJECT CODE')")
        with patch.dict(os.environ, {"GIT_DIR": str(self.base / "missing"), "GIT_CONFIG_COUNT": "1",
                 "GIT_CONFIG_KEY_0": "remote.origin.url", "GIT_CONFIG_VALUE_0": "https://github.com/Bad/Scope.git"}):
            self.assertTrue(self.request()["ok"])
        self.assertFalse(marker.exists())

    def test_wrong_remote_nested_repo_and_exact_spelling_are_refused(self):
        self.git("remote", "set-url", "origin", "https://github.com/Other/Project.git")
        self.error("repository_mismatch")
        self.git("remote", "set-url", "origin", "https://github.com/Example/Project.git")
        nested = self.repo / "nested"
        nested.mkdir()
        argv = self.args.copy()
        argv[2] = str(nested)
        self.error("repository_root_required", argv)
        argv[2] = str(self.repo) + "/."
        self.error("repository_root_required", argv)

    def test_multiple_origins_url_rewrite_and_nongit_fail(self):
        self.git("config", "remote.origin.pushurl", "https://github.com/Bad/Scope.git")
        self.error("repository_mismatch")
        self.git("config", "--unset", "remote.origin.pushurl")
        self.git("config", "--add", "remote.origin.url", "https://github.com/Bad/Scope.git")
        self.error("repository_mismatch")
        self.git("config", "--unset-all", "remote.origin.url")
        self.git("config", "remote.origin.url", "https://github.com/Example/Project.git")
        self.git("config", "url.https://github.com/Bad/.insteadOf", "https://github.com/Example/")
        self.error("repository_mismatch")
        other = self.base / "not git"
        other.mkdir()
        argv = self.args.copy()
        argv[2] = str(other)
        self.error("prerequisite_failed", argv)

    def test_missing_tools_manager_linger_and_maco_capability_fail_without_writes(self):
        self.linger = "no"
        self.error("persistence_unavailable")
        self.linger, self.manager = "yes", False
        self.error("prerequisite_failed")
        self.manager = True
        with patch.object(PREPARE, "fixed_tool", side_effect=FileNotFoundError(errno.ENOENT, "fixture missing tool")):
            self.error("path_missing")
        self.maco.write_text("#!/bin/sh\nprintf 'old help\\n'\n")
        self.error("native_unsupported")
        self.assertFalse(self.root.exists())

    def test_confirmation_pins_preview_and_never_silently_rebinds(self):
        preview = self.request()["result"]["preview_id"]
        self.maco.write_text(self.maco.read_text() + "\n# changed installed bytes\n")
        self.error("stale_preview", self.args + ["--confirm", preview])
        self.assertFalse(self.root.exists())
        self.prepared()
        before = snapshot(self.root)
        argv = self.args.copy()
        argv[4] = "Other/Project"
        self.git("remote", "set-url", "origin", "https://github.com/Other/Project.git")
        self.error("already_bound", argv)
        self.assertEqual(before, snapshot(self.root))

    def test_permissions_symlinks_hardlinks_and_existing_state_are_refused(self):
        self.repo.chmod(0o777)
        self.error("unsafe_path")
        self.repo.chmod(0o700)
        link = self.base / "link"
        link.symlink_to(self.repo, target_is_directory=True)
        argv = self.args.copy()
        argv[2] = str(link)
        self.error("unsafe_path", argv)
        os.link(self.maco, self.base / "other-maco")
        self.error("unsafe_file")
        (self.base / "other-maco").unlink()
        self.root.mkdir(parents=True, mode=0o700)
        (self.root / "entry.pyz").symlink_to(self.bundle)
        self.error("symlink_refused")

    def test_existing_home_and_package_in_project_are_refused(self):
        self.user_home.chmod(0o777)
        self.error("unsafe_path")
        self.user_home.chmod(0o700)
        bundled_project = self.repo / "entry.pyz"
        bundled_project.write_bytes(self.bundle.read_bytes())
        with patch.object(sys, "argv", [str(bundled_project)]):
            self.error("project_path_refused")
        with patch.object(PREPARE, "home", return_value=self.repo):
            self.error("project_path_refused")

    def test_incomplete_setup_and_unsafe_existing_directory_are_preserved(self):
        self.root.mkdir(parents=True, mode=0o700)
        state = self.root / "state"
        state.mkdir(mode=0o700)
        receipt = state / "existing-receipt"
        receipt.write_text("preserve incomplete state")
        before = snapshot(self.root)
        self.error("setup_incomplete")
        self.assertEqual(snapshot(self.root), before)
        receipt.unlink()
        state.chmod(0o755)
        self.error("unsafe_state")
        self.assertEqual(state.stat().st_mode & 0o777, 0o755)

    def test_changed_config_directory_repository_or_installed_binary_refuse_list(self):
        self.prepared()
        for target in (self.root / "machine-global.json", self.maco):
            before = target.read_bytes()
            target.write_bytes(before + b"\n")
            self.error("stale_identity", [])
            target.write_bytes(before)
        prior = self.root / "runtime-old"
        (self.root / "runtime").rename(prior)
        (self.root / "runtime").mkdir(mode=0o700)
        self.error("stale_identity", [])
        (self.root / "runtime").rmdir()
        prior.rename(self.root / "runtime")
        self.repo.rename(self.base / "old-repo")
        self.repo.mkdir()
        (self.repo / ".git").mkdir()
        self.error("stale_identity", [])

    def test_gui_preview_confirm_and_first_list_bind_the_same_domain_without_path_lookup(self):
        # Fixture installed MACO at the fixed supported user location. Only the
        # user manager/runtime responses are substituted; Git and service are real.
        installed = self.user_home / ".local/bin/maco"
        installed.parent.mkdir(parents=True)
        self.maco.rename(installed)
        request = {"repo": str(self.repo), "github_repo": "Example/Project"}
        raw, provenance = PACKAGE.bundle(PACKAGE.sources())
        def gui(value):
            output = io.StringIO()
            code = PREPARE.gui_main(value, raw, provenance, output)
            result = json.loads(output.getvalue())
            self.assertEqual(result["ok"], code == 0, result)
            return result
        before = snapshot(self.user_home)
        with patch.dict(os.environ, {"PATH": "/does/not/exist"}):
            preview = gui(request)
            self.assertTrue(preview["ok"], preview)
            self.assertEqual(snapshot(self.user_home), before)
            request["confirm"] = preview["result"]["preview_id"]
            confirmed = gui(request)
            self.assertTrue(confirmed["ok"], confirmed)
            before = snapshot(self.root)
            repeat = gui(request)
            self.assertFalse(repeat["result"]["writes"])
            self.assertEqual(repeat["result"]["service_id"], confirmed["result"]["service_id"])
            self.assertEqual(snapshot(self.root), before)
        with patch.object(SERVICE, "invoke", side_effect=AssertionError("first list must not launch anything")):
            listed = self.request([], json.dumps({"version": 1, "command": "list",
                "expected_service_id": confirmed["result"]["service_id"]}))
        self.assertTrue(listed["ok"], listed)
        self.assertEqual(listed["service_id"], confirmed["result"]["service_id"])
        self.assertEqual(listed["result"]["runs"], [])
        self.assertEqual(snapshot(self.root), before)
        self.git("remote", "set-url", "origin", "https://github.com/Other/Project.git")
        request.pop("confirm")
        refused = gui(request)
        self.assertEqual(refused["error"]["code"], "repository_mismatch")
        self.assertEqual(snapshot(self.root), before)

    def alternative(self):
        config = self.user_home / ".config/maco/machine-global.json"
        config.parent.mkdir(parents=True)
        claims, runtime = self.base / "installed-claims", self.base / "installed-runtime"
        claims.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        config.write_text(json.dumps({"version": 1, "state_root": str(claims), "roots": [{
            "id": "existing", "path": str(runtime), "protected_paths": [], "quarantine_grace_seconds": 86400}]}))
        config.chmod(0o600)
        return config

    def test_existing_alternative_config_requires_explicit_selection_and_is_preserved(self):
        config = self.alternative()
        before = snapshot(config.parent)
        self.error("existing_config_requires_selection")
        self.args += ["--machine-global-config", str(config), "--machine-global-runtime-root-id", "existing"]
        argv = self.prepared()
        self.assertFalse((self.root / "machine-global.json").exists())
        self.assertEqual(snapshot(config.parent), before)
        self.assertFalse(self.request(argv)["result"]["writes"])
        self.assertTrue(self.request([], '{"version":1,"command":"list"}')["ok"])

    def test_alternative_config_missing_id_duplicate_keys_and_in_repo_roots_refuse(self):
        config = self.alternative()
        self.args += ["--machine-global-config", str(config), "--machine-global-runtime-root-id", "absent"]
        self.error("invalid_config")
        self.args[-1] = "existing"
        value = json.loads(config.read_text())
        value["roots"][0]["path"] = str(self.repo)
        config.write_text(json.dumps(value))
        self.error("project_path_refused")
        config.write_text('{"version":1,"version":1}')
        self.error("invalid_json")
        self.assertFalse(self.root.exists())

    def test_package_is_reproducible_and_contains_actual_source_provenance(self):
        second = self.base / "second.pyz"
        PACKAGE.build(second)
        self.assertEqual(self.bundle.read_bytes(), second.read_bytes())
        with zipfile.ZipFile(self.bundle) as archive:
            provenance = json.loads(archive.read("provenance.json"))
            self.assertEqual(provenance["service_source"], json.loads((SCRIPTS / "workbench-SOURCE.json").read_text()))
            self.assertNotIn("service_commit", provenance)
            self.assertEqual(archive.read("workbench_session.py"), (SCRIPTS / "workbench-session.py").read_bytes())
        result = subprocess.run(["/usr/bin/python3", "-I", str(self.bundle), "--help"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class WslTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / WSL.RELATIVE_ROOT
        self.root.mkdir(parents=True, mode=0o700)
        self.entry = self.root / "entry.pyz"
        self.entry.write_bytes(b"fixture zipapp bytes")
        self.entry.chmod(0o600)
        admin = patch.object(WSL, "ADMIN_UID", os.stat("/").st_uid)
        admin.start()
        self.addCleanup(admin.stop)
        passwd = patch.object(WSL.pwd, "getpwuid", return_value=type("User", (), {"pw_dir": str(self.base)})())
        passwd.start()
        self.addCleanup(passwd.stop)

    def test_prepared_entry_uses_passwd_home_no_shell_and_fixed_interpreter(self):
        try:
            with patch.dict(os.environ, {"PATH": "/usr/bin", "HOME": "/wrong/home"}), patch.object(WSL.os, "execve") as execute:
                WSL.dispatch()
                executable, argv, env = execute.call_args.args
                self.assertEqual(executable, "/usr/bin/python3")
                self.assertEqual(argv[:2], ["/usr/bin/python3", "-I"])
                self.assertTrue(argv[2].startswith("/proc/self/fd/"))
                fd = int(argv[2].split("/")[-1])
                self.assertEqual(os.read(fd, 100), b"fixture zipapp bytes")
                self.assertEqual(env["HOME"], str(self.base))
        finally:
            if 'fd' in locals():
                os.close(fd)

    def test_open_zipapp_exec_is_real_and_preserves_json_stdin(self):
        with zipfile.ZipFile(self.entry, "w") as archive:
            archive.writestr("__main__.py", "import json,sys; print(json.dumps({'received':json.load(sys.stdin)}))")
        def execute(program, argv, env):
            fd = int(argv[-1].split("/")[-1])
            try:
                result = subprocess.run(argv, env=env, pass_fds=(fd,), input=b'{"version":1,"command":"list"}',
                                        capture_output=True, timeout=5)
            finally:
                os.close(fd)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["received"], {"version": 1, "command": "list"})
        with patch.dict(os.environ, {"PATH": "/usr/bin"}), patch.object(WSL.os, "execve", side_effect=execute):
            WSL.dispatch()

    def test_legacy_wrapper_keeps_exact_execution_and_environment(self):
        wrapper = self.base / "maco-workbench-session"
        wrapper.write_text("#!/bin/sh\nexit 42\n")
        wrapper.chmod(0o700)
        with patch.dict(os.environ, {"PATH": str(self.base), "LEGACY_SETTING": "retained"}), patch.object(WSL.os, "execve") as execute:
            WSL.dispatch()
            self.assertEqual(execute.call_args.args[:2], (str(wrapper), [str(wrapper)]))
            self.assertEqual(execute.call_args.args[2]["LEGACY_SETTING"], "retained")
        # A nonzero legacy exit cannot trigger prepared fallback: exec replaces
        # the process, and the exact existing wrapper remains the result source.
        source = (SCRIPTS / "workbench-wsl.py").read_text().replace(
            "ADMIN_UID = 0", "ADMIN_UID = %d" % os.stat("/").st_uid)
        result = subprocess.run(["/usr/bin/python3", "-I", "-c", source],
                                env={"PATH": str(self.base)}, capture_output=True)
        self.assertEqual(result.returncode, 42, result.stderr)

    def test_unsafe_legacy_wrapper_does_not_fall_back(self):
        wrapper = self.base / "maco-workbench-session"
        wrapper.symlink_to(self.entry)
        with patch.dict(os.environ, {"PATH": str(self.base)}):
            with self.assertRaises(WSL.Refusal) as caught:
                WSL.dispatch()
        self.assertEqual(caught.exception.code, "permission_denied")

    def test_absent_prepared_entry_and_unsafe_modes_report_errors(self):
        self.entry.write_bytes(b"x" * (1024 * 1024 + 1))
        with self.assertRaises(WSL.Refusal) as caught:
            WSL.regular(self.entry, private=True)
        self.assertEqual(caught.exception.code, "unsafe_file")
        self.entry.chmod(0o644)
        with patch.dict(os.environ, {"PATH": "/usr/bin"}):
            with self.assertRaises(WSL.Refusal) as caught:
                WSL.dispatch()
            self.assertEqual(caught.exception.code, "unsafe_file")
            self.entry.unlink()
            with patch.object(sys, "stdout", new_callable=io.StringIO) as output:
                self.assertEqual(WSL.main(), 1)
                self.assertEqual(json.loads(output.getvalue())["error"]["code"], "prepared_route_unavailable")


if __name__ == "__main__":
    unittest.main()
