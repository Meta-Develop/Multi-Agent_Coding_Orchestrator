"""Real disposable Git/filesystem/package setup; no accounts, units or models.

Only existing user-manager/login responses and the OS passwd home are fixtures.
Git, the installed-MARS help fixture, package creation, permissions and fsync are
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
import types
import unittest
from fnmatch import fnmatchcase
from unittest.mock import patch
import zipfile
import zipimport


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
        self.mars = self.base / "mars"
        self.mars.write_text('''#!/usr/bin/python3
import sys
if sys.argv[1:] == ["--help"]:
    print("  supervise  Supervise\\n  machine-global  Claims")
elif sys.argv[1:] == ["supervise", "run", "--help"]:
    print("--run-id --machine-global-config --machine-global-runtime-root-id")
else:
    raise SystemExit("FIXTURE: command would start work")
''')
        self.mars.chmod(0o700)
        self.bundle = self.base / "mars-workbench.pyz"
        PACKAGE.build(self.bundle)
        # Exercise the built artifact's actual merged Service and entry, rather
        # than a substitute Service or a hand-maintained argument namespace.
        importer = zipimport.zipimporter(str(self.bundle))
        packaged_service = types.ModuleType("workbench_session")
        exec(importer.get_code("workbench_session"), packaged_service.__dict__)
        self.start_patch(patch.dict(sys.modules, {"workbench_session": packaged_service}))
        packaged_prepare = types.ModuleType("packaged_prepare")
        exec(importer.get_code("__main__"), packaged_prepare.__dict__)
        self.start_patch(patch.object(sys.modules[__name__], "SERVICE", packaged_service))
        self.start_patch(patch.object(sys.modules[__name__], "PREPARE", packaged_prepare))
        self.args = ["prepare", "--repo", str(self.repo), "--github-repo", "Example/Project", "--mars", str(self.mars)]
        self.calls = []
        self.linger = "yes"
        self.manager = True
        self.inventory = True
        self.units = []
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
                if argv[2] == "list-units":
                    SERVICE.require(self.inventory, "prerequisite_failed", "Fixture unit inventory unavailable")
                    self.assertEqual(argv[3:9], ["--all", "--plain", "--no-legend", "--no-pager", "--full", "--"])
                    return "\n".join(unit for unit in self.units
                                     if any(fnmatchcase(unit.split()[0], pattern) for pattern in argv[9:]))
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

    def gui(self, request):
        raw, provenance = PACKAGE.bundle(PACKAGE.sources())
        output = io.StringIO()
        code = PREPARE.gui_main(request, raw, provenance, output)
        response = json.loads(output.getvalue())
        self.assertEqual(code == 0, response["ok"], response)
        return response

    def policy(self):
        policy = self.base / "validation.json"
        # Would leave a marker if any setup path executed validation.
        policy.write_text(json.dumps({"version": 1, "commands": ["touch " + str(self.base / "RAN")]}))
        policy.chmod(0o600)
        return policy

    def test_retained_records_fence_prepare_and_confirm_without_changes(self):
        preview = self.request()["result"]["preview_id"]
        retained = self.user_home / PREPARE.RETAINED_ROOT
        state = retained / "state"
        state.mkdir(parents=True, mode=0o700)
        retained.chmod(0o700)
        record = state / "registry.json"
        record.touch(mode=0o600)
        for contents in ('{"runs":{"wb-active":{"attempts":[{"phase":"reserved"}]}}}',
                         '{"runs":{"wb-finished":{"snapshot":{"terminal":true}}}}',
                         '{incomplete'):
            with self.subTest(contents=contents):
                record.write_text(contents)
                before = snapshot(self.user_home)
                self.error("cutover_required")
                self.error("cutover_required", self.args + ["--confirm", preview])
                self.assertEqual(snapshot(self.user_home), before)
                self.assertFalse(self.root.exists())
        gui = self.gui({"repo": str(self.repo), "github_repo": "Example/Project"})
        self.assertEqual(gui["error"]["code"], "cutover_required")

    def test_fresh_setup_fences_legacy_services_and_orphan_scopes(self):
        preview = self.request()["result"]["preview_id"]
        for unit in ("maco-workbench-abc-1.service loaded activating start",
                     "maco-workbench-command-abc.scope loaded active running",
                     "mars-workbench-command-abc.scope loaded inactive dead"):
            with self.subTest(unit=unit):
                self.units[:] = [unit]
                before = snapshot(self.user_home)
                self.error("cutover_required")
                self.error("cutover_required", self.args + ["--confirm", preview])
                self.assertEqual(snapshot(self.user_home), before)

    def test_confirm_rechecks_unit_inventory_before_first_write(self):
        before = snapshot(self.user_home)
        original = PREPARE.confirm
        def confirm(binding, raw):
            self.inventory = False
            return original(binding, raw)
        preview = self.request()["result"]["preview_id"]
        with patch.object(PREPARE, "confirm", side_effect=confirm):
            self.error("prerequisite_failed", self.args + ["--confirm", preview])
        self.assertEqual(snapshot(self.user_home), before)

    def test_existing_binding_reconnects_with_its_current_units_only(self):
        argv = self.prepared()
        before = snapshot(self.user_home)
        self.units[:] = ["mars-workbench-abc-1.service loaded active running"]
        self.assertFalse(self.request(argv)["result"]["writes"])
        self.units.append("maco-workbench-abc-1.service loaded failed failed")
        self.error("cutover_required", argv)
        self.assertEqual(snapshot(self.user_home), before)

    def archive_list(self, service_id):
        # Execute the unchanged installed zipapp in a fresh isolated Python.
        # Substitute passwd home and the sandbox's remapped administrator UID.
        # Service construction, parser, dispatch and all archive bytes are real.
        harness = """import os,pwd,runpy,sys,types,zipimport
entry, home = sys.argv[1:]
pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_dir=home)
service = types.ModuleType('workbench_session')
exec(zipimport.zipimporter(entry).get_code('workbench_session'), service.__dict__)
service.ADMIN_UID = os.stat('/').st_uid
sys.modules['workbench_session'] = service
sys.argv = [entry]
runpy.run_path(entry, run_name='__main__')
"""
        result = subprocess.run(["/usr/bin/python3", "-I", "-c", harness,
            str(self.root / PREPARE.ENTRY), str(self.user_home)],
            input=json.dumps({"version": 1, "command": "list", "expected_service_id": service_id}),
            capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        response = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, (response, result.stderr))
        self.assertEqual(response["service_id"], service_id)
        self.assertEqual(response["result"]["runs"], [])
        return response

    def test_explicit_choices_preview_confirm_and_archive_reconnect_have_identical_scopes(self):
        policy = self.policy()
        # A fixed-location symlink remains refused; the explicitly selected
        # physical executable is never resolved, installed or relinked.
        fixed = self.user_home / ".local/bin/mars"
        fixed.parent.mkdir(parents=True)
        fixed.symlink_to(self.mars)
        request = {"repo": str(self.repo), "github_repo": "Example/Project"}
        self.assertEqual(self.gui(request)["error"]["code"], "symlink_refused")
        request.update(mars=str(self.mars), validation_policy=str(policy),
                       apply_branch="workbench/integration", inbox_project_root=r"C:\Projects\Project")
        before_home, before_repo = snapshot(self.user_home), snapshot(self.repo)
        preview = self.gui(request)
        self.assertTrue(preview["ok"], preview)
        self.assertEqual(snapshot(self.user_home), before_home)
        self.assertEqual(snapshot(self.repo), before_repo)
        for key in ("mars", "validation_policy", "apply_branch", "inbox_project_root"):
            self.assertEqual(preview["result"][key], request[key])
        request["confirm"] = preview["result"]["preview_id"]
        confirmed = self.gui(request)
        self.assertTrue(confirmed["ok"], confirmed)
        before = snapshot(self.root)
        self.archive_list(confirmed["result"]["service_id"])
        # Empty optional inputs on reconnect retain the already reviewed domain.
        reconnect = self.gui({"repo": str(self.repo), "github_repo": "Example/Project"})
        self.assertTrue(reconnect["ok"], reconnect)
        self.assertEqual(reconnect["result"]["preview_id"], request["confirm"])
        repeated = self.gui(request)
        self.assertEqual(repeated["result"]["service_id"], confirmed["result"]["service_id"])
        self.assertFalse(repeated["result"]["writes"])
        saved = SERVICE.decode(PREPARE.read_private(self.root / PREPARE.SETTINGS))
        args = PREPARE.service_args(saved)
        self.assertEqual(args.inbox_project_root, request["inbox_project_root"])
        self.assertEqual(args.validation_policy, str(policy))
        self.assertEqual(args.apply_branch, request["apply_branch"])
        for name, value in (("apply_branch", "workbench/other"),
                            ("inbox_project_root", r"D:\Other")):
            changed = {**request, name: value}
            self.assertEqual(self.gui(changed)["error"]["code"], "already_bound")
        self.assertEqual(snapshot(self.root), before)
        self.assertFalse((self.base / "RAN").exists())

    def test_policy_drift_between_preview_confirm_and_after_binding_fails_closed(self):
        policy = self.policy()
        self.args += ["--validation-policy", str(policy)]
        preview = self.request()["result"]["preview_id"]
        original = policy.read_bytes()
        policy.write_bytes(original + b"\n")
        self.error("stale_preview", self.args + ["--confirm", preview])
        self.assertFalse(self.root.exists())
        policy.write_bytes(original)
        self.prepared()
        before = snapshot(self.root)
        policy.write_bytes(original + b"\n")
        self.error("stale_identity", [])
        self.assertEqual(snapshot(self.root), before)
        policy.write_bytes(original)
        replaced = self.base / "replaced.json"
        replaced.write_bytes(original)
        replaced.chmod(0o600)
        replaced.replace(policy)
        self.error("stale_identity", [])
        self.assertEqual(snapshot(self.root), before)

    def test_previous_binding_without_optional_fields_keeps_default_service_identity(self):
        old_sources = PACKAGE.sources()
        old_sources["workbench-prepare.py"] += b"\n# Previously published package revision.\n"
        old_raw, _ = PACKAGE.bundle(old_sources)
        self.bundle.write_bytes(old_raw)
        self.prepared()
        saved = SERVICE.decode(PREPARE.read_private(self.root / PREPARE.SETTINGS))
        for name in ("validation_policy", "apply_branch", "inbox_project_root"):
            self.assertNotIn(name, saved["binding"])
            self.assertIsNone(getattr(PREPARE.service_args(saved), name))
        listed = self.request([], '{"version":1,"command":"list"}')
        before = snapshot(self.root)
        self.archive_list(listed["service_id"])
        preview = self.gui({"repo": str(self.repo), "github_repo": "Example/Project"})
        self.assertTrue(preview["ok"], preview)
        self.assertIsNone(preview["result"]["inbox_project_root"])
        repeated = self.gui({"repo": str(self.repo), "github_repo": "Example/Project",
                             "confirm": preview["result"]["preview_id"]})
        self.assertTrue(repeated["ok"], repeated)
        self.assertFalse(repeated["result"]["writes"])
        self.assertEqual(repeated["result"]["service_id"], listed["service_id"])
        self.assertEqual((self.root / PREPARE.ENTRY).read_bytes(), old_raw)
        # Adding authorization to a previous binding requires reconciliation,
        # never an in-place adoption, even when the policy is valid.
        policy = self.policy()
        self.error("already_bound", self.args + ["--validation-policy", str(policy)])
        self.assertEqual(snapshot(self.root), before)

    def test_optional_inputs_require_physical_trusted_outside_paths_and_exact_scopes(self):
        policy = self.policy()
        for flag, value in (("--apply-branch", "main"), ("--inbox-project-root", "relative"),
                            ("--inbox-project-root", r"C:\Projects\..\Other"),
                            ("--validation-policy", str(policy) + "/.")):
            self.assertFalse(self.request(self.args + [flag, value])["ok"])
        project_policy = self.repo / "policy.json"
        project_policy.write_bytes(policy.read_bytes())
        self.error("project_path_refused", self.args + ["--validation-policy", str(project_policy)])
        policy.chmod(0o666)
        self.error("unsafe_file", self.args + ["--validation-policy", str(policy)])
        policy.chmod(0o600)
        link = self.base / "policy-link.json"
        link.symlink_to(policy)
        self.error("symlink_refused", self.args + ["--validation-policy", str(link)])
        self.assertFalse(self.root.exists())

    def test_gui_selects_fixed_user_mars(self):
        directory = self.user_home / '.local/bin'
        directory.mkdir(parents=True)
        binary = directory / 'mars'
        binary.write_bytes(self.mars.read_bytes())
        binary.chmod(0o700)
        result = self.gui({'repo': str(self.repo), 'github_repo': 'Example/Project'})
        self.assertTrue(result['ok'], result)
        self.assertEqual(result['result']['mars'], str(directory / 'mars'))
        self.assertFalse(self.root.exists())

    def test_identity_accepts_mars_and_retains_executable_guards(self):
        for name in ('mars', 'other'):
            binary = self.base / name
            binary.write_bytes(b'fixture')
            binary.chmod(0o700)
            if name == 'other':
                with self.assertRaises(SERVICE.Refusal):
                    SERVICE.identity(binary, executable=True)
            else:
                self.assertEqual(SERVICE.identity(binary, executable=True)['path'], str(binary))
                binary.chmod(0o600)
                with self.assertRaises(SERVICE.Refusal):
                    SERVICE.identity(binary, executable=True)

    def test_gui_explicit_executable_refuses_unsafe_paths_and_probes_live_help(self):
        request = {"repo": str(self.repo), "github_repo": "Example/Project", "mars": str(self.mars)}
        for value, code in (("relative/mars", "unsafe_path"),
                            (str(self.mars) + "/", "unsafe_path")):
            self.assertEqual(self.gui({**request, "mars": value})["error"]["code"], code)
        in_project = self.repo / "mars"
        in_project.write_bytes(self.mars.read_bytes())
        in_project.chmod(0o700)
        self.assertEqual(self.gui({**request, "mars": str(in_project)})["error"]["code"], "project_path_refused")
        self.mars.chmod(0o777)
        self.assertEqual(self.gui(request)["error"]["code"], "unsafe_file")
        self.mars.chmod(0o700)
        linked_dir = self.base / "linked"
        linked_dir.symlink_to(self.base, target_is_directory=True)
        self.assertEqual(self.gui({**request, "mars": str(linked_dir / "mars")})["error"]["code"], "unsafe_path")
        self.mars.write_text("#!/bin/sh\nprintf 'unsupported old help\\n'\n")
        self.calls.clear()
        self.assertEqual(self.gui(request)["error"]["code"], "native_unsupported")
        self.assertIn([str(self.mars), "--help"], self.calls)
        self.assertFalse(self.root.exists())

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

    def test_missing_tools_manager_linger_and_mars_capability_fail_without_writes(self):
        self.linger = "no"
        self.error("persistence_unavailable")
        self.linger, self.manager = "yes", False
        self.error("prerequisite_failed")
        self.manager = True
        with patch.object(PREPARE, "fixed_tool", side_effect=FileNotFoundError(errno.ENOENT, "fixture missing tool")):
            self.error("path_missing")
        self.mars.write_text("#!/bin/sh\nprintf 'old help\\n'\n")
        self.error("native_unsupported")
        self.assertFalse(self.root.exists())

    def test_confirmation_pins_preview_and_never_silently_rebinds(self):
        preview = self.request()["result"]["preview_id"]
        self.mars.write_text(self.mars.read_text() + "\n# changed installed bytes\n")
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
        os.link(self.mars, self.base / "other-mars")
        self.error("unsafe_file")
        (self.base / "other-mars").unlink()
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
        for target in (self.root / "machine-global.json", self.mars):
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
        # Fixture installed MARS at the fixed supported user location. Only the
        # user manager/runtime responses are substituted; Git and service are real.
        installed = self.user_home / ".local/bin/mars"
        installed.parent.mkdir(parents=True)
        self.mars.rename(installed)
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
        config = self.user_home / ".config/mars/machine-global.json"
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
            self.assertEqual(archive.read("workbench_session.py"), (SCRIPTS / "workbench-session.py").read_bytes().replace(b"\r\n", b"\n"))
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
        wrapper = self.base / "mars-workbench-session"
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
        wrapper = self.base / "mars-workbench-session"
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
