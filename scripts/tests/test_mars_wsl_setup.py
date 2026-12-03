"""Portable disposable fixtures: no WSL, root, network or real host changes."""

import base64
from contextlib import redirect_stdout
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location('maco_wsl_bootstrap',
    Path(__file__).resolve().parents[1] / 'mars-wsl-bootstrap.py')
BOOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOT)


class MergeTests(unittest.TestCase):
    def test_subprocess_utf8_is_strict_and_unavailable_to_identity_probes(self):
        with patch.object(BOOT.subprocess, 'run', return_value=SimpleNamespace(stdout=b'\xff')):
            with self.assertRaises(UnicodeDecodeError):
                BOOT.command(['/fixture'], {})
            self.assertEqual(BOOT.try_command(BOOT.command, ['/fixture'], {}), '')

    def test_empty(self):
        self.assertEqual(BOOT.merge_wsl_conf_text(''), '[boot]\nsystemd=true\n')

    def test_comments_sections_and_keys_preserved(self):
        before = '# header\n[network]\ngenerateResolvConf=false\n[boot]\ncommand=echo hi\nsystemd = false ; keep\n[user]\ndefault=me\n'
        after = before.replace('false ; keep', 'true ; keep')
        self.assertEqual(BOOT.merge_wsl_conf_text(before), after)
        self.assertEqual(BOOT.merge_wsl_conf_text(after), after)

    def test_no_change_means_exact_bytes(self):
        text = '[boot] # note\r\n  systemd = TRUE # keep\r\n\r\n[network]\r\nx=y'
        self.assertEqual(BOOT.merge_wsl_conf_text(text), text)

    def test_insert_before_next_section(self):
        text = '[boot]\n# keep\n[network]\na=b\n'
        self.assertEqual(BOOT.merge_wsl_conf_text(text), '[boot]\n# keep\nsystemd=true\n[network]\na=b\n')

    def test_no_final_newline(self):
        self.assertEqual(BOOT.merge_wsl_conf_text('[boot]\ncommand=x'), '[boot]\ncommand=x\nsystemd=true\n')

    def test_append_section(self):
        self.assertEqual(BOOT.merge_wsl_conf_text('[network]\na=b'), '[network]\na=b\n[boot]\nsystemd=true\n')

    def test_crlf_false_with_comment(self):
        self.assertEqual(BOOT.merge_wsl_conf_text('[boot]\r\nsystemd=false # hi\r\n'), '[boot]\r\nsystemd=true # hi\r\n')

    def test_blank_systemd_values_preserve_line_endings_comments_and_idempotency(self):
        for newline in ('\n', '\r\n'):
            for whitespace in ('', '   ', '\t '):
                for comment in ('', '# comment', '; comment'):
                    with self.subTest(newline=newline, whitespace=whitespace, comment=comment):
                        before = ('[boot]' + newline + 'systemd=' + whitespace + comment +
                                  newline + 'command=echo keep' + newline)
                        after = ('[boot]' + newline + 'systemd=true' + whitespace + comment +
                                 newline + 'command=echo keep' + newline)
                        merged = BOOT.merge_wsl_conf_text(before)
                        self.assertEqual(merged, after)
                        self.assertEqual(BOOT.merge_wsl_conf_text(merged).encode('utf-8'),
                                         merged.encode('utf-8'))

    def test_duplicates_and_commented_out_key(self):
        text = '[boot]\nsystemd=false\n[boot]\n#systemd=false\nsystemd=0\n'
        expected = '[boot]\nsystemd=true\n[boot]\n#systemd=false\nsystemd=true\n'
        self.assertEqual(BOOT.merge_wsl_conf_text(text), expected)
        self.assertTrue(BOOT.wsl_systemd_enabled(expected))
        self.assertFalse(BOOT.wsl_systemd_enabled('[boot]\nsystemd=true\nsystemd=false\n'))

    def test_utf8_bom_preserved_without_duplicate_section(self):
        before = '\ufeff[boot]\nsystemd=false\n'
        after = '\ufeff[boot]\nsystemd=true\n'
        self.assertEqual(BOOT.merge_wsl_conf_text(before), after)
        self.assertEqual(BOOT.merge_wsl_conf_text(after), after)
        self.assertTrue(BOOT.wsl_systemd_enabled(after))

    def test_apply_requires_root_before_accessing_host(self):
        with patch.object(BOOT.os, 'geteuid', return_value=1000, create=True):
            with self.assertRaisesRegex(BOOT.Refusal, 'requires root'):
                BOOT.apply_root(None)


class TemporaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)


class ClosureTests(TemporaryTests):
    def setUp(self):
        super().setUp()
        self.payload = self.base / 'runtime-closure.export'
        self.payload.write_bytes(b'export fixture')
        self.receipt = {'schema': 'maco-ci-runtime-closure-v1',
                        'payload_bytes': self.payload.stat().st_size,
                        'payload_sha256': hashlib.sha256(self.payload.read_bytes()).hexdigest(),
                        'maco_root': '/nix/store/' + 'a' * 32 + '-maco-0.3.0',
                        'binary_sha256': 'b' * 64}
        self.write_receipt()

    def write_receipt(self):
        (self.base / 'runtime-closure.json').write_text(json.dumps(self.receipt), encoding='utf-8')

    def test_valid(self):
        self.assertEqual(BOOT.verify_runtime_closure(self.base), self.receipt)

    def test_hash_mismatch(self):
        self.payload.write_bytes(b'wrong payload!')
        with self.assertRaisesRegex(BOOT.Refusal, 'mismatch'):
            BOOT.verify_runtime_closure(self.base)

    def test_size_mismatch(self):
        self.receipt['payload_bytes'] += 1
        self.write_receipt()
        with self.assertRaisesRegex(BOOT.Refusal, 'mismatch'):
            BOOT.verify_runtime_closure(self.base)

    def test_invalid_metadata(self):
        for key, value in [('schema', 1), ('payload_bytes', True), ('payload_bytes', -1),
                           ('payload_sha256', 'x' * 64), ('binary_sha256', None),
                           ('maco_root', '/tmp/maco'), ('maco_root', '/nix/store/' + 'a' * 32 + '-maco/../evil'),
                           ('maco_root', '/nix/store/' + 'a' * 32 + '-maco.drv')]:
            with self.subTest(key=key, value=value):
                saved = self.receipt[key]
                self.receipt[key] = value
                self.write_receipt()
                with self.assertRaises(BOOT.Refusal):
                    BOOT.verify_runtime_closure(self.base)
                self.receipt[key] = saved

    def test_missing_payload(self):
        self.payload.unlink()
        with self.assertRaises(OSError):
            BOOT.verify_runtime_closure(self.base)

    def import_closure(self, run):
        # Model root custody without requiring root or touching /run.
        with patch.object(BOOT, 'root_directory', return_value=self.base), \
                patch.object(BOOT.os, 'chown', create=True), \
                patch.object(BOOT.os, 'fchown', create=True) as chown, \
                patch.object(BOOT.os, 'fchmod', create=True) as chmod, \
                patch.object(BOOT.subprocess, 'run', side_effect=run):
            BOOT.import_runtime_closure(self.base, self.receipt, '/nix/bin/nix-store', {})
            chown.assert_called_once()
            self.assertEqual(chown.call_args.args[1:], (0, 0))
            chmod.assert_called_once()
            self.assertEqual(chmod.call_args.args[1:], (0o600,))

    def test_import_uses_private_snapshot_after_source_mutation(self):
        expected = self.payload.read_bytes()
        paths = []
        original_digest = BOOT.digest_stream
        def digest(stream):
            result = original_digest(stream)
            # Simulate a writer changing the user-owned source after hashing.
            self.payload.write_bytes(b'attacker replacement')
            return result
        def run(argv, stdin, **kwargs):
            # fdopen exposes an fd; locate the only private snapshot by directory.
            directories = list(self.base.glob('maco-closure-*'))
            self.assertEqual(len(directories), 1)
            snapshot = directories[0] / 'runtime-closure.export'
            paths.append(snapshot)
            self.assertEqual(stdin.tell(), 0)
            self.assertEqual(stdin.read(), expected)
            self.assertEqual(snapshot.read_bytes(), expected)
            self.assertEqual(argv[-2:], ['/nix/bin/nix-store', '--import'])
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(snapshot.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o600)
        with patch.object(BOOT, 'digest_stream', side_effect=digest):
            self.import_closure(run)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].parent.exists())

    def test_import_rejects_snapshot_hash_and_size_mismatches(self):
        for key, value in [('payload_bytes', self.receipt['payload_bytes'] + 1),
                           ('payload_sha256', '0' * 64)]:
            with self.subTest(key=key):
                saved = self.receipt[key]
                self.receipt[key] = value
                with self.assertRaisesRegex(BOOT.Refusal, 'changed before import'):
                    self.import_closure(lambda *a, **k: self.fail('Unverified import'))
                self.assertEqual(list(self.base.glob('maco-closure-*')), [])
                self.receipt[key] = saved

    def test_import_failure_cleans_private_snapshot(self):
        def run(*args, **kwargs):
            raise subprocess.CalledProcessError(1, 'nix-store')
        with self.assertRaises(subprocess.CalledProcessError):
            self.import_closure(run)
        self.assertEqual(list(self.base.glob('maco-closure-*')), [])


class ApplyBinaryTests(TemporaryTests):
    def apply(self, closure=False, mars='trusted', wrong_hash=False, install=False):
        # Inject privileged operations; validate bytes and selection using local fixtures.
        root = self.base / 'runtime'
        (root / 'bin').mkdir(parents=True)
        legacy = root / 'bin/maco'
        legacy.write_bytes(b'legacy closure executable')
        primary = root / 'bin/mars'
        if mars != 'absent':
            primary.write_bytes(b'primary closure executable')
        receipt = {'maco_root': str(root), 'binary_sha256':
                   '0' * 64 if wrong_hash else hashlib.sha256(legacy.read_bytes()).hexdigest()}
        args = SimpleNamespace(user='operator', runtime_closure='closure' if closure else None,
            maco_binary=legacy if install else None, maco_sha256=receipt['binary_sha256'],
            replace_existing_maco=False, skip_apt=True)
        user = SimpleNamespace(pw_uid=1000, pw_name='operator')
        pwd = SimpleNamespace(getpwnam=lambda name: user)
        def validate(path, owners):
            self.assertEqual(owners, {0})
            if Path(path) == primary and mars == 'untrusted':
                raise BOOT.Refusal('Untrusted primary executable')
            if Path(path) == primary and mars == 'symlink':
                return legacy
            return Path(path)
        with patch.dict(sys.modules, {'pwd': pwd}), \
                patch.object(BOOT.os, 'geteuid', return_value=0, create=True), \
                patch.object(BOOT, 'verify_runtime_closure', return_value=receipt), \
                patch.object(BOOT, 'merge_wsl_conf_file', return_value=False), \
                patch.object(BOOT, 'systemd_pid1_active', return_value=True), \
                patch.object(BOOT, 'trusted_executable', side_effect=validate), \
                patch.object(BOOT, 'try_command', return_value='yes'), \
                patch.object(BOOT, 'import_runtime_closure') as imported, \
                patch.object(BOOT, 'root_directory', return_value=self.base), \
                patch.object(BOOT, 'install_maco_binary', return_value=True) as installed:
            result = BOOT.apply_root(args)
            if closure:
                imported.assert_called_once()
                self.assertEqual(result['imported_maco'], str(primary if mars in ('trusted', 'symlink') else legacy))
            if install:
                self.assertEqual(installed.call_args.args,
                    (legacy, self.base / 'mars', receipt['binary_sha256'], False))
            return result

    def test_closure_prefers_trusted_mars_but_hashes_legacy_binary(self):
        self.apply(closure=True)

    def test_trusted_mars_alias_is_reported_by_its_entry_path(self):
        self.apply(closure=True, mars='symlink')

    def test_legacy_only_closure_remains_supported(self):
        self.apply(closure=True, mars='absent')

    def test_untrusted_primary_keeps_verified_legacy_binary(self):
        self.apply(closure=True, mars='untrusted')

    def test_bad_legacy_receipt_is_refused_even_when_mars_exists(self):
        with self.assertRaisesRegex(BOOT.Refusal, 'hash mismatch'):
            self.apply(closure=True, wrong_hash=True)

    def test_explicit_binary_installs_as_mars(self):
        self.apply(install=True)


class ConfigFileTests(TemporaryTests):
    def merge(self, path):
        # Ownership syscalls are injected; bytes and replacement are real.
        with patch.object(BOOT.os, 'fchown', create=True), patch.object(BOOT.os, 'fchmod', create=True):
            return BOOT.merge_wsl_conf_file(path)

    def test_restart_only_on_changed_bytes(self):
        path = self.base / 'wsl.conf'
        path.write_bytes(b'# keep\r\n[boot]\r\nsystemd=false\r\n[network]\r\na=b\r\n')
        self.assertTrue(self.merge(path))
        first = path.stat()
        self.assertFalse(self.merge(path))
        second = path.stat()
        self.assertEqual((first.st_ino, first.st_mtime_ns), (second.st_ino, second.st_mtime_ns))
        self.assertEqual(path.read_bytes(), b'# keep\r\n[boot]\r\nsystemd=true\r\n[network]\r\na=b\r\n')

    def test_new_config_and_repeat(self):
        path = self.base / 'wsl.conf'
        self.assertTrue(self.merge(path))
        self.assertEqual(path.read_bytes(), b'[boot]\nsystemd=true\n')
        self.assertFalse(self.merge(path))

    def test_invalid_encoding_is_not_overwritten(self):
        path = self.base / 'wsl.conf'
        path.write_bytes(b'\xff\xff')
        with self.assertRaises(UnicodeError):
            self.merge(path)
        self.assertEqual(path.read_bytes(), b'\xff\xff')

    def test_pid1_detection(self):
        comm = self.base / 'comm'
        self.assertFalse(BOOT.systemd_pid1_active(comm))
        for content, expected in [('systemd\n', True), ('init\n', False), ('systemd-other\n', False)]:
            comm.write_text(content, encoding='utf-8')
            self.assertEqual(BOOT.systemd_pid1_active(comm), expected)

    def test_retry_after_partial_apply_preserves_pending_restart(self):
        path = self.base / 'wsl.conf'
        args = SimpleNamespace(user='operator', runtime_closure=None, maco_binary=None, skip_apt=True)
        user = SimpleNamespace(pw_uid=1000, pw_name='operator')
        pwd = SimpleNamespace(getpwnam=lambda name: user)
        merge_file = BOOT.merge_wsl_conf_file
        with patch.dict(sys.modules, {'pwd': pwd}), \
                patch.object(BOOT.os, 'geteuid', return_value=0, create=True), \
                patch.object(BOOT.os, 'fchown', create=True), \
                patch.object(BOOT.os, 'fchmod', create=True), \
                patch.object(BOOT, 'merge_wsl_conf_file', side_effect=lambda unused: merge_file(path)), \
                patch.object(BOOT, 'systemd_pid1_active', return_value=False) as active, \
                patch.object(BOOT, 'trusted_executable', side_effect=OSError('first apply failed')):
            with self.assertRaises(OSError):
                BOOT.apply_root(args)
            self.assertTrue(BOOT.wsl_systemd_enabled(path.read_text(encoding='utf-8')))
            with patch.object(BOOT, 'trusted_executable', side_effect=lambda path, owners: path), \
                    patch.object(BOOT, 'command', side_effect=subprocess.CalledProcessError(1, 'loginctl')):
                result = BOOT.apply_root(args)
                self.assertTrue(result['restart_required'])
                self.assertTrue(result['linger_pending_restart'])
                active.assert_called_once()
            active.return_value = True
            with patch.object(BOOT, 'trusted_executable', side_effect=lambda path, owners: path), \
                    patch.object(BOOT, 'command', return_value='yes'):
                self.assertFalse(BOOT.apply_root(args)['restart_required'])


class InstallTests(TemporaryTests):
    def setUp(self):
        super().setUp()
        self.source = self.base / 'source'
        self.source.write_bytes(b'new binary')
        self.destination = self.base / 'install/maco'
        self.digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.owners = []

    def install(self, **kwargs):
        return BOOT.install_maco_binary(self.source, self.destination, self.digest,
            chown=lambda path, uid, gid: self.owners.append((uid, gid)), **kwargs)

    def test_valid_atomic_install(self):
        self.assertTrue(self.install())
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.owners, [(0, 0)])
        self.assertEqual(list(self.destination.parent.glob('.maco-install-*')), [])
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o755)

    def test_sha_mismatch_has_no_side_effects(self):
        self.digest = '0' * 64
        with self.assertRaisesRegex(BOOT.Refusal, 'mismatch'):
            self.install()
        self.assertFalse(self.destination.parent.exists())

    def test_invalid_sha(self):
        self.digest = 'abc'
        with self.assertRaises(BOOT.Refusal):
            self.install()

    def test_refuse_overwrite(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(b'old')
        with self.assertRaisesRegex(BOOT.Refusal, 'replace-existing-maco'):
            self.install()
        self.assertEqual(self.destination.read_bytes(), b'old')

    def test_replace_existing(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(b'old')
        self.assertTrue(self.install(replace_existing=True))
        self.assertEqual(self.destination.read_bytes(), b'new binary')

    def test_identical_root_install_is_idempotent(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(self.source.read_bytes())
        def root_info(fd):
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        with patch.object(BOOT.os, 'fstat', side_effect=root_info):
            self.assertFalse(self.install())
        self.assertEqual(self.owners, [])

    def test_destination_symlink_refused_even_with_replace(self):
        with patch.object(Path, 'is_symlink', lambda path: path == self.destination):
            with self.assertRaisesRegex(BOOT.Refusal, 'symlink'):
                self.install(replace_existing=True)

    def test_publication_failure_cleans_temporary(self):
        with patch.object(BOOT.os, 'link', side_effect=FileExistsError('concurrent install')):
            with self.assertRaises(FileExistsError):
                self.install()
        self.assertEqual(list(self.destination.parent.iterdir()), [])


class InspectionTests(TemporaryTests):
    def setUp(self):
        super().setUp()
        self.uid = 1000
        self.home = self.base / 'home'
        self.home.mkdir()
        self.conf = self.base / 'wsl.conf'
        self.conf.write_text('[boot]\nsystemd=true\n', encoding='utf-8')
        self.binary = self.base / 'bin/maco'
        self.binary.parent.mkdir()
        self.binary.write_bytes(b'executable fixture')
        self.binary.chmod(0o755)
        self.alias = self.base / 'maco-link'
        self.modes = {}
        self.xattrs = Mock(return_value=[])
        self.calls = []
        self.tool_paths = {name: self.base / ('tool-' + Path(name).name) for name in BOOT.TOOLS}
        for path in self.tool_paths.values():
            path.write_bytes(b'tool fixture')
        self.linger = 'yes'
        self.manager = 'Version=256'
        self.help = '  supervise  Supervise\n  machine-global  Claims\n  steer  Steer'
        self.run_help = '--run-id --machine-global-config --machine-global-runtime-root-id'
        self.merge_help = '--reviewed-watermark <PATH> Previously reviewed merge preview JSON'
        self.runtime = SimpleNamespace(st_uid=self.uid, st_mode=stat.S_IFDIR | 0o700)

    def lstat(self, path):
        path = Path(path)
        if path == self.alias:
            return SimpleNamespace(st_uid=self.uid, st_mode=stat.S_IFLNK | 0o777)
        if path == self.binary or path in self.tool_paths.values():
            return SimpleNamespace(st_uid=0, st_mode=self.modes.get(path, stat.S_IFREG | 0o755))
        if path in self.modes:
            return SimpleNamespace(st_uid=0, st_mode=self.modes[path])
        # Explicit Unix permission fixture, including on Windows filesystems.
        return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)

    def validate(self, path, owners):
        target = self.tool_paths.get(path.as_posix(), path)
        return BOOT.trusted_executable(target, owners, lstat=self.lstat,
                                       readlink=lambda path: str(self.binary), access=lambda path, mode: True,
                                       xattrs=self.xattrs)

    def execute(self, argv, env, timeout):
        self.calls.append((argv, env, timeout))
        self.assertEqual(timeout, 10)
        self.assertNotIn('PYTHONPATH', env)
        self.assertNotIn('NIX_CONFIG', env)
        args = argv[1:]
        if args == ['--user', 'show', '--property=Version']:
            return self.manager
        if args[:1] == ['show-user']:
            return self.linger
        if args == ['--version']:
            return 'maco 0.3.0'
        if args == ['--help']:
            return self.help
        if args == ['supervise', 'run', '--help']:
            return self.run_help
        if args == ['merge', 'apply', '--help']:
            return self.merge_help
        if args[:3] == ['doctor', '--json', '--repo']:
            return getattr(self, 'doctor', '{"schema_version":1,"checks":[]}')
        raise AssertionError(argv)

    def inspect(self, candidates=None):
        return BOOT.inspect_environment(home=self.home, uid=self.uid, username='operator',
            wsl_conf=self.conf, runtime_dir=self.base / 'runtime',
            candidates=[self.binary] if candidates is None else candidates,
            run=self.execute, validate=self.validate, runtime_stat=lambda path: self.runtime)

    def test_physical_binary_and_all_requirements(self):
        result = self.inspect()
        self.assertEqual(result['schema'], 1)
        self.assertTrue(result['ready'], result)
        self.assertEqual(result['missing'], [])
        self.assertEqual(result['recommended_maco'], str(self.binary))
        self.assertEqual(len(self.calls), 7)

    def test_doctor_v1_and_v2_are_separate_from_host_and_live_execution(self):
        self.assertIsNone(self.inspect()['storage'])
        self.doctor = json.dumps({'schema_version': 2, 'checks': [
            {'id': 'delegated_cgroup', 'status': 'FAIL', 'reason': 'not delegated', 'remedy': 'verify separately'}],
            'storage': {'has_failures': True, 'checks': [
                {'id': 'wsl_root_budget', 'status': 'FAIL', 'reason': 'over 5 GiB', 'remedy': 'verify separately'}],
                'observations': {'wsl_detected': True, 'root_budget': {
                    'budget_bytes': 5368709120, 'used_bytes': 6000000000}}}})
        with patch.object(BOOT, 'apply_root', side_effect=AssertionError('apply')), \
                patch.object(BOOT.os, 'chmod', side_effect=AssertionError('chmod')):
            result = self.inspect()
        self.assertTrue(result['ready'])
        self.assertTrue(result['storage']['has_failures'])
        self.assertEqual(result['doctor_checks'][0]['id'], 'delegated_cgroup')
        self.assertEqual(result['live_execution']['status'], 'unknown')

    def test_doctor_failure_exit_is_still_valid_evidence(self):
        original = self.execute
        def execute(argv, env, timeout):
            if argv[1:4] == ['doctor', '--json', '--repo']:
                raise subprocess.CalledProcessError(1, argv, output=b'{"schema_version":2,"checks":[],"storage":{"has_failures":true,"checks":[],"observations":{}}}')
            return original(argv, env, timeout)
        with patch.object(self, 'execute', side_effect=execute):
            result = self.inspect()
        self.assertTrue(result['ready'])
        self.assertTrue(result['storage']['has_failures'])

    def test_doctor_corrupt_deep_oversized_and_non_object_json_is_unknown(self):
        valid = '{"schema_version":2,"checks":[],"storage":{"has_failures":false,"checks":[],"observations":{"note":"valid"}}}'
        for raw in (valid.replace('valid', '\ufffd').encode('utf-8').replace(b'\xef\xbf\xbd', b'\xff'),
                    '{"nested":' + '[' * 10000 + '0' + ']' * 10000 + '}',
                    valid + ' ' * BOOT.MAX_DOCTOR_OUTPUT, '[]', 'null', '1', 'false'):
            with self.subTest(raw=repr(raw)[:80]):
                self.doctor = raw
                result = self.inspect()
                self.assertTrue(result['ready'])
                self.assertIsNone(result['storage'])
                self.assertIsNone(result['doctor_checks'])

    def test_doctor_recursion_error_leaves_storage_unknown(self):
        with patch.object(BOOT.json, 'loads', side_effect=RecursionError):
            result = self.inspect()
        self.assertTrue(result['ready'])
        self.assertIsNone(result['storage'])
        self.assertIsNone(result['doctor_checks'])

    def test_corrupt_doctor_failure_exit_output_is_unknown(self):
        original = self.execute
        def execute(argv, env, timeout):
            if argv[1:4] == ['doctor', '--json', '--repo']:
                raise subprocess.CalledProcessError(1, argv, output=b'{"note":"\xff"}')
            return original(argv, env, timeout)
        with patch.object(self, 'execute', side_effect=execute):
            result = self.inspect()
        self.assertTrue(result['ready'])
        self.assertIsNone(result['storage'])
        self.assertIsNone(result['doctor_checks'])

    def test_v1_cannot_supply_v2_storage_evidence(self):
        self.doctor = '{"schema_version":1,"checks":[],"storage":{"has_failures":false,"checks":[],"observations":{}}}'
        self.assertIsNone(self.inspect()['storage'])

    def test_symlink_resolves_to_physical_binary(self):
        result = self.inspect([self.alias])
        self.assertTrue(result['ready'], result)
        self.assertEqual(result['recommended_maco'], str(self.binary))
        self.assertTrue(all(call[0][0] != str(self.alias) for call in self.calls))

    def test_duplicate_physical_candidates_probe_once(self):
        self.inspect([self.alias, self.binary])
        self.assertEqual(len(self.calls), 7)

    def test_world_writable_binary_not_executed(self):
        self.modes[self.binary] = stat.S_IFREG | 0o777
        result = self.inspect()
        self.assertFalse(result['ready'])
        self.assertIsNone(result['recommended_maco'])
        self.assertEqual(result['maco_candidates'], [])
        self.assertFalse(any(call[0][0] == str(self.binary) for call in self.calls))

    def test_privileged_binary_and_tools_never_executed(self):
        for mode, attributes in ((0o104755, []), (0o102755, []),
                                 (0o100755, ['security.capability'])):
            for target in (self.binary, self.tool_paths['/usr/bin/systemctl']):
                with self.subTest(mode=oct(mode), attributes=attributes, target=target):
                    self.calls.clear()
                    self.modes[target] = mode
                    self.xattrs.side_effect = lambda path, **kwargs: attributes if path == target else []
                    result = self.inspect()
                    if target == self.binary:
                        self.assertIsNone(result['recommended_maco'])
                        self.assertEqual(result['maco_candidates'], [])
                    else:
                        self.assertIsNone(result['tools']['/usr/bin/systemctl'])
                        self.assertFalse(result['user_manager_active'])
                    self.assertFalse(any(call[0][0] == str(target) for call in self.calls))
                    del self.modes[target]

    def test_xattrs_query_uses_physical_file_without_following_links(self):
        self.assertTrue(self.inspect([self.alias])['ready'])
        self.xattrs.assert_any_call(self.binary, follow_symlinks=False)
        self.assertFalse(any(call.args[0] == self.alias for call in self.xattrs.call_args_list))

    def test_unsupported_xattrs_allow_healthy_executables(self):
        for code in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
            with self.subTest(errno=code):
                self.xattrs.side_effect = OSError(code, 'Unsupported xattrs')
                self.assertTrue(self.inspect()['ready'])

    def test_other_xattr_errors_fail_closed_without_execution(self):
        self.xattrs.side_effect = OSError(errno.EACCES, 'Cannot inspect xattrs')
        self.assertFalse(self.inspect()['ready'])
        self.assertEqual(self.calls, [])

    def test_native_xattrs_checked_when_available(self):
        with patch.object(BOOT.os, 'listxattr', return_value=['security.capability'], create=True) as xattrs:
            with self.assertRaisesRegex(BOOT.Refusal, 'capabilities'):
                BOOT.trusted_executable(self.binary, {0}, lstat=self.lstat,
                                        access=lambda path, mode: True)
            xattrs.assert_called_once_with(self.binary, follow_symlinks=False)

    def test_writable_ancestor_refused(self):
        self.modes[self.binary.parent] = stat.S_IFDIR | 0o775
        self.assertIsNone(self.inspect()['recommended_maco'])

    def test_foreign_owner_refused(self):
        def foreign(path):
            info = self.lstat(path)
            return SimpleNamespace(st_uid=9000, st_mode=info.st_mode)
        with self.assertRaises(BOOT.Refusal):
            BOOT.trusted_executable(self.binary, {0, self.uid}, lstat=foreign)

    def test_effective_execute_permission_required(self):
        with self.assertRaisesRegex(BOOT.Refusal, 'permission denied'):
            BOOT.trusted_executable(self.binary, {0, self.uid}, lstat=self.lstat,
                                    access=lambda path, mode: False)

    def test_symlink_loop_refused(self):
        with self.assertRaisesRegex(BOOT.Refusal, 'loop'):
            BOOT.trusted_executable(self.alias, {0, self.uid}, lstat=self.lstat,
                                    readlink=lambda path: str(self.alias))

    def test_incompatible_features(self):
        for attribute in ('help', 'run_help', 'merge_help'):
            with self.subTest(attribute=attribute):
                saved = getattr(self, attribute)
                setattr(self, attribute, '')
                self.assertIn('compatible_maco', self.inspect()['missing'])
                setattr(self, attribute, saved)

    def test_explicit_preview_flag_supported(self):
        self.merge_help = '--preview'
        self.assertTrue(self.inspect()['ready'])

    def test_similar_flag_does_not_claim_preview_support(self):
        self.merge_help = '--preview-unsupported'
        self.assertFalse(self.inspect()['ready'])

    def test_newer_compatible_release_preferred(self):
        newer = self.base / 'new-maco'
        self.modes[newer] = stat.S_IFREG | 0o755
        original = self.execute
        def execute(argv, **kwargs):
            if argv == [str(newer), '--version']:
                return 'maco 0.4.0'
            return original(argv, **kwargs)
        self.execute = execute
        self.assertEqual(self.inspect([self.binary, newer])['recommended_maco'], str(newer))

    def test_direct_candidate_wins_same_version_tie(self):
        store = self.base / 'store-maco'
        self.modes[store] = stat.S_IFREG | 0o755
        self.assertEqual(self.inspect([self.binary, store])['recommended_maco'], str(self.binary))

    def test_store_legacy_binary_is_recommended_with_unusable_mars_sibling(self):
        directory = self.base / 'fixture-mars-0.4.0/bin'
        directory.mkdir(parents=True)
        mars, maco = directory / 'mars', directory / 'maco'
        for path in (mars, maco):
            path.write_bytes(b'executable fixture')
            path.chmod(0o755)
        self.modes[maco] = stat.S_IFREG | 0o755
        for mode in (0o644, 0o777):
            with self.subTest(mode=oct(mode)):
                self.calls.clear()
                self.modes[mars] = stat.S_IFREG | mode
                # Model Linux execute permissions even on Windows fixture files.
                with patch.object(BOOT.os, 'access', side_effect=lambda path, access:
                                  bool(self.modes.get(Path(path), 0) & 0o111)):
                    candidates = BOOT.maco_candidates(self.home, store=self.base)
                self.assertEqual(candidates[10:], [maco] if mode == 0o644 else [mars, maco])
                self.assertEqual(self.inspect(candidates)['recommended_maco'], str(maco))
                self.assertFalse(any(call[0][0] == str(mars) for call in self.calls))

    def test_timeout_is_reported_as_missing(self):
        self.execute = lambda *args, **kwargs: (_ for _ in ()).throw(subprocess.TimeoutExpired('fixture', 10))
        result = self.inspect()
        self.assertFalse(result['ready'])
        self.assertIn('user_manager', result['missing'])
        self.assertIn('compatible_maco', result['missing'])

    def test_tmpfs_warning_and_prepared_are_read_only(self):
        config = self.home / '.config/maco/machine-global.json'
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({'state_root': '/run/user/1000/maco',
                                      'runtime_roots': [{'path': '/run/user/1000/work'}]}), encoding='utf-8')
        prepared = self.home / '.local/share/maco/workbench/prepared.json'
        prepared.parent.mkdir(parents=True)
        prepared.write_bytes(b'{}')
        before = config.read_bytes(), prepared.read_bytes()
        result = self.inspect()
        self.assertTrue(result['machine_global']['exists'])
        self.assertTrue(result['machine_global']['tmpfs_warning'])
        self.assertTrue(result['workbench_prepared'])
        self.assertEqual((config.read_bytes(), prepared.read_bytes()), before)

    def test_persistent_config_has_no_warning(self):
        config = self.home / '.config/maco/machine-global.json'
        config.parent.mkdir(parents=True)
        config.write_text('{"state_root":"/home/operator/state"}', encoding='utf-8')
        self.assertFalse(self.inspect()['machine_global']['tmpfs_warning'])

    def test_selected_runtime_root_tmpfs_warning(self):
        config = self.home / '.config/maco/machine-global.json'
        config.parent.mkdir(parents=True)
        config.write_text('{"state_root":"/home/operator/state","roots":[{"id":"runtime","path":"/run/user/1000/runtime"}]}', encoding='utf-8')
        self.assertTrue(self.inspect()['machine_global']['tmpfs_warning'])

    def test_missing_tools_systemd_linger_and_runtime(self):
        self.conf.write_text('[boot]\nsystemd=false', encoding='utf-8')
        self.linger = 'no'
        self.manager = ''
        self.runtime.st_mode = stat.S_IFDIR | 0o755
        self.runtime.st_uid = 77
        self.modes[self.tool_paths['/usr/bin/bwrap']] = stat.S_IFREG | 0o666
        missing = self.inspect()['missing']
        for code in ('systemd_config', 'user_manager', 'linger', 'runtime_dir', 'tool:/usr/bin/bwrap'):
            self.assertIn(code, missing)


class UserManagerProbeTests(unittest.TestCase):
    def setUp(self):
        self.uid = 1000
        self.runtime = Path('/run/user/1000')
        self.metadata = {
            self.runtime: SimpleNamespace(st_uid=self.uid, st_mode=stat.S_IFDIR | 0o700),
            self.runtime / 'bus': SimpleNamespace(st_uid=self.uid, st_mode=stat.S_IFSOCK | 0o600),
        }
        # Absolute on both Windows and Linux; no real file is read or executed.
        self.binary = Path(__file__).resolve().parent / 'systemctl-fixture'
        self.binary_uid = 0
        self.binary_mode = stat.S_IFREG | 0o755
        self.xattrs = Mock(return_value=[])
        self.run = Mock(return_value='Version=256')

    def validate(self, path, owners):
        self.assertEqual(path, '/usr/bin/systemctl')
        self.assertEqual(owners, {0})

        def lstat(candidate):
            if candidate == self.binary:
                return SimpleNamespace(st_uid=self.binary_uid, st_mode=self.binary_mode)
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)

        return BOOT.trusted_executable(self.binary, owners, lstat=lstat,
                                       access=lambda path, mode: True, xattrs=self.xattrs)

    def probe(self, **kwargs):
        return BOOT.probe_user_manager(uid=self.uid, euid=self.uid, run=self.run,
            validate=self.validate, runtime_stat=self.metadata.__getitem__, **kwargs)

    def test_trusted_systemctl_and_private_socket_are_ready(self):
        self.assertEqual(self.probe(), {'schema': 1, 'ready': True})
        self.run.assert_called_once_with(
            [str(self.binary), '--user', 'show', '--property=Version'],
            env={'PATH': '/usr/bin:/bin', 'XDG_RUNTIME_DIR': str(self.runtime),
                 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=' + str(self.runtime / 'bus')}, timeout=2)

    def test_untrusted_systemctl_is_never_executed(self):
        for owner, mode in ((0, 0o777), (77, 0o755), (0, 0o644), (0, 0o4755), (0, 0o2755)):
            with self.subTest(owner=owner, mode=oct(mode)):
                self.binary_uid, self.binary_mode = owner, stat.S_IFREG | mode
                self.run.side_effect = AssertionError('Untrusted systemctl executed')
                self.assertEqual(self.probe(), {'schema': 1, 'ready': False})
                self.run.assert_not_called()

    def test_capability_systemctl_is_never_executed(self):
        self.xattrs.return_value = ['security.capability']
        self.assertEqual(self.probe(), {'schema': 1, 'ready': False})
        self.run.assert_not_called()

    def test_untrusted_runtime_or_non_socket_is_never_probed(self):
        cases = ((self.runtime, 77, stat.S_IFDIR | 0o700),
                 (self.runtime, self.uid, stat.S_IFDIR | 0o755),
                 (self.runtime, self.uid, stat.S_IFLNK | 0o700),
                 (self.runtime / 'bus', self.uid, stat.S_IFREG | 0o600),
                 (self.runtime / 'bus', self.uid, stat.S_IFLNK | 0o777))
        for path, owner, mode in cases:
            with self.subTest(path=path, owner=owner, mode=oct(mode)):
                original = self.metadata[path]
                self.metadata[path] = SimpleNamespace(st_uid=owner, st_mode=mode)
                self.run.side_effect = AssertionError('Unsafe bus probed')
                self.assertFalse(self.probe()['ready'])
                self.run.assert_not_called()
                self.metadata[path] = original

    def test_root_or_mismatched_effective_user_is_never_probed(self):
        for uid, euid in ((0, 0), (1000, 0), (1000, 77)):
            with self.subTest(uid=uid, euid=euid):
                reject = Mock(side_effect=AssertionError('Host accessed for invalid user'))
                result = BOOT.probe_user_manager(uid=uid, euid=euid,
                    run=reject, validate=reject, runtime_stat=reject)
                self.assertEqual(result, {'schema': 1, 'ready': False})
                reject.assert_not_called()

    def test_missing_runtime_or_bus_fails_closed(self):
        for path in (self.runtime, self.runtime / 'bus'):
            with self.subTest(path=path):
                def lstat(candidate):
                    if candidate == path:
                        raise FileNotFoundError(str(path))
                    return self.metadata[candidate]
                self.assertFalse(BOOT.probe_user_manager(uid=self.uid, euid=self.uid,
                    run=self.run, validate=self.validate, runtime_stat=lstat)['ready'])
                self.run.assert_not_called()

    def test_inactive_or_timed_out_manager_is_not_ready(self):
        for response in ('', 'Version=', 'Failed to connect to bus'):
            with self.subTest(response=response):
                self.run.return_value = response
                self.assertFalse(self.probe()['ready'])
        self.run.side_effect = subprocess.TimeoutExpired('systemctl', 2)
        self.assertFalse(self.probe()['ready'])

    def test_cli_probe_emits_schema_without_full_inspection(self):
        for ready in (True, False):
            with self.subTest(ready=ready), \
                    patch.object(BOOT.sys, 'platform', 'linux'), \
                    patch.object(BOOT, 'probe_user_manager', return_value={'schema': 1, 'ready': ready}) as probe, \
                    patch.object(BOOT, 'inspect_environment', side_effect=AssertionError('Full inspection invoked')), \
                    redirect_stdout(io.StringIO()) as output:
                self.assertEqual(BOOT.main(['--probe-user-manager']), 0)
                self.assertEqual(json.loads(output.getvalue()), {'schema': 1, 'ready': ready})
                probe.assert_called_once_with()


class CandidateTests(TemporaryTests):
    def setUp(self):
        super().setUp()
        self.execute_modes = {}
        # Windows does not expose Unix execute bits through os.access.
        access = patch.object(BOOT.os, 'access', side_effect=lambda path, mode:
                              bool(self.execute_modes.get(Path(path), 0) & 0o111))
        access.start()
        self.addCleanup(access.stop)

    def binary(self, relative, mode=0o755):
        path = self.base / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'executable fixture')
        path.chmod(mode)
        self.execute_modes[path] = mode
        return path

    def test_mars_only_store_package_is_discovered(self):
        path = self.binary('fixture-mars-0.4.0/bin/maco')
        self.assertEqual(BOOT.maco_candidates(self.base, store=self.base)[10:], [path])

    def test_store_probe_cap_and_order(self):
        store_paths = []
        for index in range(40):
            package = 'mars' if index % 2 else 'maco'
            path = self.binary('%02d-%s-fixture/bin/maco' % (index, package))
            store_paths.append(path)
        paths = BOOT.maco_candidates(self.base, store=self.base)
        self.assertEqual(len(paths), 42)
        self.assertEqual(paths[10:], sorted(store_paths, reverse=True)[:32])
        self.assertEqual(paths[0], self.base / '.local/bin/mars')


    def test_fixed_candidates_prefer_mars_before_legacy_maco(self):
        paths = BOOT.maco_candidates(self.base, store=self.base)
        expected = [self.base / '.local/bin/mars', self.base / '.nix-profile/bin/mars',
                    Path('/usr/local/bin/mars'), Path('/usr/bin/mars'),
                    Path('/nix/var/nix/profiles/default/bin/mars')]
        self.assertEqual(paths[:5], expected)
        self.assertEqual(paths[5:10], [path.with_name('maco') for path in expected])

    def test_store_prefers_mars_in_either_package_name(self):
        expected = []
        for package in ('mars', 'maco'):
            for name in ('mars', 'maco'):
                expected.append(self.binary('fixture-' + package + '-0.4.0/bin/' + name))
        paths = BOOT.maco_candidates(self.base, store=self.base)[10:]
        self.assertEqual(paths, sorted(expected, key=lambda p:
                         (str(p.parent.parent), 1 if p.name == 'mars' else 0), reverse=True))

    def test_derivation_files_and_non_executables_do_not_consume_store_cap(self):
        for index in range(40):
            (self.base / ('zz%02d-mars-fixture.drv' % index)).write_bytes(b'derivation')
            self.binary('zz%02d-maco-fixture/bin/mars' % index, mode=0o644)
        self.binary('zz-mars-fixture.drv/bin/mars')
        (self.base / 'zz-mars-directory/bin/mars').mkdir(parents=True)
        for binary in ('mars', 'maco'):
            with self.subTest(binary=binary):
                valid = self.binary('aa-mars-fixture/bin/' + binary)
                self.assertEqual(BOOT.maco_candidates(self.base, store=self.base)[10:], [valid])
                valid.unlink()

    def test_store_cap_counts_both_sibling_binaries(self):
        expected = []
        for index in range(20):
            for binary in ('mars', 'maco'):
                expected.append(self.binary('%02d-mars-fixture/bin/%s' % (index, binary)))
        paths = BOOT.maco_candidates(self.base, store=self.base)
        self.assertEqual(len(paths), 42)
        self.assertEqual(paths[10:], sorted(expected, key=lambda p:
                         (str(p.parent.parent), 1 if p.name == 'mars' else 0), reverse=True)[:32])


class CliAliasTests(unittest.TestCase):
    def test_primary_and_legacy_flags_bind_the_same_install_contract(self):
        for name in ('mars', 'maco'):
            with self.subTest(name=name), patch.object(BOOT.sys, 'platform', 'linux'), \
                    patch.object(BOOT, 'apply_root', return_value={'schema': 1}) as apply, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(BOOT.main(['--apply-root', '--user', 'operator',
                    '--' + name + '-binary', '/tmp/payload', '--' + name + '-sha256', 'a' * 64,
                    '--replace-existing-' + name]), 0)
                args = apply.call_args.args[0]
                self.assertEqual(args.maco_binary, '/tmp/payload')
                self.assertEqual(args.maco_sha256, 'a' * 64)
                self.assertTrue(args.replace_existing_maco)


class PowerShellTests(unittest.TestCase):
    shell = shutil.which('powershell.exe') if os.name == 'nt' else shutil.which('pwsh')

    def run_ps(self, code, stdin=None):
        if not self.shell:
            self.skipTest('PowerShell unavailable')
        path = str(Path(__file__).resolve().parents[1] / 'mars-wsl-setup.ps1').replace("'", "''")
        # Load function ASTs only: never execute the script's host setup body.
        setup = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('SCRIPT_PATH', [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($function in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
""".replace('SCRIPT_PATH', path)
        encoded = base64.b64encode((setup + code).encode('utf-16-le')).decode('ascii')
        try:
            result = subprocess.run([self.shell, '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                input=stdin,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        except OSError as error:
            if error.errno == errno.ENOEXEC:
                self.skipTest('PowerShell cannot be executed in this environment')
            raise
        self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', errors='replace'))
        return result.stdout.decode('utf-8-sig').strip()

    def test_tauri_vhd_transport_preserves_unicode_stdin_across_windows_locales(self):
        native = (Path(__file__).resolve().parents[2] /
                  'account-manager/src-tauri/src/session_prepared.rs').read_text(encoding='utf-8')
        probe = native.split('const VHD_PROBE: &str = r#"', 1)[1].split('"#;', 1)[0]
        request = json.dumps({'distribution': 'Distro-\u65e5\u672c', 'source': '''
function Get-WslVhdFootprint($Distribution) {
    return @{ distribution = $Distribution; status = 'complete'; file_bytes = 100;
        allocated_bytes = 64; sparse = $true; reason = '\u8a3c\u62e0' }
}
'''}, ensure_ascii=False).encode('utf-8')
        for codepage in (437, 932, 1252):
            with self.subTest(codepage=codepage):
                output = self.run_ps(
                    '[Console]::InputEncoding = [Text.Encoding]::GetEncoding(%d)\n' % codepage + probe,
                    stdin=request)
                value = json.loads(output)
                self.assertEqual(value['distribution'], 'Distro-\u65e5\u672c')
                self.assertEqual(value['reason'], '\u8a3c\u62e0')
                self.assertEqual(value['status'], 'complete')

    def test_primary_and_legacy_parameter_aliases(self):
        self.run_ps(r"""
foreach ($name in @('Mars', 'Maco')) {
    $parameters = @{ ($name + 'Binary') = 'payload'; ($name + 'Sha256') = 'digest'; ('ReplaceExisting' + $name) = $true }
    $body = $ast.ParamBlock.Extent.Text + "`n" + '$MarsBinary; $MarsSha256; $ReplaceExistingMars'
    $values = @(& ([scriptblock]::Create($body)) @parameters)
    if ($values.Count -ne 3 -or $values[0] -cne 'payload' -or $values[1] -cne 'digest' -or !$values[2]) { throw 'Alias binding changed' }
}
""")

    @unittest.skipUnless(os.name == 'nt', 'Windows registry and drive-letter path semantics require Windows')
    def test_selected_distribution_vhd_isolation_and_unknown_errors(self):
        self.run_ps(r"""
function Get-ChildItem {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -cne 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss') { throw 'Unexpected registry access' }
    @([pscustomobject]@{ PSPath = 'chosen-key' }, [pscustomobject]@{ PSPath = 'other-key' })
}
function Get-ItemProperty {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -ceq 'chosen-key') { return [pscustomobject]@{ DistributionName = 'Chosen'; BasePath = 'C:\Chosen' } }
    return [pscustomobject]@{ DistributionName = 'Other'; BasePath = 'C:\Other' }
}
$script:observed = @()
function Get-WslVhdFileInfo {
    param($Path)
    $script:observed += $Path
    if ($Path -cne 'C:\Chosen\ext4.vhdx') { throw 'Wrong distribution inspected' }
    return @{ file_bytes = 100; allocated_bytes = 64; sparse = $true }
}
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'complete' -or $value.file_bytes -ne 100 -or $value.allocated_bytes -ne 64 -or !$value.sparse) { throw 'Missing VHD observations' }
if ($script:observed.Count -ne 1) { throw 'More than selected VHD was inspected' }
$value = Get-WslVhdFootprint 'Missing'
if ($value.status -cne 'unknown' -or $null -ne $value.file_bytes -or $script:observed.Count -ne 1) { throw 'Missing distro was treated as zero/pass' }
function Get-WslVhdFileInfo { param($Path) throw [UnauthorizedAccessException]::new('denied') }
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'unknown' -or $null -ne $value.file_bytes -or $null -ne $value.allocated_bytes) { throw 'Denied VHD was treated as zero/pass' }
function Get-WslVhdFileInfo { param($Path) throw [IO.FileNotFoundException]::new('absent') }
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'unknown' -or $null -ne $value.file_bytes) { throw 'Absent VHD was treated as zero/pass' }
function Get-WslVhdFileInfo { param($Path) return @{ file_bytes = 100; allocated_bytes = $null; sparse = $false } }
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'unknown' -or $value.file_bytes -ne 100 -or $null -ne $value.allocated_bytes) { throw 'Partial VHD was treated as complete' }
""")

    def test_distribution_spelling_is_canonical_before_exact_vhd_and_running_checks(self):
        self.run_ps(r"""
$selected = Resolve-SelectedDistribution @('Ubuntu', 'Other') 'ubuntu'
if ($selected -cne 'Ubuntu') { throw 'Case variant must select registered name' }
foreach ($name in @('Missing', 'Ubunt')) {
    $refused = $false
    try { $null = Resolve-SelectedDistribution @('Ubuntu', 'Other') $name } catch { $refused = $true }
    if (!$refused) { throw 'Nonmatching distribution selected' }
}
$body = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })[0].Body.Extent.Text
if ($body.IndexOf('Resolve-SelectedDistribution $distros $Distro') -gt $body.IndexOf('Get-WslVhdFootprint $Distro')) { throw 'VHD queried before canonical selection' }
""")

    @unittest.skipUnless(os.name == 'nt', 'Windows registry and drive-letter path semantics require Windows')
    def test_registered_vhd_filename_defaults_only_when_absent_and_refuses_escapes(self):
        self.run_ps(r"""
function Get-ChildItem { param($LiteralPath, $ErrorAction) [pscustomobject]@{ PSPath = 'chosen-key' } }
$script:registration = [pscustomobject]@{ DistributionName = 'Chosen'; BasePath = 'C:\Chosen' }
function Get-ItemProperty { param($LiteralPath, $ErrorAction) return $script:registration }
$script:observed = @()
function Get-WslVhdFileInfo {
    param($Path)
    $script:observed += $Path
    return @{ file_bytes = 100; allocated_bytes = 64; sparse = $true }
}
# The default and custom disk could both exist: inspect only the registered one.
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'complete' -or $script:observed[-1] -cne 'C:\Chosen\ext4.vhdx') { throw 'Absent property must use legacy default' }
$script:registration | Add-Member -NotePropertyName VhdFileName -NotePropertyValue 'selected.vhdx'
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'complete' -or $script:observed[-1] -cne 'C:\Chosen\selected.vhdx' -or $script:observed.Count -ne 2) { throw 'Registered custom disk was ignored' }
$script:registration.VhdFileName = 'disks\selected.vhdx'
$value = Get-WslVhdFootprint 'Chosen'
if ($value.status -cne 'complete' -or $script:observed[-1] -cne 'C:\Chosen\disks\selected.vhdx') { throw 'Contained relative path rejected' }
$before = $script:observed.Count
foreach ($invalid in @('', ' ', $null, 42, @('selected.vhdx'), '..\outside.vhdx', '../outside.vhdx',
    'disks\..\selected.vhdx', 'C:\Other\disk.vhdx', '\Other\disk.vhdx', '/Other/disk.vhdx',
    '\\server\share\disk.vhdx', 'C:disk.vhdx', 'disk.vhdx:stream', 'disks\.. \disk.vhdx', 'disk.vhdx.')) {
    $script:registration.VhdFileName = $invalid
    $value = Get-WslVhdFootprint 'Chosen'
    if ($value.status -cne 'unknown' -or $null -ne $value.file_bytes -or $script:observed.Count -ne $before) { throw 'Invalid registered path queried a disk or fell back to ext4.vhdx' }
}
""")

    def test_guest_running_guard_is_immediate_and_vhd_probe_follows_guest_check(self):
        native = (Path(__file__).resolve().parents[2] /
                  'account-manager/src-tauri/src/session_prepared.rs').read_text(encoding='utf-8')
        readiness = native.split('pub(crate) fn readiness(', 1)[1].split(
            '#[cfg(feature = "desktop")]', 1)[0]
        self.assertLess(readiness.index('let command = wsl_readiness_command'),
                        readiness.index('let running = capture(listing'))
        self.assertLess(readiness.index('let running = capture(listing'),
                        readiness.index('let output = capture(command'))
        self.assertLess(readiness.index('let output = capture(command'),
                        readiness.index('vhd_footprint(distribution)'))
        self.assertIn('no kernel attach-only flag', readiness)
        self.assertIn('result.running_state_guard = Some(', readiness)
        self.run_ps(r"""
$invoke = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-WslText' }, $false)[0].Extent.Text
$guard = $invoke.IndexOf("@('--list', '--running', '--quiet')")
$start = $invoke.IndexOf('$process.Start()')
if ($guard -lt 0 -or $guard -gt $start -or $invoke.Substring($guard, $start - $guard).Contains('Get-WslVhdFootprint')) { throw 'Running guard must immediately precede guest start' }
$body = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })[0].Body.Extent.Text
foreach ($call in @('ConvertTo-LinuxPath $bootstrap -RequireRunning:(!$Apply)', 'Invoke-Bootstrap -BootstrapArguments $checkArguments -RequireRunning:(!$Apply)')) {
    if (!$body.Contains($call)) { throw 'Read-only guest call lacks immediate guard' }
}
if ($body.LastIndexOf('Get-WslVhdFootprint $Distro') -lt $body.LastIndexOf('Invoke-Bootstrap -BootstrapArguments $checkArguments')) { throw 'VHD probe precedes guest check' }
if (!$body.Contains('running_state_guard') -or !$body.Contains('no kernel attach-only flag')) { throw 'Guard limitation missing from result' }
""")

    def test_guest_transport_refuses_a_stopped_distribution_before_start(self):
        self.run_ps(r"""
$script:WslExe = 'unused-wsl.exe'
$script:originalInvoke = ${function:Invoke-WslText}
$script:running = 'Chosen'
$script:guardCount = 0
function Invoke-WslText {
    param($Arguments, $OutputEncodingMode)
    if (($Arguments -join ' ') -cne '--list --running --quiet' -or $OutputEncodingMode -cne 'Utf16Le') { throw 'Unexpected guard command' }
    $script:guardCount++
    if ($script:running -eq 'error') { throw 'listing failed' }
    return $script:running
}
function New-WslStartInfo {
    param($Arguments, $OutputEncodingMode)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    # Only a disposable, noninteractive fixture child may run; never WSL.
    $info.FileName = (Get-Process -Id $PID).Path
    $child = '[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); [Console]::Write("guest fixture")'
    $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return $info
}
$output = & $script:originalInvoke -Arguments @('-d', 'Chosen', '--exec', 'fixture') -RequireRunningDistribution 'Chosen'
if ($output -cne 'guest fixture' -or $script:guardCount -ne 1) { throw 'Running guest not inspected' }
foreach ($stopped in @('', 'Other', 'error')) {
    $script:running = $stopped
    $message = ''
    try { $null = & $script:originalInvoke -Arguments @('-d', 'Chosen', '--exec', 'fixture') -RequireRunningDistribution 'Chosen' } catch { $message = $_.Exception.Message }
    if ($message -notlike '*guest readiness was not invoked*' -and $message -cne 'listing failed') { throw 'Stopped/unknown guest was started' }
}
if ($script:guardCount -ne 4) { throw 'Each guest launch must recheck running state' }
""")

    def test_read_only_vhd_helpers_have_no_mutating_commands(self):
        self.run_ps(r"""
$functions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Get-WslVhdFileInfo', 'Get-WslVhdFootprint') }, $false))
foreach ($f in $functions) {
    foreach ($c in $f.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        if ($c.GetCommandName() -notin @('Get-Item', 'Get-Variable', 'Get-ChildItem', 'ForEach-Object', 'Get-ItemProperty', 'Where-Object', 'Join-Path', 'Get-WslVhdFileInfo')) { throw ('Unexpected VHD operation: ' + $c.GetCommandName()) }
    }
}
$body = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })[0].Body.Extent.Text
if ($body.IndexOf("'--running'") -gt $body.IndexOf('ConvertTo-LinuxPath $bootstrap')) { throw 'Guest command precedes running guard' }
if (!$body.Contains('if (!$Apply)')) { throw 'Check needs a stopped-distro guard' }
""")

    @unittest.skipUnless(os.name == 'nt', 'Win32 file query requires Windows')
    def test_file_query_reads_sizes_without_a_compiler_or_file_changes(self):
        self.run_ps(r"""
$source = $ast.Extent.File
$before = Get-Item -LiteralPath $source
$value = Get-WslVhdFileInfo $source
$after = Get-Item -LiteralPath $source
if ($value.file_bytes -ne $before.Length -or $null -eq $value.allocated_bytes) { throw 'Win32 size query unavailable' }
if ($before.Length -ne $after.Length -or $before.LastWriteTimeUtc -ne $after.LastWriteTimeUtc) { throw 'Query modified file' }
""")

    def test_conflicting_modes_refused_before_wsl_resolution(self):
        self.run_ps(r"""
$body = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })[0].Body
$mode = $body.Statements[0]
if ($mode.Extent.Text -cne '$Check = Assert-SetupMode -Parameters $PSBoundParameters') { throw 'Mode validation must precede host access' }
function Resolve-WslExecutable { throw 'WSL resolution must not run' }
function Invoke-WslText { throw 'WSL must not run' }
foreach ($case in @(
    @{ Parameters = @{ Check = $true; InstallUbuntu = $true }; Message = '-Check and -InstallUbuntu cannot be combined.' },
    @{ Parameters = @{ Check = $true; Apply = $true }; Message = 'Choose either -Check or -Apply.' }
)) {
    $message = ''
    try {
        $parameters = $case.Parameters
        & ([scriptblock]::Create($ast.ParamBlock.Extent.Text + "`n" + $body.Extent.Text.Substring(1, $body.Extent.Text.Length - 2))) @parameters
    } catch { $message = $_.Exception.Message }
    if ($message -cne $case.Message) { throw "Wrong mode refusal: $message" }
}
""")

    def test_valid_modes_and_explicit_false_do_not_default_to_check(self):
        self.run_ps(r"""
foreach ($case in @(
    @{ Parameters = @{}; Check = $true },
    @{ Parameters = @{ InstallUbuntu = $true }; Check = $false },
    @{ Parameters = @{ Check = $true }; Check = $true },
    @{ Parameters = @{ Apply = $true }; Check = $false },
    @{ Parameters = @{ Check = $false }; Check = $false },
    @{ Parameters = @{ Apply = $false }; Check = $false },
    @{ Parameters = @{ InstallUbuntu = $false }; Check = $false },
    @{ Parameters = @{ Distro = 'Ubuntu' }; Check = $true }
)) {
    $resolved = @(Assert-SetupMode -Parameters $case.Parameters)
    if ($resolved.Count -ne 1 -or $resolved[0] -isnot [bool] -or $resolved[0] -ne $case.Check) { throw 'Wrong mode resolution' }
}
""")

    @unittest.skipUnless(os.name == 'nt', 'Windows system directory required')
    def test_system_wsl_precedes_path_resolution(self):
        self.run_ps(r"""
function Test-Path { param($LiteralPath, $PathType) return $true }
function Get-Command { throw 'PATH lookup must not run' }
$expected = Join-Path ([Environment]::GetFolderPath('System')) 'wsl.exe'
$resolved = @(Resolve-WslExecutable)
if ($resolved.Count -ne 1 -or $resolved[0] -cne $expected) { throw 'Wrong system executable' }
""")

    @unittest.skipUnless(os.name == 'nt', 'Windows system directory required')
    def test_fallback_selects_one_application_and_validates_file(self):
        self.run_ps(r"""
function Test-Path { param($LiteralPath, $PathType) return $LiteralPath -ceq 'C:\fallback\wsl.exe' -and $PathType -eq 'Leaf' }
function Get-Command {
    param($Name, $CommandType, $ErrorAction)
    [pscustomobject]@{ Source = 'C:\fallback\wsl.exe' }
    [pscustomobject]@{ Source = 'C:\WindowsApps\wsl.exe' }
}
$resolved = @(Resolve-WslExecutable)
if ($resolved.Count -ne 1 -or $resolved[0] -cne 'C:\fallback\wsl.exe') { throw 'Multiple applications accepted' }
function Test-Path { param($LiteralPath, $PathType) return $false }
$rejected = $false
try { Resolve-WslExecutable } catch { $rejected = $true }
if (!$rejected) { throw 'Missing fallback executable accepted' }
""")

    def test_strict_valid_encodings_and_unicode_names(self):
        self.run_ps(r"""
$expected = "Ubuntu-研究`r`n"
foreach ($encoding in @([System.Text.UnicodeEncoding]::new($false, $true, $true), [System.Text.UTF8Encoding]::new($true, $true))) {
    $bytes = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($expected))
    $decoded = ConvertFrom-WslBytes $bytes
    if ($decoded -cne $expected) { throw 'Unicode output changed' }
    $names = @(ConvertFrom-DistroList $decoded)
    if ($names.Count -ne 1 -or $names[0] -cne 'Ubuntu-研究') { throw 'Unicode name changed' }
}
$plain = 'Ubuntu'
foreach ($mode in @('Auto', 'Utf8', 'Utf16Le')) {
    $encoding = if ($mode -eq 'Utf16Le') { [System.Text.UnicodeEncoding]::new($false, $false, $true) } else { [System.Text.UTF8Encoding]::new($false, $true) }
    if ((ConvertFrom-WslBytes $encoding.GetBytes($plain) -OutputEncodingMode $mode) -cne $plain) { throw 'BOM-less output changed' }
}
foreach ($mode in @('Auto', 'Utf8')) {
    $bytes = [System.Text.UTF8Encoding]::new($false, $true).GetBytes($expected)
    if ((ConvertFrom-WslBytes $bytes -OutputEncodingMode $mode) -cne $expected) { throw 'Linux UTF-8 output changed' }
}
foreach ($mode in @('Auto', 'Utf8', 'Utf16Le')) {
    $decoded = @(ConvertFrom-WslBytes ([byte[]]@()) -OutputEncodingMode $mode)
    if ($decoded.Count -ne 1 -or $decoded[0] -cne '') { throw 'Empty output must decode as one empty string' }
}
""")

    def test_child_environment_overrides_inherited_wsl_utf8(self):
        self.run_ps(r"""
$script:WslExe = 'unused-wsl.exe'
foreach ($inherited in @('1', '0')) {
    $env:WSL_UTF8 = $inherited
    foreach ($case in @(
        @{ Arguments = @('--list', '--quiet'); Mode = 'Utf16Le'; Expected = '0' },
        @{ Arguments = @('--terminate', 'Ubuntu'); Mode = 'Utf16Le'; Expected = '0' },
        @{ Arguments = @('--install', '-d', 'Ubuntu', '--no-launch'); Mode = 'Utf16Le'; Expected = '0' },
        @{ Arguments = @('-d', 'Ubuntu', '--exec', 'wslpath'); Mode = 'Utf8'; Expected = '1' }
    )) {
        $info = New-WslStartInfo -Arguments $case.Arguments -OutputEncodingMode $case.Mode
        if ($info.EnvironmentVariables['WSL_UTF8'] -cne $case.Expected) { throw 'Child inherited the wrong WSL_UTF8' }
        if ($info.UseShellExecute) { throw 'Child environment requires UseShellExecute=false' }
        if ($env:WSL_UTF8 -cne $inherited) { throw 'Caller environment changed' }
    }
}
""")

    def test_management_calls_decode_bomless_utf16_success(self):
        self.run_ps(r"""
$env:WSL_UTF8 = '1'
$script:WslExe = 'unused-wsl.exe'
$script:originalStartInfo = ${function:New-WslStartInfo}
function New-WslStartInfo {
    param($Arguments, $OutputEncodingMode)
    if ($OutputEncodingMode -cne 'Utf16Le') { throw 'Management command must select UTF-16LE' }
    $info = & $script:originalStartInfo -Arguments $Arguments -OutputEncodingMode $OutputEncodingMode
    # Replace only the executable with a disposable child; never invoke WSL.
    $info.FileName = (Get-Process -Id $PID).Path
    $child = @'
if ($env:WSL_UTF8 -cne '0') { exit 9 }
$bytes = [System.Text.UnicodeEncoding]::new($false, $false, $true).GetBytes("The operation completed successfully.`r`n")
$stream = [Console]::OpenStandardOutput()
$stream.Write($bytes, 0, $bytes.Length)
'@
    $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
    return $info
}
$Distro = 'Ubuntu'
$calls = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-WslText' }, $true) |
    Where-Object { $_.Extent.Text -match "'--(list|terminate|install)'" })
if ($calls.Count -ne 5) { throw 'Expected registered/initial/immediate running lists, terminate and install calls' }
foreach ($call in $calls) {
    $decoded = . ([scriptblock]::Create($call.Extent.Text))
    if ($decoded -cne "The operation completed successfully.`r`n") { throw 'BOM-less management output changed' }
}
""")

    def test_guest_diagnostics_fallback_but_success_stdout_is_strict_utf8(self):
        self.run_ps(r"""
$utf8 = [System.Text.UTF8Encoding]::new($false, $true)
$utf16 = [System.Text.UnicodeEncoding]::new($false, $false, $true)
$expected = 'Windows failure: ' + [char]0x8A2D + [char]0x5B9A
foreach ($encoding in @($utf8, $utf16)) {
    if ((ConvertFrom-WslDiagnosticBytes $encoding.GetBytes($expected) -OutputEncodingMode 'Utf8') -cne $expected) { throw 'Diagnostic decoding changed' }
}
if ((ConvertFrom-WslDiagnosticBytes $utf16.GetBytes('Windows error') -OutputEncodingMode 'Utf8') -cne 'Windows error') { throw 'NUL-containing diagnostic did not fall back' }
foreach ($bytes in @($utf16.GetBytes($expected), [byte[]](@(255,254) + $utf16.GetBytes($expected)), [byte[]]@(255))) {
    $rejected = $false
    try { $null = ConvertFrom-WslBytes $bytes -OutputEncodingMode 'Utf8' } catch { $rejected = $true }
    if (!$rejected) { throw 'Non-UTF-8 success output accepted' }
}
foreach ($bytes in @([byte[]]@(255), [byte[]]@(0,216))) {
    $rejected = $false
    try { $null = ConvertFrom-WslDiagnosticBytes $bytes -OutputEncodingMode 'Utf8' } catch { $rejected = $true }
    if (!$rejected) { throw 'Malformed diagnostic accepted' }
}
""")

    def test_guest_transport_keeps_success_and_diagnostic_decoding_separate(self):
        self.run_ps(r"""
$env:WSL_UTF8 = '0'
$script:WslExe = 'unused-wsl.exe'
$script:originalStartInfo = ${function:New-WslStartInfo}
function New-WslStartInfo {
    param($Arguments, $OutputEncodingMode)
    $info = & $script:originalStartInfo -Arguments $Arguments -OutputEncodingMode $OutputEncodingMode
    $info.FileName = (Get-Process -Id $PID).Path
    $child = @'
if ($env:WSL_UTF8 -cne '1') { exit 9 }
$stdout = [Convert]::FromBase64String('STDOUT_BYTES')
$stderr = [Convert]::FromBase64String('STDERR_BYTES')
[Console]::OpenStandardOutput().Write($stdout, 0, $stdout.Length)
[Console]::OpenStandardError().Write($stderr, 0, $stderr.Length)
exit EXIT_CODE
'@
    $child = $child.Replace('STDOUT_BYTES', $script:fixtureOutput).Replace('STDERR_BYTES', $script:fixtureError).Replace('EXIT_CODE', [string]$script:fixtureExitCode)
    $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
    return $info
}
$utf8 = [System.Text.UTF8Encoding]::new($false, $true)
$utf16 = [System.Text.UnicodeEncoding]::new($false, $false, $true)
$script:fixtureOutput = [Convert]::ToBase64String($utf8.GetBytes('{"schema":1}'))
$script:fixtureError = [Convert]::ToBase64String($utf16.GetBytes('Windows diagnostic'))
$script:fixtureExitCode = 0
$text = Invoke-WslText -Arguments @('--exec', 'fixture') -OutputEncodingMode 'Utf8'
if ($text -cne '{"schema":1}') { throw 'UTF-16LE stderr affected valid UTF-8 stdout' }
$script:fixtureOutput = [Convert]::ToBase64String($utf16.GetBytes('Windows launch error'))
$script:fixtureExitCode = 7
$message = ''
try { $null = Invoke-WslText -Arguments @('--exec', 'fixture') -OutputEncodingMode 'Utf8' } catch { $message = $_.Exception.Message }
if ($message -cne 'wsl.exe failed (7): Windows diagnostic Windows launch error') { throw "Wrong diagnostic: $message" }
$script:fixtureExitCode = 0
$message = ''
try { $null = Invoke-WslText -Arguments @('--exec', 'fixture') -OutputEncodingMode 'Utf8' } catch { $message = $_.Exception.Message }
if ($message -cne 'NUL character in wsl.exe output') { throw 'Success stdout used diagnostic fallback' }
""")

    def test_bomless_utf16_unicode_distro_list(self):
        self.run_ps(r"""
$expected = "Ubuntu-遐皮ｩｶ`r`n"
$encoding = [System.Text.UnicodeEncoding]::new($false, $false, $true)
foreach ($bom in @([byte[]]@(), [byte[]]@(255,254))) {
    $bytes = [byte[]]($bom + $encoding.GetBytes($expected))
    $decoded = ConvertFrom-WslBytes $bytes -OutputEncodingMode 'Utf16Le'
    if ($decoded -cne $expected) { throw 'UTF-16LE Unicode output changed' }
    $names = @(ConvertFrom-DistroList $decoded)
    if ($names.Count -ne 1 -or $names[0] -cne 'Ubuntu-遐皮ｩｶ') { throw 'UTF-16LE Unicode name changed' }
}
# Evaluate only the distro-list expression with a transport stub.
function Invoke-WslText {
    param($Arguments, $OutputEncodingMode)
    if (($Arguments -join ' ') -cne '--list --quiet' -or $OutputEncodingMode -cne 'Utf16Le') { throw 'Distro list must select UTF-16LE' }
    ConvertFrom-WslBytes $encoding.GetBytes($expected) -OutputEncodingMode $OutputEncodingMode
}
$assignment = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$distros' }, $true)[0]
$names = @(. ([scriptblock]::Create($assignment.Right.Extent.Text)))
if ($names.Count -ne 1 -or $names[0] -cne 'Ubuntu-遐皮ｩｶ') { throw 'Distro list encoding changed' }
""")

    def test_invalid_encoding_odd_utf16_and_nul_are_rejected(self):
        self.run_ps(r"""
$cases = @(
    [byte[]]@(255), [byte[]]@(195), [byte[]]@(255,254,65),
    [byte[]]@(65,0,66), [byte[]]@(255,254,0,216),
    [byte[]]@(255,254,65,0,0,0,66,0), [byte[]]@(65,66,0),
    [byte[]]@(65,0,66,67)
)
foreach ($mode in @('Auto', 'Utf8')) {
    foreach ($bytes in $cases) {
        $rejected = $false
        try { $null = ConvertFrom-WslBytes $bytes -OutputEncodingMode $mode } catch { $rejected = $true }
        if (!$rejected) { throw ('Malformed bytes accepted: ' + ($bytes -join ',')) }
    }
}
foreach ($bytes in @([byte[]]@(65), [byte[]]@(255,254,65), [byte[]]@(0,216), [byte[]]@(255,254,0,216), [byte[]]@(65,0,0,0,66,0), [byte[]]@(255,254,65,0,0,0,66,0))) {
    $message = ''
    try { $null = ConvertFrom-WslBytes $bytes -OutputEncodingMode 'Utf16Le' } catch { $message = $_.Exception.Message }
    if (!$message) { throw 'Malformed UTF-16LE accepted' }
    if ($bytes.Length % 2 -ne 0 -and $message -cne 'Odd-length UTF-16LE output from wsl.exe') { throw 'Wrong odd-length error' }
}
""")

    def test_distro_controls_are_rejected_before_trimming(self):
        self.run_ps(r"""
foreach ($text in @("Ubuntu`0Hidden", "`tUbuntu", "Ubuntu`t", "Ubuntu`r", ('Ubuntu' + [char]127), ('Ubuntu' + [char]133))) {
    $rejected = $false
    try { $null = @(ConvertFrom-DistroList $text) } catch { $rejected = $true }
    if (!$rejected) { throw 'Control character hidden in distro name' }
}
$names = @(ConvertFrom-DistroList "Ubuntu`r`nDebian`r`n")
if ($names.Count -ne 2 -or $names[1] -cne 'Debian') { throw 'Valid distro list rejected' }
$invoke = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-WslText' }, $false)[0]
if ($invoke.Extent.Text.Contains('$text.Trim')) { throw 'Transport trims name controls before validation' }
""")

    def test_wsl_commands_use_exec_and_preserve_metacharacters(self):
        self.run_ps(r"""
$Distro = 'Ubuntu'
$windows = 'C:\path with spaces\$HOME;$(touch evil)&`quote\file.py'
function Resolve-Path { param($LiteralPath) [pscustomobject]@{ ProviderPath = $LiteralPath } }
function Invoke-WslText {
    param($Arguments, $TimeoutSeconds, $OutputEncodingMode, $RequireRunningDistribution)
    if ($OutputEncodingMode -cne 'Utf8') { throw 'Guest command must select UTF-8' }
    $script:lastArguments = $Arguments
    $script:lastGuard = $RequireRunningDistribution
    if ($Arguments -contains 'wslpath') { return '/mnt/c/path with spaces/$HOME;$(touch evil)&`quote/file.py' }
    return '{"schema":1}'
}
$script:LinuxBootstrap = ConvertTo-LinuxPath $windows -RequireRunning
if ($script:lastGuard -cne $Distro) { throw 'wslpath lacks running guard' }
if ($script:lastArguments.Count -ne 6 -or $script:lastArguments[2] -cne '--exec' -or $script:lastArguments[5] -cne $windows) { throw 'wslpath arguments changed' }
$null = Invoke-Bootstrap -BootstrapArguments @('--check') -RequireRunning
if ($script:lastGuard -cne $Distro) { throw 'Bootstrap check lacks running guard' }
if ($script:lastArguments[2] -cne '--exec' -or $script:lastArguments[5] -cne $script:LinuxBootstrap) { throw 'Bootstrap arguments changed' }
$null = Invoke-Bootstrap -BootstrapArguments @('--apply-root') -Root
if ($script:lastGuard -cne '') { throw 'Explicit apply must be able to start the guest' }
if ($script:lastArguments[4] -cne '--exec') { throw 'Root bootstrap uses shell' }
# Include the post-apply probe, whose containing body must never run in tests.
$calls = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-Bootstrap' }, $true))
$probe = @($calls | Where-Object { $_.Extent.Text.Contains("'--probe-user-manager'") })
if ($probe.Count -ne 1 -or !$probe[0].Extent.Text.Contains('-TimeoutSeconds $remaining')) { throw 'Readiness probe must use the bounded bootstrap mode' }
$null = Invoke-Bootstrap -BootstrapArguments @('--probe-user-manager') -TimeoutSeconds 2
if ($script:lastArguments[2] -cne '--exec' -or $script:lastArguments[6] -cne '--probe-user-manager') { throw 'Readiness probe arguments changed' }
if ($ast.Extent.Text.Contains("'-c'") -or $ast.Extent.Text.Contains('/usr/bin/systemctl')) { throw 'Inline Python systemctl probe remains' }
if ($ast.Extent.Text.Contains("'--'")) { throw 'Shell invocation remains' }
""")


if __name__ == '__main__':
    unittest.main()
