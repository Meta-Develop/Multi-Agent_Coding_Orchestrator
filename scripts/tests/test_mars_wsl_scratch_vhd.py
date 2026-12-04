"""Offline scratch VHD fixtures; never execute host disk or WSL commands."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location('mars_wsl_scratch_vhd',
    Path(__file__).resolve().parents[1] / 'mars-wsl-scratch-vhd.py')
SCRATCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCRATCH)


class ScratchTests(unittest.TestCase):
    def setUp(self):
        # Keep real lstat/link validation, but never query host disk allocation.
        self.native_size = Mock(return_value=0)
        self.kernel32 = Mock(GetCompressedFileSizeW=self.native_size)
        self.win_dll = Mock(return_value=self.kernel32)
        for name, replacement in (('WinDLL', self.win_dll),
                                  ('set_last_error', Mock()),
                                  ('get_last_error', Mock(return_value=0))):
            stub = patch.object(SCRATCH.ctypes, name, replacement, create=True)
            stub.start()
            self.addCleanup(stub.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.path = self.base / 'cargo-scratch.vhdx'
        self.config = SCRATCH.configuration(str(self.path), 'ExampleLinux', 4)
        self.paths = SCRATCH.sidecars(self.config)
        self.run = Mock(side_effect=AssertionError('Unexpected real command path'))
        self.vhd = {'disk_id': 'fixture-dedicated-disk', 'capacity_bytes': 4 * SCRATCH.GIB,
                    'attached': False, 'vhd_type': 'Dynamic', 'parent': ''}
        self.probe = Mock(side_effect=lambda *args, **kwargs: dict(self.vhd))

    def test_inspect_file_windows_allocation_uses_mocked_kernel32(self):
        self.path.write_bytes(b'fixture disk')
        def allocated_size(path, high):
            self.assertEqual(path, str(self.path))
            high_word = SCRATCH.ctypes.cast(high, SCRATCH.ctypes.POINTER(SCRATCH.ctypes.c_ulong))
            high_word.contents.value = 2
            return 0x12345678
        self.native_size.side_effect = allocated_size
        # Replace only the helper's os reference; pathlib keeps the real host OS.
        with patch.object(SCRATCH, 'os', SimpleNamespace(name='nt')):
            info = SCRATCH.inspect_file(self.path)
        self.win_dll.assert_called_once_with('kernel32', use_last_error=True)
        self.native_size.assert_called_once()
        self.assertEqual(self.native_size.argtypes,
                         (SCRATCH.ctypes.c_wchar_p,
                          SCRATCH.ctypes.POINTER(SCRATCH.ctypes.c_ulong)))
        self.assertIs(self.native_size.restype, SCRATCH.ctypes.c_ulong)
        SCRATCH.ctypes.set_last_error.assert_called_once_with(0)
        self.assertEqual(info['allocated_bytes'], (2 << 32) | 0x12345678)
        self.assertEqual(info['file_bytes'], len(b'fixture disk'))

    def existing(self):
        self.path.write_bytes(b'fixture disk, not a real VHD')
        info = SCRATCH.inspect_file(str(self.path))
        self.marker = dict(self.config, schema=SCRATCH.SCHEMA, phase='ready',
                           disk_id=self.vhd['disk_id'],
                           file_identity=[info['device'], info['inode']],
                           partition_id='11111111-2222-4333-8444-555555555555',
                           filesystem_id='66666666-7777-4888-8999-aaaaaaaaaaaa')
        self.write_marker()

    def write_marker(self):
        Path(self.paths['marker']).write_text(json.dumps(self.marker), encoding='utf-8')

    def apply(self, action, **kwargs):
        return SCRATCH.apply_action(self.config, action, apply=True, run=self.run,
                                    vhd_probe=self.probe, windows=True, **kwargs)

    def cli(self, command, *extra):
        argv = [command, '--vhd-path', str(self.path), '--distro', 'ExampleLinux',
                '--max-size-gb', '4', '--json'] + list(extra)
        output = io.StringIO()
        with redirect_stdout(output):
            code = SCRATCH.main(argv, run=self.run, vhd_probe=self.probe)
        return code, json.loads(output.getvalue())

    def test_status_absent_is_read_only_and_does_not_start_wsl(self):
        before = list(self.base.iterdir())
        with patch.object(SCRATCH, 'apply_action', side_effect=AssertionError('mutation')), \
                patch.object(SCRATCH, 'save_marker', side_effect=AssertionError('write')):
            code, status = self.cli('status')
        self.assertEqual(code, 0)
        self.assertEqual(list(self.base.iterdir()), before)
        self.assertEqual(status['mount_status'], 'absent')
        self.assertFalse(status['identity_valid'])
        self.run.assert_not_called()
        self.probe.assert_not_called()

    def test_status_existing_preserves_every_byte_and_reports_schema(self):
        self.existing()
        Path(self.paths['lock']).write_text('active fixture', encoding='utf-8')
        before = {p.name: p.read_bytes() for p in self.base.iterdir()}
        code, status = self.cli('status')
        self.assertEqual(code, 0)
        self.assertEqual(status['schema'], SCRATCH.SCHEMA)
        self.assertEqual(status['cap_bytes'], 4 * SCRATCH.GIB)
        self.assertEqual(status['file']['file_bytes'], len(self.path.read_bytes()))
        self.assertIn('allocated_bytes', status['file'])
        self.assertTrue(status['identity_valid'])
        self.assertTrue(status['lock'])
        self.assertFalse(status['references'])
        self.assertEqual(status['mount_status'], 'detached')
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.base.iterdir()})
        self.run.assert_not_called()

    def test_status_actual_probe_can_only_issue_get_vhd(self):
        self.existing()
        run = Mock(return_value=json.dumps(self.vhd))
        status = SCRATCH.inspect_status(self.config, run=run)
        self.assertTrue(status['identity_valid'])
        self.assertEqual(run.call_count, 1)
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], 'powershell.exe')
        self.assertIn('-NonInteractive', argv)
        self.assertIn('Get-VHD -Path', argv[-1])
        for forbidden in ('New-VHD', 'Mount-VHD', 'Dismount-VHD', 'Start-Process', 'wsl.exe'):
            self.assertNotIn(forbidden, argv[-1])

    def test_status_unknown_probe_is_not_reported_detached(self):
        self.existing()
        probe = Mock(side_effect=OSError('unavailable'))
        status = SCRATCH.inspect_status(self.config, run=self.run, vhd_probe=probe)
        self.assertEqual(status['mount_status'], 'unknown')
        self.assertFalse(status['identity_valid'])
        self.assertIn('unavailable', status['probe_error'])
        self.vhd['attached'] = True
        status = SCRATCH.inspect_status(self.config, run=self.run, vhd_probe=self.probe)
        self.assertEqual(status['mount_status'], 'attached_guest_mount_unknown')

    def test_status_and_plan_reject_apply_and_doctor_does_not_exist(self):
        for argv in (['status', '--apply'], ['plan', 'prepare', '--apply'], ['doctor']):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    SCRATCH.main(argv, run=self.run)
                self.assertEqual(raised.exception.code, 2)
        self.run.assert_not_called()

    def test_all_actions_default_to_no_inspection_or_mutation_plans(self):
        for action in SCRATCH.ACTIONS:
            for command, extra in ((action, ()), ('plan', (action,))):
                with self.subTest(action=action, command=command), \
                        patch.object(SCRATCH, 'inspect_status', side_effect=AssertionError('inspection')), \
                        patch.object(SCRATCH, 'apply_action', side_effect=AssertionError('mutation')):
                    code, plan = self.cli(command, *extra)
                    self.assertEqual(code, 0)
                    self.assertEqual(plan['action'], action)
                    self.assertTrue(plan['dry_run'])
                    self.assertTrue(plan['requires_apply'])
                    self.assertTrue(plan['steps'])
        self.assertEqual(list(self.base.iterdir()), [])
        self.run.assert_not_called()

    def test_mutation_api_refuses_missing_apply_before_any_inspection(self):
        for action in SCRATCH.ACTIONS:
            with self.assertRaisesRegex(SCRATCH.Refusal, '--apply'):
                SCRATCH.apply_action(self.config, action, run=self.run,
                                     inspect=Mock(side_effect=AssertionError('inspection')))
        self.run.assert_not_called()

    def test_other_operations_cannot_bypass_existing_operation_lease(self):
        self.existing()
        Path(self.paths['operation_lock']).write_bytes(b'other operation')
        for action in SCRATCH.ACTIONS:
            with self.subTest(action=action), self.assertRaisesRegex(SCRATCH.Refusal, 'operation'):
                self.apply(action)
        self.assertEqual(Path(self.paths['operation_lock']).read_bytes(), b'other operation')
        self.run.assert_not_called()

    def test_required_configuration_arguments(self):
        for missing in ('--vhd-path', '--distro', '--max-size-gb'):
            argv = ['status', '--vhd-path', str(self.path), '--distro', 'ExampleLinux',
                    '--max-size-gb', '4']
            index = argv.index(missing)
            del argv[index:index + 2]
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                SCRATCH.main(argv, run=self.run)
        self.run.assert_not_called()

    def test_path_validation(self):
        invalid = ['scratch.vhdx', '../scratch.vhdx', 'C:scratch.vhdx',
                   'C:\\scratch\\..\\disk.vhdx', '/tmp/../disk.vhdx',
                   '/tmp/./disk.vhdx', '/tmp/disk\x00.vhdx', '/tmp/disk\n.vhdx',
                   '/tmp/disk\x7f.vhdx', '/tmp/disk.vhd', '/tmp/ext4.vhdx',
                   'C:\\distro\\EXT4.VHDX', 'C:\\scratch.\\disk.vhdx',
                   'C:\\scratch\\disk.vhdx:stream', '\\\\?\\C:\\disk.vhdx',
                   '\\\\server\\share\\disk.vhdx', 'C:\\NUL\\disk.vhdx',
                   '/tmp/disk*.vhdx', '/tmp/disk?.vhdx']
        for path in invalid:
            with self.subTest(path=repr(path)), self.assertRaises(SCRATCH.Refusal):
                SCRATCH.validate_path(path)
        self.assertEqual(SCRATCH.validate_path('E:\\scratch\\cargo.vhdx'),
                         'E:\\scratch\\cargo.vhdx')
        self.assertEqual(SCRATCH.validate_path(str(self.path)), str(self.path))

    def test_capacity_and_distro_validation(self):
        for capacity in (None, True, 0, -1, 513, 1.5, '4'):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(SCRATCH.Refusal, '1 through 512'):
                SCRATCH.configuration(str(self.path), 'ExampleLinux', capacity)
        for capacity in (1, 512):
            self.assertEqual(SCRATCH.configuration(str(self.path), 'ExampleLinux', capacity)
                             ['max_size_gb'], capacity)
        for distro in ('', '-d', 'Example\nLinux', 'name;command'):
            with self.assertRaises(SCRATCH.Refusal):
                SCRATCH.configuration(str(self.path), distro, 4)

    def test_unrecognized_or_mismatched_marker_refuses_destructive_actions(self):
        self.existing()
        original = dict(self.marker)
        for field, value in [('schema', 'other'), ('vhd_path', str(self.base / 'other.vhdx')),
                             ('distro', 'OtherLinux'), ('max_size_gb', 2),
                             ('disk_id', 'wrong-disk'), ('file_identity', [-1, -1]),
                             ('phase', 'preparing'), ('partition_id', 'bad'),
                             ('filesystem_id', 'bad')]:
            self.marker = dict(original, **{field: value})
            self.write_marker()
            for action in ('attach', 'detach', 'discard'):
                with self.subTest(field=field, action=action), self.assertRaises(SCRATCH.Refusal):
                    self.apply(action)
                self.assertTrue(self.path.exists())
        self.run.assert_not_called()

    def test_missing_and_malformed_markers_refuse_discard(self):
        self.existing()
        Path(self.paths['marker']).unlink()
        with self.assertRaisesRegex(SCRATCH.Refusal, 'Unrecognized'):
            self.apply('discard')
        Path(self.paths['marker']).write_text('{broken', encoding='utf-8')
        with self.assertRaises(SCRATCH.Refusal):
            self.apply('discard')
        self.assertTrue(self.path.exists())
        self.run.assert_not_called()

    def test_active_job_and_mount_reference_refuse_detach_and_discard(self):
        self.existing()
        for key in ('lock', 'references'):
            sentinel = Path(self.paths[key])
            # Directories and unreadable/unsafe sentinel objects also fence use.
            sentinel.mkdir()
            for action in ('detach', 'discard'):
                with self.subTest(key=key, action=action), self.assertRaisesRegex(
                        SCRATCH.Refusal, 'Active'):
                    self.apply(action)
            sentinel.rmdir()
        self.assertTrue(self.path.exists())
        self.run.assert_not_called()

    def test_attached_or_unknown_disk_never_deleted(self):
        self.existing()
        for attached in (True, None, 'false'):
            self.vhd['attached'] = attached
            with self.subTest(attached=attached), self.assertRaises(SCRATCH.Refusal):
                self.apply('discard')
            self.assertTrue(self.path.exists())
        self.run.assert_not_called()

    def test_verified_detached_disk_can_be_discarded(self):
        self.existing()
        keep = self.base / 'unrelated.txt'
        keep.write_bytes(b'preserve')
        self.assertEqual(self.apply('discard'), {'discarded': True})
        self.assertFalse(self.path.exists())
        self.assertFalse(Path(self.paths['marker']).exists())
        self.assertFalse(Path(self.paths['operation_lock']).exists())
        self.assertEqual(keep.read_bytes(), b'preserve')
        self.run.assert_not_called()

    def test_prepare_never_recreates_even_recognized_disk(self):
        self.existing()
        before = self.path.read_bytes()
        with self.assertRaisesRegex(SCRATCH.Refusal, 'existing VHD or marker'):
            self.apply('prepare')
        self.assertEqual(self.path.read_bytes(), before)
        self.run.assert_not_called()

    def test_capacity_and_parent_mismatch_refuse_discard(self):
        self.existing()
        original = dict(self.vhd)
        for field, value in [('capacity_bytes', 8 * SCRATCH.GIB),
                             ('vhd_type', 'Differencing'), ('parent', 'parent.vhdx')]:
            self.vhd = dict(original, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(SCRATCH.Refusal, 'capacity'):
                self.apply('discard')
            self.assertTrue(self.path.exists())

    def test_over_cap_file_is_reported_and_refused(self):
        self.existing()
        real_inspect = SCRATCH.inspect_file
        def inspect(path):
            result = real_inspect(path)
            if str(path) == str(self.path):
                result['file_bytes'] = 5 * SCRATCH.GIB
            return result
        status = SCRATCH.inspect_status(self.config, inspect=inspect, vhd_probe=self.probe)
        self.assertFalse(status['identity_valid'])
        with self.assertRaisesRegex(SCRATCH.Refusal, 'exceeds'):
            self.apply('discard', inspect=inspect)
        self.assertTrue(self.path.exists())
        self.run.assert_not_called()

    def test_symlinks_and_hardlinks_refused_without_disk_access(self):
        self.existing()
        linked = self.base / 'linked.vhdx'
        try:
            os.link(self.path, linked)
        except OSError:
            self.skipTest('Fixture filesystem does not support hardlinks')
        with self.assertRaisesRegex(SCRATCH.Refusal, 'single-link'):
            SCRATCH.inspect_file(str(linked))
        self.run.assert_not_called()

    def node(self, mounted=False, **changes):
        return dict({'path': '/dev/fixture1', 'type': 'part',
                     'partuuid': self.marker['partition_id'], 'fstype': 'ext4',
                     'uuid': self.marker['filesystem_id'],
                     'mountpoints': [SCRATCH.mount_path(self.marker)] if mounted else [None]},
                    **changes)

    def test_attach_verifies_exact_partition_and_ext4_identity(self):
        self.existing()
        nodes = [self.node(), self.node(mounted=True)]
        def fake(argv):
            if 'lsblk' in argv:
                return json.dumps({'blockdevices': [nodes.pop(0)]})
            return ''
        self.run.side_effect = fake
        result = self.apply('attach')
        self.assertEqual(result['cargo_target_parent'], SCRATCH.mount_path(self.marker))
        self.assertEqual(self.run.call_args_list[0].args[0],
                         ['wsl.exe', '--mount', '--vhd', str(self.path), '--bare'])
        self.assertTrue(any('mount' in call.args[0] for call in self.run.call_args_list))

    def test_attach_refuses_wrong_filesystem_and_ambiguous_partition(self):
        self.existing()
        for nodes in ([self.node(uuid='wrong')], [self.node(), self.node()], []):
            def fake(argv):
                if 'lsblk' in argv:
                    return json.dumps({'blockdevices': nodes})
                return ''
            self.run.reset_mock()
            self.run.side_effect = fake
            with self.assertRaises(SCRATCH.Refusal):
                self.apply('attach')
            self.assertFalse(any('mount' in call.args[0] or 'mkfs.ext4' in call.args[0]
                                 for call in self.run.call_args_list))

    def test_busy_or_foreign_mount_refuses_detach_without_unmount(self):
        self.existing()
        self.vhd['attached'] = True
        for node in (self.node(mountpoints=['/foreign']), self.node(mounted=True)):
            def fake(argv):
                if 'lsblk' in argv:
                    return json.dumps({'blockdevices': [node]})
                raise subprocess.CalledProcessError(2, argv)
            self.run.reset_mock()
            self.run.side_effect = fake
            with self.assertRaises((SCRATCH.Refusal, subprocess.CalledProcessError)):
                self.apply('detach')
            self.assertFalse(any('umount' in call.args[0] or '--unmount' in call.args[0]
                                 for call in self.run.call_args_list))

    def test_additional_partition_mount_refuses_detach(self):
        self.existing()
        self.vhd['attached'] = True
        disk = {'path': '/dev/fixture', 'type': 'disk', 'mountpoints': [None],
                'children': [self.node(), {'path': '/dev/fixture2', 'type': 'part',
                                           'fstype': 'ext4', 'mountpoints': ['/other']}]}
        self.run.side_effect = lambda argv: json.dumps({'blockdevices': [disk]})
        with self.assertRaisesRegex(SCRATCH.Refusal, 'active mount reference'):
            self.apply('detach')
        self.assertEqual(self.run.call_count, 1)

    def test_detach_checks_busy_users_then_unmounts_and_verifies_detached(self):
        self.existing()
        self.vhd['attached'] = True
        def fake(argv):
            if 'lsblk' in argv:
                return json.dumps({'blockdevices': [self.node(mounted=True)]})
            if '--unmount' in argv:
                self.vhd['attached'] = False
            return ''
        self.run.side_effect = fake
        self.assertEqual(self.apply('detach'), {'detached': True})
        calls = [call.args[0] for call in self.run.call_args_list]
        idle = next(i for i, argv in enumerate(calls) if 'scratch-idle-check' in argv)
        unmount = next(i for i, argv in enumerate(calls) if 'umount' in argv)
        self.assertLess(idle, unmount)
        self.assertEqual(calls[-1], ['wsl.exe', '--unmount', str(self.path)])

    def test_detach_without_mounts_checks_idle_immediately_before_unmount(self):
        self.existing()
        self.vhd['attached'] = True
        events = []
        ensure_idle = SCRATCH.ensure_idle
        def check_idle(status):
            events.append('ensure_idle')
            ensure_idle(status)
        def fake(argv):
            if 'lsblk' in argv:
                events.append('lsblk')
                return json.dumps({'blockdevices': [self.node(mountpoints=[])]})
            self.assertEqual(argv, ['wsl.exe', '--unmount', str(self.path)])
            self.assertEqual(events[-1], 'ensure_idle')
            events.append('--unmount')
            self.vhd['attached'] = False
            return ''
        self.run.side_effect = fake
        with patch.object(SCRATCH, 'ensure_idle', side_effect=check_idle) as idle:
            self.assertEqual(self.apply('detach'), {'detached': True})
        self.assertEqual(idle.call_count, 2)
        self.assertEqual(events, ['ensure_idle', 'lsblk', 'ensure_idle', '--unmount'])

    def test_detach_without_mounts_refuses_job_lock_appearing_before_unmount(self):
        self.existing()
        self.vhd['attached'] = True
        def fake(argv):
            self.assertIn('lsblk', argv)
            Path(self.paths['lock']).write_bytes(b'job acquired during inspection')
            return json.dumps({'blockdevices': [self.node(mountpoints=[])]})
        self.run.side_effect = fake
        with patch.object(SCRATCH, 'ensure_idle', wraps=SCRATCH.ensure_idle) as idle:
            with self.assertRaisesRegex(SCRATCH.Refusal, 'Active Cargo/supervise job lock'):
                self.apply('detach')
        self.assertEqual(idle.call_count, 2)
        self.assertTrue(idle.call_args.args[0]['lock'])
        self.assertEqual(self.run.call_count, 1)
        self.assertTrue(self.vhd['attached'])
        self.assertTrue(Path(self.paths['lock']).exists())
        self.assertFalse(Path(self.paths['operation_lock']).exists())

    def test_prepare_records_identity_formats_new_partition_and_detaches(self):
        part_id = '11111111-2222-4333-8444-555555555555'
        fs_id = '66666666-7777-4888-8999-aaaaaaaaaaaa'
        formatted = False
        def fake(argv):
            nonlocal formatted
            if argv[0] == 'powershell.exe':
                self.assertIn('New-VHD', argv[-1])
                self.path.write_bytes(b'new fake disk')
                return json.dumps({'partition_id': '{' + part_id + '}'})
            if 'lsblk' in argv:
                return json.dumps({'blockdevices': [{'path': '/dev/fixture1', 'type': 'part',
                    'partuuid': part_id, 'fstype': 'ext4' if formatted else None,
                    'uuid': fs_id if formatted else None, 'mountpoints': [None]}]})
            if 'mkfs.ext4' in argv:
                formatted = True
            return ''
        self.run.side_effect = fake
        marker = self.apply('prepare')
        self.assertEqual(marker['phase'], 'ready')
        self.assertEqual(marker['filesystem_id'], fs_id)
        self.assertEqual(SCRATCH.read_json(self.paths['marker']), marker)
        self.assertEqual(self.run.call_args_list[-1].args[0],
                         ['wsl.exe', '--unmount', str(self.path)])

    def test_prepare_failure_retains_incomplete_marker_and_refuses_retry(self):
        self.run.side_effect = OSError('fixture prerequisite failure')
        with self.assertRaises(OSError):
            self.apply('prepare')
        self.assertEqual(SCRATCH.read_json(self.paths['marker'])['phase'], 'preparing')
        with self.assertRaisesRegex(SCRATCH.Refusal, 'existing VHD or marker'):
            self.apply('prepare')
        self.assertEqual(self.run.call_count, 1)

    def test_prepare_never_formats_an_existing_filesystem(self):
        part_id = '11111111-2222-4333-8444-555555555555'
        def fake(argv):
            if argv[0] == 'powershell.exe':
                self.path.write_bytes(b'new fake disk')
                return json.dumps({'partition_id': part_id})
            if 'lsblk' in argv:
                return json.dumps({'blockdevices': [{'path': '/dev/fixture1', 'type': 'part',
                    'partuuid': part_id, 'fstype': 'ext4', 'mountpoints': [None]}]})
            return ''
        self.run.side_effect = fake
        with self.assertRaisesRegex(SCRATCH.Refusal, 'formatting refused'):
            self.apply('prepare')
        self.assertFalse(any('mkfs.ext4' in call.args[0] for call in self.run.call_args_list))
        self.assertEqual(SCRATCH.read_json(self.paths['marker'])['phase'], 'preparing')

    def test_json_refusal_is_machine_readable(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = SCRATCH.main(['status', '--vhd-path', 'relative.vhdx', '--distro',
                                 'ExampleLinux', '--max-size-gb', '4', '--json'], run=self.run)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())['schema'], SCRATCH.SCHEMA)
        self.assertIn('refused', json.loads(output.getvalue()))


if __name__ == '__main__':
    unittest.main()
