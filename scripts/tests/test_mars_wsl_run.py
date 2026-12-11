"""Deterministic offline launcher tests; no real WSL or MARS processes."""

import importlib.util
import io
import json
from pathlib import Path
import posixpath
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


SPEC = importlib.util.spec_from_file_location(
    'mars_wsl_run', Path(__file__).resolve().parents[1] / 'mars-wsl-run.py')
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)


FLAT_COMMANDS = ('run', 'plan', 'status', 'collect', 'resume', 'feedback', 're-audit', 'artifacts')
GUEST_MARS = '/opt/mars tools/bin/mars'
DEFAULT_GUEST_MARS = '/usr/local/bin/mars'
MODERN_HELP = ('Usage: mars [OPTIONS] <COMMAND>\n\nCommands:\n'
               + ''.join(f'  {name:<10}  Command description\n' for name in FLAT_COMMANDS)
               + '\nOptions:\n  -h, --help  Print help\n')


def version_output(binary='mars', version='0.3.0', revision='a' * 40, state='clean'):
    return (f'{binary} {version}\npackage_version={version}\n'
            f'source_revision={revision}\nsource_state={state}')


class LauncherTests(unittest.TestCase):
    def setUp(self):
        # Catch accidental subprocess calls even when other dependencies are injected.
        self.process = patch.object(RUN.subprocess, 'run',
                                    side_effect=AssertionError('Real subprocess refused'))
        self.process_mock = self.process.start()
        self.addCleanup(self.process.stop)
        self.run = Mock(return_value=SimpleNamespace(returncode=0, stdout=MODERN_HELP))
        self.translate = Mock(return_value='/mnt/c/projects/example')
        self.parity = Mock(return_value=(version_output('mars'), version_output('mars')))

    def cli(self, repo='/srv/projects/example', mode='--execute', arguments=None,
            extra=(), run=None, translator=None, parity_probe=None, resolve_default=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        if mode == '--execute' and not resolve_default and not any(
                flag == '--wsl-mars' or flag.startswith('--wsl-mars=') for flag in extra):
            extra = [*extra, '--wsl-mars', GUEST_MARS]
        argv = ['--distro', 'ExampleLinux', '--repo', repo, mode] + list(extra)
        argv += ['--'] + (['doctor', '--repo', '.', '--json'] if arguments is None else arguments)
        code = RUN.main(argv, run=self.run if run is None else run,
                        translator=self.translate if translator is None else translator,
                        parity_probe=self.parity if parity_probe is None else parity_probe,
                        stdout=stdout, stderr=stderr)
        return code, stdout.getvalue(), [json.loads(line) for line in stderr.getvalue().splitlines()]

    def test_plan_never_calls_runner_translator_or_parity(self):
        code, output, warnings = self.cli(repo=r'C:\projects\example', mode='--plan')
        self.assertEqual(code, 0)
        plan = json.loads(output)
        self.assertEqual(plan['repo'], '/mnt/c/projects/example')
        self.assertEqual(plan['translation'], 'unverified_standard_drive_mapping')
        self.assertIn('unchecked', plan['version_parity'])
        self.assertEqual(plan['argv'], ['wsl.exe', '--distribution', 'ExampleLinux',
                                       '--cd', '/mnt/c/projects/example', '--exec',
                                       'mars', 'doctor', '--repo', '.', '--json'])
        self.assertEqual(warnings[0]['code'], 'drvfs_9p_repository')
        self.run.assert_not_called()
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.process_mock.assert_not_called()

    def test_plan_default_dependencies_never_invoke_subprocess(self):
        output = io.StringIO()
        self.assertEqual(RUN.main(['--plan', '--distro', 'ExampleLinux', '--repo',
                                   '/srv/projects/example', '--', 'doctor'], stdout=output), 0)
        self.process_mock.assert_not_called()

    def test_explicit_state_plan_is_global_and_probe_free(self):
        state = '/home/operator/.local/state/mars/repositories'
        for flag in (['--state-dir', state], ['--state-dir=' + state]):
            with self.subTest(flag=flag):
                code, output, _ = self.cli(repo=r'C:\projects\example', mode='--plan',
                                            extra=flag)
                self.assertEqual(code, 0)
                plan = json.loads(output)
                self.assertEqual(plan['state_dir'], state)
                self.assertEqual(plan['argv'][6:],
                                 ['mars', '--state-dir', state, 'doctor', '--repo', '.', '--json'])
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_state_run_scope_keeps_explicit_authority_and_literal_values(self):
        state = "/home/operator/private state;$(id)/repositories"
        config = "/home/operator/reviewed config;$(id)/machine-global.json"
        for authority in (['--machine-global-config', config,
                           '--machine-global-runtime-root-id', 'reviewed.runtime-1'],
                          ['--machine-global-config=' + config,
                           '--machine-global-runtime-root-id=reviewed.runtime-1']):
            with self.subTest(authority=authority):
                arguments = ['run', '--repo', '.'] + authority
                code, _, _ = self.cli(repo=r'C:\projects\example', arguments=arguments,
                                      extra=['--state-dir', state, '--wsl-mars', GUEST_MARS])
                self.assertEqual(code, 0)
                argv = self.run.call_args.args[0]
                self.assertEqual(argv[5:9], ['--exec', '/bin/sh', '-c', RUN.SCOPE_SCRIPT])
                self.assertEqual(argv[9:12], ['mars-wsl-run', '/mnt/c/projects/example', GUEST_MARS])
                self.assertEqual(argv[12:], ['--state-dir', state] + arguments)
        self.translate.assert_called_with(r'C:\projects\example', 'ExampleLinux', self.run)
        self.assertEqual(self.parity.call_count, 2)
        self.assertNotIn(state, RUN.SCOPE_SCRIPT)
        self.assertNotIn(config, RUN.SCOPE_SCRIPT)

    def test_drive_supervision_forwards_private_worktree_placement(self):
        state = '/srv/mars-state/repositories'
        worktree = '/srv/mars lanes/worktrees'
        authority = ['--machine-global-config=/srv/mars-config/config.json',
                     '--machine-global-runtime-root-id=runtime']
        for repo, linux_repo in ((r'D:\projects\example', '/mnt/d/projects/example'),
                                 ('/mnt/i/projects/example', '/mnt/i/projects/example')):
            for prefix in (['run'], ['supervise', 'run']):
                arguments = prefix + ['--worktree-root', worktree] + authority
                with self.subTest(repo=repo, prefix=prefix):
                    code, output, _ = self.cli(repo=repo, mode='--plan', arguments=arguments,
                                                extra=['--state-dir', state])
                    self.assertEqual(code, 0)
                    command = json.loads(output)['argv']
                    self.assertEqual(command[4], linux_repo)
                    self.assertEqual(command[12:], ['--state-dir', state] + arguments)
        self.assertIn('umask 077', RUN.SCOPE_SCRIPT)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_drive_supervision_refuses_missing_authority_and_unsafe_worktree_paths(self):
        authority = ['--machine-global-config=/srv/mars-config/config.json',
                     '--machine-global-runtime-root-id=runtime']
        state = ['--state-dir=/srv/mars-state/repositories']
        for prefix in (['run'], ['supervise', 'run']):
            arguments = prefix + authority
            for extra, forwarded in (([], arguments), (state, prefix),
                                     (state, arguments + ['--worktree-root=/mnt/i/worktrees']),
                                     (state, arguments + ['--worktree-root=/srv/mars-state']),
                                     (state, arguments + ['--worktree-root=relative']),
                                     (state, arguments + ['--worktree-root=/srv/first',
                                                          '--worktree-root=/srv/second'])):
                with self.subTest(extra=extra, forwarded=forwarded):
                    self.assertEqual(self.cli(repo=r'I:\projects\example', extra=extra,
                                              arguments=forwarded)[0], 1)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_bare_goals_cannot_bypass_supervisor_scope(self):
        for arguments, reason in (
                (['review-readme'], 'mars run --from-goal'),
                (['--', 'review README'], 'mars run --from-goal'),
                (['run', 'review README'], 'Windows-drive supervision requires --state-dir')):
            with self.subTest(arguments=arguments):
                code, _, errors = self.cli(repo=r'I:\projects\example', arguments=arguments)
                self.assertEqual(code, 1)
                self.assertIn(reason, errors[-1]['error'])
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_state_paths_refused_before_translation_or_parity(self):
        for state in ('', 'state', '~/.local/state', '$HOME/state', r'C:\state',
                      r'\\server\share\state', 'C:state', '/mnt/c/state', '/mnt/Z/state',
                      '/', '//home/operator/state', '/home//operator/state',
                      '/home/operator/state/', '/home/./state', '/home/../state',
                      '/home/ operator/state', '/home/operator /state',
                      '/home/operator/state\n', '/home/operator/state\x85',
                      r'/home\operator\state', '/run/user/1000/state',
                      '/tmp/state', '/dev/shm/state', '/proc/state', '/sys/state'):
            with self.subTest(state=state):
                code, _, errors = self.cli(repo=r'C:\projects\example',
                                            extra=['--state-dir=' + state])
                self.assertEqual(code, 1)
                self.assertEqual(errors[-1]['level'], 'error')
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_state_duplicate_and_forwarded_selectors_refused_before_probes(self):
        state = '/home/operator/state'
        for extra, arguments in (
                (['--state-dir', state, '--state-dir', state], ['doctor']),
                (['--state-dir=' + state, '--state-dir=/home/operator/other'], ['doctor']),
                ([], ['--state-dir', state, 'doctor']),
                ([], ['doctor', '--state-dir', state]),
                ([], ['doctor', '--state-dir=' + state]),
                (['--state-dir', state], ['doctor', '--state-dir=' + state])):
            with self.subTest(extra=extra, arguments=arguments):
                self.assertEqual(self.cli(repo=r'C:\projects\example', extra=extra,
                                          arguments=arguments)[0], 1)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_missing_state_value_is_a_parse_error_without_probes(self):
        for tail in (['--state-dir'], ['--state-dir', '--execute']):
            with self.subTest(tail=tail), patch.object(RUN.sys, 'stderr', io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    RUN.main(['--distro', 'ExampleLinux', '--repo', r'C:\example', '--plan'] +
                             tail + ['--', 'doctor'], run=self.run)
                self.assertEqual(error.exception.code, 2)
        self.process_mock.assert_not_called()
        self.run.assert_not_called()

    def test_state_and_repository_cannot_overlap(self):
        for repo, state in (('/home/operator/project', '/home/operator/project/state'),
                            ('/home/operator/project', '/home/operator/project'),
                            ('/home/operator/project', '/home/operator')):
            with self.subTest(repo=repo, state=state):
                code, _, errors = self.cli(repo=repo, extra=['--state-dir', state])
                self.assertEqual(code, 1)
                self.assertIn('separate from', errors[-1]['error'])
        self.parity.assert_not_called()
        self.run.assert_not_called()
        # A lexical prefix is not a directory overlap.
        self.assertEqual(self.cli(repo='/home/operator/project',
                                 extra=['--state-dir', '/home/operator/project-state'])[0], 0)

    def test_translated_repository_is_checked_for_state_overlap(self):
        self.translate.return_value = '/home/operator/state/project'
        code, _, errors = self.cli(repo=r'C:\example',
                                    extra=['--state-dir', '/home/operator/state'])
        self.assertEqual(code, 1)
        self.assertIn('separate from', errors[-1]['error'])
        self.translate.assert_called_once()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_invalid_forwarded_authority_is_refused_without_probes(self):
        config_flag = '--machine-global-config'
        root_flag = '--machine-global-runtime-root-id'
        config = '/home/operator/.config/mars/machine-global.json'
        values = [[config_flag, config], [root_flag, 'runtime'],
                  [config_flag], [root_flag], [config_flag + '='], [root_flag + '='],
                  [config_flag, root_flag, 'runtime'],
                  [config_flag, config, config_flag + '=' + config, root_flag, 'runtime'],
                  [config_flag, config, root_flag, 'runtime', root_flag + '=runtime']]
        values += [[config_flag, path, root_flag, 'runtime'] for path in
                   (r'C:\config.json', 'relative.json', '//host/config', '/mnt/c/config.json',
                    '/home/../config', '/home//config', '/home/config/', '/home/ config')]
        values += [[config_flag, config, root_flag, root] for root in
                   ('', '.', '..', 'a/b', '/run/user/1000', 'runtime space', 'x' * 129)]
        for authority in values:
            with self.subTest(authority=authority):
                self.assertEqual(self.cli(repo=r'C:\example',
                                          arguments=['run'] + authority)[0], 1)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_plan_and_both_dry_run_forms_accept_optional_config_binding(self):
        repo = '/mnt/i/projects/example'
        config = ['--machine-global-config', '/srv/config/machine-global.json']
        root_id = ['--machine-global-runtime-root-id=runtime']
        from_goal = ['--from-goal', '/srv/goal.md']
        for command in (['plan'] + from_goal, ['supervise', 'plan'] + from_goal,
                        ['run', '--dry-run'] + from_goal, ['run', 'goal.md', '--dry-run']):
            for authority in ([], config, config + root_id):
                with self.subTest(command=command, authority=authority):
                    arguments = command + ['--repo', '.'] + authority
                    code, output, _ = self.cli(repo=repo, mode='--plan', arguments=arguments)
                    self.assertEqual(code, 0)
                    self.assertEqual(json.loads(output)['argv'][6:], ['mars'] + arguments)

            with self.subTest(command=command, authority=root_id):
                code, _, errors = self.cli(repo=repo, arguments=command + root_id)
                self.assertEqual(code, 1)
                self.assertIn('Forward --machine-global-config when using', errors[-1]['error'])
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_dry_run_checks_guest_command_and_skips_runtime_scope(self):
        repo = '/mnt/i/projects/example'
        goal = 'task with spaces.txt'
        prefix = ['wsl.exe', '--distribution', 'ExampleLinux']
        for command in (['run', '--dry-run', goal], ['run', goal, '--dry-run']):
            with self.subTest(command=command):
                self.run.reset_mock()
                arguments = command + ['--repo', '.',
                                       '--machine-global-config=/srv/config/machine-global.json',
                                       '--worktree-root=/srv/managed/worktrees']
                code, _, _ = self.cli(repo=repo, arguments=arguments)
                self.assertEqual(code, 0)
                self.assertEqual(self.run.call_args_list, [
                    call(prefix + ['--exec', GUEST_MARS, '--help'], capture=True, timeout=10),
                    call(prefix + ['--cd', repo, '--exec', GUEST_MARS] + arguments),
                ])

    def test_other_dry_run_positions_keep_live_run_scope(self):
        for arguments in (['run', '-goal.md', '--dry-run'],
                          ['run', '--', '--dry-run'],
                          ['run', 'goal.md', '--json', '--dry-run'],
                          ['supervise', 'run', 'goal.md', '--dry-run']):
            with self.subTest(arguments=arguments):
                code, _, errors = self.cli(repo='/mnt/i/projects/example', arguments=arguments)
                self.assertEqual(code, 1)
                self.assertIn('Windows-drive supervision requires', errors[-1]['error'])

                code, output, _ = self.cli(mode='--plan', arguments=arguments)
                self.assertEqual(code, 0)
                argv = json.loads(output)['argv']
                self.assertEqual(argv[6:9], ['/bin/sh', '-c', RUN.SCOPE_SCRIPT])
                self.assertEqual(argv[12:], arguments)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_literal_operands_do_not_become_state_or_authority_options(self):
        arguments = ['run', '--', '--state-dir=/literal',
                     '--machine-global-config=literal']
        self.assertEqual(self.cli(arguments=arguments, extra=['--wsl-mars', GUEST_MARS])[0], 0)
        self.assertEqual(self.run.call_args.args[0][-len(arguments):], arguments)

    def test_state_selector_cannot_bypass_identity_or_read_only_mismatch_gate(self):
        state = ['--state-dir', '/home/operator/state']
        for identity in (version_output(version='0.4.0'), version_output(state='dirty'),
                         'mars 0.3.0'):
            for arguments in (['run'], ['doctor']):
                with self.subTest(identity=identity, arguments=arguments):
                    self.parity.return_value = (version_output(), identity)
                    extra = state + ['--wsl-mars', GUEST_MARS]
                    self.assertEqual(self.cli(extra=extra, arguments=arguments)[0], 1)
        self.run.assert_not_called()
        self.parity.reset_mock()
        for mode in ('--plan', '--execute'):
            self.assertEqual(self.cli(repo=r'C:\example', mode=mode,
                arguments=['run'], extra=state + ['--allow-version-mismatch'])[0], 1)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()
        self.parity.return_value = (version_output(), version_output(version='0.4.0'))
        self.assertEqual(self.cli(extra=state + ['--allow-version-mismatch'])[0], 0)
        self.assertIn('--state-dir', self.run.call_args.args[0])
        self.run.reset_mock()
        for identity in (version_output(state='dirty'), 'mars 0.3.0'):
            with self.subTest(invalid_override_identity=identity):
                self.parity.return_value = (version_output(), identity)
                self.assertEqual(self.cli(extra=state + ['--allow-version-mismatch'])[0], 1)
        self.run.assert_not_called()

    def test_state_execute_keeps_hidden_distro_probes_and_child_exit_status(self):
        state = '/home/operator/private-state'
        arguments = ['run', '--repo', '.', '--machine-global-config',
                     '/home/operator/.config/mars/machine-global.json',
                     '--machine-global-runtime-root-id', 'runtime']
        self.process_mock.side_effect = [
            SimpleNamespace(returncode=0, stdout='/mnt/q/custom repo\n'),
            SimpleNamespace(returncode=0, stdout=DEFAULT_GUEST_MARS + '\n'),
            SimpleNamespace(returncode=0, stdout=version_output('mars') + '\n'),
            SimpleNamespace(returncode=0, stdout=version_output('mars') + '\n'),
            SimpleNamespace(returncode=0, stdout=MODERN_HELP),
            SimpleNamespace(returncode=23)]
        with patch.object(RUN, 'os', SimpleNamespace(name='nt')), \
                patch.object(RUN.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True):
            code, _, _ = self.cli(repo=r'C:\example', extra=['--state-dir', state],
                arguments=arguments, run=RUN.command, translator=RUN.translate_windows,
                parity_probe=RUN.probe_parity, resolve_default=True)
        self.assertEqual(code, 23)
        calls = self.process_mock.call_args_list
        self.assertEqual(calls[0].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
            '--exec', '/usr/bin/wslpath', '-a', '-u', r'C:\example'])
        self.assertEqual(calls[1].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
            '--cd', '/', '--exec', '/usr/bin/python3', '-I', '-c', RUN.GUEST_MARS_LOOKUP,
            '/mnt/q/custom repo'])
        self.assertEqual(calls[2].args[0], ['mars.exe', '--version'])
        self.assertEqual(calls[3].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
            '--exec', DEFAULT_GUEST_MARS, '--version'])
        self.assertEqual(calls[4].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
            '--exec', DEFAULT_GUEST_MARS, '--help'])
        self.assertEqual(calls[5].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
            '--cd', '/mnt/q/custom repo', '--exec', '/bin/sh', '-c', RUN.SCOPE_SCRIPT,
            'mars-wsl-run', '/mnt/q/custom repo', DEFAULT_GUEST_MARS, '--state-dir', state] + arguments)
        for call in calls:
            self.assertEqual(call.kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(call.kwargs['creationflags'], 0x08000000)
            self.assertFalse(call.kwargs.get('shell', False))

    def test_windows_translation_and_structured_9p_warning(self):
        code, _, warnings = self.cli(repo=r'C:\projects\example')
        self.assertEqual(code, 0)
        self.translate.assert_called_once_with(r'C:\projects\example', 'ExampleLinux', self.run)
        warning = warnings[0]
        self.assertEqual(warning['level'], 'warning')
        self.assertEqual(warning['repo'], '/mnt/c/projects/example')
        for phrase in ('9p', 'Git', 'Option A', "Option A'"):
            self.assertIn(phrase, warning['message'])
        self.assertEqual(self.run.call_args.args[0][4], '/mnt/c/projects/example')

    def test_linux_repo_needs_no_translation_or_9p_warning(self):
        code, _, warnings = self.cli()
        self.assertEqual(code, 0)
        self.translate.assert_not_called()
        self.assertEqual(warnings, [])

    def test_drive_mount_warning_boundary(self):
        for repo, warned in (('/mnt/c', True), ('/mnt/Z/example', True),
                             ('/mnt/wsl/example', False), ('/mnt/cache/example', False)):
            with self.subTest(repo=repo):
                code, _, warnings = self.cli(repo=repo, mode='--plan')
                self.assertEqual(code, 0)
                self.assertEqual(bool(warnings), warned)

    def test_invalid_repositories_refused_before_any_probe(self):
        for repo in ('relative', 'C:relative', r'\projects\example',
                     r'\\server\share\example', '//server/share/example',
                     r'\\?\C:\example', r'C:\projects\..\other', 'C:/projects/./other',
                     '/srv/../other', '/srv/./example', '/srv/example\x00',
                     '/srv/example\n', '/srv/ex\tample', '/srv/example\x7f',
                     '/srv/example\x85', r'C:\example:stream', r'C:\example.\other'):
            with self.subTest(repo=repo):
                code, _, errors = self.cli(repo=repo)
                self.assertEqual(code, 1)
                self.assertEqual(errors[0]['level'], 'error')
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_invalid_distros_refused(self):
        for distro in ('', '-root', '../Example', 'Example Linux', 'Example\nLinux',
                       'Example;id', 'x' * 129):
            with self.subTest(distro=distro):
                output = io.StringIO()
                self.assertEqual(RUN.main(['--execute', '--distro=' + distro, '--repo',
                                           '/srv/example', '--', 'doctor'],
                                          run=self.run, stderr=output), 1)
        self.run.assert_not_called()

    def test_bad_translator_output_refused(self):
        for translated in ('relative', '/mnt/c/../other', '//server/share',
                           '/mnt/c/example\n', r'C:\example'):
            with self.subTest(translated=translated):
                self.translate.return_value = translated
                self.assertEqual(self.cli(repo=r'C:\example')[0], 1)
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_version_match_passes_before_launch(self):
        events = []
        self.parity.side_effect = lambda *args: (events.append('parity') or
                                                (version_output('mars'), version_output('mars')))
        self.run.side_effect = lambda *args: (events.append('launch') or SimpleNamespace(returncode=0))
        self.assertEqual(self.cli()[0], 0)
        self.assertEqual(events, ['parity', 'launch'])

    def test_version_mismatch_fails_closed_including_revision(self):
        for guest in (version_output(version='0.4.0'), version_output(version='0.3.0+def456')):
            with self.subTest(guest=guest):
                self.parity.return_value = (version_output(version='0.3.0+abc123'), guest)
                code, _, errors = self.cli()
                self.assertEqual(code, 1)
                self.assertIn('versions differ', errors[0]['error'])
        self.run.assert_not_called()

    def test_structured_version_identity_and_matching_launch(self):
        identity = version_output('mars')
        self.assertEqual(RUN.version_identity(identity),
                         ('0.3.0', '0.3.0', 'a' * 40, 'clean'))
        self.parity.return_value = (identity, identity)
        code, _, errors = self.cli()
        self.assertEqual(code, 0)
        self.assertEqual(errors, [])
        self.run.assert_called_once()

    def test_structured_package_and_revision_mismatches_fail_closed(self):
        for guest in (version_output(version='0.4.0'),
                      version_output(revision='b' * 40)):
            with self.subTest(guest=guest):
                self.parity.return_value = (version_output(), guest)
                code, _, errors = self.cli()
                self.assertEqual(code, 1)
                self.assertIn('versions differ', errors[0]['error'])
        self.run.assert_not_called()

    def test_matching_one_line_versions_refused_before_launch(self):
        self.parity.return_value = ('mars 0.3.0', 'mars 0.3.0')
        for arguments in (['run'], ['doctor'], ['--version'], ['--help']):
            for extra in ([], ['--allow-version-mismatch']):
                with self.subTest(arguments=arguments, extra=extra):
                    code, output, errors = self.cli(arguments=arguments,
                                                   extra=extra + ['--wsl-mars', GUEST_MARS])
                    self.assertEqual(code, 1)
                    self.assertEqual(output, '')
                    self.assertEqual(errors[0]['level'], 'error')
                    self.assertIn('restricted to read-only diagnostics' if extra and
                                  arguments == ['run'] else
                                  'four-line structured build identity', errors[0]['error'])
        self.run.assert_not_called()
        self.process_mock.assert_not_called()

    def test_matching_one_line_probes_never_launch_run(self):
        runner = Mock(side_effect=[SimpleNamespace(returncode=0, stdout='mars 0.3.0\n'),
                                   SimpleNamespace(returncode=0, stdout='mars 0.3.0\n')])
        code, output, errors = self.cli(arguments=['run'], run=runner, extra=['--wsl-mars', GUEST_MARS],
                                        parity_probe=RUN.probe_parity)
        self.assertEqual(code, 1)
        self.assertEqual(output, '')
        self.assertIn('four-line structured build identity', errors[0]['error'])
        self.assertEqual([call.args[0] for call in runner.call_args_list],
                         [['mars.exe', '--version'],
                          ['wsl.exe', '--distribution', 'ExampleLinux', '--exec', GUEST_MARS, '--version']])
        self.process_mock.assert_not_called()

    def test_structured_dirty_or_missing_identity_never_bypassed(self):
        for invalid in (version_output(state='dirty'), version_output(state='unknown'),
                        version_output(revision='unknown'), version_output(revision=''),
                        version_output(revision='A' * 40), 'mars 0.3.0',
                        version_output().replace('source_revision=' + 'a' * 40 + '\n', '')):
            for native, guest in ((invalid, version_output()), (version_output(), invalid),
                                  (invalid, invalid)):
                for extra in ([], ['--allow-version-mismatch']):
                    with self.subTest(native=native, guest=guest, extra=extra):
                        self.parity.return_value = (native, guest)
                        code, _, errors = self.cli(extra=extra)
                        self.assertEqual(code, 1)
                        self.assertEqual(errors[0]['level'], 'error')
        self.run.assert_not_called()

    def test_malformed_structured_identity_never_bypassed(self):
        valid = version_output()
        invalid_outputs = [
            valid + '\nextra', valid + '\n\n',
            valid.replace('package_version=0.3.0', 'package_version=0.4.0'),
            valid.replace('source_revision=' + 'a' * 40, 'source_revision=abc123'),
            valid.replace('source_state=clean', 'source_state=unexpected'),
            valid.replace('package_version=', 'unexpected='),
            '\n'.join(valid.split('\n')[index] for index in (0, 2, 1, 3)),
        ]
        invalid_outputs += [valid.replace('package_version', control + 'package_version')
                            for control in ('\x00', '\t', '\r', '\x1b', '\x7f', '\x85')]
        for invalid in invalid_outputs:
            with self.subTest(invalid=invalid):
                self.parity.return_value = (valid, invalid)
                self.assertEqual(self.cli(extra=['--allow-version-mismatch'])[0], 1)
        self.run.assert_not_called()

    def test_explicit_diagnostic_override_warns_and_launches(self):
        self.parity.return_value = (version_output('mars'), version_output('mars', version='0.4.0'))
        code, _, warnings = self.cli(extra=['--allow-version-mismatch'])
        self.assertEqual(code, 0)
        self.assertEqual(warnings[0]['code'], 'version_mismatch_allowed')
        self.run.assert_called_once()

    def test_structured_diagnostic_mismatch_override(self):
        for guest in (version_output(version='0.4.0'), version_output(revision='b' * 40)):
            with self.subTest(guest=guest):
                self.parity.return_value = (version_output(), guest)
                code, _, warnings = self.cli(arguments=['doctor'],
                                             extra=['--allow-version-mismatch'])
                self.assertEqual(code, 0)
                self.assertEqual(warnings[0]['code'], 'version_mismatch_allowed')
        self.assertEqual(self.run.call_count, 2)

    def test_override_refused_for_run_and_non_diagnostics_before_probes(self):
        for mode in ('--execute', '--plan'):
            for arguments in (['run'], ['run', '--help'], ['supervise', 'run'],
                              ['init'], ['doctor', 'supervise', 'run'],
                              ['doctor', '--unexpected'], ['--help', 'supervise', 'run'],
                              ['--version', 'supervise', 'run']):
                with self.subTest(mode=mode, arguments=arguments):
                    code, _, errors = self.cli(repo=r'C:\projects\example', mode=mode,
                                               arguments=arguments,
                                               extra=['--allow-version-mismatch'])
                    self.assertEqual(code, 1)
                    self.assertIn('restricted to read-only diagnostics', errors[0]['error'])
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_standalone_help_and_version_allow_diagnostic_override(self):
        self.parity.return_value = (version_output(), version_output(version='0.4.0'))
        for arguments in (['--help'], ['--version']):
            with self.subTest(arguments=arguments):
                code, _, warnings = self.cli(arguments=arguments,
                                             extra=['--allow-version-mismatch'])
                self.assertEqual(code, 0)
                self.assertEqual(warnings[0]['code'], 'version_mismatch_allowed')
                self.assertEqual(self.run.call_args.args[0][-1:], arguments)

    def test_unknown_or_failed_parity_never_bypassed(self):
        for invalid in ('', 'unavailable', 'mars 0.3.0\nextra', 'mars 0.3.0\x00'):
            with self.subTest(invalid=invalid):
                self.parity.return_value = (version_output('mars'), invalid)
                self.assertEqual(self.cli(extra=['--allow-version-mismatch'])[0], 1)
        self.parity.side_effect = subprocess.TimeoutExpired('version', 10)
        self.assertEqual(self.cli(extra=['--allow-version-mismatch'])[0], 1)
        self.run.assert_not_called()

    def test_run_forwarding_uses_fixed_script_and_positional_values(self):
        repo = "/srv/project's repo;$(id)"
        for prefix in (['run'], ['supervise', 'run']):
            with self.subTest(prefix=prefix):
                arguments = prefix + ['--from-goal', "goals/a 'quoted';$(id).md",
                                      '--repo', '.', '--json', '--label', '']
                code, _, _ = self.cli(repo=repo, arguments=arguments, extra=['--wsl-mars', GUEST_MARS])
                self.assertEqual(code, 0)
                command = self.run.call_args.args[0]
                self.assertEqual(command[5:9], ['--exec', '/bin/sh', '-c', RUN.SCOPE_SCRIPT])
                self.assertEqual(command[9:12], ['mars-wsl-run', repo, GUEST_MARS])
                self.assertEqual(command[12:], arguments)
        self.assertNotIn('$(id)', RUN.SCOPE_SCRIPT)
        self.assertIn('Delegate=yes', RUN.SCOPE_SCRIPT)
        self.assertIn('DBUS_SESSION_BUS_ADDRESS', RUN.SCOPE_SCRIPT)
        self.assertIn('ordinary non-root', RUN.SCOPE_SCRIPT)

    def test_matching_older_builds_refuse_unadvertised_flat_commands(self):
        identity = version_output(version='0.2.0')
        old_help = ('Usage: mars [OPTIONS] <COMMAND>\n\nCommands:\n'
                    '  doctor  Inspect run plan status collect resume feedback re-audit\n'
                    '          run  Continued description\n'
                    '  runner  A different command\n'
                    '\nOptions:\n  run  An unrelated row\n')
        guest = ['wsl.exe', '--distribution', 'ExampleLinux', '--exec', GUEST_MARS]
        for name in FLAT_COMMANDS:
            with self.subTest(command=name):
                runner = Mock(side_effect=[SimpleNamespace(returncode=0, stdout=identity),
                                           SimpleNamespace(returncode=0, stdout=identity),
                                           SimpleNamespace(returncode=0, stdout=old_help)])
                code, _, errors = self.cli(arguments=[name, 'plan.json', '--runtime', 'fake'],
                                           extra=['--wsl-mars', GUEST_MARS], run=runner,
                                           parity_probe=RUN.probe_parity)
                self.assertEqual(code, 1)
                self.assertIn(f'root help does not advertise {name}', errors[0]['error'])
                self.assertEqual(runner.call_args_list, [
                    call(['mars.exe', '--version'], capture=True, timeout=10),
                    call(guest + ['--version'], capture=True, timeout=10),
                    call(guest + ['--help'], capture=True, timeout=10)])

    def test_advertised_flat_commands_launch_with_bound_guest_and_literal_argv(self):
        mars = '/opt/mars tools/bin/mars'
        prefix = ['wsl.exe', '--distribution', 'ExampleLinux']
        for name in FLAT_COMMANDS:
            with self.subTest(command=name):
                arguments = [name, "plans/my 'plan';$(id).json", '--runtime', 'fake']
                runner = Mock(side_effect=[SimpleNamespace(returncode=0,
                                                           stdout=MODERN_HELP.replace('\n', '\r\n')),
                                           SimpleNamespace(returncode=23)])
                code, _, errors = self.cli(arguments=arguments, extra=['--wsl-mars', mars], run=runner)
                self.assertEqual((code, errors), (23, []))
                repo = '/srv/projects/example'
                scoped = ['/bin/sh', '-c', RUN.SCOPE_SCRIPT, 'mars-wsl-run', repo] if name == 'run' else []
                self.assertEqual(runner.call_args_list, [
                    call(prefix + ['--exec', mars, '--help'], capture=True, timeout=10),
                    call(prefix + ['--cd', repo, '--exec'] + scoped + [mars] + arguments)])

    def test_hidden_supervise_does_not_require_advertisement(self):
        arguments = ['supervise', 'run', 'plan.json', '--runtime', 'fake']
        runner = Mock(side_effect=[SimpleNamespace(returncode=0, stdout=DEFAULT_GUEST_MARS + '\n'),
                                   SimpleNamespace(returncode=0)])
        self.assertEqual(self.cli(arguments=arguments, run=runner, resolve_default=True)[0], 0)
        self.parity.assert_called_once_with('ExampleLinux', 'mars.exe', DEFAULT_GUEST_MARS, runner)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args.args[0][11:], [DEFAULT_GUEST_MARS] + arguments)

    def test_failed_guest_help_probe_refuses_launch(self):
        runner = Mock(return_value=SimpleNamespace(returncode=1, stdout=MODERN_HELP))
        code, _, errors = self.cli(arguments=['run', 'plan.json'], run=runner,
                                   extra=['--wsl-mars', GUEST_MARS])
        self.assertEqual(code, 1)
        self.assertIn('Probe failed', errors[0]['error'])
        runner.assert_called_once()

    def test_invalid_default_guest_path_refuses_before_parity_or_launch(self):
        for output in ('bin/mars\n', '/opt/mars\n/other/mars\n', ''):
            with self.subTest(output=output):
                runner = Mock(return_value=SimpleNamespace(returncode=0, stdout=output))
                self.assertEqual(self.cli(arguments=['run', 'plan.json'], run=runner,
                                          resolve_default=True)[0], 1)
                runner.assert_called_once()
                self.parity.assert_not_called()

    def test_default_guest_lookup_skips_path_and_physical_checkout_targets(self):
        home = '/home/operator'
        checkout = home + '/.local'
        checkout_mars = checkout + '/bin/mars'
        outside_mars = '/srv/other/bin/mars'
        alias = '/mnt/c/checkout alias/nested'
        nested = checkout + '/projects/example'
        marker = checkout + '/.git'
        targets = {alias: nested, DEFAULT_GUEST_MARS: checkout_mars,
                   '/usr/bin/mars': outside_mars}
        guest = {'__name__': 'guest_lookup'}
        exec(RUN.GUEST_MARS_LOOKUP, guest)
        paths = Mock(wraps=posixpath)
        paths.realpath.side_effect = lambda path: targets.get(path, path)
        trusted = Mock()
        guest.update(os=SimpleNamespace(path=paths, environ={
            'PATH': checkout + '/bin:/srv/other/bin', 'HOME': '/srv/other'}),
            glob=Mock(return_value=[]), trusted_file=trusted)

        def run_lookup(argv, **kwargs):
            selected = guest['find_mars'](argv[-1], home, 1000)
            return SimpleNamespace(returncode=0 if selected else 1, stdout=selected or '')

        for linked_worktree in (False, True):
            with self.subTest(linked_worktree=linked_worktree):
                directories = {nested} if linked_worktree else {nested, marker}
                files = {marker} if linked_worktree else set()
                paths.isdir.side_effect = directories.__contains__
                paths.isfile.side_effect = files.__contains__
                trusted.reset_mock()
                trusted.side_effect = lambda path, owners: path in {
                    checkout_mars, outside_mars, '/bin/mars'}

                self.assertEqual(guest['find_mars'](alias, home, 1000), '/bin/mars')
                checked = [probe.args[0] for probe in trusted.call_args_list]
                self.assertNotIn(checkout_mars, checked)
                self.assertNotIn(outside_mars, checked)
                trusted.assert_called_with('/bin/mars', {0})

                trusted.side_effect = lambda path, owners: path in {checkout_mars, outside_mars}
                runner = Mock(side_effect=run_lookup)
                code, _, errors = self.cli(
                    repo=alias, run=runner, resolve_default=True,
                    arguments=['run', 'plan.json', '--machine-global-config=/srv/config.json',
                               '--machine-global-runtime-root-id=runtime'],
                    extra=['--state-dir=/srv/state'])
                self.assertEqual(code, 1)
                self.assertIn('No trusted default WSL MARS', errors[-1]['error'])
                runner.assert_called_once()
                self.parity.assert_not_called()

    def test_default_guest_lookup_keeps_standard_user_and_nix_installs(self):
        home = '/home/operator'
        store_mars = '/nix/store/' + 'a' * 32 + '-mars-0.3.0/bin/mars'
        guest = {'__name__': 'guest_lookup'}
        exec(RUN.GUEST_MARS_LOOKUP, guest)
        paths = Mock(wraps=posixpath)
        paths.isdir.side_effect = lambda path: path == '/srv/checkout'
        paths.isfile.return_value = False
        guest.update(os=SimpleNamespace(path=paths), glob=Mock(return_value=[]))
        for candidate, physical in (
                (home + '/.local/bin/mars', home + '/.local/bin/mars'),
                (home + '/.cargo/bin/mars', home + '/.cargo/bin/mars'),
                (home + '/.nix-profile/bin/mars', store_mars),
                (home + '/.local/state/nix/profiles/profile/bin/mars', store_mars),
                ('/nix/var/nix/profiles/default/bin/mars', store_mars),
                (store_mars, store_mars)):
            with self.subTest(candidate=candidate):
                paths.realpath.side_effect = lambda path: physical if path == candidate else path
                guest['glob'].return_value = [store_mars] if candidate == store_mars else []
                guest['trusted_file'] = Mock(side_effect=lambda path, owners: path == physical)
                self.assertEqual(guest['find_mars']('/srv/checkout', home, 1000), physical)
                guest['trusted_file'].assert_called_with(physical, {0, 1000})

    def test_bad_forwarded_repo_or_controls_refused_before_translation(self):
        for arguments in ([], ['doctor', '--repo', '/elsewhere'],
                          ['doctor', '--repo=/elsewhere'], ['doctor', '--repo'],
                          ['doctor', '--label', 'bad\nvalue']):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.cli(repo=r'C:\example', arguments=arguments)[0], 1)
        self.translate.assert_not_called()
        self.parity.assert_not_called()
        self.run.assert_not_called()

    def test_executable_overrides_and_invalid_platform_paths(self):
        extra = ['--windows-mars', r'C:\Program Files\MARS\mars.exe',
                 '--wsl-mars', '/opt/mars/bin/mars']
        self.assertEqual(self.cli(extra=extra)[0], 0)
        self.parity.assert_called_once_with('ExampleLinux', r'C:\Program Files\MARS\mars.exe',
                                           '/opt/mars/bin/mars', self.run)
        self.assertEqual(self.run.call_args.args[0][6], '/opt/mars/bin/mars')
        for flag, value in (('--windows-mars', 'relative.exe'), ('--wsl-mars', '-bad'),
                            ('--wsl-mars', r'C:\mars.exe'), ('--windows-mars', '/opt/mars')):
            with self.subTest(flag=flag, value=value):
                self.assertEqual(self.cli(extra=[flag + '=' + value])[0], 1)

    def test_child_exit_status_preserved(self):
        self.run.return_value.returncode = 23
        self.assertEqual(self.cli()[0], 23)

    def test_default_probe_sequence_and_actual_distro_translation(self):
        runner = Mock(side_effect=[SimpleNamespace(returncode=0, stdout='/mnt/q/custom repo\n'),
                                   SimpleNamespace(returncode=0, stdout=DEFAULT_GUEST_MARS + '\n'),
                                   SimpleNamespace(returncode=0,
                                                   stdout=version_output('mars').replace('\n', '\r\n') + '\r\n'),
                                   SimpleNamespace(returncode=0, stdout=version_output('mars') + '\n'),
                                   SimpleNamespace(returncode=0)])
        self.assertEqual(self.cli(repo=r'C:\projects\example', run=runner,
                                  translator=RUN.translate_windows, parity_probe=RUN.probe_parity,
                                  resolve_default=True)[0], 0)
        calls = runner.call_args_list
        self.assertEqual(calls[0].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
                                           '--exec', '/usr/bin/wslpath', '-a', '-u',
                                           r'C:\projects\example'])
        self.assertEqual(calls[1].args[0][4], '/')
        self.assertEqual(calls[1].args[0][-1], '/mnt/q/custom repo')
        self.assertEqual(calls[2].args[0], ['mars.exe', '--version'])
        self.assertEqual(calls[3].args[0], ['wsl.exe', '--distribution', 'ExampleLinux',
                                           '--exec', DEFAULT_GUEST_MARS, '--version'])
        self.assertEqual(calls[4].args[0][4:7], ['/mnt/q/custom repo', '--exec', DEFAULT_GUEST_MARS])

    def test_probe_does_not_hide_extra_version_line_endings(self):
        runner = Mock(side_effect=[SimpleNamespace(returncode=0, stdout=version_output() + '\n\n'),
                                   SimpleNamespace(returncode=0, stdout=version_output() + '\n')])
        self.assertEqual(self.cli(run=runner, parity_probe=RUN.probe_parity)[0], 1)
        self.assertEqual(runner.call_count, 2)

    def test_windows_all_subprocesses_hidden_with_null_stdin(self):
        self.process_mock.side_effect = [SimpleNamespace(returncode=0, stdout='/mnt/c/example\n'),
                                         SimpleNamespace(returncode=0, stdout=version_output('mars') + '\n'),
                                         SimpleNamespace(returncode=0, stdout=version_output('mars') + '\n'),
                                         SimpleNamespace(returncode=0)]
        with patch.object(RUN, 'os', SimpleNamespace(name='nt')), \
                patch.object(RUN.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True):
            self.assertEqual(self.cli(repo=r'C:\example', run=RUN.command,
                                      translator=RUN.translate_windows, parity_probe=RUN.probe_parity)[0], 0)
        self.assertEqual(self.process_mock.call_count, 4)
        for call in self.process_mock.call_args_list:
            self.assertEqual(call.kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(call.kwargs['creationflags'], 0x08000000)
            self.assertFalse(call.kwargs.get('shell', False))

    def test_probe_failure_refuses_launch(self):
        runner = Mock(return_value=SimpleNamespace(returncode=1, stdout='mars 0.3.0\n'))
        self.assertEqual(self.cli(run=runner, parity_probe=RUN.probe_parity)[0], 1)
        self.assertEqual(runner.call_count, 1)


if __name__ == '__main__':
    unittest.main()
