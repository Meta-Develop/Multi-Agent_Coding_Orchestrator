#!/usr/bin/env python3
"""Plan or launch MARS through an explicit WSL2 distro; Python 3.9+, stdlib only.

Plans perform no host probes. Execution, Windows path translation and guest
probes are injectable so offline callers never need Windows, WSL or MARS.
"""

import argparse
import json
import os
import re
import subprocess
import sys


FLAT_COMMANDS = frozenset(('run', 'plan', 'status', 'collect', 'resume', 'feedback',
                           're-audit', 'artifacts'))


class Refusal(ValueError):
    """An unsafe input or an unverified launch prerequisite."""


# Unknown first words go to MARS's literal goal router. The wrapper requires
# an explicit supervisor command so that route cannot bypass scope admission.
EXPLICIT_COMMANDS = FLAT_COMMANDS | frozenset((
    'agent', 'agents', 'autopilot', 'consult', 'coord', 'doctor',
    'eval-harness', 'evaluation', 'help', 'inbox', 'init', 'issue', 'live', 'llm',
    'machine-global', 'merge', 'optimizer', 'orchestrate', 'peer', 'pr',
    'refresh-codex-models', 'repo', 'review', 'scope', 'state', 'steer',
    'supervise', 'sync', 'worktree', '--help', '--version',
))


def require(condition, message):
    if not condition:
        raise Refusal(message)


def clean_text(value, empty=False):
    return (isinstance(value, str) and (empty or bool(value)) and
            len(value) <= 4096 and
            not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value))


def repo_path(value):
    """Validate before normalization, which would otherwise hide traversal."""
    require(clean_text(value), 'Repository path is empty or contains controls')
    require(not value.startswith(('\\\\', '//')), 'UNC/network paths are refused')
    if re.match(r'^[A-Za-z]:[\\/]', value):
        parts = re.split(r'[\\/]', value[3:])
        require(all(p not in ('.', '..') and not p.endswith((' ', '.'))
                    for p in parts if p), 'Repository traversal or ambiguous path refused')
        require(not any(c in value[2:] for c in ':*?"<>|'),
                'Unsupported Windows repository path')
        require(not any(re.fullmatch(r'(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?',
                                     p, re.I) for p in parts),
                'Reserved Windows repository path')
        return 'windows', value[:2] + '\\' + '\\'.join(p for p in parts if p)
    require(value.startswith('/') and '\\' not in value,
            'Repository must be an absolute Windows drive path or Linux path')
    require(all(p not in ('.', '..') for p in value.split('/')),
            'Repository traversal refused')
    return 'linux', value.rstrip('/') or '/'


def executable(value, windows=False):
    default = 'mars.exe' if windows else 'mars'
    if value is None:
        return default
    kind, normalized = repo_path(value)
    require(kind == ('windows' if windows else 'linux'),
            'Executable override must use an absolute path on its own platform')
    return normalized


def linux_private_path(value, label, persistent=False):
    """Check spelling only; Linux MARS must verify filesystem and authority."""
    require(clean_text(value) and value.startswith('/') and '\\' not in value,
            label + ' must be an absolute Linux path, never a Windows path')
    parts = value.split('/')[1:]
    require(all(part and part not in ('.', '..') and part == part.strip()
                for part in parts), label + ' has an ambiguous or noncanonical spelling')
    require(not re.match(r'^/mnt/[a-zA-Z](?:/|$)', value),
            label + ' must be Linux-private, outside Windows drive mounts')
    if persistent:
        require(parts[0] not in ('run', 'tmp', 'dev', 'proc', 'sys'),
                label + ' requires persistent Linux storage, separate from transient runtime')
    return value


def check_separation(left, right, message):
    if left is not None and right is not None:
        require(not (left == right or left.startswith(right.rstrip('/') + '/')
                     or right.startswith(left.rstrip('/') + '/')), message)


def command(argv, capture=False, timeout=None):
    """Shell-free host runner; every Windows child is hidden and noninteractive."""
    options = {'stdin': subprocess.DEVNULL, 'check': False,
               'text': True, 'encoding': 'utf-8', 'timeout': timeout}
    if capture:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if os.name == 'nt':
        options['creationflags'] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(argv, **options)


def probe_output(run, argv):
    result = run(argv, capture=True, timeout=10)
    require(result.returncode == 0, 'Probe failed: ' + json.dumps(argv))
    require(isinstance(result.stdout, str), 'Probe returned no text')
    return result.stdout


def translate_windows(path, distro, run):
    output = probe_output(run, ['wsl.exe', '--distribution', distro, '--exec',
                               '/usr/bin/wslpath', '-a', '-u', path])
    # Remove only one line ending; extra lines and controls remain invalid paths.
    return re.sub(r'\r?\n\Z', '', output)


def probe_parity(distro, windows_mars, wsl_mars, run):
    return (probe_output(run, [windows_mars, '--version']),
            probe_output(run, ['wsl.exe', '--distribution', distro, '--exec',
                               wsl_mars, '--version']))


GUEST_MARS_LOOKUP = r'''
from glob import glob
import os
import re
import stat
import sys


def trusted_file(path, owners):
    try:
        info = os.lstat(path)
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o6022
                or info.st_uid not in owners or not os.access(path, os.X_OK)):
            return False
        while path != '/':
            path = os.path.dirname(path)
            info = os.lstat(path)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners:
                return False
            # Multi-user Nix may use a root-owned sticky store directory.
            sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if info.st_mode & 0o022 and not sticky:
                return False
    except OSError:
        return False
    return True


def find_mars(repo, home, uid):
    repo = os.path.realpath(repo)
    if not os.path.isdir(repo):
        return None
    # A nested --repo still selects its enclosing checkout. A linked worktree
    # has a .git file, and the exclusion belongs here, where that file lives.
    directory = repo
    while True:
        marker = os.path.join(directory, '.git')
        if os.path.isdir(marker) or os.path.isfile(marker):
            repo = directory
            break
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent
    home = os.path.realpath(home)
    user_installs = [os.path.join(home, suffix) for suffix in ('.local/bin/mars', '.cargo/bin/mars')]
    system_installs = ['/usr/local/bin/mars', '/usr/bin/mars', '/bin/mars']
    profiles = [os.path.join(home, suffix) for suffix in (
        '.nix-profile/bin/mars', '.local/state/nix/profiles/profile/bin/mars')]
    default_profile = '/nix/var/nix/profiles/default/bin/mars'
    store = sorted(glob('/nix/store/*-mars-*/bin/mars'), reverse=True)
    for candidate in user_installs + profiles + system_installs + [default_profile] + store:
        physical = os.path.realpath(candidate)
        if os.path.commonpath((repo, physical)) == repo:
            continue
        if physical in system_installs:
            owners = {0}
        elif (physical in user_installs or re.fullmatch(
                r'/nix/store/[0-9a-z]{32}-mars-[A-Za-z0-9+._?=-]+/bin/mars', physical)):
            owners = {0, uid}
        else:
            continue
        if trusted_file(physical, owners):
            return physical
    return None


if __name__ == '__main__':
    import pwd

    uid = os.getuid()
    selected = find_mars(sys.argv[1], pwd.getpwuid(uid).pw_dir, uid)
    if selected is None:
        sys.exit(1)
    print(selected)
'''


def resolve_guest_mars(distro, repo, run):
    # Isolated Python ignores guest PYTHONPATH and resolves paths without running MARS.
    result = run(['wsl.exe', '--distribution', distro, '--cd', '/', '--exec',
                  '/usr/bin/python3', '-I', '-c', GUEST_MARS_LOOKUP, repo],
                 capture=True, timeout=10)
    require(result.returncode == 0 and isinstance(result.stdout, str),
            'No trusted default WSL MARS found; install MARS or pass --wsl-mars')
    return executable(re.sub(r'\r?\n\Z', '', result.stdout))


def check_guest_command(distro, wsl_mars, name, run):
    output = probe_output(run, ['wsl.exe', '--distribution', distro, '--exec',
                                wsl_mars, '--help'])
    _, _, commands = ('\n' + output.replace('\r\n', '\n')).partition('\nCommands:\n')
    # Clap indents command rows by two spaces and description continuations further.
    row = re.compile(r'  ' + re.escape(name) + r'(?: {2,}.*)?')
    for line in commands.split('\n'):
        if not line.startswith('  '):
            break
        if row.fullmatch(line):
            return
    raise Refusal(f'WSL MARS root help does not advertise {name}; install a build with this command')


def version_identity(value):
    require(isinstance(value, str) and 0 < len(value) <= 4096,
            'MARS version is missing or too long')
    # Accept LF/CRLF records and one terminal line ending, never bare CR or
    # other controls. Do not strip whitespace or discard unexpected lines.
    value = re.sub(r'\r?\n\Z', '', value).replace('\r\n', '\n')
    lines = value.split('\n')
    require(len(lines) == 4, 'MARS version requires a four-line structured build identity')
    require(all(clean_text(line) for line in lines),
            'MARS version is missing or contains controls')
    semver = (r'[0-9]+\.[0-9]+\.[0-9]+'
              r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
              r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?')
    match = re.fullmatch(r'mars (' + semver + ')', lines[0])
    require(match is not None, 'Unrecognized MARS version output')
    header = match[1]
    package = re.fullmatch(r'package_version=(' + semver + ')', lines[1])
    revision = re.fullmatch(r'source_revision=([0-9a-f]{40})', lines[2])
    state = re.fullmatch(r'source_state=(clean)', lines[3])
    require(package is not None and revision is not None and state is not None,
            'MARS structured version requires valid identity fields, a known '
            'source_revision and clean source_state')
    require(header == package[1], 'MARS header and package_version differ')
    return header, package[1], revision[1], state[1]


SCOPE_SCRIPT = '''set -eu
umask 077
uid=$(/usr/bin/id -u)
if [ "$uid" -eq 0 ]; then
    printf '%s\\n' 'mars run requires an ordinary non-root WSL user' >&2
    exit 1
fi
export XDG_RUNTIME_DIR="/run/user/$uid"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
repo=$1
shift
exec /usr/bin/systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$repo" -- "$@"
'''


def is_plan_command(arguments):
    return (arguments[:1] == ['plan'] or
            arguments[:2] in (['run', '--dry-run'], ['supervise', 'plan']) or
            (len(arguments) >= 3 and arguments[0] == 'run' and
             not arguments[1].startswith('-') and arguments[2] == '--dry-run'))


def is_run_command(arguments):
    return (arguments[:2] == ['supervise', 'run'] or
            (arguments[:1] == ['run'] and not is_plan_command(arguments)))


def launch_command(distro, repo, mars, arguments, state_dir=None):
    # The script is fixed. Repository, executable and every forwarded argument
    # remain positional values, including spaces, quotes and shell metacharacters.
    prefix = ['wsl.exe', '--distribution', distro, '--cd', repo, '--exec']
    global_arguments = [] if state_dir is None else ['--state-dir', state_dir]
    if is_run_command(arguments):
        return prefix + ['/bin/sh', '-c', SCOPE_SCRIPT, 'mars-wsl-run',
                         repo, mars] + global_arguments + arguments
    return prefix + [mars] + global_arguments + arguments


def check_arguments(arguments, repo, state_dir, windows_drive):
    require(bool(arguments) and arguments[0] in EXPLICIT_COMMANDS,
            'Pass an explicit MARS command after --. For a goal, use mars run --from-goal FILE')
    require(all(clean_text(value, empty=True) for value in arguments),
            'Forwarded arguments contain controls or are too long')
    authority = {}
    worktree_option = '--worktree-root'
    options = ('--repo', '--machine-global-config', '--machine-global-runtime-root-id')
    plan = is_plan_command(arguments)
    live_run = is_run_command(arguments)
    if (live_run or plan) and (state_dir is not None or windows_drive):
        options += (worktree_option,)
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == '--':
            break  # Remaining values are literal MARS operands.
        name, equals, operand = value.partition('=')
        require(name != '--state-dir',
                'Pass --state-dir once before the wrapper -- separator')
        if name in options:
            require(name not in authority, 'Duplicate forwarded ' + name + ' refused')
            if not equals:
                index += 1
                require(index < len(arguments) and not arguments[index].startswith('--'),
                        'Missing value for forwarded ' + name)
                operand = arguments[index]
            require(bool(operand), 'Missing value for forwarded ' + name)
            authority[name] = operand
            if name == '--repo':
                require(operand in ('.', repo),
                        'Forwarded --repo must be . or the declared Linux repository')
            elif name in ('--machine-global-config', worktree_option):
                linux_private_path(operand, 'Forwarded ' + name)
            else:
                require(bool(re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', operand))
                        and operand not in ('.', '..'),
                        'Forwarded --machine-global-runtime-root-id is invalid')
        index += 1
    has_config = '--machine-global-config' in authority
    has_runtime_root_id = '--machine-global-runtime-root-id' in authority
    if plan:
        require(not has_runtime_root_id or has_config,
                'Forward --machine-global-config when using --machine-global-runtime-root-id')
    else:
        require(has_config == has_runtime_root_id,
                'Forward --machine-global-config and --machine-global-runtime-root-id together')
    if windows_drive and live_run:
        require(state_dir is not None and has_config,
                'Windows-drive supervision requires --state-dir and the guest machine-global config and runtime root ID')
    worktree = authority.get(worktree_option)
    check_separation(state_dir, repo, '--state-dir must be separate from the repository')
    check_separation(worktree, repo, '--worktree-root must be separate from the repository')
    check_separation(worktree, state_dir, '--worktree-root must be separate from --state-dir')


def diagnostic_command(arguments):
    if arguments in (['--version'], ['--help']):
        return True
    if not arguments or arguments[0] != 'doctor':
        return False
    # Only doctor options known to be read-only are eligible for the override.
    index = 1
    while index < len(arguments):
        value = arguments[index]
        if value == '--repo':
            index += 2  # check_arguments validates the repository value.
        elif value in ('--json', '--help') or value.startswith('--repo='):
            index += 1
        else:
            return False
    return True


def emit_warning(stderr, code, message, **fields):
    print(json.dumps(dict(schema=1, level='warning', code=code,
                          message=message, **fields), sort_keys=True), file=stderr)


def main(argv=None, run=None, translator=None, parity_probe=None,
         stdout=None, stderr=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    run = command if run is None else run
    translator = translate_windows if translator is None else translator
    parity_probe = probe_parity if parity_probe is None else parity_probe
    argv = list(sys.argv[1:] if argv is None else argv)
    separator = argv.index('--') if '--' in argv else len(argv)
    arguments = argv[separator + 1:]
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--distro', required=True)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--windows-mars')
    parser.add_argument('--wsl-mars')
    parser.add_argument('--state-dir', action='append', metavar='LINUX_STATE_ROOT',
                        help='Exact registered persistent Linux repository-state root; '
                             'not Python workbench state or /run/user runtime')
    parser.add_argument('--allow-version-mismatch', action='store_true',
                        help='Diagnostic only: allow differing valid clean build identities, never missing identity or failed probes')
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--plan', action='store_true')
    modes.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv[:separator])
    try:
        require(bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', args.distro)),
                'An explicit, simple WSL distro name is required')
        kind, path = repo_path(args.repo)
        windows_mars = executable(args.windows_mars, windows=True)
        wsl_mars = executable(args.wsl_mars)
        require(args.state_dir is None or len(args.state_dir) == 1,
                'Duplicate --state-dir refused')
        state_dir = (linux_private_path(args.state_dir[0], '--state-dir', persistent=True)
                     if args.state_dir else None)
        # Validate all arguments before permitting even a translation probe.
        provisional = ('/mnt/' + path[0].lower() + '/' + path[3:].replace('\\', '/')) if kind == 'windows' else path
        provisional = provisional.rstrip('/') or '/'
        def is_windows_drive(path):
            return kind == 'windows' or bool(re.match(r'^/mnt/[a-zA-Z](?:/|$)', path))

        require(not args.allow_version_mismatch or diagnostic_command(arguments),
                '--allow-version-mismatch is restricted to read-only diagnostics '
                '(doctor, --version, --help)')
        check_arguments(arguments, provisional, state_dir, is_windows_drive(provisional))
        if kind == 'windows' and args.execute:
            path = translator(path, args.distro, run)
            translated_kind, path = repo_path(path)
            require(translated_kind == 'linux', 'Translator must return an absolute Linux path')
        else:
            path = provisional
        check_arguments(arguments, path, state_dir, is_windows_drive(path))
        if re.match(r'^/mnt/[a-zA-Z](?:/|$)', path):
            emit_warning(stderr, 'drvfs_9p_repository',
                         "DrvFs/9p Git operations can be slow. Follow Option A's Windows NVMe "
                         "repository layout; Option A' adds disposable ext4 Cargo targets only, "
                         'never source or Git metadata. See docs/OPERATOR_QUICKSTART.md.', repo=path)
        if args.plan:
            planned = launch_command(args.distro, path, wsl_mars, arguments, state_dir)
            print(json.dumps({'schema': 1, 'mode': 'plan', 'distro': args.distro,
                              'repo': path, 'state_dir': state_dir, 'argv': planned,
                              'translation': 'unverified_standard_drive_mapping' if kind == 'windows' else 'declared_linux_path',
                              'version_parity': 'unchecked; execute probes before launch'},
                             sort_keys=True), file=stdout)
            return 0
        if args.wsl_mars is None:
            wsl_mars = resolve_guest_mars(args.distro, path, run)
        native, guest = parity_probe(args.distro, windows_mars, wsl_mars, run)
        native_identity, guest_identity = version_identity(native), version_identity(guest)
        matches = native_identity == guest_identity
        require(matches or args.allow_version_mismatch,
                'Native Windows and WSL MARS versions differ; install matching builds before launch')
        if not matches:
            emit_warning(stderr, 'version_mismatch_allowed',
                         'Diagnostic version mismatch override is active', windows=native, wsl=guest)
        if arguments[0] in FLAT_COMMANDS:
            check_guest_command(args.distro, wsl_mars, arguments[0], run)
        return run(launch_command(args.distro, path, wsl_mars, arguments, state_dir)).returncode
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        print(json.dumps({'schema': 1, 'level': 'error', 'error': str(error)},
                         sort_keys=True), file=stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
