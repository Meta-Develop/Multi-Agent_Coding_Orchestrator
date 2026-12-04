#!/usr/bin/env python3
"""Explicit WSL prerequisite setup; check never prepares or changes a project.

Standard library only, Python 3.9+. All host mutations live in apply_root;
inspection paths, command execution and ownership operations are injectable.
"""

import argparse
from collections import deque
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


TOOLS = tuple('/usr/bin/' + name for name in
              ('python3', 'git', 'bwrap', 'systemctl', 'systemd-run', 'loginctl'))
SHA256 = re.compile(r'[0-9a-fA-F]{64}')
STORE_ROOT = re.compile(r'/nix/store/[0-9a-z]{32}-[A-Za-z0-9+._?=-]+')
MAX_DOCTOR_OUTPUT = 256 * 1024


class Refusal(ValueError):
    """An unsafe or incomplete setup input."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def merge_wsl_conf_text(text):
    """Preserve unrelated bytes, comments, duplicate sections and newline style."""
    lines = text.splitlines(keepends=True)
    newline = '\r\n' if '\r\n' in text else '\n'
    boot = False
    boot_end = None
    found = False
    for index, line in enumerate(lines):
        section_text = line.lstrip('\ufeff') if index == 0 else line
        section = re.match(r'^\s*\[([^]]+)\]\s*(?:[#;].*)?$', section_text.rstrip('\r\n'))
        if section:
            if boot:
                boot_end = index
            boot = section[1].strip().lower() == 'boot'
            if boot:
                boot_end = len(lines)
        elif boot:
            ending = '\r\n' if line.endswith('\r\n') else ('\n' if line.endswith('\n') else '')
            body = line[:-len(ending)] if ending else line
            key = re.match(r'^([ \t]*systemd[ \t]*=[ \t]*)([^#;]*)(.*)$', body, re.I)
            if key:
                found = True
                if key[2].strip().lower() != 'true':
                    prefix = key[1]
                    trailing = key[2][len(key[2].rstrip()):]
                    if not key[2].strip():
                        # Keep blank-value whitespace before any comment, rather
                        # than absorbing it into the key or the line ending.
                        prefix = key[1].rstrip(' \t')
                        trailing = key[1][len(prefix):] + key[2]
                    lines[index] = prefix + 'true' + trailing + key[3] + ending
    if found:
        return ''.join(lines)
    insertion = boot_end if boot_end is not None else len(lines)
    if insertion and not lines[insertion - 1].endswith(('\n', '\r')):
        lines[insertion - 1] += newline
    additions = ([] if boot_end is not None else ['[boot]' + newline]) + ['systemd=true' + newline]
    lines[insertion:insertion] = additions
    return ''.join(lines)


def wsl_systemd_enabled(text):
    boot, enabled = False, False
    for line in text.lstrip('\ufeff').splitlines():
        section = re.match(r'^\s*\[([^]]+)\]', line)
        if section:
            boot = section[1].strip().lower() == 'boot'
        elif boot:
            key = re.match(r'^\s*systemd\s*=\s*([^#;]*)', line, re.I)
            if key:
                enabled = key[1].strip().lower() == 'true'
    return enabled


def trusted_executable(path, owners, lstat=os.lstat, readlink=os.readlink, access=os.access,
                       xattrs=None):
    """Resolve links component by component, validating every physical ancestor.

    Root-owned sticky ancestors (e.g. /tmp) are allowed; writable final files,
    writable non-sticky ancestors, privilege-granting metadata, loops and foreign owners are refused.
    Symlink mode bits are meaningless, but their owner must still be trusted.
    """
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Executable path must be absolute')
    pending = deque(path.parts[1:])
    current = Path(path.anchor)
    links = 0
    while True:
        info = lstat(current)
        require(info.st_uid in owners, 'Untrusted executable owner: ' + str(current))
        if stat.S_ISLNK(info.st_mode):
            links += 1
            require(links <= 40, 'Symlink loop')
            target = Path(readlink(current))
            target = target if target.is_absolute() else current.parent / target
            pending.extendleft(reversed(target.parts[1:]))
            current = Path(target.anchor)
            continue
        writable = info.st_mode & 0o022
        sticky = stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        require(not writable or (pending and sticky), 'Writable executable path: ' + str(current))
        if not pending:
            require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111,
                    'Executable must be a regular executable file: ' + str(current))
            require(not info.st_mode & 0o6022, 'Unsafe executable mode: ' + str(current))
            listxattr = xattrs if xattrs is not None else getattr(os, 'listxattr', None)
            if listxattr is not None:
                try:
                    attributes = listxattr(current, follow_symlinks=False)
                except OSError as error:
                    if error.errno not in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}:
                        raise
                    attributes = ()
                require('security.capability' not in attributes,
                        'Executable file capabilities refused: ' + str(current))
            require(access(current, os.X_OK), 'Executable permission denied: ' + str(current))
            return current
        require(stat.S_ISDIR(info.st_mode), 'Non-directory executable ancestor')
        component = pending.popleft()
        current = current.parent if component == '..' else current / component


def clean_env(home, uid, username=''):
    runtime = '/run/user/' + str(uid)
    return {'HOME': str(home), 'USER': username, 'LOGNAME': username,
            'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8',
            'XDG_RUNTIME_DIR': runtime, 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=' + runtime + '/bus'}


def command(argv, env, timeout=10):
    result = subprocess.run([str(value) for value in argv], env=env, cwd='/',
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=True)
    return result.stdout.decode('utf-8').strip()


def try_command(run, argv, env):
    try:
        return run(argv, env=env, timeout=10)
    except (OSError, UnicodeDecodeError, subprocess.SubprocessError):
        return ''


def probe_user_manager(uid=None, euid=None, run=command,
                       validate=trusted_executable, runtime_stat=os.lstat):
    """Probe only an ordinary user's private bus with a trusted systemctl."""
    result = {'schema': 1, 'ready': False}
    uid = os.getuid() if uid is None else uid
    euid = os.geteuid() if euid is None else euid
    try:
        require(uid != 0 and euid == uid, 'Probe requires the ordinary non-root WSL user')
        runtime = Path('/run/user/' + str(uid))
        info = runtime_stat(runtime)
        require(info.st_uid == uid and stat.S_ISDIR(info.st_mode) and
                stat.S_IMODE(info.st_mode) == 0o700, 'Runtime directory must be owner-private 0700')
        bus = runtime / 'bus'
        require(stat.S_ISSOCK(runtime_stat(bus).st_mode), 'User bus must be a socket')
        systemctl = validate('/usr/bin/systemctl', {0})
        env = {'PATH': '/usr/bin:/bin', 'XDG_RUNTIME_DIR': str(runtime),
               'DBUS_SESSION_BUS_ADDRESS': 'unix:path=' + str(bus)}
        manager = run([str(systemctl), '--user', 'show', '--property=Version'], env=env, timeout=2)
        result['ready'] = bool(re.search(r'^Version=\S+', manager, re.M))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return result


def maco_candidates(home, store=Path('/nix/store')):
    direct = [home / '.local/bin/mars', home / '.nix-profile/bin/mars',
              Path('/usr/local/bin/mars'), Path('/usr/bin/mars'),
              Path('/nix/var/nix/profiles/default/bin/mars'),
              home / '.local/bin/maco', home / '.nix-profile/bin/maco',
              Path('/usr/local/bin/maco'), Path('/usr/bin/maco'),
              Path('/nix/var/nix/profiles/default/bin/maco')]
    # Deterministic store scan, with no more than 32 executable probes.
    try:
        binaries = {path for package in ('mars', 'maco') for binary in ('mars', 'maco')
                    for path in store.glob('*-' + package + '-*/bin/' + binary)
                    if not path.parent.parent.name.endswith('.drv')
                    and path.parent.parent.is_dir() and path.is_file()
                    and os.access(path, os.X_OK)}
        store_paths = sorted(binaries, key=lambda p: (str(p.parent.parent),
                                                     1 if p.name == 'mars' else 0),
                             reverse=True)[:32]
    except OSError:
        store_paths = []
    return direct + store_paths


def inspect_environment(home=None, uid=None, username='', wsl_conf=Path('/etc/wsl.conf'),
                        runtime_dir=None, tools=TOOLS, candidates=None, run=command,
                        validate=trusted_executable, runtime_stat=os.lstat, repo=None):
    if uid is None:
        uid = os.getuid()
    home = Path.home() if home is None else Path(home)
    runtime = Path('/run/user/' + str(uid)) if runtime_dir is None else Path(runtime_dir)
    env = clean_env(home, uid, username)
    result = {'schema': 1, 'uid': uid, 'username': username, 'ready': False, 'missing': []}
    try:
        result['systemd_configured'] = wsl_systemd_enabled(wsl_conf.read_text(encoding='utf-8'))
    except (OSError, UnicodeError):
        result['systemd_configured'] = False
    checked_tools = {}
    for tool in tools:
        try:
            checked_tools[str(tool)] = str(validate(Path(tool), {0}))
        except (OSError, ValueError):
            checked_tools[str(tool)] = None
    result['tools'] = checked_tools
    def tool_command(name, args):
        physical = checked_tools.get('/usr/bin/' + name)
        return try_command(run, [physical] + args, env) if physical else ''
    manager = tool_command('systemctl', ['--user', 'show', '--property=Version'])
    result['user_manager_active'] = bool(re.search(r'^Version=\S+', manager, re.M))
    result['linger'] = tool_command('loginctl', ['show-user', str(uid), '--property=Linger', '--value']) == 'yes'
    try:
        info = runtime_stat(runtime)
        result['runtime_dir'] = {'path': str(runtime), 'exists': True,
                                 'owner_matches': info.st_uid == uid,
                                 'private': stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700}
    except OSError:
        result['runtime_dir'] = {'path': str(runtime), 'exists': False, 'owner_matches': False, 'private': False}
    probes = []
    seen = set()
    for candidate in maco_candidates(home) if candidates is None else candidates:
        try:
            physical = validate(Path(candidate), {0, uid})
            if str(physical) in seen:
                continue
            seen.add(str(physical))
            version = try_command(run, [str(physical), '--version'], env)
            help_text = try_command(run, [str(physical), '--help'], env)
            run_help = try_command(run, [str(physical), 'supervise', 'run', '--help'], env)
            merge_help = try_command(run, [str(physical), 'merge', 'apply', '--help'], env)
            item = {'candidate': str(candidate), 'path': str(physical), 'version': version,
                    'has_supervise': bool(re.search(r'\bsupervise\b', help_text)) and bool(run_help),
                    'has_machine_global': bool(re.search(r'\bmachine-global\b', help_text)) and
                        all(flag in run_help for flag in ('--run-id', '--machine-global-config', '--machine-global-runtime-root-id')),
                    'has_steer': bool(re.search(r'\bsteer\b', help_text)),
                    # Current releases bind apply to a reviewed merge preview
                    # via --reviewed-watermark; also recognize an explicit preview flag.
                    'has_merge_preview': bool(re.search(r'--(?:reviewed-watermark|preview)(?=\s|=|$)', merge_help))}
            item['compatible'] = all(item[key] for key in
                                     ('has_supervise', 'has_machine_global', 'has_steer', 'has_merge_preview'))
            probes.append(item)
        except (OSError, ValueError):
            continue
    result['maco_candidates'] = probes
    compatible = [item for item in probes if item['compatible']]
    # Prefer the newest advertised release; stable input order breaks revision ties,
    # keeping an explicit user/system installation ahead of store discovery.
    def version_key(item):
        match = re.search(r'\b(\d+)\.(\d+)\.(\d+)', item['version'])
        return tuple(map(int, match.groups())) if match else (0, 0, 0)
    result['recommended_maco'] = max(compatible, key=version_key)['path'] if compatible else None
    require(repo is None or (isinstance(repo, str) and repo.startswith('/')
            and not any(ord(c) < 32 for c in repo)), 'Storage repository must be an absolute Linux path')
    result['storage_repo'] = str(home if repo is None else repo)
    result['storage'] = None
    result['doctor_checks'] = None
    result['live_execution'] = {'status': 'unknown', 'reason': 'not tested by read-only readiness'}
    if result['recommended_maco']:
        # Doctor may exit 1 for an observed failure; that is still valid evidence.
        try:
            try:
                raw = run([result['recommended_maco'], 'doctor', '--json', '--repo',
                           result['storage_repo']], env=env, timeout=10)
            except subprocess.CalledProcessError as error:
                if error.returncode != 1:
                    raise
                raw = error.stdout
            if isinstance(raw, bytes):
                require(len(raw) <= MAX_DOCTOR_OUTPUT, 'Doctor output too large')
                raw = raw.decode('utf-8')
            require(isinstance(raw, str) and len(raw.encode('utf-8')) <= MAX_DOCTOR_OUTPUT,
                    'Invalid doctor output')
            report = json.loads(raw)
            if isinstance(report, dict) and report.get('schema_version') in (1, 2):
                storage = report.get('storage') if report['schema_version'] == 2 else None
                if storage is None or (isinstance(storage, dict)
                        and type(storage.get('has_failures')) is bool
                        and isinstance(storage.get('checks'), list)
                        and isinstance(storage.get('observations'), dict)):
                    result['storage'] = storage
                    result['doctor_checks'] = report.get('checks')
        except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
            pass
    config = home / '.config/maco/machine-global.json'
    config_result = {'exists': config.exists(), 'tmpfs_warning': False}
    try:
        data = json.loads(config.read_text(encoding='utf-8'))
        # Inspect root-path fields recursively: current and older schemas differ.
        def tmpfs(value, key=''):
            if isinstance(value, dict):
                return any(tmpfs(child, name) for name, child in value.items())
            if isinstance(value, list):
                return any(tmpfs(child, key) for child in value)
            return isinstance(value, str) and value.startswith('/run/user/') and ('root' in key or key == 'path')
        config_result['tmpfs_warning'] = tmpfs(data)
    except (OSError, ValueError, RecursionError):
        pass
    result['machine_global'] = config_result
    result['workbench_prepared'] = (home / '.local/share/maco/workbench/prepared.json').is_file()
    checks = [('systemd_config', result['systemd_configured']), ('user_manager', result['user_manager_active']),
              ('linger', result['linger']), ('runtime_dir', all(result['runtime_dir'][key] for key in
                                                               ('exists', 'owner_matches', 'private')))]
    checks += [('tool:' + name, bool(physical)) for name, physical in checked_tools.items()]
    checks += [('compatible_maco', bool(result['recommended_maco']))]
    result['missing'] = [name for name, passed in checks if not passed]
    result['ready'] = not result['missing']
    return result


def open_regular(path):
    require(not Path(path).is_symlink(), 'Symlink input refused: ' + str(path))
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'Regular file required: ' + str(path))
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def digest_stream(stream):
    digest = hashlib.sha256()
    size = 0
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(block)
        size += len(block)
    return size, digest.hexdigest()


def verify_runtime_closure(directory):
    directory = Path(directory)
    with open_regular(directory / 'runtime-closure.json') as stream:
        receipt = json.load(stream)
    require(isinstance(receipt, dict) and receipt.get('schema') == 'maco-ci-runtime-closure-v1',
            'Unsupported runtime closure schema')
    require(type(receipt.get('payload_bytes')) is int and receipt['payload_bytes'] > 0,
            'Invalid payload_bytes')
    for key in ('payload_sha256', 'binary_sha256'):
        require(isinstance(receipt.get(key), str) and SHA256.fullmatch(receipt[key]), 'Invalid ' + key)
    require(isinstance(receipt.get('maco_root'), str) and STORE_ROOT.fullmatch(receipt['maco_root'])
            and not receipt['maco_root'].endswith('.drv'), 'Invalid maco_root')
    with open_regular(directory / 'runtime-closure.export') as stream:
        size, digest = digest_stream(stream)
    require(size == receipt['payload_bytes'] and digest == receipt['payload_sha256'].lower(),
            'Runtime closure payload hash or size mismatch')
    return receipt


def install_maco_binary(source, destination, expected_sha256, replace_existing=False, chown=None):
    require(isinstance(expected_sha256, str) and SHA256.fullmatch(expected_sha256), 'A 64-hex MACO SHA-256 is required')
    destination = Path(destination)
    # Hash before creating directories or installation files.
    with open_regular(source) as stream:
        content = stream.read()
    require(hashlib.sha256(content).hexdigest() == expected_sha256.lower(), 'MACO SHA-256 mismatch')
    require(bool(content), 'Empty MACO binary')
    require(not destination.is_symlink(), 'Destination symlink refused')
    if destination.exists():
        with open_regular(destination) as stream:
            info = os.fstat(stream.fileno())
            unchanged = digest_stream(stream)[1] == expected_sha256.lower()
        if unchanged and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o755:
            return False
        require(replace_existing, 'Existing MARS requires --replace-existing-mars (legacy --replace-existing-maco)')
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.maco-install-', dir=str(destination.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            (chown or os.chown)(temporary, 0, 0)
            os.chmod(temporary, 0o755)
            os.fsync(stream.fileno())
        if replace_existing:
            require(not destination.is_symlink(), 'Destination symlink refused')
            os.replace(temporary, destination)
        else:
            # Atomic no-clobber publication, including a concurrent installation.
            os.link(temporary, destination)
        return True
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def merge_wsl_conf_file(path):
    path = Path(path)
    original = b''
    info = None
    if os.path.lexists(path):
        with open_regular(path) as stream:
            info = os.fstat(stream.fileno())
            original = stream.read()
    updated = merge_wsl_conf_text(original.decode('utf-8')).encode('utf-8')
    if updated == original:
        return False
    fd, temporary = tempfile.mkstemp(prefix='.wsl-conf-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(updated)
            stream.flush()
            os.fchown(stream.fileno(), info.st_uid if info else 0, info.st_gid if info else 0)
            os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode) if info else 0o644)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)
    return True


def root_directory(path):
    """Create installation ancestors only after checking each existing parent."""
    path = Path(path)
    current = Path(path.anchor)
    for component in (None, *path.parts[1:]):
        if component is not None:
            current /= component
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o755)
            info = current.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe installation directory: ' + str(current))
    return path


def systemd_pid1_active(comm=Path('/proc/1/comm')):
    try:
        return Path(comm).read_text(encoding='utf-8').strip() == 'systemd'
    except (OSError, UnicodeError):
        return False


def import_runtime_closure(directory, receipt, nix_store, env):
    # /run is fixed root custody, independent of TMPDIR and the user's source.
    parent = root_directory('/run')
    with tempfile.TemporaryDirectory(prefix='maco-closure-', dir=str(parent)) as temporary:
        os.chown(temporary, 0, 0)
        os.chmod(temporary, 0o700)
        snapshot = Path(temporary) / 'runtime-closure.export'
        fd = os.open(snapshot, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        with os.fdopen(fd, 'w+b') as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o600)
            with open_regular(Path(directory) / 'runtime-closure.export') as source:
                shutil.copyfileobj(source, stream)
            stream.flush()
            stream.seek(0)
            require(digest_stream(stream) == (receipt['payload_bytes'], receipt['payload_sha256'].lower()),
                    'Runtime closure changed before import')
            # Hash and import the same private root-owned snapshot descriptor.
            stream.seek(0)
            subprocess.run(['/usr/bin/env', '-i', 'HOME=/root', 'USER=root', 'LOGNAME=root',
                            'PATH=/nix/var/nix/profiles/default/bin:/usr/bin:/bin', 'NIX_REMOTE=daemon',
                            str(nix_store), '--import'], stdin=stream, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env, cwd='/', check=True, timeout=600)


def apply_root(args):
    require(os.geteuid() == 0, '--apply-root requires root')
    import pwd
    if args.user:
        user = pwd.getpwnam(args.user)
    else:
        operators = [entry for entry in pwd.getpwall() if 1000 <= entry.pw_uid < 65534
                     and Path(entry.pw_dir).is_dir()]
        require(len(operators) == 1, 'Pass --user to select the ordinary WSL operator')
        user = operators[0]
    require(user.pw_uid != 0, '--user must be non-root')
    # Verify supplied payloads before any mutation.
    receipt = verify_runtime_closure(args.runtime_closure) if args.runtime_closure else None
    if args.maco_binary:
        require(bool(args.maco_sha256) and SHA256.fullmatch(args.maco_sha256), '--mars-sha256 (or --maco-sha256) is required')
        with open_regular(args.maco_binary) as stream:
            require(digest_stream(stream)[1] == args.maco_sha256.lower(), 'MACO SHA-256 mismatch')
    changed = merge_wsl_conf_file('/etc/wsl.conf')
    # The merge guarantees systemd=true, even after a partially failed apply.
    result = {'schema': 1, 'restart_required': changed or not systemd_pid1_active(), 'changed': []}
    env = clean_env('/root', 0, 'root')
    missing_packages = []
    for binary, package in (('python3', 'python3'), ('git', 'git'), ('bwrap', 'bubblewrap')):
        try:
            trusted_executable('/usr/bin/' + binary, {0})
        except (OSError, ValueError):
            missing_packages.append(package)
    if missing_packages and not args.skip_apt:
        release = Path('/etc/os-release').read_text(encoding='utf-8')
        distribution = re.search(r'^ID=["\']?([^"\'\n]+)', release, re.M)
        require(distribution is not None and distribution[1] in ('debian', 'ubuntu'),
                'Automatic apt setup supports Debian/Ubuntu only; install missing tools manually')
        apt = trusted_executable('/usr/bin/apt-get', {0})
        apt_env = dict(env, DEBIAN_FRONTEND='noninteractive')
        command([apt, 'update'], apt_env, timeout=600)
        command([apt, 'install', '-y', *missing_packages], apt_env, timeout=600)
        result['changed'].append('packages')
    loginctl = trusted_executable('/usr/bin/loginctl', {0})
    if try_command(command, [loginctl, 'show-user', str(user.pw_uid), '--property=Linger', '--value'], env) != 'yes':
        try:
            command([loginctl, 'enable-linger', user.pw_name], env)
            require(command([loginctl, 'show-user', str(user.pw_uid), '--property=Linger', '--value'], env) == 'yes',
                    'Linger activation was not confirmed')
            result['changed'].append('linger')
        except subprocess.SubprocessError:
            # A distro booted without systemd needs its new boot setting first.
            # The Windows wrapper repeats apply after that one explicit restart.
            if not result['restart_required']:
                raise
            result['linger_pending_restart'] = True
    if receipt:
        nix_store = None
        for path in ('/nix/var/nix/profiles/default/bin/nix-store', '/usr/bin/nix-store'):
            try:
                nix_store = trusted_executable(path, {0})
                break
            except (OSError, ValueError):
                pass
        require(nix_store is not None, 'Install Nix through its reviewed installation route before importing a closure')
        import_runtime_closure(args.runtime_closure, receipt, nix_store, env)
        maco_binary = trusted_executable(Path(receipt['maco_root']) / 'bin/maco', {0})
        with open_regular(maco_binary) as stream:
            require(digest_stream(stream)[1] == receipt['binary_sha256'].lower(), 'Imported MACO binary hash mismatch')
        result['imported_maco'] = str(maco_binary)
        mars_binary = Path(receipt['maco_root']) / 'bin/mars'
        if os.path.lexists(mars_binary):
            try:
                trusted_executable(mars_binary, {0})
                result['imported_maco'] = str(mars_binary)
            except (OSError, ValueError):
                pass
    if args.maco_binary:
        # Installation parents are root custody, independent of user repos/configuration.
        parent = root_directory('/usr/local/bin')
        if install_maco_binary(args.maco_binary, parent / 'mars', args.maco_sha256, args.replace_existing_maco):
            result['changed'].append('maco')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--probe-user-manager', action='store_true')
    modes.add_argument('--apply-root', action='store_true')
    parser.add_argument('--user')
    parser.add_argument('--repo', help='Existing Linux repository to observe during --check')
    parser.add_argument('--runtime-closure')
    parser.add_argument('--mars-binary', '--maco-binary', dest='maco_binary')
    parser.add_argument('--mars-sha256', '--maco-sha256', dest='maco_sha256')
    parser.add_argument('--replace-existing-mars', '--replace-existing-maco',
                        dest='replace_existing_maco', action='store_true')
    parser.add_argument('--skip-apt', action='store_true')
    args = parser.parse_args(argv)
    try:
        require(sys.platform == 'linux', 'Run this helper inside WSL Linux')
        if args.probe_user_manager:
            result = probe_user_manager()
        elif args.check:
            require(os.getuid() != 0 and os.geteuid() == os.getuid(), '--check requires the ordinary non-root WSL user')
            import pwd
            user = pwd.getpwuid(os.getuid())
            result = inspect_environment(home=user.pw_dir, uid=user.pw_uid, username=user.pw_name, repo=args.repo)
        else:
            if args.user is None:
                args.user = os.environ.get('SUDO_USER')
            result = apply_root(args)
        print(json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False))
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps({'schema': 1, 'ready': False, 'error': str(error)}, separators=(',', ':')))
        return 1


if __name__ == '__main__':
    sys.exit(main())
