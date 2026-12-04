#!/usr/bin/env python3
"""Optional disposable Cargo ext4 VHDX; standard library only, Python 3.9+.

Run on Windows in an already-authorized noninteractive administrator context.
Status and plans never start WSL. No elevation or automatic recovery is provided.
Command execution and filesystem inspection are injectable for offline tests.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
import sys
import uuid


SCHEMA = 'mars-scratch-vhd-v1'
GIB = 1024 ** 3
ACTIONS = ('prepare', 'attach', 'detach', 'discard')


class Refusal(ValueError):
    """An unsafe, unknown, or incomplete scratch configuration."""


def require(condition, message):
    if not condition:
        raise Refusal(message)


def validate_path(value):
    require(isinstance(value, str) and value and
            not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value),
            'VHD path contains empty input or control characters')
    windows = PureWindowsPath(value)
    # Device namespaces, UNC shares, ADS, ambiguous Win32 aliases and traversal
    # are intentionally unsupported, including on POSIX fixture hosts.
    require(not value.startswith(('\\\\', '//')) and
            not any(c in value for c in '*?"<>|[]'), 'Unsupported VHD path namespace')
    parts = re.split(r'[\\/]', value)
    require(all(p not in ('.', '..') and not p.endswith((' ', '.')) for p in parts if p),
            'VHD path traversal or ambiguous component refused')
    if windows.drive:
        require(bool(re.fullmatch(r'[A-Za-z]:', windows.drive)) and windows.is_absolute(),
                'VHD path must be absolute')
        require(':' not in value[2:], 'Alternate data stream refused')
        for part in windows.parts[1:]:
            require(not re.fullmatch(r'(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?',
                                     part, re.I), 'Reserved Windows path refused')
    else:
        require(Path(value).is_absolute() and '\\' not in value and ':' not in value,
                'VHD path must be absolute')
    name = parts[-1].lower()
    require(name.endswith('.vhdx'), 'Scratch path must end in .vhdx')
    require(name != 'ext4.vhdx', 'Root distro ext4.vhdx is never a scratch disk')
    return str(windows) if windows.drive else str(Path(value))


def configuration(vhd_path, distro, max_size_gb):
    path = validate_path(vhd_path)
    require(isinstance(distro, str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', distro)),
            'An explicit, simple WSL distro name is required')
    require(type(max_size_gb) is int and 1 <= max_size_gb <= 512,
            'max-size-gb must be an integer from 1 through 512')
    return {'vhd_path': path, 'distro': distro, 'max_size_gb': max_size_gb}


def command(argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=120, check=True)
    return result.stdout.decode('utf-8-sig').strip()


def inspect_file(path):
    """Reject links/reparse points in every ancestor; do not follow aliases."""
    path = Path(path)
    for item in reversed((path,) + tuple(path.parents)):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode) and
                not getattr(info, 'st_file_attributes', 0) & 0x400,
                'Symlink/reparse point refused: ' + str(item))
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            'Expected a regular, single-link file: ' + str(path))
    allocated = getattr(info, 'st_blocks', None)
    allocated = allocated * 512 if allocated is not None else None
    if os.name == 'nt':
        high = ctypes.c_ulong()
        api = ctypes.WinDLL('kernel32', use_last_error=True).GetCompressedFileSizeW
        api.argtypes = (ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong))
        api.restype = ctypes.c_ulong
        ctypes.set_last_error(0)
        low = api(str(path), ctypes.byref(high))
        if low != 0xffffffff or ctypes.get_last_error() == 0:
            allocated = (high.value << 32) | low
    return {'device': info.st_dev, 'inode': info.st_ino,
            'file_bytes': info.st_size, 'allocated_bytes': allocated}


def read_json(path):
    with open(path, encoding='utf-8') as stream:
        return json.load(stream)


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def powershell(run, body):
    return run(['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive',
                '-Command', "$ErrorActionPreference='Stop'; " + body])


def inspect_vhd(path, run=command):
    # Get-VHD is read-only and does not start the distro or attach a disk.
    body = ('$v=Get-VHD -Path ' + ps_quote(path) + '; '
            '[pscustomobject]@{disk_id=[string]$v.DiskIdentifier; '
            'capacity_bytes=$v.Size; attached=[bool]$v.Attached; '
            'vhd_type=[string]$v.VhdType; parent=[string]$v.ParentPath} | ConvertTo-Json -Compress')
    return json.loads(powershell(run, body))


def sidecars(config):
    path = config['vhd_path']
    return {key: path + suffix for key, suffix in
            (('marker', '.mars-scratch.json'), ('lock', '.cargo-supervise.lock'),
             ('references', '.mount-reference'), ('operation_lock', '.operation.lock'))}


def inspect_status(config, run=command, inspect=inspect_file, read=read_json,
                   vhd_probe=inspect_vhd):
    """Read files and Get-VHD only; unknown observations remain explicitly unknown."""
    result = dict(config, schema=SCHEMA, cap_bytes=config['max_size_gb'] * GIB,
                  file=None, marker=None, marker_error=None, vhd=None,
                  mount_status='unknown', probe_error=None)
    paths = sidecars(config)
    result['file'] = inspect(config['vhd_path'])
    for key in ('lock', 'references', 'operation_lock'):
        # Any existing sentinel is active; no PID guessing or stale-lock removal.
        try:
            result[key] = inspect(paths[key]) is not None
        except (OSError, ValueError):
            result[key] = True
    try:
        if inspect(paths['marker']) is not None:
            result['marker'] = read(paths['marker'])
    except (OSError, ValueError) as error:
        result['marker_error'] = str(error)
    if result['file'] is not None:
        try:
            result['vhd'] = vhd_probe(config['vhd_path'], run=run)
            attached = result['vhd'].get('attached')
            result['mount_status'] = ('attached_guest_mount_unknown' if attached is True
                                      else 'detached' if attached is False else 'unknown')
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            result['probe_error'] = str(error)
    else:
        result['mount_status'] = 'absent'
    result['identity_valid'] = False
    try:
        verify_identity(config, result)
        result['identity_valid'] = True
    except Refusal:
        pass
    return result


def verify_identity(config, status):
    marker, info, vhd = status['marker'], status['file'], status['vhd']
    require(isinstance(marker, dict) and marker.get('schema') == SCHEMA,
            'Unrecognized scratch identity marker')
    require(all(marker.get(key) == value for key, value in config.items()),
            'Scratch marker path, distro or capacity mismatch')
    require(marker.get('phase') == 'ready', 'Incomplete prepare; manual inspection required')
    require(info is not None and info['inode'] and
            marker.get('file_identity') == [info['device'], info['inode']],
            'Exact-disk file identity mismatch')
    require(isinstance(vhd, dict) and vhd.get('disk_id') and
            marker.get('disk_id') == vhd['disk_id'], 'Exact VHD disk identity mismatch')
    require(vhd.get('vhd_type') == 'Dynamic' and not vhd.get('parent') and
            vhd.get('capacity_bytes') == config['max_size_gb'] * GIB,
            'VHD type or capacity mismatch')
    require(info['file_bytes'] <= status['cap_bytes'] and
            (info['allocated_bytes'] is None or info['allocated_bytes'] <= status['cap_bytes']),
            'Scratch file exceeds configured capacity cap')
    for key in ('partition_id', 'filesystem_id'):
        try:
            uuid.UUID(marker[key])
        except (KeyError, ValueError, TypeError, AttributeError):
            raise Refusal('Invalid scratch ' + key)
    return marker


def ensure_idle(status):
    require(not status['lock'], 'Active Cargo/supervise job lock; stop jobs before continuing')
    require(not status['references'], 'Active mount reference; release users before continuing')


def execution_plan(config, action):
    steps = {
        'prepare': ['Require absent VHD and marker, no job lock or mount reference',
                    'Create a capped dynamic VHDX; initialize a dedicated GPT Linux partition',
                    'Bind marker to exact file, VHD and partition identities',
                    'Attach bare; locate only that PARTUUID; format only the new partition as ext4',
                    'Record ext4 UUID; detach exact VHD; publish ready marker'],
        'attach': ['Verify ready marker, exact VHD/file identity and capacity; require detached',
                   'Attach bare; verify recorded PARTUUID and ext4 UUID',
                   'Mount only the verified Cargo scratch partition'],
        'detach': ['Verify exact scratch identity; refuse job locks and mount references',
                   'Require verified mount identity and no fuser users; unmount it',
                   'Detach exact VHD path; verify detached'],
        'discard': ['Verify exact scratch identity; refuse job locks and mount references',
                    'Require already detached (run detach first); never delete an attached VHD',
                    'Delete only the verified VHD and its scratch marker'],
    }
    require(action in ACTIONS, 'Unknown scratch action')
    return dict(config, schema=SCHEMA, action=action, dry_run=True,
                requires_apply=True, steps=steps[action])


def guest(config, run, argv):
    return run(['wsl.exe', '--distribution', config['distro'], '--user', 'root', '--exec'] + argv)


def partition(config, marker, run):
    tree = json.loads(guest(config, run, ['lsblk', '--json', '--bytes', '--output',
                                         'PATH,TYPE,PARTUUID,FSTYPE,UUID,MOUNTPOINTS']))
    found = []
    def visit(nodes, disk):
        for node in nodes:
            if str(node.get('partuuid', '')).lower() == marker['partition_id'].lower():
                found.append((node, disk))
            visit(node.get('children', []), disk)
    for disk in tree['blockdevices']:
        visit([disk], disk)
    require(len(found) == 1, 'Exact scratch partition identity unavailable or ambiguous')
    node, disk = found[0]
    def dedicated(candidate):
        if candidate is not node:
            require(not candidate.get('fstype') and not any(candidate.get('mountpoints') or []),
                    'Unexpected filesystem or active mount reference on scratch disk')
        for child in candidate.get('children', []):
            dedicated(child)
    dedicated(disk)
    require(node.get('type') == 'part' and
            bool(re.fullmatch(r'/dev/[A-Za-z0-9/_-]+', node.get('path', ''))),
            'Unsafe scratch partition device')
    return node


def mount_path(marker):
    return '/mnt/wsl/mars-cargo-' + str(uuid.UUID(marker['partition_id']))


def save_marker(path, marker, exclusive=False):
    with open(path, 'x' if exclusive else 'w', encoding='utf-8') as stream:
        json.dump(marker, stream, sort_keys=True)
        stream.write('\n')


def apply_action(config, action, apply=False, run=command, inspect=inspect_file,
                 read=read_json, vhd_probe=inspect_vhd, windows=None):
    require(apply, 'Mutation refused: explicit --apply is required')
    require(action in ACTIONS, 'Only explicit scratch actions accept --apply')
    require(os.name == 'nt' if windows is None else windows,
            'Apply requires Windows and an existing authorized administrator context; no elevation')
    # Validate all inputs even when this API is called without the CLI parser.
    require(config == configuration(**config), 'Noncanonical scratch configuration')
    operation = sidecars(config)['operation_lock']
    require(inspect(operation) is None, 'Another scratch operation is active; inspect its lease')
    try:
        stream = open(operation, 'x', encoding='utf-8')
    except FileExistsError:
        raise Refusal('Another scratch operation is active; inspect its lease')
    try:
        with stream:
            stream.write(SCHEMA + '\n')
        lease = inspect(operation)
        return _apply_action(config, action, run, inspect, read, vhd_probe)
    finally:
        # Never remove a replacement lease belonging to another caller.
        current = inspect(operation)
        if current and 'lease' in locals() and current['inode'] == lease['inode'] and \
                current['device'] == lease['device']:
            Path(operation).unlink()


def _apply_action(config, action, run, inspect, read, vhd_probe):
    status = inspect_status(config, run, inspect, read, vhd_probe)
    ensure_idle(status)
    paths = sidecars(config)
    if action == 'prepare':
        require(status['file'] is None and status['marker'] is None and
                inspect(paths['marker']) is None,
                'Prepare refuses any existing VHD or marker; never re-creates a disk')
        marker = dict(config, schema=SCHEMA, phase='preparing')
        # Exclusive marker reserves the name. Failures deliberately retain this
        # incomplete receipt and any disk for manual inspection, never cleanup.
        save_marker(paths['marker'], marker, exclusive=True)
        path = ps_quote(config['vhd_path'])
        body = ('$p=' + path + '; New-VHD -Path $p -Dynamic -SizeBytes ' +
                str(config['max_size_gb'] * GIB) + ' | Out-Null; '
                'try { $d=Mount-VHD -Path $p -NoDriveLetter -Passthru | Get-Disk; '
                '$d | Initialize-Disk -PartitionStyle GPT -PassThru | Out-Null; '
                "$part=$d | New-Partition -UseMaximumSize -GptType '{0FC63DAF-8483-4772-8E79-3D69D8477DE4}'; "
                '[pscustomobject]@{partition_id=[string]$part.Guid} | ConvertTo-Json -Compress '
                '} finally { Dismount-VHD -Path $p }')
        created = json.loads(powershell(run, body))
        marker['partition_id'] = str(uuid.UUID(created['partition_id'].strip('{}')))
        info, vhd = inspect(config['vhd_path']), vhd_probe(config['vhd_path'], run=run)
        require(info is not None and info['inode'] and vhd.get('attached') is False and
                vhd.get('disk_id') and vhd.get('vhd_type') == 'Dynamic' and not vhd.get('parent') and
                vhd.get('capacity_bytes') == config['max_size_gb'] * GIB,
                'New VHD identity or capacity could not be verified')
        marker.update(file_identity=[info['device'], info['inode']], disk_id=vhd['disk_id'])
        save_marker(paths['marker'], marker)
        run(['wsl.exe', '--mount', '--vhd', config['vhd_path'], '--bare'])
        node = partition(config, marker, run)
        require(not node.get('fstype') and not any(node.get('mountpoints') or []),
                'New partition is not blank and unmounted; formatting refused')
        guest(config, run, ['mkfs.ext4', '-q', '-L', 'mars-cargo', node['path']])
        node = partition(config, marker, run)
        require(node.get('fstype') == 'ext4', 'Prepared scratch is not ext4')
        marker['filesystem_id'] = str(uuid.UUID(node['uuid']))
        run(['wsl.exe', '--unmount', config['vhd_path']])
        require(vhd_probe(config['vhd_path'], run=run).get('attached') is False,
                'Prepared VHD did not detach')
        marker['phase'] = 'ready'
        save_marker(paths['marker'], marker)
        return marker
    marker = verify_identity(config, status)
    attached = status['vhd'].get('attached')
    require(type(attached) is bool, 'VHD attachment state unknown')
    if action == 'discard':
        require(not attached, 'VHD is attached; detach first before discard')
        # Reinspect immediately before removal, including cooperative leases.
        current = inspect_status(config, run, inspect, read, vhd_probe)
        ensure_idle(current)
        verify_identity(config, current)
        require(current['vhd'].get('attached') is False, 'VHD attached during discard')
        Path(config['vhd_path']).unlink()
        Path(paths['marker']).unlink()
        return {'discarded': True}
    if action == 'attach':
        require(not attached, 'VHD already attached; inspect it before continuing')
        run(['wsl.exe', '--mount', '--vhd', config['vhd_path'], '--bare'])
    else:
        require(attached, 'VHD is already detached')
    node = partition(config, marker, run)
    require(node.get('fstype') == 'ext4' and node.get('uuid') == marker['filesystem_id'],
            'Scratch ext4 filesystem identity mismatch')
    destination = mount_path(marker)
    mounts = [value for value in (node.get('mountpoints') or []) if value]
    if action == 'attach':
        require(not mounts, 'Scratch partition already has a mount reference')
        guest(config, run, ['mkdir', '-p', destination])
        guest(config, run, ['mount', '-t', 'ext4', '-o', 'noatime', node['path'], destination])
        mounted = partition(config, marker, run)
        require(mounted.get('mountpoints') == [destination], 'Scratch mount not verified')
        return {'cargo_target_parent': destination}
    require(not mounts or mounts == [destination], 'Unexpected active scratch mount reference')
    if mounts:
        # fuser returns 1 with no users, 0 with users. Other failures are unsafe.
        guest(config, run, ['sh', '-c',
              'command -v fuser >/dev/null || exit 2; '
              'fuser -m "$1" >/dev/null 2>&1; rc=$?; [ "$rc" -eq 1 ]',
              'scratch-idle-check', destination])
        ensure_idle(inspect_status(config, run, inspect, read, vhd_probe))
        guest(config, run, ['umount', destination])
    ensure_idle(inspect_status(config, run, inspect, read, vhd_probe))
    run(['wsl.exe', '--unmount', config['vhd_path']])
    require(vhd_probe(config['vhd_path'], run=run).get('attached') is False,
            'VHD detach not verified')
    return {'detached': True}


def main(argv=None, run=command, inspect=inspect_file, read=read_json, vhd_probe=inspect_vhd):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('status', 'plan') + ACTIONS:
        child = commands.add_parser(name)
        child.add_argument('--vhd-path', required=True)
        child.add_argument('--distro', required=True)
        child.add_argument('--max-size-gb', required=True, type=int)
        child.add_argument('--json', action='store_true')
        if name == 'plan':
            child.add_argument('action', choices=ACTIONS)
        if name in ACTIONS:
            child.add_argument('--apply', action='store_true')
    args = parser.parse_args(argv)
    try:
        config = configuration(args.vhd_path, args.distro, args.max_size_gb)
        if args.command == 'status':
            result = inspect_status(config, run, inspect, read, vhd_probe)
        elif args.command == 'plan' or not args.apply:
            result = execution_plan(config, args.action if args.command == 'plan' else args.command)
        else:
            result = dict(schema=SCHEMA, action=args.command, dry_run=False,
                          result=apply_action(config, args.command, True, run, inspect, read, vhd_probe))
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            for key, value in result.items():
                print('{}: {}'.format(key, json.dumps(value, sort_keys=True)))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        if args.json:
            print(json.dumps({'schema': SCHEMA, 'refused': str(error)}))
        else:
            print('Refused: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
