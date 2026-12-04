"""Read-only, embedded Windows/WSL path translation with injectable host access.

Only the fixed /usr/bin/wslpath executable is invoked, without a shell or PATH
search. Linux-side links are resolved before checking the reverse drive mapping.
"""
import json
import os
import posixpath
import re
import stat
import sys
import time

MAX_REQUEST = 8192
MAX_OUTPUT = 65536
MAX_LINKS = 40
COMMAND_TIMEOUT = 10.0
PROBE_BUDGET = 12.0
WSLPATH = "/usr/bin/wslpath"


class Refusal(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


class Host(object):
    """Read-only Linux operations, replaced entirely by an in-memory test host."""

    def __init__(self):
        self.started = time.monotonic()

    def platform(self):
        return sys.platform

    def uid(self):
        return os.getuid()

    def euid(self):
        return os.geteuid()

    def groups(self):
        return set(os.getgroups()) | {os.getgid()}

    def account(self, uid):
        import pwd
        entry = pwd.getpwuid(uid)
        return entry.pw_name, entry.pw_dir

    def lstat(self, path):
        return os.lstat(path)

    def readlink(self, path):
        return os.readlink(path)

    def realpath(self, path):
        return os.path.realpath(path, strict=True)

    def accessible(self, path, mode):
        return os.access(path, mode)

    def remaining(self):
        return PROBE_BUDGET - (time.monotonic() - self.started)

    def run(self, argv, env, timeout):
        """Bounded, shell-free execution with null stdin. Returns (exit, text)."""
        import selectors
        import signal
        import subprocess
        timeout = min(timeout, self.remaining())
        if timeout <= 0:
            return None
        try:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env=env, cwd="/",
                                     close_fds=True, start_new_session=True)
        except OSError:
            return None
        deadline = time.monotonic() + timeout
        output, complete, code = bytearray(), False, None
        selector = selectors.DefaultSelector()
        try:
            selector.register(child.stdout, selectors.EVENT_READ)
            while len(output) <= MAX_OUTPUT:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                if not selector.select(left):
                    continue
                block = os.read(child.stdout.fileno(), 65536)
                if not block:
                    complete = True
                    break
                output += block
            if complete:
                try:
                    code = child.wait(max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    code = None
        finally:
            selector.close()
            # The child leads its own session; no descendant may outlive the probe.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass
            child.wait()
            child.stdout.close()
        if code is None or len(output) > MAX_OUTPUT:
            return None
        try:
            return code, output.decode("utf-8")
        except UnicodeDecodeError:
            return None


def clean_text(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096
            and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value))


def linux_path(value):
    # Preserve the readiness probe's Linux path semantics, except network roots.
    return clean_text(value) and value.startswith("/") and not value.startswith("//")


def windows_path(value):
    if not clean_text(value):
        raise Refusal("invalid_path")
    if value.startswith(("\\\\", "//")) or "://" in value:
        raise Refusal("unsupported_network_path")
    if not re.match(r"^[A-Za-z]:\\", value):
        raise Refusal("invalid_path")
    if any(part in (".", "..") for part in re.split(r"[\\/]", value[3:])):
        raise Refusal("invalid_path")
    parts = [part for part in re.split(r"[\\/]", value[3:]) if part]
    return value[:2] + "\\" + "\\".join(parts)


def scrubbed_env(home, uid):
    runtime = "/run/user/%d" % uid
    return {"HOME": home, "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8",
            "NO_COLOR": "1", "TERM": "dumb", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}


def executable_by(host, path, info, uid):
    if info.st_uid == uid:
        bit = stat.S_IXUSR
    elif info.st_gid in host.groups():
        bit = stat.S_IXGRP
    else:
        bit = stat.S_IXOTH
    return bool(info.st_mode & bit) and host.accessible(path, os.X_OK)


def trusted_directories(host, physical, uid):
    """Require every ancestor directory up to the physical file to be owner-controlled."""
    directory = posixpath.dirname(physical)
    parts = [p for p in directory.split("/") if p]
    for index in range(len(parts) + 1):
        ancestor = "/" + "/".join(parts[:index])
        info = host.lstat(ancestor)
        if (info is None or not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in (0, uid)
                or (info.st_mode & 0o022
                    and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))
                or not executable_by(host, ancestor, info, uid)):
            return False
    return True


def resolve_trusted_tool(host, path, uid):
    """Resolve symlinks (such as WSL's /usr/bin/wslpath -> /init) without trusting writable paths."""
    if not linux_path(path):
        return None
    pending = [part for part in path.split("/") if part]
    current, hops = "/", 0
    while pending:
        part = pending.pop(0)
        if part == ".":
            continue
        if part == "..":
            current = posixpath.dirname(current) or "/"
            continue
        dir_info = host.lstat(current)
        if (dir_info is None or not stat.S_ISDIR(dir_info.st_mode)
                or dir_info.st_uid not in (0, uid)
                or (dir_info.st_mode & 0o022
                    and not (dir_info.st_uid == 0 and dir_info.st_mode & stat.S_ISVTX))
                or not executable_by(host, current, dir_info, uid)):
            return None
        candidate = posixpath.join(current, part)
        info = host.lstat(candidate)
        if info is None:
            return None
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in (0, uid):
                return None
            hops += 1
            if hops > MAX_LINKS:
                return None
            target = host.readlink(candidate)
            if not isinstance(target, str) or not target or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in target):
                return None
            if target.startswith("/"):
                current = "/"
            pending = [item for item in target.split("/") if item] + pending
            continue
        current = candidate
    return current if linux_path(current) else None


def trusted_wslpath(host, uid):
    try:
        physical = resolve_trusted_tool(host, WSLPATH, uid)
        if physical is None:
            return False
        info = host.lstat(physical)
        return (info is not None and stat.S_ISREG(info.st_mode) and info.st_uid in (0, uid)
                and not info.st_mode & 0o6022 and executable_by(host, physical, info, uid)
                and trusted_directories(host, physical, uid)
                and host.accessible(WSLPATH, os.X_OK))
    except (OSError, AttributeError):
        return False


def translated(host, argv, env):
    try:
        result = host.run(argv, env, COMMAND_TIMEOUT)
    except OSError:
        return None
    if (result is None or result[0] != 0 or not isinstance(result[1], str)
            or len(result[1].encode("utf-8")) > MAX_OUTPUT):
        return None
    return result[1].removesuffix("\n")


def probe(host, request):
    if host.platform() != "linux":
        raise Refusal("operator_required")
    uid = host.uid()
    if uid == 0 or uid != host.euid():
        raise Refusal("operator_required")
    if (not isinstance(request, dict) or set(request) != {"path", "kind"}
            or request["kind"] not in ("windows", "linux")):
        raise Refusal("invalid_path")
    path, kind = request["path"], request["kind"]
    if kind == "windows":
        normalized = windows_path(path)
    elif not linux_path(path):
        raise Refusal("invalid_path")
    if not trusted_wslpath(host, uid):
        raise Refusal("wslpath_unavailable")
    _, home = host.account(uid)
    env = scrubbed_env(home, uid)
    if kind == "linux":
        optional = translated(host, [WSLPATH, "-w", path], env)
        try:
            optional = windows_path(optional)
        except Refusal:
            optional = None
        return {"linux_path": path, "windows_path": optional,
                "drive_letter": optional[0].upper() if optional else None,
                "canonical_changed": False}
    linux = translated(host, [WSLPATH, "-a", "-u", path], env)
    if not linux_path(linux):
        raise Refusal("path_inaccessible")
    try:
        if host.lstat(linux) is None:
            raise Refusal("path_inaccessible")
        canonical_linux = host.realpath(linux)
        if not linux_path(canonical_linux):
            raise Refusal("path_inaccessible")
        info = host.lstat(canonical_linux)
        if info is None or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise Refusal("path_inaccessible")
        access = os.R_OK | (os.X_OK if stat.S_ISDIR(info.st_mode) else 0)
        if not host.accessible(canonical_linux, access):
            raise Refusal("path_inaccessible")
    except OSError:
        raise Refusal("path_inaccessible")
    canonical_windows = windows_path(translated(host, [WSLPATH, "-w", canonical_linux], env))
    if canonical_windows[0].upper() != normalized[0].upper():
        raise Refusal("cross_drive_junction")
    # Separators and trailing separators are normalized; drive spelling remains
    # case-sensitive so a change from i: to I: is visible, as are link targets.
    return {"linux_path": canonical_linux, "windows_path": canonical_windows,
            "drive_letter": canonical_windows[0].upper(),
            "canonical_changed": normalized != canonical_windows}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def main(host=None, stdout=None, stdin=None):
    stdout = stdout or sys.stdout
    stdin = stdin if stdin is not None else sys.stdin.buffer
    try:
        raw = stdin.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            raise Refusal("invalid_path")
        request = json.loads(raw.strip(), object_pairs_hook=unique_object)
        envelope, code = {"version": 1, "ok": True, "result": probe(host or Host(), request)}, 0
    except Refusal as error:
        envelope, code = {"version": 1, "ok": False, "error": {"code": error.code}}, 1
    except (OSError, KeyError, ValueError, TypeError, AttributeError, ImportError, RecursionError):
        envelope, code = {"version": 1, "ok": False, "error": {"code": "path_translation_failed"}}, 1
    stdout.write(json.dumps(envelope, separators=(",", ":"), sort_keys=True) + "\n")
    stdout.flush()
    return code


if __name__ == "__main__":
    sys.exit(main())

