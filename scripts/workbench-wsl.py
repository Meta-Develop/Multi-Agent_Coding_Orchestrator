"""Fixed native WSL dispatch source, embedded by session_prepared.rs.

No renderer arguments, shell startup, PATH edits, project discovery or setup.
Legacy PATH wrappers keep precedence; a broken/unsafe wrapper never falls back.
"""
import errno
import json
import os
from pathlib import Path
import pwd
import stat
import sys

ADMIN_UID = 0
RELATIVE_ROOT = ".local/share/maco/workbench"


class Refusal(Exception):
    def __init__(self, code):
        self.code = code


def directory(path, private=False):
    if not path.is_absolute() or ".." in path.parts:
        raise Refusal("unsafe_path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            info = os.fstat(fd)
            if info.st_uid not in (ADMIN_UID, os.getuid()) or (
                    info.st_mode & 0o022 and not (info.st_uid == ADMIN_UID and info.st_mode & stat.S_ISVTX)):
                raise Refusal("unsafe_path")
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        info = os.fstat(fd)
        if info.st_uid not in (ADMIN_UID, os.getuid()) or info.st_mode & 0o022:
            raise Refusal("unsafe_path")
        if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise Refusal("unsafe_state")
        return fd
    except BaseException:
        os.close(fd)
        raise


def regular(path, private=False):
    parent = directory(path.parent, private=private)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid in (ADMIN_UID, os.getuid()) and not info.st_mode & 0o022):
        os.close(fd)
        raise Refusal("unsafe_file")
    if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size > 1024 * 1024):
        os.close(fd)
        raise Refusal("unsafe_file")
    return fd


def dispatch():
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise Refusal("operator_required")
    # WSL's installed environment is native custody, never a webview field. Only
    # an existing executable is considered. Validate it before preserving legacy
    # execution; errors from that wrapper remain its own errors.
    legacy = legacy_entry()
    if legacy is not None:
        fd = regular(Path(legacy))
        os.close(fd)
        os.execve(legacy, [legacy], os.environ.copy())
        return
    user_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    entry = user_home / RELATIVE_ROOT / "entry.pyz"
    fd = regular(entry, private=True)
    # Execute the verified open file, so a path replacement between verification
    # and exec cannot substitute another entry. Python can read a zipapp via fd.
    os.set_inheritable(fd, True)
    runtime = "/run/user/%d" % os.getuid()
    env = {"HOME": str(user_home), "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
           "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}
    os.execve("/usr/bin/python3", ["/usr/bin/python3", "-I", "/proc/self/fd/%d" % fd], env)


def legacy_entry():
    for folder in os.get_exec_path():
        candidate = Path(folder) / "maco-workbench-session"
        if os.path.lexists(candidate):
            if not os.access(candidate, os.X_OK):
                raise Refusal("permission_denied")
            return str(candidate)
    return None


def setup(stdin=None, stdout=None):
    """Only the native host supplies this envelope, never renderer source/flags."""
    import types
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    if sys.platform != "linux" or os.getuid() == 0 or os.getuid() != os.geteuid():
        raise Refusal("operator_required")
    if legacy_entry() is not None:
        raise Refusal("legacy_route_active")
    raw = stdin.read(1024 * 1024 + 1)
    if len(raw.encode()) > 1024 * 1024:
        raise Refusal("invalid_setup")
    envelope = json.loads(raw)
    source = envelope["sources"]
    if set(source) != {"workbench-prepare.py", "workbench-session.py", "workbench-package.py", "workbench-SOURCE.json"}:
        raise Refusal("invalid_setup")
    def load(name, text):
        module = types.ModuleType(name)
        sys.modules[name] = module
        exec(compile(text, "<embedded first-party " + name + ">", "exec"), module.__dict__)
        return module
    package = load("workbench_package", source["workbench-package.py"])
    bundle, provenance = package.bundle(source)
    load("workbench_session", source["workbench-session.py"])
    prepare = load("workbench_prepare", source["workbench-prepare.py"])
    return prepare.gui_main(envelope["request"], bundle, provenance, stdout)


def main():
    try:
        if sys.argv[1:] == ["prepare"]:
            return setup()
        dispatch()
        return 0
    except Refusal as error:
        code = error.code
    except OSError as error:
        code = {errno.ENOENT: "prepared_route_unavailable", errno.EACCES: "permission_denied",
                errno.EPERM: "permission_denied", errno.ELOOP: "symlink_refused",
                errno.ENOTDIR: "unsafe_path"}.get(error.errno, "route_unavailable")
    except (KeyError, ValueError, TypeError, AttributeError):
        code = "route_unavailable"
    refusal = code if sys.argv[1:] == ["prepare"] else (
        "prepared_route_unavailable" if code == "prepared_route_unavailable" else "prepared_route_unsafe")
    print(json.dumps({"version": 1, "ok": False, "error": {"code": refusal, "cause": code,
        "message": "The trusted legacy wrapper or prepared user entry is unavailable. Verify this Linux user's preparation and prerequisites."},
        "capabilities": {}},
        separators=(",", ":")))
    return 1


if __name__ == "__main__":
    sys.exit(main())
