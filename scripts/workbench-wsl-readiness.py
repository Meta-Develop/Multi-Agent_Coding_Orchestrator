"""Read-only WSL readiness probe, embedded by session_prepared.rs.

Runs under isolated Python with injected Host access for tests. No writes,
network or PATH search; only trusted fixed tools and installed MACO candidates
with read-only identity/help/doctor arguments. Prints one JSON envelope.
"""
import configparser
import errno
import json
import os
import posixpath
import re
import stat
import sys
import time

ADMIN_UID = 0
COMMAND_TIMEOUT = 10.0
# The native caller allows 25 seconds including distribution start-up.
PROBE_BUDGET = 18.0
MAX_OUTPUT = 256 * 1024
MAX_REQUEST = 8192
MAX_FILE = 1024 * 1024
MAX_LINKS = 40
MAX_STORE_CANDIDATES = 32
NIX_STORE = "/nix/store"
STORE_NAME = re.compile(r"^[0-9a-z]{32}-(?:mars|maco)-([A-Za-z0-9._+-]+)$")
REVISION = re.compile(r"^[0-9a-f]{40}$")
SUBCOMMAND = re.compile(r"^  ([a-z][a-z-]+)\s", re.M)
TOOLS = (
    ("python3", "/usr/bin/python3"),
    ("git", "/usr/bin/git"),
    ("bwrap", "/usr/bin/bwrap"),
    ("systemctl", "/usr/bin/systemctl"),
    ("systemd_run", "/usr/bin/systemd-run"),
    ("loginctl", "/usr/bin/loginctl"),
)
TMPFS_TYPES = ("tmpfs", "ramfs")


class Refusal(Exception):
    def __init__(self, code):
        Exception.__init__(self, code)
        self.code = code


class Host(object):
    """Real Linux host. Every method is read-only."""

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

    def accessible(self, path, mode):
        return os.access(path, mode)

    def account(self, uid):
        import pwd
        entry = pwd.getpwuid(uid)
        return entry.pw_name, entry.pw_dir

    def lstat(self, path):
        try:
            return os.lstat(path)
        except OSError:
            return None

    def readlink(self, path):
        return os.readlink(path)

    def xattrs(self, path):
        if not hasattr(os, "listxattr"):
            return []
        try:
            return list(os.listxattr(path, follow_symlinks=False))
        except OSError as error:
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
                return []
            raise

    def listdir(self, path):
        try:
            return os.listdir(path)
        except OSError:
            return []

    def read(self, path, limit=MAX_FILE):
        """Read a regular file without following a final symlink."""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path, flags)
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            chunks, total = [], 0
            while total <= limit:
                block = os.read(fd, 65536)
                if not block:
                    break
                chunks.append(block)
                total += len(block)
            if total > limit:
                return None
            return b"".join(chunks)
        finally:
            os.close(fd)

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

    def mounts(self):
        """(mount point, filesystem type) pairs from /proc/self/mountinfo."""
        raw = self.read("/proc/self/mountinfo", limit=4 * MAX_FILE)
        return parse_mountinfo(raw.decode("utf-8", "replace")) if raw else []


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def parse_mountinfo(text):
    mounts = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        fields, tail = left.split(" "), right.split(" ")
        if sep and len(fields) >= 5 and tail and tail[0]:
            mounts.append((unescape_mount(fields[4]), tail[0]))
    return mounts


def filesystem_type(mounts, path):
    best, kind = -1, None
    for point, fstype in mounts:
        prefix = point.rstrip("/") + "/"
        if (path == point or path.startswith(prefix) or point == "/") and len(point) > best:
            best, kind = len(point), fstype
    return kind


def clean_path(path):
    return (isinstance(path, str) and path.startswith("/") and len(path) <= 4096
            and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in path))


def resolve(host, path):
    """Resolve every symlink component without trusting PATH or the CWD.

    Returns the physical absolute path, or None for a dangling, relative,
    looping or overlong chain. Nothing is opened for writing or created.
    """
    if not clean_path(path):
        return None
    pending = [p for p in path.split("/") if p]
    current, hops = "/", 0
    while pending:
        part = pending.pop(0)
        if part == ".":
            continue
        if part == "..":
            current = posixpath.dirname(current) or "/"
            continue
        candidate = posixpath.join(current, part)
        info = host.lstat(candidate)
        if info is None:
            return None
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > MAX_LINKS:
                return None
            try:
                target = host.readlink(candidate)
            except OSError:
                return None
            if not target or any(ord(c) < 32 for c in target):
                return None
            if target.startswith("/"):
                current = "/"
            pending = [p for p in target.split("/") if p] + pending
            continue
        current = candidate
    return current if clean_path(current) else None


def executable_by(host, path, info, uid):
    """Require the operator's mode bit and the kernel's execute/search check."""
    if info.st_uid == uid:
        bit = stat.S_IXUSR
    elif info.st_gid in host.groups():
        bit = stat.S_IXGRP
    else:
        bit = stat.S_IXOTH
    return bool(info.st_mode & bit) and host.accessible(path, os.X_OK)


def trusted_directories(host, physical, uid):
    """Every ancestor is owner-controlled; root-owned sticky dirs such as /nix/store pass."""
    directory = posixpath.dirname(physical)
    parts = [p for p in directory.split("/") if p]
    for index in range(len(parts) + 1):
        ancestor = "/" + "/".join(parts[:index])
        info = host.lstat(ancestor)
        if (info is None or not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in (ADMIN_UID, uid)
                or (info.st_mode & 0o022
                    and not (info.st_uid == ADMIN_UID and info.st_mode & stat.S_ISVTX))
                or not executable_by(host, ancestor, info, uid)):
            return False
    return True


def trusted_executable(host, physical, uid, owners=None):
    """Owner-controlled regular executable without privilege bits or capabilities."""
    if physical is None:
        return False
    info = host.lstat(physical)
    owners = (ADMIN_UID, uid) if owners is None else owners
    return (info is not None and stat.S_ISREG(info.st_mode)
            and info.st_uid in owners and not info.st_mode & 0o6022
            and "security.capability" not in host.xattrs(physical)
            and executable_by(host, physical, info, uid)
            and trusted_directories(host, physical, uid))


def scrubbed_env(home, uid):
    runtime = "/run/user/%d" % uid
    return {"HOME": home, "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8",
            "NO_COLOR": "1", "TERM": "dumb", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}


def text_of(host, argv, env, timeout=COMMAND_TIMEOUT):
    result = host.run(argv, env, timeout)
    if result is None or result[0] != 0:
        return None
    return result[1]


def printable(value, limit):
    value = value.strip()
    if not value or len(value) > limit or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        return None
    return value


def inspect_maco(host, physical, env):
    """Execute only documented read-only identity/help arguments."""
    facts = {"version": None, "source_revision": None, "has_supervise": False,
             "has_machine_global": False, "has_steer": False, "has_merge_preview": False}
    version_text = text_of(host, [physical, "--version"], env)
    if version_text is not None:
        lines = version_text.splitlines()
        facts["version"] = printable(lines[0], 128) if lines else None
        for line in lines[1:]:
            key, _, value = line.partition("=")
            if key.strip() == "source_revision" and REVISION.match(value.strip()):
                facts["source_revision"] = value.strip()
    help_text = text_of(host, [physical, "--help"], env)
    if help_text is None:
        return facts
    commands = set(SUBCOMMAND.findall(help_text))
    facts["has_steer"] = "steer" in commands
    if "supervise" in commands:
        run_help = text_of(host, [physical, "supervise", "run", "--help"], env) or ""
        facts["has_supervise"] = "--run-id" in run_help
        facts["has_machine_global"] = ("machine-global" in commands
                                       and "--machine-global-config" in run_help
                                       and "--machine-global-runtime-root-id" in run_help)
    if "merge" in commands:
        apply_help = text_of(host, [physical, "merge", "apply", "--help"], env) or ""
        facts["has_merge_preview"] = "--reviewed-watermark" in apply_help
    return facts


def version_key(text):
    # A leading or space-separated dotted number only; hex digests are not versions.
    match = re.search(r"(?:^|\s)(\d+(?:\.\d+)*)(?=$|[\s+-])", text or "")
    return tuple(int(n) for n in match.group(1).split(".")) if match else ()


def store_candidates(host):
    names = []
    for name in host.listdir(NIX_STORE):
        if not STORE_NAME.match(name) or name.endswith('.drv'):
            continue
        info = host.lstat(posixpath.join(NIX_STORE, name))
        if info is None or stat.S_ISDIR(info.st_mode):
            names.append(name)
    names.sort(key=lambda n: (version_key(STORE_NAME.match(n).group(1)), n), reverse=True)
    paths = []
    for name in names:
        mars = posixpath.join(NIX_STORE, name, "bin", "mars")
        maco = posixpath.join(NIX_STORE, name, "bin", "maco")
        mars_exists = host.lstat(mars) is not None
        if mars_exists:
            paths.append(mars)
        if host.lstat(maco) is not None or not mars_exists:
            paths.append(maco)
        if len(paths) >= MAX_STORE_CANDIDATES:
            break
    return paths[:MAX_STORE_CANDIDATES]


def candidate_paths(host, home):
    fixed = [posixpath.join(home, ".local/bin/mars"), posixpath.join(home, ".nix-profile/bin/mars"),
             "/usr/local/bin/mars", "/usr/bin/mars", "/nix/var/nix/profiles/default/bin/mars",
             posixpath.join(home, ".local/bin/maco"), posixpath.join(home, ".nix-profile/bin/maco"),
             "/usr/local/bin/maco", "/usr/bin/maco", "/nix/var/nix/profiles/default/bin/maco"]
    seen, paths = set(), []
    for path in fixed + store_candidates(host):
        if path not in seen and clean_path(path):
            seen.add(path)
            paths.append(path)
    return paths


def maco_candidates(host, home, uid):
    env = scrubbed_env(home, uid)
    candidates, cache = [], {}
    for path in candidate_paths(host, home):
        info = host.lstat(path)
        if info is None:
            continue
        physical = resolve(host, path)
        # Setup pins a single-link regular file named mars or maco; report exactly that.
        trusted = (trusted_executable(host, physical, uid)
                   and posixpath.basename(physical) in ("mars", "maco")
                   and host.lstat(physical).st_nlink == 1)
        if trusted and physical not in cache:
            cache[physical] = inspect_maco(host, physical, env)
        facts = cache.get(physical) if trusted else None
        facts = facts or {"version": None, "source_revision": None, "has_supervise": False,
                          "has_machine_global": False, "has_steer": False,
                          "has_merge_preview": False}
        entry = {"path": path, "physical_path": physical,
                 "is_symlink": stat.S_ISLNK(info.st_mode), "trusted": trusted}
        entry.update(facts)
        entry["compatible"] = bool(trusted and facts["has_supervise"] and facts["has_machine_global"]
                                   and facts["has_steer"] and facts["has_merge_preview"])
        candidates.append(entry)
    return candidates


def recommend(candidates):
    best = None
    for index, item in enumerate(candidates):
        if not item["compatible"]:
            continue
        key = (version_key(item["version"]), -index)
        if best is None or key > best[0]:
            best = (key, item["physical_path"])
    return best[1] if best else None


def wsl_conf_systemd(host):
    raw = host.read("/etc/wsl.conf", limit=64 * 1024)
    if raw is None:
        return False
    parser = configparser.ConfigParser(interpolation=None, strict=False,
                                       inline_comment_prefixes=("#", ";"))
    try:
        parser.read_string(raw.decode("utf-8", "replace"))
        value = parser.get("boot", "systemd", fallback="")
    except (configparser.Error, ValueError):
        return False
    return value.strip().strip("\"'").lower() == "true"


def runtime_dir_private(host, uid):
    info = host.lstat("/run/user/%d" % uid)
    return (info is not None and stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) == 0o700)


def tool_status(host, uid):
    tools = {}
    for name, path in TOOLS:
        physical = resolve(host, path)
        tools[name] = trusted_executable(host, physical, uid, owners=(ADMIN_UID,))
    return tools


def private_file(host, path, uid):
    info = host.lstat(path)
    return (info is not None and stat.S_ISREG(info.st_mode) and info.st_uid == uid
            and not info.st_mode & 0o077)


def trusted_config_file(host, path, uid):
    info = host.lstat(path)
    return (info is not None and stat.S_ISREG(info.st_mode) and info.st_uid == uid
            and info.st_nlink == 1 and not info.st_mode & 0o022
            and bool(info.st_mode & stat.S_IRUSR) and trusted_directories(host, path, uid))


def tmpfs_state_root(host, home, uid):
    path = posixpath.join(home, ".config/maco/machine-global.json")
    if not trusted_config_file(host, path, uid):
        return False
    raw = host.read(path)
    try:
        value = json.loads(raw.decode("utf-8")) if raw is not None else None
    except (ValueError, RecursionError):
        return False
    root = value.get("state_root") if isinstance(value, dict) else None
    if not clean_path(root):
        return False
    if root.rstrip("/").startswith("/run/user/") or root.rstrip("/") == "/run/user":
        return True
    return filesystem_type(host.mounts(), root) in TMPFS_TYPES


def json_object(raw, limit):
    if isinstance(raw, bytes):
        if len(raw) > limit:
            raise ValueError("JSON input too large")
        raw = raw.decode("utf-8")
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > limit:
        raise ValueError("Invalid JSON input")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("JSON object required")
    return value


def inspect_doctor(host, physical, env, repo):
    """Observe the selected binary without preparing or qualifying execution."""
    unknown = {"storage": None, "doctor_checks": None}
    if physical is None:
        return unknown
    result = host.run([physical, "doctor", "--json", "--repo", repo], env, COMMAND_TIMEOUT)
    if result is None or result[0] not in (0, 1):
        return unknown
    try:
        report = json_object(result[1], MAX_OUTPUT)
        if not isinstance(report, dict) or report.get("schema_version") not in (1, 2):
            return unknown
        checks = report.get("checks")
        storage = report.get("storage") if report["schema_version"] == 2 else None
        if checks is not None and not isinstance(checks, list):
            return unknown
        if storage is not None and (not isinstance(storage, dict)
                or type(storage.get("has_failures")) is not bool
                or not isinstance(storage.get("checks"), list)
                or not isinstance(storage.get("observations"), dict)):
            return unknown
        return {"storage": storage, "doctor_checks": checks}
    except (ValueError, TypeError, RecursionError):
        return unknown


def probe(host, repo=None):
    if host.platform() != "linux" or host.uid() == ADMIN_UID or host.uid() != host.euid():
        raise Refusal("operator_required")
    uid = host.uid()
    user, home = host.account(uid)
    if not clean_path(home) or home == "/":
        raise Refusal("unsafe_home")
    tools = tool_status(host, uid)
    env = scrubbed_env(home, uid)
    if tools["systemd_run"]:
        text = text_of(host, ["/usr/bin/systemd-run", "--help"], env) or ""
        tools["systemd_run"] = "--expand-environment=" in text and "--scope" in text
    manager = False
    if tools["systemctl"]:
        text = text_of(host, ["/usr/bin/systemctl", "--user", "show", "--property=Version"], env)
        manager = bool(text and re.match(r"^Version=\S", text))
    linger = False
    if tools["loginctl"]:
        text = text_of(host, ["/usr/bin/loginctl", "show-user", str(uid), "--property=Linger",
                              "--value"], env)
        linger = (text or "").strip() == "yes"
    systemd = wsl_conf_systemd(host)
    runtime = runtime_dir_private(host, uid)
    candidates = maco_candidates(host, home, uid)
    recommended = recommend(candidates)
    storage_repo = repo if clean_path(repo) else home
    diagnostics = inspect_doctor(host, recommended, env, storage_repo)
    missing = [name for name, ok in (("wsl_conf_systemd", systemd),
                                     ("systemd_user_manager", manager),
                                     ("linger", linger),
                                     ("runtime_dir_private", runtime)) if not ok]
    missing += [name for name, ok in tools.items() if not ok]
    if recommended is None:
        missing.append("maco")
    result = {
        "ready": not missing,
        "user": user,
        "uid": uid,
        "wsl_conf_systemd": systemd,
        "systemd_user_manager": manager,
        "linger": linger,
        "runtime_dir_private": runtime,
        "tools": tools,
        "recommended_maco": recommended,
        "maco_candidates": candidates,
        "machine_global_tmpfs_warning": tmpfs_state_root(host, home, uid),
        "workbench_prepared": private_file(
            host, posixpath.join(home, ".local/share/maco/workbench/prepared.json"), uid),
        "missing": missing,
        "storage_repo": storage_repo,
        "live_execution": {"status": "unknown", "reason": "not tested by read-only readiness"},
    }
    result.update(diagnostics)
    return result


def main(host=None, stdout=None, repo=None, stdin=None):
    stdout = stdout or sys.stdout
    try:
        if stdin is not None:
            request = json_object(stdin.read(MAX_REQUEST + 1) or b"{}", MAX_REQUEST)
            repo = request.get("repo")
            if repo is not None and not clean_path(repo):
                raise ValueError("Invalid repository path")
        envelope, code = {"version": 1, "ok": True, "result": probe(host or Host(), repo)}, 0
    except Refusal as error:
        envelope, code = {"version": 1, "ok": False, "error": {"code": error.code}}, 1
    except (OSError, KeyError, ValueError, TypeError, AttributeError, ImportError, RecursionError):
        envelope, code = {"version": 1, "ok": False, "error": {"code": "probe_failed"}}, 1
    stdout.write(json.dumps(envelope, separators=(",", ":"), sort_keys=True) + "\n")
    stdout.flush()
    return code


if __name__ == "__main__":
    # Native transport supplies only a repository path, never executable flags.
    sys.exit(main(stdin=sys.stdin.buffer))
