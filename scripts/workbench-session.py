#!/usr/bin/env python3
"""Owner-only, one-request JSON adapter for persistent MACO user services.

No listener, shell, credential access, runtime selection, or publication API.
See docs/WORKBENCH_SESSIONS.md for the protocol and trust boundary.
"""
import argparse
import contextlib
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import uuid

VERSION = 1
MAX_BYTES = 1024 * 1024
MAX_STATE = 16 * MAX_BYTES
MAX_ATTEMPT = 16 * 1024
MAX_HEAD = 1024
MAX_LIST = 100
LOCK_TIMEOUT = 5
SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"
LOGINCTL = "/usr/bin/loginctl"
GIT = "/usr/bin/git"
ADMIN_UID = 0
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
RUN_ID = re.compile(r"wb-[0-9a-f]{32}\Z")
CAPABILITIES = {
    "start": "operator_task_or_scoped_github_issue",
    "cancel": "stop_only_this_run_unit_and_its_cgroup",
    "correction": "unsupported_no_live_supervise_correction_command",
    "retry": "authenticated_safe_finalization_only_not_worker_reexecution",
    "review": "evidence_only_reaudit_of_authenticated_source_assignment",
    "publication": False,
}


class Refusal(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message
        super().__init__(message)


def require(condition, code, message):
    if not condition:
        raise Refusal(code, message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "invalid_json", "Duplicate JSON keys are refused.")
        obj[key] = value
    return obj


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(
                          Refusal("invalid_json", "Non-finite JSON is refused.")))


def safe_path(value):
    path = Path(value)
    require(path.is_absolute() and ".." not in path.parts
            and not any(c in str(path) for c in "$%\\")
            and not any(ord(c) < 32 or ord(c) == 127 for c in str(path)),
            "unsafe_path", "Use absolute paths without traversal, controls, or systemd expansion characters.")
    return path


def directory(path, private=False, create=False, trusted=False):
    """Walk absolute components with openat/O_NOFOLLOW, retaining the final FD."""
    path = safe_path(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        def check_parent():
            info = os.fstat(fd)
            require(info.st_uid in (ADMIN_UID, os.getuid())
                    and (not info.st_mode & 0o022
                         or (info.st_uid == ADMIN_UID and info.st_mode & stat.S_ISVTX)),
                    "unsafe_path", "Trusted paths require owner-controlled directory ancestors.")
        if trusted:
            check_parent()
        for index, part in enumerate(path.parts[1:]):
            if create and index == len(path.parts) - 2:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
            if trusted:
                check_parent()
        info = os.fstat(fd)
        if private:
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "unsafe_state", "State directory must be owned by this UID with mode 0700.")
        return fd
    except BaseException:
        os.close(fd)
        raise


def identity(path, executable=False):
    """Pin trusted local input bytes and identity; never follow symlinks."""
    path = safe_path(path)
    parent = directory(path.parent, trusted=True)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022,
                "unsafe_file", "Trusted input must be an owner-controlled regular file.")
        if executable:
            require(path.name == "maco" and info.st_mode & 0o111,
                    "unsafe_executable", "Select an installed executable named maco.")
        h = hashlib.sha256()
        while True:
            block = os.read(fd, MAX_BYTES)
            if not block:
                break
            h.update(block)
        return {"path": str(path), "device": info.st_dev, "inode": info.st_ino,
                "sha256": h.hexdigest()}
    finally:
        os.close(fd)


def invoke(argv, timeout=30):
    """Read at most cap + 1 bytes; kill/reap the command on cap or deadline.

    All callers construct fixed argv; diagnostics never echo child output.
    A separate process group also bounds commands whose descendants retain stdout.
    """
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        raise Refusal("command_unavailable", "Required local executable is unavailable.")
    complete = False
    try:
        output = bytearray()
        with selectors.DefaultSelector() as reader:
            os.set_blocking(proc.stdout.fileno(), False)
            reader.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not reader.select(remaining):
                    raise subprocess.TimeoutExpired(argv, timeout)
                block = os.read(proc.stdout.fileno(), min(65536, MAX_BYTES + 1 - len(output)))
                if not block:
                    break
                output.extend(block)
                require(len(output) <= MAX_BYTES, "output_limit", "Local command output exceeded the limit.")
        proc.wait(timeout=max(0, deadline - time.monotonic()))
        complete = True
        try:
            return proc.returncode, output.decode("utf-8", errors="strict")
        except UnicodeError:
            raise Refusal("invalid_command_output", "Local command output was not valid UTF-8.")
    except subprocess.TimeoutExpired:
        raise Refusal("command_timeout", "Local command timed out; dispatch may be uncertain.")
    except OSError:
        raise Refusal("command_failed", "Local command I/O failed; dispatch may be uncertain.")
    finally:
        if not complete:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.stdout.close()
        proc.wait()


def checked(argv):
    code, output = invoke(argv)
    require(code == 0, "command_failed", "Required local command failed (exit %d)." % code)
    return output.strip()


def repository(path, github_repo):
    # Validate the requested directory before passing it to Git.
    fd = directory(path)
    os.close(fd)
    require(checked([GIT, "-C", path, "rev-parse", "--show-toplevel"]) == path,
            "repository_root_required", "Repository must be the exact canonical worktree root.")
    gitdir = checked([GIT, "-C", path, "rev-parse", "--absolute-git-dir"])
    origin = checked([GIT, "-C", path, "remote", "get-url", "origin"])
    match = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+?)(?:\.git)?", origin)
    require(match and match[1].casefold() == github_repo.casefold(), "repository_mismatch",
            "Origin must identify the configured GitHub owner/repository.")
    return repository_facts(path, github_repo, gitdir)


def repository_facts(path, github_repo, gitdir):
    """Recheck saved filesystem identities without running Git (for list)."""
    fd = directory(path)
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    fd = directory(gitdir)
    try:
        gitinfo = os.fstat(fd)
    finally:
        os.close(fd)
    return {"path": path, "device": info.st_dev, "inode": info.st_ino,
            "gitdir": gitdir, "git_device": gitinfo.st_dev, "git_inode": gitinfo.st_ino,
            "github_repo": github_repo.casefold()}


class Store:
    def __init__(self, path):
        self.path = path
        self.fd = directory(path, private=True, create=True, trusted=True)

    def close(self):
        os.close(self.fd)

    def open(self, name, flags, mode=0o600):
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=self.fd)
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1):
            os.close(fd)
            raise Refusal("unsafe_state", "State files must be private, single-link regular files.")
        return fd

    @contextlib.contextmanager
    def lock(self, name="lock", shared=False):
        fd = self.open(name, os.O_RDWR | os.O_CREAT)
        try:
            deadline = time.monotonic() + LOCK_TIMEOUT
            while True:
                try:
                    fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    require(time.monotonic() < deadline, "state_busy",
                            "Local state lock deadline exceeded; inspect the run before another action.")
                    time.sleep(0.01)
            yield
        finally:
            os.close(fd)

    def read(self, name, limit=MAX_STATE):
        try:
            fd = self.open(name, os.O_RDONLY)
        except FileNotFoundError:
            return None
        try:
            require(os.fstat(fd).st_size <= limit, "state_limit", "State file is too large.")
            with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as stream:
                return decode(stream.read(limit + 1))
        finally:
            os.close(fd)

    def write(self, name, value, limit=MAX_STATE):
        # Validate the existing target before replace; never overwrite a symlink.
        existing = self.read(name, limit)
        del existing
        raw = canonical(value).encode()
        require(len(raw) <= limit, "state_limit", "State file capacity exceeded.")
        tmp = ".new-" + uuid.uuid4().hex
        fd = self.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(fd)
            os.replace(tmp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
        finally:
            os.close(fd)
            try:
                os.unlink(tmp, dir_fd=self.fd)
            except FileNotFoundError:
                pass

    def goal(self, run_id, text):
        name = run_id + ".goal"
        fd = self.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(text.encode())
                stream.flush()
                os.fsync(fd)
            os.fsync(self.fd)
        finally:
            os.close(fd)
        return str(Path(self.path) / name)


def validate_scope(value):
    require(isinstance(value, str) and re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", value)
        and value.split("/")[1] not in (".", ".."),
        "invalid_repository", "Expected a GitHub owner/repository identifier.")
    return value


def fields(request, allowed):
    require(not set(request) - set(allowed) - {"version", "command"}, "invalid_request",
            "Unknown request fields are refused.")


class Service:
    def __init__(self, args):
        require(sys.platform == "linux" and os.getuid() == os.geteuid() and os.getuid() != 0,
                "operator_required", "Use an authenticated non-root Linux operator session.")
        validate_scope(args.github_repo)
        require(TOKEN.fullmatch(args.machine_global_runtime_root_id) is not None,
                "invalid_config", "Invalid machine-global runtime root identifier.")
        self.args = args
        self.binding = {"version": VERSION, "uid": os.getuid(),
                        "repository": None,
                        "maco": identity(args.maco, executable=True),
                        "machine_config": identity(args.machine_global_config),
                        "runtime_root_id": args.machine_global_runtime_root_id}
        # State outside the target worktree is never offered to a writable Worker.
        state = Path(args.state_dir)
        repo = Path(args.repo)
        require(state != repo and repo not in state.parents, "unsafe_state",
                "State directory must be outside the target worktree.")
        for trusted in (args.maco, args.machine_global_config):
            require(Path(trusted) != repo and repo not in Path(trusted).parents,
                    "unsafe_file", "Installed MACO and reviewed config must be outside the target worktree.")
        self.store = Store(args.state_dir)
        self.run_id = None
        self.revision = None
        self.request_updates = {}

    def read_registry(self, snapshots=False):
        # Caller holds only the short registry lock. No subprocesses here.
        db = self.store.read("registry.json")
        if db is None:
            return {"binding": self.binding, "runs": {}, "requests": {}}
        binding = self.binding
        if snapshots:
            saved = db["binding"]["repository"]
            binding = dict(binding, repository=repository_facts(
                self.args.repo, self.args.github_repo, saved["gitdir"]))
        require(db.get("binding") == binding, "stale_identity",
                "Repository, executable, config, or operator identity changed; refusing this state domain.")
        return db

    def load(self):
        with self.store.lock():
            self.db = self.read_registry()
            if self.store.read("registry.json") is None:
                self.store.write("registry.json", self.db)
        self.revision = None
        if self.run_id in self.db["runs"]:
            run, self.revision = self.read_run(self.db["runs"][self.run_id])
            self.db["runs"][self.run_id] = run

    def read_run(self, baseline):
        """Overlay bounded mutable facts; the index retains all legacy history."""
        run_id = baseline["run_id"]
        head = self.store.read(run_id + ".head.json", MAX_HEAD)
        if head is None:
            return baseline, None
        number = head["attempt"]
        require(type(number) is int and 1 <= number <= 2147483647,
                "unsafe_state", "Invalid attempt generation.")
        saved = self.store.read(run_id + ".attempt-%d.json" % number, MAX_ATTEMPT)
        require(saved is not None and saved["run_id"] == run_id and saved["number"] == number,
                "unsafe_state", "Missing or mismatched attempt state.")
        run = dict(baseline, attempts=[saved["attempt"]], attempt_number=number,
                   snapshot=saved["snapshot"])
        return run, saved["revision"]

    @staticmethod
    def attempt_number(run):
        return run.get("attempt_number", len(run["attempts"]))

    def save_run(self, run):
        number = self.attempt_number(run)
        revision = uuid.uuid4().hex
        self.store.write(run["run_id"] + ".attempt-%d.json" % number,
                         {"run_id": run["run_id"], "number": number,
                          "revision": revision, "attempt": run["attempts"][-1],
                          "snapshot": run["snapshot"]}, MAX_ATTEMPT)
        head_name = run["run_id"] + ".head.json"
        head = {"attempt": number}
        if self.store.read(head_name, MAX_HEAD) != head:
            # Publish a generation only after its complete reservation is durable.
            self.store.write(head_name, head, MAX_HEAD)
        self.revision = revision

    def remember(self, key, fingerprint, run_id):
        value = {"fingerprint": fingerprint, "run_id": run_id}
        self.db["requests"][key] = value
        self.request_updates[key] = value

    def save(self):
        # Existing attempt facts never grow/rewrite the capped global index.
        # The caller holds this run's lock. Old attempt files remain intact.
        run = self.db["runs"][self.run_id]
        if not self.request_updates:
            self.save_run(run)
            return
        with self.store.lock():
            latest = self.read_registry()
            for key, value in self.request_updates.items():
                require(latest["requests"].get(key) in (None, value), "idempotency_conflict",
                        "request_id was already used for different input.")
            changed = self.run_id not in latest["runs"] or any(
                latest["requests"].get(key) != value for key, value in self.request_updates.items())
            if self.run_id not in latest["runs"]:
                latest["runs"][self.run_id] = run
            latest["requests"].update(self.request_updates)
            if changed:
                require(len(canonical(latest).encode()) <= MAX_STATE, "state_limit",
                        "State registry is full; no submission was attempted.")
            self.save_run(run)
            if changed:
                self.store.write("registry.json", latest)
            latest["runs"][self.run_id] = run
            self.db = latest
            self.request_updates.clear()

    def listing(self, request):
        fields(request, {"limit", "after"})
        limit = request.get("limit", MAX_LIST)
        require(type(limit) is int and 1 <= limit <= MAX_LIST, "invalid_request",
                "List limit must be an integer from 1 to 100.")
        after = request.get("after")
        require(after is None or isinstance(after, str) and RUN_ID.fullmatch(after),
                "invalid_run_id", "List after must be a run ID.")
        with self.store.lock(shared=True):
            db = self.read_registry(snapshots=True)
        ids = sorted(key for key in db["runs"] if after is None or key > after)
        page = []
        page_bytes = 2  # JSON array brackets; snapshots have a 512 KiB budget.
        for run_id in ids[:limit]:
            # Do not hold the registry lock while reading individual snapshots.
            with self.store.lock(run_id + ".lock", shared=True):
                run, _ = self.read_run(db["runs"][run_id])
            snapshot = run.get("snapshot") or self.base_result(run)
            item = dict(snapshot, freshness="saved_snapshot")
            # Also bound bytes, including registries written by older versions.
            size = len(canonical(item).encode())
            require(size + 2 <= MAX_BYTES // 2, "output_limit",
                    "Saved snapshot exceeds the list item limit.")
            addition = size + bool(page)  # Comma between items.
            if page_bytes + addition > MAX_BYTES // 2:
                break
            page.append(item)
            page_bytes += addition
        return {"runs": page, "freshness": "saved_snapshot",
                "next_after": page[-1]["run_id"] if len(page) < len(ids) else None}

    def dispatch(self, request):
        require(isinstance(request, dict) and type(request.get("version")) is int
                and request["version"] == VERSION, "invalid_request", "Expected a version 1 JSON object.")
        command = request.get("command")
        require(command in ("start", "list", "status", "cancel", "correction", "retry", "review"),
                "invalid_command", "Unknown command.")
        if command == "list":
            return self.listing(request)
        # Live identity probes precede locks; list never invokes a subprocess.
        self.binding["repository"] = repository(self.args.repo, self.args.github_repo)
        if command == "start":
            fields(request, {"request_id", "task", "issue"})
            return self.enrich(self.start(request))
        fields(request, {"run_id", "request_id", "assignment_id"} if command == "review"
               else {"run_id", "request_id"} if command == "retry"
               else {"run_id", "text"} if command == "correction" else {"run_id"})
        run_id = request.get("run_id")
        require(isinstance(run_id, str) and RUN_ID.fullmatch(run_id), "invalid_run_id", "Invalid run ID.")
        self.run_id = run_id
        with self.store.lock(run_id + ".lock"):
            self.load()
            require(run_id in self.db["runs"], "unknown_run", "Run is not owned by this service state domain.")
            run = self.db["runs"][run_id]
            if command == "status":
                status = self.observe(run)
            elif command == "correction":
                raise Refusal("unsupported", CAPABILITIES["correction"])
            elif command == "review":
                assignment = request.get("assignment_id")
                require(isinstance(assignment, str) and TOKEN.fullmatch(assignment),
                        "invalid_assignment", "An exact source assignment ID is required.")
                status = self.launch(request, {"kind": "review", "source_run_id": run_id,
                                              "assignment_id": assignment})
            elif command == "retry":
                status = self.retry(request, run)
            else:
                # Persistence is deliberately after stop: full storage cannot
                # prevent cancellation of an already authenticated unit.
                attempt = run["attempts"][-1]
                props = self.unit(attempt)
                status = self.record_observation(run, props, persist=False)
                if status["state"] == "running":
                    props = self.unit(attempt)
                    require(props is not None, "uncertain_unit",
                            "Unit disappeared before cancellation; no stop was sent.")
                    status = self.record_observation(run, props, persist=False)
                if status["state"] == "running":
                    # No registry lock or disk I/O between identity recheck and stop.
                    code, _ = invoke([SYSTEMCTL, "--user", "stop", "--", attempt["unit"]], timeout=45)
                    require(code == 0, "cancel_failed", "systemd did not confirm stopping this run's unit.")
                    attempt["stop_confirmed"] = True
                    status = self.record_observation(run, None, persist=False)
                self.persist_result(status, "execution")
        return self.enrich(status)

    def start(self, request):
        require(("task" in request) != ("issue" in request), "invalid_request",
                "Provide exactly one operator task or scoped issue.")
        if "task" in request:
            task = request["task"]
            require(isinstance(task, str) and task.strip() and "\0" not in task
                    and len(task.encode()) <= 65536, "invalid_task", "Task must contain 1 to 65536 UTF-8 bytes.")
            payload = {"kind": "task", "task": task}
        else:
            issue = request["issue"]
            require(isinstance(issue, dict) and set(issue) == {"owner", "repo", "number"},
                    "invalid_issue", "Issue requires owner, repo, and number.")
            require(isinstance(issue["owner"], str) and isinstance(issue["repo"], str),
                    "invalid_issue", "Issue owner and repository must be strings.")
            scope = validate_scope(issue["owner"] + "/" + issue["repo"])
            require(scope.casefold() == self.args.github_repo.casefold(), "repository_mismatch",
                    "Issue is outside the configured repository.")
            number = issue["number"]
            require(type(number) is int and 0 < number <= 2147483647, "invalid_issue", "Invalid issue number.")
            payload = {"kind": "issue", "repository": scope.casefold(), "number": number}
        return self.launch(request, payload)

    def request_key(self, request, payload):
        key = request.get("request_id")
        require(isinstance(key, str) and TOKEN.fullmatch(key), "invalid_request_id",
                "A request_id of 1 to 128 token characters is required.")
        key, fingerprint = digest(key), digest(payload)
        old = self.db["requests"].get(key)
        require(old is None or old["fingerprint"] == fingerprint, "idempotency_conflict",
                "request_id was already used for different input.")
        return key, fingerprint, old

    def launch(self, request, payload):
        # Equal payloads serialize through lookup and durable reservation without
        # blocking other runs. Request-ID conflicts are rechecked by save().
        with self.store.lock("launch-" + digest(payload) + ".lock"):
            self.load()
            key, fingerprint, old = self.request_key(request, payload)
            existing = old["run_id"] if old else next((
                run["run_id"] for run in self.db["runs"].values()
                if run["fingerprint"] == fingerprint), None)
            run_id = existing or "wb-" + uuid.uuid4().hex
            with self.store.lock(run_id + ".lock"):
                self.run_id = run_id
                self.load()
                if existing:
                    self.remember(key, fingerprint, run_id)
                    self.save()
                    return self.observe(self.db["runs"][run_id])
                return self.launch_new(payload, key, fingerprint, run_id)

    def launch_new(self, payload, key, fingerprint, run_id):
        self.preflight()
        run = {"run_id": run_id, "kind": payload["kind"], "fingerprint": fingerprint, "attempts": []}
        if payload["kind"] == "review":
            source = self.maco_status(payload["source_run_id"])
            runtime = source.get("runtime")
            require(source.get("lifecycle") == "finalized" and isinstance(runtime, str)
                    and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", runtime) and runtime != "fake",
                    "review_unavailable", "Re-audit requires an authenticated finalized source runtime.")
            run.update(source_run_id=payload["source_run_id"], assignment_id=payload["assignment_id"])
            argv = ["supervise", "re-audit", payload["source_run_id"], payload["assignment_id"],
                    "--runtime", runtime]
        else:
            text = payload.get("task") or (
                "Implement the task in GitHub issue https://github.com/%s/issues/%d. "
                "Read and validate the issue using existing MACO capabilities. "
                "If it cannot be read, report that limitation; do not invent issue contents."
                % (payload["repository"], payload["number"]))
            text += "\nRespect protected branches and normal MACO admission and review gates."
            goal = self.store.goal(run_id, text)
            argv = ["supervise", "run", "--from-goal", goal]
        argv += ["--repo", self.args.repo, "--run-id", run_id,
                 "--machine-global-config", self.args.machine_global_config,
                 "--machine-global-runtime-root-id", self.args.machine_global_runtime_root_id, "--json"]
        self.db["runs"][run_id] = run
        self.remember(key, fingerprint, run_id)
        return self.submit(run, argv)

    def preflight(self):
        linger = checked([LOGINCTL, "show-user", str(os.getuid()), "--property=Linger", "--value"])
        require(linger == "yes", "persistence_unavailable",
                "Existing user lingering is required for logout persistence; this adapter does not enable it.")
        checked([SYSTEMCTL, "--user", "show", "--property=Version"])

    def submit(self, run, argv):
        number = self.attempt_number(run) + 1
        attempt = {"unit": "maco-workbench-" + run["run_id"][3:] + "-" + str(number) + ".service",
                   "description": "MACO workbench " + uuid.uuid4().hex,
                   "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                   "invocation_id": None, "phase": "dispatch_uncertain", "stop_confirmed": False}
        run["attempts"].append(attempt)
        run["attempt_number"] = number
        run["snapshot"] = self.base_result(run)
        try:
            self.save()  # durable before side effects: never automatically resubmit
        except (Refusal, OSError) as error:
            failure = error if isinstance(error, Refusal) else Refusal(
                "persistence_failed", "Durable dispatch reservation failed; no submission was attempted.")
            failure.run_id = run["run_id"]
            failure.persistence = self.persistence_failure(error, "reservation")
            raise failure from None
        argv = [SYSTEMD_RUN, "--user", "--quiet", "--unit=" + attempt["unit"],
                "--description=" + attempt["description"], "--service-type=exec",
                "--property=Delegate=yes", "--property=RemainAfterExit=yes",
                "--property=Restart=no", "--property=KillMode=control-group",
                "--property=TimeoutStopSec=30s", "--property=StandardInput=null",
                "--property=StandardOutput=null", "--property=StandardError=null",
                "--working-directory=" + self.args.repo, "--", self.args.maco] + argv
        try:
            code, _ = invoke(argv, timeout=45)
            attempt["submission_exit_code"] = code
            # Even a nonzero exit can follow a successful D-Bus submission.
            # Record the client outcome before another manager query can fail.
            result = self.base_result(run)
            run["snapshot"] = dict(result)
            self.persist_result(result, "dispatch_outcome")
            if "persistence" in result:
                return result
            return self.observe(run)
        except Refusal as error:
            error.run_id = run["run_id"]
            raise

    def unit(self, attempt):
        if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != attempt["boot_id"]:
            return None
        names = ["LoadState", "ActiveState", "SubState", "Result", "ExecMainCode", "ExecMainStatus",
                 "ExecMainStartTimestampMonotonic", "InvocationID", "Description", "Transient"]
        code, output = invoke([SYSTEMCTL, "--user", "show", "--no-pager",
                               "--property=" + ",".join(names), "--", attempt["unit"]])
        props = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if props.get("LoadState") == "not-found":
            return None
        require(code == 0, "manager_unavailable", "Cannot query the systemd user manager.")
        require(props.get("Transient") == "yes" and props.get("Description") == attempt["description"],
                "stale_unit", "Unit identity does not match this run; refusing to act.")
        invocation = props.get("InvocationID")
        require(invocation and re.fullmatch(r"[0-9a-f]{32}", invocation),
                "uncertain_unit", "Unit has no verifiable invocation identity yet.")
        require(attempt["invocation_id"] in (None, invocation), "stale_unit",
                "Unit invocation changed; refusing to act.")
        attempt["invocation_id"] = invocation
        return props

    def maco_status(self, run_id):
        try:
            code, raw = invoke([self.args.maco, "supervise", "status", run_id, "--repo", self.args.repo, "--json"])
        except Refusal as error:
            return {"available": False, "error": error.code}
        if code:
            return {"available": False, "command_exit_code": code}
        try:
            report = decode(raw)
            require(isinstance(report, dict) and report.get("run_id") == run_id,
                    "invalid_status", "MACO status identity mismatch.")
            final = report.get("final_report")
            lifecycle = report.get("lifecycle")
            require(lifecycle in ("active", "interrupted", "uncertain", "resumable", "finalized"),
                    "invalid_status", "Invalid MACO lifecycle.")
            runtime = final.get("runtime") if isinstance(final, dict) else None
            if not isinstance(runtime, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", runtime):
                runtime = None
            success = final.get("success") if isinstance(final, dict) else None
            return {"available": True, "lifecycle": lifecycle,
                    "final_report_exists": report.get("final_report_exists") is True,
                    "source_report_success": success if type(success) is bool else None,
                    "runtime": runtime}
        except (ValueError, Refusal, RecursionError):
            return {"available": False, "error": "invalid_maco_status"}

    def base_result(self, run):
        attempt = run["attempts"][-1]
        result = {"run_id": run["run_id"], "kind": run["kind"], "unit": attempt["unit"],
                  "attempt": self.attempt_number(run), "state": "unknown", "terminal": False}
        # Older registries may have durable terminal facts without a snapshot.
        if attempt.get("last_terminal"):
            result.update(attempt["last_terminal"])
        if attempt["stop_confirmed"]:
            result.update(state="stopped", terminal=True, stop_confirmed=True)
        if "submission_exit_code" in attempt:
            result["submission_exit_code"] = attempt["submission_exit_code"]
        if result["state"] == "unknown":
            result["reason"] = "dispatch_unconfirmed_or_unit_lost_no_automatic_relaunch"
        result.update(observed_at=None, maco_observed_at=None,
                      maco={"available": False, "error": "not_queried"})
        return result

    def observe(self, run):
        attempt = run["attempts"][-1]
        props = self.unit(attempt)
        return self.record_observation(run, props)

    def record_observation(self, run, props, persist=True):
        attempt = run["attempts"][-1]
        result = {"run_id": run["run_id"], "kind": run["kind"], "unit": attempt["unit"],
                  "attempt": self.attempt_number(run), "state": "unknown", "terminal": False}
        if props:
            # Only bounded manager facts are projected into saved/client status.
            for name in ("ActiveState", "SubState", "Result", "ExecMainCode", "ExecMainStatus"):
                require(re.fullmatch(r"[A-Za-z0-9_-]{0,128}", props.get(name, "")) is not None,
                        "invalid_unit_status", "Invalid systemd execution facts.")
            attempt["phase"] = "observed"
            active, sub = props.get("ActiveState"), props.get("SubState")
            result.update(active_state=active, sub_state=sub, service_result=props.get("Result"),
                          exec_main_code=props.get("ExecMainCode"), exec_main_status=props.get("ExecMainStatus"))
            if active == "failed":
                result.update(state="failed", terminal=True)
            elif sub == "exited" and active == "active":
                result.update(state="exited", terminal=True)
            elif active in ("active", "activating", "deactivating"):
                result["state"] = "running"
            elif active == "inactive" and props.get("ExecMainStartTimestampMonotonic", "0") != "0":
                result.update(state="stopped", terminal=True)
        elif attempt.get("last_terminal"):
            result.update(attempt["last_terminal"])
        if attempt["stop_confirmed"]:
            result.update(state="stopped", terminal=True, stop_confirmed=True)
        if result["terminal"]:
            attempt["last_terminal"] = {k: v for k, v in result.items()
                                        if k not in ("run_id", "kind", "unit", "attempt")}
        if "submission_exit_code" in attempt:
            result["submission_exit_code"] = attempt["submission_exit_code"]
        if result["state"] == "unknown":
            result["reason"] = "dispatch_unconfirmed_or_unit_lost_no_automatic_relaunch"
        result.update(observed_at=time.time(), maco_observed_at=None, freshness="refreshed",
                      maco={"available": False, "error": "not_queried"})
        run["snapshot"] = dict(result)
        # Persist real terminal/stop facts before optional MACO work can time out,
        # fail, or be interrupted after the manager garbage-collects the unit.
        if persist:
            self.persist_result(result, "execution")
        return result

    def persist_result(self, result, stage):
        try:
            self.save()
        except (Refusal, OSError) as error:
            result["persistence"] = self.persistence_failure(error, stage)

    @staticmethod
    def persistence_failure(error, stage):
        code = error.code if isinstance(error, Refusal) else {
            errno.ENOSPC: "disk_full", errno.EDQUOT: "quota_exceeded",
            errno.EIO: "io_error"}.get(error.errno, "os_resource_error")
        return {"saved": False, "stage": stage, "error": code,
                "execution_saved": stage == "enrichment"}

    def enrich(self, result):
        if "persistence" in result:
            return result
        run_id, revision = result["run_id"], self.revision
        # No run, launch, or registry lock is held during optional native work.
        maco = self.maco_status(run_id)
        observed_at = time.time()
        try:
            with self.store.lock(run_id + ".lock"):
                self.run_id = run_id
                self.load()
                run = self.db["runs"][run_id]
                if (self.revision != revision or self.attempt_number(run) != result["attempt"]
                        or run["attempts"][-1]["unit"] != result["unit"]):
                    # Another observation, stop, or retry superseded this query.
                    # Return its facts without publishing stale enrichment.
                    return dict(run["snapshot"], freshness="saved_snapshot",
                                enrichment_discarded="observation_changed")
                result.update(maco=maco, maco_observed_at=observed_at)
                run["snapshot"] = dict(result)
                self.persist_result(result, "enrichment")
        except (Refusal, OSError) as error:
            # Optional merge/read/lock failures cannot hide a verified stop.
            result["persistence"] = self.persistence_failure(error, "enrichment")
        return result

    def retry(self, request, run):
        payload = {"kind": "retry", "run_id": run["run_id"]}
        key, fingerprint, old = self.request_key(request, payload)
        if old:
            return self.observe(run)
        status = self.observe(run)
        # This query is required admission evidence, not optional enrichment.
        source = self.maco_status(run["run_id"]) if status["terminal"] else {}
        require(status["terminal"] and source.get("lifecycle") == "resumable",
                "retry_unavailable", "Only terminal runs with a MACO resumable finalization checkpoint can retry.")
        self.preflight()
        self.remember(key, fingerprint, run["run_id"])
        return self.submit(run, ["supervise", "resume", run["run_id"], "--repo", self.args.repo, "--json"])


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "github-repo", "maco", "state-dir", "machine-global-config", "machine-global-runtime-root-id"):
        result.add_argument("--" + name, required=True)
    return result


def main(argv=None, stdin=None, stdout=None):
    service = None
    stdout = stdout or sys.stdout
    try:
        args = parser().parse_args(argv)
        raw = (stdin or sys.stdin).read(MAX_BYTES + 1)
        require(len(raw.encode()) <= MAX_BYTES, "request_limit", "Request exceeds 1 MiB.")
        request = decode(raw)
        service = Service(args)
        result = service.dispatch(request)
        response = {"version": VERSION, "ok": True, "result": result, "capabilities": CAPABILITIES}
        code = 0
    except Refusal as error:
        response = {"version": VERSION, "ok": False, "error": {"code": error.code, "message": error.message},
                    "capabilities": CAPABILITIES}
        if hasattr(error, "run_id"):
            response["error"]["run_id"] = error.run_id
        if hasattr(error, "persistence"):
            response["error"]["persistence"] = error.persistence
        code = 1
    except json.JSONDecodeError:
        response = {"version": VERSION, "ok": False, "error": {
            "code": "invalid_json", "message": "Request or local state contains invalid JSON."}}
        code = 1
    except OSError as error:
        codes = {errno.ENOENT: "path_missing", errno.EACCES: "permission_denied",
                 errno.EPERM: "permission_denied", errno.ELOOP: "symlink_refused",
                 errno.ENOTDIR: "unsafe_path"}
        response = {"version": VERSION, "ok": False, "error": {
            "code": codes.get(error.errno, "os_resource_error"),
            "message": "Local path, permissions, or OS resource check failed; no automatic dispatch retry."}}
        code = 1
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
        # Never echo paths, child output, request content, or raw exceptions.
        response = {"version": VERSION, "ok": False, "error": {
            "code": "invalid_or_unsafe_state", "message": "Invalid JSON, unsafe local path/state, or unavailable OS resource."}}
        code = 1
    finally:
        if service:
            service.store.close()
    stdout.write(canonical(response) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
