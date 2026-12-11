"""Packaged user entry for an installed MARS and existing Linux user manager.

No arguments: serve one Sessions JSON request. `prepare`: inspect and preview;
only `prepare --confirm <preview_id>` writes a new binding. No project code is
imported or executed. Build with workbench-package.py before distributing.
"""
import argparse
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import zipfile

import workbench_session as service

RELATIVE_ROOT = ".local/share/mars/workbench"
RETAINED_ROOT = ".local/share/maco/workbench"
ENTRY = "entry.pyz"
SETTINGS = "prepared.json"
require = service.require


def home():
    # WSL --exec need not supply HOME or an interactive shell's PATH/XDG values.
    path = service.safe_path(pwd.getpwuid(os.getuid()).pw_dir)
    fd = service.directory(path, trusted=True)
    try:
        require(path != Path("/") and os.fstat(fd).st_uid == os.getuid(),
                "unsafe_path", "The passwd home must be an existing directory owned by this user.")
    finally:
        os.close(fd)
    return path


def operator():
    require(sys.platform == "linux" and os.getuid() != 0 and os.getuid() == os.geteuid(),
            "operator_required", "Use the existing non-root Linux user session.")


def outside(path, repo):
    original = str(path)
    path = service.safe_path(path)
    require(str(path) == original, "unsafe_path", "Use the exact physical path spelling without dot components or trailing separators.")
    require(path != repo and repo not in path.parents, "project_path_refused",
            "Installed code, configuration and data must be outside the selected repository.")
    return path


def separate_directory(path, repo):
    path = outside(path, repo)
    require(path not in repo.parents, "project_path_refused",
            "Prepared data and declared roots must not contain the selected repository.")
    return path


def check_directory(path, private=False, missing=False):
    """Inspect existing components; preview never creates or repairs anything."""
    try:
        fd = service.directory(path, private=private, trusted=True)
        info = os.fstat(fd)
        os.close(fd)
        return {"device": info.st_dev, "inode": info.st_ino}
    except FileNotFoundError:
        if not missing:
            raise
        # Verify the nearest existing ancestor too; never follow a dangling link.
        check_directory(path.parent, missing=True)
        require(not os.path.lexists(path), "unsafe_path", "A dangling path is refused.")
        return None


def read_private(path):
    parent = service.directory(path.parent, trusted=True)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                "unsafe_file", "Prepared files must be private single-link regular files owned by this user.")
        raw = stream.read(service.MAX_BYTES + 1)
        require(len(raw) <= service.MAX_BYTES, "output_limit", "Prepared configuration exceeds its limit.")
        return raw


def optional_private(path):
    try:
        return read_private(path)
    except FileNotFoundError:
        require(not os.path.lexists(path), "unsafe_path", "A dangling path is refused.")
        return None


def refuse_retained_workbench(user_home):
    # The retained domain can contain reservations, retries, claims, and
    # unpublished attempt files. Its presence requires explicit reconciliation,
    # including if an old registry is missing or appears terminal.
    require(check_directory(user_home / RETAINED_ROOT, private=True, missing=True) is None,
            "cutover_required", "Retained MACO Workbench data requires explicit operator reconciliation.")


def package_bytes(path=None):
    path = service.safe_path(sys.argv[0] if path is None else path)
    service.identity(path)
    with open(path, "rb") as stream:
        raw = stream.read(service.MAX_BYTES + 1)
    require(len(raw) <= service.MAX_BYTES, "invalid_package", "Package exceeds its limit.")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(sorted(archive.namelist()) == ["SOURCE.json", "__main__.py", "provenance.json", "workbench_session.py"],
                "invalid_package", "Use the first-party packaged Sessions entry.")
        provenance = service.decode(archive.read("provenance.json"))
        require(provenance["version"] == 1 and provenance["service_source"] == service.decode(archive.read("SOURCE.json"))
                and provenance["sha256"]["workbench_session.py"] == provenance["service_source"]["sha256"],
                "invalid_package", "Unexpected service provenance.")
        for name in ("__main__.py", "workbench_session.py", "SOURCE.json"):
            require(hashlib.sha256(archive.read(name)).hexdigest() == provenance["sha256"][name],
                    "invalid_package", "Package source digest does not match provenance.")
    return path, raw, provenance


def fixed_tool(path):
    # /usr/bin/python3 is normally a distro-managed symlink to python3.X.
    # Resolve ONLY these fixed system tools, then validate the physical path.
    physical = Path(path).resolve(strict=True)
    parent = service.directory(physical.parent, trusted=True)
    try:
        fd = os.open(physical.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == service.ADMIN_UID
                and not info.st_mode & 0o022 and info.st_mode & 0o111,
                "prerequisite_unavailable", "Required fixed system executable is not trusted.")
        checksum = hashlib.sha256()
        for block in iter(lambda: stream.read(service.MAX_BYTES), b""):
            checksum.update(block)
        return {"path": str(physical), "device": info.st_dev, "inode": info.st_ino,
                "sha256": checksum.hexdigest()}


def command(argv):
    # The service's bounded reader is reused, but setup gets a clean environment.
    # In particular Git cannot inherit GIT_DIR, GIT_CONFIG_COUNT, LD_PRELOAD,
    # PYTHONPATH, shell init or executable search paths from the selected project.
    env = {"HOME": str(home()), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_TERMINAL_PROMPT": "0", "XDG_RUNTIME_DIR": "/run/user/%d" % os.getuid()}
    # Keep the real subprocess implementation; no shell or project callback.
    original = service.subprocess.Popen
    def spawn(args, **options):
        return original(args, env=env, cwd="/", **options)
    # invoke() is synchronous; the standalone entry handles a single operation.
    service.subprocess.Popen = spawn
    try:
        code, text = service.invoke(argv, timeout=10)
    finally:
        service.subprocess.Popen = original
    require(code == 0, "prerequisite_failed", "Required local verification failed (exit %d)." % code)
    return text.rstrip("\n")


def refuse_unowned_units(prepared):
    patterns = ["maco-workbench-*"]
    if not prepared:
        patterns.append("mars-workbench-*")
    units = command([service.SYSTEMCTL, "--user", "list-units", "--all", "--plain",
                     "--no-legend", "--no-pager", "--full", "--", *patterns])
    require(not units.strip(), "cutover_required",
            "Workbench units require explicit operator reconciliation before setup.")


def git(repo, *args):
    return command([service.GIT, "--no-optional-locks", "-c", "core.fsmonitor=false",
                    "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args])


def verify_repository(repo, scope):
    check_directory(repo)
    require(git(repo, "rev-parse", "--show-toplevel") == str(repo)
            and git(repo, "rev-parse", "--is-bare-repository") == "false",
            "repository_root_required", "Select the exact physical Git worktree root.")
    gitdir = git(repo, "rev-parse", "--absolute-git-dir")
    check_directory(Path(gitdir))
    # All configured origin URLs must identify the explicit scope. get-url alone
    # would apply insteadOf rewrites and hide additional configured URLs.
    configured = git(repo, "config", "--local", "--get-regexp", r"^remote\.origin\.(url|pushurl)$").splitlines()
    origins = [line.partition(" ")[2] for line in configured]
    effective = git(repo, "remote", "get-url", "--all", "origin").splitlines()
    effective += git(repo, "remote", "get-url", "--push", "--all", "origin").splitlines()
    for origin in origins + effective:
        match = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+?)(?:\.git)?", origin)
        require(match is not None and match[1].casefold() == scope.casefold(),
                "repository_mismatch", "Every origin URL must match the explicitly selected GitHub repository.")
    require(bool(origins) and bool(effective), "repository_mismatch", "An explicit GitHub origin is required.")
    return service.repository_facts(str(repo), scope, gitdir)


def prerequisites(mars):
    tools = {path: fixed_tool(path) for path in (
        "/usr/bin/python3", service.GIT, service.SYSTEMCTL, service.SYSTEMD_RUN, service.LOGINCTL)}
    # Only documented help is executed on the installed, pinned MARS. Never
    # issue a goal or an unknown command to older literal-intake versions.
    help_text = command([str(mars), "--help"])
    commands = set(re.findall(r"^  ([a-z][a-z-]+)\s", help_text, re.M))
    # Current MARS advertises the flat run commands; older pinned binaries
    # only expose them under the legacy supervise group.
    public = {"run", "plan", "status", "resume", "re-audit"} <= commands
    require("machine-global" in commands and (public or "supervise" in commands),
            "native_unsupported", "Installed MARS does not advertise Sessions prerequisites.")
    run_help = command([str(mars), *(["run"] if public else ["supervise", "run"]), "--help"])
    require(all(flag in run_help for flag in ("--machine-global-config", "--machine-global-runtime-root-id", "--run-id")),
            "native_unsupported", "Installed MARS lacks the required supervised service contract.")
    check_directory(Path("/run/user/%d" % os.getuid()), private=True)
    require(command([service.LOGINCTL, "show-user", str(os.getuid()), "--property=Linger", "--value"]) == "yes",
            "persistence_unavailable", "Existing Linger=yes is required; preparation does not enable it.")
    require(command([service.SYSTEMCTL, "--user", "show", "--property=Version"]).startswith("Version="),
            "user_manager_unavailable", "The existing systemd user manager is unavailable.")
    run_help = command([service.SYSTEMD_RUN, "--help"])
    require("--expand-environment=" in run_help and "--scope" in run_help,
            "native_unsupported", "Installed systemd-run lacks the required scope argument contract.")
    return tools


def config_selection(args, root, repo):
    require(bool(args.machine_global_config) == bool(args.machine_global_runtime_root_id),
            "invalid_config", "Supply an existing config and its runtime root ID together.")
    if not args.machine_global_config:
        candidates = [home() / ".config/mars/machine-global.json"]
        if os.environ.get("XDG_CONFIG_HOME"):
            candidates.append(service.safe_path(os.environ["XDG_CONFIG_HOME"]) / "mars/machine-global.json")
        require(not any(os.path.lexists(p) for p in candidates), "existing_config_requires_selection",
                "An installed default config exists. Explicitly select that reviewed config and runtime root ID.")
        value = {"version": 1, "state_root": str(root / "claims"), "roots": [{
            "id": "runtime", "path": str(root / "runtime"), "protected_paths": [],
            "quarantine_grace_seconds": 86400}]}
        return {"path": str(root / "machine-global.json"), "root_id": "runtime",
                "runtime": str(root / "runtime"), "state_root": str(root / "claims"),
                "generated": service.canonical(value) + "\n"}
    path = outside(args.machine_global_config, repo)
    pin = service.identity(path)
    value = service.decode(read_private(path))
    require(isinstance(value, dict) and set(value) == {"version", "state_root", "roots"}
            and type(value["version"]) is int and value["version"] == 1
            and isinstance(value["roots"], list) and 0 < len(value["roots"]) <= 128,
            "invalid_config", "Existing machine-global config must use the version 1 schema.")
    paths = [separate_directory(value["state_root"], repo)]
    selected, ids = None, set()
    for item in value["roots"]:
        require(isinstance(item, dict) and set(item) == {"id", "path", "protected_paths", "quarantine_grace_seconds"}
                and isinstance(item["id"], str) and service.TOKEN.fullmatch(item["id"])
                and item["id"] not in ids and isinstance(item["protected_paths"], list)
                and type(item["quarantine_grace_seconds"]) is int
                and 0 < item["quarantine_grace_seconds"] <= 31 * 86400,
                "invalid_config", "Existing declared roots are invalid or ambiguous.")
        ids.add(item["id"])
        require(len(item["protected_paths"]) <= 4096, "invalid_config", "Too many protected paths.")
        for policy in item["protected_paths"]:
            require(isinstance(policy, dict) and set(policy) == {"coordinate", "retryability"}
                    and policy["retryability"] in ("requires_declared_exception", "not_retryable")
                    and isinstance(policy["coordinate"], dict)
                    and set(policy["coordinate"]) == {"root_id", "relative"},
                    "invalid_config", "Existing protected-path policy is invalid.")
            coordinate = policy["coordinate"]
            relative = coordinate["relative"]
            require(coordinate["root_id"] == item["id"] and isinstance(relative, str)
                    and 0 < len(relative.encode()) <= 4096 and not relative.startswith("/")
                    and len(relative.split("/")) <= 256
                    and all(part not in ("", ".", "..") for part in relative.split("/"))
                    and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in relative),
                    "invalid_config", "Existing protected-path coordinate is invalid.")
        paths.append(separate_directory(item["path"], repo))
        if item["id"] == args.machine_global_runtime_root_id:
            selected = item
    require(selected is not None, "invalid_config", "The selected runtime root ID is absent from the existing config.")
    directories = {}
    for index, path_item in enumerate(paths):
        directories[str(path_item)] = check_directory(path_item, private=True)
        require(all(path_item != other and path_item not in other.parents and other not in path_item.parents
                    for other in paths[:index]), "invalid_config", "Machine-global roots must be distinct and non-overlapping.")
    return {"path": str(path), "root_id": selected["id"], "identity": pin,
            "runtime": selected["path"], "state_root": value["state_root"], "directories": directories}


def optional_selection(args, repo):
    """Read explicit operator choices; validation commands are never run here."""
    selected = {}
    if args.apply_branch is not None:
        require(re.fullmatch(r"workbench/[A-Za-z0-9][A-Za-z0-9_-]{0,99}", args.apply_branch),
                "invalid_config", "Apply target must be an explicit workbench/<token> branch.")
        selected["apply_branch"] = args.apply_branch
    if args.inbox_project_root is not None:
        coordinate = args.inbox_project_root
        require(re.fullmatch(r"[A-Za-z]:[\\/][A-Za-z0-9_ .\\/-]{1,4093}", coordinate)
                and all(p not in ("", ".", "..") for p in re.split(r"[\\/]", coordinate[3:])),
                "invalid_config", "Select an exact absolute Windows Inbox repository coordinate.")
        selected["inbox_project_root"] = coordinate
    if args.validation_policy is not None:
        path = outside(args.validation_policy, repo)
        pin = service.identity(path)
        parent = service.directory(path.parent, trusted=True)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(service.MAX_BYTES + 1)
        require(len(raw) <= service.MAX_BYTES and hashlib.sha256(raw).hexdigest() == pin["sha256"],
                "invalid_config", "Validation policy changed or exceeded its limit.")
        policy = service.decode(raw)
        require(isinstance(policy, dict) and set(policy) == {"version", "commands"}
                and type(policy["version"]) is int and policy["version"] == 1
                and isinstance(policy["commands"], list) and 0 < len(policy["commands"]) <= 8
                and all(isinstance(c, str) and c.strip() and "\0" not in c and len(c.encode()) <= 4096
                        for c in policy["commands"]),
                "invalid_config", "Validation policy requires version 1 and 1 to 8 known commands.")
        selected["validation_policy"] = pin
    return selected


def verify_policy(binding, code):
    if "validation_policy" in binding:
        require(service.identity(binding["validation_policy"]["path"]) == binding["validation_policy"],
                code, "Selected validation policy identity changed; preserve the existing binding.")


def inspect(args, package=None):
    operator()
    scope = service.validate_scope(args.github_repo).casefold()
    repo = service.safe_path(args.repo)
    require(str(repo) == args.repo, "repository_root_required", "Use the exact physical repository root spelling.")
    user_home = home()
    refuse_retained_workbench(user_home)
    root = separate_directory(user_home / RELATIVE_ROOT, repo)
    mars = outside(args.mars, repo)
    package, raw, provenance = package if package is not None else package_bytes()
    outside(package, repo)
    mars_pin = service.identity(mars, executable=True)
    repository = verify_repository(repo, scope)
    tools = prerequisites(mars)
    selection = config_selection(args, root, repo)
    for path in (root, root / "state", root / "claims", root / "runtime"):
        check_directory(path, private=True, missing=True)
    desired = {"version": 1, "uid": os.getuid(), "repository": repository,
               "mars": mars_pin, "config": selection, "root": str(root),
               "package_sha256": hashlib.sha256(raw).hexdigest(), "provenance": provenance}
    desired.update(optional_selection(args, repo))
    # The token binds verification results, including actual installed tool IDs.
    # It deliberately excludes whether our own files already exist, so repeating
    # the exact successful confirmation is idempotent.
    preview_id = "prepare-" + service.digest({"binding": desired, "tools": tools})
    current = optional_private(root / SETTINGS)
    refuse_unowned_units(prepared=current is not None)
    if root.exists():
        if current is not None:
            saved = service.decode(current)
            verify_policy(saved["binding"], "stale_identity")
            require(saved["binding"] == desired, "already_bound",
                    "This Linux user already has a different prepared binding. Preserve and reconcile its state explicitly.")
            verify_prepared(root, saved)
        else:
            # A previous interrupted confirmation may have left exactly these
            # bytes. Never adopt unrelated contents or overwrite existing files.
            allowed = {ENTRY, "machine-global.json", "state", "claims", "runtime", "prepare.lock"}
            require(not set(os.listdir(root)) - allowed, "setup_conflict", "Unrecognized existing preparation files are refused.")
            optional_private(root / "prepare.lock")
            for name, expected in ((ENTRY, raw), ("machine-global.json", selection.get("generated", "").encode())):
                prior = optional_private(root / name)
                require(prior is None or prior == expected, "setup_conflict", "Existing preparation bytes differ; no replacement was made.")
            for name in ("state", "claims", "runtime"):
                require(not (root / name).exists() or not os.listdir(root / name),
                        "setup_incomplete", "Unbound data exists after incomplete setup; preserve it for reconciliation.")
    return desired, preview_id, raw


def mkdirs(path):
    try:
        check_directory(path)
    except FileNotFoundError:
        mkdirs(path.parent)
        parent = service.directory(path.parent, trusted=True)
        try:
            try:
                os.mkdir(path.name, 0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
        finally:
            os.close(parent)
    check_directory(path)


def write_once(root, name, raw):
    prior = optional_private(root / name)
    if prior is not None:
        require(prior == raw, "setup_conflict", "Existing setup differs; no file was replaced.")
        return
    parent = service.directory(root, private=True, trusted=True)
    try:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        except FileExistsError:
            require(read_private(root / name) == raw, "setup_conflict", "Another setup wrote different bytes.")
            return
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)


def verify_prepared(root, saved):
    require(isinstance(saved, dict) and set(saved) == {"binding", "config_identity", "directories"}
            and isinstance(saved["directories"], dict)
            and set(saved["directories"]) == {"state", "claims", "runtime"},
            "invalid_prepared_state", "Prepared directory bindings are incomplete.")
    binding = saved["binding"]
    require(type(binding["version"]) is int and binding["version"] == 1
            and binding["uid"] == os.getuid() and binding["root"] == str(root),
            "stale_identity", "Prepared operator or location changed.")
    verify_policy(binding, "stale_identity")
    for name, facts in saved["directories"].items():
        require(name in ("state", "claims", "runtime")
                and check_directory(root / name, private=True) == facts,
                "stale_identity", "Prepared directory identity changed.")
    repo = binding["repository"]
    require(service.repository_facts(repo["path"], repo["github_repo"], repo["gitdir"]) == repo
            and service.identity(binding["mars"]["path"], executable=True) == binding["mars"]
            and service.identity(binding["config"]["path"]) == saved["config_identity"],
            "stale_identity", "Prepared repository, executable or config identity changed.")
    require(hashlib.sha256(read_private(root / ENTRY)).hexdigest() == binding["package_sha256"],
            "stale_identity", "Prepared entry bytes changed.")
    for path, facts in binding["config"].get("directories", {}).items():
        require(check_directory(Path(path), private=True) == facts,
                "stale_identity", "Installed configuration directory identity changed.")
    # Existing files only: a preview/reconnect cannot create a missing registry
    # lock and thereby hide incomplete or substituted state. Registry writes are
    # atomic, so a no-lock binding read is coherent with concurrent service work.
    read_private(root / "state" / "lock")
    nonce = service.decode(read_private(root / "state" / "service-identity.json"))
    require(nonce.get("version") == 1 and isinstance(nonce.get("nonce"), str)
            and re.fullmatch(r"[0-9a-f]{32}", nonce["nonce"]),
            "invalid_prepared_state", "The prepared service identity is missing or invalid.")
    instance = service.Service(service_args(saved))
    try:
        instance.binding["repository"] = repo
        require(instance.store.read("registry.json") is not None,
                "setup_incomplete", "The prepared service registry is missing; preserve existing state.")
        instance.read_registry()
    finally:
        instance.store.close()


def confirm(binding, raw):
    root = Path(binding["root"])
    repo = binding["repository"]
    verify_policy(binding, "stale_preview")
    require(service.repository_facts(repo["path"], repo["github_repo"], repo["gitdir"]) == repo
            and service.identity(binding["mars"]["path"], executable=True) == binding["mars"],
            "stale_preview", "Selected repository or installed MARS changed before confirmation.")
    if "identity" in binding["config"]:
        require(service.identity(binding["config"]["path"]) == binding["config"]["identity"],
                "stale_preview", "Selected configuration changed before confirmation.")
    refuse_retained_workbench(home())
    refuse_unowned_units(prepared=optional_private(root / SETTINGS) is not None)
    mkdirs(root)
    check_directory(root, private=True)
    # A no-follow private lock serializes first publication. No subprocess or
    # service is dispatched while holding it. An incomplete write fails closed.
    store = service.Store(str(root))
    try:
        with store.lock("prepare.lock"):
            prior = optional_private(root / SETTINGS)
            if prior is not None:
                saved = service.decode(prior)
                require(saved["binding"] == binding, "already_bound", "A different prepared project is already bound.")
                verify_prepared(root, saved)
                return False
            for name in ("state", "claims", "runtime"):
                mkdirs(root / name)
                check_directory(root / name, private=True)
            write_once(root, ENTRY, raw)
            config = binding["config"]
            if "generated" in config:
                write_once(root, "machine-global.json", config["generated"].encode())
            saved = {"binding": binding, "config_identity": service.identity(config["path"]),
                     "directories": {name: check_directory(root / name, private=True)
                                     for name in ("state", "claims", "runtime")}}
            # Initialize the service registry explicitly, so subsequent listing
            # uses the verified repo binding and creates no registry/domain.
            instance = service.Service(service_args(saved))
            try:
                require(instance.binding.get("validation_policy") == binding.get("validation_policy"),
                        "stale_preview", "Validation policy changed before service initialization.")
                instance.binding["repository"] = binding["repository"]
                instance.load()
                instance.service_identity()
            finally:
                instance.store.close()
            write_once(root, SETTINGS, (service.canonical(saved) + "\n").encode())
            return True
    finally:
        store.close()


def service_args(saved):
    binding = saved["binding"]
    argv = ["--repo", binding["repository"]["path"],
            "--github-repo", binding["repository"]["github_repo"], "--mars", binding["mars"]["path"],
            "--state-dir", str(Path(binding["root"]) / "state"),
            "--machine-global-config", binding["config"]["path"],
            "--machine-global-runtime-root-id", binding["config"]["root_id"]]
    for name in ("validation_policy", "apply_branch", "inbox_project_root"):
        if name in binding:
            value = binding[name]["path"] if name == "validation_policy" else binding[name]
            argv += ["--" + name.replace("_", "-"), value]
    # Use the actual merged Service parser, including defaults for optional args.
    return service.parser().parse_args(argv)


def serve(stdin, stdout):
    operator()
    user_home = home()
    refuse_retained_workbench(user_home)
    root = user_home / RELATIVE_ROOT
    check_directory(root, private=True)
    saved = service.decode(read_private(root / SETTINGS))
    verify_prepared(root, saved)
    args = service_args(saved)
    argv = []
    for key, value in vars(args).items():
        if value is not None:
            argv.extend(["--" + key.replace("_", "-"), value])
    return service.main(argv, stdin, stdout)


def gui_main(request, raw, provenance, stdout=None):
    """Native-only bootstrap: all sources are embedded in the application.

    A preview builds the zipapp in memory and writes nothing. Confirmation writes
    exactly these same bytes at the permanent user entry, never a temp checkout.
    """
    stdout = stdout or sys.stdout
    try:
        operator()
        choices = ("mars", "validation_policy", "apply_branch", "inbox_project_root")
        require(set(request) <= {"repo", "github_repo", "confirm", *choices}
                and all(isinstance(request.get(k), str) for k in ("repo", "github_repo"))
                and all(request.get(k) is None or isinstance(request[k], str) for k in choices),
                "invalid_setup", "Select an existing project, exact GitHub scope and optional explicit installed inputs.")
        user_home = home()
        refuse_retained_workbench(user_home)
        root = user_home / RELATIVE_ROOT
        prior = optional_private(root / SETTINGS)
        argv = ["prepare", "--repo", request["repo"], "--github-repo", request["github_repo"]]
        if prior is not None:
            saved = service.decode(prior)
            verify_prepared(root, saved)
            binding = saved["binding"]
            # Reconnect a previously published package without upgrading or
            # replacing it with this application's newly embedded entry bytes.
            _, raw, provenance = package_bytes(root / ENTRY)
            mars = request.get("mars") if request.get("mars") is not None else binding["mars"]["path"]
            selection = binding["config"]
            if "generated" not in selection:
                argv += ["--machine-global-config", selection["path"],
                         "--machine-global-runtime-root-id", selection["root_id"]]
        else:
            binding = {}
            mars = request.get("mars")
            if mars is None:
                candidates = [home() / ".local/bin/mars", Path("/usr/local/bin/mars"), Path("/usr/bin/mars")]
                installed = [p for p in candidates if os.path.lexists(p)]
                require(bool(installed), "installed_mars_required",
                        "Select an existing absolute physical executable named mars, such as /nix/store/.../bin/mars. Setup does not install, relink or search PATH.")
                mars = str(installed[0])
            config = home() / ".config/mars/machine-global.json"
            if os.path.lexists(config):
                value = service.decode(read_private(config))
                require(isinstance(value.get("roots"), list) and len(value["roots"]) == 1,
                        "existing_config_requires_selection", "Existing configuration has no unambiguous runtime root.")
                argv += ["--machine-global-config", str(config),
                         "--machine-global-runtime-root-id", value["roots"][0]["id"]]
        argv += ["--mars", mars]
        for name in choices[1:]:
            value = request.get(name)
            if value is None and name in binding:
                value = binding[name]["path"] if name == "validation_policy" else binding[name]
            if value is not None:
                argv += ["--" + name.replace("_", "-"), value]
        if request.get("confirm") is not None:
            require(isinstance(request["confirm"], str), "invalid_setup", "Invalid preview identity.")
            argv += ["--confirm", request["confirm"]]
        return main(argv, stdout=stdout, package=(root / ENTRY, raw, provenance))
    except service.Refusal as error:
        code = error.code
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        code = "invalid_prepared_state"
    stdout.write(service.canonical({"version": 1, "ok": False, "error": {"code": code}, "capabilities": {}}) + "\n")
    return 1


def main(argv=None, stdin=None, stdout=None, package=None):
    argv = sys.argv[1:] if argv is None else argv
    stdout = stdout or sys.stdout
    try:
        if not argv:
            return serve(stdin or sys.stdin, stdout)
        parser = argparse.ArgumentParser(description=__doc__)
        sub = parser.add_subparsers(dest="command", required=True)
        prepare = sub.add_parser("prepare", help="Read-only verification and preview unless explicitly confirmed")
        for name in ("repo", "github-repo", "mars"):
            prepare.add_argument("--" + name, required=True)
        prepare.add_argument("--machine-global-config")
        prepare.add_argument("--machine-global-runtime-root-id")
        prepare.add_argument("--validation-policy", help="Existing trusted JSON validation policy outside the repository; never executed during setup")
        prepare.add_argument("--apply-branch", help="Explicit authorized workbench/<token> integration target")
        prepare.add_argument("--inbox-project-root", help="Explicit absolute Windows Inbox repository coordinate; disabled by default")
        prepare.add_argument("--confirm", help="Exact preview_id from a previous read-only prepare")
        args = parser.parse_args(argv)
        binding, token, raw = inspect(args, package)
        result = {"preview_id": token, "repo": binding["repository"]["path"],
                  "github_repo": binding["repository"]["github_repo"], "mars": binding["mars"]["path"],
                  "user_entry": str(Path(binding["root"]) / ENTRY),
                  "config": binding["config"]["path"], "data": binding["root"],
                  "runtime": binding["config"]["runtime"],
                  "claims": binding["config"]["state_root"], "writes": False}
        result.update(validation_policy=binding.get("validation_policy", {}).get("path"),
                      apply_branch=binding.get("apply_branch"), inbox_project_root=binding.get("inbox_project_root"))
        if args.confirm is not None:
            require(args.confirm == token, "stale_preview", "Verification changed or confirmation does not match this exact preview.")
            result.update(writes=confirm(binding, raw), prepared=True)
            saved = service.decode(read_private(Path(binding["root"]) / SETTINGS))
            instance = service.Service(service_args(saved))
            try:
                result["service_id"] = instance.service_identity()
            finally:
                instance.store.close()
        response = {"version": 1, "ok": True, "result": result, "capabilities": {}}
        code = 0
    except service.Refusal as error:
        response = {"version": 1, "ok": False, "error": {"code": error.code, "message": error.message}, "capabilities": {}}
        code = 1
    except OSError as error:
        response = {"version": 1, "ok": False, "error": {"code": {
            errno.ENOENT: "path_missing", errno.EACCES: "permission_denied", errno.EPERM: "permission_denied",
            errno.ELOOP: "symlink_refused", errno.ENOTDIR: "unsafe_path"}.get(error.errno, "os_resource_error"),
            "message": "Local path or prerequisite is unavailable. No automatic setup replacement or dispatch retry."}, "capabilities": {}}
        code = 1
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError, zipfile.BadZipFile):
        response = {"version": 1, "ok": False, "error": {
            "code": "invalid_prepared_state", "message": "Prepared configuration or package is invalid; preserve existing state."}, "capabilities": {}}
        code = 1
    stdout.write(service.canonical(response) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
