#!/usr/bin/env python3
"""Offline matched MARS/Orca evidence recorder (Python 3.11+, standard library).

Never launches products, models, tests, shells, or network clients. Only local
Git inspection and explicitly requested JSON writes are performed.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ARMS = ("mars", "orca")
NOTICE = ("Descriptive pilot only: no superiority, production economics, or named-default "
          "decision is established; fixtures are never measured product results.")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, names):
    require(isinstance(value, dict) and set(value) == set(names.split()),
            f"expected exactly fields: {names}")


def nonempty(value):
    require(isinstance(value, str) and bool(value.strip()), "expected nonempty text")


def integer(value, minimum=0):
    require(type(value) is int and value >= minimum, f"expected integer >= {minimum}")


def number(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
            "expected finite nonnegative number")


def oid(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value),
            "expected full lowercase Git object id")


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_object,
                      parse_constant=lambda value: require(False, f"invalid JSON number: {value}"))


def write(path, value):
    # Refuse accidental replacement of a frozen plan or retained evidence.
    with Path(path).open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, allow_nan=False)
        output.write("\n")


def repository_roots(repo, checkout=False):
    # Resolve only the explicitly named root, never Git's ambient discovery.
    root = Path(repo).resolve(strict=True)
    require(root.is_dir(), "--repo must name a repository root")
    dotgit = root / ".git"
    require(not dotgit.is_symlink(), "symlinked .git is unsupported")
    if dotgit.is_dir():
        require(not os.path.lexists(dotgit / "commondir"), "unsupported checkout metadata")
        gitdir = common = dotgit
    elif dotgit.is_file():
        pointer = dotgit.read_text().strip()
        require(pointer.startswith("gitdir: "), "invalid .git file")
        gitdir = (root / pointer[8:]).resolve(strict=True)
        require(gitdir.is_dir() and (gitdir / "commondir").is_file(),
                "separate Git directories are unsupported; use a normal linked worktree")
        common = (gitdir / (gitdir / "commondir").read_text().strip()).resolve(strict=True)
        require(gitdir.parent == common / "worktrees"
                and (gitdir / (gitdir / "gitdir").read_text().strip()).resolve(strict=True) == dotgit,
                "linked worktree metadata does not bind --repo")
    else:
        require(not checkout, "snapshot --repo must name the actual checkout root")
        gitdir = common = root  # Bare local object repositories remain usable.
    require(common.is_dir() and (common / "refs").is_dir()
            and (gitdir / "HEAD").is_file() and not (gitdir / "HEAD").is_symlink()
            and (common / "config").is_file(),
            "unsupported repository metadata")
    objects = common / "objects"
    require(objects.is_dir() and not objects.is_symlink(), "unsupported object directory")
    for name in ("alternates", "http-alternates"):
        require(not os.path.lexists(objects / "info" / name),
                "alternate object stores are unsupported; retain objects directly in --repo")
    return root, gitdir, common, objects.resolve(strict=True)


def trusted_git():
    # Same fixed system entries as merge::resolve_trusted_executable. Never
    # search the checkout, ambient PATH, or an ambient GIT_EXEC_PATH.
    require(os.name == "posix", "isolated Git inspection currently requires POSIX")
    for directory in ("/run/current-system/sw/bin", "/usr/bin", "/bin"):
        candidate = Path(directory) / "git"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve(strict=True))
    raise ValueError("no system Git executable available")


def project_index(source, target):
    # Bind the timestamp to the bytes from the same open index, even if Git
    # atomically replaces its pathname. Fail closed on an in-place change.
    with source.open("rb") as index:
        before = os.fstat(index.fileno())
        raw = index.read()
        after = os.fstat(index.fileno())
    attributes = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in attributes)
            and len(raw) == before.st_size, "index changed during read")
    target.write_bytes(raw)
    # Git uses the index mtime to decide whether matching cached file stats
    # still need a content check (racy-clean). A fresh mtime can hide edits.
    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
    require(target.stat().st_mtime_ns == before.st_mtime_ns,
            "cannot preserve index timestamp")


@contextmanager
def isolated_git(repo, checkout=False):
    root, gitdir, common, objects = repository_roots(repo, checkout)
    executable = trusted_git()
    # As in bounded worktree inspection, use private metadata and an explicit
    # object binding. Source config is never operational: hooks, fsmonitor,
    # filter drivers, aliases and credential/transport helpers stay disabled.
    with tempfile.TemporaryDirectory(prefix="workbench-git-") as directory:
        private = Path(directory)
        (private / "refs").symlink_to(common / "refs", target_is_directory=True)
        head = (gitdir / "HEAD").read_bytes()
        (private / "HEAD").write_bytes(head)
        if (common / "packed-refs").exists():
            (private / "packed-refs").write_bytes((common / "packed-refs").read_bytes())
        if (gitdir / "index").exists():
            project_index(gitdir / "index", private / "index")
        (private / "info").mkdir()
        if (common / "info/attributes").exists():
            (private / "info/attributes").write_bytes((common / "info/attributes").read_bytes())
        env = {"PATH": os.defpath, "HOME": directory, "XDG_CONFIG_HOME": directory,
               "LANG": "C", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
               "GIT_OBJECT_DIRECTORY": str(objects), "GIT_NO_LAZY_FETCH": "1",
               "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"}

        def run(*args, input=None):
            return subprocess.run(
                [executable, "--no-optional-locks", "--no-replace-objects",
                 "--git-dir", str(private), "--work-tree", str(root),
                 "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
                 "-c", "core.hooksPath=" + os.devnull, "-c", "protocol.allow=never", *args],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                **({"input": input} if input is not None else {"stdin": subprocess.DEVNULL}),
                cwd=private, timeout=30, env=env).stdout

        # Parse structural settings only, as inert data, without includes. All
        # operational config is deliberately absent from the private Git dir.
        config = run("config", "--file", str(common / "config"), "--no-includes", "--null", "--list")
        formats = []
        version = b"0"
        for entry in config.split(b"\0"):
            key, _, value = entry.partition(b"\n")
            require(not key.startswith((b"include.", b"includeif.")),
                    "repository config includes are unsupported")
            if key == b"core.repositoryformatversion":
                require(value in (b"0", b"1"), "unsupported repository format version")
                version = value
            if key.startswith(b"extensions."):
                require(key in (b"extensions.objectformat", b"extensions.worktreeconfig",
                                b"extensions.relativeworktrees", b"extensions.partialclone"),
                        "unsupported repository extension")
            if key == b"extensions.objectformat":
                formats.append(value)
        require(len(formats) <= 1 and (not formats or formats[0] in (b"sha1", b"sha256")),
                "unsupported object format")
        if formats == [b"sha256"]:
            require(version == b"1", "SHA-256 requires repository format version 1")
            (private / "config").write_text(
                "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectformat = sha256\n")
        if head.startswith(b"ref:"):
            # Limit symbolic HEAD to shared branch refs in normal linked worktrees.
            # Never resolve a worktree-private HEAD through the common refs link.
            require(run("symbolic-ref", "HEAD").strip().startswith(b"refs/heads/"),
                    "HEAD outside shared branch refs is unsupported")
        yield run


def git(repo, *args):
    with isolated_git(repo) as run:
        return run(*args)


def commit_tree(repo, commit):
    oid(commit)
    require(git(repo, "rev-parse", "--verify", commit + "^{commit}").decode().strip() == commit,
            "commit did not resolve exactly")
    return git(repo, "rev-parse", commit + "^{tree}").decode().strip()


def timestamp(value):
    nonempty(value)
    require(value.endswith("Z"), "timestamps must use UTC Z")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def validate_plan(plan, repo):
    fields(plan, "schema experiment_id evidence_kind repository_base_snapshot environment "
           "role_models limits budget_note repetitions arm_order tasks")
    require(plan["schema"] == "workbench_plan_v1", "unsupported plan schema")
    require(plan["evidence_kind"] in ("real", "fixture"), "evidence_kind must be real or fixture")
    nonempty(plan["experiment_id"])
    nonempty(plan["environment"])
    nonempty(plan["budget_note"])
    commit_tree(repo, plan["repository_base_snapshot"])
    integer(plan["repetitions"], 1)
    require(plan["repetitions"] <= 100, "at most 100 repetitions")
    require(plan["arm_order"] in (["mars", "orca"], ["orca", "mars"]), "invalid arm order")
    roles = plan["role_models"]
    require(isinstance(roles, dict) and {"coordinator", "implementation", "review"} <= roles.keys(),
            "pin coordinator, implementation, review and every additional role")
    for role, selection in roles.items():
        nonempty(role)
        fields(selection, "model effort")
        for value in selection.values():
            nonempty(value)
    limits = plan["limits"]
    fields(limits, "wall_time_seconds max_dispatches max_tokens max_cost_usd")
    for key in ("wall_time_seconds", "max_dispatches", "max_tokens"):
        integer(limits[key], 1)
    if limits["max_cost_usd"] is not None:
        number(limits["max_cost_usd"])
    require(isinstance(plan["tasks"], list) and 1 <= len(plan["tasks"]) <= 32,
            "register 1..32 tasks")
    task_ids = set()
    for task in plan["tasks"]:
        fields(task, "id prompt scope acceptance_tests quality_criteria")
        nonempty(task["id"])
        require(task["id"] not in task_ids, "duplicate task id")
        task_ids.add(task["id"])
        nonempty(task["prompt"])
        require(isinstance(task["scope"], list) and task["scope"], "scope must list exact files")
        for path in task["scope"]:
            nonempty(path)
            require(not Path(path).is_absolute() and ".." not in Path(path).parts,
                    "scope must be repository relative")
            require(not instruction_path(path), "source instructions cannot be in edit scope")
        tests = task["acceptance_tests"]
        require(isinstance(tests, list) and tests, "explicit acceptance tests required")
        ids = set()
        for test in tests:
            fields(test, "id command")
            nonempty(test["id"])
            require(test["id"] not in ids, "duplicate acceptance test id")
            ids.add(test["id"])
            require(isinstance(test["command"], list) and test["command"], "command must be argv")
            for arg in test["command"]:
                nonempty(arg)
        criteria = task["quality_criteria"]
        require(isinstance(criteria, list) and criteria, "quality criteria required")
        for criterion in criteria:
            nonempty(criterion)
        require(len(set(criteria)) == len(criteria), "duplicate quality criterion")


def instruction_path(path):
    parts = Path(path).parts
    return Path(path).name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md") or any(
        part in (".agents", ".codex", ".claude", ".cursor", ".github") for part in parts)


def context(plan, plan_path, task_id, product, repetition):
    require(product in ARMS, "unknown product")
    require(task_id in {task["id"] for task in plan["tasks"]}, "unknown task")
    integer(repetition, 1)
    require(repetition <= plan["repetitions"], "unregistered repetition")
    return {"schema": "workbench_run_v1", "experiment_id": plan["experiment_id"],
            "plan_sha256": digest(Path(plan_path).read_bytes()),
            "evidence_kind": plan["evidence_kind"], "task_id": task_id,
            "product": product, "repetition": repetition}


def snapshot(repo, plan):
    with isolated_git(repo, checkout=True) as run:
        before = run("rev-parse", "HEAD").decode().strip()
        require(before == plan["repository_base_snapshot"], "HEAD differs from registered base")
        # Include ignored files too: an ignored source overlay must not escape the check.
        entries = run("ls-files", "-v", "-z").split(b"\0")
        require(all(not entry or (entry[:1].isupper() and entry[:1] != b"S") for entry in entries),
                "assume-unchanged or skip-worktree paths cannot establish a clean start")
        require(not any(entry.startswith(b"160000 ") for entry in
                        run("ls-files", "--stage", "-z").split(b"\0")),
                "submodule starting state is unsupported; use a task repository without submodules")
        paths = run("ls-files", "-z")
        attrs = run("check-attr", "-z", "--stdin", "filter", input=paths).split(b"\0")
        require(all(value in (b"unspecified", b"unset") for value in attrs[2::3]),
                "filter attributes are unsupported for starting snapshots")
        status = run("status", "--porcelain=v1", "--untracked-files=all", "--ignored",
                     "--ignore-submodules=none").decode()
        require(not status, "starting checkout must be clean, including untracked/ignored files")
    tree = commit_tree(repo, before)
    require(git(repo, "rev-parse", "HEAD").decode().strip() == before, "HEAD changed during capture")
    return {"commit": before, "tree": tree, "status_porcelain": status,
            "captured_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "checkout": str(Path(repo).resolve())}


def reference(path):
    return {"path": str(Path(path).resolve()), "sha256": digest(Path(path).read_bytes())}


def fixture_marker(value):
    if isinstance(value, dict):
        if value.get("evidence_kind") == "fixture" or value.get("real_provider_executed") is False:
            return True
        notice = value.get("evidence_notice")
        if isinstance(notice, str) and notice.strip().lower() in ("fixture only", "fixture-only"):
            return True
        return any(fixture_marker(item) for item in value.values())
    if isinstance(value, list):
        return any(fixture_marker(item) for item in value)
    return isinstance(value, str) and value in (
        "synthetic_fake", "synthetic", "provisional_deterministic_fake_only", "deterministic_fake")


def checked_reference(ref, directory, kind):
    fields(ref, "path sha256")
    nonempty(ref["path"])
    path = directory / ref["path"]
    raw = path.read_bytes()
    require(raw and digest(raw) == ref["sha256"], f"missing, empty or changed evidence: {path}")
    if kind == "real":
        try:
            document = json.loads(raw)
        except (ValueError, UnicodeError):
            document = None  # Native text logs remain text; never execute or reinterpret them.
        require(not fixture_marker(document), f"fixture source cannot support a real run: {path}")
    return path


def validate_run(run, plan, plan_path, directory, repo):
    fields(run, "schema experiment_id plan_sha256 evidence_kind task_id product repetition "
           "start execution interventions validation review cost sources")
    expected = context(plan, plan_path, run["task_id"], run["product"], run["repetition"])
    require(all(run[key] == value for key, value in expected.items()), "run/plan binding mismatch")
    require(isinstance(run["cost"], dict), "cost must be an object")
    sources = run["sources"]
    fields(sources, "execution interventions validation review cost")
    for section, refs in sources.items():
        require(isinstance(refs, list), "evidence sources must be lists")
        require(refs or (section == "cost" and run["cost"].get("status") == "unavailable"),
                f"retained source evidence required for {section}")
        for ref in refs:
            checked_reference(ref, directory, run["evidence_kind"])
    start_path = checked_reference(run["start"], directory, run["evidence_kind"])
    start = load(start_path)
    fields(start, "schema context snapshot")
    require(start["schema"] == "workbench_start_v1" and start["context"] == expected,
            "start snapshot context mismatch")
    observed = start["snapshot"]
    fields(observed, "commit tree status_porcelain captured_at checkout")
    require(observed["commit"] == plan["repository_base_snapshot"]
            and observed["tree"] == commit_tree(repo, observed["commit"])
            and observed["status_porcelain"] == "", "unmatched or dirty starting snapshot")
    nonempty(observed["checkout"])
    captured = timestamp(observed["captured_at"])
    execution = run["execution"]
    fields(execution, "product_version environment role_models limits started_at finished_at "
           "elapsed_seconds dispatches tokens status failure_reasons candidate_commit author_id")
    nonempty(execution["product_version"])
    nonempty(execution["author_id"])
    require(execution["environment"] == plan["environment"], "environment mismatch")
    require(execution["limits"] == plan["limits"], "limits/budget mismatch")
    for key in ("wall_time_seconds", "max_dispatches", "max_tokens"):
        integer(execution["limits"][key], 1)
    if execution["limits"]["max_cost_usd"] is not None:
        number(execution["limits"]["max_cost_usd"])
    require(isinstance(execution["role_models"], dict)
            and execution["role_models"].keys() == plan["role_models"].keys(), "role set mismatch")
    for role, identity in execution["role_models"].items():
        fields(identity, "model effort model_basis effort_basis eligible eligibility_reason")
        require(all(identity[key] == value for key, value in plan["role_models"][role].items()),
                f"model/effort mismatch for {role}")
        require(identity["eligible"] is True, f"model/effort eligibility unverified for {role}")
        nonempty(identity["eligibility_reason"])
        for key in ("model_basis", "effort_basis"):
            require(identity[key] in ("requested", "provider_reported"), "invalid identity basis")
    require(execution["status"] in ("completed", "failed", "timeout", "cancelled"), "invalid status")
    reasons = execution["failure_reasons"]
    require(isinstance(reasons, list), "failure_reasons must be a list")
    for reason in reasons:
        nonempty(reason)
    require(execution["status"] == "completed" or reasons, "unsuccessful run needs failure reasons")
    unknown = [key for key in ("started_at", "finished_at", "elapsed_seconds", "dispatches", "tokens")
               if execution[key] is None]
    require(not unknown or execution["status"] != "completed",
            "completed run requires known timing and usage")
    started = timestamp(execution["started_at"]) if execution["started_at"] is not None else None
    finished = timestamp(execution["finished_at"]) if execution["finished_at"] is not None else None
    require(all(at is None or captured <= at for at in (started, finished))
            and (started is None or finished is None or started <= finished),
            "invalid capture/start/finish ordering")
    if run["evidence_kind"] == "real" and finished is not None:
        require(finished <= datetime.now(timezone.utc), "real execution cannot finish in the future")
    if execution["elapsed_seconds"] is not None:
        number(execution["elapsed_seconds"])
        if started is not None and finished is not None:
            require(abs((finished - started).total_seconds() - execution["elapsed_seconds"]) <= 0.001,
                    "elapsed must equal actual end-to-end timestamp difference")
    for key in ("dispatches", "tokens"):
        if execution[key] is not None:
            integer(execution[key])
    interventions = run["interventions"]
    fields(interventions, "complete events")
    require(interventions["complete"] is True and isinstance(interventions["events"], list),
            "complete human intervention log required (explicit empty list allowed)")
    previous = started if started is not None else captured
    for event in interventions["events"]:
        fields(event, "at kind reason")
        at = timestamp(event["at"])
        require(previous <= at and (finished is None or at <= finished),
                "interventions must be chronological within the run window")
        previous = at
        nonempty(event["kind"])
        nonempty(event["reason"])
    task = next(task for task in plan["tasks"] if task["id"] == run["task_id"])
    validation = run["validation"]
    fields(validation, "candidate_commit tests quality")
    candidate = execution["candidate_commit"]
    require(validation["candidate_commit"] == candidate, "test candidate mismatch")
    if candidate is not None:
        commit_tree(repo, candidate)
        git(repo, "merge-base", "--is-ancestor", plan["repository_base_snapshot"], candidate)
        changed = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "--no-renames", "-z",
                      plan["repository_base_snapshot"], candidate).decode().strip("\0").split("\0")
        changed = [path for path in changed if path]
        require(all(path in task["scope"] and not instruction_path(path) for path in changed),
                "candidate edits outside registered scope or changes source instructions")
    else:
        changed = []
    require(isinstance(validation["tests"], list) and len(validation["tests"]) == len(task["acceptance_tests"]),
            "every acceptance test needs a result, including unavailable")
    passed = True
    for result, test in zip(validation["tests"], task["acceptance_tests"]):
        fields(result, "id command status reason")
        require(result["id"] == test["id"] and result["command"] == test["command"],
                "acceptance test binding mismatch")
        passed = result_passed(result) and passed
    require(isinstance(validation["quality"], list)
            and len(validation["quality"]) == len(task["quality_criteria"]), "every quality criterion needs a result")
    for result, criterion in zip(validation["quality"], task["quality_criteria"]):
        fields(result, "criterion status reason")
        require(result["criterion"] == criterion, "quality criterion mismatch")
        passed = result_passed(result) and passed
    review = run["review"]
    fields(review, "candidate_commit reviewer_id independent verdict reason")
    require(review["candidate_commit"] == candidate, "review candidate mismatch")
    nonempty(review["reason"])
    require(type(review["independent"]) is bool, "independent must be boolean")
    require(review["verdict"] in ("accepted", "rejected", "unavailable"), "invalid review verdict")
    if review["verdict"] != "unavailable" or review["reviewer_id"] is not None:
        nonempty(review["reviewer_id"])
    if review["verdict"] == "accepted":
        require(review["independent"] and review["reviewer_id"] != execution["author_id"]
                and candidate is not None and changed, "acceptance needs independent review of an actual change")
    cost = run["cost"]
    if cost.get("status") == "available":
        fields(cost, "status amount_usd basis complete")
        number(cost["amount_usd"])
        require(cost["complete"] is True, "cost must include all attempts, coordination and review")
        allowed = ("synthetic",) if run["evidence_kind"] == "fixture" else (
            "provider_reported", "operator_contract_estimate")
        require(cost["basis"] in allowed, "unusable cost basis; record unavailable instead")
        amount = cost["amount_usd"]
    else:
        fields(cost, "status reason")
        require(cost["status"] == "unavailable", "cost must be available or explicit unavailable")
        nonempty(cost["reason"])
        amount = None
    failures = list(reasons)
    if unknown:
        failures.append("unknown execution fields: " + ", ".join(unknown))
    for actual, limit in ((execution["elapsed_seconds"], "wall_time_seconds"),
                          (execution["dispatches"], "max_dispatches"), (execution["tokens"], "max_tokens")):
        if actual is not None and actual > plan["limits"][limit]:
            failures.append(f"exceeded {limit}")
    ceiling = plan["limits"]["max_cost_usd"]
    if ceiling is not None and (amount is None or amount > ceiling):
        failures.append("cost ceiling unverified or exceeded")
    if not passed:
        failures.append("acceptance tests or quality criteria failed/unavailable")
    if review["verdict"] != "accepted":
        failures.append("independent review " + review["verdict"])
    accepted = execution["status"] == "completed" and not failures
    return {"status": "unverifiable" if unknown else execution["status"], "accepted": accepted,
            **({"reported_status": execution["status"], "reported_failure_reasons": reasons}
               if unknown else {}),
            "started_at": execution["started_at"], "finished_at": execution["finished_at"],
            "dispatches": execution["dispatches"], "tokens": execution["tokens"],
            "elapsed_seconds": execution["elapsed_seconds"], "cost_usd": amount,
            "cost": cost, "human_interventions": len(interventions["events"]),
            "validation": validation, "review": review, "failure_reasons": failures,
            "checkout": observed["checkout"], "identity": execution["role_models"],
            "product_version": execution["product_version"]}


def result_passed(result):
    require(result["status"] in ("pass", "fail", "unavailable"), "invalid validation status")
    nonempty(result["reason"])
    return result["status"] == "pass"


def draft_run(plan, plan_path, task_id, product, repetition):
    """An intentionally unverifiable form: nulls and empty sources are not observations."""
    task = next(task for task in plan["tasks"] if task["id"] == task_id)
    return {
        **context(plan, plan_path, task_id, product, repetition),
        "start": {"path": "", "sha256": ""},
        "execution": {
            "product_version": "", "environment": plan["environment"],
            "role_models": {role: {**selection, "model_basis": "requested",
                                  "effort_basis": "requested", "eligible": False,
                                  "eligibility_reason": ""}
                            for role, selection in plan["role_models"].items()},
            "limits": plan["limits"], "started_at": None, "finished_at": None,
            "elapsed_seconds": None, "dispatches": None, "tokens": None,
            "status": None, "failure_reasons": [], "candidate_commit": None, "author_id": "",
        },
        "interventions": {"complete": False, "events": []},
        "validation": {
            "candidate_commit": None,
            "tests": [{**test, "status": "unavailable", "reason": "not yet observed"}
                      for test in task["acceptance_tests"]],
            "quality": [{"criterion": criterion, "status": "unavailable", "reason": "not yet reviewed"}
                        for criterion in task["quality_criteria"]],
        },
        "review": {"candidate_commit": None, "reviewer_id": None, "independent": False,
                   "verdict": "unavailable", "reason": "not yet reviewed"},
        "cost": {"status": "unavailable", "reason": "no complete attributable cost evidence"},
        "sources": {section: [] for section in ("execution", "interventions", "validation", "review", "cost")},
    }


def report(plan, plan_path, records, repo):
    cells = {}
    paths_by_cell = {}
    rejected = []
    for record_path in records:
        key = None
        run = None
        try:
            index = load(record_path)
            fields(index, "schema context record")
            require(index["schema"] == "workbench_record_v1", "unsupported record schema")
            ctx = index["context"]
            expected = context(plan, plan_path, ctx["task_id"], ctx["product"], ctx["repetition"])
            require(ctx == expected, "record/plan binding mismatch")
            key = (ctx["task_id"], ctx["repetition"], ctx["product"])
            path = checked_reference(index["record"], Path(record_path).parent, plan["evidence_kind"])
            run = load(path)
            require(isinstance(run, dict), "run must be an object")
            require(all(run.get(field) == value for field, value in ctx.items()), "record/run context mismatch")
            cell = validate_run(run, plan, plan_path, path.parent, repo)
            if cell["status"] == "unverifiable":
                rejected.append({"record": str(record_path), "reason": "; ".join(cell["failure_reasons"])})
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
            cell = {"status": "unverifiable", "accepted": False, "failure_reasons": [str(error)]}
            if isinstance(run, dict) and isinstance(run.get("execution"), dict):
                cell["reported_status"] = run["execution"].get("status")
                cell["reported_failure_reasons"] = run["execution"].get("failure_reasons")
            rejected.append({"record": str(record_path), "reason": str(error)})
        if key is not None:
            paths_by_cell.setdefault(key, []).append(str(record_path))
            if key in cells:
                cell = {"status": "unverifiable", "accepted": False,
                        "failure_reasons": ["duplicate cell: all competing records rejected"],
                        "competing_records": paths_by_cell[key]}
                rejected.append({"record": str(record_path), "reason": "duplicate cell"})
            cells[key] = cell
    rows = []
    comparable = 0
    for task in plan["tasks"]:
        for repetition in range(1, plan["repetitions"] + 1):
            arms = {arm: cells.get((task["id"], repetition, arm), {
                "status": "missing", "accepted": False, "failure_reasons": ["no retained record supplied"]})
                    for arm in ARMS}
            matched = all(arms[arm]["status"] not in ("missing", "unverifiable") for arm in ARMS)
            if matched and arms["mars"]["checkout"] == arms["orca"]["checkout"]:
                matched = False
                pair_reason = "arms must use separate starting checkouts"
            else:
                pair_reason = None if matched else "missing or unverifiable arm"
            if matched:
                first, second = (arms[arm] for arm in plan["arm_order"])
                if timestamp(first["started_at"]) > timestamp(second["started_at"]):
                    matched = False
                    pair_reason = "execution order differs from registered arm_order"
                elif timestamp(first["finished_at"]) > timestamp(second["started_at"]):
                    matched = False
                    pair_reason = "arm executions overlap; serial execution required"
            comparable += int(matched)
            rows.append({"task_id": task["id"], "repetition": repetition, "matched": matched,
                         "pair_rejection_reason": pair_reason, "arms": arms})
    summaries = {}
    for arm in ARMS:
        all_cells = [row["arms"][arm] for row in rows]
        known = [cell for cell in all_cells if cell["status"] not in ("missing", "unverifiable")]
        accepted = sum(cell["accepted"] for cell in known)
        interventions = sum(cell["human_interventions"] for cell in known)
        complete = len(known) == len(all_cells)
        cost_complete = complete and all(cell["cost_usd"] is not None for cell in known)
        summaries[arm] = {
            "scheduled": len(all_cells), "attempted_verified": len(known),
            "completed_independently_accepted": accepted,
            "completed_over_attempted": {"numerator": accepted, "denominator": len(known)},
            "missing": sum(cell["status"] == "missing" for cell in all_cells),
            "unverifiable": sum(cell["status"] == "unverifiable" for cell in all_cells),
            "observed_human_interventions": interventions if known else None,
            "human_interventions_per_accepted_change": (
                {"numerator": interventions, "denominator": accepted} if complete and accepted else None),
            "observed_elapsed_seconds": sum(cell["elapsed_seconds"] for cell in known) if known else None,
            "total_elapsed_seconds": sum(cell["elapsed_seconds"] for cell in known) if complete else None,
            "total_cost_usd": sum(cell["cost_usd"] for cell in known)
                if cost_complete else None,
            "cost_unavailable_reason": None if cost_complete else
                "one or more scheduled cells are missing, unverifiable or explicitly unpriced",
            "records_complete": complete,
        }
    return {"schema": "workbench_report_v1", "experiment_id": plan["experiment_id"],
            "plan_sha256": digest(Path(plan_path).read_bytes()), "declared_inputs": plan,
            "evidence_kind": plan["evidence_kind"], "notice": NOTICE,
            "eligible_for_production_or_default_decisions": False,
            "superiority_established": False, "matched_pairs": comparable,
            "scheduled_pairs": len(rows), "summaries": summaries, "pairs": rows,
            "rejected_records": rejected}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, epilog=NOTICE)
    sub = parser.add_subparsers(dest="action", required=True)
    check = sub.add_parser("validate", help="validate a frozen plan and local base commit only")
    capture = sub.add_parser("snapshot", help="capture a clean starting checkout before a run")
    template = sub.add_parser("template", help="write an unmeasured run form; blanks cannot be recorded")
    record = sub.add_parser("record", help="verify a normalized run and write a hash-bound index")
    summarize = sub.add_parser("report", help="report every scheduled cell; reject unverifiable pairs")
    ref = sub.add_parser("hash", help="print a local artifact reference; does not certify its contents")
    ref.add_argument("artifact", type=Path)
    for command in (check, capture, template, record, summarize):
        command.add_argument("plan", type=Path)
        command.add_argument("--repo", type=Path, required=True, help="local Git object repository; never launches a product")
    for command in (capture, template, record):
        command.add_argument("--output", type=Path, required=True, help="new JSON path; existing files are refused")
    for command in (capture, template):
        command.add_argument("--task", required=True)
        command.add_argument("--product", choices=ARMS, required=True)
        command.add_argument("--repetition", type=int, default=1)
    record.add_argument("run", type=Path, help="normalized workbench_run_v1 JSON; see docs/WORKBENCH_COMPARISON.md")
    summarize.add_argument("records", nargs="*", type=Path, help="workbench_record_v1 indices, including failed runs")
    args = parser.parse_args(argv)
    try:
        if args.action == "hash":
            output = reference(args.artifact)
        else:
            plan = load(args.plan)
            validate_plan(plan, args.repo)
            if args.action == "validate":
                output = {"valid": True, "plan_sha256": digest(args.plan.read_bytes()), "notice": NOTICE}
            elif args.action == "snapshot":
                output = {"schema": "workbench_start_v1",
                          "context": context(plan, args.plan, args.task, args.product, args.repetition),
                          "snapshot": snapshot(args.repo, plan)}
                write(args.output, output)
            elif args.action == "template":
                context(plan, args.plan, args.task, args.product, args.repetition)
                output = draft_run(plan, args.plan, args.task, args.product, args.repetition)
                write(args.output, output)
            elif args.action == "record":
                run = load(args.run)
                validate_run(run, plan, args.plan, args.run.parent, args.repo)
                ctx = context(plan, args.plan, run["task_id"], run["product"], run["repetition"])
                output = {"schema": "workbench_record_v1", "context": ctx, "record": reference(args.run)}
                write(args.output, output)
            else:
                output = report(plan, args.plan, args.records, args.repo)
        print(json.dumps(output, indent=2, allow_nan=False))
        return 1 if args.action == "report" and (
            output["matched_pairs"] != output["scheduled_pairs"] or output["rejected_records"]) else 0
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"workbench evaluation refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
