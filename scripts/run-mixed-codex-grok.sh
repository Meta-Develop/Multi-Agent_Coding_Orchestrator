#!/usr/bin/env bash
set -euo pipefail

# Required exported inputs; machine-global.json and the user session already exist.
: "${mars:?Set mars to the absolute path of mars built from the reviewed checkout with top-level plan and run}"
: "${repo:?Set repo to the target repository}"
: "${base:?Set base to the directory containing machine-global.json}"
: "${run_id:?Set run_id to a fresh run id}"
: "${OUT:?Set OUT to the output directory}"
: "${XDG_RUNTIME_DIR:?Export XDG_RUNTIME_DIR}"
: "${DBUS_SESSION_BUS_ADDRESS:?Export DBUS_SESSION_BUS_ADDRESS}"
: "${MARS_GROK_BIN:?Export MARS_GROK_BIN}"
: "${codex_executable:?Export codex_executable as the canonical trusted Codex executable}"

mars=$(realpath -- "$mars")
repo=$(cd -- "$repo" && pwd -P)
base=$(cd -- "$base" && pwd -P)
test -x "$mars"
test -f "$base/machine-global.json"
mkdir -p -- "$OUT"
OUT=$(cd -- "$OUT" && pwd -P)
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)

# Older builds route unknown verbs to literal execution. Query only root help
# and require both entries in its top-level command list before issuing verbs.
if ! "$mars" --help >"$OUT/mars-help.txt" 2>"$OUT/mars-help.stderr" ||
  ! awk '
    in_commands && !/^  / { exit }
    /^Commands:$/ { in_commands = 1; next }
    in_commands && /^  plan([[:blank:]]|$)/ { plan = 1 }
    in_commands && /^  run([[:blank:]]|$)/ { run = 1 }
    END { exit !(plan && run) }
  ' "$OUT/mars-help.txt"; then
  echo 'Mixed-plan CLI preflight failed. Root --help must advertise top-level plan and run commands. Inspect mars-help.txt and mars-help.stderr, and use mars built from the reviewed checkout.' >&2
  exit 1
fi

# Durable state binds the exact config bytes. Fail before any provider launch
# if a reserialized copy points at an already-bound shared state domain.
if ! "$mars" machine-global status --config "$base/machine-global.json" --json \
  >"$OUT/machine-global-status.json" 2>"$OUT/machine-global-status.stderr"; then
  cat -- "$OUT/machine-global-status.stderr" >&2
  echo 'Machine-global preflight failed. For a config mismatch, copy the established shared config byte-for-byte; do not reserialize it or reset its durable state.' >&2
  exit 1
fi

# The positional plan accepts an absolute path. Keep inputs outside the target
# repository so staging them does not dirty its primary worktree. Grok 4.6/xhigh
# uses the bundled prior; no --prior-data file or credentials need copying.
plan_dir=$(mktemp -d "$base/mixed-codex-grok-input.XXXXXXXX")
install -m 0600 -- "$script_dir/../examples/supervise/mixed-codex-grok-plan.json" "$plan_dir/plan.json"

# A plan parser alone can accept opaque notes from a newer checkout. Probe the
# same executable's goal lowering as well, before launching any native runtime.
"$mars" --version >"$OUT/mars-version.txt"
sha256sum -- "$mars" >"$OUT/mars-sha256.txt"
"$mars" plan "$plan_dir/plan.json" --repo "$repo" --json \
  >"$OUT/checked-plan.json" 2>"$OUT/checked-plan.stderr"
python3 - "$plan_dir/plan.json" "$plan_dir/goal.md" <<'PYGOAL'
import json
import pathlib
import sys

plan = json.loads(pathlib.Path(sys.argv[1]).read_text())
pathlib.Path(sys.argv[2]).write_text(plan["task"], encoding="utf-8")
PYGOAL
"$mars" plan --from-goal "$plan_dir/goal.md" --repo "$repo" --json \
  >"$OUT/generated-plan.json" 2>"$OUT/generated-plan.stderr"
python3 - "$plan_dir/plan.json" "$OUT/checked-plan.json" "$OUT/generated-plan.json" <<'PYCOMPAT'
import hashlib
import json
import pathlib
import sys

def contract_shape(plan):
    assignments = plan["assignments"]
    if not isinstance(assignments, list) or len(assignments) != 1:
        raise ValueError("expected exactly one direct execution worker; got "
                         f"{len(assignments)} assignments (paired/coordinator lowering is incompatible)")
    worker = assignments[0]
    if (worker["phase"], worker["role"], worker["role_category"]) != (
        "execution", "worker", "non_delegating_terminal_worker"
    ) or worker.get("worker_assignments"):
        raise ValueError("expected a direct non-delegating execution worker")
    notes = worker["notes"]
    if not isinstance(notes, str) or not notes.startswith("mars-preclaim-v1:"):
        raise ValueError("missing typed worker verification contract")
    directive = json.loads(notes.removeprefix("mars-preclaim-v1:"))
    if not isinstance(directive, dict) or set(directive) != {"verification_contract"}:
        raise ValueError("expected a verification contract without overrides")
    contract = directive["verification_contract"]
    binding = contract["execution_assignment"]
    for field in ("id", "phase", "role", "role_category"):
        if binding[field] != worker[field]:
            raise ValueError("verification contract is not bound to the worker")
    if binding["task_sha256"] != hashlib.sha256(worker["task"].encode()).hexdigest():
        raise ValueError("verification contract task digest mismatch")
    if not plan["resolved_routing_policy"] or not plan["task_routing_assessment"]:
        raise ValueError("missing replayable routing assessment")
    return {field: worker[field] for field in (
        "phase", "role", "role_category", "task", "assigned_paths"
    )}, contract["kind"], contract["assigned_path"]

def routing_shape(plan):
    policy = plan["resolved_routing_policy"]
    assessment = plan["task_routing_assessment"]
    if assessment["policy_sha256"] != policy["sha256"]:
        raise ValueError("routing assessment policy SHA-256 does not match the resolved policy")
    # Declaration digests bind assignment ids, which goal lowering may rename.
    # Compare the policy identity, provenance, and every derived feature instead.
    return (policy["sha256"], policy["source"], assessment["provenance"],
            assessment["features"])

try:
    authored, checked, generated = [json.loads(pathlib.Path(arg).read_text()) for arg in sys.argv[1:]]
    expected = contract_shape(authored)
    expected_routing = routing_shape(authored)
    for label, plan in (("checked plan", checked), ("goal lowering", generated)):
        try:
            if contract_shape(plan) != expected:
                raise ValueError("differs from the documented direct worker contract")
            if routing_shape(plan) != expected_routing:
                raise ValueError("differs from the documented routing policy, provenance, or features")
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{label}: {error}") from error
except (KeyError, TypeError, ValueError) as error:
    sys.exit(f"Mixed-plan compatibility preflight failed: {error}. Rebuild mars from the reviewed checkout with an explicit --manifest-path; inspect mars-version.txt. No runtime was launched.")
PYCOMPAT

# --scope waits for mars and propagates its exit status. exec preserves it here.
exec systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- \
  "$mars" run "$plan_dir/plan.json" \
    --runtime codex --repo . --run-id "$run_id" --runtime-bin "$codex_executable" \
    --additional-runtime-bin "grok=$MARS_GROK_BIN" \
    --machine-global-config "$base/machine-global.json" \
    --machine-global-runtime-root-id runtime --json \
    >"$OUT/run.json" 2>"$OUT/run.stderr"
