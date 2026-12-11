# Supervised SSH qualification

Status: **not qualified**. The shipped Linux lifecycle client/helper and operator
trust loader support a bounded **candidate-only** CLI route, explicit peer
placement, private Git bundle transfer, isolated coordinator candidate import and
terminal cleanup. Native provider admission, trusted usage recapture, and
acceptance through the supervisor's validation and independent review gates
remain open. Physical two-host qualification is pending. Deterministic transport
tests use the local helper and make no provider calls.

The atomic command SSH client uses a different protocol and is not a source of
supervised lifecycle receipts. Only its fixed OpenSSH option construction is reused.

## Explicit peer placement

An operator-authored assignment (including a nested Worker) may declare:

```json
{
  "runtime": "codex",
  "role_category": "non_delegating_terminal_worker",
  "placement": {
    "peer_id": "reviewed-target",
    "runtime": "codex",
    "role_category": "non_delegating_terminal_worker"
  }
}
```

Omitting placement/executor preserves local-first execution. Placement and executor
are mutually exclusive. The selected peer must have an exact trusted SSH target;
missing, ambiguous, stale, zero-capacity or runtime/role-ineligible peers refuse
without another peer or Local fallback. Placement requires explicit matching
assignment runtime and role category and survives plan normalization.

The corresponding target in the private `--ssh-trust` capability may contain
`peer_admission`, authored from coordinator-verified observations:

```json
{
  "host_key": "ssh-ed25519 REPLACE_WITH_REVIEWED_PUBLIC_KEY",
  "key_generation": 1,
  "advertised_at": 1800000000,
  "expires_at": 1800000030,
  "effective_capacity": 1,
  "runtimes": ["codex"],
  "role_categories": ["non_delegating_terminal_worker"],
  "qualifications": [{
    "runtime": "codex",
    "role_category": "non_delegating_terminal_worker",
    "qualified_at": 1800000000,
    "expires_at": 1800003600
  }]
}
```

These timestamps are illustrative and will expire. Admission is a coordinator
capability, never a peer self-report or plan field. The public key must match the
single literal host entry in the pinned known-hosts file. Qualification authorizes
only each exact runtime/role pair and has a one-hour maximum age. For a live
target, capacity comes from the authenticated probe and has a 30-second maximum
age. The startup advertisement is used for snapshot selection. An already
submitted attempt retains its original custody for reconciliation,
cancellation, collection and cleanup. Fresh capacity is not a native-runtime or
provider-admission qualification. Existing explicit SSH targets remain usable
without peer admission; they retain the same candidate-only acceptance gate.

Explicit peer placement also requires `peer_capacity_probe` on that same trusted
target, for example:

```json
{
  "peer_capacity_probe": {
    "expected_host_name": "reviewed-host",
    "remote_disk_path": "/srv/mars",
    "remote_evidence_file": "/srv/mars-private/capacity-evidence.json"
  }
}
```

The lifecycle client queries the pinned helper before staging and again immediately
before every new launch. The helper reads local capacity before opening
any lifecycle lock or creating state. Its evidence file must satisfy the local
capacity probe's ownership, freshness, activity and qualification checks; omission
produces zero capacity. A missing probe, unavailable host, stale report, protected
or busy activity, or mismatched runtime/role pair refuses launch. The frozen
coordinator qualifications remain required. A refusal after staging discards only
the exact proven-unlaunched workspace. Reconciliation of an already submitted
launch preserves its original custody and does not require another probe.

## Repository transfer and candidate import

For fresh assignments, `run --ssh-trust` pins the current commit and
sends a self-contained v2 Git bundle with one deterministic, parentless snapshot
of its tree. It preserves committed file bytes and executable modes. It omits Git
history, local configuration, hooks, object alternates, credentials, and dirty
index and worktree changes. Symlinks, gitlinks, reserved metadata and credential
paths, and ambiguous cross-platform paths refuse before launch.
Fresh snapshots allow 2 MiB per file, 2,048 regular files and 48 MiB of decoded
source, with an 8 MiB packed bundle cap and a 64 MiB protocol frame cap. Reviewed
SSH transport limits can tighten those bounds. Before indexing, the helper
streams every packed object through fixed-size buffers. It caps each decoded
stream and each delta result at 4 MiB and charges streams and delta results
against a 96 MiB aggregate limit. Validation and index progress share a 10-second
deadline. The selected tree still has its own file, count and byte limits.
Recovery of submitted work uses predecessor staging only when it reproduces the
authenticated checkpoint request.
An updated helper can discard a confirmed predecessor stage using the
authenticated journal's session, workspace, and launch key even when the old
input bytes are unavailable. A launch intent prevents this discard.

The helper atomically reserves a fresh mode-0700 assignment directory keyed by
the immutable stage identity. It initializes an independent ODB, fetches only the
bundle's pinned assignment ref and materializes validated blob bytes without Git
checkout hooks or filters. No clone hard links, shared worktrees, ambient remotes
or network fetch are used. The candidate process can inspect the isolated Git
metadata read-only; only its workspace/output roots are writable.

The supervisor stages declared report schemas as read-only inputs and maps
journal output paths into the assignment directory. Collection returns a bounded
binary-capable patch and declared candidate outputs. The result, event stream,
and any collected worker journals remain untrusted candidate artifacts.
The coordinator uses its **held immutable staging manifest**, rather than rereading
mutable source or accepting a peer-reported base, to rebuild that patch. It checks
both sides of every diff against declared collection paths, applies the complete
patch to the pinned tree, and independently rejects path escapes, metadata edits,
symlinks, gitlinks, special modes, conflicts and size/count excesses. Binary
streams are first inflated into fixed-size buffers using the already locked zlib
dependency; both declared expansion and delta source/result sizes are checked
before libgit2 applies them. A compressed patch cannot authorize an unbounded
allocation.

A successful import publishes the review candidate atomically, without replacement.
The persisted workspace lives at
`<git-common-dir>/maco/ssh-candidates/<collection-key>/workspace/` in the repository's
private `0700` `maco` store, outside disposable capture scratch and sealed run-artifact
manifests. For legacy layouts, the durable SSH execution journal lives at
`<git-common-dir>/maco/state/supervised-ssh-v1`. After repository state has been
migrated, the journal lives in the repository's state namespace under the selected
external `repository_state_root`.
The candidate's private `candidate.json` binds the peer ID, collection/manifest/patch digests,
pinned snapshot commit and derived candidate tree. Receipt fields contain no raw
endpoint or IP address. For successful imports, every reentry verifies the receipt
and worktree against the frozen inputs before cleanup, including after a recorded
import or cleanup. Missing or drifted imported candidates refuse recovery and are
never recreated. Rejected imports retain authenticated collection and rejection
proof for cleanup reconciliation even when no candidate was published.
Git objects, index, materialized
files and receipt are flushed before publication. A crash before publication may
leave a private staging directory; it is never reused as a candidate or mistaken
for accepted output.

The authenticated collection journal persists before import. Candidate-only
`candidate_held` and `candidate_rejected` barriers remain distinct from
`candidate_recaptured`; they grant cleanup only and cannot create native evidence.
If writing the journal is interrupted, recovery compares the next collection
reply with the authenticated prefix already held by the coordinator. A changed
reply retains custody for reconciliation. Current readers support older byte-array
chunks. Older binaries cannot read newly written text chunks.
Terminal cleanup runs after durable import or a recorded import refusal. It uses
inode-bound, no-follow deletion of this assignment's files and keeps bounded
identity/cleanup tombstones for exact-key recovery. Partial staging failures clean
only their reserved inode. Prelaunch cancellation can discard a staged workspace;
the helper refuses discard whenever any launch intent exists, including a lost
launch reply, and records a tombstone prohibiting subsequent launch. Lost cleanup
replies remain uncertain and are reconciled with the identical attempt. Unknown
launch/native cancellation custody always retains the workspace. A collection
failure also retains remote files until a bounded collection can be persisted;
it is never treated as successful cleanup.
For a terminal scope violation, the updated helper can return an identity-bound
rejection with no artifact payload. The coordinator persists the rejection before
requesting cleanup and refuses candidate import.

A failed attempt with confirmed terminal removal remains a launched attempt.
The supervisor releases its local scratch and records missing native provider
usage in the run budget. For explicitly placed model-bearing work, the
coordinator requires a shared-account route for the selected runtime before
claiming admission. On completion, failure or cancellation, it requests
settlement using the original reservation. The authority settles only final
usage supplied by its trusted observer. Identical requests replay the same
receipt. If final usage is unavailable, the reservation stays charged against
the shared account. The peer journal never supplies a settlement amount.

## Operator trust

An assignment may explicitly select `{"kind":"ssh","target":{...}}`. Omission
keeps local execution. Plan data cannot load trust, install a transport, or change
credentials. Before using `mars run PLAN --ssh-trust TRUST.json`, check that
the selected binary's `--help` lists `run` as a top-level command. The command
loads operator capabilities before parsing the plan. Unknown/mismatched targets
refuse without Local fallback. Attached messaging, hosted pre-action review,
non-Codex adapters, and additional native runtime capabilities remain unsupported.

Create a private regular JSON file (mode 0600, owned by the invoking user), with
no symbolic-link ancestors or hard links. Parent directories must not be writable
by other users, except a sticky temporary-directory ancestor. Use existing,
reviewed credentials only. Do not generate keys or modify authorized_keys for this
qualification. Example shape (replace all example values with reviewed values):

```json
{
  "version": 1,
  "ssh_binary": "/usr/bin/ssh",
  "targets": [{
    "target": {
      "host_id": "reviewed-target",
      "endpoint": "reviewed.example.invalid",
      "user": "reviewed-user",
      "port": 22,
      "helper": "/opt/mars/bin/mars",
      "root": "/srv/mars/candidates"
    },
    "identity_file": "/operator/ssh/identity",
    "known_hosts_file": "/operator/ssh/known_hosts",
    "limits": {
      "max_workspace_entries": 1024,
      "max_workspace_bytes": 16777216,
      "max_file_bytes": 8388608,
      "max_stdout_bytes": 1048576,
      "max_stderr_bytes": 65536,
      "max_event_count": 1024,
      "max_event_bytes": 1048576,
      "max_request_bytes": 33554432,
      "max_receipt_bytes": 33554432,
      "connect_timeout_millis": 5000,
      "execution_timeout_millis": 15000,
      "cancellation_grace_millis": 1000,
      "poll_interval_millis": 50
    }
  }]
}
```

The plan's target must match host ID, endpoint, user, port, helper, and root
exactly. Identity and known-hosts paths are never accepted from a plan. Paths
containing OpenSSH expansion syntax (`$`, `%`, or `~`) are rejected, including
literal `${VARIABLE}` file names. All path components are opened without
following symlinks; ancestors must be owned by root or the invoking user and
must not be writable by others (apart from sticky temporary-directory ancestors).

The loader pins complete source-file identity (device, inode, size, owner, mode,
link count, nanosecond mtime/ctime) and a content digest. It rechecks both before
each exec. It copies the bounded validated bytes into anonymous, write-sealed
memfds; no credential bytes are printed, logged, or persisted on disk. OpenSSH
reads identity and known-hosts bytes through parent-owned `/proc/PID/fd/N` paths,
which remain held through child cleanup even if OpenSSH closes inherited FDs.
The executable is also a sealed snapshot and executes through an inherited
`/proc/self/fd/N`, so replacement between validation and exec cannot select
another image. A source change revokes subsequent calls until explicit reload.

OpenSSH receives `-F /dev/null`, `BatchMode=yes`, `StrictHostKeyChecking=yes`,
`IdentitiesOnly=yes`, `IdentityAgent=none`, explicit `-i` and
`UserKnownHostsFile`, disabled global known-hosts/DNS trust, disabled password and
keyboard-interactive authentication, one bounded connection attempt, no proxy,
no forwarding, and no TTY. The client removes agent/askpass/display environment
hooks. Data is sent on stdin, never interpolated into the remote command.

The local SSH transport requires a delegated cgroup-v2 scope. Run the coordinator
under `systemd-run --user --scope --quiet -p Delegate=yes ...`. Each call creates
a private child cgroup, attaches before exec, and uses `cgroup.kill` for all
remaining local descendants, including processes that call `setsid`. Stdin and
stdout are nonblocking. One absolute deadline covers validation, serialization,
child exit, pipe completion, decoding and cleanup. Source-file validation streams
SHA-256 in 16 KiB read/hash chunks and checks the same deadline between chunks
and ancestor-path steps; it never hashes a whole executable without interruption.
Snapshot copying and sealing occur only at trust load, before per-operation
deadlines start. Request serialization and frame copying also check bounded
chunks. A reserved part of that budget
is used for bounded reaping. A cleanup that cannot be proved by the deadline is
an uncertain transport failure; there are no pipe-reader/writer threads to join.
This cleanup never targets the actual remote workload.

Before recording stage or launch intent, the coordinator revalidates trust and
checks that it can create, inspect, kill and remove an empty private cgroup.
Missing delegation returns the `systemd-run --user --scope -p Delegate=yes` remedy
without a stage checkpoint or SSH child. Repair the prerequisite and retry the
same assignment identity. If a local prerequisite changes after preflight, a
bounded typed `NotStarted` result restores and persists the preceding retryable
state. After SSH starts, lost replies still require the original reconciliation
rules; they never become permission to relaunch.


Install the same reviewed binary on the remote host. Its root directory must
already exist, be canonical, owned by the remote user and mode 0700. The remote
Linux host must support the existing required user-systemd/cgroup-v2 containment
backend. The helper has no fallback to uncontained execution. Its current profile
is an offline workspace, with separate staged inputs and output directories;
networked provider execution requires a future reviewed runtime profile.
Runtime program names are literals (for example `codex`), not coordinator-local
absolute paths. A reviewed fixture can be installed as `ROOT/bin/codex` in a
private `bin` directory; otherwise the helper uses the fixed system PATH.

## Lifecycle contract

The fixed command is `mars __supervised-ssh-helper ROOT HOST_ID`. It accepts one
frame and emits one frame: eight magic bytes `MARSLC01`, an unsigned big-endian
64-bit JSON length, and exactly that many UTF-8 JSON bytes. Trailing bytes, unknown
fields, invalid scalar types, and over-limit frames are rejected. The global
frame ceiling is 64 MiB; the client further restricts request/reply sizes from
operator limits. Outgoing serialization stops at its cap before expanding the
rest of a value. Typed helper replies avoid a full `serde_json::Value` copy, and
patch appends check the remaining capacity before copying a line. Collection replies account for JSON byte-array expansion and
are revalidated against the policy's artifact/count limits before acceptance.

Operations are `stage`, `launch`, `status`, `wait`, `control`, `collect`, and
`cleanup`. They use the typed `SshTransport` request/receipt structures. Host,
run, assignment, attempt/nonce, staged-input digest, launch spec, output policy,
session, workspace, launch key, PID/PGID/start token bind every operation.
Stage keys name private sessions. The helper serializes requests with a root
lock, persists intent/receipts with fsync+rename, and never replays a submitted
launch. The detached runner retains native process ownership independently of
an SSH connection. Control requests signal its cancellation token; the existing
native backend performs TERM/grace/KILL/wait. Only verified native quiescence
produces a terminal receipt. A vanished runner without such a receipt remains
uncertain, even when its PID is absent.

A lost launch reply is queried, never relaunched. `NotFound` preserves uncertainty.
A lost collection reply reuses the same identity/key/policy and immutable saved
collection receipt. Stage uncertainty remains an operator gate. Cleanup removes
only that session's workspace after terminal collection and explicit coordinator
authorization; receipts/tombstones remain for exact-key reconciliation.

The coordinator journals authenticated intent before effects and commits bounded
collection chunks and their final digest before import. The CLI stages bounded
tracked files, the prompt, output schema and sibling report schemas. It maps the
result to a declared output and keeps native worker journals and messaging
capabilities on the coordinator. The coordinator verifies the patch against the
frozen bundle, imports it into an isolated review worktree and cleans up a
proven-terminal remote workspace. Native recapture and acceptance require
independent trusted evidence. Hidden runtime and credential-like tracked paths
are refused.

## Deterministic checks

On the assigned build lane, with no SSH host or provider:

```sh
lane-check s1 120 'cargo fmt --check'
lane-check s1 1200 'cargo clippy --locked --all-targets -- -D warnings'
lane-check s1 1200 'cargo test --locked --lib external_agent::executor'
lane-check s1 1200 'cargo test --locked --lib supervise::remote_execution'
lane-check s1 1200 'cargo test --locked --test supervised_ssh_lifecycle -- --test-threads=1'
```

The integration test runs the actual helper through a local fake SSH executable.
The simulated remote helper runs in a separate delegated scope, modeling another
host rather than escaping transport cleanup accidentally. Five permanent
`review_` probes cover the independently reproduced trust/deadline defects;
additional tests cover immutable snapshots and serialization/patch bounds.
It covers completion, bundle/fetch, isolated candidate import with original-source
preservation, exact-key reentry and cleanup, cancellation, lost launch/collection
replies, trust tampering/replacement/permissions, strict host-key arguments and
plan-only refusal. Unit tests also exercise binary patches, deletions, lying path
lists, traversal/metadata/symlink refusals, private staging, collision preservation,
safe prelaunch discard and admission expiry across launch reconciliation.

## Live operator gate (not yet qualified)

On 2026-12-11, a noninteractive SSH probe from the Windows coordinator reached
the second host's SSH service and received a tailnet policy denial for the
configured account. A WSL2 probe with strict host-key checking also received
a policy denial. The documented ephemeral guest route uses an inbound-deny
network policy and does not expose a guest SSH target. No guest was provisioned
and no second-host assignment was executed. These observations establish an
access blocker only. Injected transport and local-helper tests are separate
from physical two-host qualification.

Use only an already trusted second host and a disposable repository. No live
commands are part of deterministic testing. `MARS_BIN`, `SSH_PLAN`, `SSH_TRUST`,
`COORD_REPO`, `EVIDENCE`, `RUN_ID`, and machine-global binding values below are
reviewed operator inputs. Define `require_qualification_commands` from the
[shared qualification preparation](README.md) before using this recipe.
The current candidate-only route cannot pass the full
live acceptance gate; these commands exercise the available dispatch boundary:

```sh
require_qualification_commands "$MARS_BIN" || exit 1
"$MARS_BIN" run --dry-run "$SSH_PLAN" --repo "$COORD_REPO" --json > "$EVIDENCE/plan.json"
systemd-run --user --scope --quiet -p Delegate=yes "$MARS_BIN" run "$SSH_PLAN" --repo "$COORD_REPO" --run-id "$RUN_ID" \
  --ssh-trust "$SSH_TRUST" --runtime codex --codex-bin codex \
  --machine-global-config "$MACHINE_GLOBAL_CONFIG" \
  --machine-global-runtime-root-id "$RUNTIME_ROOT_ID" --json > "$EVIDENCE/run.json"
"$MARS_BIN" collect "$RUN_ID" --repo "$COORD_REPO" --json > "$EVIDENCE/collect.json"
```

The fixture must already be installed and emit bounded candidate data without
provider access. Completion imports a review candidate, removes the proven-terminal
remote workspace, and still ends at the native acceptance refusal. For
cancellation, use an operator-authored typed request bound to the live assignment:

```sh
"$MARS_BIN" steer submit "$CANCEL_REQUEST" --repo "$COORD_REPO" --json > "$EVIDENCE/cancel-first.json"
"$MARS_BIN" steer submit "$CANCEL_REQUEST" --repo "$COORD_REPO" --json > "$EVIDENCE/cancel-retry.json"
"$MARS_BIN" steer evidence "$RUN_ID" --repo "$COORD_REPO" --json > "$EVIDENCE/steering.json"
```

Lost-reply qualification currently has exact offline commands only:

```sh
lane-check s1 1200 'cargo test --locked --test supervised_ssh_lifecycle lost_launch_and_collection_replies_reuse_identity_without_relaunch -- --exact'
```

There is no production reply-loss switch. A live fault wrapper, immutable frozen
input recovery and scheduler accounting handoff must be reviewed before live
reply-loss/restart qualification. General `mars resume` continues to refuse
uncertain assignments; transport reconciliation alone cannot settle scheduling
or accept a candidate. Do not start a replacement run to bypass that refusal.

Full qualification still requires independent native provider usage/events,
containment, exact staged-source/session/start identity, one launch across reply
loss, terminal cancellation custody, durable collection before idempotent import,
trusted native local recapture before acceptance, no surviving owned workload,
and proof that unrelated workspaces were untouched. Candidate-only cleanup does
not satisfy that acceptance gate. No live qualification is claimed.

The remaining hard boundary is independent native provider/session/model/effort/
usage and process-tree/containment evidence bound to the exact staged source and
launch identity. Remote JSON/events, helper terminal receipts and a successfully
imported patch do not supply that authority. This route runs in an offline private
runtime home with no provider credentials/network capabilities; it deliberately
returns a refusal instead of manufacturing `ExternalAgentRun` evidence or native
flags. Scheduler/account settlement and general `mars resume` of an uncertain
assignment remain separate gates. Restart also requires identical coordinator
inputs; source drift fails closed rather than recovering a base from peer claims.
