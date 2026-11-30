# Operator Sessions

The MACO Workbench desktop **Sessions** route (`#/sessions`) controls a prepared,
persistent MACO workbench over the installed OS SSH client. Existing account,
provider, relay, router, settings, and Orca Workbench (`#/workbench`) routes remain
available. Sessions does not
select an account, handle credentials, install MACO, modify SSH/system settings,
open a public listener, or publish changes.

## Operator preparation

An operator must first prepare a **non-root Linux** persistent MACO installation,
its exact repository worktree, and an approved trusted machine-global config.
The existing systemd user manager must have the reviewed MACO environment and
`Linger=yes`. The service checks persistence; the desktop does not enable it.
Logout/window-close persistence depends on that manager. Host reboot persistence
is not provided.

Configure the existing OS SSH alias **`maco-workbench`** outside this app to reach
that operator account. Host keys must already be verified in the operator's SSH
configuration; noninteractive authentication must already work. The app never
reads/copies credentials or supplies passwords. On Unix it invokes `/usr/bin/ssh`;
on Windows it invokes the OS `System32/OpenSSH/ssh.exe` under `SystemRoot`, not a
renderer-supplied executable or PATH lookup. Windows connects directly using OS
OpenSSH; no WSL command or renderer transport configuration is accepted.

The remote account's trusted PATH must resolve **`maco-workbench-session`** to an
operator-reviewed wrapper. This fixed program accepts no desktop arguments and
executes the installed v1 adapter with **fixed approved configuration**, for
example (paths are examples for an already prepared installation):

```sh
#!/bin/sh
exec /usr/bin/python3 /opt/maco/scripts/workbench-session.py \
  --repo /srv/operator/project \
  --github-repo Example/Project \
  --maco /opt/maco/bin/maco \
  --state-dir /srv/operator/workbench-state \
  --machine-global-config /srv/operator/maco/machine-global.json \
  --machine-global-runtime-root-id runtime
```

Do not forward `"$@"`, select config from desktop input, print banners on stdout,
or accept shell text/URLs/environment overrides. Protect the wrapper, adapter,
MACO executable, config, and ancestor directories against untrusted modification.
Use the reference protocol's owner-controlled, non-symlink, single-link file and
private-state rules. MACO/config/state must be outside the target worktree. The
persistent state directory pins UID, repository, installation, and config
identity. Keep the same alias, wrapper config, and state domain when reconnecting.
Do not replace them or delete the registry to bypass an uncertain dispatch.

Reference specification used for this implementation:
`docs/WORKBENCH_SESSIONS.md` in the assigned run-service worktree
(`/home/testuser/repos/github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/.worktrees/orca-run-service-primary`).
It describes all host prerequisites, filesystem custody rules, and service-side
admission and identity checks. This page is not an instruction for the app to
install software or configure a user's host.

## Transport boundary

The renderer has one typed IPC command, `session_request`, with an allowlist:

- `start`: stable `request_id` and exactly one task or `{owner, repo, number}` issue.
- `list`: no fields.
- `status` and `cancel`: a validated `wb-<32 lowercase hex>` run ID.

Unknown commands/fields, invalid IDs, invalid issues, oversized tasks, and mixed
task/issue starts are refused natively before spawning SSH. Tasks contain
1–65536 UTF-8 bytes of goal data; they never become executable argv. Issue
numbers are integers from 1 through 2147483647. The remote adapter checks the
issue against both configured scope and Git origin. Neither the app nor adapter
fetches or authenticates the issue contents; issue access can fail in MACO.

Only JSON stdin carries request data. Native code adds integer `version: 1`.
The fixed SSH argv uses `-T`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, a
10-second connection timeout, bounded keepalives, `ClearAllForwardings=yes`, and
`PermitLocalCommand=no`, followed by the existing alias and fixed program. No
renderer URLs, SSH flags, shell commands, model/runtime choices, paths, or remote
program arguments cross this boundary. The existing OS SSH config is trusted
operator configuration; the desktop does not read or change it.

Each exchange has a 45-second overall deadline, 1 MiB stdin/stdout ceilings, and
a 64 KiB stderr ceiling, with at most four concurrent native exchanges. On timeout
or IO failure the app kills/reaps its SSH child, **not the persistent remote run**.
There is no automatic reconnect loop, cancellation, retry, or fresh launch.
Raw SSH stderr, arbitrary service error messages, task/config bytes, and raw
MACO reports are never returned to the renderer. Native code returns a typed,
bounded projection of run facts and recognized capabilities, or a safe structured
error (`code`, `message`, `ambiguous`, optional validated `run_id`). Protocol
version, command/result shape, known states, and requested run identity are
checked before projection. Failed/unknown runs remain real outcomes even when
`ok:true` acknowledged the request.

## Starting, recovery, and cancellation

Choose **Operator task** or **Scoped GitHub issue**. Start is enabled after a
successful connection advertises start support. Before IPC, the app saves one
random request ID and its exact payload in local app storage. Pending goal text
is plaintext recovery data; omit secrets. If saving fails, the app does not send
the start. Malformed/unavailable recovery storage blocks new starts.

After timeout, disconnect, refusal, or uncertain acknowledgement, **Reconnect
pending start** resends exactly that request. It never generates a replacement
key. New starts and edits are disabled while this request is pending. Reopening
loads this recovery record and observes the remote list and last selected run;
it never automatically sends a start. Once a start returns a run, the app saves
that run ID and removes the pending payload. Storage failure during acknowledgement
retains the original record for investigation/recovery. Do not clear app storage
or use a second client to bypass an unresolved start. The server's durable request
registry is authoritative and additionally deduplicates equivalent goals.

**Refresh sessions** reads the configured state domain and the selected status.
Selecting a session refreshes its status. **Reconnect run** accepts an existing
run ID, including after using another client. List/status failures are shown and
previous data is marked stale. There is no polling and displayed observations
can become stale between refreshes. `unknown` requires operator investigation;
it never implies dispatch failed and never enables relaunch or cancellation.

**Cancel session** first opens a confirmation naming the run and explaining side
effects. Only confirming sends `cancel`. The remote service verifies the unit
identity and stops that run's unit/cgroup. An IPC error does not establish that
cancellation succeeded; refresh to reconcile. Terminal runs cannot be cancelled
from the UI. Artifacts remain and side effects are not rolled back.

## Results and capability limits

The details show service state/result, raw systemd wait-code/status, submission
exit code, MACO status availability/lifecycle, and authenticated source report
success where provided. Wait code `1` means normal exit; `2`/`3` mean signal
termination. A service is displayed as completed successfully only with a terminal
observation, normal zero exit, and successful service result. Submission exit 0
is not task completion. Source report success is explicitly separate from the
service outcome of the full follow-up cascade. Stopped is not success or rollback.

Created/started/finished times are shown only if the protocol provides valid
RFC 3339 timestamps. The current reference v1 adapter does not supply these;
the screen says so. **Last observed locally** is a client observation timestamp,
not a run start or finish time. Terminal facts persisted by the service may
survive unit garbage collection; an unobserved result lost at reboot stays unknown.

The screen displays server-advertised start/cancel support and describes the
limits of correction, retry, review, and publication. Live correction is
unsupported. Safe finalization retry and evidence-only re-audit are described
when advertised but require the existing operator tools; this screen and IPC do
not expose those operations. There is no generic worker rerun, runtime/model
selection, merge, approval, or publication action.

## Focused validation

```sh
cd account-manager
npm run typecheck
npm run build
npm test
cargo test --manifest-path src-tauri/Cargo.toml --no-default-features session_client
cargo check --manifest-path src-tauri/Cargo.toml --all-targets
cargo test --manifest-path src-tauri/src/ipc-tests/Cargo.toml
cargo build --manifest-path src-tauri/Cargo.toml --features custom-protocol --bin coding-agent-manager
```

Frontend tests use mocked Tauri IPC and in-memory browser storage. Native tests
exercise request validation, fixed SSH arguments, bounded IO, protocol refusals,
identity checks, and safe output projection using local fixtures. They do not
connect to SSH, launch agents/models, access credentials, or change system settings.
Unix pipe fixtures require `/usr/bin/python3` and use only its standard library.
The isolated `src-tauri/src/ipc-tests` harness enables Tauri's mock runtime without
changing production dependencies. It invokes the same generated handler returned
by `commands::invoke_handler` and installed by `commands::run`, verifies native
validation and argument deserialization, and checks existing command registrations
with missing arguments/state so they cannot switch accounts or launch anything.
Transport fixtures assert the exact JSON stdin for task, issue, status, and cancel,
including native `version: 1` insertion. The frontend entry-point test boots the
actual `main.tsx` hash router and navigates all routes with mocked read-only IPC.
Live SSH, desktop webview behavior, lingering/systemd admission, and provider-backed
MACO execution require separate validation on a prepared operator installation.
