# Operator Sessions

The MACO Workbench desktop **Sessions** route (`#/sessions`) controls a prepared,
persistent MACO workbench through an explicitly selected local WSL route on Windows
or the installed OS SSH client for cross-device reconnection. Existing account,
provider, relay, router, settings, and Orca Workbench (`#/workbench`) routes remain
available. Provider account operations stay on **Accounts**; validated local
project/worktree selection stays on **[Workbench](WORKBENCH.md)**. Each has its
own native state and does not require a connected Sessions route. Sessions does not
select an account, handle credentials, install MACO, modify SSH/system settings,
open a public listener, or publish changes.

## Choosing and connecting a route

Workbench's **Reusable task templates** link to `#/sessions?template=<shipped ID>`.
They prepare this same start form and never connect or start automatically. Task
recipes display fixed guidance and require an operator goal; the scoped issue
recipe uses the normal issue snapshot contract unchanged. **Start session** is
still the only template start action. Run instances, failed attempts, assigned-path
planning, candidate acceptance and recovery retain their ordinary Sessions identity.
See [template preferences and Orca management paths](WORKBENCH.md#reusable-templates-and-existing-workflows).

Open **Sessions**, choose **Session route**, then **Connect route**. **Discover
routes** refreshes availability without connecting. A fresh install has no route
selected. A previously connected route is offered again only if native discovery
still resolves it; reopening never connects, starts a guest, or submits a request.
**Connected** means a valid session-protocol response was received. An available
transport alone does not establish that the wrapper, Linux persistence, SSH alias,
or authentication is configured. Unavailable / not configured feedback links to
this guide, [installation and packaging](../../docs/PACKAGING.md), and the existing
[Linux operator quickstart](../../docs/OPERATOR_QUICKSTART.md).

On Windows, **Local WSL** choices come only from the system `wsl.exe --list
--quiet` registered-distribution listing. No online catalog, default guest,
registry guessing, account-service guest, or hardcoded distribution is selected.
The quiet listing is locale independent; native parsing accepts strict UTF-16
(including Windows UTF-16LE without a BOM) and UTF-8. A failed, oversized,
malformed, duplicate, or decorated listing is refused. No guest command runs during
discovery, including for stopped distributions. No install, login, systemd/linger,
SSH configuration, or provider selection occurs.

Explicitly connecting may start the chosen distribution. It must **already**
contain the supported non-root Linux operator installation, systemd user manager,
and either the private prepared entry or the legacy wrapper described below. WSL uses its
existing default Linux user; the app does not pick a user or run a login shell.
Native code re-lists registered names before each request, verifies the retained
exact name and system executable path, then executes only:

```text
<Windows system directory>/wsl.exe --distribution <exact registered name> --exec /usr/bin/python3 -I -c <embedded first-party dispatch>
```

The fixed dispatch preserves an existing trusted legacy wrapper, including its
nonzero result. With no wrapper it opens the private passwd-home
`~/.local/share/maco/workbench/entry.pyz` without symlinks and executes its verified
open file with fixed Python. There is no shell or renderer-selected guest program. Distribution names, paths, and
execution selection stay in native state; the renderer receives display labels,
opaque handles, and a non-secret verified binding. It sends the handle, binding,
and typed request; binding fields only compare identity and cannot select an executable.
Unknown handles, old callers without a handle, removed distributions, and changed
executables are refused before execution. Rediscovery drops removed choices.
The non-secret selected identity is remembered natively in app data after a
successful exchange, and is matched against fresh discovery on reopening. It
cannot override the fixed executable, wrapper, or arguments.

**Remote SSH** remains available on Windows and Unix for reconnecting from another
device. To observe the same logical run through WSL and SSH, both must target the
same Linux operator account, repository, wrapper configuration, and persistent
state directory. Connect the route, then use **Reconnect run** with the existing
run ID. Recover an uncertain start using **Reconnect pending start** and its
original request ID and payload on the original route. The saved request also pins
its native route identity and the service's opaque `s-<64 lowercase hex>` state-domain
identity. A different WSL distribution, SSH route, replacement configuration, or
state domain cannot receive that replay. Legacy pending starts without a verified
binding stay preserved and block submission; investigate them with operator tools.
Changing routes clears displayed observations and capabilities and requires another
explicit connection. It does not cancel a run or replace a pending start.

WSL CLI contract: Microsoft's [basic WSL commands](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)
documents quiet installed-distribution listing and explicit distribution selection.
Microsoft's [WSL CLI help](https://github.com/microsoft/WSL/blob/master/localization/strings/en-US/Resources.resw)
documents `--exec` for execution without the default Linux shell.

## Set up an existing WSL project from Sessions

Choose an installed **Local WSL** route. Its ordinary Sessions connection panel
shows **Set up an existing WSL project**. Enter the exact existing physical Linux
Git worktree path and exact GitHub `owner/repository`, then choose **Preview
project setup**. Preview can start that selected distro to verify local facts but
writes no installation/configuration, launches no models, and contacts no account
or network service. Every origin URL must match your entered scope.

Review the chosen distro, repository, GitHub scope, installed MACO, permanent entry,
configuration, data, runtime and claims paths. **Confirm project setup** rechecks
the same facts and preview ID, then writes the private persistent entry and its
registry/service nonce. The first list uses the returned service ID and the same
native route; a changed domain is refused. Editing the path/scope or selecting
another route discards the preview. Repeating the same confirmation is idempotent.
Unresolved start/action recovery disables setup and preserves its original binding.

The application embeds the first-party package builder, preparer, current combined
service and checked-in SOURCE manifest. No temporary checkout, user PATH change,
arbitrary executable/flags, account secret, or extra download is needed for GUI
preparation. MACO itself must already be installed: fixed locations are checked in
order `~/.local/bin/maco`, `/usr/local/bin/maco`, `/usr/bin/maco`; the preview names
the exact selected executable. An existing default machine-global config with one
runtime root is validated and pinned in place. An ambiguous config requires the
explicit operator package workflow in [the service guide](../../docs/WORKBENCH_SESSIONS.md).

Existing legacy routes keep precedence. Different private installation bytes or
project bindings are retained and refused, never overwritten or rebound. Setup
does not install tools, enable systemd/linger, change user-manager environment,
select accounts, publish, or start work. See the [prerequisites and package
layout](../../docs/WORKBENCH_SESSIONS.md#first-use-on-an-already-installed-linux--wsl-maco).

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
renderer-supplied executable or PATH lookup. The remote route uses OS OpenSSH;
the local route uses the trusted system WSL path resolver already used by the account transport. Neither accepts renderer
transport configuration.

The SSH route requires the existing noninteractive trusted Linux PATH to resolve
**`maco-workbench-session`** to an operator-reviewed wrapper (for example in
`/usr/local/bin`). This fixed program accepts no desktop arguments and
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

See the existing [packaging guide](../../docs/PACKAGING.md),
[operator quickstart](../../docs/OPERATOR_QUICKSTART.md), and
[MACO integration notes](MACO_INTEGRATION.md) for installation and supported Linux
runtime prerequisites. The wrapper and its fixed approved configuration must be
installed independently by the operator. This screen does not prepare a host.

## Transport boundary

The renderer uses `session_routes` for read-only discovery and `session_request`
with a native-issued route handle and this request allowlist:

- `start`: stable `request_id` and exactly one task or `{owner, repo, number}` issue.
- `list`: optional `after` run ID and integer `limit` from 1 to 100. The native
  response preserves `next_after`; **Load more sessions** appends at most ten pages
  per refresh (at most 1000 runs). Reconnect a specific run by ID beyond that bound.
- `status`, `cancel`, and `questions`: a validated `wb-<32 lowercase hex>` run ID.
- `preview`: run ID and exact source assignment ID.
- `answer`: run ID, exact `pq-<64 lowercase hex>` question ID, request ID, and
  `{confirmed:true, paths, verification_target, task}`. Scope is 1–16 distinct
  canonical tracked files, with an existing verification target among them;
  goal data is 1–4096 UTF-8 bytes. The service authors and verifies the plan.
- `correction`: run/assignment/request IDs and 1–4096 UTF-8 bytes of text. Native
  transport is typed, but the GUI does not enable submission without eligible
  target discovery from the service.
- `review`: run/assignment/request IDs for evidence-only re-audit.
- `retry`: run/request IDs for native safe finalization only.
- `apply`: run/request IDs and exact `p-<64 lowercase hex>` stored preview ID.

These contracts were read using `git show` at the exact producer head, including
`scripts/workbench-session.py`, `scripts/tests/test_workbench_session.py`,
`test_workbench_actions.py`, `test_workbench_questions.py`,
`test_workbench_issues.py`, and `docs/WORKBENCH_SESSIONS.md`. Unknown capability
strings remain disabled. The route-binding extension checks `expected_service_id` before service admission
or idempotency lookup. Each successful envelope includes `service_id`, derived from
a durable private state nonce, operator/installation/configuration bindings, and
repository/state-directory identities. Native IPC takes a separate typed `binding`
for all operations after initial list; it compares the route locally and inserts
the expected identity into the wire request. Older services cannot authorize new
desktop starts. All advanced producer action bindings and policies remain intact.

Unknown commands/fields, invalid IDs, invalid issues, oversized tasks, and mixed
task/issue starts are refused natively before spawning a session transport. Tasks contain
1–65536 UTF-8 bytes of goal data; they never become executable argv. Issue
numbers are integers from 1 through 2147483647. The remote adapter checks the
issue against both configured scope and Git origin. At the verified producer commit
`9a556058642132cdcfdaa251a5dc1ccda42af26c`, the adapter reads the exact public
GitHub issue through a bounded unauthenticated HTTPS request, verifies its
identity, and persists its immutable snapshot before service submission. Private
issues, pull requests, redirects, oversized responses, and mismatched references
are refused. Reconnecting an existing issue run reuses its original snapshot;
it does not fetch newer issue text. The desktop shows the returned GitHub ID,
reference, updated timestamp, and SHA-256; title/body are not projected. It never
presents invented or stale issue text as a newly fetched snapshot.

Only JSON stdin carries request data. Native code adds integer `version: 1`.
The fixed SSH argv uses `-T`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, a
10-second connection timeout, bounded keepalives, `ClearAllForwardings=yes`, and
`PermitLocalCommand=no`, followed by the existing alias and fixed program. No
renderer URLs, SSH flags, shell commands, model/runtime choices, paths, or remote
program arguments cross this boundary. The existing OS SSH config is trusted
operator configuration; the desktop does not read or change it.

Both routes share the same tested one-request JSON pipe transport. WSL discovery
uses a 5-second deadline and accepts at most 64 KiB of names (256 entries).
Each session exchange has a 45-second overall deadline, 1 MiB stdin/stdout ceilings, and
a 64 KiB stderr ceiling, with at most four concurrent native exchanges. On timeout
or IO failure the app kills/reaps its transport child, **not the persistent Linux run**.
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
loads this recovery record and last selected run. Explicitly connecting observes
the list and saved run; reopening never automatically sends a request. Once a start returns a run, the app saves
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

The selected logical run, verified issue fingerprint when available, and exact native attempt are shown separately and saved
in browser recovery storage. Status cannot regress the saved attempt number or
substitute a different native ID for the same attempt. List snapshots cannot
replace newer execution observations or substitute different verified issue metadata. Refresh and navigation never start a new
run or replay an action. A new native attempt returned by a confirmed planning
answer becomes the current pinned attempt under the same logical run.

**Load next planning question** displays the service's first eligible preclaim
clarification for the current native attempt with its exact question ID,
authenticated observation messages, assignment IDs, and affected paths. An
explicitly confirmed scoped answer requests a new native plan/attempt through
normal admission; it is not a gate override. Native running-agent questions and
HITL approvals are unavailable. An unavailable query is not represented as an
authenticated empty native question queue.

**Preview candidate** uses an exact assignment ID obtained through authenticated
operator tools. It shows the stored preview fingerprint, source/candidate Git
bindings, bounded diff, truncation, and historical journal/command hashes.
Historical worker command success is labeled historical and never treated as
candidate validation. Candidate validation is pending or unavailable at preview;
only a consistent native apply receipt can establish that it passed.

**Request evidence-only re-audit** submits a separately identified review run and
shows that run ID without changing the selected source run. Its submission or
source report success does not establish independent review or application
authority. Independent review status is not projected by this producer. The UI
states this explicitly. GitHub CI alone also does not authorize application.

**Validate and apply confirmed preview** requires service capability, an exact
current eligible complete preview, source/candidate binding, pending trusted
native validation, and a checkbox explicitly naming that preview fingerprint.
Changing assignment, loading another preview, refreshing execution observations,
changing native attempt/route, or submitting apply invalidates confirmation.
Native apply recaptures the candidate and primary HEAD against the service's
stored watermark, applies its configured branch/validation policy, and refuses
stale or changed evidence. The client cannot supply validation commands, branch
policy, force flags, or a replacement watermark. A blocked or uncertain receipt
is never displayed as applied.

**Retry safe finalization** is enabled only when the service advertises the exact
safe-finalization capability and current terminal status reports an authenticated
`maco.lifecycle:resumable` checkpoint. The service independently rechecks native
admission. There is no generic worker rerun or checkpoint-integrity override.

Before every answer/correction/re-audit/retry/apply dispatch, a local bounded
journal saves the request ID and non-content operation identity. Duplicate
submissions are disabled, including across navigation/remount; resolved receipts
are distinguished from uncertain outcomes. Journals contain no goal, correction,
diff, or issue text. Uncertain outcomes block new workflow submissions and direct the
operator to authenticated tools for reconciliation. Reconnect only reads
list/status. It does not replay these actions or invent an acknowledgement.
Existing explicit pending-start reconciliation retains the original start payload
and ID and relies on the producer's durable deduplication. There is no timer or
reconnect-triggered mutation.

### Producer coordination and remaining qualification

At the authoritative head above, native `supervisor_status()` in
`src/supervise/plan_api.rs` returns `interrupted` with the typed
`resume_checkpoint/integrity_failure` denial when checkpoint authentication
fails. It returns `resumable` only after successfully reading a checkpoint that
contains a final report and has no uncertain assignments. The adapter's
`maco_status()` projects lifecycle, runtime,
report existence, and source success only. It does **not** project native
`resume_gate_denial.reason`, assignment progress/eligible steering targets, or
independent reviewer status. The UI therefore reports a terminal exit without a
final report as an unqualified stop, explains that the checkpoint reason is
unavailable, and gives the bounded next action to investigate authenticated
native status without resuming an unverifiable checkpoint. It does not assert
`integrity_failure` solely from exit 1. The #1119 observation supplied in the
intake is not a reusable live authority for other runs.

Minimal producer coordination requested for #1128: project the authenticated
current native attempt's checkpoint denial using bounded typed family/denial
values and a bounded next-action enum; expose exact eligible assignment IDs with
native-attempt binding and eligibility facts for correction, plus bounded
assignment progress and an explicit authenticated independent-review state.
Do not export raw reports, logs, prompts, credentials, account data, command
output, or arbitrary diagnostic messages. Supply a reviewed exact commit and
real-shape tests before adding those consumers. No proposed JSON names are
assumed by this client, and the producer was not edited here. Until that reviewed
projection arrives, eligible-target correction, detailed progress, precise
integrity-stop explanation, and independent-review status remain unavailable.

Regenerate the controlled envelopes without accessing personal data:

```sh
python3 account-manager/src/lib/sessions.fixture.py /path/to/canonical/read-only/git/tree
```

The generator reads only the pinned commit via `git show` and imports its
controlled fixture package in a temporary directory.

The checked-in `src/lib/sessions.fixture.json` was captured from the exact
producer using its controlled `Host`, `ActionTests.prepare`, and
`QuestionTests.prepare` fixtures. The fake worker's real command schema is
`commands_run[].command:["python3","-m","unittest"]` with successful exit,
`timed_out:false`, and a structured journal record; matching
`validation_results[].command` produces only historical facts. Native CLI calls,
HTTPS, systemd, and models are fixtures. Fsync was replaced by a no-op for this
capture only (the producer tests separately verify persistence). The fixture
includes actual successful preview/apply and scoped-answer envelopes, re-audit,
and a terminal failed service receiving an authenticated native
`resume_checkpoint/integrity_failure` denial with no final report. The latter
regression records that this producer omits the denial rather than fabricating
consumer fields. Native tests feed these envelopes through the real bounded pipe
transport; app-entry tests boot `main.tsx` and navigate the actual hash router.

Live desktop/webview keyboard and small-screen checks, Windows local WSL and SSH
routes, prepared systemd admission, actual eligible correction consumption,
independent review qualification, integrity-denial projection, and native
validation-and-apply on an operator-approved disposable candidate still require
separate live qualification. Fixture success does not qualify personal data or
authorize application. No agent/model, real application edit, authentication
change, external send, or deployment was performed for these tests.

## Focused validation

```sh
cd account-manager
npm run typecheck
npm run build
npm test
cargo test --locked --manifest-path src-tauri/Cargo.toml --no-default-features session_
cargo check --locked --manifest-path src-tauri/Cargo.toml --all-targets
cargo test --locked --manifest-path src-tauri/Cargo.toml -p coding-agent-manager-desktop
cargo build --locked --manifest-path src-tauri/Cargo.toml --features custom-protocol --bin coding-agent-manager
```

Frontend tests use mocked Tauri IPC and in-memory browser storage. Native tests
exercise route validation, unavailable environments, exact WSL arguments, strict
UTF-16/UTF-8 discovery, request validation, fixed SSH arguments, bounded IO,
protocol refusals, identity checks, and safe output projection using local fixtures. They do not
connect to SSH, launch agents/models, access credentials, or change system settings.
Unix pipe fixtures require `/usr/bin/python3` and use only its standard library.
The normal `src-tauri/tests/session_ipc.rs` integration test enables Tauri's mock
runtime through a narrow dev-only `tauri/test` dependency feature. The existing
desktop `cargo test --locked` path runs it using the reviewed desktop lockfile
(cookie 0.18.3); there is no second manifest or lockfile. It invokes the same
generated handler returned by `commands::invoke_handler` and installed by `commands::run`, verifies native
validation and argument deserialization, and checks existing command registrations
with missing arguments/state so they cannot switch accounts or launch anything.
Transport fixtures assert the exact JSON stdin for task, issue, status, and cancel,
including native `version: 1` insertion. The frontend entry-point test boots the
actual `main.tsx` hash router and navigates all routes with mocked read-only IPC.
Live Windows/WSL, SSH, desktop webview behavior, lingering/systemd admission,
and provider-backed MACO execution require separate validation on a prepared operator installation.

### Validation recorded for this GUI change

- Frontend: `npm test -- --fileParallelism=false --testTimeout=20000` — 136
  tests passed, including 11 Sessions workflows through the real `main.tsx`
  entry and 17 existing Sessions tests. The entry smoke test allows cold lazy
  route transforms to finish; navigation assertions remain intact.
- `npm run build` (including typecheck), focused ESLint, Prettier, and
  `git diff --check` passed.
- The actual `session_client.rs` tests ran through an isolated `rustc --test`
  harness using cached serde/JSON/time dependencies: 12 passed. The harness's
  route resolver panics if invoked; tests inject only local stdlib pipe fixtures.
  This qualifies schema/projection/pipe behavior, not production route discovery
  or Tauri registration.
- Normal Cargo qualification did not finish its dependency rebuild in this
  environment; a separate cached-target attempt exhausted its 240-second bound
  before running tests. The extended production `session_ipc.rs` test is present
  but not claimed as executed. Full desktop build/registration and live
  Windows/WSL/SSH qualification remain outstanding.

### Route repair validation and semantics

A cancellation confirmation is scoped to the current run object (including attempt),
route, and connection generation. Starting any request or refresh invalidates it;
terminal status, changed attempt, lost connection, changed route, or removed cancel
capability requires a new eligible confirmation. Dispatch rechecks those conditions.

The session transport performs duplex pipe IO without pipe threads. Unix uses
nonblocking owned descriptors; Windows uses nonblocking stdin and reads no more
than the available stdout/stderr byte count. Deadlines close local pipe handles and
terminate/reap only the exact transport child, including when descendants retain
pipe ends. IO reserves cleanup time within the same request deadline.
No process-name/PID-group sweep, WSL shutdown, or remote service stop
is used for transport cleanup. The concurrency slot remains held through cleanup;
an exceptional unconfirmed reap retains exact child custody and its slot.

Service `persistence` remains typed on both run results and error envelopes. A route
preference-save failure is a separate `route_preference_saved:false` warning; it
cannot erase a service acknowledgement, run observation, or partial persistence.
The real two-page v1 envelopes in `src/lib/sessions.pages.fixture.json` are generated
by `scripts.tests.test_workbench_session_route_binding` with controlled host calls.
Regenerate them using `SESSION_ROUTE_PAGES_FIXTURE=account-manager/src/lib/sessions.pages.fixture.json
python3 -m unittest scripts.tests.test_workbench_session_route_binding` from the repo
root. These protocol fixtures use real private state with fsync stubbed; storage
crash durability belongs to the producer's independent persistence tests.
