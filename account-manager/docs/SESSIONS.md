# Operator Sessions

The MARS Workbench desktop **Sessions** route (`#/sessions`) controls a prepared,
persistent MARS workbench through an explicitly selected local WSL route on Windows
or the installed OS SSH client for cross-device reconnection. Existing account,
provider, relay, router, settings, and Orca Workbench (`#/workbench`) routes remain
available. Provider account operations stay on **Accounts**; validated local
project/worktree selection stays on **[Workbench](WORKBENCH.md)**. Each has its
own native state and does not require a connected Sessions route. Sessions does not
select an account, handle credentials, install MARS, modify SSH/system settings,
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
`~/.local/share/mars/workbench/entry.pyz` without symlinks and executes its verified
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

The setup form and readiness check also accept local Windows drive repository
paths (`I:\projects\project` or `\\?\I:\projects\project`). The native host
translates these read-only inside the selected WSL distribution using
`scripts/workbench-wsl-path.py`, then uses the canonical Linux path. UNC/network
paths and junctions that resolve to a different drive are refused. Same-drive
junctions are resolved, and the preview shows both repository coordinates.

Review the chosen distro, repository, GitHub scope, installed MARS, permanent entry,
configuration, data, runtime and claims paths. **Confirm project setup** rechecks
the same facts and preview ID, then writes the private persistent entry and its
registry/service nonce. The first list uses the returned service ID and the same
native route; a changed domain is refused. Editing the path/scope or selecting
another route discards the preview. Repeating the same confirmation is idempotent.
Unresolved start/action recovery disables setup and preserves its original binding.

The application embeds the first-party package builder, preparer, current combined
service and checked-in SOURCE manifest. No temporary checkout, user PATH change,
arbitrary executable/flags, account secret, or extra download is needed for GUI
preparation. MARS itself must already be installed: fixed locations are checked in
order `~/.local/bin/mars`, `/usr/local/bin/mars`, `/usr/bin/mars`; the preview names
the exact selected executable. An existing default machine-global config with one
runtime root is validated and pinned in place. An ambiguous config requires the
explicit operator package workflow in [the service guide](../../docs/WORKBENCH_SESSIONS.md).

### Read-only WSL readiness check

Before previewing, **Check WSL readiness** runs a fixed embedded probe
(`scripts/workbench-wsl-readiness.py`) in the selected local WSL distribution as
`wsl.exe --distribution <name> --exec /usr/bin/python3 -I -c <probe>`, with
closed stdin, no shell and a 25-second bound. It runs only when you click it,
never on mount. The probe writes, installs, enables and starts nothing, contacts
no network or model service and never searches `PATH`. It reports `[boot]
systemd=true` in `/etc/wsl.conf`, the systemd user manager, `Linger=yes`, a
private `0700` `/run/user/<uid>`, the fixed tools `/usr/bin/{python3,git,bwrap,
systemctl,systemd-run,loginctl}`, a tmpfs (`/run/user/…`) `state_root` in
`~/.config/mars/machine-global.json`, and whether a prepared Sessions entry
already exists.

MARS candidates are inspected first at `~/.local/bin/mars`,
`~/.nix-profile/bin/mars`, `/usr/local/bin/mars`, `/usr/bin/mars`,
`/nix/var/nix/profiles/default/bin/mars` and up to 32
`/nix/store/*-mars-*/bin/mars`. Symlinks are resolved without executing
anything; only a physical regular executable named `mars`, owned by root or you,
with no group/world write bits and owner-controlled ancestors, is run with
bounded (10-second) `--version`, `--help`, `run --help` and `merge apply --help`
under a scrubbed `LC_ALL=C.UTF-8` environment. Older installations that advertise
`supervise` in place of `run` are checked with `supervise run --help`. A candidate
is compatible when it supports run IDs, machine-global run binding, `steer` and
reviewed merge previews. **Use detected MARS path** fills the optional MARS field
with the best compatible physical path, clears any stale preview, and leaves
the session unsubmitted. If readiness checks fail, the panel shows the one-shot
Windows host setup command
`.\mars-wsl-setup.ps1 -Distro 'Chosen Linux' -Apply`, targeting the verified
readiness distribution with PowerShell single-quote escaping; run it yourself,
then check again. The native
host validates the bounded JSON result (at most 64 candidates and 32 missing
items, absolute Linux paths, no control text) and never renders guest error text.

Existing legacy routes keep precedence. Different private installation bytes or
project bindings are retained and refused, never overwritten or rebound. Setup
does not install tools, enable systemd/linger, change user-manager environment,
select accounts, publish, or start work. See the [prerequisites and package
layout](../../docs/WORKBENCH_SESSIONS.md#first-use-on-an-already-installed-linux--wsl-mars).

## Operator preparation

An operator must first prepare a **non-root Linux** persistent MARS installation,
its exact repository worktree, and an approved trusted machine-global config.
The existing systemd user manager must have the reviewed MARS environment and
`Linger=yes`. The service checks persistence; the desktop does not enable it.
Logout/window-close persistence depends on that manager. Host reboot persistence
is not provided.

Configure the existing OS SSH alias **`mars-workbench`** outside this app to reach
that operator account. Host keys must already be verified in the operator's SSH
configuration; noninteractive authentication must already work. The app never
reads/copies credentials or supplies passwords. On Unix it invokes `/usr/bin/ssh`;
on Windows it invokes the OS `System32/OpenSSH/ssh.exe` under `SystemRoot`, not a
renderer-supplied executable or PATH lookup. The remote route uses OS OpenSSH;
the local route uses the trusted system WSL path resolver already used by the account transport. Neither accepts renderer
transport configuration.

The SSH route requires the existing noninteractive trusted Linux PATH to resolve
**`mars-workbench-session`** to an operator-reviewed wrapper (for example in
`/usr/local/bin`). This fixed program accepts no desktop arguments and
executes the installed v1 adapter with **fixed approved configuration**, for
example (paths are examples for an already prepared installation):

```sh
#!/bin/sh
exec /usr/bin/python3 /opt/mars/scripts/workbench-session.py \
  --repo /srv/operator/project \
  --github-repo Example/Project \
  --mars /opt/mars/bin/mars \
  --state-dir /srv/operator/workbench-state \
  --machine-global-config /srv/operator/mars/machine-global.json \
  --machine-global-runtime-root-id runtime
```

Do not forward `"$@"`, select config from desktop input, print banners on stdout,
or accept shell text/URLs/environment overrides. Protect the wrapper, adapter,
MARS executable, config, and ancestor directories against untrusted modification.
Use the reference protocol's owner-controlled, non-symlink, single-link file and
private-state rules. MARS/config/state must be outside the target worktree. The
persistent state directory pins UID, repository, installation, and config
identity. Keep the same alias, wrapper config, and state domain when reconnecting.
Do not replace them or delete the registry to bypass an uncertain dispatch.

See the existing [packaging guide](../../docs/PACKAGING.md),
[operator quickstart](../../docs/OPERATOR_QUICKSTART.md), and
[MARS integration notes](MARS_INTEGRATION.md) for installation and supported Linux
runtime prerequisites. The wrapper and its fixed approved configuration must be
installed independently by the operator. This screen does not prepare a host.

## Transport boundary

The renderer uses `session_routes` for read-only discovery and `session_request`
with a native-issued route handle and this request allowlist:

- `start`: stable `request_id` and exactly one task or `{owner, repo, number}` issue. Issues may include explicit `{confirmed:true, paths, verification_target, task}` scope using the planning-answer bounds.
- `list`: optional `after` run ID and integer `limit` from 1 to 100. The native
  response preserves `next_after`; **Load more sessions** appends at most ten pages
  per refresh (at most 1000 runs). Reconnect a specific run by ID beyond that bound.
- `status`, `cancel`, and `questions`: a validated `wb-<32 lowercase hex>` run ID.
- `preview`: run ID and exact source assignment ID.
- `answer`: run ID, exact `pq-<64 lowercase hex>` question ID, request ID, and
  `{confirmed:true, paths, verification_target, task}`. Scope is 1–16 distinct
  canonical tracked files, with an existing verification target among them;
  goal data is 1–4096 UTF-8 bytes. The service authors and verifies the plan.
- `correction`: run/assignment/request IDs, 1–4096 UTF-8 bytes of text, and the
  exact required `correction_target` copied from refreshed status. Only a selected
  currently eligible actual assignment can create a new correction.
- `review`: run/assignment/request IDs for evidence-only re-audit.
- `retry`: run/request IDs for native safe finalization only.
- `apply`: run/request IDs and exact `p-<64 lowercase hex>` stored preview ID.

Operator evidence v1 service, schema and documentation were read using `git show`
at immutable producer commit `e1110ca4b3c59f5027d0bb85bafa38b4746bed06` in the local
parent repository. This includes `docs/WORKBENCH_OPERATOR_V1.md`,
`docs/workbench-operator-v1.schema.json`, `src/supervise/operator_evidence.rs`, and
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
renderer URLs, SSH flags, shell commands, model/runtime choices, transport
executable paths or transport argv are accepted. Scoped repository file paths
remain typed request data and grant no transport authority. The existing OS SSH config is trusted
operator configuration; the desktop does not read or change it.

Both routes share the same tested one-request JSON pipe transport. WSL discovery
uses a 5-second deadline and accepts at most 64 KiB of names (256 entries).
Each session exchange has a 45-second overall deadline, 1 MiB stdin/stdout ceilings, and
a 64 KiB stderr ceiling, with at most four concurrent native exchanges. On timeout
or IO failure the app kills/reaps its transport child, **not the persistent Linux run**.
There is no automatic reconnect loop, cancellation, retry, or fresh launch.
Raw SSH stderr, arbitrary service error messages, task/config bytes, and raw
MARS reports are never returned to the renderer. Native code returns a typed,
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
exit code, MARS status availability/lifecycle, and authenticated source report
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
authority. Operator evidence v1 displays each recorded qualified lens outcome
separately from auditor execution status: `succeeded` may still mean `reject`.
Unqualified rows never establish independent acceptance. GitHub CI alone also
does not authorize application.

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
`mars.lifecycle:resumable` checkpoint. The service independently rechecks native
admission. There is no generic worker rerun or checkpoint-integrity override.

Before every answer/correction/re-audit/retry/apply dispatch, a bounded local
journal saves the request ID and operation identity. Duplicate submissions are
disabled across remount. Older operation records retain identity only. Correction
records additionally save exact text, assignment, target and verified service/route
binding **before** send so an uncertain request can be reconciled without changing
its meaning. This is plaintext recovery data; omit secrets. Uncertain actions block
new workflow submissions. Reopening and reconnecting read status only; there is no
timer, automatic replay, replacement ID or fallback request form.

**Send correction to selected assignment** requires a refreshed running native
attempt, the exact supported capability, verified route/service binding and an
eligible live registry row with process fingerprint. Confirmation identifies the
assignment, native attempt, attempt number and snapshot generation. Changing text,
assignment, status snapshot or attempt invalidates confirmation. Every status
refresh publishes a new opaque generation, even when process facts are unchanged.
The GUI does not derive a target from progress IDs, type a guessed assignment,
expose PID/argv, or create launch authority. Native steering rechecks exact process
generation and may refuse even after selection.

A delivered or synchronous zero-exit response leaves acceptance unconfirmed.
**Reconcile saved correction** explicitly resends the original request, target and
ID on the original route/service/logical run. It remains pinned to its original
native attempt even after status advances. This reads that action's evidence under
the producer's idempotence contract; it does not reinterpret the ID or redispatch.
Only matching authoritative `steered:true`, `evidence_available:true`,
`outcome:acknowledged` reports acceptance. Refused/timed-out/lost-child outcomes
remain failures; unknown, pending and delivered outcomes stay unresolved. A matching native acknowledgment can reconcile dispatch bookkeeping uncertainty; the submit response alone cannot.
A stale-target refusal requires a refreshed selection and new confirmation for
any new correction. An old server without discovery keeps correction disabled.

### Operator evidence v1 and scoped issue intake

The details preserve older public service fields and distinguish missing evidence
(unsupported service), explicit null (native evidence unavailable), unavailable
native status, empty rows, truncated rows and saved observations. Arrays are
bounded to 64 rows. Descriptive native IDs follow the schema's 512 ASCII-character
bound, including generated auditor lens IDs; dispatch IDs remain 128-character
tokens. No clipping or abbreviated ID is used for a mutation. Checkpoint completion
is durable execution, not acceptance. Final report status, independent role/lens
outcome, historical command facts and current candidate validation remain separate.
There is no aggregate progress percentage or inferred review approval.

Typed nonretryable checkpoint denials show their exact bounded reason and safe
next operation. They disable safe finalization; service exit alone cannot invent
an integrity denial, final report, review acceptance or task success. Next-operation
text does not grant execution authority.

For ordinary issue fixes, select **Provide explicit scope and task for this issue**
and enter 1–16 distinct existing tracked regular files, a verification target among
those paths, the actual task (1–4096 UTF-8 bytes), and explicit confirmation. Editing
any input invalidates confirmation. No failed run or planning question is needed.
The service must verify a clean repository, author a plan from the exact task bytes,
verify exact file coverage/native existing-file contracts and recheck repository
state before normal admission and independent review. The frozen issue snapshot
remains provenance. Pending recovery retains the entire original scope and task
with the same request ID; unsupported or refusing servers never fall back to an
unscoped issue. Ordinary unscoped issue and free-task starts remain available.

The producer package embedded in this integrated GUI branch is unchanged. This
consumer targets the pinned contract on an independently prepared installation;
producer package integration is separate. No account access, live agent dispatch,
remote authority, publishing or deployment was performed.

Regenerate the new controlled envelopes with:

```sh
python3 account-manager/src/lib/sessions.operator.fixture.py /path/to/read-only/parent/repository
```

The script imports only the pinned producer's controlled Host fixtures in a
temporary directory and captures service status, list, correction delivery/ack,
staleness, denial, bounded progress/reviews and ordinary scoped issue start. Both
pinned generators project renamed fields, unit names, and service wording to the
current wire contract while retaining the producer commit, opaque IDs and digests.
Native contract tests decode these envelopes and reject target swaps,
malformed qualification, oversized arrays/IDs, unknown evidence versions and
forged steering success. React tests cover confirmation invalidation, exact replay
after remount/attempt change, route/service mismatch, old servers, UTF-8 limits,
scoped start and recovery. Historical fixtures remain for older service behavior,
preview/application, pagination and real app entry regressions.

Regenerate the controlled envelopes without accessing personal data:

```sh
python3 account-manager/src/lib/sessions.fixture.py /path/to/canonical/read-only/git/tree
```

The generator reads only the pinned commit via `git show` and imports its
controlled fixture package in a temporary directory.

The checked-in `src/lib/sessions.fixture.json` is based on captures from the pinned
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
cargo build --locked --manifest-path src-tauri/Cargo.toml --features custom-protocol --bin mars-workbench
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
and provider-backed MARS execution require separate validation on a prepared operator installation.

### Historical validation before operator evidence v1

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

### Operator evidence v1 Windows acceptance — OPEN

These checks require a prepared disposable Windows operator installation and have
not been performed here. Fixture results do not qualify live desktop behavior.

- Verify keyboard focus, long IDs, small-window overflow, denial and per-lens
  decisions in the production Tauri webview. Confirm missing/null/saved/truncated
  evidence and fake/unknown runtime never imply task success.
- Verify existing selected WSL and OS SSH routes, service/repository mismatch,
  pagination, reconnect, cancelled and unknown runs without changing any account
  or automatically starting work.
- With an operator-approved supported live Worker, confirm eligible selection,
  process replacement and status-refresh staleness, exact native refusal, delivered
  versus acknowledged evidence, connection loss and manual reconciliation after
  remount/attempt change. Confirm no duplicate dispatch and original ID/target.
- Submit an ordinary explicitly scoped issue against a clean disposable repository:
  inspect exact task/paths/verification, immutable issue provenance, normal native
  admission and actual independent review. Confirm refusal on unsupported servers,
  dirty repository, missing verification contract or changed files.
- Recheck current preview fingerprint, historical facts, guarded validation/apply
  and existing planning-answer/re-audit features. These require separate explicit
  operator authorization and are not exercised against real repositories here.

### Operator evidence v1 validation recorded (2026-11-30)

- `npm run build` passed, including both TypeScript configurations and production
  Vite bundling. `npm run lint`, focused Prettier, Rust formatting and
  `git diff --check` passed.
- The immutable-commit Host fixture generator completed with exact task-byte,
  steering delivery/acknowledgment and no-redispatch assertions. It imports producer
  sources only via `git show e1110ca4b3c59f5027d0bb85bafa38b4746bed06:path`.
- Cached native `rustc --test` qualification passed **47 tests**, including all
  Sessions client/evidence, route, prepared-entry and supporting filesystem tests.
  The harness compiled the actual current source files plus unmodified core
  error/filesystem/path helpers against compatible cached serde/JSON/time/libc/
  tempfile/directories/thiserror libraries. No transport or route implementation
  was stubbed. This does not qualify the desktop Tauri/webview registration.
- A normal offline Cargo Sessions test was attempted; its GTK/desktop dependency
  rebuild was interrupted during memory pressure before test execution. The
  production mock IPC test is updated but is not claimed as executed.
- `npm test` was attempted with default forks, then a single worker, then single
  threads with cached Node 22.23.2 and 22.22.2. Default forks and both threaded runs
  timed out bootstrapping Vitest 4.1.11 workers before transforming or executing
  tests; the stalled serial attempt was stopped before test execution. The new nine focused React/
  recovery tests and ordinary scoped-issue page test are **written and typechecked,
  not claimed as passed**. Existing app-entry, setup, pagination and legacy tests
  remain intact; rerunning the frontend suite in a working test environment is
  outstanding alongside the Windows acceptance above.
