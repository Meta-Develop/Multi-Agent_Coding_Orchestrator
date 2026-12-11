# Persistent operator workbench sessions (P0)

`scripts/workbench-session.py` is a Linux operator entry point. It reads **one
JSON object from stdin**, writes one JSON response to stdout, and exits. Reconnect
by invoking it again with the same local configuration and state directory.
The entrypoint is a single regular Python file using only the standard library.
There is no daemon listener, HTTP endpoint, shell command field, model selection,
credential implementation, or publication command.

Authentication is the existing OS login (for example, an operator's existing SSH
session), with matching real/effective non-root UID. The state directory must be
owned by that UID, mode `0700`; files must be single-link regular files, mode
`0600`. A process with that UID already has operator authority. This adapter is
not an isolation boundary against other processes with the same UID. Do not
expose its configuration flags or stdin to an unauthenticated remote caller.

## One-shot Windows / WSL prerequisites

The Windows Workbench preview bundles `mars-wsl-setup.ps1` and its adjacent
`mars-wsl-bootstrap.py`. Keep them together outside your project. From Windows
PowerShell 5.1 or PowerShell 7, inspect the ordinary WSL user's prerequisites:

```powershell
.\mars-wsl-setup.ps1 -Check -Distro Ubuntu
.\mars-wsl-setup.ps1 -Apply -Distro Ubuntu
```

Check is the default and makes no changes; add `-Json` for schema-1 JSON.
With multiple distros, `-Distro` is required. If none exists, use
`-InstallUbuntu`, complete Ubuntu's first-user setup (and any required Windows
reboot), then rerun. The distro's default user must be non-root and have Python 3.

Apply explicitly enables WSL systemd and linger, and installs missing Python,
Git and bubblewrap on Debian/Ubuntu. It terminates **only the selected distro**
when `/etc/wsl.conf` actually changes; save that distro's active work first.
It waits up to 20 seconds for the user manager and reports remaining requirements
and the recommended physical MARS path. Supply a reviewed runtime closure with
`-RuntimeClosureDir`, or a Linux binary with `-MarsBinary` and `-MarsSha256`;
replacement of an existing `/usr/local/bin/mars` requires
`-ReplaceExistingMars`. Closure import requires an existing Nix installation.
Payload hashes are checked before import/installation; obtain artifacts and
hashes from a trusted reviewed build. Apply preserves user repositories,
`machine-global.json`, `prepared.json`, and `/etc/nix/nix.conf`.

This establishes prerequisites only. Continue with the explicit project
preparation below; existing preparation symlink refusals still apply.

## First use on an already installed Linux / WSL MARS

Use the first-party `mars-workbench.pyz` package from a reviewed MARS build,
stored **outside the project you intend to bind**. It contains the service and
preparation entry, uses only Python's standard library, and needs no global
wrapper, shell profile edit, `~/.local/bin` PATH change or sudo. Preparation is
an explicit operator action; connecting or listing in Sessions never prepares a
project. This initial route binds one exact project per Linux user.

Package maintainers can produce the reproducible artifact from a trusted MARS
source checkout with:

```bash
/usr/bin/python3 -I /trusted/mars/scripts/workbench-package.py /home/operator/downloads/mars-workbench.pyz
```

This is a build operation, not installation. `scripts/workbench-SOURCE.json`
binds the **current combined service** by Git blob and SHA-256. The archive includes
that manifest and `provenance.json`, with the actual entry/service/manifest digests.
The older `3430b960ad9c4e2a1e4340a4bb9b401dde06257f` implementation is recorded only
as `derived_from`; its digest does not describe this service. The current service
emits `service_identity` and enforces expected service IDs and partial persistence.
The builder refuses changed service bytes until the checked-in SOURCE binding is
reviewed and updated. UTF-8 source is normalized from CRLF to LF before packaging,
so clean Windows checkouts reproduce the exact canonical Git service bytes.
The package has no runtime dependency on Git, a checkout, or a patch file for its
own code. These hashes are provenance rather than signatures; obtain the artifact
through the same trusted distribution channel as MARS.

In the existing ordinary Linux user session, inspect the exact project and
installed executable (replace all example paths and scope):

```bash
/usr/bin/python3 -I /home/operator/downloads/mars-workbench.pyz prepare \
  --repo /home/operator/projects/project \
  --github-repo Example/Project --mars /usr/local/bin/mars
```

This is an actual **read-only dry setup**. It verifies an exact physical Git
worktree root and its Git directory, every configured/effective `origin` URL
against the explicit GitHub scope, the installed MARS identity and help contract,
fixed distro tools, private `/run/user/<uid>`, reachable systemd user manager,
and existing `Linger=yes`. Remote verification is local Git configuration
verification, with no network/authentication attempt. It executes only fixed Git
queries, installed MARS help, and existing systemd/login queries. Git receives a
clean environment, disabled hooks/fsmonitor, and no optional locks. Project
scripts, hooks, filters, startup files and project copies of the entry are never
run by preparation.

The JSON preview gives the exact repo, GitHub scope, installed MARS, user entry,
configuration, persistent data/runtime paths and a `prepare-<digest>` preview ID.
Review those values, then repeat the **same command** with
`--confirm prepare-<the exact digest>`. Only this explicit matching confirmation
writes setup. A changed executable, repository identity, configuration, package
or fixed tool invalidates confirmation. A successful duplicate confirmation
returns `prepared:true,writes:false`, preserving existing files and identities.

Confirmation creates the following under the **passwd account's physical home**
(not an arbitrary HOME/XDG or webview-supplied install directory):

| Path under `~/.local/share/mars/workbench/` | Purpose |
| --- | --- |
| `entry.pyz` | Private copy of the verified first-party package; invoked with fixed system Python. |
| `prepared.json` | Private exact repository, UID, directory, installed MARS, config and package binding. |
| `machine-global.json` | Generated private version 1 config, unless an existing config was explicitly selected. |
| `state/` | Persistent Sessions registry and receipts, initialized against the verified repository. |
| `claims/` | Persistent machine-global claims state for the generated config. |
| `runtime/` | Persistent declared runtime/output-staging root for the generated config. |

New directories are `0700`; files are single-link `0600` regular files. All are
outside the selected worktree, survive client disconnects and retain their paths
across logins. MARS's native process containment also requires the existing
private `/run/user/<uid>`; this entry does not create or manage that OS directory.
The generated runtime root is a declared machine-global staging root, separate
from systemd's own runtime directory. Setup neither starts a model nor promises
provider admission: existing MARS account, containment, runtime and branch gates
still decide subsequent task execution. Guarded apply remains unconfigured.

If a default `~/.config/mars/machine-global.json` (or configured XDG default)
already exists, preparation refuses to silently establish another domain. Select
the reviewed installed config and its exact declared runtime root explicitly:

```bash
/usr/bin/python3 -I /home/operator/downloads/mars-workbench.pyz prepare \
  --repo /home/operator/projects/project \
  --github-repo Example/Project --mars /usr/local/bin/mars \
  --machine-global-config /home/operator/.config/mars/machine-global.json \
  --machine-global-runtime-root-id runtime
```

Review and confirm this preview in the same way. The existing config is pinned
in place, never copied, rewritten or reformatted. Its declared roots must already
exist privately, without symlinks, outside and non-overlapping with the project
or each other. Preparation checks the config schema and filesystem layout;
native MARS still authenticates its durable claim state when used. The adapter's
own state remains in its user directory. Replacements, alternate bindings,
unsafe existing permissions, hardlinks, symlinks and incomplete data fail closed;
setup never fixes their permissions or deletes state to force a retry. An
interrupted partial write or an already initialized but unpublished state domain
requires explicit operator reconciliation, not automatic replacement. Preserve
all receipts and existing units. There is no implicit rebind or upgrade command.

### Cut over a retained MACO Workbench installation

Before preparing MARS, keep legacy clients, wrappers and automation from
submitting new work. Use the retained Workbench installation to reconcile its
records, including reserved or unconfirmed submissions, retries, claim state
and native finalization. Check both Workbench unit prefixes in the same Linux
user manager, including transient command scopes.

```sh
systemctl --user list-units --all --plain --no-legend --no-pager --full -- 'maco-workbench-*' 'mars-workbench-*'
```

Resolve active jobs, ambiguous records and outstanding units through the
operator's normal Workbench and systemd procedures. A missing unit by itself
does not prove a retained submission finished. Once reconciliation is complete,
preserve the entire `~/.local/share/maco/workbench/` directory in an
operator-controlled archive outside the active Workbench paths. Reconcile any
custom legacy state directories and separately configured claim and runtime
roots as well. Keep those paths and their corresponding records intact.
Keep the legacy clients disabled during preview and confirmation.

Prepare and confirm the MARS binding after that cutover. The retained directory
at its old location requires reconciliation even when its registry appears
terminal or is incomplete. Setup also refuses any listed `maco-workbench-*`
unit and, for a new binding, any `mars-workbench-*` unit. An unavailable unit
inventory stops setup. Preparation leaves retained data and units in place.

The Windows Sessions WSL transport invokes the selected registered distro via
the system `wsl.exe`, then fixed `/usr/bin/python3 -I` with the first-party native
dispatch source. It first preserves an existing trusted
`mars-workbench-session` wrapper in that distro's installed PATH. Its result,
including a nonzero exit, is final; a broken or unsafe wrapper does not fall back
to a different binding. With no wrapper, dispatch opens the fixed private
passwd-home `entry.pyz` without following symlinks and executes that exact open
file. This works when `~/.local/bin` is absent from `wsl --exec` PATH. No login
shell, default-distro fallback, renderer executable, or arbitrary setup flags are
used. SSH continues to use the existing `mars-workbench` alias and wrapper with
its existing strict SSH options.

For a terminal-based operator workflow, the dry setup above can also be requested
directly from Windows using an independently obtained persistent package:

```text
wsl.exe --distribution MARS --exec /usr/bin/python3 -I /home/operator/downloads/mars-workbench.pyz prepare --repo /home/operator/projects/project --github-repo Example/Project --mars /usr/local/bin/mars
```

Explicit confirmation must run in that same distro as the same ordinary user.
Then choose that WSL distro in Sessions and connect. For an independent read-only
check in its Linux terminal:

```bash
printf '%s\n' '{"version":1,"command":"list"}' | \
  /usr/bin/python3 -I "$HOME/.local/share/mars/workbench/entry.pyz"
```

Confirmation initializes the persistent service nonce as well as the registry.
The first real list returns the same service ID as confirmation. A request with a
different `expected_service_id` is refused before dispatch.

List reads the configured repository's saved filesystem identities and existing
snapshots, without Git, systemd, MARS, a network call or model launch. It neither
initializes a different project nor updates repository contents. Missing tools,
missing user manager/runtime directory, disabled linger, inaccessible files and
changed bindings are refusals. Preparation does not enable linger, reconfigure
WSL/systemd/host security or authentication, install into host root, import
credentials, publish, or change the user manager's environment.

## Operator configuration

Use Python 3.9+ on Linux with installed `/usr/bin/git`, `/usr/bin/systemctl`,
`/usr/bin/systemd-run`, and `/usr/bin/loginctl`. The target must be an exact Git
worktree root with `origin` naming the configured GitHub owner/repository over
HTTPS or GitHub SSH. No network request is used to validate that mapping.

Use a reviewed, installed absolute executable named `mars` and the existing
reviewed machine-global config described in [OPERATOR_QUICKSTART.md](OPERATOR_QUICKSTART.md).
Both files must be owner-controlled, regular, single-link, non-symlink files;
no group/world write permission. The executable, config, and service state must
be **outside the target worktree**. Every directory component is opened without
following symlinks. Installation/state ancestors must be owned by root or the
operator, without group/world writes (root-owned sticky directories such as
`/tmp` are allowed). Paths containing controls, `$`, `%`, or backslash are refused
to prevent systemd expansion. Choose an operator-controlled installation hierarchy.

An existing systemd user manager and `Linger=yes` are required before a start or
retry. Without lingering, the last logout can tear down the manager. This script
checks lingering but does not install software, enable lingering, create a login
session, configure CAM, or read/copy credentials. MARS uses its existing admission,
account-authority, runtime selection, protected-branch, and containment rules.
The systemd user manager must already have the reviewed MARS environment.
The script does not copy the calling client's environment into the service.


Planning and native merge preview/apply also require a delegated user-manager
cgroup. An ordinary SSH/WSL login may start in `/init.scope`; that scope alone
does not meet native containment requirements. For these commands the entrypoint
checks the existing login/linger/identity prerequisites, then uses fixed argv
`/usr/bin/systemd-run --user --scope --quiet --expand-environment=no
--unit=<generated>.scope
--property=Delegate=yes --property=RuntimeMaxSec=<bounded>s -- <pinned-mars> ...`.
It disables systemd argument environment expansion so the pinned command policy
is passed intact. It does not alter delegation policy, enable linger or install
a wrapper. A user manager/client lacking these options refuses truthfully. The
client waits with bounded output/deadline and stops only its generated scope;
unknown spawn/kill status stays uncertain. A nonzero command without JSON does
not become a successful receipt. Status/list do not create scopes.

Example configuration, using paths prepared by the operator:

```bash
workbench=(python3 /opt/mars/scripts/workbench-session.py
  --repo /srv/operator/project
  --github-repo Example/Project
  --mars /opt/mars/bin/mars
  --state-dir /srv/operator/workbench-state
  --machine-global-config /srv/operator/mars/machine-global.json
  --machine-global-runtime-root-id runtime)
printf '%s\n' '{"version":1,"command":"start","request_id":"task-42","task":"Fix the parser regression"}' | "${workbench[@]}"
```

The state directory's parent must exist. The adapter creates only its final
private directory when absent. Keep this state directory for reconnection; do
not delete it or swap configurations to bypass an uncertain dispatch.
The registry pins UID, repository and Git directory device/inode, GitHub scope,
MARS file path/inode/hash, config path/inode/hash, configured apply branch, and
validation-policy path/inode/hash when configured.
A mismatch refuses access as `stale_identity`, including after an installation
replacement. Resolve any existing units using the operator's normal systemd/MARS tools before deliberately
establishing a new state domain. An executable replacement does not authorize a
new attempt of the previous task.

## JSON protocol

See [the operator evidence v1 handoff](WORKBENCH_OPERATOR_V1.md) for bounded native
checkpoint/progress/review fields, required correction bindings, and ordinary
scoped issue submission with explicit tracked paths and native verification.

All objects require integer `version: 1` and `command`. Unknown fields and duplicate
JSON keys are refused. Input is limited to 1 MiB. IDs use letters, numbers, dot,
underscore, or hyphen, start with a letter/number, and contain at most 128
characters. `run_id` is generated by the service as `wb-<32 hex digits>` and is the
durable logical workbench identity. The first attempt uses that native MARS ID.
Planning answers create distinct native IDs under that same logical run;
`native_run_id` identifies the exact observed MARS attempt. Historical state
without per-attempt native IDs continues to use its original run ID.

| Command | Additional fields | Behavior |
| --- | --- | --- |
| `start` | `request_id`, exactly one of `task` or `issue`, optional issue-only `scope` | Tasks (1–65536 UTF-8 bytes), or verified public issue snapshots, submit one persistent service through the existing MARS gates. |
| `list` | optional `limit`, `after` | Return a bounded page of saved snapshots, without invoking any subprocess. |
| `status` | `run_id` | Return actual systemd execution state and a bounded projection of native MARS status. |
| `cancel` | `run_id` | Stop only the verified run unit and its cgroup; preserve artifacts. |
| `questions` | `run_id` | Expose an authenticated preclaim planning clarification when eligible. Native running-agent questions remain unavailable. |
| `answer` | `run_id`, `question_id`, `request_id`, `answer` | Confirm a bounded replacement task and tracked files, obtain a native authored plan, and submit one new native attempt under this logical run. |
| `correction` | `run_id`, `assignment_id`, `request_id`, `text`, `target` | Submit bounded corrective input using `mars steer submit` for an exact native registered live Grok ACP Worker. Legacy `answer` requests with these fields retain corrective-input semantics, without question or HITL authority. |
| `preview` | `run_id`, `assignment_id` | Return a stored preview ID, bounded native candidate diff, source/candidate bindings, historical command facts, and pending/unavailable candidate validation. |
| `apply` | `run_id`, `preview_id`, `request_id` | Validate and conditionally apply the exact stored preview through native `--validation-command`, `--reviewed-watermark`, `--require-validation`, and `--block-megafiles`. Requires operator branch and validation policy. |
| `retry` | `run_id`, `request_id` | Invoke `mars supervise resume` only when the previous service is terminal and native MARS status is `resumable`. |
| `review` | `run_id`, `assignment_id`, `request_id` | Create a new run using `mars supervise re-audit SOURCE_RUN ASSIGNMENT`; reuse the runtime reported by the authenticated finalized source. |

Issue input is a structured reference, scoped to the configured repository:

```json
{"version":1,"command":"start","request_id":"issue-42","issue":{"owner":"Example","repo":"Project","number":42}}
```

Owners/repositories are validated identifiers, compared case-insensitively with
both operator configuration and `origin`. Issue numbers are positive integers up
to 2147483647 (booleans and numeric strings are refused).

The service first confirms the request against its repository binding (the exact
worktree, configured scope, and matching `origin`). It then performs one public,
unauthenticated [official GitHub REST issue read](https://docs.github.com/en/rest/issues/issues#get-an-issue):
`GET https://api.github.com/repos/<bound-owner>/<bound-repo>/issues/<number>`.
No repository search, comments, linked content, or caller-selected URL is fetched.
TLS certificate and hostname verification are required. The reader uses direct
HTTPS with a 10-second socket timeout and a monotonic body deadline, a 1 MiB
response cap, and a combined title/body cap of 65536 UTF-8 bytes. It refuses
compression and all redirects, including repository transfers and redirects to
the same host. No cookies, proxy environment, auth stores, token values, `gh`,
login prompts, or authentication fallback are used. Private issues are not
supported by this reader; provider-controlled MARS authentication and actual
account/repository authority remain unchanged.

The response must identify the exact integer issue number, canonical HTTPS
GitHub issue URL, REST issue URL, and REST repository URL in the bound repository.
Only repository name casing may differ. Pull requests are refused even though
GitHub's issues endpoint can return them. The snapshot retains the title, raw
Markdown body (null becomes empty), verified reference, GitHub issue ID,
`updated_at`, schema version, and SHA-256 over those fields. No truncation is
accepted. The owner-private registry stores that snapshot with the durable run
before submission, and the exclusive goal file contains the same snapshot as
JSON under an explicit untrusted-task-data instruction. Embedded issue text
cannot authorize a different runtime, scope, authentication, admission, steering,
review, apply, or publication policy. Operator text is also goal data, never a
shell string. Neither issue content nor returned error bodies enter responses or
service logs; status returns only verified reference/ID/version/hash metadata.

`issue_content_unavailable` means the public lookup was denied (missing, private,
restricted, or rate limited) or the network/service was unavailable. GitHub does
not distinguish private from missing issues to an anonymous reader. Additional
refusals include `issue_lookup_timeout`, `issue_too_large`,
`issue_identity_mismatch`, `issue_is_pull_request`, `issue_redirect_refused`, and
`invalid_issue_response`. These create no run, request reservation, goal, or unit;
the same start request can retry once the lookup problem is resolved. An invalid
caller repository is refused as `repository_mismatch` before network access.
An issue read is not acceptance of a Worker candidate or authorization to apply.

`list` defaults to at most 100 runs; `limit` accepts integers from 1 to 100.
Runs are ordered by run ID. Pass the returned `next_after` as `after` for the
next page; `next_after:null` means the end. Pages also have a 512 KiB snapshot
budget, leaving space for the response envelope within 1 MiB. Pagination reads
the current registry on each call; new runs can sort before an existing cursor.
`freshness:"saved_snapshot"` explicitly means no live observation was made.
`observed_at` and `mars_observed_at` are Unix timestamps for the last execution
observation and MARS query, or `null` when not yet queried. Use `status` with the
exact run ID to refresh that run (`freshness:"refreshed"`). On list, installed
inputs and saved repository/Git-directory filesystem identities are rechecked;
Git/origin and manager/MARS probes run only on other commands.

An ineligible planning query returns `available:false`,
`native_agent_questions_available:false` and the reason
`native_agent_questions_unavailable_no_eligible_preclaim_planning_evidence`.
It does not pretend there is an authenticated empty agent-question queue.

`ok` means the request was handled, **not** that the MARS task succeeded. Failure
responses contain `ok:false` and `error:{code,message}` and exit 1. Successful
requests exit 0, even when the observed run failed. Command diagnostics and raw
MARS reports are not echoed into stdout, nor are task text/config bytes. Unit
stdout/stderr go to `/dev/null`; inspect authenticated MARS artifacts with the
existing operator tools for detailed diagnostics. The JSON includes native
command exit codes when available. Startup CLI usage errors are argparse errors.
Local command stdout is capped at 1 MiB while reading, with a total deadline
covering output and exit. Exceeding either kills the command process group and
reaps the direct child; partial output and raw errors are never returned.
This stops the local submission client, not a possibly already dispatched unit.

## Persistence, outcomes, and capability limits

The launch is a transient **service**, with `Delegate=yes`, `Restart=no`,
`RemainAfterExit=yes`, and `KillMode=control-group`. It is not a client-bound scope
and has no inherited stdin. It survives client disconnect/logout while the
existing lingering user manager remains available. No automatic restart or
worker reexecution is authorized. Host reboot persistence is not provided.

The owner-private index and attempt reservation are locked, atomically replaced,
and fsynced **before** submission. Repeating a `request_id` returns its run; using
that ID for different input returns `idempotency_conflict`. Identical
task/issue/review starts deduplicate
even with different request IDs. There is intentionally no generic fresh-rerun
command. A retry preserves the MARS run ID but has a separately identified systemd
attempt. Repeating its request ID never submits that attempt again.

Issue start identity is the bound repository and issue number, independent of
mutable title/body. Once a run exists, repeating the reference with the same or a
new request ID reconnects **before any lookup**; an edit, deletion, access denial,
or network outage cannot replace its snapshot or trigger another dispatch. The
original GitHub ID/version/content hash stays bound to that run across reconnect,
cancel, and safe finalization retry. Changed requirements use the existing
authorized steering/review flows. A changed issue number under an existing
request ID is an `idempotency_conflict`. Concurrent starts share the same locked
lookup, snapshot, and durable dispatch decision.

`registry.json` is a capped 16 MiB index of run identities and request bindings.
Mutable execution facts and snapshots live in `<run_id>.attempt-N.json` (at most
128 KiB each), selected by `<run_id>.head.json` (at most 1 KiB). Each file is
atomically replaced and file/directory fsynced. The attempt file is durable before
its head pointer is published; both are durable before submission. Prior attempt
files remain available as history. A new request binding must also fit durably in
the index before any dispatch. Capacity checks precede writes and dispatch.
An unchanged request binding never rewrites the index.

Old registries work without a bulk migration or additional index capacity. Their
original run records, snapshots, and attempt histories remain in the index;
bounded attempt files override current execution facts as each run is observed.
Even an exactly full legacy index can acquire durable terminal/stop facts and
submission outcomes. List reads the current attempt snapshot when present and
falls back to the legacy record otherwise. Keep the entire state directory,
including index, head pointers, and attempt files; deleting selected files or
using an older adapter against this layout is unsupported.

Registry locks cover only bounded local reads/merges/writes. List takes a shared
registry lock to read the index, then shared per-run locks to read snapshots; it
performs no subprocess calls. Lifecycle operations serialize per run, and identical
starts serialize by payload fingerprint. Systemd observation runs without a state lock; its result is saved only if
the attempt generation and revision still match. Mutation leases are separate
from the short run state locks. Native/network/manager calls hold no registry
or run state write lock. **All optional native status
queries run after releasing run, launch, and registry locks**, allowing a concurrent
cancel of the same run to verify and stop it. Enrichment reacquires the run lock,
reloads state, and publishes only if both the attempt identity and saved revision
still match. A concurrent observation, cancellation, or retry supersedes the
query; the response returns the newer saved snapshot with
`enrichment_discarded:"observation_changed"`. A late query cannot overwrite a
confirmed stop or a new attempt. Native evidence required to admit retry/re-audit
remains serialized with that operation; it is separate from optional enrichment.
Updates to request bindings merge against the latest index, while execution
updates touch only their own attempt file. Per-run `<run_id>.metadata.json`
files retain bounded action reservations, exact previews and planning question
records independently of the index; their capacity is reserved before dispatch.
Legacy records stay readable. Keep these files with the attempt history. Lock acquisition has a five-second
deadline (`state_busy`); no command is automatically retried. On very slow
storage this is a recoverable refusal, not proof that another request failed.
Reconnect with the same request/preview/question ID after the writer completes;
a durable uncertain reservation prevents a second dispatch. Never change IDs or
delete reservations to force replay.

A client timeout/crash can occur after submission but before acknowledgement.
Reconnection reconciles the predetermined unit's random description nonce,
boot ID, and systemd InvocationID. It never automatically submits again. If the
unit is absent or cannot be identified, report `unknown`/a precise error and
require operator investigation. This favors preventing duplicate side effects
over guessing that dispatch failed. Unit identity mismatches prevent both
observation and cancellation. No PID is accepted from a request or state file.
Submission timeout errors include the already durable `error.run_id`; use that ID
or repeat the original start request to reconnect.

`state` is one of `running`, `exited`, `failed`, `stopped`, or `unknown`.
`terminal` is true only after observing terminal systemd state, a successful
systemd stop, or a previously persisted terminal observation. `exec_main_code`
and `exec_main_status` are raw systemd wait-code/status fields (code 1 means normal
exit; 2/3 indicate a signal). A successful `systemd-run` submission is not task
completion. `mars.source_report_success` describes only the authenticated source
final report; it does not replace the service exit status for the complete
follow-up cascade. A missing, failed, timed-out, oversized, or invalid MARS status
query is reported as unavailable. Execution observations are saved before this
optional query; cancellation verifies and stops the unit before querying MARS.
Successfully persisted terminal systemd facts remain durable after unit garbage
collection. If the manager/reboot loses an unobserved or unsaved terminal result,
the adapter reports `unknown`, never guessed success.

Cancellation performs no persistence between its final unit identity check and
the stop. A full index or failed optional write cannot prevent a verified stop.
The returned `stop_confirmed:true` means systemd confirmed the stop, even when
saving its result fails. Such a response remains `ok:true` and includes, for
example, `persistence:{saved:false,stage:"execution",error:"disk_full",
execution_saved:false}`. Treat this as an observed stop without a durability
guarantee; a later client may see `unknown` if the unit was garbage-collected.
Optional enrichment is skipped after an execution/outcome persistence failure.
If only enrichment persistence or its merge fails, `stage` is `"enrichment"`
and `execution_saved:true` confirms that the preceding execution facts were
already fsynced. Storage errors distinguish `disk_full`, `quota_exceeded`,
`io_error`, `state_limit`, and other bounded refusal/resource codes. No raw OS
diagnostic is returned.

A reservation failure returns `ok:false`, `error.run_id`, and
`error.persistence` with `stage:"reservation"`; no submission was attempted.
A failure to persist the submission client's outcome returns the run ID and
`submission_exit_code` in the result with `persistence.stage:"dispatch_outcome"`;
the durable reservation still prevents replay. That outcome is saved before
querying systemd, so a manager failure cannot erase a recorded dispatch result.
An ordinary index-capacity refusal occurs before advancing the current attempt.
An I/O failure/crash between individual durable writes can leave a reservation
without dispatch; reconnection remains conservative and never automatically
replays it.

Cancellation confirms the unit stopped, not a successful task or a rollback.
It does not delete worktrees, reports, or another session's units. An interrupted
run may have side effects that require MARS/operator reconciliation. Retry is
safe finalization only; MARS may refuse its authenticated checkpoint. It does
not implement arbitrary failed-worker retry or accept a modified goal.

The `review` command uses MARS's **evidence-only re-audit**: an
immutable authenticated source run plus its exact assignment selects the
preserved candidate, and MARS verifies its evidence/diff binding. MARS refuses
unsupported rejection types, missing preserved evidence, and candidate changes.
There is no arbitrary SHA/PR approval, fake reviewer, or publication operation.
Re-audit requires a finalized non-Fake source runtime; the adapter
replays MARS's reported runtime because this native command requires an explicit
runtime argument. It never accepts runtime/model/executable overrides in JSON.
An installed MARS lacking the native subcommand fails with its real service exit
status; no compatibility fallback fabricates a review.

## Steering and validation trust boundary

The same entrypoint implements the native actions. All actions first require a run already owned by
the current UID/repository/config/state domain. Preview/apply/steering JSON cannot
select paths, commands, refs, runtimes, actors, evidence files, deadlines, or
native action IDs. Planning answers allow only the bounded tracked-file scope
described below; they cannot supply plan documents or verification commands.
Unknown fields are refused. Installation/configuration flags are trusted local
operator configuration and must never be exposed as remote request parameters.

Corrections are 1–4096 UTF-8 bytes. The helper queries `mars agents list --run-id`
and requires one exact Worker with native terminal-Worker launch authority and
the supported Grok ACP `grok ... agent ... stdio` argv. This query does not export
PIDs, argv, or session data. Codex/Claude/Gemini headless Workers, reviewers,
coordinators, ambiguous/missing targets, and unavailable native evidence are
refused. The native submit facility resolves and authorizes the target again;
the adapter never uses steering to bypass a review or merge gate.

The private native request carries the checked PID, full process start token,
and launch timestamp as `action.expected_process`. Native authorization uses
the exact current registry record. The Grok bridge binds its transport to the
record captured at child registration, then holds the registry lock through
each steering cancel and corrective prompt write, including the final prompt
after draining the preceding turn. Missing, stale, ambiguous, or replaced
identities fail closed. These reads do not prune historical registry or journal
records. A predecessor cannot consume or finalize a successor's corrections.
The helper passes `--require-process-generation`; older binaries reject this
flag before submission instead of silently ignoring an unfamiliar JSON field.

The helper creates an owner-private typed request, fixes the actor to the
operator UID, generates the native action ID, and sets a 60-second deadline
(native maximum: 300 seconds). It records dispatch uncertainty before submitting.
The returned `outcome` and `steered` come from `mars steer evidence`, which verifies
MARS's authenticated steering journal. `delivered` means mailbox delivery only.
Only an authenticated `ack` event with `outcome:acknowledged, steered:true` is
reported as applied steering. A successful submit response alone is insufficient.
Identical corrections/answers deduplicate even with different request IDs;
reconnection queries evidence without resubmitting or extending the deadline.
No `steer sweep`, listener, model invocation, or arbitrary HITL decision is added.

Descriptive progress and review IDs use the native lifecycle consumer's
512-byte ASCII bound, independently of steering's 128-byte target bound.
Native review generation appends `-review-auditor-lens-{index}` (up to index 63),
so a legal auditor ID may exceed 128 bytes. Unsupported evidence ID rows are
omitted with `truncated:true`; authenticated lifecycle, checkpoint denial,
remaining progress/reviews, and source-result facts remain available. A recorded
qualified acceptance still grants no checkpoint, retry, steering, or merge authority.
Evidence lacks question text and tool-call IDs, so native running-agent questions
and formal question decisions remain explicitly unavailable. The CLI's
`SuperviseSubcommand` and steering commands expose no run-specific pending
question/reply API. Steering action IDs are never relabeled as question IDs.

## Preclaim planning clarification and reply

The `questions` command handles a separate `planning_clarification` kind. This
recovers the case where a real native plan selected too many files, or lacked a
verifiable bounded scope, and the scheduler parked before starting any assignment.
It is a new scoped attempt, not a resumption or replay of the parked job.

The current service must be observably terminal, and `mars supervise status
NATIVE_RUN --repo REPO --json` must authenticate a finalized unsuccessful,
nonpublishable, non-Fake report. Explicit scheduler `started_assignment_count`
and `completed_assignment_count` must both be integer zero. Missing historical
telemetry is unknown and cannot qualify. The adapter additionally requires empty
commands, child reports, claims, changes, environment failures and release errors,
no dispatch budget bindings/charges, zero consumed/reserved/committed tokens,
and no active budget reservation. Every assignment trace must lack a produced
diff, changes and report status. Gate/sandbox denials, generated follow-ups,
re-audit records and breaker trips disqualify the run.

At least one native error finding must be the exact deterministic preclaim park
format with `autonomously_completable=yes` and either nonpositive `limited_scope`
or unknown `clear_verification_path`. Both the historical bare deterministic
reason and Rust's `assignment 'ID' parked before path claim:` reason are
recognized; the repeated ID and dimensions must match exactly. Other error
findings disqualify it, with one narrowly corroborated exception below. Missing
map/risk/runtime observations, operator overrides, safety refusals, account or
capability/containment denials, installation failures and privilege failures do
not become questions. The response includes the exact eligible native finding
message and its paths, rather than inventing a model question or hiding the
reason. This explicit observation is an exception to the bounded-status policy
of omitting report prose; clients should render it as untrusted text.

The exception is the exact native error `supervisor scheduler could not select a
hierarchy-ready pending assignment` accompanying one deterministic scope park
(`limited_scope=no`, `clear_verification_path=yes`, `autonomously_completable=yes`).
It requires exactly two unique trace assignments: the parked depth-2 root at
index 0 and its undispatched depth-3 child at index 1, with no report, diff or
changed paths. The park's paths must equal the root's authenticated scope.
Scheduler-observed concurrency must have a configured bound above one and an
achieved peak of zero; the explicit assignment count must be two. Both lifecycle
counts remain required integer zeros. Native selection-ledger entries must cover
both assignments with zero attempts and the exact preclaim-parked or never-selected
provenance, without model selection, catalog candidates, quota evidence or
overrides. No selector decisions, effort bindings or budget degradations may exist. Budget action
must be `continue`, with new dispatch allowed and no reasons, charges, roles or
dispatch bindings. Nonzero usage or cost disqualifies this exception; native
optional usage samples remain unavailable when omitted, rather than becoming
observed zeros. The nested-worker telemetry warning alone is not evidence of a
launch and confers no authority.

Configured review lenses can appear without having run. The canonical producer
in `src/supervise/reporting.rs` emits `observation:not_process_observable`, no
usage/cost sample, and an attribution explanation for each configured lens with
no observed sample. Such placeholders are accepted only with the independently
authenticated zero-launch, zero-effect and preclaim-ledger facts above. Measured,
unrecognized or ambiguous lens observations remain ineligible. No lens row is
interpreted as approval.

This follows `src/supervise/scheduler.rs`'s concurrent inner admission loop: after
parking a parent, `select_ready_nonoverlapping_assignment` skips its child per
`src/supervise/gate_health.rs`. With no active assignments, the scheduler emits
that exact error before the next outer-loop descendant suppression. The serial
loop does not have this consequence. Ledger provenance comes from
`src/supervise/selection_bridge.rs` and the parked-entry normalization in the
scheduler; trace depth and order come from `src/supervise/plan_api.rs` and
`plan_validation.rs`. The native finalized-artifact reader authenticates the
report before the adapter sees these facts.

Only this corroborated hierarchy case accepts an omitted budget `charges`
vector. `RunBudgetReport` in `src/supervise_budget.rs` gives it a Serde empty-vector
default, and `src/supervise/schema_artifacts.rs` does not require it; native budget
tests also cover the older schema without pricing fields. Explicit `null` or
nonempty charges still fail. This compatibility rule does not default missing
lifecycle counters, required evidence arrays, budget totals or hierarchy facts.
Duplicate or additional errors, unrelated roots, missing parents, serial or
unobserved scheduling, and protection/containment/quota denials remain ineligible.
The response exposes only the eligible park as a planning observation; the whole
authenticated report, including the scheduler error and warnings, still binds the
question ID. No native Rust serialization or classifier changes are needed.

For an eligible run, `questions` returns a stable `pq-<64 hex>` ID and asks for
1–16 distinct tracked repository files, including an existing test/verification
target, and an explicitly confirmed bounded task. A reply has this shape:

```json
{"version":1,"command":"answer","request_id":"scope-parser-1","run_id":"wb-0123456789abcdef0123456789abcdef","question_id":"pq-<exact 64 hex digits from questions>","answer":{"confirmed":true,"paths":["src/parser.rs","tests/parser_test.rs"],"verification_target":"tests/parser_test.rs","task":"Fix the parser regression within these files"}}
```

`verification_target` is an existing filename among `paths`, never command argv.
Paths must be canonical repository-relative tracked regular files, without
traversal, symlinks, submodules, Git conflicts or `.git`/`.mars` components.
The repository must be clean, attached to a branch and have a verifiable HEAD.
The service does not evaluate, compile, import or execute answer text. The task
is bounded goal data; JSON has no program, command, runtime or model field.

The question ID binds the logical run, source native ID, attempt number, entire
authenticated status report, branch and HEAD. Answers recheck these before
planning and again immediately before submission, along with tracked file IDs
and clean repository state. Changed evidence returns `stale_question` (or the
precise repository refusal); refresh questions before answering. IDs from other
runs/state domains and unknown IDs are refused. Already-answered conflicting
input returns `already_answered`; reusing a request ID for different input returns
`idempotency_conflict`.

The adapter probes only help before using the native planning commands. When
`check` is omitted, it writes the confirmed task's exact UTF-8 bytes to a private goal file, asks `mars supervise plan
--from-goal GOAL --repo REPO --json`, and retains that native authored JSON intact.
Paths and the verification target remain separate confirmation checks; no scope
or gate suffix is appended to the task. Every authored assignment must stay
within the confirmed paths and the complete set must match exactly. Each Worker
must carry a native typed existing-file verification contract binding its exact
file, identity, phase, role/category and task hash, including the matching planning
assignment for paired plans. A verified Worker must cover the verification target.
The named-check form below uses a separate bounded code/test contract. Path
membership alone supplies no verification evidence; unsupported or missing
contracts are refused with `planning_verification_missing`, without automatic
replanning. For example, the supported literal goal is:

```text
Update `docs/reconnect.md`: append one final line that reads exactly `Use the saved run ID to read status.`. Do not change any other file.
```

Confirm `paths:["docs/reconnect.md"]` and `verification_target:"docs/reconnect.md"`
separately for that goal. Capability reflection reports
`answer_verification:"native_typed_existing_file_contracts_required"`; it does not
claim that arbitrary confirmed tasks have a native verification contract.
Oversized scope, environment requirements,
licensed breakage, primary-worktree targets and re-audit plans are refused.
The service then submits `mars supervise run PLAN --repo REPO --run-id NEW_ID
--machine-global-config CONFIG --machine-global-runtime-root-id ROOT --json`.
It supplies no runtime or model, claim override, admission bypass, dirty-primary
or protected-branch exception. MARS's native plan/runtime defaults, selection,
verification, account, containment and branch gates determine the real outcome.
Planning failure/denial is returned truthfully and never changed into approval.

The answer receipt, authored-plan hash, linkage and predetermined new service
attempt are durably reserved before systemd submission. A crash between durable
files can leave an uncertain reservation; it never authorizes automatic replay. The result reports
`answer_recorded:true`, the exact native ID, service observation and native status;
it does not claim worker admission, acceptance, validation or completion. Repeating
the same answer, including with another request ID, observes that original answer
attempt without replanning or resubmitting. A missing submission receipt, timeout,
disconnect, missing native status or lost unit remains uncertain and cannot trigger
another launch. A partial dispatch persistence failure remains in the returned
observation as `persistence.saved:false`; an answer receipt does not prove the
submission outcome was saved. `status`, `cancel`, actions and safe finalization retry address the
current precise native attempt; historical answer receipts retain their own
attempt identity. Keep the same state directory to reconnect.

For preview, the native `supervise status` reader verifies the finalized artifact
manifest. The exact assignment must appear once in `assignment_traceability`,
with assigned paths and a `produced_diff_binding`. The helper derives claims from
those paths and asks `mars merge preview` to collect the actual managed candidate.
No caller-supplied path, SHA, validation report, or command can substitute for it.
Native merge must identify the configured repository as its **primary** root;
a linked worktree that would redirect mutation to another primary is refused.
`diff` is the current candidate patch. `source_diff` presents that same bounded
patch only when its exact binding matches the authenticated source. When the
candidate changed, historical source-patch retrieval is explicitly unavailable
through this native CLI; the helper does not relabel the changed patch as source.

Apply still requires a successful, accepted, publishable non-Fake final report,
one accepted direct Worker envelope with its single matching Worker report, and
succeeded traceability. These are review/source authority, not proof of validation.
Historical validations whose argv match succeeded, exit-zero, non-timeout journal
records are shown as `historical_success` with `validates_candidate:false`.
Even an authenticated command may have run before a later edit. The adapter never
converts those facts into a passed envelope, infers a command from them, or treats
a successful service exit as validation of the final diff. Command/journal hashes
are returned for inspection; command argv and output are not exported.

A trusted operator must configure `--validation-policy /absolute/path/policy.json`
for the native validation route. The policy is a regular, single-link,
owner-controlled file outside the target worktree, with the same trusted ancestor
and no-symlink checks as the installed executable/config. Its identity and bytes
are pinned into this state domain. Changing/removing/replacing it refuses existing
state as `stale_identity`; it cannot authorize replay of an uncertain operation.
The exact schema is:

```json
{"version":1,"commands":["python3 -m unittest discover -s tests"]}
```

There must be 1–8 nonempty commands, each at most 4096 UTF-8 bytes without NUL;
unknown fields, duplicate keys, and non-integer versions are refused. The operator
must choose known commands appropriate to the repository. This is trusted local
policy, never a webview/request field or a command extracted from a Worker report.
MARS interprets these strings using its existing native shell runner and isolated
candidate-validation sandbox, with its environment clearing, strict offline
confinement, process containment, timeout, and candidate-integrity safeguards.
The adapter does not run an extra local shell or relax any native gate.

The native facility in `src/cli/part2.rs` is
`mars merge preview/apply --validation-command ...` (`CandidateValidationCommand`).
Preview binds the exact configured command list into the native review intent;
**it does not execute validation**. The response therefore shows
`candidate_validation_status:pending`. With no trusted policy it shows
`unavailable` and disables apply. `apply_available:true` means the operator can
request native validation followed by conditional apply; it does not mean the
candidate has passed. The reason is `native_validation_pending_before_mutation`.

On apply, native MARS materializes the reviewed merged candidate in its isolated
runner, executes the exact policy commands, binds their real results to that
snapshot, and rechecks candidate/primary freshness before mutation. Failure,
unavailable containment, changed candidate state, or unproven validation cannot
be reported as applied. The native CLI owns this validation-and-mutation boundary;
there is no separate pre-apply validation receipt being synthesized or rebound by
the adapter. The native preview, full v2 watermark, and review intent remain
unchanged in private state until apply. The resulting native receipt is retained
with its original fields in a private attempt-specific file and referenced by the
action registry. No passed validation envelope is generated by Python.

The candidate binding must equal the authenticated source binding, including
primary/agent HEAD, merge base, and diff OID. MARS must report safe preview
readiness. Diffs are limited to 65536 UTF-8 bytes and 256 changed paths; a truncated
preview cannot apply. Native responses larger than 1 MiB fail closed. The caller
reviews the returned diff and submits **that preview ID**, never a replacement
watermark, command, or validation report.

## Local guarded apply

Apply is disabled by default. A trusted operator can configure
`--apply-branch workbench/integration` (or another exact `workbench/<token>`)
and the trusted `--validation-policy` described above. Only that local integration branch is eligible. Main/master/trunk, other branch
names, detached HEAD, and branch/HEAD mismatches are refused. The policy reserves
`workbench/` for operator-authorized local integration; do not configure it for a
forge-protected branch. Forge branch-protection discovery is not provided by
this local adapter, and no remote permissions are inferred from `origin`.

```json
{"version":1,"command":"preview","run_id":"wb-0123456789abcdef0123456789abcdef","assignment_id":"worker-1"}
```

After reviewing an eligible preview, use its returned `p-<64 hex>` ID:

```json
{"version":1,"command":"apply","run_id":"wb-0123456789abcdef0123456789abcdef","preview_id":"p-<returned digest>","request_id":"apply-worker-1"}
```

The helper re-reads authenticated source evidence, checks exact branch/HEAD, and
holds Git's standard `HEAD.lock` across check and apply to prevent a cooperating
checkout from switching to a protected branch at the same commit. Existing lock
files cause refusal. MARS's normal mutation/lease gates and exact reviewed v2
watermark protect primary state and candidate freshness during apply. The helper
does not generate a new preview at apply time, force a gate, rebase, commit, reap,
push, or publish. Native merge apply changes primary worktree/index contents;
it does not advance HEAD. As with native MARS, do not run non-cooperating external
Git writers against the repository during mutation. A crash can leave HEAD.lock;
a timeout, missing JSON, or inconsistent apply report deliberately retains it
because native Git descendants may still be active. Reconcile the recorded
uncertain action before normal operator lock recovery.

An apply attempt is durably reserved before the delegated scope is spawned,
with a generated attempt ID and exact preview identity. Only a `Popen` failure
to create the scope client proves no dispatch (for example ENOENT, EACCES,
ENOEXEC, or resource exhaustion before execution). The action becomes
`not_started`, `applied:false`, and only the helper's own HEAD.lock inode is released. It returns `command_not_started`. Repeating the same
request or an identical request under another ID can retry that same action after
normal source/policy/branch checks, with a new attempt ID. All aliases continue to
reference one action; a later successful retry is never repeated by another alias.
A replaced lock belongs to its new owner and is preserved.

Once process creation succeeds, a timeout, missing/malformed JSON, output/decoding
failure, or mismatched candidate/intent leaves `dispatch_uncertain` and retains
the lock. These outcomes cannot prove that mutation did not occur. Repeating the
request returns uncertainty without respawning. A consistent native refusal or
blocked receipt is an observed `applied:false` result, with its real command exit
code, and releases the owned lock. Native apply JSON has no preview-only freshness
watermark; the adapter checks its matched review status, candidate binding,
metadata, diff/path facts, and exact policy intent. A claimed positive result also
requires passed bound validation and safe readiness. Receipt/attempt mismatches
are refused. `ok:true` means request handling, not successful application.
Investigate uncertain actions with existing native operator tools; do not delete
state to force replay.

Run-specific availability appears in `questions`/`preview` results, and a
correction returns native evidence for its exact action. Global capability
strings describe conditional routes, not a claim that every run supports them.
The helper probes native `--help` contracts before using new action commands;
older MARS executables that interpret unknown commands as goals are refused.

## Verification

Run the complete no-credential service suite on a disposable Linux filesystem:

```bash
TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  scripts.tests.test_workbench_session scripts.tests.test_workbench_actions \
  scripts.tests.test_workbench_issues scripts.tests.test_workbench_questions
```

The ordinary Linux CI step uses the runner's temporary disk directory and real
file and directory fsync. These tests use controlled Git/systemd/native command
responses; they never launch a model, contact a real manager, or read credentials.
They exercise reservation capacity, current and legacy records, concurrent
status/list/cancel and reconnect, dispatch uncertainty, bounded output and local
child reaping, issue HTTPS contracts, authenticated question projection, scoped
answers, resident correction evidence, exact previews and refusal recovery.
Contract fixtures do not establish native cryptographic authenticity or actual
provider admission. All successful fixture writes execute real fsync; selected
failure tests inject explicit I/O errors without replacing other fsync calls.

Real-provider and native observations are separate and opt-in. No native fixture
is enabled by the ordinary CI step. To use an already installed binary for the
non-provider native component checks, explicitly set `WORKBENCH_TEST_MARS` and run
`scripts.tests.test_workbench_actions.RealCliTests` and
`scripts.tests.test_workbench_questions.NativeCommandShapeTests`. The former can
perform a real validation/apply only inside its disposable Git fixture. A native
containment refusal, missing JSON or stale/substituted result is a refusal or
uncertain outcome, never proof of application. No host installation is performed.

`WORKBENCH_TEST_PUBLIC_ISSUE=1` enables the separate read-only public HTTPS
check in `scripts.tests.test_workbench_issues.PublicIssueTests`.
`WORKBENCH_QUESTIONS_LIVE_CONFIG` enables `LiveQuestionsTests` against an existing
owned preclaim run. Its owner-controlled JSON contains `argv` (the normal service
configuration argument array) and `run_id`; optional `goal_file` and `answer`
check native authored-plan shape. It never submits an answer or starts a worker.
A real question/answer replay, live resident correction acknowledgement and
provider-backed run require independent operator validation on the installed host.
Do not infer those results from controlled adapter fixtures.

For ordinary code/test changes, the optional typed scope/answer `check` selects
an existing private operator policy command by SHA-256, with at most three
tracked files. See [the bounded code/test contract](WORKBENCH_OPERATOR_V1.md)
for the supported adapters, native typed request and exact candidate receipts.
This path does not reinterpret a code fix as the literal append operation.
