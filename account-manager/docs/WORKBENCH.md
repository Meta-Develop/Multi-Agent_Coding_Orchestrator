# Orca Workbench daily controls

The [Project Inbox](WORKBENCH_INBOX.md) reads scoped stored GitHub/Linear links
and known actor counts. Workflow intake and revision preparation require the
integrated session producer; the current connection reports them unavailable.

Open **Workbench** from the normal MARS sidebar (`#/workbench`). Connect the
installed local runtime, select a registered Git project, and select its existing
worktree. Activity loads for that worktree. **Refresh activity** retains the
worktree selection and stable row keys; it never opens a window or launches an
agent. All counts describe the latest complete listing, rather than a live stream.
An unavailable or truncated listing displays **unavailable**, not an invented zero. At small widths, the Workbench-scoped stylesheet reduces the
existing sidebar to its icon rail while preserving accessible link names and
keyboard order; activity cards stack and actions wrap.

Supported installation: Orca **1.4.282**, current Windows user,
`%LOCALAPPDATA%\Programs\orca\resources\bin\orca.exe`. The pinned compiled package
reports commit `9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a`. Discovery uses the native
executable directly, without PATH, a shell, Node, or the command shim. Other
platforms, installation layouts, and versions remain unavailable. **Connect**
only connects. For first startup, **Launch Orca and connect** explicitly launches
the installation-paired `%LOCALAPPDATA%\Programs\orca\Orca.exe`, with no arguments,
then waits for real native status before listing projects. This ordinary desktop
uses Orca's default profile. Workbench neither owns nor stops its process tree. Example project paths in fixtures are generic,
such as `C:/code/example`; no workstation or local repository identifiers belong
in this document.

## MARS Workbench overview

The desktop window and navigation identify **MARS Workbench**. The ordinary
start route (`#/`) is **Overview**. Package/binary identifiers, account config
identities, storage paths and registered IPC names remain unchanged.

Overview reads the existing typed provider/account/quota commands. Quota cards
retain every listed account, the actual launch selection, sourced utilization,
reset time, capture time and source. Missing signals, collection failures and
missing provider results stay distinct. A capture time is an observation, not a
live balance; a passed reset is marked as potentially outdated. Refreshing the
account summary reads metadata and quota again; account access checks, provider
launch, login and selection remain deliberate actions on Accounts.

Workspace and session summaries reuse observations from Workbench and Sessions
in the current window. No workspace or status cache is invented on disk. On a
cold start there is no observed workspace or session progress. The existing
remembered logical run ID can offer recovery, but does not establish progress.
Choosing a worktree records its displayed metadata for Overview; activation
remains separate. Project/worktree refresh, connection changes and stale
worktree failures clear this selection. No repository is scanned on Overview.

Session progress retains its route label, attempt, service freshness and local
read time. It is explicitly an earlier observation on Overview. Questions and
candidate/native validation appear only after the corresponding Sessions
queries returned them for that same logical run and native attempt. Refreshing
session status invalidates that extra evidence. Unknown questions never become
an empty queue, and a successful service exit never becomes validation success.
The overview does not claim that the independently selected account/workspace
is bound to a session.

**Open run &lt;ID&gt;** links to `#/sessions?run=<ID>`. Sessions pins that exact ID
ahead of another remembered selection and waits for **Connect route** before
issuing list/status requests. Opening Overview never connects WSL/SSH, opens
Orca, launches a provider, signs in, or probes account access. Account authority
availability and metadata reads continue through their existing commands.

Keyboard navigation includes a skip-to-content link, visible focus and native
links/buttons/selects. The overview stacks at narrower widths; navigation uses
a scrollable row below desktop width. No native window size policy was changed.
The parent integration is responsible for Windows window-title and runtime
verification. Frontend tests use mocked IPC only.

Provider account management remains on **Accounts**; persistent Linux runs use
**[Sessions](SESSIONS.md)**. These routes retain separate native state. Workbench
discovery and connection do not depend on native provider account authority.

## Reusable templates and existing workflows

Workbench's **Reusable task templates** are shipped recipes: Scoped change,
Regression fix, Acceptance check, and Scoped GitHub issue. **Prepare** opens the
ordinary Sessions route with a closed template ID; it neither connects a route
nor starts work. Templates remain available when Orca is unavailable. In Sessions,
choose the prepared repository's existing route, explicitly **Connect route**,
enter a bounded scoped goal or issue, and deliberately **Start session**.
The independently selected Orca workspace does not select a Sessions repository.

Task recipes append displayed, fixed guidance to the operator's goal within the
existing 65,536-byte task limit. The issue recipe sends the existing issue request
unchanged, preserving public snapshot/fingerprint validation. Neither path adds
runtime, executable, schedule, account, repository-path or publication controls.
MARS planning confirms assigned paths; questions, candidate review and acceptance
continue through the existing run. **Run instances** are separate from recipes.
A failed admission reporting a real run ID pins that run while preserving the
same pending request/payload for recovery; it never becomes a template instance
or an automatic replacement run.

**Remember template choice** stores only
`{version:1,template:<shipped ID>}` under
`maco.workbench.v1.template-preference` in the app's WebView local storage,
outside target repositories. The read limit is 128 characters; unknown IDs,
versions and extra fields are rejected. **Forget template preference** removes
only that preference. No custom prompt history, chat/account data, native paths,
bot definitions or notification settings are copied. Ordinary pending Sessions
recovery retains its existing separate storage contract. No task is inferred from
a template alone, and remembering a choice never starts a run.

After selecting an Orca project/worktree, **Existing Orca Bots & automations**
offers the existing first-party management paths below. `workbench_management`
accepts only an opaque worktree handle and `bots`, `automations` or
`notifications`. It reuses the native exact-instance and desktop gate. Its only
CLI operations are catalog/worktree validation, status, optional explicit desktop
open, and workspace activation. The destination panel is then a manual next step;
the UI does not claim it was opened. Select the matching project in Orca before
inspecting global definitions/history. No inventory is imported into MARS.

**Notification preferences ↗** verifies the workspace, then directs the operator
to **Orca Settings → Notifications** for native desktop preferences. Mobile
delivery has its separate **Settings → Mobile** flow. Opening either path does
not change preferences, request pairing, subscribe, enable schedules, create/run/
delete bots, connect services, or send messages/test notifications. Orca owns all
subsequent deliberate management actions; Workbench adds no scheduler.

## Daily actions and evidence

| Control              | Supported operation                                                                          | What the result establishes                                                                                                                                                                   |
| -------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Activate worktree    | `worktree activate` with retained `identity:`                                                | Runtime activation acknowledgment; headless success does not establish a window.                                                                                                              |
| Open Orca            | Fixed installed GUI launch, official status before and after, then activation                | Explicit ordinary desktop request. Only `available` with running/reachable status establishes desktop availability.                                                                           |
| New terminal         | `terminal create --worktree identity:…` with **no command**, shell, title, or focus argument | A default-shell terminal was created. Upstream `surface: visible` establishes tab adoption, not foreground visibility. `background` and missing/unknown surface remain explicitly unverified. |
| Edit changed files   | `file open-changed --mode edit --focus --worktree identity:…`                                | Counts of opened/skipped targets, with file paths and skip reasons omitted. Deleted files may be skipped.                                                                                     |
| Review changes       | `file open-changed --mode diff --focus --worktree identity:…`                                | Opened/skipped diff target counts; no publication, review send, or merge.                                                                                                                     |
| New browser tab      | `tab create --focus --worktree identity:…`, no URL                                           | Acknowledged first-party tab request in the selected worktree. No arbitrary URL or headless browser option.                                                                                   |
| Return to terminal   | `terminal switch --terminal <retained-native-handle>`                                        | Exact native terminal selection. `focus.navigated: false` or absent navigation evidence is reported as skipped/unverified.                                                                    |
| Return to browser    | `tab switch --page <retained-page-id> --focus --worktree identity:…`                         | Exact page request, never a mutable tab index. Window availability and foreground visibility are distinct.                                                                                    |
| Agent/chat workspace | `worktree activate` through the desktop gate                                                 | Explicit workspace handoff. The pinned CLI has no chat-tab switch command; select the chat in Orca.                                                                                           |

Every CLI command has fixed argv and appends `--environment local --json`, except
`--version`. No webview endpoint accepts commands, file paths, URLs, native
selectors, session IDs, executable paths, profiles, or remote targets. Creation
and navigation are explicit user actions. Ambiguous failures are never retried
automatically; a timed-out creation may already have taken effect.

## Activity projection

`terminal list --include-visual-layouts --worktree identity:…` supplies terminal
labels, connectivity, orphan status and optional split/group/tab/pane topology.
The topology's `active` marks the active **pane in its tab**, not the foreground
tab or window. Its tab count is shown only when topology is supplied. The adapter
validates local execution host, worktree ID and worktree path. Pane/tab bindings
are retained natively and revalidated before switching. A terminal must have a
connected PTY and incarnation to offer direct return: upstream can mark a sleeping
agent connected too. Unverified live processes show **Check in Orca** with direct
return disabled, rather than waking a saved agent.

`agent list --worktree identity:…` supplies chat and terminal agent states:
`working`, `blocked`, `waiting`, and `done`. Rows display agent kind/type and
actual state. Upstream conversation titles can fall back to prompt/task text, so
agent titles, last replies and session addresses are excluded. Chat progress does
not imply an agent was launched by MARS. `tab list --worktree identity:…` supplies
browser labels, active flags and optional `loaded: false` status. URLs, profiles,
page contents and annotations are excluded. `reference list --worktree identity:…`
supplies linked-reference counts and provider/type labels; URLs and reference
keys remain native-held. Issue and PR editing is an Orca handoff.

`status` supplies `app.running`, `app.desktopWindowStatus` and
`runtime.reachable`. Known runtime capabilities `agent-session.structured.v1`
and `terminal.program-status.v1` project to advertised/not-advertised indicators;
a missing capabilities field stays **unverified**. Capability strings, runtime
IDs, authentication and unrelated status metadata are never returned. Core daily
commands follow the pinned command contract; unsupported/missing methods make
the corresponding section unavailable. Capability absence is not evidence of an
empty activity list.

## First-party handoffs

All handoff buttons first verify/open the ordinary Orca desktop and activate the
selected, revalidated worktree. Feedback says **Workspace handoff verified** only
when activation and the final official window status agree. The destination
panel itself remains a clearly labeled manual next step:

| Button                   | Precise upstream destination                                       | Boundary                                                                                                                                                        |
| ------------------------ | ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Bots                     | Settings → **Bots**; bot settings also expose **Connectors**       | No bot creation, connector offer, subscription or message send. Global bot inventories are not queried.                                                         |
| Mobile companion         | Settings → **Mobile** → **Mobile pairing** / **Connected devices** | No pairing request, QR/device code, auth read or background pairing.                                                                                            |
| PR / CI checks           | Selected worktree's pull request checks                            | No guessed CI status or CLI “open checks” command; inspect and act in Orca.                                                                                     |
| Automations              | **Automations** sidebar shortcut                                   | Definitions and history stay in Orca. Global list/show/runs are not queried because the CLI list is not worktree scoped. No automation start.                   |
| Notification preferences | Settings → **Notifications**                                       | Explicit manual desktop-preferences path; no preference writes, OS permission request, subscription or test send.                                               |
| Issues / PR links        | Selected worktree's linked issue/PR controls                       | `reference list/add/remove` and `worktree create/set --linear-issue` exist upstream. Workbench uses only scoped reference listing and a manual editing handoff. |

The CLI also exposes environment list/show and explicit local routing; global
saved-environment inventories and endpoints are outside this surface. Merely
supporting an upstream command does not grant access to another project's data.
No first-party CLI selector was found to open these settings/check panels
directly. Buttons do not claim those panels were shown. A blocked, initializing,
unknown or unreachable desktop disables view handoffs with actionable feedback;
command-free terminal creation can still return its true background outcome.

## Source contract and trust

Inspected public installed sources, relative to
`resources/app.asar.unpacked/out/`, and the packaged `out/main/main-runtime.js`:

- `cli/specs/core.js`, `browser-basic.js`, `file.js`, `agent-conversations.js`,
  `reference.js`, `environment.js`, `automations.js`, and `bot.js`: packaged CLI
  help/flag registry, including command-free terminal create and first-party
  tab/page selectors. Native help execution requires Windows; Linux interop
  failed before the executable could run. No live user-data command was run.
- `cli/terminals/terminal.js`, `terminal-format.js`,
  `main/chunks/runtime-terminal-list-CqFg9RLQ.js`, and packaged main runtime:
  list/create/focus output, topology and `visible`/`background` outcomes.
- `cli/agents/agent-conversations.js`,
  `main/chunks/agent-conversation-methods-BtB997KU.js`: scoped agent output;
  `title` can derive from `taskTitle`, which is deliberately omitted.
- `cli/browser/browser-tab.js`, `browser-format.js`, `cli/files/file.js`, and
  `main/chunks/runtime-workspace-reference-queries-Bbi-d-V7.js`: page IDs,
  changed-file aggregate result and reference envelope.
- `cli/runtime/status/status.js`, `shared/remote-runtime/session-graph/cli-app-status-projection.js`,
  and runtime capability modules: official window truth and capability fields.
- `renderer/assets/useSettingsNavigationMetadata-B9bGHBZs.js`,
  `bot-settings-open-XAsx_PbB.js`, and checks-panel presentation: actual handoff
  labels and UI destinations. Existing pinned MIT attribution remains in
  [NOTICE](../NOTICE).

For the template/management work, the same pinned **1.4.282** official installed
implementation at commit `9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a` was inspected
read-only again (program resources only):

- `cli/specs/bot.js`: bot list has no project flag; chats include last asked/said
  text; create/offer, connectors, tools and replies can have effects and are excluded.
- `cli/specs/automations.js` and `cli/automations/automations.js`: list supplies
  no selector to `automation.list`; show and history require global automation
  identities. Create/edit/run/remove remain upstream actions. The underlying
  `shared/rpc-contract/automations/automation-selector-params.js` supports scope
  selectors, but the pinned public CLI list does not expose them. MARS does not
  bypass that CLI boundary with private RPC or filter a global response locally.
- `shared/bot-deep-link.js` and `main/chunks/bot-deep-link-open-BSnZqw-U.js`:
  bot/conversation links resolve chats, not a settings-management opener.
- `renderer/assets/bot-settings-open-XAsx_PbB.js` and
  `useSettingsNavigationMetadata-B9bGHBZs.js`: Bots/Connectors and the native
  Notifications pane are internal first-party navigation. Notification defaults
  in `shared/notifications/notification-settings-defaults.js` are not applied by MARS.

Tests use mocked IPC and fake CLI step queues only. The production hash-entry
regression follows Workbench → Prepare → Sessions without starting a run, and
checks the notification-management IPC. Native regressions reject recreated
worktrees, blocked desktops and unsupported management destinations, and the
ordinary production registration test retains all existing commands plus
`workbench_management`. Parent integration owns Windows/native workflow validation,
the final integrated Workbench head, and publication. No live subscription,
notification, bot, account, pairing or external-send exercise belongs to development.

Repository ownership continues to follow
`shared/execution-host/execution-host.js:isRepoOnCatalogHost`: normalized host
parts must establish local catalog ownership; a drive path alone is insufficient.
Before every selected-worktree operation, the native adapter re-reads repository
registration and verifies ID, Git kind, local host and canonical stored drive
path, then revalidates worktree ID, canonical `wt2:local:…` identity and path.
It refuses deleted, recreated, moved, duplicated or reassigned selections.
Detached HEAD's empty branch normalizes to absent. Remote and folder workspaces
remain excluded. Surface returns re-list their scoped inventory before and after
desktop activation, and never substitute the current active tab.
If a terminal or browser page closes, loses its live process, or changes its
retained binding, the adapter returns `staleSurface`. Workbench refreshes activity
without clearing the valid project/worktree selection or retrying navigation.
Unchanged rows keep their focus keys; if the focused row disappears, keyboard
focus returns to **Refresh activity**. A deleted or replaced worktree still
returns `staleSelection` and requires a fresh worktree selection. If the activity
refresh fails, its error is shown and an explicit refresh remains available;
if it discovers a stale worktree, that selection is cleared.

IPC entry points are `workbench_runtimes`, `workbench_connect`,
`workbench_projects`, `workbench_worktrees`, `workbench_enter`,
`workbench_daily`, `workbench_daily_action`, and `workbench_management`, registered in production
`commands.rs`. Blocking CLI work runs on Tauri's blocking pool under one native
mutex. Opaque handles expire on reconnect, catalog/worktree refresh, scope change,
failed inventory or changed native bindings. Normal same-scope activity refresh
retains handles for unchanged rows so keyboard focus can survive.

The process runner uses closed stdin, discarded stderr, a cleared environment
with explicit OS-location variables, a 2 MiB output limit, a 2,000-row limit,
a 20-second execution/IO deadline, and a separate two-second cleanup deadline.
Each listing has its own deadline. Unix uses an owned process group and retains
the unreaped leader until cleanup. On macOS, signaling a zombie-only group can
return `EPERM`. Cleanup reaps the exact owned root, then accepts that result only
if a non-destructive signal-zero probe reports the group absent (`ESRCH`). A
remaining group or any other error stays an unverified cleanup failure. No
destructive group signal is sent after releasing the leader's PID. Windows
creates a private unnamed
kill-on-close job with **no breakaway permission for any CLI operation**.
`CreateProcessW` uses `STARTUPINFOEXW` with `PROC_THREAD_ATTRIBUTE_JOB_LIST` to
admit the newly created root at creation, before it executes. An explicit
`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` passes only stdout's writer and the null
stdin/stderr handle. The job handle is not inherited. Native attributes require
Windows 10 / Server 2016 or later; creation failures have no uncontained fallback.
No NT identity/resume API, process/thread census, candidate source, parent-PID
inference, timestamp or sequence evidence participates in production execution.

Windows cleanup targets only the retained root creation handle and the job
whose members the kernel admitted. It closes stdout without a worker or EOF
wait, terminates the job, polls the root handle and the job's active-process
count, then closes owned handles. It never discovers, opens, assigns or stops
another process by PID, image/path, window, apparent ancestry or creation order.
A failed termination, wait, accounting query or drain deadline reports a typed
`timeout` with **cleanup could not be verified**, even after successful CLI exit.
Repeated cleanup retains that failure; disposal or kill-on-close is not proof of
a verified drain. A later window probe cannot replace that timeout with success
or a blocked-window classification. Raw CLI errors, envelopes, output previews,
prompts, replies, credentials and pairing material never cross IPC. MARS retains
run admission and publication ownership.

### Explicit operator desktop handoff

The pinned 1.4.282 native CLI starts an interpreter, and `cli/runtime/launch.js`
intentionally spawns an independently lived desktop with `detached: true`,
`stdio: 'ignore'`, and `unref()`. Silent job breakaway would also release its
interpreter; parentage and process order cannot authorize recapturing it. There
is no qualified upstream Windows CLI new-window launch compatible with strict
containment here. **Production Windows Open never executes CLI `open`.**

Instead, **Launch Orca and connect** (before connection) and **Open Orca** (for a
selected worktree) perform a first-party operator handoff:

1. Verify the pinned CLI version and obtain official local desktop status.
   The native launch rechecks the version even for an existing connection.
   Refuse `blocked`; do not stop or replace a running server. Initial launch is
   allowed before the runtime is running; a selected-worktree Open requires an
   already reachable, openable runtime. An already available window needs no launch.
2. Resolve the canonical installation-paired `Orca.exe` beside `resources`,
   rejecting missing or redirected GUI files outside that installation root.
   This is installation verification, never evidence about a running process.
3. Launch that GUI directly with no arguments, shell, PATH lookup, profile,
   executable override or new helper. All standard streams are null. Its closed
   environment keeps OS location and tool-discovery variables (including PATH,
   PATHEXT and COMSPEC) so the ordinary desktop can find installed tools; CLI
   invocations retain their stricter location-only environment. Node/Electron,
   profile and Orca launch overrides remain excluded. The desktop
   uses an explicit creation handle list containing only the null stream handle,
   preventing accidental inheritance of another invocation's pipe writer. It
   is outside the CLI invocation jobs; its creation handle is closed without a
   wait or termination. Workbench does not claim ownership or cleanup of its tree.
4. Poll fixed, normally contained `status --environment local --json` commands
   against one shared 20-second readiness deadline. Only `app.running`,
   `runtime.reachable` and `desktopWindowStatus: available` establish a window.
   Startup `cliFailed` responses can be retried within that deadline; cleanup
   timeouts and invalid metadata propagate. There is no repeated GUI launch.
5. Require another fresh native status. For a selected worktree, revalidate its
   retained identity/path after launch, then request normal activation and report
   the post-activation status. Cold startup lists projects without activating an
   arbitrary workspace.

The GUI can remain open after success, failure or timeout, including during its
initial startup. Its independent lifecycle is intentional, not an assertion of
verified cleanup. Ordinary launch may reuse Orca's existing first-party instance;
it cannot force a new window, bypass a blocked provider, guarantee foreground
focus or select a custom profile. If window verification fails, check Orca before
retrying. Workbench's launch buttons and timeout feedback state these limits.
An outer host/administrator job can still restrict the desktop's lifetime; this
handoff does not bypass host containment.

The supported OS contracts are Microsoft's
[process creation and retained handles](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw),
[creation attributes, including job and handle lists](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute),
and [job membership and termination](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

## Regression replay

`workbench_daily_tests.rs` uses source-derived realistic metadata with sentinel
private fields, no real profiles or account/session data. Coverage includes
projected capabilities, nested topology, opaque and stable handles, scoped
ownership, partial/foreign/truncated payloads, command-free background creation,
exact terminal/page navigation, closed surfaces, changed-file aggregate counts
and blocked desktop refusal. Existing ownership, activation and process lifetime
regressions remain. Frontend tests cover counts/statuses, guarded controls,
background acknowledgment and the production `main.tsx` hash route/sidebar;
keyboard activation retains worktree selection and row focus through refresh.

The catalog-only fake rejects every unexpected operation, including operation
families integrated by other supported desktop features. Its rejecting fallback
does not require provider/account types in the daily-only sources.

Native process tests launch only this test executable and purpose-built helpers.
No test calls installed Orca, opens real accounts, launches agents or publishes.
The independent sentinel has no fixed lifetime and is released through private
stop IPC, with a bounded exact-child kill/reap fallback in its guard. The desktop
stand-in also stops through private IPC and reaps its own child. Atomic readiness
files and a separate 15-second fixture startup handshake exclude slow fixture
startup from test IO deadlines. Fixture libtest children explicitly use one test
thread. Runtime and inherited-writer timeout cases consume a positive 150 ms
budget after readiness; success, failure and overflow retain their two-second
IO budgets. Inherited-writer cases also verify the root exited first. These
fixture budgets do not change production's 20-second per-operation deadline,
shared desktop-readiness deadline, or separate two-second cleanup limit.
Windows tests retain fixture handles before releasing the launcher and restrict
parent-side fixture handle inheritance, including the independent sentinel.
No global process/thread sweep runs,
even in tests; fixture-only PIDs are supplied through private IPC and never used
as production ownership evidence.

Targeted tests in `workbench_process_tests.rs` cover:

- `ready_child_output_reaches_eof_and_cleanup_reaps_a_zombie_only_group`:
  real ready children with no descendants and with 128 KiB of output, exercising
  kernel EOF, reads across pipe capacity, buffered tail preservation, and the
  macOS zombie-only-group cleanup regression.
- `macos_group_permission_failure_is_not_accepted_while_group_exists`:
  a retained live fixture group cannot turn `EPERM` into verified cleanup.
- `eof_while_the_owned_child_is_running_still_observes_the_execution_deadline`:
  kernel EOF alone cannot turn a still-running child into a successful operation.
- `timeout_inherited_pipe_overflow_failure_and_success_clean_owned_descendants`:
  ordinary containment and an independent ready sentinel across all exit paths,
  including Windows/macOS inherited-pipe and runtime timeouts. On Windows this
  also covers a hidden inherited writer despite a descendant's null stdout.
- `read_error_cleans_the_same_owned_tree_as_timeout` and
  `nonblocking_pipe_is_cancellable_without_waiting_for_writer`: same-thread IO,
  bounded read failure, and retained-pipe disposal.
- `windows_operator_desktop_survives_initial_startup_and_all_cli_outcomes`:
  the production OS desktop launch with a private GUI stand-in; closing the
  creation handle before readiness; successful startup; survival and fresh IPC
  responses after CLI success, failure, timeout, inherited pipe, overflow and
  injected read failure; release only through private fixture IPC.
- `unix_independent_desktop_survives_initial_startup_and_all_cli_outcomes`:
  the same outcome checks on macOS/Linux, with a separate inert desktop fixture
  that reaps its own child after private stop IPC. The detached-launcher Unix
  regression separately retains the zombie-only CLI group case.
- `windows_desktop_does_not_inherit_an_unrelated_pipe_writer`:
  a real inheritable pipe reaches kernel EOF while the independently launched
  desktop fixture is still alive. This reproduces the former broad-inheritance
  production launch without relying on a concurrent-spawn race.
- `windows_cli_job_contains_even_detached_descendants_without_adoption`:
  kernel containment of a launcher/interpreter/detached-descendant stand-in,
  including an accidentally routed Open, with no adoption mechanism.
- `windows_unverified_job_drain_is_sticky_and_never_reported_as_success`:
  injected accounting failure remains unresolved and overrides successful exit.
- `desktop_status_probe_requires_real_available_status_and_preserves_cleanup_timeouts`
  and `desktop_launch_requires_a_canonical_installation_paired_gui`: native
  status interpretation, startup retries, blocked/expired probes, typed failures,
  fixed installation pairing and redirected GUI rejection.
- `desktop_readiness_retries_share_one_positive_budget`: repeated startup
  failures consume the same readiness deadline without resetting it per probe.

Hosted run [46372584250](https://github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/actions/runs/46372584250)
tested `be01a190` through its merge ref. Windows's ready success fixtures exhausted
their IO budget because Rust's default child creation inherited the original
stdout writer even when the descendant used null stdout. The success fixture now
clears inheritance on its own stdout handle before spawning that descendant;
explicit inherited-writer fixtures keep the behavior and must time out. The
parent reader still requires EOF and never treats a successful root exit as EOF.
Production desktop creation also restricts inheritance so an independent GUI
cannot accidentally retain a CLI writer. macOS's detached-GUI success reached
cleanup and hit the zombie-only-group `EPERM` case, rather than exhausting IO.
See Rust's [Windows process implementation at the pinned toolchain](https://github.com/rust-lang/rust/blob/1.94.1/library/std/src/sys/process/windows.rs)
and Apple's [group-signal implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_sig.c)
(`killpg1`). Neither defect is addressed by extending deadlines or dropping EOF
and cleanup verification.

Adapter tests separately cover cold startup before catalog access, version and
blocked gates, launch/status/activation ordering, stale worktree replacement,
window loss and preserving cleanup timeouts without another status query.
Frontend tests cover the one-click startup IPC action, duplicate-action guard,
visible independent-desktop limits, and safe timeout feedback. Native Windows
and macOS execution is required to qualify OS behavior; a Linux type check alone
cannot establish those results.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked workbench
cargo check --manifest-path account-manager/src-tauri/Cargo.toml --locked
cd account-manager
npm test
npm run typecheck
npm run build
```

Windows desktop/CLI replay is performed separately by the parent. Fixture success
and a headless acknowledgment must never be reported as a witnessed native window,
editor, browser or destination panel.

## Portable Windows GUI preview

The **Account Manager CI** workflow (`.github/workflows/account-manager.yml`)
can produce an unsigned Windows x64 preview without compiling on the operator's
machine. In the first-party `Meta-Develop/Multi-Agent_Coding_Orchestrator`
repository, open **Actions → Account Manager CI → Run workflow**, select a
reviewed branch/ref containing this workflow, enable **windows_preview**, and run.
The input defaults to **false**. Pushes, PRs, and manual runs without the opt-in
keep their existing checks and do not build or upload the preview. Forks cannot
run the preview job. The workflow must be available on the default branch before
GitHub offers manual dispatch.

Alternatively, from PowerShell with an already authenticated GitHub CLI, dispatch
a reviewed branch (change `main` if needed):

```powershell
$repo = 'Meta-Develop/Multi-Agent_Coding_Orchestrator'
$ref = 'main'
gh workflow run account-manager.yml --repo $repo --ref $ref -f windows_preview=true
if ($LASTEXITCODE -ne 0) { throw 'Dispatch failed' }
gh run list --repo $repo --workflow account-manager.yml --event workflow_dispatch --branch $ref --limit 5
```

Select the run you just dispatched by its ref, commit, and time; its URL also
contains the run ID. The **Windows Workbench preview** job waits for the existing
**Required account manager CI gate**. After it succeeds, the run's **Artifacts**
contains `mars-workbench-windows-x86_64-<full-source-commit>`, retained for seven
days. Download and extract it, or use the following PowerShell commands. GitHub
CLI authentication is for dispatch/download only; the preview job has only
`contents: read`, receives no operator account data or added secrets, and
launches the real production GUI only for the bounded first-run smoke below. It
does not connect to Orca or an account authority.

```powershell
$repo = 'Meta-Develop/Multi-Agent_Coding_Orchestrator'
$runId = Read-Host 'Run ID from the dispatched workflow URL'
gh run view $runId --repo $repo --json status,conclusion --jq '{status, conclusion}'
if ($LASTEXITCODE -ne 0) { throw 'Cannot read workflow status' }
# Repeat run view until status is "completed"; require conclusion "success".
$run = gh run view $runId --repo $repo --json status,conclusion | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $run.status -ne 'completed' -or $run.conclusion -ne 'success') {
  throw 'Workflow has not completed successfully; check status again before downloading'
}
$sha = (gh run view $runId --repo $repo --json headSha --jq '.headSha').Trim()
if ($LASTEXITCODE -ne 0 -or $sha -notmatch '^[0-9a-f]{40}$') { throw 'Cannot read source commit' }
$artifact = "mars-workbench-windows-x86_64-$sha"
$out = Join-Path $PWD $artifact
gh run download $runId --repo $repo --name $artifact --dir $out
if ($LASTEXITCODE -ne 0) { throw 'Artifact download failed' }
Set-Location $out
```

`gh run watch --exit-status` is optional. It may not work with a fine-grained
personal access token; `gh run view --json status,conclusion` above is the status
method for that case. A nonzero watch exit alone does not establish a failed run.

The artifact contains exactly `mars-workbench.exe`, `mars-workbench.pyz`,
`workbench-SOURCE.json`, `mars-wsl-setup.ps1`, `mars-wsl-bootstrap.py`, `LICENSE`,
`NOTICE`, `preview.json`, and `SHA256SUMS`. Keep the setup script and its adjacent
bootstrap together when following the [Sessions setup guide](SESSIONS.md). The JSON records the source commit/link, target,
embedded production frontend, unsigned status, executable size, and executable
SHA256. `SHA256SUMS` covers all eight other files. In the
extracted directory, verify before launching (for a browser download, set `$sha`
to the full commit shown on the workflow run):

```powershell
$ErrorActionPreference = 'Stop'
$preview = Get-Content -LiteralPath .\preview.json -Raw | ConvertFrom-Json
if ($preview.source_commit -cne $sha) { throw 'Source commit mismatch' }
$expected = @('mars-workbench.exe', 'mars-workbench.pyz', 'workbench-SOURCE.json', 'mars-wsl-setup.ps1', 'mars-wsl-bootstrap.py', 'LICENSE', 'NOTICE', 'preview.json')
$lines = @(Get-Content -LiteralPath .\SHA256SUMS)
if ($lines.Count -ne $expected.Count) { throw 'Unexpected checksum manifest' }
for ($i = 0; $i -lt $expected.Count; $i++) {
  $name = $expected[$i]
  $entry = [regex]::Match($lines[$i], '^([0-9a-f]{64})  ' + [regex]::Escape($name) + '$')
  if (!$entry.Success) {
    throw "Invalid checksum entry: $name"
  }
  $digest = $entry.Groups[1].Value
  if ((Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) {
    throw "Checksum mismatch: $name"
  }
}
if ((Get-FileHash -LiteralPath .\mars-workbench.exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $preview.executable.sha256) {
  throw 'Executable does not match preview.json'
}
Start-Process -FilePath .\mars-workbench.exe
```

Use Windows x64 with the Microsoft Edge WebView2 runtime and the MSVC runtime
available. This is a portable executable, with no installer or bundled runtime;
it embeds `dist` and needs no Node, Rust, development server, or frontend files on
the operator's machine. It is unsigned, so Windows may show an unknown-publisher
warning. The checksums detect corruption; compare the commit with the trusted
workflow run as well. The normal desktop may write its application data; portable
here means no installation step, not a separate data sandbox.

Start the supported existing Orca installation independently. In the preview,
open **Workbench**, select the local runtime, click **Connect**, choose a
registered project and an existing local worktree, then click **Activate
worktree**. When desktop status permits, use **Open Orca** to open it explicitly. No account setup in MARS is required for this handoff. Missing or
unsupported Orca produces the unavailable/unsupported state described above.
Opening is an operator action; CI performs no live connection or activation.

The preview builds on `windows-latest` with the repository's pinned Rust
toolchain and Node version, `npm ci`, `npm run build`, and:

```powershell
cargo build --locked --release --manifest-path account-manager/src-tauri/Cargo.toml --bin mars-workbench --features custom-protocol --target x86_64-pc-windows-msvc --target-dir account-manager/src-tauri/target
```

The desktop manifest is an independent Cargo workspace with its own lockfile.
Its `custom-protocol` feature includes `desktop` and `tauri/custom-protocol`,
embedding the production frontend from `account-manager/dist`. The output is
`account-manager/src-tauri/target/x86_64-pc-windows-msvc/release/mars-workbench.exe`.
Direct Cargo compilation does not run Tauri's `beforeBuildCommand`, so the
workflow explicitly builds the frontend first. It does not invoke the installer
bundler, change signing, install global CLI tools, create releases, or publish
beyond this workflow artifact. Only the nine named files are uploaded; no source
tree, caches, credentials, logs, or Orca installation are packaged.

## First run without account authority

The reproduced portable preview `d531b000` aborted in the Tauri setup hook when
`authority-connection.json` was absent. Normal production setup now creates lazy
account services. **Overview**, **Settings**, **Workbench**, **Sessions**, and other independent
routes open without the managed service. Workbench and Orca provider accounts retain their own native state and use the
existing Orca adapters independently of MARS account authority. Sessions likewise
retains its selected WSL/SSH transport; account authority discovery never chooses
a Sessions route. None requires MARS account setup.

Overview and Settings show the account-authority state and **Retry account
authority**. Missing configuration says setup is required; malformed or unsafe
configuration says invalid configuration; transport/identity failures say
unavailable. Ask the operator to install/configure the genuine managed Windows
authority and its private connection record, then retry without restarting.
Use the reviewed managed deployment described in [Packaging](../../docs/PACKAGING.md);
the portable GUI does not install that service or create its connection record.
Overview retry refreshes account/quota listings. No UI control creates a record,
starts a service, selects an identity, accesses an in-process Windows credential
store, or writes account credentials. Account IPC failures carry
`code: "account-authority-unavailable"`, `state`, and an actionable `message`.

Failed initial discovery is retryable. The first successfully validated Windows
connection stays pinned for the desktop lifetime. A later configuration change
cannot switch that session's authority: restore the original service to recover
pending work, or resolve pending work and restart to adopt a different identity.
Login backends, pending launch retry keys/bindings, and issued login/launch handles
retain their original backend and service. Unix retains its in-process behavior
and explicit Unix socket configuration.

The optional Windows preview job runs a **100-second** first-run smoke against the
real release executable with its embedded production frontend. The disposable
Windows runner supplies isolated, initially empty application directories at the
actual Windows Known Folder paths used by core and Tauri. The smoke refuses any
pre-existing app data; merely changing `APPDATA` would not isolate those APIs.
It requires the native window title **MARS Workbench**, checks actual WebView
roles/names through Windows UI Automation, and covers these supported views:

| View      | Disposable replay                                                                                                                                                                                                            |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Overview  | Workspace/session headings, account quota observation disclaimer, empty account state, List/Grid controls, no fabricated numeric quota. Lower-page text is checked in the accessibility tree even when outside the viewport. |
| Settings  | **Retry account authority** must complete a new native typed response: exactly the previous generation + 1, still **Setup required**, with the missing managed connection explanation.                                       |
| Workbench | Missing native Orca installation, disabled Local runtime and Connect, usable Check again.                                                                                                                                    |
| Accounts  | Independent local Orca section, MARS Provider picker and Claude Code/Codex CLI/Cursor/Grok CLI/Gemini CLI headings; **Find local Orca** completes with the real missing-installation state.                                  |
| Sessions  | Initial disconnected state, disabled Connect route, **Discover routes** completes with native WSL/SSH availability, still disconnected. Discovery does not execute a guest command or connect to a service.                  |

The Orca Accounts provider picker (Claude, Codex, OpenCode, Devin, Antigravity)
requires a supported installation and is left to the parent's physical acceptance;
it is not fabricated on the hosted VM. The MARS provider headings describe
adapters, not successful authentication or model access.

The replay uses the real Skip to content link, Tab/Enter through
Overview → Workbench → Sessions → Accounts, then Shift+Tab/Enter back to
Overview. It repeats the Overview and authority retry checks and observes five
idle seconds for delayed exit, within the same 100-second deadline. The entire
step also has a three-minute hard timeout. It stops only the process it started
and leaves app/cache folders for disposable VM cleanup.
No authority connection, account write, live login, Orca connection, external
provider request, security/store override, or WebView flag is used. This is a
regression check, not evidence of physical GUI or service acceptance. The parent
independently verifies artifact provenance, reruns the actual Windows UI, and
accepts genuine service connections. No agent launch or publication is part of
this replay.

For a signed-in Windows developer, build from the repository root in an MSVC
developer PowerShell with a fresh target directory. Do not run the hosted
first-run script against an existing user profile or relocate/delete its Known
Folders. This compiles without opening the app or changing provider state:

```powershell
$ErrorActionPreference = 'Stop'
$previewTarget = Join-Path $env:TEMP ('mars-preview-' + [guid]::NewGuid().ToString('N'))
npm --prefix account-manager ci
if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
npm --prefix account-manager run build
if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed' }
cargo build --locked --release --manifest-path account-manager/src-tauri/Cargo.toml --bin mars-workbench --features custom-protocol --target x86_64-pc-windows-msvc --target-dir $previewTarget
if ($LASTEXITCODE -ne 0) { throw 'MSVC build failed' }
$previewExe = Join-Path $previewTarget 'x86_64-pc-windows-msvc/release/mars-workbench.exe'
Get-FileHash -LiteralPath $previewExe -Algorithm SHA256
```

For workflow artifacts, use the commit, `preview.json`, and `SHA256SUMS`
verification commands above before normal `Start-Process`. A locally built
executable has no workflow provenance manifest; record its source commit and
hash separately. The custom-protocol build embeds the freshly built production
frontend; no development server or loose frontend is required at runtime.
During the parent's protected signed-in-user idle check, open normally and
leave existing account selections and running work untouched. Check the same
view names and disconnected states where applicable, without provider login,
account switch/removal, model launch or publication. Service connection
acceptance is a separate parent action against the genuine prepared services;
do not create a substitute authority record. Evidence should contain outcomes,
commit and binary hash, never credential documents or secrets.

## Local Orca provider accounts in Accounts

The independent **Local Orca provider accounts** section in `#/accounts` is
separate from MARS's account registry and launch selection, native provider
usage, and the Orca app subscription. Discovery and listing require explicit
clicks. Choose a provider, list its accounts, select a system or managed choice,
and confirm **Select for Orca**. Refresh clears the staged confirmation.

Claude, Codex, OpenCode, and Devin offer **System default**, the provider's own
sign-in outside Orca. Managed accounts belong to Orca. Selection alone does not
establish authentication, quota, or model access. Accounts marked `needsSignIn`
require official sign-in before selection. Antigravity has no system option;
its saved selection and current native login are distinct. Selecting or explicitly
reapplying Antigravity changes its native login. When saved A differs from native
B, A remains available for a confirmed reapply. Readback must confirm both saved
selection and native login; a successful CLI exit alone is insufficient. This
Windows integration does not promise that launching restores the saved selection.
Existing session behavior remains owned by Orca.

### Installed account contract

Read-only inspection used the installed 1.4.282 program resources mounted at
`/mnt/c/Users/testuser/AppData/Local/Programs/orca/resources`. No user credentials,
account profiles, vaults, or session stores were read.

Sources under `app.asar.unpacked/out/`:

| Source                                                                                                           | Verified account contract                                                                                                                                                                                                       |
| ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cli/specs/account.js`, `cli/discovery/help.js`                                                                  | Official account list/select/add help. Account commands reject `--environment` and remote pairing flags.                                                                                                                        |
| `cli/accounts/account-selection.js`                                                                              | Targeted Claude/Codex/Antigravity lists return provider blocks. Select resolves exact IDs before email/label aliases; this adapter supplies exact retained IDs only.                                                            |
| `cli/accounts/data-account-commands.js`                                                                          | OpenCode/Devin list returns the containing provider snapshot; select returns a single block. Missing host capabilities produce errors.                                                                                          |
| `cli/accounts/account-list-format.js`                                                                            | Claude/Codex host selection is distinct from WSL slots. Antigravity has no system default and can have different selected/current accounts.                                                                                     |
| `shared/agent-accounts/managed-account-display-names.js`, `shared/agent-accounts/codex-account-display-label.js` | Display names, emails, and workspace labels are display metadata; emails/names can be ambiguous.                                                                                                                                |
| `cli/accounts/account.js`, `cli/accounts/windows-console-input.js`                                               | Official add requires interactive provider authentication in a terminal. Codex uses device authorization; OpenCode uses an integration/method picker; Devin uses a manual token flow. Antigravity add is through Orca Settings. |

Additional native execution vocabulary:

```text
orca.exe --version
orca.exe account list --agent <fixed-provider> --json
orca.exe account select --agent <retained-provider> --account <retained-id|system> --json
```

`orca_accounts.rs` reuses trusted executable discovery and the bounded runner
from `workbench.rs`: native Windows user installation, no shell/PATH lookup,
cleared environment with explicit OS location variables only, closed stdin,
discarded stderr, 2 MiB output cap, 20-second subprocess deadline, and exact
version gating. Account lists are capped at 2,000 managed rows per provider.
The IPC entrypoints are `orca_accounts_runtimes`, `orca_accounts_list`
(`runtimeId`, fixed `provider`), and `orca_accounts_select` (`accountHandle`).

Only opaque handles and projected display/selection metadata reach the webview.
Raw IDs, WSL selection maps, system-account identities, auth material, usage, profile paths,
raw output, and upstream errors are not returned or logged. Refresh and runtime
rediscovery invalidate handles. Each selection attempt consumes the provider's
handles, including failures. Native code re-lists and checks retained account
metadata, exact runtime/distro ownership, and all runtime selection slots before
selecting, then re-lists to confirm the host selection and unchanged WSL slots. Changed
inventories fail closed. Timeouts and unconfirmed results require explicit
refresh, never automatic retries. Orca offers no atomic compare-and-select, so a
change between recheck and select remains an upstream race; readback reports the
observed result.

Claude and Codex targeted lists contain both Windows host and WSL accounts.
Installed Settings `qD` reads Claude `managedAuthRuntime`, Codex
`managedHomeRuntime`, and each account's `wslDistro`; absent/null legacy runtime
means host. The adapter retains these exact fields in the native snapshot and
projects a scope label beside every choice. Host accounts, including legacy
host rows and the host system default, remain supported. WSL rows (including
the default distro) remain visible but disabled with an out-of-scope explanation.
Submitting their opaque handles directly also fails without a mutate command.
The host `selectedHandle` is derived from `activeAccountIdsByRuntime.host`,
including explicit null; WSL active IDs never become the host selection.

The installed `cli/specs/account.js` has no runtime/distro flags. In
`cli/accounts/account-selection.js`, Claude select has no explicit target;
Codex infers a WSL target through `account-wsl-location.js` and
`hosts/wsl-caller-distro.js` from bridge environment/cwd. This adapter uses a
cleared environment and the native Windows binary's drive-path directory,
so it does not infer or invent a distro selector. Use Orca Settings → AI Provider
Accounts for WSL selection. No account list or credential file is read directly.
The installed renderer `Settings-Btyd2em5.js` and native
`main/chunks/runtime-selection-D1kCjQem.js` confirm these ownership fields.
`main/chunks/native-account-host-CAGueJ1M.js` distinguishes `selectedAccountId`
from `activeAccountId`; native selection switches and reads back the login.
The installed host service passes an empty options object on Windows, omitting
the launch-restore adapter used on other platforms. Explicit Windows reapply
and readback are required here. A null saved
selection remains null even when the native login matches a saved account.

The **Official Orca sign-in** disclosure now has an explicit user-triggered
button. `orca_accounts_open_sign_in` accepts only an installed `runtimeId` and
the closed provider enum. It rechecks 1.4.282 and invalidates retained account
choices before handing off. It returns only `{ provider, destination }`, never
an account or authentication result. Refresh is offered after both successful
and failed handoffs; listing and sign-in are never automatically retried.

| Provider    | First-party action on the supported Windows installation                      | Limits                                                                                                                                                                                                                                                                   |
| ----------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Claude      | Dedicated native console: `orca.exe account add --agent claude`               | Orca and the installed Claude CLI own interactive sign-in.                                                                                                                                                                                                               |
| Codex       | Dedicated native console: `orca.exe account add --agent codex`                | Orca invokes device authorization; complete it in the vendor console/browser.                                                                                                                                                                                            |
| OpenCode    | Dedicated native console: `orca.exe account add --agent opencode`             | OpenCode 2 standalone authentication, integration/method picker. Profiles apply to new explicit host launches; direct SSH relay and Windows-hosted WSL profiles are unsupported here.                                                                                    |
| Devin       | Dedicated native console: `orca.exe account add --agent devin`                | Official manual-token flow, with any token entered only in the vendor console. Same host-profile limits as OpenCode.                                                                                                                                                     |
| Antigravity | **Open Orca for Antigravity settings** starts/reveals the official `Orca.exe` | Navigate to Settings → AI Provider Accounts and save the current `agy` login. Sign in through agy's own UI first if needed. There is no CLI add, system option, or external account-settings link in this version. The button itself does not sign in or save a profile. |

The pinned official source at commit
[`9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a`](https://github.com/stablyai/orca/tree/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a)
was checked again for these entry points:

- [`src/cli/specs/account.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/cli/specs/account.ts), `src/cli/accounts/account.ts` and `data-account-commands.ts`: exact add allowlist, provider-specific login methods and runtime capabilities.
- [`src/main/startup/deep-link-state.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/main/startup/deep-link-state.ts) and `open-routing/orca-deep-link-url.ts`: share/bot/connector links, no external settings route. No invented `orca://settings` URL is used.
- [`src/main/startup/main-window/main-window-actions.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/main/startup/main-window/main-window-actions.ts): Settings is available from the official app/system menu via internal `ui:openSettings`; this is not an external handler MARS can call.
- [`native/windows-cli-launcher/src/main.rs`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/native/windows-cli-launcher/src/main.rs) and `src/cli/accounts/windows-console-input.ts`: packaged native launcher delegates to the packaged app and preserves the terminal for provider login.

Sign-in has a separate native launcher in `orca_accounts_sign_in.rs`, rather
than using the bounded JSON runner. Win32 `CreateProcessW` uses a fixed native
executable and fixed literal argv. `CREATE_NEW_CONSOLE`, no inherited handles,
and no `STARTF_USESTDHANDLES` give Orca its own console input/output handles.
MARS never opens, captures, streams, logs, or relays those handles. The launcher
copies only allowlisted OS location variables and PATH/PATHEXT (needed by
Orca's provider CLI resolver), excluding credential, Node, pairing, session and
runtime-routing overrides. It runs in the trusted binary directory, with no
shell, CLI/URL text input, integration/answer arguments, or project selector.
An active console prevents another handoff until it closes. MARS only observes
process liveness, never interprets exit as authenticated or saved, and does not
kill the vendor flow on shutdown. Opening these UIs requests no agent or
worktree session. Orca may change its account selection while adding an account;
explicit refresh and the existing native selection checks remain necessary.
Codes, tokens, passwords, login answers and authorization URLs stay outside MARS.
Saved-profile removal is exposed only through the separate staged review below; sign-in never removes an account.

Native `account list --help`, `account select --help`, and `account add --help`
were attempted using the trusted installed executable. WSL rejected each before
CLI execution with `UtilBindVsockAnyPort: socket failed`. Contract verification
therefore uses installed official help specifications and handlers; native help
execution and live Windows UI remain unverified.

### Remove one saved Orca profile (1.4.282)

In Accounts, deliberately choose a supported **Windows host** managed profile,
then **Review removal of saved profile**. Review shows the exact provider,
installation, runtime scope, numbered display label and details. A required
acknowledgement confirms the user checked in Orca that no running agent uses
the profile. Only **Remove this saved Orca profile** dispatches removal.
Cancel, refresh, installation or
provider changes, sign-in, and navigation discard the review. System default,
WSL/distro profiles and Antigravity's current native `agy` login are protected;
the current login is checked separately from Orca's saved selection. Profiles
needing sign-in can be removed without selecting them for launches.

Orca deletes the credentials saved for that profile. **OpenCode and Devin also
lose all conversation data in that profile.** Removing a selected profile clears
its saved selection; the GUI permits an empty choice and never selects a
replacement. Antigravity then launches with agy's own login. Provider system
credentials and credentials outside that saved Orca profile are not removed.
Orca documents that running agents using the profile must be stopped first,
but does not consistently gate this across providers. MARS does not independently
verify liveness and never stops an agent. Check in Orca before acknowledging.

Installed official program sources (read without opening account stores):
`app.asar.unpacked/out/cli/specs/account.js` documents `rm`, private-data loss,
running-agent prerequisites and active-agy protection.
`cli/accounts/account-selection.js` resolves exact native IDs before aliases,
rejects `system`, and calls the provider's official remove method. The installed
`main/chunks/native-account-host-CAGueJ1M.js` refuses removal of the current agy
login and clears a removed saved selection. Corresponding upstream sources:
[`src/cli/specs/account.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/cli/specs/account.ts)
and [`src/cli/accounts/account-selection.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/cli/accounts/account-selection.ts).
The fixed native command is:

```text
orca.exe account rm --agent <allowlisted-provider> --account <native-retained-id> --json
```

Normal registered IPC adds `orca_accounts_review_removal(accountHandle)`,
`orca_accounts_remove(confirmationHandle, runtimeId, provider)` and
`orca_accounts_invalidate()`. Review is read-only and issues one native token.
Removal consumes it before any recheck, revalidates exact version, executable,
provider, retained identity/creation metadata, display fields, runtime/distro
ownership, inventory and selection, then dispatches once. Webview input cannot
supply native IDs, private paths, arguments or shell text. Successful readback
must show exactly the target absent, unrelated profiles and WSL selections
unchanged, and the expected saved selection; agy's current login must remain
unchanged. Errors are bounded static codes/messages and do not expose CLI output.

A timeout, CLI failure or uncertain readback after dispatch consumes the token
and requires checking Orca and explicitly refreshing before a new review. There
is no automatic retry, fallback deletion, sign-out or credential persistence.
Orca provides no atomic compare-and-remove or idempotency key: an external
change between the final list and `rm` remains an upstream race. Reused IDs with
changed native identity metadata fail closed; an indistinguishable replacement
cannot be detected through this CLI contract.

Verification uses in-process fake CLI fixtures and mocked React IPC only,
including wrong runtime/provider, reused target identity, two similar labels,
protected accounts, scope and current-login changes, cancellation/navigation,
duplicate confirmation, empty selection and uncertain-result replay. No live
account listing, selection, removal, sign-out, app launch or agent stop is part
of verification. A live deletion is not required from the operator or parent.

For the current merged checkout, replay the native account fixtures and the
production dispatch smoke alongside the Workbench suite:

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked orca_accounts
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --locked --test session_ipc
cd account-manager
npm test -- src/components/OrcaAccounts.test.tsx src/pages/Accounts.test.tsx src/pages/Workbench.test.tsx
```

For the combined desktop, run the normal CI commands from the repository root
as well as those focused tests (the normal test path includes `session_ipc`):

```bash
cargo fmt --manifest-path account-manager/src-tauri/Cargo.toml --all -- --check
cargo check --locked --manifest-path account-manager/src-tauri/Cargo.toml --all-targets
cargo clippy --locked --manifest-path account-manager/src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path account-manager/src-tauri/Cargo.toml -p coding-agent-manager-desktop
```

The desktop uses one shared production handler for Accounts, Sessions, authority
recovery and Workbench, including both daily endpoints. Native setup retains
independent state and lazy authority discovery. Accounts operations return their
own fixed argv before Workbench adds `--environment local`; provider commands
retain their provider-specific contract. Fixture and mock IPC results do not
establish live Windows interaction or account mutation.
