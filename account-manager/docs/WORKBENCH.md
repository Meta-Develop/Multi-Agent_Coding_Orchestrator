# Orca Workbench daily controls

Open **Workbench** from the normal MACO sidebar (`#/workbench`). Connect the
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
not imply an agent was launched by MACO. `tab list --worktree identity:…` supplies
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

| Button            | Precise upstream destination                                       | Boundary                                                                                                                                                        |
| ----------------- | ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Bots              | Settings → **Bots**; bot settings also expose **Connectors**       | No bot creation, connector offer, subscription or message send. Global bot inventories are not queried.                                                         |
| Mobile companion  | Settings → **Mobile** → **Mobile pairing** / **Connected devices** | No pairing request, QR/device code, auth read or background pairing.                                                                                            |
| PR / CI checks    | Selected worktree's pull request checks                            | No guessed CI status or CLI “open checks” command; inspect and act in Orca.                                                                                     |
| Automations       | **Automations** sidebar shortcut                                   | Definitions and history stay in Orca. Global list/show/runs are not queried because the CLI list is not worktree scoped. No automation start.                   |
| Issues / PR links | Selected worktree's linked issue/PR controls                       | `reference list/add/remove` and `worktree create/set --linear-issue` exist upstream. Workbench uses only scoped reference listing and a manual editing handoff. |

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
`workbench_daily`, and `workbench_daily_action`, registered in production
`commands.rs`. Blocking CLI work runs on Tauri's blocking pool under one native
mutex. Opaque handles expire on reconnect, catalog/worktree refresh, scope change,
failed inventory or changed native bindings. Normal same-scope activity refresh
retains handles for unchanged rows so keyboard focus can survive.

The process runner uses closed stdin, discarded stderr, a cleared environment
with explicit OS-location variables, a 2 MiB output limit, a 2,000-row limit,
a 20-second execution/IO deadline, and a separate two-second cleanup deadline.
Each listing has its own deadline. Unix uses an owned process group and retains
the unreaped leader until cleanup. Windows creates a private unnamed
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
prompts, replies, credentials and pairing material never cross IPC. MACO retains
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
The independent sentinel has no fixed lifetime and is killed/reaped by its own
guard. Atomic readiness files and a separate 15-second fixture startup handshake
ensure slow host startup is excluded from runtime deadlines. Timeout cases pass
an already-expired deadline only after helpers are ready; inherited-pipe cases
also verify the direct child has exited first. Windows tests retain fixture
handles before releasing the launcher. No global process/thread sweep runs,
even in tests; fixture-only PIDs are supplied through private IPC and never used
as production ownership evidence.

Targeted tests in `workbench_process_tests.rs` cover:

- `timeout_inherited_pipe_overflow_failure_and_success_clean_owned_descendants`:
  ordinary containment and an independent ready sentinel across all exit paths,
  including the prior Windows/macOS inherited-pipe and runtime timeout cases.
- `read_error_cleans_the_same_owned_tree_as_timeout` and
  `nonblocking_pipe_is_cancellable_without_waiting_for_writer`: same-thread IO,
  bounded read failure, and retained-pipe disposal.
- `windows_operator_desktop_survives_initial_startup_and_all_cli_outcomes`:
  the production OS desktop launch with a private GUI stand-in; closing the
  creation handle before readiness; successful startup; survival and fresh IPC
  responses after CLI success, failure, timeout, inherited pipe, overflow and
  injected read failure; release only through private fixture IPC.
- `windows_cli_job_contains_even_detached_descendants_without_adoption`:
  kernel containment of a launcher/interpreter/detached-descendant stand-in,
  including an accidentally routed Open, with no adoption mechanism.
- `windows_unverified_job_drain_is_sticky_and_never_reported_as_success`:
  injected accounting failure remains unresolved and overrides successful exit.
- `desktop_status_probe_requires_real_available_status_and_preserves_cleanup_timeouts`
  and `desktop_launch_requires_a_canonical_installation_paired_gui`: native
  status interpretation, startup retries, blocked/expired probes, typed failures,
  fixed installation pairing and redirected GUI rejection.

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
