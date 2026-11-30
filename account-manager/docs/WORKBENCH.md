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
platforms, installation layouts, and versions remain unavailable. Start Orca
independently before connecting. Example project paths in fixtures are generic,
such as `C:/code/example`; no workstation or local repository identifiers belong
in this document.

## Daily actions and evidence

| Control              | Supported operation                                                                          | What the result establishes                                                                                                                                                                   |
| -------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Activate worktree    | `worktree activate` with retained `identity:`                                                | Runtime activation acknowledgment; headless success does not establish a window.                                                                                                              |
| Open Orca            | Fixed `open`, official status before and after, then activation                              | Explicit ordinary desktop request. Only `available` with running/reachable status establishes desktop availability.                                                                           |
| New terminal         | `terminal create --worktree identity:…` with **no command**, shell, title, or focus argument | A default-shell terminal was created. Upstream `surface: visible` establishes tab adoption, not foreground visibility. `background` and missing/unknown surface remain explicitly unverified. |
| Edit changed files   | `file open-changed --mode edit --focus --worktree identity:…`                                | Counts of opened/skipped targets, with file paths and skip reasons omitted. Deleted files may be skipped.                                                                                     |
| Review changes       | `file open-changed --mode diff --focus --worktree identity:…`                                | Opened/skipped diff target counts; no publication, review send, or merge.                                                                                                                     |
| New browser tab      | `tab create --focus --worktree identity:…`, no URL                                           | Acknowledged first-party tab request in the selected worktree. No arbitrary URL or headless browser option.                                                                                   |
| Return to terminal   | `terminal switch --terminal <retained-native-handle>`                                        | Exact native terminal selection. `focus.navigated: false` or absent navigation evidence is reported as skipped/unverified.                                                                    |
| Return to browser    | `tab switch --page <retained-page-id> --focus --worktree identity:…`                         | Exact page request, never a mutable tab index. Window availability and foreground visibility are distinct.                                                                                    |
| Agent/chat workspace | `worktree activate` through the desktop gate                                                 | Explicit workspace handoff. The pinned CLI has no chat-tab switch command; select the chat in Orca.                                                                                           |

Every command has fixed argv and appends `--environment local --json`, except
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

The existing process runner remains the sole executor: closed stdin, discarded
stderr, cleared environment with explicit OS-location variables, 2 MiB output
limit, 2,000-row limit, 20-second execution/IO timeout and bounded cleanup. Each
listing has its own deadline. Windows uses an owned suspended child and
kill-on-close job; Unix uses an owned process group. Existing user processes are
never adopted or stopped. Only fixed explicit `open` has the pinned detached-GUI
lifecycle exception. Raw CLI errors, envelopes, output previews, prompts, replies,
credentials and pairing material never cross IPC. MACO retains run admission
and publication ownership.

Explicit Open has a deliberate GUI lifecycle exception. Installed 1.4.282
`cli/runtime/launch.js` launches only the intended desktop with `detached: true`,
`stdio: 'ignore'`, and `unref()`. Unix leaves that new session outside the CLI
group. Windows enables silent child breakaway only for this fixed Open command,
since libuv's detached spawn does not request job breakaway. The native Windows
launcher also starts an interpreter child. Cleanup first kills/reaps only our
launcher, then takes a process snapshot and adopts its remaining direct CLI
child into the invocation job before terminating it. Snapshot parent PIDs are
only discovery hints. Before adoption, `GetProcessId`, `ProcessSequenceNumber`
and `ProcessBasicInformation` must agree through the same retained candidate
handle: its parent must be our launcher and its kernel sequence must be strictly
greater than the launcher's recorded sequence. The still-open launcher handle
must also match its recorded PID and sequence. That handle pins the launcher PID
through cleanup, while the sequence rejects older orphans carrying a parent PID
recycled before this launch. UTC creation timestamps are not used: after clock
rollback an older orphan can have a later timestamp than our launcher, and a new
child can have an earlier timestamp. Parent PID and wall-clock ordering cannot
prove ownership.

The handle query uses `NtQueryInformationProcess`, information class 92, an
eight-byte `ULONGLONG`, on Windows supporting `ProcessSequenceNumber` (Windows
10 RS4 / 1803 onward). This is an internal native API, not a Win32 compatibility
guarantee. The primary implementation references are System Informer's
[query definition](https://github.com/winsiderss/phnt/blob/master/ntpsapi.h)
and [kernel sequence definition](https://github.com/winsiderss/phnt/blob/master/ntexapi.h),
which describes a unique, monotonically increasing number assigned at process
creation; its [parent validation](https://github.com/winsiderss/systeminformer/blob/master/SystemInformer/proctree.c)
also uses sequence ordering. Microsoft's newer
[system process query](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)
documents sequence identity for PID reuse detection, but uniqueness alone is
not the ordering guarantee used here. We do not use that system-wide NT query.
Native qualification must verify sequence ordering and stability with the
child-only fixture below on supported target builds.

Open requires a successful, complete, nonzero sequence query before resuming
its suspended launcher. An unsupported query fails before any breakaway child
can run. Ordinary commands do not require sequence queries and retain their
default job containment. During cleanup, unavailable identities, equal
sequences, inconsistent handles or native query failures grant no authority;
cleanup verification fails with the timeout warning. A proven older candidate
or a different parent is unrelated and left alone. Discovery takes one snapshot,
checks the shared two-second monotonic cleanup deadline on every entry, and
does not retry after an incomplete collection once the owned job is emptied.
Already adopted children are terminated even if a later candidate cannot be
verified. Retained stdout handles are disposed on cleanup without an IO worker
or an EOF wait.
Adoption uses that verified handle without reopening the PID, and the job owns
the interpreter until termination and empty-job polling complete. The GUI is a
child of that interpreter and is never adopted. That intended new
GUI can survive Open success or failure, including timeout; all other commands
have no job breakaway permission. This exception relies on the pinned Open
spawn contract and must be reviewed before supporting another Orca version.
The ownership and breakaway rules follow Microsoft's
[job-object contract](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
and [process-ID lifetime](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information).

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

Native process tests launch only this test executable and its owned helpers.
The sentinel has no fixed lifetime and is killed/reaped by its own guard.
Readiness files are published by atomic rename. Fake descendants and the GUI
wait for their private fixture stop signal or directory removal, so their
lifetime cannot expire during a slow suite. Test guards release them on failure.
Portable identity predicates cover wall-clock rollback in both directions,
equal UTC timestamps, an older candidate retaining a recycled parent PID,
equal/zero/missing sequences, launcher PID reuse, mismatched handles, and
unsupported, incomplete or failed native query results. The Windows-only
`windows_open_cleans_owned_interpreter_and_preserves_detached_gui` fixture keeps
its interpreter alive after launcher success or failure, and also exercises
timeout, inherited-pipe timeout and injected read failure. It retains native
handles before permitting launcher exit, independently checks the fixture's
published parent/child topology against strictly increasing native sequences,
checks sequence stability after termination, verifies interpreter termination
and GUI-surrogate survival, then releases the GUI through private fixture IPC.
`windows_open_never_adopts_candidates_with_unproven_sequence_evidence` injects
unavailable/equal/mismatched and older-orphan evidence on fixture-only handles:
unproven candidates survive and unresolved cleanup reports an error, including
after a successful launcher exit. A late query failure also verifies disposal
of an already adopted interpreter while preserving the GUI.
Repeated-cleanup coverage ensures that disposal retains an unresolved result
without another discovery pass, including from `Drop`.
Windows test builds exclude both
process and thread enumeration; candidate discovery accepts only private fixture
PIDs. Post-cleanup Windows assertions wait on retained handles, never reopen PIDs.
No regression test calls Orca or reads real account/session data.
Fixture startup has a separate bounded readiness handshake. Timeout cases pass
an already-expired execution deadline only after descendants are ready and, on
Windows, their native handles are retained. The inherited-pipe case also waits
for the direct child to exit. Read failures are injected after readiness. These
paths do not depend on helpers starting within the short execution/IO budget.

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
