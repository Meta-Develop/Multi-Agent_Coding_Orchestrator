# Orca Workbench: first independent unit

Open **Workbench** in the normal desktop sidebar (`#/workbench`). Select the
installed local runtime, click **Connect**, select a registered project, then
select an existing worktree and click **Activate worktree**. The page reports
connection, loading, empty, failure, runtime activation, and desktop availability separately.
Activation selects a worktree in the runtime; it does not prove an editor or
desktop window opened. When the native runtime reports an openable desktop,
**Open Orca** deliberately requests the ordinary installed desktop and activates
the selected worktree after verifying its window status. Refreshing
projects or worktrees clears the previous selection. Activation and Open Orca are explicit actions; listing and selecting never
activate a worktree or open the desktop automatically.

This unit supports the native Windows desktop with the current user's existing
Orca **1.4.282** installation at
`%LOCALAPPDATA%\Programs\orca\resources\bin\orca.exe`. The inspected installation for this hardening pass
was `C:\Users\testuser\AppData\Local\Programs\orca\resources`. The native executable
is used directly, without a shell, PATH lookup, `orca.cmd`, Node, or `index.js`.
Other platforms, installation layouts, and versions produce an unavailable or
unsupported state. This unit does not install Orca or register/create worktrees.
Start Orca independently before connecting. A running headless server remains
usable for selection, but has no desktop window.

## Verified CLI contract

Read-only inspection of the installed compiled command help and implementation
identified version `1.4.282`, commit
`9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a`, in
`resources/app.asar.unpacked/out/package.json`. No CLI implementation was executed
through Node. Sources under `resources/app.asar.unpacked/out/`:

| Source                                                                                     | Verified behavior                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cli/index.js`, `cli/cli-version.js`                                                       | Native `--version` prints the package version and a newline.                                                                                                                                                                        |
| `cli/specs/repo.js`, `cli/projects/repo.js`, `cli/projects/repo-format.js`                 | `repo list --json` returns an envelope with `result.repos`; rows include `id`, `displayName`, `path`.                                                                                                                               |
| `cli/specs/core.js`, `cli/workspaces/worktree.js`                                          | `worktree list --repo <selector> --json` returns `result.worktrees`.                                                                                                                                                                |
| `cli/hosts/local-environment-selector.js`, `cli/index.js`                                  | Explicit `--environment local` targets this computer and suppresses ambient remote environment/pairing selection.                                                                                                                   |
| `cli/workspace-selection/workspace-selector.js`, `cli/hosts/local-environment-selector.js` | Documented selectors include `id:<repo-id>`, `path:<absolute-path>` and `identity:<identity>`. Repo selection by path can be ambiguous across hosts.                                                                                |
| `shared/worktree/identity.js`                                                              | Row `identity` is an object with `key`, `executionHostId`, and `instanceId`. Its canonical key is `wt2:<encoded-host>:<encoded-instance>`.                                                                                          |
| `cli/workspaces/workspace-format.js`                                                       | Worktree metadata includes `hostId`; missing host identity is unverifiable.                                                                                                                                                         |
| `cli/specs/core.js`, `cli/workspaces/worktree-activate.js`                                 | `worktree activate --worktree <selector> --json` selects the worktree on its host; successful result includes `worktreeId` and `activated: true`. This succeeds headlessly too. CLI activation of folder workspaces is unsupported. |
| `cli/output/command-result-output.js`                                                      | JSON output preserves the response envelope with `result`.                                                                                                                                                                          |

The native adapter's complete command vocabulary is:

```text
orca.exe --version
orca.exe status --environment local --json
orca.exe open --environment local --json
orca.exe repo list --environment local --json
orca.exe worktree list --repo id:<retained-repo-id> --environment local --json
orca.exe worktree activate --worktree identity:<retained-identity.key> --environment local --json
```

Each line is built as a fixed argument vector. Repo IDs, paths and identities come only
from native-held validated listing results. The webview cannot supply selectors.
Projects retain the official opaque repo ID internally. Before every worktree
query, native code reads the current repo catalog and requires exactly one
matching ID, verified local ownership, Git kind, and the same canonical stored
drive path (case, slash, repeated separator and trailing separator normalization).
A deleted, recreated, moved, duplicated-ID or remotely reassigned registration
returns a stale-selection error before querying worktrees. No repo filesystem
access is needed for this catalog check.
Repository locality follows the installed
`shared/execution-host/execution-host.js:isRepoOnCatalogHost`: trimmed
`executionHostId` must be absent or `local`, and trimmed legacy `connectionId`
must be absent. Unknown hosts and contradictory `local` plus connection stamps
are excluded. JavaScript trim semantics include BOM and exclude U+0085. A
Windows drive path alone cannot prove locality. Remote rows are filtered before
local path deduplication, so a remote Windows registration with the same path
does not hide or invalidate its local counterpart. Native queries use `id:`
rather than passing that shared path back into Orca's ambiguous path resolver. Duplicate local path
registrations are still refused. Local Git worktree rows require
`hostId: "local"`, a matching `repoId`, an identity, and a local drive path.
Projects on non-drive paths and remote, unverifiable-host, and folder workspaces
are excluded; malformed or
truncated results are refused rather than treated as complete listings.
`shared/git/worktrees/git-worktree-porcelain-parser.js` initializes `branch` to
`""` for detached HEAD. Native code normalizes exactly that value to absent
before validation on both listing and revalidation. Detached siblings remain
selectable, display **Detached HEAD**, and cannot invalidate another worktree.

## IPC and ownership

| Native command        | Input                                           | Public result                                                       |
| --------------------- | ----------------------------------------------- | ------------------------------------------------------------------- |
| `workbench_runtimes`  | None                                            | Installation IDs and labels                                         |
| `workbench_connect`   | `runtimeId`                                     | Verified version, projects, desktop status                          |
| `workbench_projects`  | None                                            | Project summaries with native-held handles                          |
| `workbench_worktrees` | `projectHandle`                                 | Worktree summaries with native-held handles                         |
| `workbench_enter`     | `worktreeHandle`, optional `action: "openOrca"` | Activation acknowledgment and desktop status, or static typed error |

React wrappers live in `src/lib/tauri.ts`; DTOs in `src/types/workbench.ts`.
`src-tauri/src/workbench_commands.rs` executes the synchronous adapter on Tauri's
blocking pool. One native mutex serializes requests. Handles expire on reconnect,
project refresh, and worktree refresh/selection changes. Before opening, native
code revalidates the selected registration, lists its worktrees again, and checks the retained ID,
identity, path, and local host. It activates the retained instance identity and
checks the returned worktree ID and positive `activated` acknowledgment.
The default action only activates; it never opens the desktop automatically.

Only project name/path, worktree name/path/branch, opaque handles, activation
acknowledgment, and projected desktop status cross the IPC boundary. Raw envelopes, comments, sessions, accounts, runtime tokens,
stderr, selectors, and arbitrary error text do not reach the webview or logs.
CLI input is closed, stderr discarded, output capped at 2 MiB, listings capped at
2,000 rows, and each subprocess has a 20-second execution/IO deadline plus at
most two seconds of cleanup polling. Output is read on the invocation thread:
Unix uses nonblocking pipe reads and Windows peeks available pipe bytes before
bounded reads. There are no stdout worker threads, EOF joins, or unbounded child
waits. Oversize output, IO/exit errors, inherited stdout after parent exit, and
timeouts all run the same cleanup; success also cleans leftover CLI children.

Windows starts the CLI suspended in a new process group, assigns it to a new
unnamed kill-on-close job, then resumes only its primary thread. Setup failure
kills/reaps only that owned child; cleanup terminates the job and polls until it
is empty. Unix creates a new process group, observes parent exit with `waitid`
`WNOWAIT` to pin its PID, kills the owned group, and polls to reap the direct
child. Orphan descendant zombies are the host reaper's responsibility; no global
subreaper or process-wide wait is installed. A cleanup verification failure is
reported with the existing timeout warning, which asks the user to check Orca
before retrying. IO failures use the existing CLI-failure code. Discovery retains a canonical absolute native binary path,
which is checked again on invocation.

Explicit Open has a deliberate GUI lifecycle exception. Installed 1.4.282
`cli/runtime/launch.js` launches only the intended desktop with `detached: true`,
`stdio: 'ignore'`, and `unref()`. Unix leaves that new session outside the CLI
group. Windows enables silent child breakaway only for this fixed Open command,
since libuv's detached spawn does not request job breakaway. The native Windows
launcher also starts an interpreter child. Cleanup first kills/reaps only our
launcher, then takes a process snapshot and adopts its remaining direct CLI
child into the invocation job before terminating it. A live process handle and
`ProcessBasicInformation` parent check prevent targeting a reused snapshot PID;
the launcher's handle pins the parent PID. The GUI is a child of that
interpreter and is never adopted. That intended new
GUI can survive Open success or failure, including timeout; all other commands
have no job breakaway permission. This exception relies on the pinned Open
spawn contract and must be reviewed before supporting another Orca version.
The ownership and breakaway rules follow Microsoft's
[job-object contract](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
and [process-ID lifetime](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information).
Existing desktops, servers and terminals are never selected, attached,
detached, signaled or terminated by cleanup. Linux/macOS have no runtime
discovery in this unit; the Unix runner is exercised with local test fixtures. Timeout feedback explains
that an open request may already have taken effect; the client does not retry
automatically. The environment is cleared and only explicit OS location variables
are inherited. No credentials or Orca session/routing/command overrides are copied
into the subprocess environment. Orca owns its normal runtime authentication.

When a desktop is available, continue with the selected session in Orca's
terminal, editor/browser, and diff/PR UI. MACO continues to own run admission and publication;
opening a session grants neither. There is no agent launch, arbitrary executable
selection, terminal command endpoint, remote program authority, credential export,
deployment, listener, or publication command in this unit.

## Desktop status and explicit opening

The installed `cli/runtime/status/status.js` projects `status.get` into
`result.app.running`, `result.app.desktopWindowStatus`, and
`result.runtime.reachable`. `app.running` is true for a connected local
headless runtime; neither it, a PID, graph readiness, nor `activated: true`
proves a window. `shared/remote-runtime/session-graph/cli-app-status-projection.js`
projects explicit desktop status (with an authoritative-window fallback inside
Orca). The packaged `app.asar` graph implementation likewise returns activation
success without requiring an authoritative window; its desktop activation gate
reports `openable`, `initializing`, or `blocked` until a window is available.

| Native desktop status                                                | Workbench behavior                                                                                                                                                        |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `available`, running and reachable                                   | Reports a desktop window available after activation; never claims an editor opened.                                                                                       |
| `openable`, running and reachable                                    | Reports headless selection and offers **Open Orca** for the selected worktree.                                                                                            |
| `blocked`                                                            | Reports headless mode and blocked desktop activation; no Open action. The installed CLI identifies an unavailable persistent terminal provider as the blocking condition. |
| `initializing`                                                       | Reports desktop initialization and suggests reconnecting.                                                                                                                 |
| Missing, unrecognized, unreachable, or failed post-activation status | Reports unverified/unknown desktop availability; never infers a window.                                                                                                   |

Open Orca uses only the fixed native `open --environment local --json` command,
whose installed implementation is `cli/runtime/app-launch/open-local-orca.js`
(via `cli/runtime/commands/cli-lifecycle-handlers.js`). Orca requests its window
in the background and refuses blocked activation. Workbench preflights fresh
status, requires both the Open result and a separate status probe to report an
available desktop, revalidates the retained worktree after graph ownership may
change, activates it, then probes status again. A window that disappears is
reported as headless/unknown. Failed status after successful activation preserves
the activation acknowledgment to avoid inviting an automatic retry.

No stop, restart, serve, force, replacement profile, executable override, or
parallel desktop instance command is available. Existing user servers remain
under the user's control. A blocked/unsupported desktop requires independent
management in Orca and reconnection. Open is never attempted as an automatic
retry of failed activation.

## Validation

Focused native tests in `src-tauri/src/workbench_tests.rs` retain the original
adapter regressions and add installed 1.4.282 contract fixtures for ownership
normalization, remote Windows path duplicates, mixed detached/branched listings
and revalidation, positive activation acknowledgment, headless/blocked/unknown
status, explicit Open sequencing, and failed window verification. React tests in
`src/pages/Workbench.test.tsx` retain navigation, handle-only IPC, stale selection,
refresh, empty/error states and duplicate-action checks; they add detached
selection and separate headless, blocked, initializing, unknown, desktop, and
explicit Open feedback. Fixtures are source-derived, not captured live responses.
The new catalog fake applies native selector resolution before host filtering,
so a local/remote identical path actually fails with `path:` and succeeds with
`id:`. Tests also refuse registration deletion, recreation, changed ownership,
changed canonical path, and duplicate IDs before listing or activation.
`src-tauri/src/workbench_process_tests.rs` launches only the test executable and
covers inherited stdout after parent exit, live descendants, immediate output
overflow, failed exit, injected IO failure, successful-parent cleanup, an
unrelated sentinel, and a launcher/interpreter/detached-GUI chain for explicit
Open. The sentinel has no fixed lifetime and is killed/reaped by its own guard.
Readiness files are published by atomic rename. Fake descendants and the GUI
wait for their private fixture stop signal or directory removal, so their
lifetime cannot expire during a slow suite. Test guards release them on failure.
No regression test calls Orca or reads real account/session data.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked workbench
cd account-manager
npm test
npm run typecheck
```

Hardening checks passed: all 107 current frontend tests (preserving the original
101-test baseline), frontend typecheck, 31 native adapter/process tests in an
isolated source harness using the repository lockfile versions, touched Rust
Clippy with warnings denied (unused public entry points in the isolated harness
allowed), Rust formatting, and documentation formatting.
Windows job and pipe helpers passed API type/lint checks against the actual
`windows-sys` dependency, using host-side stand-ins for Windows standard-library
handle/command traits; this is not a native Windows build or job execution.
Read-only inspection confirmed the installed package version and commit above,
CLI selector forwarding, official `id:` construction, and the detached Open
spawn contract. No CLI implementation was run through Node. The locked repository-level Linux command with `--no-default-features` was also
attempted offline. It progressed through dependencies into the unchanged core
crate and was interrupted before completion; that broader native build/test
result remains unverified. A full desktop/Tauri integration build and macOS
execution remain unverified.

Live Windows validation remains unavailable in this environment: even native
`orca.exe --version` fails with WSL `UtilBindVsockAnyPort: socket failed 1` before
Orca executes. No real worktree activation, desktop opening, account change,
server stop/replacement, or model launch was performed. Native Windows
compilation and a live desktop handoff still require Windows verification;
source/fixture checks do not establish that a real window opened.
