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
`%LOCALAPPDATA%\Programs\orca\resources\bin\orca.exe`. The supplied installation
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
| `cli/workspace-selection/workspace-selector.js`, `cli/hosts/local-environment-selector.js` | Documented selectors include `path:<absolute-path>` and `identity:<identity>`.                                                                                                                                                      |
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
orca.exe worktree list --repo path:<registered-path> --environment local --json
orca.exe worktree activate --worktree identity:<retained-identity.key> --environment local --json
```

Each line is built as a fixed argument vector. Paths and identities come only
from native-held validated listing results. The webview cannot supply selectors.
Projects use their registered paths rather than treating repo IDs as paths.
Repository locality follows the installed
`shared/execution-host/execution-host.js:isRepoOnCatalogHost`: trimmed
`executionHostId` must be absent or `local`, and trimmed legacy `connectionId`
must be absent. Unknown hosts and contradictory `local` plus connection stamps
are excluded. JavaScript trim semantics include BOM and exclude U+0085. A
Windows drive path alone cannot prove locality. Remote rows are filtered before
local path deduplication, so a remote Windows registration with the same path
does not hide or invalidate its local counterpart. Duplicate local path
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
code lists the selected project's worktrees again and checks the retained ID,
identity, path, and local host. It activates the retained instance identity and
checks the returned worktree ID and positive `activated` acknowledgment.
The default action only activates; it never opens the desktop automatically.

Only project name/path, worktree name/path/branch, opaque handles, activation
acknowledgment, and projected desktop status cross the IPC boundary. Raw envelopes, comments, sessions, accounts, runtime tokens,
stderr, selectors, and arbitrary error text do not reach the webview or logs.
CLI input is closed, stderr discarded, output capped at 2 MiB, listings capped at
2,000 rows, and each subprocess bounded to 20 seconds. Timeout feedback explains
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
No regression test calls Orca or reads real account/session data.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked workbench
cd account-manager
npm test -- src/pages/Workbench.test.tsx
npm run typecheck
```

Repair checks passed: all 101 frontend tests (including 14 Workbench tests),
frontend typecheck and production build, touched-file ESLint, Rust/Prettier
formatting, and 22 native adapter tests in an isolated source harness. The
full locked repository native build did not complete: after correcting the
missing Linux linker PATH, it stalled in bundled `aws-lc-sys` dependency
compilation and was interrupted. A full desktop/Tauri integration build is
unverified; the 22 passing native tests compile the adapter source directly
with the same serde/serde_json versions as the repository lockfile. Read-only inspection
confirmed the installed package version and commit above. Direct calls to its
pure source helpers passed 13 repository ownership/normalization cases,
detached-sibling parsing, and desktop status projection. No CLI implementation
was run through Node.

Live Windows validation remains unavailable in this environment: even native
`orca.exe --version` fails with WSL `UtilBindVsockAnyPort: socket failed 1` before
Orca executes. No real worktree activation, desktop opening, account change,
server stop/replacement, or model launch was performed. Native Windows
compilation and a live desktop handoff still require Windows verification;
source/fixture checks do not establish that a real window opened.
