# Orca Workbench: first independent unit

Open **Workbench** in the normal desktop sidebar (`#/workbench`). Select the
installed local runtime, click **Connect**, select a registered project, then
select an existing worktree and click **Open session in Orca**. The page reports
connection, loading, empty, failure, and successful handoff states. Refreshing
projects or worktrees clears the previous selection. Opening is an explicit
action; listing and selecting never open a worktree automatically.

This unit supports the native Windows desktop with the current user's existing
Orca **1.4.282** installation at
`%LOCALAPPDATA%\Programs\orca\resources\bin\orca.exe`. The supplied installation
was `C:\Users\testuser\AppData\Local\Programs\orca\resources`. The native executable
is used directly, without a shell, PATH lookup, `orca.cmd`, Node, or `index.js`.
Other platforms, installation layouts, and versions produce an unavailable or
unsupported state. This unit does not install Orca or register/create worktrees.
Start Orca independently before connecting.

## Verified CLI contract

Read-only inspection of the installed compiled command help and implementation
identified version `1.4.282`, commit
`9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a`, in
`resources/app.asar.unpacked/out/package.json`. No CLI implementation was executed
through Node. Sources under `resources/app.asar.unpacked/out/`:

| Source                                                                                     | Verified behavior                                                                                                                                                             |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cli/index.js`, `cli/cli-version.js`                                                       | Native `--version` prints the package version and a newline.                                                                                                                  |
| `cli/specs/repo.js`, `cli/projects/repo.js`, `cli/projects/repo-format.js`                 | `repo list --json` returns an envelope with `result.repos`; rows include `id`, `displayName`, `path`.                                                                         |
| `cli/specs/core.js`, `cli/workspaces/worktree.js`                                          | `worktree list --repo <selector> --json` returns `result.worktrees`.                                                                                                          |
| `cli/hosts/local-environment-selector.js`, `cli/index.js`                                  | Explicit `--environment local` targets this computer and suppresses ambient remote environment/pairing selection.                                                             |
| `cli/workspace-selection/workspace-selector.js`, `cli/hosts/local-environment-selector.js` | Documented selectors include `path:<absolute-path>` and `identity:<identity>`.                                                                                                |
| `shared/worktree/identity.js`                                                              | Row `identity` is an object with `key`, `executionHostId`, and `instanceId`. Its canonical key is `wt2:<encoded-host>:<encoded-instance>`.                                    |
| `cli/workspaces/workspace-format.js`                                                       | Worktree metadata includes `hostId`; missing host identity is unverifiable.                                                                                                   |
| `cli/specs/core.js`, `cli/workspaces/worktree-activate.js`                                 | `worktree activate --worktree <selector> --json` opens the worktree on its host; successful result includes `worktreeId`. CLI activation of folder workspaces is unsupported. |
| `cli/output/command-result-output.js`                                                      | JSON output preserves the response envelope with `result`.                                                                                                                    |

The native adapter's complete command vocabulary is:

```text
orca.exe --version
orca.exe repo list --environment local --json
orca.exe worktree list --repo path:<registered-path> --environment local --json
orca.exe worktree activate --worktree identity:<retained-identity.key> --environment local --json
```

Each line is built as a fixed argument vector. Paths and identities come only
from native-held validated listing results. The webview cannot supply selectors.
Projects use their registered paths rather than treating repo IDs as paths.
Duplicate path registrations are refused. Local Git worktree rows require
`hostId: "local"`, a matching `repoId`, an identity, and a local drive path.
Projects on non-drive paths and remote, unverifiable-host, and folder workspaces
are excluded; malformed or
truncated results are refused rather than treated as complete listings.

## IPC and ownership

| Native command        | Input            | Public result                               |
| --------------------- | ---------------- | ------------------------------------------- |
| `workbench_runtimes`  | None             | Installation IDs and labels                 |
| `workbench_connect`   | `runtimeId`      | Verified version and project summaries      |
| `workbench_projects`  | None             | Project summaries with native-held handles  |
| `workbench_worktrees` | `projectHandle`  | Worktree summaries with native-held handles |
| `workbench_enter`     | `worktreeHandle` | Completion or a static typed error          |

React wrappers live in `src/lib/tauri.ts`; DTOs in `src/types/workbench.ts`.
`src-tauri/src/workbench_commands.rs` executes the synchronous adapter on Tauri's
blocking pool. One native mutex serializes requests. Handles expire on reconnect,
project refresh, and worktree refresh/selection changes. Before opening, native
code lists the selected project's worktrees again and checks the retained ID,
identity, path, and local host. It activates the retained instance identity and
checks the returned worktree ID.

Only project name/path and worktree name/path/branch, plus opaque handles, cross
the IPC boundary. Raw envelopes, comments, sessions, accounts, runtime tokens,
stderr, selectors, and arbitrary error text do not reach the webview or logs.
CLI input is closed, stderr discarded, output capped at 2 MiB, listings capped at
2,000 rows, and each subprocess bounded to 20 seconds. Timeout feedback explains
that an open request may already have taken effect; the client does not retry
automatically. The environment is cleared and only explicit OS location variables
are inherited. No credentials or Orca session/routing/command overrides are copied
into the subprocess environment. Orca owns its normal runtime authentication.

The Workbench hands the selected session to Orca's existing terminal,
editor/browser, and diff/PR UI. MACO continues to own run admission and publication;
opening a session grants neither. There is no agent launch, arbitrary executable
selection, terminal command endpoint, remote program authority, credential export,
deployment, listener, or publication command in this unit.

## Validation

Focused native tests in `src-tauri/src/workbench_tests.rs` inject an in-process
fake CLI and assert the exact operation sequence, command arguments, envelope
projection, version gating, local-host filtering, stale-instance refusal,
malformed/truncated responses, and handle invalidation. Frontend tests in
`src/pages/Workbench.test.tsx` mock native IPC and exercise sidebar navigation,
selection, handoff feedback, retries, empty states, error redaction, and duplicate
action prevention. These tests never call Orca or inspect real account/session
files.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked workbench
cd account-manager
npm test -- src/pages/Workbench.test.tsx
npm run typecheck
```

Implementation checks passed: 9 focused native tests; all 93 frontend tests
(including 6 Workbench tests); frontend typecheck and production build; lint of
the touched frontend files; Rust/Prettier formatting; and Linux desktop
`cargo check --locked`, including Tauri command registration. Frontend dependencies
and a writable Cargo cache were isolated under `/tmp`, using the already installed
Node/compiler/system libraries. No host software was installed.

The implementation environment cannot invoke Windows executables: the native
launcher returns a WSL `UtilBindVsockAnyPort` socket error. Live listing, native
Windows desktop compilation/UI, and opening an actual worktree therefore require
independent Windows validation by the parent. No activation or owner application
state changes were performed during implementation verification.
