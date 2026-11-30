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

## Local Orca provider accounts in Accounts

The independent **Local Orca provider accounts** section in `#/accounts` is
separate from MACO's account registry and launch selection, native provider
usage, and the Orca app subscription. Discovery and listing require explicit
clicks. Choose a provider, list its accounts, select a system or managed choice,
and confirm **Select for Orca**. Refresh clears the staged confirmation.

Claude, Codex, OpenCode, and Devin offer **System default**, the provider's own
sign-in outside Orca. Managed accounts belong to Orca. Selection alone does not
establish authentication, quota, or model access. Accounts marked `needsSignIn`
require official sign-in before selection. Antigravity has no system option;
its saved selection and current native login are distinct. Selecting Antigravity
can change its native login. Existing session behavior remains owned by Orca.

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
Raw IDs, WSL maps, system-account identities, auth material, usage, profile paths,
raw output, and upstream errors are not returned or logged. Refresh and runtime
rediscovery invalidate handles. Each selection attempt consumes the provider's
handles, including failures. Native code re-lists and checks retained account
metadata and host selection before selecting, then re-lists to confirm. Changed
inventories fail closed. Timeouts and unconfirmed results require explicit
refresh, never automatic retries. Orca offers no atomic compare-and-select, so a
change between recheck and select remains an upstream race; readback reports the
observed result.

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
- [`src/main/startup/main-window/main-window-actions.ts`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/src/main/startup/main-window/main-window-actions.ts): Settings is available from the official app/system menu via internal `ui:openSettings`; this is not an external handler MACO can call.
- [`native/windows-cli-launcher/src/main.rs`](https://github.com/stablyai/orca/blob/9cc3ce4f5b974578bc39a907e20bb0e3631e7b3a/native/windows-cli-launcher/src/main.rs) and `src/cli/accounts/windows-console-input.ts`: packaged native launcher delegates to the packaged app and preserves the terminal for provider login.

Sign-in has a separate native launcher in `orca_accounts_sign_in.rs`, rather
than using the bounded JSON runner. Win32 `CreateProcessW` uses a fixed native
executable and fixed literal argv. `CREATE_NEW_CONSOLE`, no inherited handles,
and no `STARTF_USESTDHANDLES` give Orca its own console input/output handles.
MACO never opens, captures, streams, logs, or relays those handles. The launcher
copies only allowlisted OS location variables and PATH/PATHEXT (needed by
Orca's provider CLI resolver), excluding credential, Node, pairing, session and
runtime-routing overrides. It runs in the trusted binary directory, with no
shell, CLI/URL text input, integration/answer arguments, or project selector.
An active console prevents another handoff until it closes. MACO only observes
process liveness, never interprets exit as authenticated or saved, and does not
kill the vendor flow on shutdown. Opening these UIs requests no agent or
worktree session. Orca may change its account selection while adding an account;
explicit refresh and the existing native selection checks remain necessary.
Codes, tokens, passwords, login answers and authorization URLs stay outside MACO.
No account deletion endpoint is exposed.

Native `account list --help`, `account select --help`, and `account add --help`
were attempted using the trusted installed executable. WSL rejected each before
CLI execution with `UtilBindVsockAnyPort: socket failed`. Contract verification
therefore uses installed official help specifications and handlers; native help
execution and live Windows UI remain unverified.

### Account validation

Merged fixture validation passed: 23 native account/Workbench tests in an
isolated harness that imports this checkout's actual source, all 109 frontend
tests, frontend typechecking and production build, touched-file lint, and
Rust/Prettier formatting. Existing cached dependencies were used. No live
account list, switch, add, removal, provider agent, or login was run. The new
Windows console handoff was not exercised with real identities; these results
do not claim an end-to-end Windows sign-in test.

The final Linux desktop `cargo check --locked --offline --lib` passed with the
default desktop feature, compiling the actual generated production Tauri
handler against the merged checkout. Native fixture Clippy also passed with
`-D warnings`. Windows compilation and native console interaction remain
unverified in this Linux environment; no Windows target or host software was
installed for verification.

`src-tauri/src/orca_accounts_tests.rs` injects an in-process fake CLI. It checks
fixed arguments without `--environment`, provider-specific shapes, system and
host/WSL selection, Antigravity selected/current state, metadata projection,
version gating, stale/changed/expired accounts, malformed/duplicate/oversized
results, handle invalidation, failure redaction, and readback confirmation.
`src/components/OrcaAccounts.test.tsx` mocks Tauri IPC, including embedding when
MACO listing fails, explicit discovery, loading/error/empty states, confirmation,
cancellation, refresh/provider changes, duplicate-action prevention, and official
sign-in handoff fixtures without launching login. Handoff fixtures cover the
exact provider argv/app path, version/runtime refusal, handle invalidation,
redacted errors, duplicate prevention, receipt validation and explicit refresh.
The native suite also checks the actual production command registry and state
setup; desktop compilation checks the generated Tauri handler.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked orca_accounts
cd account-manager
npm test -- src/components/OrcaAccounts.test.tsx src/pages/Accounts.test.tsx src/pages/Workbench.test.tsx
npm run typecheck
```

`src-tauri/src/commands.rs` registers the account state and all four account
commands alongside every existing command/state. The existing desktop feature
gates and account-authority/login setup are preserved.
