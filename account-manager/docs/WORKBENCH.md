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
`%LOCALAPPDATA%\Programs\orca\resources\bin\orca.exe`. The native executable
is used directly, without a shell, PATH lookup, `orca.cmd`, Node, or `index.js`.
Other platforms, installation layouts, and versions produce an unavailable or
unsupported state. This unit does not install Orca or register/create worktrees.
Start Orca independently before connecting. A running headless server remains
usable for selection, but has no desktop window.

Provider account management remains on **Accounts**; persistent Linux runs use
**[Sessions](SESSIONS.md)**. These routes retain separate native state. Workbench
discovery and connection do not depend on native provider account authority.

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
contains `maco-workbench-windows-x86_64-<full-source-commit>`, retained for seven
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
$artifact = "maco-workbench-windows-x86_64-$sha"
$out = Join-Path $PWD $artifact
gh run download $runId --repo $repo --name $artifact --dir $out
if ($LASTEXITCODE -ne 0) { throw 'Artifact download failed' }
Set-Location $out
```

`gh run watch --exit-status` is optional. It may not work with a fine-grained
personal access token; `gh run view --json status,conclusion` above is the status
method for that case. A nonzero watch exit alone does not establish a failed run.

The artifact contains exactly `coding-agent-manager.exe`, `LICENSE`, `NOTICE`,
`preview.json`, and `SHA256SUMS`. The JSON records the source commit/link, target,
embedded production frontend, unsigned status, executable size, and executable
SHA256. `SHA256SUMS` covers the executable, license, notice, and JSON. In the
extracted directory, verify before launching (for a browser download, set `$sha`
to the full commit shown on the workflow run):

```powershell
$ErrorActionPreference = 'Stop'
$preview = Get-Content -LiteralPath .\preview.json -Raw | ConvertFrom-Json
if ($preview.source_commit -cne $sha) { throw 'Source commit mismatch' }
$expected = @('coding-agent-manager.exe', 'LICENSE', 'NOTICE', 'preview.json')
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
if ((Get-FileHash -LiteralPath .\coding-agent-manager.exe -Algorithm SHA256).Hash.ToLowerInvariant() -cne $preview.executable.sha256) {
  throw 'Executable does not match preview.json'
}
Start-Process -FilePath .\coding-agent-manager.exe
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
worktree**. When desktop status permits, use **Open Orca** to open it explicitly. No account setup in MACO is required for this handoff. Missing or
unsupported Orca produces the unavailable/unsupported state described above.
Opening is an operator action; CI performs no live connection or activation.

The preview builds on `windows-latest` with the repository's pinned Rust
toolchain and Node version, `npm ci`, `npm run build`, and:

```powershell
cargo build --locked --release --manifest-path account-manager/src-tauri/Cargo.toml --bin coding-agent-manager --features custom-protocol --target x86_64-pc-windows-msvc --target-dir account-manager/src-tauri/target
```

The desktop manifest is an independent Cargo workspace with its own lockfile.
Its `custom-protocol` feature includes `desktop` and `tauri/custom-protocol`,
embedding the production frontend from `account-manager/dist`. The output is
`account-manager/src-tauri/target/x86_64-pc-windows-msvc/release/coding-agent-manager.exe`.
Direct Cargo compilation does not run Tauri's `beforeBuildCommand`, so the
workflow explicitly builds the frontend first. It does not invoke the installer
bundler, change signing, install global CLI tools, create releases, or publish
beyond this workflow artifact. Only the five named files are uploaded; no source
tree, caches, credentials, logs, or Orca installation are packaged.

## First run without account authority

The reproduced portable preview `d531b000` aborted in the Tauri setup hook when
`authority-connection.json` was absent. Normal production setup now creates lazy
account services. **Dashboard**, **Settings**, **Workbench**, **Sessions**, and other independent
routes open without the managed service. Workbench and Orca provider accounts retain their own native state and use the
existing Orca adapters independently of MACO account authority. Sessions likewise
retains its selected WSL/SSH transport; account authority discovery never chooses
a Sessions route. None requires MACO account setup.

Dashboard and Settings show the account-authority state and **Retry account
authority**. Missing configuration says setup is required; malformed or unsafe
configuration says invalid configuration; transport/identity failures say
unavailable. Ask the operator to install/configure the genuine managed Windows
authority and its private connection record, then retry without restarting.
Use the reviewed managed deployment described in [Packaging](../../docs/PACKAGING.md);
the portable GUI does not install that service or create its connection record.
Dashboard retry refreshes account/quota listings. No UI control creates a record,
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

The optional Windows preview job runs a **75-second** first-run smoke against the
real release executable with its embedded production frontend. The disposable
Windows runner supplies isolated, initially empty application directories at the
actual Windows Known Folder paths used by core and Tauri. The smoke refuses any
pre-existing app data; merely changing `APPDATA` would not isolate those APIs.
It checks process survival, visible and enabled WebView controls through Windows
UI Automation, navigation through Settings/Workbench/Sessions/Accounts/Dashboard, an authority
retry in both Settings and Dashboard. It observes another five seconds for
delayed exit, then stops the process and removes only its previously absent app
directories. The entire workflow step also has a three-minute hard timeout.
No authority connection, account write, live login, Orca connection, network
request, security/store override, or WebView flag is used. This smoke is a
release regression check; the parent still independently reruns the artifact and
actual UI on Windows.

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

The first-run regressions also cover deferred discovery, absent/malformed
Windows records, unreachable then configured authority, refused identity
replacement, typed IPC/listing errors, and retained pending starts and handles.
See `authority_recovery_tests.rs`, `authority_client.rs`,
`launch_client_remote_tests.rs`, `login_client.rs`, and
`src/pages/AuthorityRecovery.test.tsx`.

```sh
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --no-default-features --locked --lib
cargo test --manifest-path account-manager/src-tauri/Cargo.toml --locked --lib
cd account-manager
npm test
npm run typecheck
npm run lint
npm run format:check
npm run build
```

Prior Workbench and first-run branches retain their fixture and recovery tests.
The composed desktop is checked through the production handler IPC smoke, the
real hash-router navigation test, provider account and quota tests, and native
fixture checks. Windows-specific execution and the hosted portable preview smoke
require their Windows CI runner; Linux fixtures do not establish a live desktop
handoff.

Live Windows validation remains unavailable in this environment: even native
`orca.exe --version` fails with WSL `UtilBindVsockAnyPort: socket failed 1` before
Orca executes. No real worktree activation, desktop opening, account change,
server stop/replacement, or model launch was performed. Native Windows
compilation and a live desktop handoff still require Windows verification;
source/fixture checks do not establish that a real window opened.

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
Saved-profile removal is exposed only through the separate staged review below; sign-in never removes an account.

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

`src-tauri/src/commands.rs` registers the account state and all seven account
commands alongside every existing command/state. The existing desktop feature
gates and account-authority/login setup are preserved.

### Runtime scope and daily integration review

The working files integrate daily base
`2d62de8ae1a8e8844dae2e74e57c43093d3bfad1`. Source comparison with the reviewed
`../orca-daily-fix-primary` workbench preserves its ownership filtering,
detached-branch normalization, desktop status/visible-window fields, and explicit
open/handoff behavior. The shared helper only adds the account adapter's crate
access and typed `Accounts` dispatch, which returns before the workbench-only
`--environment local` suffix. Sign-in consoles, the Antigravity desktop entry,
registration, and the MACO account UI remain present.

Review validation passed 43 native source-harness tests (21 account/sign-in and
22 workbench tests), all 128 frontend tests, frontend typecheck/production build,
and touched-file ESLint. The harness compiles these actual Rust modules with
the repository's serde 1.0.229 and serde_json 1.0.151 versions. Its Claude and
Codex fixtures model the installed targeted-list shapes: two host accounts plus
Ubuntu, Debian, and default-distro WSL accounts. Projection retains all five
managed rows plus the host system default, disables the three WSL rows, and
confirms host selection without changing WSL slots. Same-ID runtime/distro
changes, changed slots, malformed ownership, and direct disabled-handle requests
cannot issue a selection command in the fixture. Antigravity saved A/native B
requires explicit confirmed reapply; saved A/native A readback succeeds while
saved A/native B readback fails. React also rejects a mismatched readback receipt.
All fixture identities are synthetic metadata, not real account exports.

The broader locked whole-crate check did not complete within its 90-second
validation bound after offline-cache and Linux tooling failures. Full native
Tauri/Windows compilation remains unverified; the passing source harness is
not a desktop build. No live account selection, sign-in, app/model launch,
credential access, or sending was performed during this review.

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
but does not consistently gate this across providers. MACO does not independently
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

Removal verification passed 51 native source-fixture tests (including the
production registry assertions), 113 React tests, scoped ESLint, both TypeScript
checks, the GUI production build, formatting and native fixture Clippy with
warnings denied. The real Tauri command module and generated account-handler
registration also compiled successfully against a matching cached dependency
set. Full desktop Cargo checks did not complete after shared cache locks and
slow dependency rebuilds; the focused handler check is not a full desktop build.
Windows execution and live deletion remain unverified;
no real account was listed, selected, signed out, removed or otherwise changed.
