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
`contents: read`, receives no operator account data or added secrets, and does
not launch the GUI or Orca.

```powershell
$repo = 'Meta-Develop/Multi-Agent_Coding_Orchestrator'
$runId = Read-Host 'Run ID from the dispatched workflow URL'
gh run watch $runId --repo $repo --exit-status
if ($LASTEXITCODE -ne 0) { throw 'Workflow did not succeed' }
$sha = (gh run view $runId --repo $repo --json headSha --jq '.headSha').Trim()
if ($LASTEXITCODE -ne 0 -or $sha -notmatch '^[0-9a-f]{40}$') { throw 'Cannot read source commit' }
$artifact = "maco-workbench-windows-x86_64-$sha"
$out = Join-Path $PWD $artifact
gh run download $runId --repo $repo --name $artifact --dir $out
if ($LASTEXITCODE -ne 0) { throw 'Artifact download failed' }
Set-Location $out
```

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
registered project and an existing local worktree, then click **Open session in
Orca**. No account setup in MACO is required for this handoff. Missing or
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
