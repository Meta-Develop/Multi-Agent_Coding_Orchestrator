# Windows IPC integration-test loader

Baseline: combined revision `b029118e`, hosted job `141755023094`.
The reported `session_ipc-*.exe` exit is `0xc0000139`
(`STATUS_ENTRYPOINT_NOT_FOUND`), before libtest starts. Ubuntu passes the full
desktop suite. A mock runtime does not remove the production handler's native
link dependencies; changing the handler or skipping tests would hide the issue.

## Evidence and repair

The checked-in desktop lockfile and locally cached, pinned crate sources show:

- Tauri **2.12.5** enables `common-controls-v6` by default, including Muda's
  `common-controls-v6` feature. Confirm with
  `cargo tree --locked --manifest-path account-manager/src-tauri/Cargo.toml --target x86_64-pc-windows-msvc -e features -i muda`.
- Muda **0.20.0**, `src/platform_impl/windows/mod.rs`, imports
  `comctl32.dll!TaskDialogIndirect` under that feature. This is a candidate
  missing entry point, pending inspection of the actual hosted test PE.
- Tauri-build **2.7.4**, `src/windows-app-manifest.xml`, requests
  `Microsoft.Windows.Common-Controls` **6.0.0.0**. Its `src/lib.rs` calls
  `tauri_winres::WindowsResource::compile()`.
- Tauri-winres **0.3.6**, `src/lib.rs`, delegates to embed-resource **3.0.11**.
  That crate's `src/lib.rs::compile()` detects this package's `[[bin]]` and emits
  **`cargo:rustc-link-arg-bins`**. It does not attach the manifest to
  `tests/session_ipc.rs`, which Cargo links as a separate executable.

`build.rs` therefore supplies `/MANIFEST:EMBED` and `/MANIFESTINPUT:...` through
Cargo's **`rustc-link-arg-tests`**, only for desktop Windows MSVC targets (the
hosted target). `session_ipc.manifest` has the same Common Controls dependency
as the pinned Tauri default. The production manifest, dependency versions,
handler, native state setup, test assertions, and all OS/release gates remain
unchanged. GNU Windows builds receive no MSVC linker options.

This fixes the demonstrated manifest linkage gap. The specific symbol and DLL
responsible for job `141755023094` are **not yet confirmed**: this Linux workspace
has neither that hosted executable nor a Windows runtime. No hosted APIs were
called and no credentials or provider services were used.

## Local verification and limits

Rustfmt, Python compilation, and workflow YAML checks pass. Cargo metadata
identifies `session_ipc` as a `test` target, separate from the production `bin`.
An isolated build-script check (stubbing only `tauri_build::build()`) confirms
that the real script emits exactly the two test linker arguments for desktop
Windows MSVC and none for desktop Linux, macOS, GNU Windows, or headless MSVC.
A bounded full desktop Cargo build attempt timed out waiting for the shared
cached artifact-directory lock; a fresh local desktop-suite pass is not claimed.

An isolated x64 PE fixture was linked using cached
`windows_x86_64_msvc` **0.52.6**'s import library and the installed Rust LLVM linker.
Its real import table contains `comctl32.dll!TaskDialogIndirect`. Paired PEs with
and without manifest resource **#1** verify that
`windows_loader_diagnostics.py` reads the import and the exact embedded XML,
and detects the missing manifest. This fixture is not the production test PE
and cannot establish Windows DLL resolution or a passing Windows test run.

The Linux LLVM linker requires an unavailable `mt.exe` for `/MANIFESTINPUT`,
so the fixture embeds a compiled `.res` instead. The hosted MSVC linker/SDK must
verify the actual test link flags. No synthetic DLL is substituted for a system
DLL, and the fixture is local only.

## Required hosted rerun

Run **Account Manager CI** (`.github/workflows/account-manager.yml`) on the
revision containing this repair. Re-running the old SHA would not test it.
Keep `windows_preview` **false**; no unsigned preview or publication is needed.
Require all existing matrix, audit, packaging, and aggregate gates, including
**Account manager desktop (windows-latest)**. In that job the unchanged test step
must pass:

```sh
cargo test --locked --manifest-path account-manager/src-tauri/Cargo.toml -p coding-agent-manager-desktop
```

The following Windows-desktop-only diagnostic step runs even after failure. It
uses Cargo JSON to select the current `session_ipc` executable, rather than a
possibly stale filename glob. It prints the actual PE machine, direct imports,
embedded `RT_MANIFEST` **#1**, and Windows host version. In a separate Python
process it activates that executable's manifest and maps its imported DLLs
without running their entrypoints. It walks normal imports and reports:

```text
RESOLVED: <module> -> <actual DLL path, including WinSxS assembly version>
UNRESOLVED IMPORT: <importing PE> -> <module>!<name or ordinal> in <actual DLL path>: <Windows error>
```

Delay imports are excluded because they do not cause a pre-harness loader
failure. The probe does not replace the real loader: it also runs the actual
test executable with `--list` (60 second timeout), prints its hexadecimal exit
status, and requires an embedded Common Controls v6 dependency. Normal test
execution already ran in the preceding step and remains mandatory.

Acceptance: manifest #1 requests Common Controls v6; the resolved `comctl32.dll`
is the v6 WinSxS assembly; `--list` reaches libtest and lists both production
integration tests; the full desktop suite and existing gates pass on every OS.
If `0xc0000139` persists, use the emitted **specific unresolved name and actual
module path** to investigate that dependency's version. Do not infer that every
entry-point failure is Common Controls, copy DLLs into System32, remove Tauri
features, or bypass the genuine tests.
