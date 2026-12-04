# Codex intake identity and dispatch regression

The baseline production functions come from
`d190d335211c9da2627a407de50776676a7430ef`. The repaired functions come from the
current worktree. The production catalog issuer in `src/supervise.rs` retains
its trusted canonical identity comparison and sealed-grant requirements.

## Before/after source observations

These are source observations; the native test bodies did not reach execution.

| Case | Baseline source observation | Repaired source behavior |
| --- | --- | --- |
| Permission-safe custom Codex executable | Screening accepts an identity the production catalog issuer refuses. | Compare against trusted logical `codex` before account observation and scoring; the qualified Grok alternative remains selectable. |
| Absent absolute Codex override | The initial metadata error loses the requested path. | Add executable-path context while retaining the underlying I/O error and `missing_executable` classification. |
| Non-Codex primary with secondary Codex | The old fixture invokes only `selected_runtime_program`; full preparation also rejects an independently supplied Codex catalog. | Exercise `prepare_child_attempt` and `prepare_parent_auditor` with logical defaults and frozen bindings. Both commands use Codex's own executable. A supplied Codex catalog is required; an operator-declared catalog remains refused. |

The prepared-intake fixture now uses the trusted executable and calls the same
identity verifier used by production catalog admission. The command-preparation
fixtures retain Worker write scope, Auditor read-only scope and launch grants.
Their external runner refuses invocation, and inert executable markers must
remain absent. CLI cases cover both goal entrypoints and both directions of
`--runtime-bin` precedence over `--codex-bin` before account access or reservation.

## Verification scope

The complete unit-test harness's cold application compilation was interrupted
before any test body ran. A temporary native source mirror disables 5,666
unrelated test bodies with `#[cfg(any())]`. All production code, test hooks and
selected test bodies are preserved. Removing the inserted attributes must
reproduce each expected source file byte for byte. The baseline mirror restores
the reviewed resolver, qualifier and catalog-selection functions and the two
command-program conditions; the repaired mirror uses the current functions.

Cargo runs offline with locked dependencies and the installed Nix native
compiler. The mirror's dependency versions/checksums match the workspace, and
the workspace lockfile remains unchanged. The temporary transformation and
parity checks are in `/tmp/orca-intake-admission-focused.py`; its manifest and
verification record are under `/tmp/orca-intake-admission-focused/`.

## Execution observations

| Check | Observation |
| --- | --- |
| Workspace `cargo fmt --all -- --check` | Passed after the Rust changes. |
| `git diff --check` | Passed. |
| Dependency parity | No new or changed dependency versions/checksums; workspace lockfile unchanged. |
| Complete and focused unit harnesses | Application compilation was interrupted before any test body ran. No unit regression outcome was obtained. |
| Baseline CLI target in the source mirror | Timed out after 600 seconds while compiling the application crate, exit 124. No CLI test body ran. |
| Repaired CLI target in the actual workspace | Timed out after 120 seconds while compiling the application crate, exit 124. No CLI test body ran. |

The CLI attempts selected the three independent `normal_intake_cli_` cases and
`supervise_run_without_loadable_plan_requires_runtime`. Logs are retained as
`/tmp/orca-intake-admission-cli-before.log` and
`/tmp/orca-intake-admission-cli-after.log`. The workspace formatting log is
`/tmp/orca-intake-admission-final-fmt.log`.

Worker/Auditor preparation, alternative-account scoring, and native helper
execution remain unverified. These build attempts do not constitute passing
regression tests or operational qualification. A supported build host with a
completed application harness is still needed to execute the added tests.

## Helper observations

The existing exit-0/exit-7 shell regression and the new cancellation/start-gate
rollback regression require actual containment. The latter captures the
runner's typed cleanup evidence and retains it in an authenticated helper
inventory. See [helper observation failures](helper-observation.md) for the
required host capabilities and the meaning of `SKIP`.

Neither helper test body ran during this repair. The new test also does not
exercise a failed containment attachment. Production rollback code is unchanged,
and untyped failures retain unknown receipt fields.
No model process, live credential/provider, authenticated network access or
source commit is part of this verification.
