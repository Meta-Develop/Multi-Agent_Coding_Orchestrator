# Install to first reviewed task

[Issue #1119](https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1119)
requires a clean-host release installation and an independently reviewed real
task from both the CLI and the desktop GUI on each supported platform. Follow the
[packaging guide](../PACKAGING.md), [first-run setup guide](../FIRST_RUN_SETUP.md),
and [operator quickstart](../OPERATOR_QUICKSTART.md) for the execution route.

## Deterministic regression coverage

Run the same offline selectors on Windows, Linux and macOS runners. The Rust
integration target covers Windows+WSL2, Linux and interim macOS checkpoint data
on every runner. It also invokes the runner's native `mars repo map` binary to
verify rejection of a missing repository and preservation of an existing
repository whose path contains spaces. On Linux it verifies successful read-only
mapping. On Windows and macOS it expects the diagnostic
`bounded worktree status requires the verified Linux containment boundary`.

```text
cargo test --locked --lib first_run::tests
cargo test --locked --test first_run_lifecycle
```

The lifecycle tests feed missing-prerequisite observations into the checkpoint,
serialize a blocked or waiting step, and verify explicit recovery and forward
progress. A fixed version 1 checkpoint resumes after repository selection and
retains the completed steps and backend namespace path. An unsupported schema
is refused. Uninstall plans detect overlaps with a repository, its WSL path,
unrelated distro or VM storage, configuration and retained control state. The
uninstall tests exercise the lexical plan validator. It performs no deletion.

On the Windows route, the existing Python test suite fixtures the WSL bootstrap
prerequisite probes, apply interrupted before restart, and explicit binary
replacement. No guest or provider is required for these selectors.

```text
python -B -m unittest discover -s scripts/tests -p test_mars_wsl_setup.py
```

From `account-manager/`, run the Workbench and authority recovery tests with
the app's locked dependencies. The tests render the UI and mock native IPC.
They cover missing runtime discovery, retry, interruption during connection,
explicit reconnection, project/worktree selection, and account authority
recovery. Workbench's Orca connection is a separate surface from MARS provider
setup and reviewed Sessions execution.

```text
npm test -- src/pages/Workbench.test.tsx src/pages/AuthorityRecovery.test.tsx
```

## Clean-host acceptance pending

- **Windows + WSL2** — Install the release CLI and GUI on a clean Windows image.
  Use a selected compatible WSL2 distribution and an existing Windows-drive Git
  repository. Record both Windows and guest binary identity, doctor results,
  separate persistent and temporary roots, and the reviewed output from both
  entrypoints. Verify an unrelated distribution stays registered and usable,
  its configuration and retained files match the baseline, and the repository
  remains usable after uninstall.
- **Linux** — Install the release package and GUI on a clean supported host.
  Record the actual systemd user manager, delegated cgroup v2, trusted provider
  CLI, and filesystem and storage checks. Obtain reviewed output from both
  entrypoints, then verify package removal preserves the repository, unrelated
  user and system configuration, and retained control state.
- **macOS** — Record the architecture and exact release/backend combination on
  each advertised configuration. Use the supported route documented in the
  quickstart and capture containment, cancellation, and reviewed results from
  both entrypoints. Verify removal preserves the repository, unrelated VM or
  host configuration, and retained control state. Hosted macOS fixture results
  establish only the cases executed on that runner. Live paid-provider macOS
  hardware evidence is pending.

For each clean-host run, start with a committed Git fixture and unrelated
environment sentinels. Record the release version, architecture, entrypoint,
backend, first doctor outcome and recovery actions. Stop during a required
restart, sign-in or other setup step. Reopen the original setup after observing
the prerequisite and verify that completed steps and any selected repository
survive and prerequisite checks are repeated as needed. Repeat through an
upgrade with incomplete setup and record the package versions and retained state.

Use a supported paid provider, a bounded benign objective in the existing
repository and normal product controls. Capture the run and candidate identity,
validation result, separately obtained review verdict bound to the candidate,
and the output visible at each entrypoint. Record required operator actions,
including provider sign-in, OS approval or restart, without collecting secrets.
Compare repository refs, working-tree status and preserved environment sentinels
before and after the lifecycle. An offline checkpoint completion or a UI
connection alone does not supply this acceptance evidence.
