# First-run setup

Install the global `mars` CLI using the [packaging guide](PACKAGING.md)
([CLI packaging #220](https://github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/issues/220)).
Prepare Git, a supported provider CLI and account, an explicitly selected
repository, and owner-private persistent control state and temporary storage.
Keep credentials in the provider's supported sign-in storage, never in setup JSON.

## Choose the execution backend

- **Windows / WSL2:** detect an available headless WSL2 Linux backend first.
  Preserve existing user distributions; do not unregister, replace or reset them.
  Missing OS features may require approval and a separately approved restart.
  Verify systemd, cgroup v2 and private temporary storage in the guest. Follow
  the quickstart's WSL storage rules: persistent control state must survive
  reboots; transient staging must remain separate.
- **Linux:** diagnose the systemd user session, cgroup v2 containment, provider
  CLI identity, filesystem permissions and persistent/private storage placement.
  Resolve missing prerequisites before running work.
- **macOS (interim):** run the coordinator inside a Linux VM or on a Linux host.
  Use `--ssh-trust` only from that Linux coordinator to target explicitly trusted
  remote Linux workers; a coordinator running natively on macOS rejects the flag.
  Verify the Linux coordinator's and workers' prerequisites and the
  [supervised SSH trust contract](qualification/supervised-ssh.md). Native macOS
  execution remains unqualified; a packaged binary alone does not qualify it.

## Follow the ordered plan

`first_run::FirstRunCheckpoint::new(platform)` plans these steps:

1. `DetectPrerequisites`: identify missing prerequisites and required approvals.
2. `PrepareExecutionBackend`: prepare and verify the selected Linux backend.
3. `ConnectProvider`: verify the CLI and complete provider sign-in.
4. `SelectRepository`: record an absolute path in the backend's namespace.
5. `RunDoctorCheck`: run `mars doctor --repo PATH`, resolve failures and review warnings.
6. `FirstReviewedTask`: follow the [operator quickstart](OPERATOR_QUICKSTART.md)
   for a bounded task and record its independently reviewed result.

This PR supplies an offline library planner, not a setup CLI or installer.
Its guidance performs no OS changes, process launches, network access or deletion.
The integrating caller performs each operation and records observed outcomes.

## Resume after interruption

The caller saves `to_json()` output atomically in owner-private persistent
storage after every successful transition and before handing control to a
user. Keep the checkpoint outside temporary directories. Reopen it with
`from_json()` after reboot, sign-in or interruption; schema version 1 rejects
unknown fields, invalid paths, reordered/duplicate steps and inconsistent progress.
Directly constructed or deserialized public fields require `validate()` too.

`next_resumable_step()` returns the first unfinished step, including its paused
or blocked status. Completed steps and the selected repository remain intact.
For `NeedsUserAction`, show the saved instructions and confirm the matching
`OsApproval`, `SystemRestart`, `ProviderSignIn` or `RepositorySelection` with
`complete_user_action()` only after observing completion. That call completes
the current step, so verify its remaining prerequisites first; if another
action is still needed, keep it paused. Select the repository with
`select_repository()` before completing its step. For `Blocked`, resolve the
recorded cause and explicitly call `clear_blocked_step()` before retrying.
Later steps cannot bypass a pause or block. Never recreate a checkpoint just
to skip a failure. If interruption occurs before the caller saves an outcome,
reconcile the external operation's actual state before retrying it.

## Safe upgrade and uninstall

Use `UninstallPlan` to declare MARS-owned runtime, cache and temporary roots in
`managed_paths`. Declare user repositories, user WSL distribution storage roots,
and unrelated system/home configuration in `preserved_user_assets`. User assets
are never removal targets. Preserve active control state and unresolved work
through upgrade; migrate it using the supported lifecycle before cleanup.

`validate()` rejects filesystem-root removal and component-wise overlaps in
either direction with any declared user asset, including Windows drive paths
when evaluated on Linux. Comparison conservatively folds case and rejects
relative paths, control characters, ambiguous dot components and UNC/double-slash
prefixes (`//...` or `\\...`). Sibling names sharing only a text prefix remain
distinct.

This is a lexical safety contract, not proof of ownership or authorization to
delete. Before actual cleanup, the caller must verify MARS ownership, resolve
symlinks, junctions, mount aliases and WSL host/guest path aliases, and declare
all protected assets in the corresponding namespaces. Distribution display
names are not storage paths. Never remove a user distribution or unrelated
home/system configuration to repair an installation.
