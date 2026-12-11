# Operator quickstart

Use `mars run` with a plan or goal file on Linux or in a WSL2 guest with an
existing systemd user session. Native Windows is refused before spawn.
For an installed binary, check that `mars --help` lists each top-level command
before using these examples. Earlier builds can interpret an unrecognized
command name as an instruction.
For a literal goal, use `mars <instruction>`. If the first word matches a
subcommand or starts with `-`, use `mars -- <instruction>`.

For a fresh goal without `--runtime`, automatic intake offers only runtimes
whose configured executable passes the existing device identity and adapter
qualification checks. It uses the selected CAM account's observed model and
effort metadata, then applies the loaded routing policy, account access and
task scope gates. An absent optional Grok or Claude executable does not displace
an eligible account with a qualified installed runtime. This is scored selection;
there is no fixed Codex fallback or invented account catalog.

Discovery uses the same executable configuration as dispatch. The Codex candidate
uses `--runtime-bin`, then `--codex-bin`, then trusted logical `codex`. An explicit
Codex override must resolve to that same trusted identity before account scoring;
safe file permissions alone do not qualify a custom Codex executable. Grok uses
its fixed system entry or absolute `MARS_GROK_BIN`; other adapters use their
configured binaries and pins. Frozen run bindings remain authoritative and must
pass the same identity checks. Cursor checks both its launcher and the exact
managed Node executable returned by source binding, including executable and
ancestor permissions. An ineligible Node excludes Cursor before account scoring,
so an eligible alternative can still be selected. Secondary Codex uses its own
logical default or frozen binding, independently of a non-Codex primary's
executable. Secondary Codex still requires its authenticated model catalog and
launch admission.
Discovery does not run availability probes or search ambient PATH. Permitted system-entry
or adapter-pin symlinks still resolve
to their qualified identities; other explicit symlinks remain refused. If no candidate
can be offered, intake stops before Worker dispatch with `runtime_reasons`:
`missing_executable`, `unsafe_selection` (identity/configuration/qualification
refused), or `no_selected_account`, plus the concrete cause. Explicit `--runtime`
retains its existing behavior. Executable screening grants no account approval,
protocol, guest-containment or execution-policy exception; launch revalidates
those requirements independently.

For USD ceilings or rolling USD quotas, prepare a
[dated operator pricing contract](OPERATOR_PRICING.md) using the deliberately
invalid [fill-in template](../examples/supervise/operator-pricing.template.json).
No real prices ship with that template.

## Host

Run `mars doctor --repo PATH` (or add `--json`) for read-only host and storage
diagnostics. The original eleven host prerequisite rows are followed by ten
storage and WSL rows covering mounts, DrvFs metadata and POSIX modes, control
state placement, filesystem qualification, residue, linked-worktree paths,
and build output. DrvFs without `metadata` or with group/other write bits fails;
a safe `0644` index is allowed. Filesystem rename/tmpfile semantics are never
probed or claimed as qualified by this command.

JSON schema version 2 retains `scope`, `checks`, and `has_failures` and adds
`storage: {has_failures, checks, observations}`. Observations contain typed mount,
permission, location, budget, inventory, and link details. Either section's
FAIL rows make the command fail. Linux-only observations on other platforms
are WARN with `verify separately`.

The stateless WSL root budget compares **used bytes** from `statvfs("/")` against
5 GiB (5,368,709,120 bytes); exceeding it warns. Keep usage strictly below this
limit; equality leaves no policy headroom. Native Linux skips this budget
policy. Residue inventory walks held directory descriptors without following
symlinks, including configured build targets, with a shared 4,096-entry,
six-level depth cap. Incomplete scans report WARN and `total_bytes: null`
(`total_bytes=unknown` in text); `observed_bytes_lower_bound` retains the bytes
actually observed. Each inventory entry follows the same total/lower-bound
contract. Linked-worktree permission checks include the metadata directory
itself and its mount, in addition to the checkout, common directory, and indexes.
Storage inspection creates no locks or probe files and performs no state
initialization, journal recovery, pruning, or repairs. Review warnings separately
before a writable launch.

### Windows + WSL2 End-to-End Route

Use Python 3.9+ on Windows and an explicitly selected WSL2 distribution with an
ordinary non-root default user. Check `wsl.exe --list --verbose`: the selected
distribution must report version **2**. Install matching Windows and Linux MARS
builds, including revision metadata. Windows account selection, runtime login
state and executable qualification are separate from those inside WSL2; signing
in on Windows does not sign in the guest. Inspect `mars doctor` in both contexts
and qualify the intended guest account/runtime separately, using its supported
login workflow. Do not copy Windows credentials into WSL2.

From the checkout on Windows, inspect native host status with `mars doctor`
and WSL2 prerequisites with `scripts/mars-wsl-setup.ps1`. Current `main` also
provides prerequisite inspection through `scripts/workbench-wsl-readiness.py`;
`scripts/mars-wsl-run.py` checks version parity and launches inside WSL2.
Native Windows `mars doctor` reports Windows host status. Its WSL2 route
diagnostics are added separately in PR #1165 (Ref #1116).

```powershell
mars doctor --repo 'C:\projects\example' --json
powershell -NoProfile -File scripts/mars-wsl-setup.ps1 -Distro ExampleLinux -Check -Repo /mnt/c/projects/example -Json
```

The setup check only inspects an already running distribution; a stopped guest
reports unknown readiness. Its `-Repo` takes a **Linux** path. If prerequisites
are missing, review the setup helper's installation inputs and explicitly use
`-Apply` instead of `-Check`. Apply may enable systemd/linger, install packages
and terminate/restart the selected distro: first stop its active work. WSL
installation, first-user setup and any Windows reboot are separate operator
steps. Inside WSL2, `python3 /path/to/checkout/scripts/mars-wsl-bootstrap.py
--check --repo /mnt/c/projects/example` provides the same prerequisite inspection
as the ordinary user. Readiness alone does not qualify a live supervised run.

Use the Windows launcher to review an offline plan, then execute diagnostics:

```powershell
$route = @('--distro', 'ExampleLinux', '--repo', 'C:\projects\example')
python scripts/mars-wsl-run.py @route --plan -- doctor --repo . --json
python scripts/mars-wsl-run.py @route --execute -- doctor --repo . --json
```

Plans print a provisional argument array as JSON without starting WSL or probing
versions. The plan uses an **unverified** standard drive mapping for Windows
paths. Execution translates them with the selected distro's `wslpath`. Use an
absolute Linux `--repo` for custom mounts. Without `--wsl-mars`, the plan shows
`mars` as a placeholder. Execution searches standard Linux and Nix install
locations independently of the guest's PATH. It checks ownership and permissions
and rejects resolved paths inside the checkout. Version checks, command checks,
and launch all use the selected executable.
Both native and guest MARS version probes must emit exactly four
lines: `<bin> <semver>`, `package_version=<semver>` matching the header,
`source_revision=<40 lowercase hex digits>`, and `source_state=clean`.
One-line output and missing, malformed, dirty, or unknown build identities are refused.
Use `--windows-mars 'C:\Tools\MARS\mars.exe'` before `--` for a native binary
outside the Windows PATH, or `--wsl-mars /opt/mars/bin/mars` for an explicit
guest binary. Mismatches fail closed. `--allow-version-mismatch` is restricted
to read-only `doctor` options, standalone `--version`, or standalone `--help`.
It only overrides differences
between valid clean structured identities, emits a warning, and still refuses
missing, malformed, or unclean identities and missing/failed version probes.

Complete the [runtime session and control-state setup](#runtime-session-and-control-state)
below, including the persistent Linux state mount, established machine-global
config, account/catalog and trusted executable checks. Set `$goal`, `$config`,
`$state` and `$worktrees` to the prepared absolute Linux paths:

```powershell
$external = $route + @('--state-dir', $state)
$launch = @('run', '--repo', '.', '--run-id', 'windows-wsl-example-1', '--from-goal', $goal, '--machine-global-config', $config, '--machine-global-runtime-root-id', 'runtime', '--worktree-root', $worktrees, '--json')
python scripts/mars-wsl-run.py @external --plan -- @launch
python scripts/mars-wsl-run.py @external --execute -- @launch
python scripts/mars-wsl-run.py @external --execute -- collect windows-wsl-example-1 --repo . --json
```

The helper starts no visible console and closes child stdin. `run`
enters a delegated systemd user scope with the guest user's bus environment;
the user manager and Linux containment/admission gates must already be ready.
Arguments after `--` retain their boundaries and use Linux paths, relative to
the declared repository when applicable. A forwarded `--repo` must be `.` or
that same Linux repository. Retain run/collect reports and complete the live
acceptance checks below before declaring this Windows-to-WSL2 route qualified.
Pass goals to the wrapper through `run --from-goal` to enter this scope.

A `/mnt/<drive>` repository emits a structured **DrvFs/9p Git overhead** warning.
Follow the Option A layout in the [storage policy](#stateless-wsl2-storage-policy--5-gib):
canonical repositories and retained payloads on Windows NVMe, with private
Linux control and managed worktree roots. [Option A'](#optional-option-a-disposable-cargo-scratch-vhd)
adds a separate disposable ext4 VHD for Cargo targets. Review the performance warning
alongside `mars doctor` storage/permission results before a writable run.

### macOS host status

Local macOS writable-runtime admission remains refused before spawn
(`MacOsHasNoReviewedProfile`) until a reviewed Darwin containment backend lands.
`mars doctor --repo PATH` reports the host architecture, trusted `git`/`gh`
file-policy readiness, and this containment refusal in the existing platform
row; JSON also includes `storage.observations.macos_route`. These bounded offline
observations never execute the tools, log in, or qualify a supervised launch.

macOS checks fixed executable entries in `/opt/homebrew/bin`, `/usr/local/bin`,
`/usr/bin`, then `/bin`, without ambient `PATH` fallback. Homebrew entries still
require the existing canonical executable and ancestor trust checks: root
ownership, no group/world write permissions, and symlink-free canonical paths.
An ordinary user-owned Homebrew installation may therefore be refused.

Use a Linux VM with systemd and cgroup v2, run the matching Linux `mars doctor`
inside a delegated systemd user service, and qualify containment there.
Supervised remote SSH orchestration using `--ssh-trust TRUST.json` currently
binds only on Linux coordinator hosts: `src/cli.rs` rejects the option on
non-Linux hosts with `supervised SSH requires Linux`. Use a Linux coordinator
for that interim route, subject to the existing [supervised SSH limitations and
qualification gates](qualification/supervised-ssh.md): it is candidate-only and
not qualified. Neither route grants local macOS writable admission or
establishes native macOS `--ssh-trust` binding.

## Stateless WSL2 Storage Policy (< 5 GiB)

Keep the distro root's **used bytes** below 5 GiB: it holds the OS, toolchains,
`mars`, runtime login state, and only the small persistent Linux control-state
exception permitted by #1144 when separately mounted state is unavailable.
That exception still counts toward the root budget, needs the retention policy
below, and must pass the same Linux filesystem/UID/mode checks; it is not a
license for repository copies, build trees, or bulk logs. Prefer separately
mounted persistent state so its growth cannot consume the OS budget.
Keep canonical repositories, bulk temporary files/logs, and retained payload
artifacts on Windows NVMe through `/mnt/<drive>`. Writable supervision uses
private Linux child checkouts. Put those checkouts on a separate Linux mount to
keep them outside the distro root budget. Place ordinary Cargo targets on Windows
NVMe for the Option A measurement. Monitor both root usage
and the host VHD's allocated size: deleting guest files does not automatically
shrink a previously grown host VHD. `mars doctor` only reports the guest used-byte
budget; it never compacts, discards, or repairs storage.

Recommended `/etc/wsl.conf` automount settings:

```ini
[automount]
enabled = true
options = "metadata,umask=077,uid=1000,gid=1000"
```

Verify `id -u` and `id -g` match the configured UID/GID; 1000 is an example.
Arrange any required WSL configuration restart separately after stopping work.
These options do not establish the required systemd user session.

Persistent Linux repository control state is a separate storage scope. Put
`state_root` (machine-global claims/retention) and `repository_state_root`
(repository control stores) on owner-private persistent **Linux filesystem**
directories, preferably outside the distro root (for example separate directories
on a dedicated persistent mount at `/srv/mars-state`).
Verify that mount before creating state or launching work, including after every
reboot; an empty underlying directory is not the intended persistent volume.
Retain active runs, unresolved claims, effect WALs, migration records, and their
established configuration across reboots. Prune only through the supported
lifecycle/retention process after resolution; never clear this state to meet a
storage budget or bypass recovery. `/run/user/<uid>` is for transient IPC,
sockets, and staging, and disappears with the runtime session. Neither that
directory nor the disposable Cargo disk below can hold persistent control state.
Windows payload artifacts have their own project retention policy and must not
be mistaken for the Linux control state that tracks them.

### Supervised child worktree placement

Pass `--worktree-root /srv/fast/worktrees/project` to `mars run --dry-run` and
`run`, or set `MARS_SUPERVISE_WORKTREE_ROOT` in their environment.
The flag takes precedence over the environment. Use an absolute path to
an existing, dedicated directory for one repository's supervised child
worktrees. It must be disjoint from the primary checkout and its Git common
directory, and can be on a different filesystem. The path must be canonical
and symlink-free, with current-user ownership and no group or other write
permission.

For a new machine-global state domain, the optional
`"supervisor_worktree_root": "/srv/fast/worktrees/project"` field in the
version-1 `machine-global.json` sets the placement default. The environment
setting takes precedence and works with an established machine-global config
whose exact bytes are pinned to durable state. For `mars run --dry-run`, pass
`--machine-global-config <file>` on its own to preflight a specific config.
For `run`, pair it with `--machine-global-runtime-root-id <id>`.
The same flags apply after the `mars-wsl-run.py` separator. With no explicit
config, plan uses `MARS_MACHINE_GLOBAL_CONFIG` or the standard XDG config when
present. The plan carries no host path. With no placement setting, new
children in legacy mode go under `.mars/worktrees/<sanitized-repo-name>`. Writable
external-state runs require explicit Linux placement. Existing managed
worktrees remain recoverable and removable through their recorded bindings.

The configured directory holds child checkouts. The runtime root ID selects
runtime output staging, and the worktree root ID on GC and lifecycle commands
selects the separately declared retention authority. Use the Linux path in
WSL2 and qualify both filesystems under the existing storage and containment
checks. Native Windows supervision requires verified Windows SafeRoot and ACL
support.

### External repository-state contract and retention

The version-1 machine-global config accepts optional `repository_state_root`
alongside `state_root` and `roots`. These have distinct purposes: `state_root`
retains machine-global claims and retention journals; `repository_state_root`
selects authenticated repository/worktree control namespaces; a declared
runtime `roots` entry selected by `--machine-global-runtime-root-id` remains
inside `/run/user/<uid>`. Active runs, checkpoints, locks, claims, registration
keys, migration records, finalization authority and effect WAL belong on
persistent Linux storage. Transient IPC, staging, and live worker execution
journals belong under the trusted runtime directory. The coordinator copies
validated evidence into the retained run payload and leaves a recovery marker
if it cannot prove that invocation scratch was cleaned up. Do not substitute
DrvFs, tmpfs, or disposable Cargo storage
for either persistent state root.

Both persistent directories must already exist with canonical, symlink-free
paths, current-user ownership and mode `0700`. Keep config mode `0600` and its
exact established bytes. Linux mount identity, `openat2`, ownership, mode and
atomic state checks remain fail-closed. A DrvFs canonical repository requires
`metadata,umask=077`, writable mount settings, and safe UID and modes. There
is no weaker-filesystem fallback, automatic migration, or fallback to
`.git/maco/state` after external selection. Do not erase a binding to change roots.

MARS's global `--state-dir` is an **exact selector** for the trusted config's
`repository_state_root`, not a directory-creation or arbitrary path override.
It differs from the Python workbench service's state directory. For example,
an explicitly external domain can use this config (replace `UID` literally):

```json
{
  "version": 1,
  "state_root": "/srv/mars-state/mars",
  "repository_state_root": "/srv/mars-state/repositories",
  "supervisor_worktree_root": "/srv/mars-worktrees/example",
  "roots": [
    {
      "id": "runtime",
      "path": "/run/user/UID/mars-e2e/runtime",
      "protected_paths": [],
      "quarantine_grace_seconds": 86400
    }
  ]
}
```

Establish this once at the exact trusted config path; retain those bytes and
recreate only the transient runtime directory after session loss. Do not replace
an existing domain's config with this example. After establishing that config,
this Windows launcher plan
forwards the selector before the MARS subcommand:

```powershell
$external = @('--distro', 'ExampleLinux', '--repo', 'C:\projects\example', '--state-dir', '/srv/mars-state/repositories')
python scripts/mars-wsl-run.py @external --plan -- run --repo . --run-id external-example-1 --from-goal /mnt/c/projects/goals/example.md --machine-global-config /srv/mars-state/config/machine-global.json --machine-global-runtime-root-id runtime --json
```

The wrapper's selector occurs once **before its `--` separator**. For
`run`, forward both machine-global flags after the separator. For
`mars run --dry-run`, forward `--machine-global-config` on its own.
The plan creates nothing and proves neither mount presence nor authority.
Execution rechecks version parity and Linux admission. Prepare the worktree
directory as a canonical, symlink-free, owner-UID `0700` directory on a supported
Linux filesystem such as ext4. It must be separate from the repository,
configuration, control state and invocation runtime. `--worktree-root` can
select that directory for an established config without rewriting it. A private
tmpfs worktree root is suitable only when the mount will survive until the run
and any recovery or cleanup are complete.

Writable execution stays in managed worktrees. The coordinator validates the
private Git object closure and imports candidate objects to the canonical
repository. Its primary checkout and refs remain outside candidate import.
The linked-worktree metadata is used from Linux; run its lifecycle operations
in the same WSL guest. Keep the config and migration records for recovery.
Complete the Windows-to-WSL qualification before relying on a DrvFs deployment.

Retain resolved run evidence for **at least 30 days (2,592,000 seconds) after
resolution**. Retain active or unresolved runs/claims, effect WAL, recovery and
migration records, registration keys and authoritative bindings regardless of
age. Never use manual `rm`, a scratch-disk discard, or root-budget pressure as
state pruning. There is no general CLI that ages out all external control state;
records without a supported lifecycle prune remain retained indefinitely.

The supported run-artifact prune interface is family-scoped, for example:

```bash
mars artifacts prune --family supervise --repo /mnt/c/projects/example \
  --keep 10 --max-age-seconds 2592000 --dry-run --json
```

It supports `--keep` (default 10), `--max-age-seconds`, `--max-total-bytes`, and
`--unfinalized-grace-seconds` (default 604800). These are reclamation limits,
not a 30-day minimum: count/byte limits can select younger runs, and age uses
artifact age rather than the time an operator resolved a claim. Inspect every
dry-run candidate against the resolution date before omitting `--dry-run`.
Do not apply count/byte pressure to evidence inside that retention window.
Writer leases and finalization checks do not grant permission to delete
unresolved claims/WAL. Leave `--reclaim-unverifiable` and
`--acknowledge-external-writers-stopped` unset while state or writers are
uncertain; grace expiry is not proof of resolution. Artifact pruning does not
purge the persistent registration domain or machine-global claim/WAL history.

### Reproducible Option A / A' measurement

Run `scripts/mars-wsl-benchmark.py` with Python 3.9+ inside Linux/WSL. Supply two
existing, caller-owned mode-`0700` benchmark parents **outside every repository**:
one on Windows DrvFs/9p, the other on a separately mounted ext4 filesystem.
An ext4 directory in the distro root is refused. Use an approved disposable
scratch mount for the ext4 parent; do not benchmark inside persistent control
state. Verify its recorded UUID and acquire a job sentinel under the scratch VHD
operation lease described below; release that acquired operation lease and retain
the job sentinel for the script's entire lifetime. The benchmark neither acquires
those leases nor attaches, formats, remounts or discards storage.

After independently preparing those empty private parents and the lease, use
literal paths for your own mount and report location:

```bash
python3 /mnt/c/projects/MARS/scripts/mars-wsl-benchmark.py \
  --drvfs-parent /mnt/d/benchmarks/mars-private \
  --ext4-parent /mnt/wsl/mars-cargo-UUID/benchmark-private \
  --files 256 --samples 5 --min-ratio 2 --min-saved-seconds 0.25
# Review the offline JSON plan, then repeat with --execute:
python3 /mnt/c/projects/MARS/scripts/mars-wsl-benchmark.py \
  --drvfs-parent /mnt/d/benchmarks/mars-private \
  --ext4-parent /mnt/wsl/mars-cargo-UUID/benchmark-private \
  --files 256 --samples 5 --min-ratio 2 --min-saved-seconds 0.25 \
  --execute > /mnt/d/benchmarks/report-UNIQUE.json
```

Choose a new report filename; use the shell's noclobber mode (`set -C`) to
prevent overwriting prior evidence. Planning performs no filesystem probes.
Execution reads at most 4 MiB of mountinfo (with a one-byte overflow check),
rejects malformed records or records over 4096 bytes, duplicate mount IDs and
ambiguous mountpoint matches, and rechecks mount/held-parent identities per sample.
Options from both columns,
including 9p semicolon parameters, are evaluated together for writable readiness:
`drvfs`, or `9p` with the exact `aname=drvfs` token, exactly one `metadata` and
one valid octal `umask` equal to `077`. Duplicate masks, even equivalent ones,
`nometadata`, any `fmask`/`dmask` overrides, and read-only/conflicting flags
are refused before creating a benchmark tree. It alternates target order,
times create/stat/delete of 128-byte files separately,
and reports every sample plus medians in JSON. Bounds are 1..4096 files and
3..15 samples per target (defaults 256 and 5). Each sample uses an exclusively
created unique private tree; cleanup checks exact directory/file identities,
never follows symlinks or recursively removes unknown children, and leaves
uncertain replacements for inspection. After an interruption, inspect any
remaining exact tree; do not run prefix/glob cleanup. No canonical repository
is cloned, moved or edited, and no other job, cache or mount is changed. Timings
include the script's per-file identity bookkeeping and deletion checks.

The configurable default A' **candidate** trigger is both a median total
DrvFs/ext4 ratio of at least **2.0** and median savings of at least **0.25 s per
sample**; otherwise the report retains Option A. A zero ext4 median produces
an unknown ratio and does not trigger. This is a measured local criterion, not
a promised speedup or product-wide threshold. Retain raw JSON, mount labels,
sample counts and the selected thresholds. Repeat under comparable idle load
if scheduling/cache noise affects the choice. The script does not flush caches
or `fsync`, so it measures cached metadata throughput, not durability.

Cargo builds are deliberately not automated: running a project's build scripts
would introduce unrelated execution and shared-cache/config writes. Confirm a
representative bounded Cargo workload separately in an authorized isolated job,
with pinned toolchain/inputs and unique targets, before selecting A' for build
throughput. Metadata timing alone does not prove Cargo benefit, kernel security
checks, provider readiness or live WSL qualification. No live timing results
are shipped with these commands.

### Optional Option A': disposable Cargo scratch VHD

When DrvFs/9p Cargo throughput requires ext4, use a separately identified, capped
dynamic VHDX on Windows NVMe, outside the distro root VHD. This is a deliberate
exception to DrvFs placement **only for `CARGO_TARGET_DIR`**. It contains no source,
Git metadata, login state, persistent `state_root`, or retained payload artifacts.
Copy deliverables to Windows artifact storage before discarding it.

Run the helper from Windows with Python 3.9+. All commands require an explicit
path, distro, and 1..512 GiB cap. For example, in PowerShell:

```powershell
$scratch = @('--vhd-path', 'E:\scratch\cargo-target.vhdx', '--distro', 'ExampleLinux', '--max-size-gb', '32')
python scripts/mars-wsl-scratch-vhd.py status @scratch --json
python scripts/mars-wsl-scratch-vhd.py plan prepare @scratch
python scripts/mars-wsl-scratch-vhd.py prepare @scratch
# In an existing authorized administrator context, after reviewing the plan:
python scripts/mars-wsl-scratch-vhd.py prepare @scratch --apply
python scripts/mars-wsl-scratch-vhd.py attach @scratch --apply
```

`prepare` requires an existing parent directory, Windows Hyper-V PowerShell VHD
cmdlets, and guest `lsblk`/`mkfs.ext4`; `attach` additionally needs guest
`mount`/`mkdir`, and `detach` needs `fuser`/`umount`. Provision prerequisites
separately. The helper never installs them, elevates, or spawns UAC. It creates a
new GPT Linux partition, formats only that newly identified partition, records
its ext4 UUID, and detaches it. Existing VHDs are never reformatted or adopted.
The adjacent `.mars-scratch.json` receipt binds the path, distro, cap, file
identity, VHD identifier, partition UUID, and filesystem UUID. Keep it with the
VHD; moving/replacing either invalidates ownership. An interrupted prepare leaves
an incomplete receipt and any attached disk for deliberate manual inspection;
automatic retry/recovery and compaction are intentionally absent.

Attach returns `cargo_target_parent`, a guest path under
`/mnt/wsl/mars-cargo-<partition-uuid>`. Create a user-owned `target` directory
there once (using the guest user's verified UID/GID), then export
`CARGO_TARGET_DIR=<cargo_target_parent>/target` in the Cargo/supervise environment.
Before every use, verify the scratch mount is present with the recorded ext4
UUID; never build into the underlying empty directory after a detach or reboot.
Do not configure automatic attachment or move persistent files onto this disk.

Every guest or host job wrapper must first atomically acquire the adjacent
`cargo-target.vhdx.operation.lock` before checking the mount's recorded ext4 UUID
and creating its job sentinel. For the example path, a guest bash wrapper can
acquire this operation lease with
`(set -C; : > /mnt/e/scratch/cargo-target.vhdx.operation.lock)`; a host wrapper
must use equivalent exclusive file creation (`O_EXCL`). If acquisition fails,
do not start the job or remove another caller's lease. While holding the lease,
verify the mounted UUID and create
`cargo-target.vhdx.cargo-supervise.lock` (for example with `mkdir`), or
`cargo-target.vhdx.mount-reference` for an additional mount user. Then release
only the acquired `.operation.lock`, retaining the job sentinel for the entire
Cargo/supervise or mount-user lifetime, including gaps between child processes.
Release that sentinel only after all its users stop. Existing sentinels,
including stale or uncertain ones, fence detach/discard; inspect them explicitly
instead of deleting them during a job. These are cooperative leases, not automatic
discovery of every supervised run. Detach also refuses filesystem users found by
`fuser` and unexpected mount locations; it never forces a busy unmount.
The helper holds the same `.operation.lock` throughout its mutations, so job
acquisition and destructive detach/discard cannot race. An interrupted operation
or job acquisition can leave this lease behind; investigate it before reuse.

```powershell
# Stop all users, release their sentinels, and review each plan first:
python scripts/mars-wsl-scratch-vhd.py detach @scratch
python scripts/mars-wsl-scratch-vhd.py detach @scratch --apply
python scripts/mars-wsl-scratch-vhd.py discard @scratch
python scripts/mars-wsl-scratch-vhd.py discard @scratch --apply
```

`status` reads file/allocated bytes versus the cap, marker/lease state, and
read-only `Get-VHD` attachment state. It never starts WSL: an attached disk's
guest mount state is reported as unknown rather than inferred, and missing
probe privileges/cmdlets report unknown. `status` and `plan` do not accept
`--apply`; other subcommands default to plans. Discard requires verified identity
and an already detached disk; run detach first. Root distro `ext4.vhdx`, links,
unknown identities, and capacity mismatches are refused.

## Runtime session and control state

For a selected managed Codex account, the existing `catalogs` row reports
`fetched_at`, `client_version`, and the resolved trusted executable's version.
A mismatch warns with `client_version_status=stale_or_mismatched`; missing
metadata or an unavailable bounded `--version` probe reports `unknown`.
The probe uses an isolated private home and a cleared credential-free environment.
Diagnostics read existing account JSON directly, without registry or use locks,
file creation, or migration. Legacy v1 metadata reports unavailable until an
explicit migration. Diagnostics never refresh or rewrite `models_cache.json`.
The eleven rows and JSON `schema_version: 2` are retained.

After stopping supervised runs, explicitly refresh one complete managed account:

```sh
mars refresh-codex-models --account-id ACCOUNT_ID
# The standalone setup entrypoint is also supported:
cam-codex-setup refresh-models ACCOUNT_ID
```

Both commands accept `--data-dir` for an explicit managed account directory.
The standalone command accepts a leading `--repo PATH` to inspect an explicit
repository's lifecycle registry; otherwise it uses the current repository.
Refresh runs only trusted `codex debug models`, with no model turn. It verifies
a private `models_cache.json.backup` before removing the old cache to force a
vendor fetch. Failure or invalid vendor output restores the previous bytes and
permissions; the backup remains available. Unsafe cache or backup paths refuse
before the vendor runs. A UID-scoped cross-process lease excludes refresh while
any supervised run is active, including gaps between children and runs with
different home or account-data environments. Both entrypoints fence legacy live
or uncertain coordinator records without pruning them. The shared refresh path
also inspects same-user supervisor processes for runs in other repositories.

Account-observed selection retains the cache timestamp and client version in
the existing catalog revision string in normalized input and provenance.
Selection preflight reports these values and their trusted-client comparison;
file preflight compares against the currently resolved executable. Supervisor
report schemas are unchanged. Advertisement never overrides shipped model
ineligibility, access requirements, or effort and capability gates.
Without a cache receipt in frozen inputs, file preflight reports current account
metadata as diagnostic-only data; it cannot fill missing selection authority.

Writable runs use the Linux systemd and cgroup v2 backend. Before spawn,
`delegated_systemd_user_manager_cgroup` reads `/proc/self/cgroup` and accepts
the process only when a unified `0::` line contains `user@<uid>.service`.
Otherwise admission fails with `current cgroup <path> is not inside a
delegated systemd user manager`. That manager cgroup must also expose
`cgroup.controllers` and `cgroup.kill`.

```bash
uid=$(id -u)
export XDG_RUNTIME_DIR=/run/user/$uid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
repo=/path/to/target-repo
base=$XDG_RUNTIME_DIR/mars-e2e
```

A shell that is not already in that manager is placed there by:

```bash
systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- <command>
```

`Delegate=yes` is the scope property this command passes. The Rust check
does not parse that property name. It requires the `user@*.service` membership
above. The delegated-scope CI script is for
ephemeral GitHub-hosted runners only. Do not enable lingering or start a user
manager as an install step.

The guest must already be running systemd with `user@<uid>.service`; the
automount stanza above does not enable it.

Reviewed `machine-global.json` (version 1).
`state_root`, optional `repository_state_root`, and the runtime root are distinct
owner-private `0700` directories. Verify the persistent Linux mount at
`/srv/mars-state` first.
The runtime root is a canonical directory inside `/run/user/<uid>`.
The config file is mode `0600`.

```bash
install -d -m 0700 "$base" \
  /srv/mars-state/mars \
  "$base/runtime"
```

```json
{
  "version": 1,
  "state_root": "/srv/mars-state/mars",
  "roots": [
    {
      "id": "runtime",
      "path": "/run/user/UID/mars-e2e/runtime",
      "protected_paths": [],
      "quarantine_grace_seconds": 86400
    }
  ]
}
```
This legacy repository-state example leaves `repository_state_root` unset.
The external variant and its isolated writable execution requirements are documented
above; adding that field to an established domain is not an implicit migration.
For a new shared state domain, write this object once to `$base/machine-global.json`.
Keep an exact persistent copy with the established Linux control state so it
can be restored after the transient runtime directory disappears.
When reusing a state root, copy the config that established it byte-for-byte
(`install -m 0600 /path/to/established/machine-global.json "$base/machine-global.json"`).
Do not reserialize it: durable state binds the exact config bytes, including
whitespace. The same paths in differently formatted JSON are a different
binding. Do not delete or rewrite durable state to bypass a mismatch.
```bash
chmod 0600 "$base/machine-global.json"
```
JSON does not expand variables, so write the literal expanded value of `$XDG_RUNTIME_DIR` (for example `/run/user/1000`) in place of `/run/user/UID`. `--repo .` is
the git working directory passed as `--working-directory`.

## Build

Use the reviewed checkout explicitly, including when reusing a Cargo target
directory shared with another checkout:
```bash
checkout=/absolute/path/to/reviewed-checkout
nix develop "$checkout" --command cargo build \
  --manifest-path "$checkout/Cargo.toml" --locked --release --bin mars
mars="${CARGO_TARGET_DIR:-$checkout/target}/release/mars"
"$mars" --version
git -C "$checkout" rev-parse HEAD
```
The binary is `target/release/mars`, or `$CARGO_TARGET_DIR/release/mars` when `CARGO_TARGET_DIR` is set.
Its `source_revision` must match that checkout; `source_state=dirty` is expected
when building reviewed uncommitted changes. Version identity alone cannot prove
which uncommitted changes were included. Run the plan checks below with this
same executable before dispatch.

For toolchains outside the workspace and `/nix/store`, set
`MARS_WORKER_READ_ONLY_ROOTS=/absolute/toolchain:/absolute/sdk` in the supervising
`mars` process environment. Each entry must be an existing canonical directory,
with no `..` components, disjoint from the workspace, private Git metadata,
hidden roots and writable roots. Invalid entries refuse launch. The directories
are exposed read-only in both the outer sandbox and Codex permissions, only for
writable Workers in managed child worktrees. Read-only launches, auditors,
reviewers and consultants receive no grant. Unset or empty preserves the default
profile.

Set `MARS_WORKER_MEMORY_MAX_BYTES` in the supervising `mars` process environment
to a decimal byte count from 16777216 through 17179869184 (16 MiB through 16 GiB,
inclusive) to change the memory ceiling for writable Workers in managed child
worktrees, the same launches eligible for the read-only roots grant. Invalid
values refuse launch; unset or empty keeps the 4 GiB default. A Worker compiling
a large crate can exceed that default and be killed. Other roles and read-only
launches keep their default limits; swap remains disabled.

Set `MARS_WORKER_TASKS_MAX` in the supervising `mars` process environment to a
decimal task count from 1 through 4096 to change the task limit (`TasksMax`) for
the same writable Worker launches. Invalid values refuse launch; unset or empty
keeps the default of 256. A Worker whose runtime already uses many threads, such
as a Codex Worker, can reach that default while `cargo` runs parallel compilers
and linkers, and the build then aborts with `thread constructor failed`. The
memory and task controls are independent: setting one keeps the other's value or
default.

## Codex runtime

Prerequisites:

- Install **codex-cli 0.162.0 or newer** at the trusted path. The selected
  account's `codex debug models` catalog must advertise `gpt-6.2-sol`
  (codex-cli 0.169.1 or newer) or `gpt-6.1-sol`. Every Codex
  runtime role (supervisor, orchestrator, worker, researcher, reviewer, gate
  classifier and auditor) uses the first of `gpt-6.2-sol` and `gpt-6.1-sol`
  that the catalog offers as available; assignments differ only by the
  existing effort selection. Auditor lenses retain the xhigh floor. When
  neither is available, selection fails closed; older Sol and Luna are not
  fallbacks. `gpt-6-astra`, `gpt-6.2-astra` and the Terra family remain
  prohibited for every role. App-server launches retain an exact protocol
  qualification gate that currently admits 0.144.4, 0.162.0 and 0.169.1; any
  other version fails closed until it is qualified.
  The 0.162.0 adapter validates asynchronous `account/updated` notices during
  startup and inference, timestamped moderation metadata, request-resolution
  notices, and `turn/started` arriving before its response. These notifications
  remain in the raw stream; completion and usage still require correlated
  `turn/completed` and `thread/tokenUsage/updated` events.
- Ripgrep is installed. Codex workers call `rg` for inspection. Run
  `rg --version`. Install it with `sudo apt-get install -y ripgrep`.
- Logical `codex` resolves to the first existing path of
  `/run/current-system/sw/bin/codex`, `/usr/bin/codex`, or `/bin/codex`. The
  canonical file must be a root-owned, executable, non-symlink regular file,
  not group- or world-writable, with non-symlink ancestors. Run
  `--version` on whichever of those three paths exists.
- To use a newer root-installed CLI for one MARS installation without
  changing the system default, root may write the pin file
  `/etc/mars/trusted-codex` containing exactly one absolute path (for
  example `/usr/lib/codex-0.169.1/bin/codex`) and one optional trailing
  newline. The pin file must be a root-owned, non-symlink regular file of
  at most 4096 bytes that is not group- or world-writable, with
  root-owned, non-writable, non-symlink ancestors. Logical `codex` then
  resolves to that path; its canonical file must be named `codex` and
  pass the checks above. An invalid pin fails closed and never falls back
  to the fixed paths. Remove the file to return to the fixed paths. MARS
  builds without pin support ignore the file and keep the fixed paths.
- For the Codex-only command below, pass the canonical trusted file as
  `--runtime-bin`. Logical `--codex-bin codex` is also supported for ordinary
  routing; an absolute path must canonicalize to the same trusted file.
- Catalog preflight runs `codex debug models` once, with a 30 second limit.
  When CAM governs Codex credentials (a configured CAM authority socket, or a
  selected Codex account in the local CAM registry), it runs without any
  credential; otherwise it requires a validated `auth.json`.
- Unset `MARS_CAM_AUTHORITY_SOCKET` and `CODEX_HOME`. With the
  socket unset, a local CAM registry selection is used when one exists.
  Otherwise Codex reads `$CODEX_HOME/auth.json`, or `$HOME/.codex/auth.json`
  when `CODEX_HOME` is unset. `auth.json` must be a non-symlink regular file.
- Unverified: this repository does not document a vendor `codex login`
  command. Login stays owner-operated.
Set: `repo=/path/to/target-repo`, `base=$XDG_RUNTIME_DIR/mars-e2e`, `run_id=example-1`, `mars=/path/to/target/release/mars`. `goal.md` is a plain-text goal file the operator writes.
For the README append smoke test, `goal.md` contains exactly:

```text
Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.
```

Start from a clean scratch repository with an existing tracked regular
`README.md`. Keep the goal file outside that repository. For a Codex-only
run, set `codex_executable` to the canonical path of the trusted Codex entry
above (for example, `readlink -f /usr/bin/codex`), then run:

```bash
unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME
"$mars" machine-global status --config "$base/machine-global.json" --json
timeout --signal=TERM 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- \
  "$mars" run --runtime codex --repo . --run-id "$run_id" \
    --from-goal "$base/goal.md" --only-runtime codex --runtime-bin "$codex_executable" \
    --machine-global-config "$base/machine-global.json" \
    --machine-global-runtime-root-id runtime --json
"$mars" collect "$run_id" --repo "$repo" --json
```
`run` prints JSON and exits 0 only when `follow_up_cascade_success`
is true. Otherwise it exits with `supervise run failed`. `collect` reads the
durable run and exits with `supervise run failed` when that report is not
success. `collect` is outside the scope.

`--runtime codex` names the primary runtime and permits automatic selection
of other observed runtimes. `--only-runtime codex` restricts selection and
launch to Codex and requires matching `--runtime codex` plus an absolute
`--runtime-bin`. It conflicts with `--additional-runtime-bin`. The executable
allowlist is frozen, archived, inherited by workers and follow-ups, and
restored on resume. An existing unrestricted run cannot acquire this
constraint on resume; use a fresh run id. No model, viability, or acceptance
gate is bypassed. Omit `--only-runtime` for the mixed plan below.

The durable report is
`<repo>/.mars/o2/runs/<run-id>/reports/supervisor-final.json`.

## Worker tool PATH

MARS sets `PATH` for every external agent process to the fixed trusted path
`/run/current-system/sw/bin:/usr/bin:/bin`. To make a tool installed elsewhere
resolvable by name, for example a Node.js runtime in a Nix store path on a host
that is not NixOS, set `MARS_WORKER_PATH_APPEND` for the `mars` process to a
colon-separated list of directories. MARS appends them, in order, after the
trusted path. Each entry must be an absolute, canonical path (no symlink, `.`
or `..` component and no trailing slash) to an existing directory that is owned
by root and is not group- or world-writable. Entries may not repeat each other
or a trusted-path directory. An invalid entry refuses the launch with an
environment failure that names the entry. The command report records the
applied directories as `worker_path_append`. Each listed directory is a trust
decision: every executable in it becomes resolvable by name inside the Worker.

## Grok runtime

The bundled priors support Grok for bounded terminal Worker implementation,
and explicitly prohibit delegation, acceptance gates, review, audit, failure
classification, and publication authority. `run --runtime grok`
therefore cannot pass supervisor selection with these priors: the supervisor
requires `review_gate` / `acceptance_gate` authority. Successful CAM login does
not grant that authority. Use Codex for supervision and control roles, with
qualified Grok models on direct Worker assignments as shown below.

Prerequisites:

- Complete the Codex prerequisites above as well as the Grok setup below.
- `MARS_GROK_BIN` is an absolute path to a non-symlink regular file. Ambient
  `PATH` and relative paths are refused. The Nix default
  `/run/current-system/sw/bin/grok` may be a symlink and is canonicalized. An
  explicit override may not itself be a symlink. Set
  `MARS_GROK_BIN=$(readlink -f "$(command -v grok)")`, then
  `test -f "$MARS_GROK_BIN" && test ! -L "$MARS_GROK_BIN"`.
  `$HOME/.grok/bin/grok` is an example install location. Use `readlink -f` on
  that path when `grok` is not on `PATH`.
- Bubblewrap is installed. Run `bwrap --version`. Headless launches pass the
  installed Grok 1.0.60 profile `--sandbox off`; ACP (`agent ... stdio`)
  retains `--sandbox strict`. Both force `--no-leader`.
  MARS requires its verified systemd containment, worktree-scoped writable
  binds, private home, credential isolation and current network policy before
  launch. The command report's `stderr` records
  `inner_sandbox=disabled_outer_containment_enforced` for headless launches
  and `inner_sandbox=strict_outer_containment_enforced` for ACP. No uncontained
  fallback is provided. MARS does not ship `bwrap`; install it with
  `sudo apt-get install -y bubblewrap`.
- A complete CAM `grok-cli` account must be selected. Grok has no local-auth
  fallback. `~/.grok` and `XAI_API_KEY` are not the launch path. With
  `MARS_GROK_BIN` set and no selection, catalog discovery fails closed:
  `live Grok catalog requires a complete Coding Agent Manager selected grok-cli account`.
- CAM data is `$XDG_DATA_HOME/coding-agent-manager`, or
  `$HOME/.local/share/coding-agent-manager` when `XDG_DATA_HOME` is unset.
  The managed home is `{data}/accounts/grok-cli/<id>`. Launch admits its
  exact `auth.json`, optional `config.toml`, and optional native
  `models_cache.json` into a private runtime `GROK_HOME` as held read-only
  files. The ambient managed home stays hidden; unrelated files are not
  exposed. MARS removes `GROK_AUTH_PATH` and `XAI_API_KEY`. The cache keeps its
  native bytes and identity metadata; its presence grants no model authority
  and does not establish model resolution, usage, or successful completion.
- Leave `MARS_CAM_AUTHORITY_SOCKET` unset unless that authority is the
  selection source. A configured socket with no carried Grok binding is a
  refusal.
- For this explicitly bound run, `--runtime-bin "$codex_executable"` configures
  Codex control and `--additional-runtime-bin "grok=$MARS_GROK_BIN"` configures
  the Grok Worker. These bindings take precedence over ambient executable
  settings; no undeclared runtime or ambient executable fallback is admitted.
- Unset `MARS_GROK_INTERACTION_PROTOCOL`. Unset, the protocol is
  headless streaming JSON. The only other accepted value is `acp_stdio`.
  Grok 4.7 ACP writable launches are refused with
  `writable_grok47_acp_qualification_required` until qualified. The operator-only
  `run --qualify-grok47-acp` exception is restricted to a fresh
  Codex-supervised, bounded single-Worker qualification and is recorded in
  `qualification/grok47-acp.json` under that run's authenticated artifacts.
  It grants no account, prior, schema, identity or publication exemption.
  4.6 ACP behavior is unchanged. Follow the
  [4.7 ACP qualification command](qualification/grok47-acp.md) for this exception.
Headless Codex account setup. The Linux Nix `mars` package includes
`cam-codex-setup`. From a source checkout, use
`cargo run --locked -p coding-agent-manager --bin cam-codex-setup --` as the
command prefix instead:

```bash
cam-codex-setup prepare work
```

Run the exact command printed by `prepare` in your own terminal:

```text
env -u OPENAI_API_KEY CODEX_HOME='…' codex login --device-auth
```

Complete the vendor device login, then inspect the pending account and use its
`accountIncarnation` as `<n>`:

```bash
cam-codex-setup status
cam-codex-setup complete work --incarnation <n>
```

`prepare`, `status`, `complete`, and `refresh-models` accept
`--data-dir ABSOLUTE_PATH` before the action; omit it for the CAM directory
MARS uses by default. `--data-dir` overrides setup only; it does not redirect
MARS's default registry.
IDs cannot contain `__`, end with `_`, or use the reserved `codex-cli-on-disk` id.
`prepare` exclusively reserves a private pending home and never starts login.
`complete` checks for a bounded, regular, non-symlink JSON object and atomically
completes and selects that exact pending incarnation. This is a local shape
check, not proof of vendor acceptance. A stale incarnation, invalid auth, or an
active login lease refuses completion. There is no import, overwrite, or delete
command; retained homes are never adopted.

This follows [ADR 0008](../account-manager/docs/adr/0008-vendor-written-auth-json-for-stored-codex-accounts.md):
the vendor writes auth inside a private managed directory; setup never rewrites
the file or changes its mode. Selecting this account changes CAM metadata only.
Supervised Codex launches project the selected auth into a private runtime
`CODEX_HOME`; other tools keep their live login. No default-home auth is imported.
When no authority service is installed, leave `MARS_CAM_AUTHORITY_SOCKET` unset
for local registry selection. A discovered default authority endpoint or an
explicitly configured socket remains the selection source and must be available.

Use the selected CAM id (`work` here) as the pricing contract scope's
`account_id`, with exact runtime `codex`, model, and plan id. See
[operator pricing](OPERATOR_PRICING.md). After `complete` selects the account,
setup runs `codex debug models` with `CODEX_HOME` set to the managed home and
the working directory inside that home. The vendor alone writes
`{data}/accounts/codex-cli/<id>/models_cache.json`. Setup reports the count of
models with a non-empty known effort menu, in text and one JSON object, and
holds that account's use lease until the vendor exits. Models that omit
supported efforts stay unobserved for this report. If the refresh fails, the account
stays complete and selected, the command exits 0, and the output prints the
exact `cam-codex-setup refresh-models <id>` command (including `--data-dir`
when one was resolved). Setup does not fabricate a cache. Missing or invalid
model/effort metadata still refuses automatic selection. Retry with:

```bash
cam-codex-setup refresh-models work
```

Owner device login. `cam-grok-setup` is Linux-only and does not start login.
The Nix `mars` package includes the binary. From a source checkout:
```bash
cargo run --locked -p coding-agent-manager --bin cam-grok-setup -- prepare <id>
```
`status` and `complete` are run with the same binary (either the Nix-installed `cam-grok-setup` or the same `cargo run --locked -p coding-agent-manager --bin cam-grok-setup --` prefix).

`<id>` cannot contain `__` or end with `_`. The documented example id is
`work`. `prepare` prints:
```text
env -u GROK_AUTH_PATH GROK_HOME='…' grok --no-auto-update login --device-auth
```
The owner runs that printed command in their own terminal and completes the
vendor device code. Then:
```bash
cam-grok-setup status
cam-grok-setup complete <id> --incarnation <n>
```
`<n>` is `accountIncarnation` from `status` for that pending account.
`prepare` does not select the account. `complete` validates `auth.json` and
selects it, then runs `grok --no-auto-update models` with `GROK_HOME` set to
the managed home and with `GROK_AUTH_PATH`, `XAI_API_KEY`, and `OPENAI_API_KEY`
removed. The vendor alone writes
`{data}/accounts/grok-cli/<id>/models_cache.json`. Setup reports the count of
models with a non-empty known effort menu, in text and one JSON object, and
holds that account's use lease until the vendor exits. Models that omit
supported efforts stay unobserved for this report. A failed refresh leaves the account
complete and selected, exits 0, and prints the exact
`cam-grok-setup refresh-models <id>` command. `refresh-models` repeats only
that catalog refresh for an existing complete account. Setup does not
fabricate a cache or start login. `prepare` refuses an id whose managed home
already exists. This tool has no delete or overwrite command.

Unset:
```bash
unset MARS_CAM_AUTHORITY_SOCKET CODEX_HOME XAI_API_KEY MARS_GROK_INTERACTION_PROTOCOL
```
CAM model observation reads the managed `models_cache.json` written by the
vendor catalog command above. An absent or invalid cache produces `Unknown`
model metadata and setup's unobserved warning. An observation without models
or supported efforts admits no candidates, even if a separate CLI listing
succeeds. Do not fabricate metadata or copy credentials into the cache.
Inspect `normalized_input.catalogs` in the final report's
`role_economics_profile.execution.selection_decisions[].provenance` for the
actual admitted catalog. `account-observe-models-unobserved-sha256:` with
`models: []` means CAM supplied no usable observed models. The work2 account's
operator-reported native catalog on 2026-10-17 lists `grok-4.7` (default),
`grok-4.7-build-fast`, `grok-4.6`, and `grok-4.5`, and its cache exists.
The run must still admit the selected model and effort from CAM-bound metadata.

Set: `repo=/path/to/target-repo`, `base=$XDG_RUNTIME_DIR/mars-e2e`, `run_id=example-1`, `mars=/path/to/target/release/mars`.

A writable fixture repository has to satisfy these conditions before `mars run --dry-run` or `mars run`. The dry run with `--repo` refuses a writable plan when any condition fails, one message per condition, and does not start a runtime. Launch checks them again because the repository can change before a child starts. Read-only plans skip the repository-local identity check. These checks do not select an account or a catalog.

- Repository-local `user.name` and `user.email`. Global Git identity is not projected.
- Clone with `git clone --no-hardlinks` and without `--reference`, so Git object storage, refs, and `packed-refs` have no hard-link aliases. Reinstall a hard-linked active `commit-msg` hook.
- Repository-local `core.hooksPath` must be absent. Install the commit-msg hook in the default Git hooks directory.
- The worktree and the Git common directory must not be group- or world-writable (no mode bit `022`).
- Remove stale `mars-private-git-v1` directories retained under `.git/worktrees/` from an earlier run, then start a fresh managed run so private Git config is recreated from the current repository-local policy. Do not edit the retained file in place.

Copy the complete example plan for the exact README append task:

```bash
install -m 0600 examples/supervise/mixed-codex-grok-plan.json "$base/plan.json"
"$mars" run --dry-run "$base/plan.json" --repo "$repo" --json
```

[examples/supervise/mixed-codex-grok-plan.json](../examples/supervise/mixed-codex-grok-plan.json) assigns one direct, non-delegating
Grok Worker to `README.md`, with `grok-4.6` / `xhigh` and fail-closed model
fallback. It also includes `resolved_routing_policy` and
`task_routing_assessment`. The assessment replays the exact declared task,
fragment, and worker scope against the bundled frozen policy. Its risk,
complexity, horizon, and context are explicitly `policy_heuristic`, not measured
runtime evidence. Omitting it leaves task risk unknown; selection refuses with
`task.risk must be known before candidate evaluation` even when preclaim passed.
The non-spawning JSON plan check validates the document and replay. Loading,
sniffing, or reopening a recorded queue does not apply repository conditions.
`mars run --dry-run --repo` refuses a writable plan when those conditions fail. It
does not check live account/catalog eligibility or run the selector. Notes are opaque to
that check, so parser success alone does not prove that an older executable
understands the verification contract. The wrapper also probes goal lowering.

The assignment repeats the exact literal edit task and carries a typed
`mars-preclaim-v1` verification contract bound to its id, phase, role, category,
path, and the SHA-256 of the assignment task's UTF-8 bytes (without a trailing
newline). The contract requests verification; it grants no override. Pre-claim
still requires acquired repository/risk evidence and a readable Git-visible
regular `README.md`. A vague task, or a missing or stale contract, is parked.
When changing this example, regenerate the whole plan from a bounded literal
goal on a host with trusted system Git. Preserve the generated policy,
assessment, assignment task, category, and verification contract; then add only
the Grok runtime/model binding. For example:

```bash
python3 - "$base/plan.json" "$base/goal.md" <<'PYGOAL'
import json
import pathlib
import sys

pathlib.Path(sys.argv[2]).write_text(json.loads(pathlib.Path(sys.argv[1]).read_text())["task"])
PYGOAL
"$mars" run --dry-run --from-goal "$base/goal.md" --repo "$repo" --json > "$base/generated-plan.json"
python3 - "$base/generated-plan.json" "$base/plan.json" <<'PYPLAN'
import json
import pathlib
import sys

plan = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert plan["resolved_routing_policy"] and plan["task_routing_assessment"]
[worker] = plan["assignments"]
assert worker["role"] == "worker"
assert worker["role_category"] == "non_delegating_terminal_worker"
assert worker["assigned_paths"] == ["README.md"]
worker["runtime"] = "grok"
plan["role_models"] = {"worker": {
    "model": "grok-4.6", "reasoning_effort": "xhigh",
    "unavailable_model_fallback": "fail_closed",
}}
pathlib.Path(sys.argv[2]).write_text(json.dumps(plan, indent=2) + "\n")
PYPLAN
"$mars" run --dry-run "$base/plan.json" --repo "$repo" --json
```

Generated assignment ids can differ from the shipped plan. Do not substitute a
new task into hash-bound notes or edit assessment scores/digests by hand.

The verification path is to preserve the original README bytes, append the
single literal line with a terminating newline, run `git diff --check`, and
confirm the diff and changed-path list contain only that append to `README.md`.
The shipped plan includes these execution and verification steps in both the
root task and assignment task. It also tells the worker to omit optional
`--changed-path`, letting the wrapper derive each operation's changes. A
read-only check must not declare an earlier edit as a change made by that check.
The worker must follow the supervisor's execution-journal instructions;
Codex control roles review the evidence before acceptance.

This requests the existing `grok-4.6` terminal-worker prior and its `xhigh`
selector effort; both must be supported by the account's observed catalog.
It is a supported routing configuration, not a guarantee of current provider
availability. Unknown or newer model ids need an evidence-backed operator
prior via `--prior-data` before use; a similar name is insufficient. Keep
delegating assignments and all control roles on Codex. The remaining role
models explicitly use `gpt-6.1-sol` / `xhigh` (the 0.162.0 lineup) with
fail-closed availability; the explicit Worker preference cannot bypass
qualification gates.

The supervisor plan is **positional**; there is no `--supervisor-plan` flag.
`--from-goal FILE` is an alternative source that decomposes a goal/spec and
conflicts with the positional plan. Use the positional JSON plan to preserve
this authored worker runtime and role category. Direct workers must explicitly
declare `role_category: non_delegating_terminal_worker`; a `role: worker` alone
is rejected. Unspecified control roles use the selected `--runtime codex`.

`--prior-data` is **optional**, including with a positional plan. Omit it for
this `grok-4.6` / `xhigh` example: the supervisor adds the bundled terminal
economics to the base selector priors. An error's contextual `Usage:` line
can include supplied options; use `--help` to establish the contract.
If extending the evidence for a new model, `--prior-data` must name a regular,
non-symlink file **relative to the target repository**. It contains strict JSON
`OperatorPriorSnapshot` version 1: `schema_version`, `dataset_id`, `revision`,
`published_on`, `models` (dated `ModelPrior` rows), and `capability_policy`
(`id`, positive `version`, `source`, `models`). Capability rows require `model`,
`capability`, explicit `eligible`, dated `as_of`, and `evidence`. A raw catalog,
plan, credentials, or the bundled version-2 `PriorDataset` file is not this
format. Rows extend or update bundled evidence, must satisfy the validation
and date floors (the bundled dataset is published 2026-10-15), and do not
replace live catalog or authority gates. `models` arrays may be empty to retain
the bundled rows; the optional file is unnecessary for that case. See the
full [`ModelPrior` fields](../src/selection/types.rs#L317) for prior rows.

Use `"$mars" run --help` for execution options and
`"$mars" run --dry-run --help` for validation options.

```text
Usage: mars run [OPTIONS] [SUPERVISOR_PLAN]
Arguments:
  [SUPERVISOR_PLAN]  JSON supervisor plan file to run
Options:
  --from-goal <FILE>                 High-level goal/spec file to decompose and run through the supervisor gates
  --only-runtime <ONLY_RUNTIME>     Restrict selection and dispatch; requires matching --runtime and absolute --runtime-bin
  --prior-data <REPO_RELATIVE_FILE>  Repository-relative strict versioned operator prior/capability snapshot

Dry-run form: mars run --dry-run [OPTIONS] [TASK_FILE]
  [TASK_FILE]  Plain-text task/spec file or JSON supervisor plan file
```

The argument declarations and source exclusivity are in
[`RunSuperviseArgs`](../src/cli.rs#L1815); optional prior binding is in
[`SuperviseSubcommand::Run`](../src/cli.rs#L1299). The prior format and bounded
repository-local reader are in
[`prior_input.rs`](../src/supervise/prior_input.rs#L48), with row merging and
validation in `bind_from_bytes`. The bundled Grok prior is constructed in
[`base_selector_priors_with_terminal_worker_economics`](../src/supervise/selection_bridge.rs#L2518),
using [`grok-4.6` / `xhigh` constants](../src/optimizer/objective.rs#L479).
The explicit worker category check is in
[`validate_supervisor_plan_in_repo`](../src/supervise/plan_validation.rs#L349).

Validate locally without starting a runtime:

```bash
"$mars" run --dry-run "$base/plan.json" --repo "$repo" --json
```

Check the existing machine-global state before launching either runtime:

```bash
"$mars" machine-global status --config "$base/machine-global.json" --json
```

A config mismatch must be corrected by supplying the established config,
without resetting the shared state. External-agent staging also checks the
durable binding before allocation, so an incompatible config cannot launch a
provider and fail only when cleanup is attempted.

Run the mixed plan:

```bash
timeout --signal=TERM 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- \
  "$mars" run "$base/plan.json" \
    --runtime codex --repo . --run-id "$run_id" --runtime-bin "$codex_executable" \
    --additional-runtime-bin "grok=$MARS_GROK_BIN" \
    --machine-global-config "$base/machine-global.json" \
    --machine-global-runtime-root-id runtime --json
"$mars" collect "$run_id" --repo "$repo" --json
```
The repeatable flag syntax is
`--additional-runtime-bin RUNTIME=ABSOLUTE_EXECUTABLE`. Each additional runtime
must be distinct from the primary runtime and all other bindings, and cannot
be `fake`. Set both executables to their canonical regular executable files
(for example, use `readlink -f`); symlinks, relative paths, non-canonical paths,
missing files and non-executable files are refused before reservation. All
authored assignment runtimes must be bound. Binding executables neither rewrites
the plan nor grants model eligibility or Grok control/review authority.

The allowlist is frozen before reservation, archived as authenticated private
evidence, propagated to assignment threads and follow-ups, and checked again
immediately before each launch. To resume, repeat the same plan/run-id command.
The executable flags may be omitted: resume restores and rechecks every archived
binding. If supplied, the primary and complete additional binding set must
match the archive exactly. Changed paths, removed executables, symlink
replacement, partial additional sets and unauthenticated binding archives are
refused; an unrestricted older run cannot acquire additional bindings on resume.

This command is also the separate live selected-account smoke gate. Retain run
and collect output/exit status, the Grok Worker identity/usage/journal and
candidate-path evidence, independent Codex Auditor acceptance, and quiescent
cleanup evidence. A deterministic fixture test or catalog-only success does
not establish that gate or production cost/quality economics.
The report path is the same
`<repo>/.mars/o2/runs/<run-id>/reports/supervisor-final.json` path as Codex.

The example [`examples/supervise/mixed-codex-grok-plan.json`](../examples/supervise/mixed-codex-grok-plan.json)
and executable [`scripts/run-mixed-codex-grok.sh`](../scripts/run-mixed-codex-grok.sh)
use this contract for the exact README append task. Export `mars`, `repo`, `base`, `codex_executable`,
`run_id`, and `OUT` together with the session and Grok variables above, then
run `./scripts/run-mixed-codex-grok.sh` from the checkout root (Python 3 is required).
The script first saves the non-spawning shared-state
check to `$OUT/machine-global-status.json` and `$OUT/machine-global-status.stderr`,
then copies the plan into a fresh directory under `$base`. It records the
executable identity in `$OUT/mars-version.txt` and `$OUT/mars-sha256.txt`, validates the plan into
`$OUT/checked-plan.json`, and lowers its exact task via non-spawning
`mars run --dry-run --from-goal` into `$OUT/generated-plan.json`. The generated plan
and normalized checked plan must retain the same direct-worker verification
contract, task, scope, resolved policy SHA-256 and source, assessment policy
SHA-256 and provenance, and every routing feature value (including risk,
complexity, horizon, and context tokens). Generated assignment ids and their
declaration digests can differ. Exactly one direct non-delegating execution
Worker is required;
paired planning/execution coordinators and extra workers are incompatible with
this example. A mismatch fails before runtime launch with the failing plan and
contract check named; rebuild using the explicit manifest path above.
The captured `e2e-mixed-r39v1b` generated plan had two coordinators, a nested
worker, and no typed verification contract or routing assessment. That output
cannot be accepted as equivalent to this plan. Its `mars-version.txt` reported
`a3988f8a73e50e7749c223b3b67cd964648e7396` / `clean`; verify the rebuilt
executable's recorded identity and behavior before retrying.
The scratch goal and plan stay outside the target repository. The script writes run
stdout to `$OUT/run.json` and stderr to `$OUT/run.stderr`,
and returns mars's status through `systemd-run --scope`. Use a fresh run id and
a clean target repository; the plan copy requires no target-repository change.

## DeepSeek Harness runtime

MARS's ordinary DeepSeek Harness (`dsh`) adapter is a read-only Researcher. A
separate bounded single-Worker qualification candidate is available for selection
and offline evidence validation; target execution remains gated as described
below. Offline implementation and upstream runtime changes remain; live
qualification alone cannot open Worker release. The integration surface is
`dsh --profile headless --json`. Its documented completion contract requires
both exit 0 and NDJSON
`final.reason.kind` of `completed`; neither alone establishes task acceptance.
The ACP profile only serves until the client disconnects and is not used.

The adapter and published npm package are pinned to **0.2.2-alpha.3**
(`@deepseek-ai/dsh@0.2.2-alpha.3`, including the exact published headless/base
bundles, permission presets, and JSON stream projector). The offline source audit
and registry integrity values are recorded in
[`published-contract.json`](../src/runtime_adapter/fixtures/deepseek/published-contract.json).
Version `0.2.1-rc.5` rejects the permission flags used by this
adapter. Record `dsh --version` and `node --version` and refuse a
headless help or flag mismatch. See
[deepseek-headless qualification](qualification/deepseek-headless.md).

Provision the pinned package and Node in the approved isolated environment. The
published package declares `engines.node >= 24.9.0`; use that requirement even
if an older README installation note says Node >= 22.19. The package and all
runtime dependencies must already be available before attempting qualification.

```bash
export MARS_DSH_BIN="/absolute/canonical/path/to/dsh"
test -f "$MARS_DSH_BIN" && test ! -L "$MARS_DSH_BIN" || exit 1
"$MARS_DSH_BIN" --version
node --version
"$MARS_DSH_BIN" --profile headless --help
```

`MARS_DSH_BIN` must be an absolute path to a non-symlink regular file. Ambient
`PATH` lookup and the bare name `dsh` are refused. There is no Nix store pin.
The sandbox exposes the exact executable file. Runtime dependencies must
already be visible through the standard system or Nix runtime bindings;
adjacent installation files and the executable's parent directory are not exposed.

`DEEPSEEK_API_KEY` is taken from the launch environment only. MARS checks its
length and rejects newlines, then passes that value to the child together with
`DSH_TELEMETRY_DISABLED=1` and `DSH_TELEMETRY_MODE=DISABLED`. A missing or
rejected key fails closed so headless cannot fall through to `<cwd>/.env` or
`$DSH_HOME/.env`. Do not put the key in the worktree, the launch patch, or
argv. Do not set `DSH_HOME` to a real home directory.
Launch also refuses any key whose raw, JSON-escaped, or nested JSON-escaped
redaction form exceeds 64 KiB, or whose complete pattern set exceeds the
redactor's count or aggregate-byte bound.

Each assignment attempt exclusively creates its own MARS-owned patch beside
the prompt. The launch records its digest and delivers an immutable read-only
snapshot of those exact bytes. It disables
`session-telemetry-otel` (`mode: DISABLED`) and the `session-log-deepseek`
upload contributor (`enabled: false`). Headless has no model or effort flag.
The same patch sets `agent-default-model` to provider `deepseek-official`, the
requested model, and `reasoningEffort` of `off`, `low`, `high`, or `max`.
Requested effort is the identity; it is not a provider-observed effort.
An absent served model remains unknown; a reported contradiction refuses
completion. Worker qualification additionally requires a matching served model.
The read-only argv is
`--profile headless --patch <patch> --json --permission-mode read-only
--approval-policy never -`. `--add-dir` is not passed. Supervisor assignments
start a fresh session and omit `--session-id`.

Both read-only and candidate patches also set `disabled: true` on the published
subagent service, spawn/fork providers, delegation/control tools, team rows,
workflow tool/provider/runtime, plugin manager/tools, and HMR. The same supported
row control disables LLM session titles and compaction, whose calls are outside
the main-session usage projection. The runtime repair must also disable the known
`web-search-deepseek` row: its [pinned search provider](https://unpkg.com/@deepseek-ai/dsh-web-search-deepseek@0.2.2-alpha.3/lib/index.js)
makes a separately billed Messages request through native `fetch`, bypasses
`ctx.llm` and Session accounting, and drops usage from its result. An
`llm/stream` observer cannot cover that path. The pinned default headless template
contains only `dsh-base` and `dsh-headless`; optional team rows may be absent, in which case
the upstream patcher warns and skips them. These exact row controls do not attest
an installed profile with renamed, additional, or detached preset plugins.

The parent validates exit status and the NDJSON stream, keeps the redacted
stream as evidence, and parses the unique completed `final.text` as a native
read-only ResearcherReport. Inspection requires the exact normalized assigned
path in the native `read` tool's absolute `file_path` and a matching successful result.
The ResearcherReport must have empty `commands_run` and `validation_results`;
shell output and denied calls cannot substitute for native read evidence.
Truncated or ambiguous evidence fails closed. Raw and JSON-escaped launch
keys are redacted from captured output, diagnostics and persisted reports.
Credential-bearing authenticated Worker journals are withheld as invalid rather
than rewritten; they cannot supply qualification evidence.

Ordinary admission is a Linux read-only Researcher with no nested assignments.
Ordinary writable Worker admission stays refused with
`writable_deepseek_headless_qualification_required`; `production_qualified` stays
false. `--qualify-deepseek-headless` can archive bounded operator intent for one
non-delegating terminal Worker under the exact Codex supervisor and selected
model/effort/executable. The flag alone grants no admission. Candidate argv uses
the published `workspace-write` preset and `--approval-policy never`, with exactly
one `--add-dir <incoming-root>/worker-journals` for the existing canonical journal
carrier returned by `deepseek_writable::journal_directory`. The launch binder uses
`render_writable_qualification_argv_with_add_dirs` for this grant. The outer profile
keeps the carrier read-only and projects only the exact parent-held
`<incoming-root>/worker-journals/<worker-id>.jsonl` file writable; this inner grant
adds no outer writable directory or report-root grant. Session resume stays refused.
Its launch patch retains the same privacy, model, and native row-disable controls
as the read-only patch.
Candidate selection requires the explicit matching DeepSeek Worker request,
archived run-scoped intent, accepted priors and frozen executable custody;
automatic Worker selection and restored intent receipts grant no exception.

Candidate selection does not release the target. The boundary unconditionally refuses
execution with `writable_deepseek_profile_and_usage_unqualified`. MARS still needs
an owned closed Worker profile, strict composition/package validation, immutable
launch bindings and release-time revalidation. The [pinned profile loader](https://unpkg.com/@deepseek-ai/dsh-app-boot@0.2.2-alpha.3/lib/index.js)
supports a custom manifest with `dsh.profile.bundles: []` and an owned complete
patch tree. Bind every bundle/profile/home/invocation/telemetry layer and resolved
installation/profile dependency; omit delegation, dynamic loaders, presets and
auxiliary model producers while retaining the required Worker tools and journal.
Known-row disables and a launcher hash do not prove arbitrary profile closure.
This implementation and its negative checks require no live provider.

The unmodified pin also cannot satisfy Worker identity and counter-provenance
gates: the [DeepSeek translator](https://unpkg.com/@deepseek-ai/dsh-llm-deepseek@0.2.2-alpha.3/lib/index.js)
drops the response model and initializes absent input/output counters to zero;
the [JSON projector](https://unpkg.com/@deepseek-ai/dsh-headless@0.2.2-alpha.3/lib/json-stream-Dc3g2Bl1.js)
emits no served model. A reviewed runtime change must preserve provider-reported
model identity and explicit counter presence through transport, durable attempts
and output, including retries; copying the requested model is insufficient.
Main Session message/attempt usage can cover the invocation only after closure
proves all model calls belong to that Agent and every attempt has authoritative
counters. A live rerun cannot restore discarded metadata. See the
[implementation and live qualification requirements](qualification/deepseek-headless.md).
No additional operator flag can open this boundary.
Managed-worktree confinement, trusted journal, selected identity, bounded
reservation, settled usage and quiescence remain
independent requirements. There is no Coding Agent Manager provider.
Codex-supervised selection requires a dated operator prior for the exact model/effort
and a frozen executable binding: pass an absolute canonical Codex `--runtime-bin`
and `--additional-runtime-bin "deepseek=$MARS_DSH_BIN"` with `--prior-data`.
The prior supplies model and effort evidence; the executable binding admits the
Researcher catalog. Import dated public per-effort comparisons through the
[public-benchmark prior mechanism](qualification/priors/README.md); catalog names
and synthetic fixture priors supply no account entitlement or live qualification.
Authority roles and ordinary production writable Worker roles stay refused;
the bounded qualification exception does not promote those roles.

Before live qualification, provision the launch key through the approved
operator credential path and retain non-secret evidence of the exact account,
provider route, model access, billing/subscription route and available capacity.
The patch's `deepseek-official` provider selection does not prove a Mistral
subscription route or permission to enable PAYG. Independently accept read-only
Researcher and writable Worker results on the actual host/account; static tests,
published sources, version/help receipts and candidate selection qualify neither.

## Troubleshooting

Managed headless Grok writable publication checks exact `end.modelUsage` keys
against the admitted model using the explicit receipt-backed mappings
`grok-4.6` / `grok-4.6-build` and `grok-4.7` / `grok-4.7-build`.
Missing, ambiguous, malformed or mismatched model identity refuses publication.
CLI 1.0.60 supplies no served effort. Under the owner's 2026-11-02 policy,
supported effort rendered into the exact launch uses `effort_basis: requested`;
the provider observation stays null. A reported effort contradiction still
refuses publication. Supported advertised lower efforts can pass this identity
gate without an xhigh upgrade. Selection priors must retain public per-effort
benchmark sources and dates; all containment, usage, independent-review and
publication gates, plus selected-account live qualification, remain required.
Native token charges survive identity refusal. See the
[identity qualification gate and mapping receipts](qualification/grok-lower-effort.md).

If selection reports that no accepted Codex model is available, check `codex
--version` at the canonical trusted executable, install at least 0.162.0
(0.169.1 for `gpt-6.2-sol`), validate the selected account, and rerun `codex
debug models`. An older CLI's catalog is insufficient even when login
succeeds. Do not select another Codex model to bypass this refusal. The
mixed plan keeps its `grok-4.6` / `xhigh` worker and uses 6.1 for Codex
control and audit roles.

A required-edit Grok report with empty `files_changed` and no native
`tool_call`, `tool_call_update` or `tool_use` event gets one continuation
in the same session, even if `commands_run` is non-empty and whatever status
it claims. A second idle turn is rejected as `worker_no_progress`, never
acceptance evidence.

| Symptom | Action |
| --- | --- |
| Codex worker report with a `missing_executable` environment failure such as `bash: line 1: rg: command not found` | The run fails closed even when the edit itself is correct. Install ripgrep with `sudo apt-get install -y ripgrep`. |
| Codex 0.162.0 journal wrapper is blocked by a read-only sandbox path and requests elevated permissions | Preserve the JSONL and refuse the approval. Use a MARS build that precreates all four empty journal-carrier mount targets: `.git`, `.agents`, `.codex`, and `.aws`. Version 0.162.0 added the `.aws` mask; its creation inside the read-only carrier fails before the wrapper can launch. The carrier and those empty targets stay read-only; only the bound journal file is writable. Do not grant credentials, make the carrier writable, or approve an expansion. |
| `unexpected app-server message` / `unsupported method` | Keep the lens or worker JSONL and summary, check the trusted binary's `--version`, and report the exact method and captured stream for protocol qualification. Unknown methods still fail closed. On 0.162.0, `account/updated` during startup or inference is supported; a rejection of that valid notification indicates an older MARS build. Do not bypass the lens gate or treat missing usage as zero tokens. |
| `WorkerJournalPrelaunchRejected: no command launched; journal unchanged` | A Codex worker may correct only the rejected arguments and retry that invocation once through the same bound wrapper. An extra separator (`-- -- bash ...`) must become `-- bash ...`. Copy the exact assigned worktree into both wrapper `--cwd` and execution tool `workdir`. Preserve a successfully corrected input mistake as an informational finding; do not invent a journal row or suppress unresolved environment failures. A second rejection stops the worker. Grok workers retain their stop-on-error contract. |
| Codex `exec_command` reports `CreateProcess` / `Failed to create unified exec process` before starting the journal wrapper | The worker may retry once with the exact assigned worktree as tool `workdir`, using the copyable call in its prompt. After a native edit, that corrected post-edit observation must be the next action; never reapply the edit or run an inspection first. The saved Codex stream may omit the rejected call's tool `workdir`; inspect stderr and the worker findings without guessing the missing path. |
| `wrapped command failed to launch; journal retained`, a timeout, or an executed/possibly executed command fails | Stop and preserve the evidence. These errors do not authorize retry, journal repair, or discarding records, even if no changed paths were observed. The no-launch correction applies only to the explicit rejections above. |
| `current cgroup <path> is not inside a delegated systemd user manager` | The process is outside `user@<uid>.service`. Re-run under `systemd-run --user --scope --quiet -p Delegate=yes` with `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` set as above. The user session must already be up. |
| `spawned helper is missing a typed containment/quiescence receipt` | Preserve the failed attempt. Inspect the named helper inventory and bound command summary's original setup error, then run the [child-only helper observation check](qualification/helper-observation.md) from a supported host session before a fresh provider run. An isolated systemd scope alone does not prove helper containment; missing evidence cannot be reconstructed from cleanup text. |
| Sandboxed or hosted runner with no systemd user manager. Tests print `SKIP <test>: current cgroup <path> is not inside a delegated systemd user manager`. | Same admission rule. GitHub-hosted runners do not provide that manager. The delegated-scope CI script is only for those ephemeral runners. |
| `explicit Grok executable may not be a symlink` | `MARS_GROK_BIN` is a symlink. Set it with `readlink -f` to the real file, then `test -f` and `test ! -L`. |
| `CAM model/effort metadata is unobserved or unusable` | CAM login completed but no usable model observation was supplied. Check the selected account's native `models_cache.json` and the saved selector catalog; a separate CLI listing does not replace CAM-bound metadata. |
| `the loaded Grok priors explicitly prohibit this judgment authority` | Use the mixed Codex-control / Grok-Worker plan above. The bundled Grok priors do not authorize supervisors or other judgment roles. |
| `You are not authenticated.` followed by a valid `grok models` listing, exit 0 | Grok 1.0.60 prints this banner even for a working CAM work2 session. Catalog discovery ignores auth banners and flags, records `auth=not_asserted_by_catalog` in catalog revision evidence, and checks only bounded valid model availability, successful exit and verified containment. Do not renew login based on this banner. |
| `provider_auth_required` in a Grok worker failure | The worker inference emitted a 401/403/unauthenticated error in its stream or bounded private native inference log. The run fails closed as an environment authentication failure. Check the selected CAM account's native login; a model listing cannot establish authentication. |
| `network_unavailable` with native `dns error: failed to lookup address information` | Grok's own `strict` profile prevented inference DNS on the WSL host, where `/etc/resolv.conf` resolves to `/mnt/wsl/resolv.conf`. An earlier resolver-profile run also returned no tool progress. MARS now passes `--sandbox off` for headless Grok workers and reviewers inside required outer containment (ACP stays strict); inspect the bounded redacted native inference tail. |

The round-1 `e2e-r34-readme` run was labeled Codex-only but its selection ledger
chose `grok:grok-4.6:xhigh`. The worker timed out after 1200 seconds with only
`available_commands` events and no terminal report or usable usage evidence.
That capture does not establish why the provider stalled. A verified-empty
process tree remains containment evidence on a failed/timed-out adapter run;
it does not prove successful completion or authorize acceptance. Missing
native usage stays unknown. Inspect the command record's `timed_out`, `error`,
and raw log alongside the selection ledger before diagnosing a host
containment problem.

The round-3 evidence (`e2e-mixed-r36r2`) passed preclaim and selection but again
timed out after 1200 seconds with only two `available_commands` events. No
WorkerReport or README diff was produced; the independent auditors therefore
rejected missing implementation and validation evidence. Their process records
also report `failed to clean private external-agent output staging:
machine-global config changed; refusing to reinterpret durable state`, despite
exit code 0 and complete Codex model/usage evidence. The run supplied a 201-byte
config while shared state was bound to the established 239-byte config. Copy
the established shared config unchanged for subsequent runs.

The launch code previously projected only Grok auth/config into its private
home, dropping the selected CAM account's native model cache even when CAM
used that cache for selection. It now projects that exact optional cache
read-only. This fixes the loss of runtime input; the captured timeout does not
identify the native provider's internal stall. Live mixed and Codex-only
success/acceptance still require an external run with valid shared config and
native runtime evidence. Missing usage and missing final reports remain
unknown/failed, respectively.

The R37 capture (`e2e-mixed-r37v0`) instead stopped before any assignment started:
`assignment 'readme-worker' has an invalid requested-plan mars-preclaim-v1 directive`.
The captured plan has the correct task digest and the direct-worker contract.
The release executable found in the C target directory reports
`source_revision=a3988f8a73e50e7749c223b3b67cd964648e7396`, `source_state=clean`;
its Cargo build record names `<repo-root>`,
whose contract enum supports only the paired variants. It lacks
`direct_existing_git_visible_regular_file_edit`. The reviewed C checkout is
`f57624faede65ace53ff2966ac3f515338f7bb8a` plus uncommitted changes and supports
that variant. This executable mismatch predicts the observed parser refusal;
the R37 capture does not record an executable hash, so its use of this on-disk
binary is an inference. It supplies no new evidence about Grok execution or usage. The wrapper's goal
lowering preflight detects this incompatibility without a provider launch.

The subsequent `e2e-mixed-r37r1` capture passed the current direct-worker
contract: `clear_verification_path=yes` and `disposition=claim`. It selected
`grok:grok-4.6:xhigh`, then recorded `external agent timed out after 1200
seconds` (1202436 ms). The entire worker transcript consists of two
`available_commands` events; there is no text, tool call, terminal event,
WorkerReport, validation result, or changed path. The first parent auditor
reported: `the complete child transcript contains only command-availability
events and no terminal WorkerReport for assignment 'readme-worker'` and
`No validation results were supplied for the assigned README.md scope`.
All parent review lenses rejected the missing execution evidence. No shared
config cleanup error appears in this capture. The older executable mismatch
and config reserialization therefore do not explain this later timeout.

The standalone diagnostic is [`scripts/diagnose-grok-launch.sh`](../scripts/diagnose-grok-launch.sh).
Its R38 capture initially failed even `--help` with
`No such file or directory`: `ProtectHome=tmpfs` hid its home-installed Grok
executable. The existing diagnostic's exact executable bind fixes that separate
harness defect. Later H (AF_NETLINK allowed) and I (no SystemCallFilter) still
stalled; J resolved `api.x.ai` and `grok.com` inside Grok's tool bwrap. Those
results do not justify changing MARS's systemd or outer bwrap policy. The
uncommitted R38 diagnostic fixes are retained for their demonstrated harness
issues; no additional diagnostics or speculative outer-policy changes are added.

R39's parent-host isolation on WSL with Grok 1.0.60 established the inference
failure independently of MARS. With `--sandbox strict`, the private native log
recorded five `shell.turn.inference_retry` failures:
`client error (Connect): dns error: failed to lookup address information: Try again`
for `https://cli-chat-proxy.grok.com/v1/responses`; stdout contained only
`available_commands` and the process hit the 90-second timeout. The otherwise
identical invocation without `--sandbox` answered in seconds with `rc=0` and
text/usage/end events. `/etc/resolv.conf` resolves to `/mnt/wsl/resolv.conf`,
with nameserver `10.255.255.254` (WSL DNS tunnelling). The latest production
capture, `e2e-mixed-r38b1`, recorded `timed_out=true`, 1202812 ms, and only two
`available_commands` events. Its missing implementation/report and the parent
review rejection follow from that failure; they provide no usage evidence.

The first R39 fix supplied a strict-derived resolver profile. It restored
inference in `e2e-mixed-r39t1`, but the worker still performed no tools. Its
held report said `status: pending`, `remaining_risk: Assignment not started.`,
with empty `commands_run` and `files_changed`. The resulting report records
`stacked review-lens gate did not accept: ProceduralFailure`. Preclaim had
already recorded `clear_verification_path=yes`, `disposition=claim`, so this
was not a plan viability gap. The parent then tested the exact assignment
prompt and schema without the inner profile: 12 tool calls at xhigh and 16
at default effort before its 300-second probe timeout. The same prompt with
`--sandbox strict` produced no tool calls or model output in 150 seconds.
Those probes supported disabling the inner profile. The subsequent
`e2e-mixed-r39u1` run confirms tools execute with `off`: its native stream has
10 `tool_call` events and the diff appends the requested line. This supersedes
the earlier claim that the inner profile was the only remaining cause.

Headless Workers and reviewers explicitly select `--sandbox off`.
ACP launches retain `--sandbox strict`: their MARS systemd profile does not
prove an outer bubblewrap wrapper, so disabling the inner profile is not
authorized for that path. The installed binary's embedded documentation lists
`off, workspace, devbox, read-only, strict` and says
`Sandbox disabled (profile: off)`; `--no-leader --sandbox off --help` parses
successfully. `--no-leader` keeps tools in the contained process rather than
attaching to a shared leader. The unused `mars-strict-resolver` profile and
its private-file generation are removed; regression tests assert headless
selects `off` and ACP selects `strict`, with no custom resolver profile.
Headless launches avoid the inner restriction on WSL's resolved resolver target.
The selected CAM credentials/config/cache, systemd `ProtectSystem=strict`, `ProtectHome=tmpfs`,
`PrivateUsers`, exact writable binds, inaccessible credential roots and
existing bwrap/network policy remain required. Astra and the bundled Grok
authority limits remain enforced. The command report's `stderr` records
`inner_sandbox=disabled_outer_containment_enforced` for headless launches and
`inner_sandbox=strict_outer_containment_enforced` for ACP; containment failure
refuses release. The R34 plan and wrapper's `mars repo base run_id OUT`
interface and byte-for-byte shared machine-global config remain unchanged.

A bounded, successful headless Worker stream returning `pending`/not-started
with no tool events or commands is `worker_no_progress`. MARS permits exactly
one `--resume <sessionId>` inside the same contained unit/private `GROK_HOME`,
with the prompt `Perform the assignment now using your tools, then return the
final report.` The continuation keeps the original total deadline, model,
effort, schema and restrictions. A second idle report, invalid session ID,
or changed resumed session fails closed; ordinary review and acceptance still
apply to progress. Native spend from both turns is retained for private budget
accounting; missing usage stays incomplete. The report's stream-usage evidence
continues to describe the final captured stream only.

Before destroying a failed/timed-out Grok unit's private home, the runner reads
at most the last 64 KiB of `logs/unified.jsonl` and retains up to eight inference
failure entries. Free-form fields are redacted into allowlisted event/error
labels. Observed DNS/connect failures are classified `network_unavailable`
environment failures, preventing model-quality attribution. A timeout alone,
missing logs, or other inference errors leave the cause unknown; usage and
completion still require their native evidence. Unit tests cover launch argv,
outer policy, bounded continuation and its failure path. The latest live results
and remaining Codex issue are recorded below.

`e2e-mixed-r39u1` failed after editing, with `exit_code=0`, `timed_out=false`,
and `runtime adapter output validation failed: Grok runtime returned a terminal
structuredOutputError`. The terminal error says the absolute worker `cwd`
`does not match` the published relative-path pattern. This was a code contract
conflict: the worker must copy the absolute journal `cwd` byte-for-byte, while
the launch schema incorrectly used the public report path constraint. Private
terminal WorkerReport schemas (native and Codex) now admit a nonempty exact
journal cwd; the parent still rejects a command/cwd pair absent from the held
journal. Public aggregate schemas retain their path restrictions.

The native log contains 10 `tool_call` events and a final `end` whose
`structuredOutput` is null, with `structuredOutputError` identifying that schema
mismatch. It also begins with premature text JSON containing `commands_run: []`
and `files_changed: []`. That text is progress, not a final report. The adapter
uses the last completed turn's `end.structuredOutput` as authoritative. If a
bounded same-session continuation contains two ends, only the last supplies the
report. An explicit native schema error still fails closed. When structured
output is absent without a native schema error, a direct worker may fall back
only to the last complete unwrapped JSON object after its final native tool
call/update, validated against the exact schema bytes held from launch argv.
Text preceding a later tool call, malformed tails, changed sessions, extra
continuations and post-terminal data cannot supply a report. The result goes
through the same descriptor-held staging/capture path used for Codex; ordinary
journal reconciliation, actual Git-path inspection and pre/post-audit candidate
content binding still apply. Wire reports cannot recreate that private custody.

The bound `journal-append` operation now accepts `--auto-timestamps` instead of
explicit start/end arguments. Use the exact provided prefix followed by
`--cwd <exact assigned worktree> --auto-timestamps -- <original argv>`; the wrapper
gets real UTC timestamps itself and records the end after command execution.
Codex and Grok workers must run `journal-append` commands one at a time, never
in parallel tool calls, including read-only validations. Wait for completion
before starting the next invocation. Accidental concurrent appends wait for the
exclusive journal lock for up to 30 seconds; a timeout fails closed without
executing the waiting command or replacing or repairing the journal. Each lock
covers the complete observation, command execution and durable append sequence.
Do not run `date`, invent timestamps, or execute the command separately. For
native edits, call the prefix with
`--cwd <exact assigned worktree> --auto-timestamps --observe-changes -- true`
before editing and immediately after editing. These times describe observations,
not an unobserved edit's execution time. With this default protocol both records
contain `["true"]`: report those observations and wrapped verification commands
in `WorkerReport.commands_run`, and describe the native edit in findings. Omit
the native `apply_patch`/`Edit` command itself from `commands_run`.
If the report needs native `apply_patch` argv, replace only the post-edit
observation's `-- true` with `-- apply_patch '<exact full native patch>'`, passing
the complete patch as one shell-quoted argument. Observation never executes argv;
do not apply the patch again. Only that payload-bearing record supports the exact
`["apply_patch", "<exact full native patch>"]` command in the report. A `true`
observation and observed content digests do not establish a native tool's argv.
Legacy explicit timestamp pairs remain
supported and cannot be combined with `--auto-timestamps`. Journal identity,
observed content continuity and terminal failure checks still apply.
`WorkerReport.commands_run` copies the inner command array and exact absolute
cwd from the journal. Avoid reporting wrapper argv; repeated automatic-timestamp
wrappers remain ambiguous and cannot be matched to a particular journal row.

The same run invoked `tail -n 1 README.md` with `--changed-path README.md`.
The wrapper printed `Hello from MARS` then correctly failed with
`declared --changed-path values do not match observed changed paths; mismatch
preserved in journal; stop`. The command did not change any bytes. The worker
subsequently claimed `status=succeeded` despite that failure. The plan and
shared journal instructions now explicitly say to omit that optional flag for
read-only validation, and to report a failed terminal outcome after an append
error. The missing valid WorkerReport, empty validation coverage and parent
review rejection follow from these failures; they are not DNS evidence.
The subsequent mixed result and Codex regression are recorded below.

The parent subsequently verified `e2e-mixed-r39x1` with `success=true`,
`accepted=true`, 14 Grok tool calls, three accepting Codex auditor lenses and
complete native usage. The Codex-only `e2e-codex-r39x1` encountered HTTP 429 in
all three auditor lenses; that is a transient provider failure. The follow-up
`e2e-codex-r39x1b` exposed a separate guidance regression. Its native Codex log
records a completed `fileChange` appending `Hello from MARS`. Its journal records
two `command:["true"]`, `phase:"native_edit"` observations, the second with
`changed_paths:["README.md"]` and a content digest. But the worker's incoming
report also listed `command:["apply_patch", "*** Begin Patch…"]` without a
matching journal entry. The supervisor correctly reported `commands_run entries
are not supported by execution journal`; the implementation lens agreed that
the diff was correct but `Required execution provenance is inadequate`.

Compared with `f57624fa`, the automatic-timestamp guidance newly directed the
worker to repeat the same `--observe-changes -- true` prefix after the edit,
while retaining the instruction `Preserve the full apply_patch record when
recording native tool argv`. This conflated observed bytes with command identity.
The shared worker guidance now distinguishes the two supported protocols above,
including what to omit from the report. The exact command/cwd journal check is
unchanged. Because that check rejected the child, the supervisor did not capture
a pre-auditor accepted candidate; the later `accepted report has no pre-auditor
supervisor candidate binding` diagnostic and review rejection follow from the
same provenance failure. They do not justify bypassing candidate binding.
Regression coverage exercises native edits with both observation protocols and
wrapped Grok-style edits using real journal snapshots, accepts exact report
commands, and rejects an unjournaled or altered native patch. The parent must
rerun both live paths after this guidance correction.

The subsequent `e2e-mixed-r39r1` run stopped before worker launch with
`live Grok catalog observation failed closed` caused by
`Grok runtime model catalog requires owner authentication`. Its preclaim
record says `clear_verification_path=yes`, `disposition=claim`; no worker
transcript, native inference tail, or final report exists. The refusal came
from MARS's pre-existing catalog-header check in `f57624fa`, not a new R38b2 or
R39r1 authentication check. Comparing those patches shows cache projection,
resolver-profile and failure-evidence changes, but no change to that check.

At 21:44 JST the parent ran the same CAM work2 account without the inner
sandbox and received `rc=0` with text/usage/end. At 21:45 it also confirmed
`grok --no-auto-update models` returned exit 0 and the full list including
`grok-4.6` after printing `You are not authenticated.` Its native log recorded
`auth: silent refresh Renewed` and `has_cached_token=true`. An expired token
on disk does not establish a failed refresh or an invalid session. The stopped
worker's renewal prerequisite and negative-banner regression were based on
that unsupported inference and have been removed. No owner login is needed
for the account established valid by this evidence.

The subsequent `e2e-mixed-r39s1` stopped with
`Grok runtime model catalog native authentication evidence is unobserved`.
Its real preclaim record again says `clear_verification_path=yes`,
`disposition=claim`, and it has no worker transcript. The added native-auth
boolean requirement was another false catalog gate: `models` does not establish
session authentication. The partial R39s2 workaround added a separate ACP
initialization solely to obtain that boolean. Both that probe and all native-auth
boolean parsing, plumbing and catalog refusals have been removed.

The parent's 22:20 JST directive establishes that the same work2 home always
prints `You are not authenticated.` followed by the full model list, exit 0,
while direct inference succeeds with a reply and `rc=0`. No catalog banner or
auth flag is a valid authentication signal. Catalog observation now establishes
only availability: bounded complete parseable model output, successful exit,
verified empty process ownership and verified confinement. The requested model
must still be available to selection. Display preamble is ignored; the model
list grammar, completeness and duplicate/default checks remain enforced.
Catalog revision evidence explicitly records `auth=not_asserted_by_catalog`;
model access remains unasserted. No extra auth process is launched.

Authentication is established by worker inference. Bounded worker error events
(including ACP JSON-RPC errors) or the redacted private native inference tail
reporting 401/403/unauthenticated fail closed as `provider_auth_required`.
Successful response text mentioning those strings does not establish an auth
failure. DNS/connect failures remain `network_unavailable`; timeout alone and
missing evidence remain unknown. These environment failures cannot produce
acceptance or model-quality evidence. Selected CAM binding, credential
isolation and all MARS gates remain in force. The subsequent
`e2e-mixed-r40s1` and `e2e-codex-r40s1` reports both recorded `success=true`
and `accepted=true` on `91f416b7`, including the script relocation and
stricter routing comparison documented here.

### Development Codex network opt-in

For an isolated development trial that needs the Codex named permission
profile's network capability, add `--development-codex-network` to `mars run`.
It applies to that invocation's Codex assignments, nested Workers, parent
continuation turns, review lenses, and generated follow-up runs. It defaults
to off and must be supplied again when using `mars run` to resume; query commands
do not enable it.

This changes only `permissions.mars_external_codex.network.enabled`. The filesystem grants,
private HOME/TMP, shell environment allowlist, approvals, native-agent
controls, runtime/model binding, and review/test requirements retain their
existing behavior. Permission evidence records the selected network value
and the argv digest. Network capability grants no authority for unrelated
service writes or publication. This development option does not establish
functional success or release qualification.
