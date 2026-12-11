# Windows and WSL2 qualification

This procedure covers [Windows route readiness][route] and the
[stateless WSL storage budget][storage]. Follow the
[operator quickstart](../OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
for installation, account setup, and launcher arguments.

Writable supervision with external repository state requires an explicitly
selected Linux worktree root. The coordinator can import a validated candidate
into the canonical repository. Live writable execution, payload recovery and
the storage budget still require qualification on the intended DrvFs mount.

## Readiness checks

Use matching Windows and Linux builds and an explicitly selected, already
running WSL2 distribution with an ordinary default user. From a headless
Windows command session, substitute paths to the matching binaries and a
dedicated fixture repository.

~~~powershell
$distro = 'ExampleLinux'
$fixture = 'I:\fixtures\mars-qualification'
$windowsMars = 'I:\tools\mars.exe'
$guestMars = '/usr/local/bin/mars'
$env:MARS_WSL_DISTRO = $distro

& $windowsMars doctor --repo $fixture --json
$route = @('--distro', $distro, '--repo', $fixture, '--windows-mars', $windowsMars, '--wsl-mars', $guestMars)
python -B scripts/mars-wsl-run.py @route --plan -- doctor --repo . --json
python -B scripts/mars-wsl-run.py @route --execute -- doctor --repo . --json
~~~

- In the native doctor JSON, inspect `storage.observations.wsl_route`.
  The route reports WSL2 selection, systemd, cgroup v2 delegation, trusted
  executables, the private runtime directory, and build parity. Parity
  requires matching package versions and known, clean source revisions.
  Confirm the launcher's actual binary pair as well. Doctor discovers the
  guest executable independently of the wrapper's explicit overrides.
- The authentication row reports Codex home and file metadata for the guest
  exec environment. A private regular login marker on guest Linux storage
  is evidence of placement only. CAM, keyring, delegated user-service
  environment and provider validity require separate verification. Use the
  provider's supported guest login workflow and retain its state in WSL.
- The native DrvFs row inspects exposed guest mounts. Guest `mars doctor`
  checks the actual checkout, Git common directory and index paths. Review
  both outputs before running a writable fixture. A plain `wsl.exe --exec`
  observation can run under `/init.scope`. For containment evidence, run
  the guest check inside an already working delegated systemd user scope.

~~~bash
systemd-run --user --scope --quiet -p Delegate=yes -- \
  /usr/local/bin/mars doctor --repo /mnt/i/fixtures/mars-qualification --json
~~~

## Placement and retention

Start with Option A. Keep canonical repositories, bulk temporary files and
retained artifacts on Windows NVMe, accessed in WSL through `/mnt/<drive>`.
Use a separate owner-owned `0700` Linux directory for writable managed worktrees.
Qualify DrvFs with writable `metadata,umask=077`, with
no `fmask`/`dmask` override, and verify the actual UID, modes and Git paths
in the selected guest. The quickstart documents the
[configuration for a prepared guest](../OPERATOR_QUICKSTART.md#stateless-wsl2-storage-policy--5-gib).

Keep machine-global `state_root` and `repository_state_root` in separate
owner-private directories on persistent Linux storage, preferably outside the
distro root. Verify the expected mount after restart. Use `/run/user/<uid>`
for transient IPC and staging. When using the launcher, `--state-dir` before
the separator selects the exact configured `repository_state_root`. For
`supervise run` pass the established `--machine-global-config` and
`--machine-global-runtime-root-id` after the separator. Select the worktree
directory in the config or pass `--worktree-root` after the separator. Use a
separate persistent Linux mount for checkouts that must survive a guest restart.
Validate the established binding before use. Preserve active runs, unresolved claims, effect journals
and migration records across restarts. Retain resolved evidence for at least
30 days after resolution under the
[existing retention procedure](../OPERATOR_QUICKSTART.md#stateless-wsl2-storage-policy--5-gib).

Use the guest root `statvfs` result as the guest usage measure. It must stay
strictly below 5,368,709,120 bytes. Record the host distro root VHDX file
length and allocated bytes separately, alongside guest usage, before and
after a representative run. Doctor's bounded temp inventory samples `/tmp`,
`/var/tmp`, `~/agent-work`, and both `mars-*` and legacy `maco-*` under the
guest home and its cache. A partial scan gives a lower bound on logical file
bytes. For an identified legacy checkout elsewhere, use its own Linux doctor
report to assess repository-local residue. Audit ownership, pending work,
unpushed refs and stashes before considering any reclaim.

## Evidence and remaining qualification

Historical measurements from the December 2, 2026 issue report used DrvFs
without `metadata`. Creating, statting and deleting 2,000 files took 5.25 s
on `/mnt/i` and 0.06 s on guest ext4. Warm `git status` took about 1.95 s on
`/mnt/d`. The report did not time `git status` on `/mnt/i` or publish numeric
ext4 Git timing. The December 5 report at `d1217056` measured 96,223,432,704
guest root bytes used. These are dated observations of an existing distro.
[Storage issue evidence][storage]

On December 11, 2026, a read-only audit measured 123,273,535,488 bytes used
on the guest root and a 181,764,358,144-byte root VHDX file. The Windows API
reported 181,432,418,304 allocated bytes. The selected guest had a running
systemd user manager and cgroup v2. Its Windows NVMe mount used DrvFs over
9p without `metadata,umask=077`. The legacy checkout had no stash ref and
no reported tracked changes. Local branches contained 1,251 commits absent
from locally cached remote refs. No network comparison was performed.
Preserve the existing guest and checkout pending a separate ownership audit.

In the same guest, a bounded fixture ran three warm samples in alternating
filesystem order. Median create/stat/delete time for 32 files was 0.675 s on
Windows NVMe over 9p and 0.00103 s on the guest root ext4. Median `git status`
for the equivalent 256-file repositories was 0.585 s on 9p and 0.00456 s on
ext4. These timings include the ambient load and mount settings. Neither
the Cargo comparison nor a supervised run was measured.

Keep Option A as the baseline. Evaluate Option A′ for `CARGO_TARGET_DIR`
after measuring the current route. Use the
[bounded benchmark](../OPERATOR_QUICKSTART.md#reproducible-option-a--a-measurement)
for small-file timings and a separately authorized, single-job Cargo check
and build for the same benign inputs on each filesystem. Compare cold and
warm `git --no-optional-locks status --short` on equivalent isolated
checkouts, keep the toolchain and inputs pinned, and record the target mount
and raw measurements. An Option A′ scratch VHD remains separate from the
guest root VHDX and carries only disposable Cargo output.

For end-to-end acceptance, run the [launcher qualification sequence](../OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
on a benign fixture with the intended account and machine-global config.
Record the Windows launcher and Linux build identities, translated checkout
and worktree paths, verified state/run-root mounts, delegated process
containment, run and collection receipts, and evidence of zero visible
console windows. Require writable external-state admission and a completed,
reviewed fixture on the intended DrvFs layout. If an existing gate refuses
the run, retain the exact refusal. Current source diagnostics and the
historical small-file figures leave live Windows-to-WSL execution, current
Cargo timings, and a qualified under-budget root VHDX open.

[route]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1116
[storage]: https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/1144
