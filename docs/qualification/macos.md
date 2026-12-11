# macOS host qualification

Native macOS supports building MARS and running read-only host diagnostics.
Required containment refuses before spawning the target. Isolated Git commands
and Git/`gh` publication contexts also refuse. The publication contexts check
admission before provisioning their private runtimes or loading credentials.

## Check a Mac

With the repository Rust toolchain and a Git checkout, run from the repository root.

```sh
cargo build --locked --bin mars
target/debug/mars doctor --repo "$PWD" --json
```

The command reports the architecture, trusted Git and `gh` file observations,
and the containment result in `storage.observations.macos_route`. The expected
exit status is nonzero with `MacOsHasNoReviewedProfile`. Git and `gh` candidates
come from `/opt/homebrew/bin`, `/usr/local/bin`, `/usr/bin`, and `/bin` and must
pass the root ownership and file-mode policy. A user-owned Homebrew installation
can therefore produce a tool failure even when the CLI is installed. The file
checks invoke neither tool. They provide no evidence of protocol compatibility,
login, or launch readiness.

## Run supervised work from a Mac

Use a Linux VM or sign in to an already qualified Linux host and run the
whole workflow there. Install the matching MARS version and the supported
runtime on Linux. Keep the checkout and runtime state on the Linux filesystem,
with provider authentication configured in that Linux environment. Run the
diagnostic and the supervised command in the delegated systemd user scope.

```sh
systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$PWD" -- \
  mars doctor --repo "$PWD"
```

Qualify the exact Linux host, runtime, and account before relying on a
supervised run. Run `--ssh-trust` only from a qualified Linux coordinator.
The remote Linux executor requires its own qualification and cannot perform
acceptance or publication. See [Supervised SSH qualification](supervised-ssh.md).

## Evidence required for native support

- The `macos-latest` CI leg compiles all targets and test executables. It then
  runs the native doctor and CLI report tests, the pre-spawn refusal tests for
  writable commands and Git/publication, and selected state-file tests. The
  workflow must pass on the submitted revision for these results to count.
- A reviewed Darwin backend must limit filesystem and other side effects to
  the authorized scope and prove the full descendant tree is gone after
  completion, cancellation, timeout, or supervisor loss. Process-group cleanup
  alone provides neither guarantee. A sandbox profile alone provides no
  descendant-lifetime proof.
- The isolated writer and Git paths need reviewed equivalents for Linux's
  descriptor-relative, mount-confined lookup and pinned file identity checks.
  Existing portable no-follow operations cover individual state-file paths.
  Native qualification also needs evidence for mount boundaries, atomic
  identity-checked updates, and isolated Git and `gh` process execution.
- On a physical Mac, record the OS, architecture, MARS revision, exact runtime
  and account, containment evidence, reviewed worktree integrity, and a normal
  task that passes the review and merge gates. This qualification remains open.

GitHub describes the environment and architecture behind `macos-latest` in
its [hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#supported-runners-and-hardware-resources).
