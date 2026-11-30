# Direct helper observation failures

`external child process containment was not verified empty` together with
`spawned helper is missing a typed containment/quiescence receipt` is an
operational evidence refusal. It does not establish a model failure, a model
response, a live remaining process, or successful cleanup. Keep the attempt
unsuccessful and nonpublishable. Never repair an old inventory or infer its
missing fields from diagnostic text, exit status, a PID, or a process group.

The ordinary local runner returns its held `ExternalAgentRun` directly through
`external_agent::executor::LocalExecutor`; it does not serialize and restore it.
The fixed version probe in `external_agent/part2.rs` captures a
`HelperProcessReceipt` from its own `Result<ProcessOutput, ProcessRunError>`.
`helper_receipts.rs` accepts the runner's typed output, wait/cancellation
evidence, and typed pre-release rollback evidence. Other setup errors retain
unknown helper evidence. Even text saying startup rollback completed is not a
typed receipt. A failed sandbox attachment must not become verified side-effect
confinement merely because its unit was subsequently emptied.

During returned-parent import, `target_containment::persist` first retains the
bound command summary and target receipt, then `helper_inventory::persist_target`
retains the separate version-probe and target observations. It refuses an
incomplete inventory. Typed but unverified evidence remains unverified. These
private artifacts are diagnostics; restoring them never restores launch or
cleanup authority.

For an exact historical failure, inspect the authenticated attempt's
`logs/<task>[.attempt-N].summary.json` (or nested `command.json`), its sibling
`*.helper-inventory.json` and `*.target-containment.json`. Check the summary's
`error`, `environment_failures`, and `fixed_version_probe_evidence` before
attributing a cause. The inventory identifies which direct helper lacks which
observation. The two final refusal messages alone cannot distinguish a pre-spawn
host refusal, an attachment failure, a lost observation, and a target failure.

Before a fresh provider run, use the child-only regression
`supervise::helper_inventory::tests::kernel_observed_helper_receipt_survives_authenticated_inventory`
with `--nocapture`, following [the test host procedure](../TESTING.md). It runs
only a fixed shell child under Required user-systemd containment and the
ExternalCodex profile, captures actual runner evidence for exits 0 and 7, and
checks the authenticated retained inventory. No provider executable or model is
called. A `SKIP` is an unavailable capability, not a successful qualification.
This check does not certify a later target's distinct mounts or ownership;
every real launch still has to return its own typed evidence.

The companion regression
`supervise::helper_inventory::tests::kernel_observed_helper_cancellation_and_start_gate_rollback`
enters the runner's real contained start gate, then cancels or refuses target
release. It checks the returned typed cleanup evidence and authenticated helper
inventory. It also requires containment and may report `SKIP`. Neither this
test nor the exit-status check exercises a failed containment attachment;
successful rollback after an attached gate does not qualify that separate path.

The supported route is an ordinary Linux host session with the existing
systemd user manager, cgroup v2 kill/verification controls, trusted root-owned
fixed containment helpers, and readable kernel process identity. Enter its
delegated scope as described in [the operator host setup](../OPERATOR_QUICKSTART.md#host).
An isolated scope does not supply missing namespace visibility or host trust.
A nested sandbox where host root appears as UID 65534 cannot qualify the strict
host helpers; rerun from the supported host session rather than changing UID
trust, privilege policy, or containment. Retain the original setup error and stop
before provider release when this capability is unavailable. Any fresh real
rerun belongs to the parent/operator and needs a fresh run ID and evidence.
