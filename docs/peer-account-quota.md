# Shared-account coordinator admission

Run `mars --help` with the selected binary and continue only if its `Commands`
section lists `run` as a top-level command.

Use `mars run PLAN --shared-account-trust FILE` with an explicit
owner-controlled trust file. See [the operator configuration schema](qualification/shared-peer-quota.md)
for the local and registry-pinned SSH configuration. Each run captures its routes
in the run-budget ledger, including across scheduler threads.
Omitted runtime routes retain existing local admission. Explicitly placed
model-bearing work requires a route for its selected runtime. Every runtime
and host drawing the same subscription must use the same numeric account ID and
the same authority. The configuration is operator input, not plan/worker input.
Keep it and the authority directory outside every child-writable workspace.

The authority directory must already exist with mode 0700, owned by the authority
user, on a local filesystem with working kernel locks, atomic replacement and
fsync. Linux checks the opened directory filesystem type and refuses network,
FUSE and unknown filesystems; supported types are ext, XFS, Btrfs, tmpfs, overlay
and ZFS. Dispatch never initializes, resets, restores a backup, or substitutes a
missing/corrupt ledger. `PeerQuotaStore::provision` is the explicit administrative
bootstrap API: supply a `SharedQuotaLedger` containing reconciled account-wide
usage, ceilings and freshness limits. Provision it once on the authority host.
Never provision a separate ledger on each execution/requesting host, copy live
state to peers, or use a network filesystem for authority storage. Local storage
currently requires Unix; Windows refuses until safe-state private ACL support is
implemented. Windows can retain existing unconfigured behavior.

`dispatch_units` is an operator-authorized conservative allowance bound for one
complete dispatch. It is not a token count or a price. All limiting entitlement
windows must be represented by an appropriately conservative shared allowance;
this implementation does not infer provider limits. External usage must be
covered by the trusted account-wide observation. Freshness bounds remain in the
authority ledger, never in a peer's request. Ensure the bound covers the admitted
work: no offline ledger can prevent an unknown provider-side overrun.

For independent requesting hosts, use the `ssh` transport, not local copies. The
transport fields are `ssh_binary`, `registry`, `owner_id`, `peer_id`,
`host`, `port`, `user`, `identity_file`, `helper_path`, `expected_generation`,
`host_key` (OpenSSH public key), and `remote_root`. The CLI constructs bounded RPC
limits. All paths are explicit. `helper_path` is a fixed absolute remote wrapper
path. Registry pairing must already pin that host/endpoint/key generation. The
client rechecks pairing before and after RPC, disables ambient SSH config,
prompts, agent forwarding, proxies and TTYs, and applies a total RPC deadline of
at most five seconds. No authority is discovered or created on a failed RPC.

Install the auto-discovered `peer-quota-authority` binary and an owner-controlled
SSH forced-command wrapper on the single authority. Bind each authenticated SSH
principal to its configured numeric host and account references. For example,
the fixed wrapper for host 11/account 1 invokes:

```sh
exec /opt/mars/bin/peer-quota-authority /var/lib/mars/shared-account 7 1 11 1
```

Arguments are directory, authority ID, authority generation, authenticated host
ID, and authorized account ID. They come from the trusted wrapper, never SSH
request JSON or `SSH_ORIGINAL_COMMAND`. The helper handles one length-prefixed
closed-schema frame and exits. It has a bounded input/reply deadline and a bounded
two-second lock acquisition. It exposes reserve, claim, unclaimed cancellation
and settlement. The settlement operation takes the original reservation under
the same host and account binding and accepts no caller-supplied usage amount.
No daemon or additional network listener is needed.
SSH authentication remains host-local; the ledger stores numeric references,
allowance units and timestamps only.

Admission reserves under one stable kernel lock and publishes an fsynced atomic
snapshot before returning. Placed and direct SSH with a configured shared-account
route reserve and claim allowance immediately before a fresh launch, after staging
and preflight.
The authority binds the claim to an authenticated SSH attempt digest that
includes the coordinator's durable nonce. Existing intents keep their original
claim key when they are replayed.
Authenticated recovery of a submitted or launched attempt reuses its original
custody without reserving fresh shared allowance. A claim is one-shot across
process restart.
Lost replies, interrupted dispatch, stale observations, revoked pairing and
unreachable authority fail closed. A reservation is not an expiring lease: its
timeout cannot create capacity while work might still run. Changing the runtime
after reserving cannot bypass the original account guard.

Dropped, never-claimed reservations attempt an idempotent zero-use cancellation.
Once claim I/O is attempted, automated cancellation is disabled even if its reply
is lost or cancellation prevents submission after the claim. In that window the
authority retains the hold because it lacks trusted proof of whether submission
occurred. Claimed work retains its hold until a trusted local
account observer records final allowance consumption using
`PeerQuotaStore::record_observed_usage` or settles directly with
`PeerQuotaStore::settle_observed`. The coordinator's settlement request applies
the recorded observation and replays an existing receipt without charging twice.
Until a trusted observer is wired to the provider, the SSH candidate route has no
final allowance observation. An authority-side observer can resolve the exact
reservation with `PeerQuotaStore::claimed_attempt` before recording externally
verified usage. Settlement records overruns in full and takes
allowance units rather than token counters or elapsed time.
`reconcile_account` refreshes trusted observations while preserving
holds and using the larger of accounted/observed usage and the smaller ceiling;
it cannot replenish an unreset window. This may overcount ambiguous external
usage, deliberately favoring safety over availability.

A new allowance window requires an explicit administrative migration after
reconciling outstanding work. State/history size is bounded; reaching that bound
also refuses admission. There is no automatic backup rollback or split-brain
failover. Restoring older state or provisioning two authorities with the same
identity violates the deployment trust boundary and requires reconciliation and
an explicitly updated generation. Ordinary account observations never authorize
such a migration.

Embedders may call `bind_shared_account_routes` before entering
supervise/autopilot, or construct
`CoordinatorAccountAdmission` using `PeerQuotaClient` directly. Scoped bindings
last for that invocation; plans and environment variables cannot install a binding.

Providerless validation (run after concurrent implementation completes):

```sh
cargo test --lib peer_quota
cargo test --lib account_quota
cargo test --lib account_admission
cargo test --test peer_quota_authority
```
