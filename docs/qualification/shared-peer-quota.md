# Shared account allowance admission

Run `mars --help` with the selected binary and continue only if its `Commands`
section lists `run` and `resume` as top-level commands.

Opt in with `mars run PLAN --shared-account-trust FILE` alongside
the normal run options. The same flag works with `--from-goal FILE` and
explicit `--literal-goal TEXT`. Bare instruction rewriting treats this flag as
literal goal text; use the explicit run command to install trust.
The binding is installed before budget-ledger creation and held through the
entire supervised cascade, including `mars run --run-id` continuation.
The separate `mars resume` command only updates checkpoint state; supply
the flag again when executing the continued run. Omission keeps existing local
admission. Neither a plan nor an environment variable can install this trust.

The file is versioned JSON, at most 64 KiB, owned by the current Unix user with
mode `0600`, regular and single-linked. Symlinks in the file or any ancestor are
refused. Unsupported platforms fail closed. Unknown/duplicate fields, duplicate
runtime routes, unrecognized runtimes, zero identities/units and more than 32
routes are refused. Files are loaded from operator paths, not repository-relative
plan paths. No config bytes, keys, credentials or account tokens are copied into
run evidence by this loader.

## Existing local coordinator

```json
{
  "schema_version": 1,
  "authority": { "authority_id": 7, "generation": 3 },
  "host_id": 11,
  "timeout_millis": 1000,
  "transport": {
    "kind": "coordinator_local",
    "directory": "/srv/mars-private/quota-authority"
  },
  "routes": [
    { "runtime": "codex", "account_id": 23, "dispatch_units": 5 },
    { "runtime": "claude-code", "account_id": 23, "dispatch_units": 6 }
  ]
}
```

Use one already provisioned authority on a local filesystem. Its directory must
be current-owner mode `0700`; its existing `peer-quota-authority.json` must be
current-owner mode `0600`. The loader verifies the existing authority identity
and generation without creating a directory, lock, ledger, reservation or
entitlement. Full ledger/account validation occurs under the authority lock at
dispatch. Do not copy a store between hosts or place it on a network filesystem.

`account_id` and `host_id` are exact nonzero numeric references allocated by that
authority. Every runtime/host sharing one entitlement must use its same account
reference and authority. `dispatch_units` reserves an operator-authorized bound
for an entire dispatch in the coordinator's allowance unit and window. It is
neither a token estimate nor a quota ceiling. This file cannot provision or
refresh capacity. Unlisted runtimes retain local admission; list every runtime
that consumes the shared entitlement. Runtime names are exactly `codex`,
`claude-code`, `cursor`, `gemini-cli`, `grok`, `deepseek`, `vibe` or `fake`.

## Paired SSH authority

Replace only `transport` in the example above with:

```json
{
  "kind": "ssh",
  "registry": "/srv/mars-private/peers/registry.json",
  "owner_id": "operator-owner",
  "peer_id": "quota-authority-peer",
  "expected_generation": 4,
  "host_key": "ssh-ed25519 REPLACE_WITH_REVIEWED_PUBLIC_KEY",
  "host": "authority.example.invalid",
  "user": "quota-host-11",
  "port": 22,
  "remote_root": "/srv/mars-private/quota-authority",
  "helper_path": "/usr/local/libexec/mars-quota-host-11",
  "identity_file": "/srv/mars-private/ssh/quota-host-11",
  "ssh_binary": "/usr/bin/ssh"
}
```

All local transport paths must be absolute. The existing current-owner `0600`
registry must already pair the exact authority endpoint, public key and reviewed
peer generation. The registry peer ID identifies the server; the top-level
numeric host ID identifies this requesting host. The paired SSH API verifies
endpoint/key/generation and creates its private known-hosts snapshot; there is
no ambient SSH config, discovery or trust-on-first-use fallback. `identity_file`
references an existing operator-managed identity; never put private keys or
tokens in JSON. Loading performs local checks, without connecting to SSH or
calling a provider. Dispatch performs bounded authenticated RPC and revalidates
the registry before and after each request.

The helper must be an operator-installed forced-command wrapper for
`peer-quota-authority`; its fixed numeric host and account references must match
the caller's trust file. The authority ID/generation is pinned independently of
the peer generation. A mismatch, stale snapshot, missing account, exhausted
allowance, revoked pairing, transport failure or unsupported storage refuses
dispatch rather than creating a local allowance. `timeout_millis` must be
1..5000; transport capture limits are fixed by the loader.

Reservations are claimed once before execution. Never-claimed cancellations may
release their hold. Claimed, timed-out or uncertain work retains its durable hold
until a trusted authority observer reconciles actual allowance usage. Local token
counters and process success cannot settle allowance usage. Provisioning and
observer reconciliation remain separate administrative operations.
