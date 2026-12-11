# Managed runtime confinement, usage and identity (#693)

This document describes implemented, source-pinned lanes, not production
qualification. Offline fixtures, source inspection and successful compilation
cannot establish selected-account provider acceptance or Linux containment on
the executing host. Real-provider acceptance remains pending for all three
lanes below.

## Shared admission and evidence boundaries

The static `RuntimeCapabilities::CURSOR`, `CLAUDE_CODE` and `GEMINI_CLI` rows
remain `side_effect_confinement: Unverified` and `usage_reporting: None`.
Telemetry parsers do not change these rows. The portable adapter renderer and
its `capabilities_for_launch` method do not independently admit these managed
lanes. Invocation-specific selection, account authority and containment are
checked by the existing external-agent and supervisor routes.

Managed writable launches require an explicitly selected non-delegating terminal
Worker in a disposable managed child worktree, held path claims, the existing
typed process grant and a live confinement proof matching the current command.
Selection binds executable, adapter configuration, model, effort, cwd, output
schema and assignment. The proof also binds the finalized command and authority;
changing paths, process intent or other launch inputs cannot reuse it. Neither
selection nor the worktree alone is OS containment. Parent merge/publication,
independent review and acceptance remain separate gates.

The 2026-11-02 owner decision in #829 applies after #693 comment 2. An exact
effort bound to the rendered launch is sufficient for requested-basis identity.
Check served model wherever the protocol exposes it and retain unknown served
observations as null. Gemini must render a thinking setting before an effort
request can be bound to its launch.

Cursor's common capability boundary now checks the selection snapshot even when
the caller does not supply an expected assignment ID. It also reuses
`render_managed_cursor_argv` and checks executable/config agreement. This
refuses stale selections and invalid overrides already present at selection
time, before granting the invocation-specific confinement descriptor. Source
digests, account acquisition and actual OS containment still require their
existing downstream checks.

`UsageReporting` describes a protocol available to an admitted invocation; it
is not a completeness, identity, billing, account-access or host-qualification
receipt. Claude's exact managed contract already declares `PerTurn`. Cursor's
managed row and Gemini's selected writable descriptor retain `None`: their
parent-held observations are consumed through their existing private routes,
and do not justify a new general usage claim. Missing values remain unknown;
known floors and explicitly observed zeros remain distinguishable.

## Cursor: pinned managed ACP lane

- Pin: CLI `2026.04.08-a41fba1`, with the entry and four chunk SHA256 values in
  [`managed_bridge.rs`](../../src/runtime_adapter/cursor/managed_bridge.rs).
  `CursorManagedInstall::bind` resolves the selected `cursor-agent` launcher,
  checks its supported package layout and binds the package's Node executable.
- Launch: the existing parent-controlled bootstrap imports only source-bound
  bytes and admits exactly `acp`. The parent selects model and effort through
  ACP session configuration; neither is a vendor argv flag in this lane.
  Operator argv, environment passthrough, cwd flag, capture and stdin changes
  are refused. The package root must match the one bound before launch.
- Authority: the production parent starts in `SharedServicesAuthority::Refuse`,
  and the bridge can only construct the network-disabled, deny-auth shared
  services used by providerless qualification. The live route needs a reviewed
  account-bound shared-services constructor with separate provider authority
  and peer/release verification. A writable completion must show an assigned
  write and a parent-owned offline check. Rejected requests latch refusal.
- Usage: the parent observes lower RPC `TurnEndedUpdate` before ACP projection.
  Input, output, cache-read and cache-write counters are optional. Complete
  counter capture requires all four for every admitted, exhausted attempt,
  without conflicts or overflow. Repeated terminal snapshots do not add spend.
  Lossless bridge integer encoding is supported; unsafe JSON numbers and
  malformed/missing buckets cannot establish completeness. Supervisor usage
  retains observed floors independently of identity.
- Identity: served model, served effort and monetary cost are unknown for this
  pin. Client-selected values and generated text are not provider identity.
  Publication uses matching launch-bound requested model/effort under the
  existing requested-basis policy, retaining null served observations. This is
  not a provider assertion or proof of complete provider billing.

Refused combinations include print-mode substitution, resume/operator launch
overrides, GUI editor launchers, unpinned package sources, replaced/moved
workspace roots, native delegation, unadmitted resource/command paths and
incomplete capture. A `cursor`/`cursor.cmd` executable that opens the editor is
not evidence of a usable `cursor-agent` runtime. Model/effort availability must
come from the selected account/session; there is no universal model allowlist
inferred from the CLI name.

See [Cursor served identity](cursor-served-identity.md) and the pinned bridge
sources. Current public website redirects do not replace this local contract.

## Claude Code: pinned fresh managed stream lane

- Pin: native **2.1.137** at
  `/nix/store/325qy6bkl1lrwrhz6s1mzzqpdswzvz7g-claude-code-2.1.137/bin/.claude-wrapped`,
  SHA256 `404ef447ddea09867ba29f6c5aecccafd3951b6fd6021f118a49295bbae90238`.
  A newer installed Windows executable does not satisfy this pin.
- Selection: exactly `claude-sonnet-4-6` with explicit effort `low`, `medium`,
  `high`, `xhigh` or `max`, absolute cwd, stdout capture and prompt on stdin.
  The immutable fresh argv includes `-p --output-format stream-json --verbose
  --include-partial-messages`, empty setting sources, strict MCP configuration,
  disabled slash commands and only `Read,Glob,Grep,Edit,Write` tools.
- Authentication: bare API-key and managed OAuth are distinct contracts.
  The selected-account managed OAuth route removes `--bare` at its pinned
  transition, uses private settings/credentials, and relays the child's private
  loopback connection through a parent-owned Unix socket. Parent binding covers
  account, reservation, launch digest, nonce, deadline and registered helper
  PID/start identity/cgroup. A bare key does not substitute for that OAuth lane.
- Usage: raw message starts/deltas/stops, assistant fragments and final result
  are reconciled by the collector, then checked against a parent-held whole-call
  broker witness. Cumulative snapshots are not summed as separate calls.
  Input/cache creation/cache read/output buckets remain separate until checked
  aggregation. Missing counters, malformed order, duplicate/conflicting fields,
  truncation, interrupted traffic or a missing witness cannot become complete
  usage. Known floors can survive a refused result.
- Identity: API response `message.model` is reconciled with assistant/result
  model evidence and captured broker responses. It must match the requested
  primary model. Init/configuration model and request effort are not served
  observations. Served effort remains unknown; existing publication policy
  records the exact bound requested effort and refuses a reported contradiction.

Resume, fallback model switches, primary/auxiliary model confusion, delegated
subagent attribution, MCP/delegation tools, shell/native command execution,
operator argv/environment drift, widened workspace authority and missing
whole-call custody are refused for this lane. The broker's narrowly classified
auxiliary traffic is included in whole-call accounting; it cannot impersonate
the primary response model. A collector can retain complete usage even when
identity/publication refuses; accounting and publication are separate decisions.

See [Claude served identity](claude-served-identity.md). The
[official headless documentation](https://code.claude.com/docs/en/headless)
documents print mode and stream-json with partial messages; it does not qualify
this pinned executable, OAuth transition or broker witness. CLI cost fields do
not establish the actual provider bill.

## Gemini: pinned private bootstrap and wire lane

- Pin: CLI **0.41.2** and Node **22.22.2**, with executable paths/Node digest in
  `GeminiBootstrapDescriptor` and the imported closure/digests in
  [`gemini_managed_bootstrap.mjs`](../../src/runtime_adapter/gemini_managed_bootstrap.mjs).
  Ambient PATH, a different CLI version, arbitrary operator arguments and a
  replaced closure are refused. Node launches the managed bootstrap directly;
  it does not execute a generic telemetry command as the managed route.
- Authority: selected personal OAuth account, finite live token reservation,
  authenticated private socket, PID/start/cgroup identity, nonce, ordered ACKs,
  source closure and native-tool journal. Read-only roles admit the existing
  non-delegating researcher/auditor/gate-classifier/consultant process intents;
  writable authority is limited to the admitted terminal Worker. Native read
  tools are constrained; managed writes additionally admit native Write/Edit.
  Shell, delegation, MCP, extensions, hooks and arbitrary external I/O refuse.
- Usage: the private wire observer captures response `usageMetadata` before CLI
  telemetry. Every generation attempt must finish at clean EOF with a final
  snapshot explicitly containing prompt, candidates, total, cached, thoughts
  and tool-use-prompt counters. Partial snapshots cannot be combined into a
  fabricated complete final snapshot. Distinct attempts use checked sums;
  cached input is already included in prompt. Startup/auth requests must also
  terminate and cannot inject generation counters. Evidence binds the complete
  parent-held command, including role/attempt/process grant/paths/delegation
  posture, and cannot be restored from worker logs or serialized reports.
- Identity: raw response `modelVersion` is observed without request-model
  fallback. Model observations can survive missing counters, but do not make
  usage complete. Completion requires the exact selected model to match the
  response model. No fixed model list is inferred from version; catalog and
  account admission remain required. Served effort is unknown. Explicit effort
  selection is unsupported because this model-only bootstrap does not render
  a thinking configuration. Preflight refuses explicit effort and missing or
  malformed model IDs before acquiring account launch authority. The supervisor
  uses the selected effort for routing and binds the Gemini Worker command to
  the selected model alone. Mismatched, multiple or fallback models fail
  completion identity checks.

The [official headless reference](https://geminicli.com/docs/cli/headless/)
distinguishes terminal `json` (one response/stats document) from `stream-json`
(newline-delimited init/message/tool/error/result events). The separate native
observers parse these bounded shapes, including the installed Windows 0.27.3
stream variant without per-model stats. Their model labels are configuration or
ambiguous telemetry keys, not verified served identity. Upstream missing-counter
defaults prevent these telemetry documents from proving provider billing.
Neither observer grants MARS usage custody, pricing or confinement. The private
managed bootstrap/wire route is the accounting path.

See [bootstrap contract](../../src/runtime_adapter/gemini_managed_bootstrap.md)
and [wire contract](../../src/runtime_adapter/gemini_code_assist_wire.md).
Reliable supervised settlement requires successful safe identity-matching
completion with complete private usage; other released runs retain estimates
or missing usage. Refund without release still requires verified quiescence.
USD cost, provider pricing and subscription conversion remain unknown.

## Linux containment and pending acceptance

Required containment uses the existing Linux user-systemd/cgroup-v2 backend,
pre-execution start gates, namespace/mount verification, private runtime homes,
sanitized environment, protected control paths, bounded resources and verified
empty process-tree cleanup. Side-effect evidence and process-tree evidence are
independent and both must pass. Claude uses `ExternalClaude`, Cursor uses
`ExternalCursor`, and Gemini online uses `GeminiOnlineBridge` with its isolated
host view and controlled resolver. Providerless offline profiles exercise their
own exact scopes and do not qualify an online provider lane.

Windows Job Objects, Unix process groups, `TrustedBestEffort`, a successful exit
or an SSH transport receipt cannot substitute for verified side-effect
containment. Windows/macOS execution does not qualify these Linux managed lanes.

Offline regressions cover parser failures, observed-zero versus absent usage,
identity contradictions, delegation, stale evidence and widened paths. The
common regressions in `src/runtime_adapter/managed_confinement_tests.rs` run as
`external_agent::managed_confinement_tests`; they exercise actual common
selection methods without spawning vendor programs. Runtime-specific suites
exercise the existing private receivers and supervisor consumers. Synthetic
fixtures are not provider receipts.

Run coordinated compilation and the applicable offline suites, including the
Linux-only receiver and containment cases, before live qualification. Windows
checks cover the portable source and fixtures. Linux checks cover the actual
containment backend and its private receivers.

Production acceptance still needs an actual admitted selected-account run on
the exact Linux host/pins, substantive confined work, authentic usage and
identity observations with unknowns retained, command/result journal, negative
path/delegation/identity cases, verified cancellation/cleanup, independent
non-authoring review and parent acceptance. No such provider qualification is
asserted here.
