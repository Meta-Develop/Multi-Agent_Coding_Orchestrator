# DeepSeek Harness headless qualification

Status: prepared. No accepted live provider evidence is recorded here.
Production writable admission stays closed. Bounded terminal Worker
qualification plumbing is implemented; target release remains fail-closed
with unfinished offline profile/package closure and missing upstream identity
and counter-provenance features, as well as absent live qualification. A live
rerun alone cannot satisfy these gates. Follow the
[shared preparation contract](README.md) and the
[DeepSeek Harness runtime](../OPERATOR_QUICKSTART.md#deepseek-harness-runtime)
prerequisites.

Protocol and published npm package pin: deepseek-harness **0.2.2-alpha.3**,
`@deepseek-ai/dsh@0.2.2-alpha.3`. Version `0.2.1-rc.5` rejects this adapter's
permission flags. Record both
`dsh --version` and `node --version`. Refuse the run when
`dsh --profile headless --help` does not show `--json`, `--permission-mode`,
`--approval-policy`, `--session-id`, `--patch`, and a trailing `-` task.
The Worker candidate also requires `--add-dir`.
The published package's `engines.node >= 24.9.0` is the requirement; an older
Node >= 22.19 installation note does not override it. The
[pinned npm manifest](https://unpkg.com/@deepseek-ai/dsh@0.2.2-alpha.3/package.json),
[headless command source](https://unpkg.com/@deepseek-ai/dsh-headless@0.2.2-alpha.3/lib/startup.js),
[headless contract](https://unpkg.com/@deepseek-ai/dsh-headless@0.2.2-alpha.3/README.md)
and local [published-source receipt](../../src/runtime_adapter/fixtures/deepseek/published-contract.json)
describe the offline protocol. They are not installed-version/help or live receipts.

This runtime supports read-only Researcher work and a separate, explicitly
authorized terminal Worker qualification candidate. It does not use ACP. It has no
Coding Agent Manager provider. Requested effort (`off`, `low`, `high`, or
`max`) is the requested identity, not provider-observed effort. A Researcher's
absent served model remains unknown; any reported model contradiction refuses
completion. Worker result evidence requires the exact matching served model.
Telemetry and session-log upload are forced off on every launch.
`--qualify-deepseek-headless` does not promote `RuntimeCapabilities` and does
not set `production_qualified`. The flag alone grants no launch authority.
Ordinary writable admission remains
`writable_deepseek_headless_qualification_required`; supervisor, auditor,
gate-classifier, delegating and primary-worktree writable lanes remain refused.

The qualification flag requires a fresh, explicit top-level Codex supervisor
plan containing exactly one execution-phase `deepseek` Worker with category
`non_delegating_terminal_worker`, assigned paths, no nested assignments or
licensed breakage, zero retries/corrections, a 1..=1200-second child timeout,
and 1..=160000 hard tokens with a positive Worker reservation. The Worker model
and official effort must be explicit with `fail_closed` availability. The
supervisor archives private `qualification/deepseek-headless.json` intent
before exposing that exact candidate to selection. A saved receipt or resumed
run cannot reconstruct this process-local authority. Selected model/effort,
frozen executable, managed worktree, held path claims, privacy patch and bounded
budget reservation are checked independently; the intent receipt proves none of them.
The archived intent file must still match its held binding when checked.
The Worker catalog appears only for an explicit matching model/effort request
with accepted priors and the frozen executable in that run. Neither automatic
Worker selection nor a deserialized intent or result can restore authority.

Writable target release currently fails unconditionally with
`writable_deepseek_profile_and_usage_unqualified`. Before replacing that refusal,
the remaining implementation must establish the following:

- **Owned profile and package closure.** The [pinned profile loader](https://unpkg.com/@deepseek-ai/dsh-app-boot@0.2.2-alpha.3/lib/index.js)
  supports a custom manifest with `dsh.profile.bundles: []` and a complete vetted
  tree supplied by owned `cordis.patch.yml` or `--patch` inserts. MARS must build
  and validate that closed Worker profile, retain the Agent, official adapter,
  headless driver, permission/sandbox services, filesystem/shell/test tools and
  journal support, and omit delegation, workflow/PTC, dynamic plugin management,
  HMR, auxiliary model producers and preset loaders. Bind bundle layers, profile
  patch, home patch, invocation overlays and telemetry override, plus resolved
  installation/profile package dependencies, to immutable launch evidence and
  recheck it at target release. Supply a private owned Harness home/profile and
  the verified module closure; account for launcher rewrites of `cordis.yml`.
  These offline changes and negative checks need no provider call. Reject unknown
  rows, duplicate IDs, unapproved home inserts/includes/presets and changed module
  resolution. A named profile, launcher hash or known-row denylist proves no
  arbitrary profile closure.
- **No unaccounted auxiliary producer.** The launch patch already disables
  the known `web-search-deepseek` row. Its pinned implementation makes a
  separately billed Messages call through native `fetch`, bypasses
  `ctx.llm` and Session accounting, and maps results without usage. Even a
  process-wide `llm/stream` observer misses it. The closed profile must omit this
  producer and prevent replacement search providers from mounting; disabling this
  one row does not establish closure.
  [Pinned search implementation](https://unpkg.com/@deepseek-ai/dsh-web-search-deepseek@0.2.2-alpha.3/lib/index.js)
- **Provider identity and explicit counter presence.** The [pinned translator](https://unpkg.com/@deepseek-ai/dsh-llm-deepseek@0.2.2-alpha.3/lib/index.js)
  ignores the response model in `message_start`, initializes input/output usage
  to zero and skips absent fields in `updateUsage()`. The [Agent loop](https://unpkg.com/@deepseek-ai/dsh-agent-loop@0.2.2-alpha.3/lib/index.js)
  records `request.model`; the [JSON projector](https://unpkg.com/@deepseek-ai/dsh-headless@0.2.2-alpha.3/lib/json-stream-Dc3g2Bl1.js)
  emits no model field. The unmodified pin therefore cannot supply exact served
  identity or distinguish missing counters from explicitly reported zeros.
  Require a reviewed upstream/runtime change preserving provider-reported model
  identity and counter presence through transport, durable attempt records and
  machine-readable output, correlated across every attempt and retry. A live
  rerun, translated-stream observer or requested-model substitution cannot
  recover discarded metadata.

The pinned projector includes committed `assistant/message` and retried
`assistant/attempt` usage; a missing attempt sample makes the step omit usage.
That main Session accounting can cover an invocation only after the closed
profile proves all model calls belong to its one owned Agent and every attempt
has authoritative counters. Fresh headless creates the Agent directly, so the
closed profile can exclude preset loaders rather than qualify every optional
preset; selected composition and transitive behavior still need proof. Derive
coverage from held closure and attempt evidence, never a serialized qualification
boolean. Replace forced-incomplete settlement/report fields only after these
proofs exist; missing counters, identity mismatch or incomplete captures retain
conservative accounting. No operator flag, offline fixture or static capability
assertion supplies the missing implementation or live acceptance.

[Issue #840](https://github.com/Meta-Develop/Multi-Agent_Runtime_System/issues/840#issuecomment-7433673298)
reports an unprovisioned launch key and an unpaired
Bitwarden access route on the earlier qualification host; these remain open
until current non-secret provisioning evidence establishes otherwise.

Selection requires a routing prior file containing a dated prior for the exact
`deepseek:<model>` pair and effort, plus a frozen canonical DeepSeek executable
binding alongside Codex. The [DeepSeek Flash public prior](priors/deepseek-public-2026-12-11.md)
provides a dated `localized_code_change` comparison for `deepseek-flash` at
`low`, `high`, and `max`. A Researcher is selected under `review_gate` with
terminal authority. Its live run needs separate dated evidence for that class
and exact model/effort, through an accepted operator class-fit or a comparable
public prior. Any execution capability policy required by selection must be
bound separately. Unknown or stale evidence and synthetic fixture identities
do not establish eligibility.
`DEEPSEEK_API_KEY` is supplied by the launch environment only. Do not copy it
into the evidence directory, the worktree, or the command line.

Before any provider call, use the approved operator credential workflow to
provision the key on the intended isolated qualification host. Never copy
credential stores or login state into a guest. Retain non-secret account id,
principal/incarnation, provider endpoint/route, exact model entitlement,
billing/subscription route, capacity and selection/catalog revision evidence.
`deepseek-official` in the patch and a public model name prove none of these;
do not infer a Mistral subscription or enable PAYG. Keep unknowns explicit.

Host preflight below executes the already provisioned CLI but makes no provider
call. It is separate from offline source/fixture checks. Follow the shared
preparation contract for `$repo`, `$mars`, `$config` and fresh private `$OUT`;
set `$prior_dsh` to the accepted repository-relative prior snapshot for the
role. Both roles require a Linux systemd user manager with delegated cgroup v2
containment and an admitted machine-global runtime root.

```bash
export MARS_DSH_BIN="/absolute/canonical/path/to/dsh"
test -f "$MARS_DSH_BIN" && test ! -L "$MARS_DSH_BIN" || exit 1
"$MARS_DSH_BIN" --version > "$OUT/dsh-version.txt"
node --version > "$OUT/node-version.txt"
sha256sum "$MARS_DSH_BIN" > "$OUT/dsh-sha256.txt"
"$MARS_DSH_BIN" --profile headless --help > "$OUT/dsh-headless-help.txt" || exit 1
```

Compare the actual version, Node engine requirement and
`$OUT/dsh-headless-help.txt` with the pinned argv before any live run. A version,
help or flag mismatch stops qualification. Retain package/dependency identity
and effective profile composition, not just the launcher's hash. The exact
executable and its Node/module dependencies must work through the admitted
sandbox bindings without exposing executable siblings or a real home directory.

For live read-only Researcher qualification, set `$research_fixture` to a fresh explicit
Codex plan with one `read_only_researcher` on runtime `deepseek`, exact source
paths, explicit model/effort and no nested assignments. Bind `$prior_dsh` to
the Researcher-eligible snapshot before running. Use a fresh private
`$OUT` for this lane. The following command omits
`--qualify-deepseek-headless`. Keep `--permission-mode read-only`; no shell,
write, validation execution, session resume or `--add-dir` is authorized.
Retain the independent Researcher acceptance separately from Worker evidence.

```bash
test -n "${DEEPSEEK_API_KEY:-}" || exit 1
test -n "$prior_dsh" && test -f "$repo/$prior_dsh" || exit 1
codex_executable="$(readlink -f "$(command -v codex)")"
test -f "$codex_executable" && test -x "$codex_executable" || exit 1
run_id=qualification-deepseek-researcher-01
if timeout --signal=TERM --kill-after=30s 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- env MARS_DSH_BIN="$MARS_DSH_BIN" \
  "$mars" supervise run "$research_fixture" --runtime codex --repo "$repo" \
  --run-id "$run_id" --runtime-bin "$codex_executable" \
  --additional-runtime-bin "deepseek=$MARS_DSH_BIN" --prior-data "$prior_dsh" \
  --max-concurrent-children 1 --provider-inflight-limit 1 \
  --machine-global-config "$config" --machine-global-runtime-root-id runtime --json \
  > "$OUT/run.json" 2> "$OUT/run.stderr"; then rc=0; else rc=$?; fi
printf '%s\n' "$rc" > "$OUT/run.exit"
if "$mars" supervise collect "$run_id" --repo "$repo" --json \
  > "$OUT/collect.json" 2> "$OUT/collect.stderr"; then rc=0; else rc=$?; fi
printf '%s\n' "$rc" > "$OUT/collect.exit"
```

The command below is the **future Worker qualification shape**, not an available
live release path in this revision. After a reviewed change satisfies the
offline closure and upstream metadata requirements above, a key exists in the
launch environment and an accepted prior admits the model, the parent can run it
with a new private `$OUT` and a
bounded Worker `$fixture`. The candidate uses the pinned
`workspace-write` preset and `never` approval policy in its managed worktree,
plus exactly one `--add-dir <incoming-root>/worker-journals` for the existing
canonical journal carrier returned by `deepseek_writable::journal_directory`.
The launch binder now calls `render_writable_qualification_argv_with_add_dirs`
with that single carrier. The outer profile keeps the carrier read-only and
projects only the exact parent-held
`<incoming-root>/worker-journals/<worker-id>.jsonl` file writable. The inner
directory grant adds no outer writable directory or report-root grant, and
session resume stays refused. This wiring does not open the unconditional
profile/usage release gate or establish live provider or production qualification.
Supply `DEEPSEEK_API_KEY` as an exported launch-environment variable before
running; the scope inherits it. Keep its value out of command arguments.

```bash
export MARS_DSH_BIN="/absolute/canonical/path/to/dsh"
test -f "$MARS_DSH_BIN" && test ! -L "$MARS_DSH_BIN" || exit 1
test -n "${DEEPSEEK_API_KEY:-}" || exit 1
test -n "$prior_dsh" && test -f "$repo/$prior_dsh" || exit 1
codex_executable="$(readlink -f "$(command -v codex)")"
test -f "$codex_executable" && test -x "$codex_executable" || exit 1
run_id=qualification-deepseek-worker-01
if timeout --signal=TERM --kill-after=30s 3600 systemd-run --user --scope --quiet -p Delegate=yes \
  --working-directory="$repo" -- env MARS_DSH_BIN="$MARS_DSH_BIN" \
  "$mars" supervise run "$fixture" --runtime codex --repo "$repo" \
  --run-id "$run_id" --runtime-bin "$codex_executable" \
  --additional-runtime-bin "deepseek=$MARS_DSH_BIN" \
  --qualify-deepseek-headless --prior-data "$prior_dsh" \
  --max-concurrent-children 1 --provider-inflight-limit 1 \
  --machine-global-config "$config" --machine-global-runtime-root-id runtime --json \
  > "$OUT/run.json" 2> "$OUT/run.stderr"; then rc=0; else rc=$?; fi
printf '%s\n' "$rc" > "$OUT/run.exit"
if "$mars" supervise collect "$run_id" --repo "$repo" --json \
  > "$OUT/collect.json" 2> "$OUT/collect.stderr"; then rc=0; else rc=$?; fi
printf '%s\n' "$rc" > "$OUT/collect.exit"
```

`$fixture` must satisfy the bounded Worker contract above. Each attempt must
return a complete successful native terminal report with exact model and cwd,
verified process quiescence, immutable launch snapshot and a parent-held,
nonempty Worker operation journal. The result path requires settlement of its
actual reservation before further processing and reliable complete usage matching
the held evidence. Private `qualification/<assignment>.attempt-N.json` records
the reservation identity, usage reliability, available counters and
`result_evidence_complete`, including refused or incomplete attempts. The current
implementation refuses reliable writable settlement from main-session
observations alone. Failed/missing evidence remains conservative accounting and
cannot become a successful qualification. The attempt archive records
`qualification_status: incomplete` and `invocation_wide_usage_qualified: false`;
its existence is not proof of target execution or reliable usage settlement.
Normal journal reconciliation, candidate inspection, independent review and
parent acceptance still apply. Even a successful bounded attempt records
`production_qualified: false`; production promotion needs a separate reviewed
change backed by live evidence.

For the separate read-only Researcher lane, success requires exit 0,
`final.reason.kind` of `completed`, empty
`commands_run` and `validation_results`, and an exact normalized assigned path
in a native `read` call's absolute `file_path` with a matching successful, untruncated
`tool_result`. Denied shell calls, filename substrings, missing or duplicate
call identities, and truncated captures cannot prove inspection. The parent
retains the redacted NDJSON separately and parses only the unique completed
`final.text` as the ResearcherReport. Each attempt's exclusive launch patch
is delivered as an immutable snapshot; launch evidence records its SHA-256
and requested model/effort. The sandbox exposes the exact executable, so a
custom wrapper must use runtime dependencies already visible in the sandbox
(for example, a Nix store closure); adjacent installation files are not exposed.
A Worker without archived qualification intent, or with incomplete confinement,
nondelegation or accounting evidence, must fail closed. Offline coverage does
not qualify either lane for a particular host or provider account.

Keep both live acceptance decisions open until a fresh independent reviewer
checks the real redacted stream, exact model/effort basis, privacy and native
nondelegation evidence, confinement/owned-process quiescence, final report and
settled reservations. For Workers, also reconcile the authenticated operation
journal, path claims, actual candidate changes and observed writable execution
with shell/tests. Record host, account, source
and executable/dependency/profile identities, dates, run ids, reviewer and
remaining unknowns. Parent acceptance and publication remain separate gates.
Credential-bearing authenticated journals must be withheld as invalid, not
rewritten into apparently acceptable operation evidence.
