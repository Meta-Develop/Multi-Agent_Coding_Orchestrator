# Bounded model-mix pilot

This is an ordinary-task observation pilot for #631, with three requested arms:
all `gpt-6.1-sol`; Sol control/review with a `grok-4.6` Worker; and the same
control/review with a `grok-4.7` Worker. Every role requests `xhigh` and
`fail_closed`. Each cell starts from the same isolated source commit and task,
with the same held-out ledger checks and three default review information
scopes (full transcript, output only, diff only). Sessions are fresh; there is
one Worker/provider in flight, zero retries or gate corrections, a 1,200-second
child timeout, and a 3,600-second deadline per cell. Each cell admits up to
eight dispatches, including held-out commands, and has a 160,000-token hard
ledger limit including review overhead. The plan reserves 4,000 tokens per
Child Orchestrator, Worker, Researcher and Auditor dispatch. One repetition
allows three cells, up to 24 admissions, 10,800 seconds of cell time and
480,000 ledger tokens in total. Budget exhaustion remains a recorded failure.
A larger repetition count requires a separately approved manifest. This
fixture covers the ordinary-task stratum.

The substantive task repairs the committed ledger fixture's admission,
monotonic observation and idempotent settlement behavior while preserving its
tests. The caller plan is
[`model-mix-pilot-plan.json`](../../examples/supervise/model-mix-pilot-plan.json);
the comparison declaration is
[`model-mix-pilot-manifest.json`](../../examples/supervise/model-mix-pilot-manifest.json).
The manifest's `worker_runtime` sets the runtime of the single direct Worker.
When every arm omits `worker_runtime`, the effective caller plan supplies the
assignment runtime, with the parent runtime as the default. An inherited
runtime that differs from the parent triggers the same paid pricing preflight
and later-cell evidence requirements as an explicit override. Legacy
single-provider observations with no override keep their existing admission path.
Explicitly bound arms must declare model, effort and fail-closed selection for
all six roles. The evaluator rejects partial bindings, differing role sets,
Fake, nested assignments and runtime bindings missing from the executable
allowlist for explicitly bound arms. It checks effective plans before artifact
reservation or paid dispatch. Only role models and the explicit Worker runtime
can differ between arms.

With the accepted executable and this checkout, validate offline:

```bash
"$mars" evaluation experiment examples/supervise/model-mix-pilot-manifest.json \
  --validate-only --provider-plan examples/supervise/model-mix-pilot-plan.json --json
```

This command calls no provider, needs no account, creates no run and establishes
only declaration comparability. It emits manifest, original caller-plan,
common-plan and per-profile effective-plan SHA256 hashes. The live comparison
hash also binds the resolved source commit/tree and frozen runtime executable
allowlist. Per-cell evidence retains the manifest/profile digest, original and
effective plan, requested runtime/model/effort for every declared role and
explicitly unknown provider observations when unavailable, plus typed
`model_basis` and `effort_basis` provenance. The evaluator compares the
authenticated launch receipts for the Worker, Auditor and any other role with
witnessed identity or attributable usage. Roles that performed no provider work
retain unknown identity. The deterministic supervisor has separate process-observed
zero provider usage. The owner policy dated 2026-11-02 accepts exact launch-bound
requested effort. The evaluator reads the requested effort only when its basis is
`requested` and leaves the provider-observed effort unset. Codex client settings
use the requested basis. Native provider response fields use `provider_reported`
when available. Grok workers require matching served models.
Selection priors must use public per-effort benchmark scores with source URL
and benchmark/snapshot date; no xhigh-to-low substitution is permitted.

**Live pilot blocked.** The evaluator checks that the frozen operator contract
is current and lists the exact runtime, model and configured pricing plan for
the Worker and Auditor in every arm. The held-out supervisor report leaves
Grok settlement cost unknown even when authenticated token usage is complete.
The caller plan also cannot establish which account the supervisor will bind
for a future cell. The evaluator refuses the comparison before reservation or
dispatch, including the all-Sol baseline, when an arm lacks a matching scope
or attributable pricing cannot be established.

Before a live run can be approved, the evaluator needs evidence tying each
paid launch to its actual account and applicable plan, and an attributable cost
record for authenticated usage on that runtime. Prepare inputs under the
[shared prerequisites](README.md). Verify the exact Linux managed writable lanes
for the frozen executables, including standard Grok 4.6 and 4.7 at `xhigh` over
`headless_streaming_json`, and verify account and capacity admission under the
applicable provider contract. Copy the caller plan
outside the evaluated repository. Complete the existing
[`operator-pricing.template.json`](../../examples/supervise/operator-pricing.template.json)
mechanism in that operator-owned plan. Supply `pricing_plan_id`, exact account,
model and plan scopes for both runtimes, contract ID, revision, effective and
expiry dates, source and the normalized price-map digest. Use contract rates
applicable to the actual bound account and plan. Keep provider-reported USD, contract cost
equivalents and Build allowance consumption distinct. Quota conversion and
unavailable reasoning counts stay unknown. Count reasoning included in output
toward output once. Preserve the completed pricing contract unchanged across
arms. Freeze dated admissible priors/capability evidence for Sol, standard 4.6
and standard 4.7 at xhigh in the source repository, and use its exact commit.

The live command below is for use once attributable pricing evidence and the
applicable contract are in place, the other gates pass, and the paid run is
explicitly approved.

```bash
env MARS_GROK_BIN="$grok" MARS_GROK_INTERACTION_PROTOCOL=headless_streaming_json \
  "$mars" evaluation experiment "$manifest" \
  --execute-held-out --execution real-provider --allow-real-provider \
  --source-repo "$repo" --base-commit "$source_commit" \
  --provider-plan "$plan_outside_source" --runtime codex --runtime-bin "$codex" \
  --additional-runtime-bin "grok=$grok" --prior-data "$prior" \
  --machine-global-config "$config" --machine-global-runtime-root-id runtime \
  --repo "$artifact_owner" --json
```

`$manifest` is the reviewed pilot manifest; `$source_commit` is the canonical
40-character commit containing the source fixture and operator priors, and
`$prior` is its repository-relative prior-data path. Record the accepted
executable identity separately from this source snapshot. No live call is
authorized by offline validation. Runtime admission, selected account/capacity,
confinement and served identity are separate gates.

A cell must retain authenticated launch identity, complete process-observed
role usage, complete attributable charges under the operator contract,
candidate churn, a captured native result, passed held-out validation and
independent parent acceptance before the next cell may dispatch. Failed cells
and withheld cells remain in the output. Preserve usage, failures and rework,
churn, wall time, held-out results, all review lenses and pricing provenance.
Compare cost per accepted task including review and failure overhead. The
summary and Pareto describe the pilot. `production_eligible`,
`eligible_for_production_economics` and `eligible_to_justify_named_default` stay
false, including when every external measurement eventually becomes available.
