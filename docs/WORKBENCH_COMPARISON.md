# Matched MARS / Orca workbench pilot

This is an offline recorder for a small, pre-registered product workbench pilot.
It launches no agents, models, acceptance commands or network clients. It needs
Python 3.11+ and local Git, with no new runtime dependencies. No product
comparison has been measured by adding this tool. A single workflow, fixture,
or three-task pilot cannot establish superiority, production economics or a
named default. Reports always retain those restrictions, including for real runs.

The contract follows [the evaluation guidance in README](../README.md#provisional-model-mix-evaluation-fixtures),
[`src/evaluation.rs`](../src/evaluation.rs), the
[operator quickstart](OPERATOR_QUICKSTART.md),
[pricing guidance](OPERATOR_PRICING.md) and
[qualification evidence rules](qualification/README.md).
The separate [MARS versus manual protocol](qualification/mars-vs-manual.md)
requires its own sample and decision rule; this pilot does not satisfy that gate.

The Python schema is separate because the Rust `EvaluationManifest`/v4 results
family describes provisional deterministic model-mix fixtures, with explicit
Phase-B comparability deferral. Real held-out experiment observations belong to
another family. Neither family represents paired MARS/Orca interactive product
runs. No Rust schema, source instruction, launch gate or evidence eligibility
flag is changed. Retain native MARS evidence, including authenticated journals,
alongside this normalized workbench record; this tool is not a replacement for
native admission, containment, review or publication gates.

## Freeze the matrix before either arm starts

[`examples/workbench-evaluation-plan.json`](../examples/workbench-evaluation-plan.json)
is the concrete machine-readable matrix. Its full base commit is
`eb65786a6810091869b180829ca11b4044ce8857`. Each arm gets the exact registered
prompt, acceptance argv, quality criteria and file scope from that document.
Use a separate fresh checkout per task, repetition and product, with the same
hardware, OS, toolchain, caches, network policy and test environment. Do not
copy a candidate or review from the other arm. Reviewers must not see the other
arm's diff. Run arms in the frozen order (`mars`, then `orca` for this pilot),
serially to avoid contention; report the order effect as a limitation.

| Task | Workbench flow | Acceptance and review |
| --- | --- | --- |
| `portability-json` | Small CLI feature with compatibility constraints | Existing portability suite plus three named JSON tests; review default behavior, deterministic output and invalid byte paths |
| `strict-version-core` | Bug fix, failing boundary test, revision if needed | Existing lockfile suite, three named version tests and local `--parse-only`; review caret and normalization boundaries |
| `keyring-feature-union-tests` | Test-only maintenance | Existing keyring suite plus three named feature-union tests; review that assertions exercise union, duplicates and conflicting versions |

The new named tests intentionally do not exist at the base: implementing them
is part of each task. A green pre-existing suite alone cannot satisfy acceptance.
The keyring tests use string fixtures and mocks, without contacting a credential
service or running Cargo. This narrow Python maintenance sample does not cover
desktop/mobile UX, CI turnaround, concurrent integration, account switching,
notifications or long-running projects. Future strata require a new frozen plan.

The example pins `gpt-6.1-sol/high` for coordination and implementation and
`gpt-6.1-sol/xhigh` for independent review. This is a declaration, not observed
eligibility. Before execution, verify the exact selection on both products and
retain non-secret catalog/selection/admission evidence. If either product cannot
expose or admit a selection or enforce the limits, leave that cell missing or
unverifiable. Do not silently substitute a model, effort, hidden product default
or deterministic fallback. Include every used role: native roles can map to the
three logical lanes only when their selections match; otherwise add separately
pinned roles before freezing the plan. Product/build versions and actual identity
provenance are recorded per run. Requested effort stays `requested`; it does not
become a claim that the backend served that effort.

The per-cell ceiling is 1,200 seconds, eight dispatches and 160,000 total tokens,
including coordination, workers, review, all retries and acceptance commands.
Each model invocation and each acceptance command counts as a dispatch. The
wall clock includes planning, intervention, tests, review, waiting and rework,
through final acceptance or terminal failure. No clock resets or cherry-picked
successful retries. `max_cost_usd: null` explicitly means no USD ceiling is
claimed: the token ceiling still applies. Record cost unavailable until there is
complete attributable provider cost or an applicable dated operator contract.
Subscription quota and catalog placeholders do not establish USD cost. To use a
USD ceiling, freeze a new plan with that ceiling and retain applicable pricing
provenance. Unknown cost then prevents acceptance under that ceiling.

Change the experiment id, exact environment, models, task set, order, repetitions
or budget only before taking snapshots. Freeze the resulting file bytes; the
SHA-256 binding covers all fields, including task prompts and commands. Changing
a byte invalidates existing records. The plan grants no account access, paid
calls, credit purchases, launch, integration, deployment or publication.

## Offline CLI

From the repository root, with an evidence directory outside evaluated checkouts:

```bash
python3 scripts/workbench-evaluation.py --help
python3 scripts/workbench-evaluation.py validate \
  examples/workbench-evaluation-plan.json --repo .
python3 -m unittest scripts.tests.test_workbench_evaluation -v

# With no run indices this deliberately returns 1: all six cells are missing.
python3 scripts/workbench-evaluation.py report \
  examples/workbench-evaluation-plan.json --repo .
```

`--repo` is a local Git object repository containing the registered base and
retained candidate commits. For `snapshot`, it is the actual isolated starting
checkout. For `record`/`report`, it is an evidence verification source, never an
inferred product execution target. Retain both arms' candidate commits in a
local object repository before deleting their checkouts. Missing Git objects
make the corresponding records unverifiable. Inspection never fetches missing
objects, including in partial clones: `GIT_NO_LAZY_FETCH=1` disables lazy fetch
on supporting Git versions, and an empty `GIT_ALLOW_PROTOCOL` whitelist denies
every transport even when repository `protocol.<name>.allow` settings permit it.
The whitelist also protects older Git versions. Missing objects fail locally;
no remote helper, credential helper or interactive credential prompt is needed.

Git inspection uses a fixed system Git executable and a fresh, explicit
environment, following the private Git metadata pattern used by bounded
worktree inspection. Ambient repository, worktree, index, object-store, config,
helper, executable-search and prompt variables cannot redirect `--repo`.
Each command uses private Git metadata, the named repository's objects and refs,
and a copy of its own HEAD and index. The index copy preserves the original
nanosecond mtime from the same open file used to read its bytes, checking size,
identity and modification/change timestamps before and after the read. A change
during that read or an unrepresentable timestamp fails inspection. Preserving
the index timestamp keeps Git's racy-clean content checks active for same-size
edits near that timestamp. Local regression tests cover genuinely clean and
dirty content in ordinary and linked worktrees without filters or hooks.
Repository config is read only as inert structural metadata, without following
includes; operational config and
repository-supplied helpers are never enabled. System/global config and
attributes are disabled. Missing evidence keeps its existing unavailable or
unverifiable meaning; it never becomes a zero observation or an accepted run.

Name the exact checkout root for `snapshot`; parent-repository discovery from a
subdirectory is intentionally unsupported. Ordinary `.git` directories and normal
linked worktrees with matching `gitdir`/`commondir` backlinks are supported, as are
bare object repositories for verification. Inspection currently requires POSIX
and a system Git at `/run/current-system/sw/bin/git`, `/usr/bin/git` or `/bin/git`.
Symlinked `.git`, HEAD or object directories, separate Git directories made with
`--separate-git-dir`, alternate object stores, config includes, split indexes and
unknown repository extensions (including reftable) are intentionally unsupported
and fail closed. HEAD must be detached or resolve symbolically within
`refs/heads/`; worktree-private HEAD refs are unsupported. SHA-1/SHA-256 object
formats, ordinary packed refs, partial-clone metadata and normal linked-worktree
extensions are supported; required objects
must already be local. Repository-specific operational settings such as
`core.autocrlf`, `core.fileMode` and external attribute files are not imported.
Use an ordinary checkout that is clean under Git's built-in defaults and the
checkout's explicit attributes.

Before any task activity, capture the clean starting state for each arm. Use
absolute paths for your own evidence location and evaluated checkout:

```bash
python3 scripts/workbench-evaluation.py snapshot \
  examples/workbench-evaluation-plan.json --repo /path/to/mars-checkout \
  --task strict-version-core --product mars --repetition 1 \
  --output /path/to/evidence/mars-start.json
python3 scripts/workbench-evaluation.py template \
  examples/workbench-evaluation-plan.json --repo . \
  --task strict-version-core --product mars --repetition 1 \
  --output /path/to/evidence/mars-run.json
```

Repeat for Orca and every registered task/repetition. `snapshot` checks actual
HEAD, commit/tree identity and porcelain status, including untracked and ignored
files. It refuses assume-unchanged/skip-worktree paths and submodules whose
nested state it cannot fully observe. Built-in attributes such as `text` and
`eol` remain usable, including for checking unstaged changes. Named `filter`
attributes on tracked paths are intentionally unsupported: capture refuses them
before status inspection, so neither clean commands nor long-running process
filters can execute. Checkout `.gitattributes` and repository `info/attributes`
are inspected as data. Untracked and ignored files still prevent capture.
Capture before creating caches or runtime artifacts in the checkout. Use an
idle, quiescent checkout; capture cannot lock
out another process editing it. Source instructions come from the same base;
the tool never edits them. Instruction/config paths and files outside the
registered exact scope cannot be changed in a retained candidate.

`template` creates an intentionally unmeasured form with nulls, blank fields,
`eligible: false`, no source references and explicit unavailable checks. It
cannot be recorded as a run. Fill it only from retained actual evidence after
an execution separately authorized under each product's operator procedures.
This guide intentionally performs no execution. An interrupted or failed run
still needs a record; do not rerun or discard it to clean up the sample.

## Run evidence contract

Schemas are closed: unknown fields, duplicate JSON keys and non-finite numbers
are refused. The template is the full `workbench_run_v1` field layout. It binds
experiment, product, task, repetition, evidence kind and exact plan SHA-256.

| Field | Required observation |
| --- | --- |
| `start` | `{path, sha256}` reference to the captured `workbench_start_v1` document; its context must match this cell |
| `execution` | Exact product version/build, registered environment, complete role/model/effort map with eligibility reason and `requested`/`provider_reported` identity bases, unchanged limits, UTC `started_at`/`finished_at`, actual `elapsed_seconds`, total observed `dispatches`/`tokens`, terminal `status`, `failure_reasons`, full `candidate_commit` (or null), and implementation `author_id` |
| `interventions` | `complete: true` plus a chronological `events` list of `{at, kind, reason}`; explicit empty list means observed zero, not missing data |
| `validation` | Exact candidate commit; one ordered `{id, command, status, reason}` for every registered test, and one `{criterion, status, reason}` for every quality criterion; status is `pass`, `fail` or `unavailable` |
| `review` | Exact candidate commit, reviewer identity, boolean `independent`, `accepted`/`rejected`/`unavailable` verdict and substantive reason; acceptance requires a reviewer distinct from the implementer and an actual change |
| `cost` | Either `{status: "unavailable", reason: "..."}` or `{status: "available", amount_usd: number, basis: "provider_reported" or "operator_contract_estimate", complete: true}`; include all attempts, coordination and review |
| `sources` | Lists of `{path, sha256}` references for `execution`, `interventions`, `validation`, `review`, `cost`; all need retained nonempty evidence except explicitly unavailable cost |

Human interventions include corrective prompts, manual code fixes, unblocking
commands, permission decisions and manual failure/CI triage after the initial
registered prompt. Count each distinct action once, including actions on failed
attempts. Routine initial setup and scheduled independent acceptance review are
not interventions; extra human review/fix actions are. Log timestamps and reasons,
including product friction. Automated rework is recorded in execution evidence
and usage, not invented as a human intervention.

Cost source evidence must include completeness and attributable billing/contract
provenance. For a native MARS held-out observation, preserve the original
`aggregate_reported_usage`, `aggregate_reported_cost_usd`, `priced_cost_complete`,
budget charges, all attempts and reviews. A supervise-only `wall_time_ms` does
not measure the full workbench wall clock. Preserve native Orca exports/logs and
local test/review observations under the same accounting boundary. Exit zero,
assertion count, LOC or a worker's self-review cannot replace acceptance.

Create references without executing or sending the artifact:

```bash
python3 scripts/workbench-evaluation.py hash /path/to/evidence/mars-start.json
python3 scripts/workbench-evaluation.py hash /path/to/evidence/native-run.json
```

Copy the returned reference objects into the form. Relative reference paths are
resolved against the referencing document's directory; the hash command emits
absolute paths. Keep non-secret evidence private locally. Do not copy credentials,
auth files, environments, signed URLs or account material into a run form.

This is a local operator-reviewed evidence protocol. The recorder verifies
bindings, Git objects, scope, source-file availability, hashes, completeness and
internal consistency. It does not authenticate arbitrary native product formats
or independently attest provider execution, eligibility, clocks, independence,
or truth of operator-normalized fields. The independent reviewer must reconcile
those fields to the retained native evidence. Hashing an unrelated file cannot
establish a claim. If reconciliation or native authentication fails, record the
check/review as unavailable or rejected, preserve the reason and raw evidence,
and do not accept the change. This explicit trust boundary also applies to
manually authored snapshots; a hash is integrity evidence, not a signature.

Seal a completed normalized form and report all indices, including failed ones:

```bash
python3 scripts/workbench-evaluation.py record \
  examples/workbench-evaluation-plan.json /path/to/evidence/mars-run.json \
  --repo /path/to/local-object-repository --output /path/to/evidence/mars-index.json
python3 scripts/workbench-evaluation.py report \
  examples/workbench-evaluation-plan.json /path/to/evidence/mars-index.json \
  /path/to/evidence/orca-index.json --repo /path/to/local-object-repository
```

Outputs are JSON; redirects may save reports. Writes refuse existing files.
`record` accepts well-evidenced failed/timeout/cancelled runs, not just success.
A failed, timed-out or cancelled attempt may explicitly use JSON `null` for
unknown `started_at`, `finished_at`, `elapsed_seconds`, `dispatches` or `tokens`.
Keep a nonempty `failure_reasons` list explaining the terminal failure and lost
observations. All other bindings, retained source hashes, identity, validation,
review and intervention requirements still apply; an unfilled template cannot
be sealed. `record` writes the usual hash-bound index for such an attempt, and
`report` emits it as `unverifiable`, with `reported_status`,
`reported_failure_reasons`, the null observations and the unknown-field reason.
It cannot count as accepted, a verified attempt or a matched pair. A completed
run must have fully known timing and usage. Unknown values never mean zero.
A retry belongs in the same cell's full accounting; never overwrite the initial
record with a success-only record. If an amendment is necessary, retain old
artifacts and explicitly select the replacement index for analysis; supplying
both makes the cell ambiguous and rejected.

`report` revalidates every index, run, source hash, starting snapshot and candidate.
It never executes the stored argv. Both arms must have the same plan and evidence
kind, clean registered base/tree, pinned eligible selections, limits and
acceptance bindings, and separate starting checkouts. Duplicate cells, changed
or missing artifacts, unknown identity, wrong candidates or unmatched inputs
reject the pair. Reports retain actual `started_at` and `finished_at` timestamps
for each validated arm. A pair also requires starts in the frozen `arm_order`
and the first arm's finish at or before the second arm's start. Reversed order
or overlapping windows reject matching with an explicit pair reason while
preserving both cells and their per-arm outcomes.
Failed but verifiable arms can form a matched pair: matching
establishes comparable inputs and observations, not successful outcomes.

A change counts as completed only when the execution completed, every test and
quality criterion passed, an independent review accepted the actual candidate,
and no limit was exceeded. An over-limit run remains visible with its failure
reason. Unknown test/review outcomes prevent acceptance. Missing usage or timing
makes the record unverifiable; the claimed terminal status and failure reasons
are retained separately when available, without counting them as verified data.

## Report interpretation and fixture boundary

Every registered task/repetition is emitted, with a row for each arm. Reports
show matched/scheduled pairs, product versions/identity bases, test/quality/review
outcomes, failure reasons and rejected record paths. Per arm:

- `completed_over_attempted` is independently accepted changes over verified
  attempted cells. Failed, timed-out and cancelled verified attempts count.
  Scheduled, missing and unverifiable counts remain beside that fraction.
- `human_interventions_per_accepted_change` divides interventions across **all**
  verified attempts by independently accepted changes. It is null when the
  denominator is zero or any scheduled cell lacks verifiable accounting.
- Actual elapsed seconds include failed attempts and waiting, with observed
  subtotal and complete total distinguished. Missing cells make the total null.
- Total USD cost is null if any scheduled cell is missing, unverifiable or
  explicitly unpriced. Known zero requires the same complete evidence as any
  nonzero cost. Each row keeps the cost basis or unavailability reason.

These are per-arm descriptive totals, including verifiable cells whose partner
is missing; do not turn unmatched arm totals into a paired conclusion. No
ranking, Pareto frontier, statistical test or superiority decision is emitted.

Fixture experiments require a separately frozen plan with `evidence_kind:
"fixture"`. Every run, index and starting context must agree. Fixture priced
values must use `basis: "synthetic"`. Known Rust fake/synthetic JSON evidence,
including nested `"evidence_notice": "fixture only"` declarations, is rejected
as a real source; the same sources remain valid fixture inputs.
Existing Rust result documents cannot be imported as
workbench runs. The tool cannot detect a deliberately falsified text log, so
native evidence review remains mandatory. Fixtures test recorder behavior only;
never relabel them, pool them with real runs or report them as measured economics.

Exit codes: `0` for validated/written evidence or a report with all pairs
verifiable; `1` for an incomplete/rejected report (JSON is still emitted); `2`
for malformed/unverifiable command input. A fully matched report containing
failed tasks may return `0`: inspect completion and acceptance fields. Help is
available for every subcommand. No deployment, push or external transmission
is performed.

## Actual offline smoke (2026-11-30)

The CLI was exercised against a fresh **local** clone of the available repository
at the matrix's exact base. No MARS/Orca process, account, provider, test task or
paid execution was launched. This checked the recorder, not product performance.

| Check | Observed exit/result |
| --- | --- |
| `validate` shipped matrix against local Git objects | 0, valid frozen plan |
| `snapshot` clean clone for MARS / `strict-version-core` | 0, observed base commit/tree and empty status |
| `template` same cell | 0, unmeasured form created |
| `report` with no run indices | 1, 0/3 matched pairs; all three cells missing for each product |
| `record` unfilled form | 2, required evidence absent |
| `record` existing `tests/fixtures/model_mix_evaluation/runs-v1.json` | 2, incompatible schema refused |

Both product summaries had zero verified attempts and zero independently
accepted changes; elapsed totals, intervention ratios and cost totals were null.
These zeros describe absence of runs, not measured product outcomes. A captured
starting snapshot alone is not an attempted task. The smoke logs and clean local
checkout were retained under `/tmp/workbench-smoke-pz_mvc6j` for this session;
that temporary directory is not durable published evidence. Reproduce the
checks using the CLI above and a fresh evidence directory. The focused unit
tests separately exercise explicitly synthetic paired successes, failures,
missing/changed evidence and mismatch refusal; their values are fixtures only.
