# Workbench operator evidence v1: producer handoff

Producer scope only. No GUI files change. The stdin/stdout envelope remains
version 1. The following are additive status/list result fields; older installed
native binaries yield `maco.operator_evidence: null`. Missing, null, unavailable,
unqualified, truncated, and saved observations must remain visibly distinct.

```ts
type ReviewStatus = "pending" | "succeeded" | "failed" | "rejected" | "missing";
type CorrectionTarget = {
  run_id: string;                 // wb-<32 lowercase hex>, logical run
  native_run_id: string;          // exact native attempt
  attempt: number;                // positive integer, systemd attempt generation
  issue_sha256: string | null;    // frozen issue snapshot hash; null for free tasks
  snapshot_generation: string;    // sg-<64 lowercase hex>, opaque equality token
};
type CorrectionReceipt = {
  run_id: string;
  native_run_id: string;
  assignment_id: string;
  action_id: string;
  target: CorrectionTarget;
  state: "dispatch_uncertain" | "observed";
  command_exit_code?: number;
  evidence_available: boolean;
  outcome: "pending" | "delivered" | "acknowledged" | "refused"
    | "timed_out" | "lost_child" | "unknown";
  steered: boolean; // true only for the matching authoritative native ack
};
type IndependentReview = {
  assignment_id: string;
  auditor_id: string;
  status: ReviewStatus;
  rejection_kind: "implementation_defect" | "evidence_quality" | null;
} & (
  | {qualified: true; outcome: "accept" | "reject"}
  | {qualified: false; outcome: "procedural_failure" | null}
);
type OperatorEvidence = {
  version: 1;
  progress: null | {
    source: "authenticated_checkpoint" | "authenticated_final_report";
    assignments: Array<{
      assignment_id: string;
      checkpoint_state: "completed" | "pending" | "uncertain" | null;
      report_status: ReviewStatus | null;
    }>;
  };
  independent_review: IndependentReview[];
  truncated: boolean;
};
type CheckpointDenial = {
  version: 1;
  denial_id: string;              // 64 lowercase hex, copied from native status
  retryability: "not_retryable";
} & (
  | {reason: {family: "resume_checkpoint";
              denial: "integrity_failure" | "unsupported_lifecycle"};
     next_safe_operation: "inspect_authenticated_checkpoint"}
  | {reason: {family: "external_side_effect"; state: "ambiguous"};
     next_safe_operation: "reconcile_external_side_effect"}
);
type CorrectionAvailability = {
  available: boolean;
  reason: "native_live_registry" | "no_verified_live_native_target";
  assignments: Array<{
    assignment_id: string;
    eligible: boolean;
    reason: "eligible_to_request_native_steering" | "unsupported_runtime_or_role"
          | "unverified_or_ambiguous_identity";
    identity_sha256: string | null; // opaque fingerprint; no PID/argv/goal
  }>;
};
type OperatorStatusFields = {
  snapshot_generation: string;
  correction_target: CorrectionTarget;
  correction: CorrectionAvailability;
};
// Within the existing maco.available === true branch:
type NativeOperatorFields = {
  resume_gate_denial: CheckpointDenial | null;
  supported_next_action: "wait_for_native_status" | "resume_finalization"
    | "inspect_authenticated_checkpoint" | "reconcile_external_side_effect"
    | "inspect_final_report";
  operator_evidence: OperatorEvidence | null;
};
```

Arrays contain at most 64 rows; identifiers contain at most 128 token characters.
Saved attempt records are capped at 128 KiB to accommodate all bounded evidence
arrays; the existing 1 MiB response and 512 KiB list-page budgets still apply.
The producer allowlists fields; raw tasks, reviewer prose, logs, commands,
credentials and configuration do not enter this contract. The JSON Schema is
[workbench-operator-v1.schema.json](workbench-operator-v1.schema.json).

Native `supervise status` uses the existing authenticated finalized artifact
reader. Its Rust projector reads unfinished progress only from the existing
authenticated, structurally checked checkpoint reader. Active/locked or invalid
journals expose no checkpoint progress. There is no text-log parser or unsigned
sidecar fallback. Checkpoint completion is a durable execution fact, not review
acceptance. Final progress copies native traceability report statuses.

Review rows also survive a terminal run without a finalized artifact when the
authenticated checkpoint retains its normalized planned final report. This uses
the same recorded summary, with checkpoint progress still labeled
`authenticated_checkpoint`; it does not change `final_report_exists`, native
lifecycle, or task success. No unsigned child-report fallback exists.

Review rows copy normalized native auditor statuses and the corresponding
persisted effective lens verdict in `outcome`. Use `outcome` for the review
decision: native auditor `status: succeeded` can still have `outcome: reject`.
`qualified` requires bound recorded model-review evidence, matching lens/request
and scope, a parent-bound read-only non-delegating auditor, and a non-fake runtime.
Legacy rows without a recorded lens binding remain unqualified. An unqualified
succeeded row cannot supply an independent review indicator. Unqualified accept
or reject outcomes, and all fake-runtime outcomes, are suppressed as `null`.
`maco.source_report_success` is also `null` for fake or unknown runtimes.
These records are
historical evidence, never approval tokens; the producer does not reconstruct
`ReviewLensAggregate` authority after deserialization. Native admission, review,
merge and publication checks remain responsible for every mutation.

`supported_next_action` is a finite description, not an executable command or
permission. A native checkpoint denial takes precedence. `resume_finalization`
still requires a terminal service and native `resumable` status at retry time;
it cannot repeat Worker execution. A terminal service without an authenticated
final report has no task success or independent review inferred from its exit.

Correction submission adds a **required** `target` object, copied verbatim from
the selected refreshed status's `correction_target`:

```json
{"version":1,"command":"correction","run_id":"wb-00000000000000000000000000000000","assignment_id":"worker-1","request_id":"correct-1","text":"Keep the edit within the confirmed file.","target":{"run_id":"wb-00000000000000000000000000000000","native_run_id":"wb-00000000000000000000000000000000","attempt":1,"issue_sha256":null,"snapshot_generation":"sg-0000000000000000000000000000000000000000000000000000000000000000"}}
```

The sample IDs are illustrative and will be refused. Real targets require an
owned running unit, native active status, a unique current-run live registry row
with exact repository/process identity, the supported Grok ACP terminal Worker
argv/authority, and accessible native steering evidence. Foreign rows are
discarded; ambiguous or unverified rows are ineligible. Refreshing unchanged
facts publishes a new snapshot generation; the previous target becomes stale.
A new attempt, issue identity, native status or live process also invalidates
the target. Saved list results are observation history,
not dispatch authority.

Before reserving dispatch the producer compares the supplied binding with saved
status, rechecks unit/native/assignment facts, then compares the owner-state
revision under its existing run lock. Changed evidence returns
`stale_correction_target`; an observed ineligible assignment returns
`steering_unavailable`. Native steering reauthorizes again, including leased
admission. No correction overrides native refusal. The legacy corrective
`answer` form requires the same target; planning-question `answer` is unchanged.

Correction results use `outcome` (`pending`, `delivered`, `acknowledged`,
`refused`, `timed_out`, `lost_child`, `unknown`) and `steered`. Show acceptance of
corrective input only when `steered: true`, which requires an authoritative
matching native `ack`/`acknowledged` event. A synchronous submit response or zero
exit is insufficient. Repeating the exact request reconciles that action's
per-run native evidence without redispatch. Preserve the original target on
replay; a different payload under the same request ID conflicts.

Ordinary scoped issue submission is available without a prior failed run:

```json
{"version":1,"command":"start","request_id":"issue-43-scoped","issue":{"owner":"Example","repo":"Project","number":43},"scope":{"confirmed":true,"paths":["docs/reconnect.md"],"verification_target":"docs/reconnect.md","task":"Update `docs/reconnect.md`: append one final line that reads exactly `Use the saved run ID to read status.`. Do not change any other file."}}
```

`scope` is issue-only and has the same validation as a confirmed planning answer:
1–16 distinct existing tracked regular repository files, an explicit verification
target among them, and 1–4096 UTF-8 bytes of operator task. The repository must be
clean. Native `supervise plan` receives the **exact task bytes**, with no suffix or
issue prose. Its intact authored plan must cover exactly the confirmed files and
bind every assignment to a native existing-file or bounded code/test verification
contract. Tracked files, HEAD and branch are rechecked before submission. No contract means refusal,
not fabricated verification. The plan then enters ordinary native leased
admission and independent review. The frozen verified issue snapshot is persisted
separately as provenance. Scope changes form distinct starts and need a fresh
request ID; retries of identical starts retain their original snapshot.

Free-task starts likewise preserve their original UTF-8 goal bytes exactly.
Neither a free task nor scoped issue text becomes a shell command. URL-only issue
submission remains available, but does not claim qualified scope or verification.

Bounded code/test fixes use an explicit named check, including an ordinary
scoped start for a genuine issue or an authenticated planning `answer`:

```json
{"confirmed":true,"paths":["src/review.rs","src/supervise/acceptance.rs","src/supervise/tests/review_lens_evidence.rs"],"verification_target":"src/supervise/tests/review_lens_evidence.rs","task":"Fix the confirmed review lens regression within these three files and preserve the diagnostic.","check":{"kind":"operator_policy_command","command_sha256":"<SHA-256 of the exact configured command UTF-8 bytes>"}}
```

This additive answer/scope form permits 1–3 existing tracked regular files. The
check digest selects exactly one entry in the existing service
`--validation-policy` version-1 `commands` array. It never carries command text,
argv, a model, a runtime, or an override. No check is inferred from issue prose,
a filename, or the task. An omitted check retains the literal-file contract path;
a general code fix cannot claim to be a literal append.

The supported deterministic adapters are deliberately narrow: an absolute real
Cargo executable followed by `test --offline --locked --lib module::filter`, or absolute
Python 3 followed by `-I -B exact/target.py`. The Python target must equal the
confirmed verification target; Cargo requires an existing Rust target and a
module-qualified filter naming the target file stem (or its `_tests` module alias). Cargo must actually report at least one passing test;
zero selected tests cannot pass. Use a real toolchain executable rather than a
launcher whose behavior depends on its original symlink name. Other commands,
shell syntax and prose evaluators are refused. Operator policy remains private,
owner-controlled and outside the worktree. No policy is created or changed by
this feature.

Workbench submits a typed `bounded_code_change` request file to the existing
`maco supervise plan <FILE> --repo <REPO> --json` command. It preserves exact task
bytes, supplies only the confirmed scope and policy selector, and executes the
intact authored document with ordinary `supervise run`. Native lowering still
uses the frozen routing policy and its direct Worker or planning/Worker route;
this feature supplies no model/runtime selection. Builds without the feature
return `native_unsupported` with an upgrade instruction. The native request is:

```json
{"kind":"bounded_code_change","version":1,"paths":["src/review.rs"],"verification_target":"src/review.rs","task":"Fix the confirmed regression and its inline test.","command_sha256":"<exact configured command SHA-256>","validation_policy":"/private/operator/validation-policy.json"}
```

Rust policies must explicitly declare a standalone public dependency bundle;
there is no discovery or mounting of an operator's Cargo/Rustup home or shared
cache. For example (hash placeholders must be replaced with actual SHA-256):

```json
{"version":1,"commands":["/var/lib/maco/public-inputs/rust/toolchain/bin/cargo test --offline --locked --lib review::tests"],"cargo_dependencies":{"root":"/var/lib/maco/public-inputs/rust","non_sensitive":true,"manifest_sha256":"<SHA-256 of exact manifest.json bytes>"}}
```

The bundle's `manifest.json` has the exact shape
`{"files":{"vendor/crate/file":{"sha256":"<file SHA-256>","executable":false},"toolchain/bin/cargo":{"sha256":"<file SHA-256>","executable":true}}}`.
List every required regular file in a `cargo vendor --locked` directory (including
`.cargo-checksum.json` files), plus the native Cargo, rustc, rustdoc and complete
relocatable toolchain/sysroot under `toolchain/`. Include native build tools and
libraries needed by the selected crate: `toolchain/bin` is first in PATH, and
`toolchain/lib/pkgconfig`, `toolchain/lib`, `toolchain/include` provide the explicit
pkg-config, library and header search paths. For this repository that closure must
also satisfy native dependencies such as D-Bus; a registry cache alone is
insufficient. Relocatable `.pc` files and any compiler/tool wrappers must be
reviewed and pinned in the same manifest. Cargo must be the exact
`toolchain/bin/cargo` in this bundle; Rustup proxies and script wrappers do not
qualify. Preparing/vendoring this public closure is a separate operator action,
never an action inferred from a candidate or performed by this service. The
operator must review every listed file as non-sensitive before setting
`non_sensitive:true`. No host configs, credential files, sockets or caches belong
in the bundle. Paths must be canonical, outside the repository and ambient home;
symlinks and special files are refused. The manifest is limited to 16 MiB and
65,536 files, each at most 256 MiB and together at most 2 GiB.

Admission reacquires the manifest and all file hashes. Before dispatch the parent
copies only those pinned bytes into a fresh private directory, mounts the copy
read-only, and selects its native toolchain explicitly. Private Git control files
are also read-only to the target, preventing it from injecting Git config or hooks
into the parent's subsequent integrity capture. Cargo gets private
`CARGO_HOME`, `CARGO_TARGET_DIR`, HOME and TMP, cleared inherited compiler/wrapper
variables, and a parent-generated `--config` selecting the pinned vendored source.
The candidate must contain a lockfile and the approved argv must include both
`--offline` and `--locked`. No writable shared dependency or target cache is
exposed. Python policies omit `cargo_dependencies`. Existing Rust declarations
must be reauthored against this policy format and locked argv.

The emitted typed contract binds the base HEAD/tree, exact assignment roles and
task hashes, proposed files and target, policy bytes, command identity, direct
argv and executable bytes. Native loading and scheduler admission reacquire and
check that evidence; stale base/policy or a missing/mismatched declaration denies
dispatch. Clean-base checks ignore only the established untracked runtime roots
(such as `.maco/o2/runs`); staged/tracked runtime changes and user changes still
deny dispatch. Only notes beginning with `maco-preclaim-v1:` whose parsed
`verification_contract.kind` is exactly `bounded_code_change` select this contract.
This is a declaration of a check that must run, never a successful
check receipt.

After normal contained Worker execution, the parent captures the exact candidate
under its write lease. It records an authenticated pending receipt, executes the
named check in the existing isolated candidate validation sandbox with private
HOME/TMP and offline containment, and records the actual exit/timeout/containment
observation and materialized tree. Failed apply checks or `ApplyMode::None` refuse
preparation. Before command dispatch, the sandbox's diff binding, tree, raw file
bytes and executable modes must match the captured candidate; integrity is checked
again after execution. Candidate source is mounted read-only for the entire
command lifetime; HOME, temporary files and Cargo target output use the separate
private writable validation environment. Before/after hashes remain an additional
integrity check. Admission and the merge cleanliness gate share the same ownership
rules: only wholly untracked runtime state under `.maco`, `.maco-cache`,
`.agents/live`, `.agents/temp` and `.agents/storage` is exempt. Tracked or staged
changes there still block validation.
The command uses an empty host filesystem with explicit
read-only public OS tools and private run inputs; ambient home, credentials,
primary repository, shared writable caches, host sockets and network are absent.
The current isolated host view requires the native Linux backend and its public
Nix runtime support; unavailable containment fails closed. Candidate identity and trusted policy/executable bytes are checked
again. The receipt binds the run, contract and exact candidate; it enters the
parent's validation evidence before independent review. Missing, stale, failed
or unknown execution cannot authorize acceptance. Parent review still binds that
validation evidence and checks candidate integrity after review. Workbench apply
still requires its exact reviewed preview, matching operator policy and native
isolated validation before mutation. No acceptance or apply is inferred from a
service submission or command exit alone.

Policy identity acquisition currently requires Unix. Hosts without that support,
verified process containment, usable local Git, toolchains or independent review
refuse honestly; in particular this contract does not assert that a Windows
installation supports execution merely because Workbench can submit the typed
request. Primary-worktree execution, evidence-only re-audit and generated
follow-ups are outside this initial bounded path. A fresh genuine issue start
is supported without replaying any prior failed attempt. The real #1099 replay,
full builds and independent qualification remain separate operator work.

On usr-merged hosts, public roots use canonical `/usr/bin`, `/usr/lib`,
`/usr/lib64` and `/usr/include` directories where present. Only `/bin -> usr/bin`,
`/lib -> usr/lib` and `/lib64 -> usr/lib64` (or their absolute equivalents) receive
explicit read-only bindings from those same public sources. Link identity and
literal target are rechecked before release; effective bindings and mounted
source identity/read-only mode are verified. Other aliases, symlinked public
source roots, ambient configuration and extra host roots remain unsupported.
The strict empty view uses the existing verified read-only tmpfs root without a
competing `ProtectSystem` root remount; ordinary strict profiles retain their
existing root protection.

Parent qualification can run the deliberately explicit native process fixture:
`cargo test --offline --lib bounded_code_change_executes_positive_and_negative_isolated_test -- --ignored`.
It is an opt-in Python process fixture against a disposable repository; it
checks source writable-open refusal, private HOME/TMP writes, and both passing
and failing assertions. It constructs its receipt manually and checks review
binding material. It does not
qualify native scheduler admission, real Rust dependency resolution, authenticated
receipt retention, independent model review, or genuine issue replay. Those
operational paths require separate qualification. The fixture fails if isolation
is unavailable and remains ignored by default. Focused source regressions check
failed-apply refusal, exact materialization, runtime-aware cleanliness, typed
contract discrimination, and dependency pinning/staging without running models
or real projects.

The minimal runnable qualification path is the Python fixture above in a private
checkout with offline dependencies, local Git, `/usr/bin/python3`, verified native
Linux containment and the required trusted Nix runtime helpers on PATH. Run
`cargo test --offline --locked --lib bounded_code_change`,
`cargo test --offline --locked --lib bounded_cargo`,
`cargo test --offline --locked --lib public_system_`, and
`cargo test --offline --locked --lib dirty_primary_uses_admission` first, then
select the ignored Python fixture explicitly. A preparation error or Unknown
observation is a qualification failure, never a pass or a reason to relax the
profile. No model, scheduler run, real project or publication is needed for these
checks. The Cargo fixture below additionally requires the complete pinned bundle;
the tiny committed vendor package alone does not supply that closure.

The opt-in Rust process fixture is
`bounded_code_change_executes_locked_vendored_rust_fixture`. Prepare an
owner-private external policy with exactly
`<bundle>/toolchain/bin/cargo test --offline --locked --lib lib_tests::uses_vendored_dependency`,
set `MACO_BOUNDED_RUST_FIXTURE_POLICY` to that policy path, and include the
`tests/fixtures/bounded_rust/vendor` files and their exact hashes in its public
bundle manifest along with the complete toolchain. This tiny unpublished fixture
uses a synthetic package checksum consistent between its lockfile and vendored
checksum file. It checks actual positive/negative Cargo observations, exact
materialization and unchanged primary bytes; it does not fabricate a check
observation. It remains ignored unless explicitly selected with `--ignored` and
does not run a model or a real project. A successful fixture alone still does not
qualify scheduler admission, native authenticated receipt retention or independent
model review.
