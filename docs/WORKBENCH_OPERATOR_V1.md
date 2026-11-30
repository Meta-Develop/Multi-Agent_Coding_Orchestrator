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
bind every assignment to a native existing-file verification contract. Tracked
files, HEAD and branch are rechecked before submission. No contract means refusal,
not fabricated verification. The plan then enters ordinary native leased
admission and independent review. The frozen verified issue snapshot is persisted
separately as provenance. Scope changes form distinct starts and need a fresh
request ID; retries of identical starts retain their original snapshot.

Free-task starts likewise preserve their original UTF-8 goal bytes exactly.
Neither a free task nor scoped issue text becomes a shell command. URL-only issue
submission remains available, but does not claim qualified scope or verification.
