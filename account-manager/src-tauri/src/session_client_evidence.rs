//! Additive operator evidence v1 from producer e1110ca4. No raw native reports.
use super::{actions::hash_id, run_id, token, SessionRun};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CorrectionTarget {
    pub run_id: String,
    pub native_run_id: String,
    pub attempt: u32,
    #[serde(deserialize_with = "required_nullable_hash")]
    pub issue_sha256: Option<String>,
    pub snapshot_generation: String,
}
fn required_nullable_hash<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
pub(super) fn present_evidence<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<OperatorEvidence>>, D::Error> {
    Option::<OperatorEvidence>::deserialize(d).map(Some)
}
impl CorrectionTarget {
    pub(super) fn valid(&self) -> bool {
        run_id(&self.run_id)
            && run_id(&self.native_run_id)
            && (1..=2147483647).contains(&self.attempt)
            && self.issue_sha256.as_ref().is_none_or(|s| hash_id(s, ""))
            && hash_id(&self.snapshot_generation, "sg-")
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrectionAssignment {
    assignment_id: String,
    eligible: bool,
    reason: String,
    identity_sha256: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrectionAvailability {
    available: bool,
    reason: String,
    assignments: Vec<CorrectionAssignment>,
}
impl CorrectionAvailability {
    fn valid(&self) -> bool {
        self.reason
            == if self.available {
                "native_live_registry"
            } else {
                "no_verified_live_native_target"
            }
            && self.assignments.len() <= 64
            && (self.available || self.assignments.is_empty())
            && unique(self.assignments.iter().map(|r| r.assignment_id.as_str()))
            && self.assignments.iter().all(|r| {
                token(&r.assignment_id)
                    && match r.reason.as_str() {
                        "eligible_to_request_native_steering" => {
                            r.eligible && r.identity_sha256.as_ref().is_some_and(|s| hash_id(s, ""))
                        }
                        "unsupported_runtime_or_role" => {
                            !r.eligible
                                && r.identity_sha256.as_ref().is_some_and(|s| hash_id(s, ""))
                        }
                        "unverified_or_ambiguous_identity" => {
                            !r.eligible && r.identity_sha256.is_none()
                        }
                        _ => false,
                    }
            })
    }
}
fn unique<'a>(items: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = std::collections::HashSet::new();
    items.into_iter().all(|s| seen.insert(s))
}
fn evidence_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn review_status(s: &str) -> bool {
    ["pending", "succeeded", "failed", "rejected", "missing"].contains(&s)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignmentProgress {
    assignment_id: String,
    checkpoint_state: Option<String>,
    report_status: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    source: String,
    assignments: Vec<AssignmentProgress>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndependentReview {
    assignment_id: String,
    auditor_id: String,
    qualified: bool,
    status: String,
    rejection_kind: Option<String>,
    outcome: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorEvidence {
    version: u32,
    progress: Option<Progress>,
    independent_review: Vec<IndependentReview>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    weekly_quota_warnings: Vec<String>,
    truncated: bool,
}
impl OperatorEvidence {
    fn valid(&self, simulated: bool) -> bool {
        self.version == 1
            && self.weekly_quota_warnings.len() <= 16
            && self.weekly_quota_warnings.iter().all(|message| {
                message.len() <= 640
                    && message.starts_with("Weekly account allowance exhausted for runtime ")
                    && message.bytes().all(|byte| (b' '..=b'~').contains(&byte))
            })
            && self.progress.as_ref().is_none_or(|p| {
                p.assignments.len() <= 64
                    && unique(p.assignments.iter().map(|r| r.assignment_id.as_str()))
                    && p.assignments.iter().all(|r| {
                        evidence_id(&r.assignment_id)
                            && match p.source.as_str() {
                                "authenticated_checkpoint" => {
                                    r.report_status.is_none()
                                        && r.checkpoint_state.as_deref().is_some_and(|s| {
                                            ["completed", "pending", "uncertain"].contains(&s)
                                        })
                                }
                                "authenticated_final_report" => {
                                    r.checkpoint_state.is_none()
                                        && r.report_status.as_deref().is_none_or(review_status)
                                }
                                _ => false,
                            }
                    })
                    && ["authenticated_checkpoint", "authenticated_final_report"]
                        .contains(&p.source.as_str())
            })
            && self.independent_review.len() <= 64
            && self.independent_review.iter().all(|r| {
                evidence_id(&r.assignment_id)
                    && evidence_id(&r.auditor_id)
                    && review_status(&r.status)
                    && r.rejection_kind
                        .as_deref()
                        .is_none_or(|s| ["implementation_defect", "evidence_quality"].contains(&s))
                    && if r.qualified {
                        !simulated && matches!(r.outcome.as_deref(), Some("accept" | "reject"))
                    } else {
                        r.outcome.is_none()
                            || (!simulated && r.outcome.as_deref() == Some("procedural_failure"))
                    }
            })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum DenialReason {
    ResumeCheckpoint { denial: String },
    ExternalSideEffect { state: String },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointDenial {
    version: u32,
    denial_id: String,
    retryability: String,
    reason: DenialReason,
    next_safe_operation: String,
}
impl CheckpointDenial {
    fn valid(&self) -> bool {
        self.version == 1
            && hash_id(&self.denial_id, "")
            && self.retryability == "not_retryable"
            && match &self.reason {
                DenialReason::ResumeCheckpoint { denial } => {
                    ["integrity_failure", "unsupported_lifecycle"].contains(&denial.as_str())
                        && self.next_safe_operation == "inspect_authenticated_checkpoint"
                }
                DenialReason::ExternalSideEffect { state } => {
                    state == "ambiguous"
                        && self.next_safe_operation == "reconcile_external_side_effect"
                }
            }
    }
}
pub(super) fn valid_run(run: &SessionRun) -> bool {
    let binding = match (
        &run.snapshot_generation,
        &run.correction_target,
        &run.correction,
    ) {
        (None, None, None) => true, // Public older service status remains readable.
        (Some(g), Some(t), Some(c)) => {
            t.valid()
                && c.valid()
                && g == &t.snapshot_generation
                && t.run_id == run.run_id
                && Some(&t.native_run_id) == run.native_run_id.as_ref()
                && t.attempt == run.attempt
                && t.issue_sha256.as_deref() == run.issue.as_ref().map(|i| i.sha256.as_str())
                && (!c.assignments.iter().any(|a| a.eligible)
                    || (matches!(run.state, super::RunState::Running)
                        && !run.terminal
                        && run.mars.available
                        && matches!(run.mars.lifecycle, Some(super::Lifecycle::Active))))
        }
        _ => false,
    };
    let m = &run.mars;
    let expected_next = m
        .resume_gate_denial
        .as_ref()
        .map(|d| d.next_safe_operation.as_str())
        .or_else(|| match m.lifecycle.as_ref()? {
            super::Lifecycle::Active => Some("wait_for_native_status"),
            super::Lifecycle::Interrupted => Some("inspect_authenticated_checkpoint"),
            super::Lifecycle::Uncertain => Some("reconcile_external_side_effect"),
            super::Lifecycle::Resumable => Some("resume_finalization"),
            super::Lifecycle::Finalized => Some("inspect_final_report"),
        });
    binding
        && m.operator_evidence
            .as_ref()
            .and_then(|e| e.as_ref())
            .is_none_or(|e| m.available && e.valid(m.runtime.as_deref() == Some("fake")))
        && m.resume_gate_denial.as_ref().is_none_or(|d| {
            m.available
                && d.valid()
                && matches!(
                    m.lifecycle,
                    Some(super::Lifecycle::Interrupted | super::Lifecycle::Uncertain)
                )
                && m.supported_next_action.as_ref() == Some(&d.next_safe_operation)
        })
        && m.supported_next_action
            .as_deref()
            .is_none_or(|s| m.available && Some(s) == expected_next)
        && (m.operator_evidence.is_none()
            || m.runtime.as_deref() != Some("fake")
            || m.source_report_success.is_none())
}
