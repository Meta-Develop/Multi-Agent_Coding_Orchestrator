//! Bounded projections from the Sessions producer and its Inbox extension.
//! No raw reports, command argv, journal text, or service diagnostic strings.
use super::{evidence::CorrectionTarget, run_id, token};
use serde::{Deserialize, Serialize};

pub(super) fn hash_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| hex(s, 64))
}
fn hex(s: &str, length: usize) -> bool {
    s.len() == length
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}
fn path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && (s.as_bytes()[0].is_ascii_alphanumeric() || s.starts_with('_'))
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        && s.split('/')
            .all(|p| !["", ".", "..", ".git", ".mars", ".maco"].contains(&p))
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanningAnswer {
    confirmed: bool,
    paths: Vec<String>,
    verification_target: String,
    task: String,
}
impl PlanningAnswer {
    pub(super) fn valid(&self) -> bool {
        self.confirmed
            && !self.task.trim().is_empty()
            && text(&self.task, 4096)
            && (1..=16).contains(&self.paths.len())
            && self.paths.iter().all(|p| path(p))
            && self
                .paths
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                == self.paths.len()
            && self.paths.contains(&self.verification_target)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Persistence {
    saved: bool,
    stage: String,
    error: String,
    execution_saved: Option<bool>,
}
impl Persistence {
    pub(super) fn valid(&self) -> bool {
        token(&self.stage) && token(&self.error)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueSnapshot {
    repository: String,
    number: u32,
    id: u64,
    url: String,
    updated_at: String,
    pub(super) sha256: String,
}
impl IssueSnapshot {
    pub(super) fn valid(&self) -> bool {
        let parts: Vec<_> = self.repository.split('/').collect();
        parts.len() == 2
            && super::valid_issue(&super::Issue {
                owner: parts[0].into(),
                repo: parts[1].into(),
                number: self.number,
            })
            && self.id > 0
            && self.id <= 9007199254740991
            && self.url
                == format!(
                    "https://github.com/{}/issues/{}",
                    self.repository, self.number
                )
            && hex(&self.sha256, 64)
            && self.updated_at.len() <= 64
            && time::OffsetDateTime::parse(
                &self.updated_at,
                &time::format_description::well_known::Rfc3339,
            )
            .is_ok()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanningQuestions {
    pub run_id: String,
    available: bool,
    native_agent_questions_available: bool,
    questions: Option<Vec<PlanningQuestion>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlanningQuestion {
    question_id: String,
    kind: String,
    native_run_id: String,
    observations: Vec<Observation>,
    prompt: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Observation {
    assignment_id: String,
    message: String,
    paths: Vec<String>,
}
impl PlanningQuestions {
    pub(super) fn valid(&self) -> bool {
        !self.native_agent_questions_available
            && match (&self.questions, self.available) {
                (None, false) => true,
                (Some(q), true) => {
                    !q.is_empty()
                        && q.len() <= 16
                        && q.iter().all(|q| {
                            hash_id(&q.question_id, "pq-")
                                && q.kind == "planning_clarification"
                                && run_id(&q.native_run_id)
                                && text(&q.prompt, 4096)
                                && q.observations.len() <= 128
                                && q.observations.iter().all(|o| {
                                    token(&o.assignment_id)
                                        && text(&o.message, 4096)
                                        && o.paths.len() <= 128
                                        && o.paths.iter().all(|p| text(p, 1024))
                                })
                        })
                }
                _ => false,
            }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CandidateBinding {
    version: u32,
    agent_id: String,
    primary_head: String,
    agent_head: String,
    merge_base: String,
    diff_oid: String,
}
impl CandidateBinding {
    fn valid(&self) -> bool {
        self.version == 1
            && token(&self.agent_id)
            && [
                &self.primary_head,
                &self.agent_head,
                &self.merge_base,
                &self.diff_oid,
            ]
            .iter()
            .all(|s| hex(s, 40))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ValidationFact {
    name: String,
    status: String,
    validates_candidate: bool,
    journal_bound: bool,
    command_sha256: String,
    journal_sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidatePreview {
    pub run_id: String,
    pub assignment_id: String,
    preview_id: String,
    source_binding: CandidateBinding,
    candidate_binding: Option<CandidateBinding>,
    source_matches_candidate: bool,
    source_review_eligible: bool,
    candidate_validation_status: String,
    native_validation_status: Option<String>,
    native_validation_evidence_status: Option<String>,
    native_validation_binding_status: Option<String>,
    validation_facts: Vec<ValidationFact>,
    diff: String,
    diff_truncated: bool,
    changed_paths: Vec<String>,
    apply_available: bool,
}
impl CandidatePreview {
    pub(super) fn valid(&self) -> bool {
        hash_id(&self.preview_id, "p-")
            && self.source_binding.valid()
            && self.source_binding.agent_id == self.assignment_id
            && self
                .candidate_binding
                .as_ref()
                .is_none_or(|b| b.valid() && b.agent_id == self.assignment_id)
            && (!self.source_matches_candidate
                || self.candidate_binding.as_ref() == Some(&self.source_binding))
            && ["pending", "unavailable"].contains(&self.candidate_validation_status.as_str())
            && [
                &self.native_validation_status,
                &self.native_validation_evidence_status,
                &self.native_validation_binding_status,
            ]
            .iter()
            .all(|s| s.as_ref().is_none_or(|v| token(v)))
            && text(&self.diff, 65536)
            && self.changed_paths.len() <= 256
            && self.changed_paths.iter().all(|p| text(p, 4096))
            && self.validation_facts.len() <= 64
            && self.validation_facts.iter().all(|f| {
                text(&f.name, 1024)
                    && ["historical_success", "unverified"].contains(&f.status.as_str())
                    && !f.validates_candidate
                    && hex(&f.command_sha256, 64)
                    && hex(&f.journal_sha256, 64)
            })
            && (!self.apply_available
                || (self.source_matches_candidate
                    && self.source_review_eligible
                    && !self.diff_truncated
                    && !self.changed_paths.is_empty()
                    && self.candidate_validation_status == "pending"))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub run_id: String,
    native_run_id: Option<String>,
    assignment_id: Option<String>,
    action_id: Option<String>,
    target: Option<CorrectionTarget>,
    state: String,
    command_exit_code: Option<i32>,
    applied: Option<bool>,
    review_bound: Option<bool>,
    review_binding_status: Option<String>,
    candidate_validation_status: Option<String>,
    native_status: Option<String>,
    pub preview_id: Option<String>,
    steered: Option<bool>,
    evidence_available: Option<bool>,
    outcome: Option<String>,
}
impl ActionOutcome {
    pub(super) fn valid_correction(&self, assignment: &str, target: &CorrectionTarget) -> bool {
        self.valid()
            && self.applied.is_none()
            && self.preview_id.is_none()
            && self.review_bound.is_none()
            && self.native_status.is_none()
            && self.candidate_validation_status.is_none()
            && self.target.as_ref() == Some(target)
            && self.native_run_id.as_ref() == Some(&target.native_run_id)
            && self.assignment_id.as_deref() == Some(assignment)
            && self.action_id.as_deref().is_some_and(token)
            && ["observed", "dispatch_uncertain"].contains(&self.state.as_str())
            && self.evidence_available.is_some()
            && self.steered.is_some()
            && self.outcome.as_deref().is_some_and(|s| {
                [
                    "pending",
                    "delivered",
                    "acknowledged",
                    "refused",
                    "timed_out",
                    "lost_child",
                    "unknown",
                ]
                .contains(&s)
            })
    }

    pub(super) fn valid(&self) -> bool {
        ["observed", "dispatch_uncertain", "not_started"].contains(&self.state.as_str())
            && [
                &self.review_binding_status,
                &self.candidate_validation_status,
                &self.native_status,
                &self.outcome,
            ]
            .iter()
            .all(|s| s.as_ref().is_none_or(|v| token(v)))
            && self.preview_id.as_ref().is_none_or(|v| hash_id(v, "p-"))
            && (self.applied != Some(true)
                || (self.state == "observed"
                    && self.command_exit_code == Some(0)
                    && self.native_status.as_deref() == Some("applied")
                    && self.preview_id.is_some()
                    && self.review_bound == Some(true)
                    && self.review_binding_status.as_deref() == Some("matched")
                    && self.candidate_validation_status.as_deref() == Some("passed")))
            && (self.steered != Some(true)
                || (self.evidence_available == Some(true)
                    && self.outcome.as_deref() == Some("acknowledged")))
    }
}

/// CI identity only. Provider titles, logs, URLs and commands never cross IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxObservation {
    pub project_path: String,
    repository: String,
    items: Vec<InboxItem>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FailedCheck {
    id: u64,
    conclusion: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InboxItem {
    pr: u32,
    requestable: bool,
    reason: String,
    head_sha: Option<String>,
    checks: Option<Vec<FailedCheck>>,
    observation_id: Option<String>,
    run_id: Option<String>,
    native_run_id: Option<String>,
    attempt: Option<u32>,
    assignment_id: Option<String>,
}
impl InboxObservation {
    pub(super) fn valid(&self) -> bool {
        let parts: Vec<_> = self.repository.split('/').collect();
        parts.len() == 2
            && super::valid_issue(&super::Issue {
                owner: parts[0].into(),
                repo: parts[1].into(),
                number: 1,
            })
            && self.items.len() <= 100
            && self
                .items
                .iter()
                .map(|i| i.pr)
                .collect::<std::collections::HashSet<_>>()
                .len()
                == self.items.len()
            && self.items.iter().all(|i| {
                (1..=2147483647).contains(&i.pr)
                    && [
                        "ready",
                        "ci_read_unavailable",
                        "ci_identity_mismatch",
                        "ci_permission_denied",
                        "ci_stale_head",
                        "ci_protected_ref",
                        "ci_no_failure",
                        "ci_ownership_unavailable",
                    ]
                    .contains(&i.reason.as_str())
                    && i.head_sha.as_ref().is_none_or(|s| hex(s, 40))
                    && i.checks.as_ref().is_none_or(|checks| {
                        !checks.is_empty()
                            && checks.len() <= 100
                            && checks
                                .iter()
                                .map(|c| c.id)
                                .collect::<std::collections::HashSet<_>>()
                                .len()
                                == checks.len()
                            && checks.iter().all(|c| {
                                c.id > 0
                                    && c.id <= 9007199254740991
                                    && [
                                        "failure",
                                        "timed_out",
                                        "action_required",
                                        "startup_failure",
                                    ]
                                    .contains(&c.conclusion.as_str())
                            })
                    })
                    && if i.requestable {
                        i.reason == "ready"
                            && i.head_sha.is_some()
                            && i.checks.is_some()
                            && i.observation_id.as_ref().is_some_and(|s| hash_id(s, "ci-"))
                            && i.run_id.as_ref().is_some_and(|s| run_id(s))
                            && i.native_run_id.as_ref().is_some_and(|s| run_id(s))
                            && i.attempt.is_some_and(|a| a > 0)
                            && i.assignment_id.as_ref().is_some_and(|s| token(s))
                    } else {
                        i.reason != "ready" && i.observation_id.is_none()
                    }
            })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxRevision {
    pub project_path: String,
    pub observation_id: String,
    pub state: String,
    pub run: super::SessionRun,
}
