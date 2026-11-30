//! Bounded projections from producer 9a556058642132cdcfdaa251a5dc1ccda42af26c.
//! No raw reports, command argv, journal text, or service diagnostic strings.
use super::{run_id, token};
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
            .all(|p| !["", ".", "..", ".git", ".maco"].contains(&p))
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
    sha256: String,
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
                || (self.state == "observed"
                    && self.evidence_available == Some(true)
                    && self.outcome.as_deref() == Some("acknowledged")))
    }
}
