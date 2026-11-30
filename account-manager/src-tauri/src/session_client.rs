//! Fixed, bounded OS-SSH / explicit WSL transport for the operator workbench v1 protocol.
//! No endpoint, executable, argv, environment, or shell text comes from IPC.
use serde::{Deserialize, Serialize};
#[path = "session_client_actions.rs"]
mod actions;
use actions::*;
#[path = "session_client_evidence.rs"]
mod evidence;
use evidence::*;
use std::io::Read;
#[cfg(all(test, unix))]
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(all(test, unix))]
use std::time::Instant;

const MAX_INPUT: usize = 1024 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(45);
pub(crate) const SESSION_PROGRAM: &str = "maco-workbench-session";
pub(crate) const SSH_ARGS: &[&str] = &[
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "ServerAliveInterval=10",
    "-o",
    "ServerAliveCountMax=2",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
    "maco-workbench",
    SESSION_PROGRAM,
];
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issue {
    pub owner: String,
    pub repo: String,
    pub number: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRequest {
    InboxScan {
        project_path: String,
    },
    InboxRevision {
        project_path: String,
        observation_id: String,
        request_id: String,
    },
    Start {
        request_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        task: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        issue: Option<Issue>,
        #[serde(skip_serializing_if = "Option::is_none")]
        scope: Option<PlanningAnswer>,
    },
    Questions {
        run_id: String,
    },
    Preview {
        run_id: String,
        assignment_id: String,
    },
    Retry {
        run_id: String,
        request_id: String,
    },
    Review {
        run_id: String,
        request_id: String,
        assignment_id: String,
    },
    Correction {
        run_id: String,
        request_id: String,
        assignment_id: String,
        text: String,
        target: CorrectionTarget,
    },
    Answer {
        run_id: String,
        request_id: String,
        question_id: String,
        answer: PlanningAnswer,
    },
    Apply {
        run_id: String,
        request_id: String,
        preview_id: String,
    },
    List {
        #[serde(skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    Status {
        run_id: String,
    },
    Cancel {
        run_id: String,
    },
}

#[derive(Debug, Serialize, PartialEq)]
pub struct SessionError {
    pub code: String,
    pub message: String,
    pub ambiguous: bool,
    pub run_id: Option<String>,
    pub persistence: Option<Box<Persistence>>,
}
pub(crate) fn failure(code: &str, message: &str, ambiguous: bool) -> SessionError {
    SessionError {
        code: code.into(),
        message: message.into(),
        ambiguous,
        run_id: None,
        persistence: None,
    }
}
fn invalid() -> SessionError {
    failure(
        "invalid_request",
        "Use a scoped issue or a task of 1–65536 UTF-8 bytes and valid session identifiers.",
        false,
    )
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub(crate) fn service_id(s: &str) -> bool {
    hash_id(s, "s-")
}
fn run_id(s: &str) -> bool {
    s.len() == 35
        && s.starts_with("wb-")
        && s[3..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_issue(issue: &Issue) -> bool {
    let owner = issue.owner.as_bytes();
    let repo = issue.repo.as_bytes();
    !owner.is_empty()
        && owner.len() <= 39
        && owner[0].is_ascii_alphanumeric()
        && owner[owner.len() - 1].is_ascii_alphanumeric()
        && owner
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && !repo.is_empty()
        && repo.len() <= 100
        && (repo[0].is_ascii_alphanumeric() || repo[0] == b'_')
        && repo
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        && (1..=2147483647).contains(&issue.number)
}
impl SessionRequest {
    fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let valid = match self {
            Self::InboxScan { project_path } => {
                !project_path.is_empty()
                    && project_path.len() <= 4096
                    && !project_path.chars().any(char::is_control)
            }
            Self::InboxRevision {
                project_path,
                observation_id,
                request_id,
            } => {
                !project_path.is_empty()
                    && project_path.len() <= 4096
                    && !project_path.chars().any(char::is_control)
                    && hash_id(observation_id, "ci-")
                    && token(request_id)
            }
            Self::Start {
                request_id,
                task,
                issue,
                scope,
            } => {
                token(request_id)
                    && scope.as_ref().is_none_or(|s| issue.is_some() && s.valid())
                    && match (task, issue) {
                        (Some(text), None) => {
                            !text.trim().is_empty() && !text.contains('\0') && text.len() <= 65536
                        }
                        (None, Some(i)) => valid_issue(i),
                        _ => false,
                    }
            }
            Self::Questions { run_id: id } => run_id(id),
            Self::Preview {
                run_id: id,
                assignment_id,
            } => run_id(id) && token(assignment_id),
            Self::Retry {
                run_id: id,
                request_id,
            } => run_id(id) && token(request_id),
            Self::Review {
                run_id: id,
                request_id,
                assignment_id,
            } => run_id(id) && token(request_id) && token(assignment_id),
            Self::Correction {
                run_id: id,
                request_id,
                assignment_id,
                text,
                target,
            } => {
                run_id(id)
                    && token(request_id)
                    && token(assignment_id)
                    && !text.trim().is_empty()
                    && !text.contains('\0')
                    && text.len() <= 4096
                    && target.valid()
                    && &target.run_id == id
            }
            Self::Answer {
                run_id: id,
                request_id,
                question_id,
                answer,
            } => run_id(id) && token(request_id) && hash_id(question_id, "pq-") && answer.valid(),
            Self::Apply {
                run_id: id,
                request_id,
                preview_id,
            } => run_id(id) && token(request_id) && hash_id(preview_id, "p-"),
            Self::List { after, limit } => {
                after.as_ref().is_none_or(|id| run_id(id))
                    && limit.is_none_or(|n| (1..=100).contains(&n))
            }
            Self::Status { run_id: id } | Self::Cancel { run_id: id } => run_id(id),
        };
        if !valid {
            return Err(invalid());
        }
        let mut value = serde_json::to_value(self).map_err(|_| invalid())?;
        value["version"] = 1.into();
        let bytes = serde_json::to_vec(&value).map_err(|_| invalid())?;
        if bytes.len() > MAX_INPUT {
            return Err(invalid());
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    Exited,
    Failed,
    Stopped,
    Unknown,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKind {
    PlanningClarification,
    Task,
    Issue,
    Review,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Active,
    Interrupted,
    Uncertain,
    Resumable,
    Finalized,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacoStatus {
    pub available: bool,
    pub lifecycle: Option<Lifecycle>,
    pub command_exit_code: Option<i32>,
    pub final_report_exists: Option<bool>,
    pub source_report_success: Option<bool>,
    pub runtime: Option<String>,
    #[serde(
        default,
        deserialize_with = "evidence::present_evidence",
        skip_serializing_if = "Option::is_none"
    )]
    pub operator_evidence: Option<Option<OperatorEvidence>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_gate_denial: Option<CheckpointDenial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_next_action: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRun {
    pub run_id: String,
    pub native_run_id: Option<String>,
    pub freshness: Option<String>,
    pub snapshot_generation: Option<String>,
    pub correction_target: Option<CorrectionTarget>,
    pub correction: Option<CorrectionAvailability>,
    pub observed_at: Option<f64>,
    pub maco_observed_at: Option<f64>,
    pub enrichment_discarded: Option<String>,
    pub persistence: Option<Persistence>,
    pub issue: Option<IssueSnapshot>,
    pub kind: RunKind,
    pub attempt: u32,
    pub state: RunState,
    pub terminal: bool,
    pub active_state: Option<String>,
    pub sub_state: Option<String>,
    pub service_result: Option<String>,
    pub exec_main_code: Option<String>,
    pub exec_main_status: Option<String>,
    pub submission_exit_code: Option<i32>,
    pub stop_confirmed: Option<bool>,
    pub maco: MacoStatus,
    pub created_at: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub start: bool,
    pub cancel: bool,
    pub correction: bool,
    pub retry: bool,
    pub review: bool,
    pub publication: bool,
    pub questions: bool,
    pub answer: bool,
    pub preview: bool,
    pub apply: bool,
}
#[derive(Deserialize)]
struct WireCapabilities {
    start: Option<String>,
    questions: Option<String>,
    answer: Option<String>,
    answer_verification: Option<String>,
    preview: Option<String>,
    apply: Option<String>,
    cancel: Option<String>,
    correction: Option<String>,
    retry: Option<String>,
    review: Option<String>,
    publication: Option<bool>,
}
impl WireCapabilities {
    fn project(self) -> Capabilities {
        // Recognize exact protocol values; never forward arbitrary server strings.
        let _ = self.publication;
        Capabilities {
            start: matches!(self.start.as_deref(), Some("operator_task_or_scoped_github_issue" | "operator_task_or_bound_public_github_issue_immutable_snapshot")),
            questions: self.questions.as_deref() == Some("authenticated_preclaim_planning_clarifications_only"),
            answer: self.answer.as_deref() == Some("confirmed_scoped_planning_new_attempt_normal_native_admission") && self.answer_verification.as_deref() == Some("native_typed_existing_file_contracts_required"),
            preview: self.preview.as_deref() == Some("native_candidate_diff_historical_facts_and_pending_validation"),
            apply: self.apply.as_deref() == Some("exact_stored_preview_trusted_policy_native_candidate_validation_direct_worker_only"),
            cancel: self.cancel.as_deref() == Some("stop_only_this_run_unit_and_its_cgroup"),
            correction: self.correction.as_deref() == Some("native_steer_grok_acp_exact_live_worker_evidence_required"),
            retry: self.retry.as_deref()
                == Some("authenticated_safe_finalization_only_not_worker_reexecution"),
            review: self.review.as_deref()
                == Some("evidence_only_reaudit_of_authenticated_source_assignment"),
            publication: false,
        }
    }
}
#[derive(Deserialize)]
#[serde(untagged)]
enum WireResult {
    Inbox(InboxObservation),
    InboxRevision(Box<InboxRevision>),
    Run(Box<SessionRun>),
    Questions(PlanningQuestions),
    Preview(Box<CandidatePreview>),
    Action(Box<ActionOutcome>),
    List {
        runs: Vec<SessionRun>,
        next_after: Option<String>,
    },
}
#[derive(Deserialize)]
struct WireError {
    code: String,
    run_id: Option<String>,
    persistence: Option<Persistence>,
}
#[derive(Deserialize)]
struct WireResponse {
    service_id: Option<String>,
    version: u32,
    ok: bool,
    result: Option<WireResult>,
    error: Option<WireError>,
    capabilities: WireCapabilities,
}
#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub runs: Vec<SessionRun>,
    pub inbox: Option<InboxObservation>,
    pub inbox_revision: Option<InboxRevision>,
    pub capabilities: Capabilities,
    pub questions: Option<PlanningQuestions>,
    pub preview: Option<CandidatePreview>,
    pub action: Option<ActionOutcome>,
    pub next_after: Option<String>,
    pub route_preference_saved: bool,
    pub binding: Option<crate::session_routes::SessionBinding>,
    #[serde(skip)]
    service_id: Option<String>,
}
fn bad_response() -> SessionError {
    failure("invalid_response", "The workbench returned an invalid response. Dispatch may be unconfirmed; reconnect using the same request.", true)
}
fn decode(
    bytes: &[u8],
    exit: Option<i32>,
    request: &SessionRequest,
) -> Result<SessionResponse, SessionError> {
    if exit == Some(255) {
        return Err(failure("ssh_failed", "SSH could not complete the exchange. Check the configured alias, noninteractive access, and verified host key; reconnect using the same request.", true));
    }
    if bytes.len() > MAX_OUTPUT {
        return Err(bad_response());
    }
    let wire: WireResponse = serde_json::from_slice(bytes).map_err(|_| bad_response())?;
    if wire.service_id.as_ref().is_some_and(|id| !service_id(id)) {
        return Err(bad_response());
    }
    if wire.version != 1 || wire.ok != wire.error.is_none() || wire.ok != wire.result.is_some() {
        return Err(bad_response());
    }
    if let Some(error) = wire.error {
        if exit != Some(1) {
            return Err(bad_response());
        }
        let message = match error.code.as_str() {
            "prepared_route_unavailable" => "This Linux user has no reachable legacy wrapper or prepared Sessions entry. Use Sessions setup to preview an existing project, then explicitly confirm.",
            "prepared_route_unsafe" | "invalid_prepared_state" | "setup_incomplete" => "The prepared user entry is unsafe or incomplete. Preserve its data and verify the Linux operator setup; no session command was dispatched by this entry.",
            "service_mismatch" => "The selected service no longer matches the verified request domain. Preserve the original request; no action was replayed.",
            "ci_stale_head" | "ci_stale_owner" => "The PR head, failed checks, or immutable owning attempt changed. Refresh Inbox and inspect the new evidence.",
            "ci_protected_ref" => "The PR head is protected, default, stale, or its protection could not be verified.",
            "ci_permission_denied" => "Backend repository permission does not allow revision intake.",
            "ci_read_unavailable" | "ci_identity_mismatch" | "ci_ownership_unavailable" | "ci_no_failure" | "ci_unknown_observation" => "Verified failed-check evidence or exact owning source assignment is unavailable in this workspace. Refresh Inbox.",
            "stale_identity" => "The installed configuration or repository identity changed. Resolve existing runs with the operator tools.",
            "stale_unit" | "uncertain_unit" => "The service could not verify the run unit identity; operator investigation is required.",
            "persistence_failed" => "The service could not save its dispatch reservation. No submission was attempted. Restore service storage before retrying the original request.",
            "persistence_unavailable" => "The Linux operator needs an existing lingering systemd user manager.",
            "repository_mismatch" => "The issue does not match the operator's configured repository.",
            "idempotency_conflict" => "This request ID is already bound to different input. Preserve the original request and investigate.",
            "unknown_run" => "This run is not owned by the configured service state domain.",
            "command_timeout" | "submission_timeout" => "The remote command timed out. Reconnect using the same request ID; do not submit a replacement.",
            "retry_unavailable" => "Safe finalization is unavailable. The service requires a terminal run and an authenticated resumable checkpoint. Never resume an unverifiable checkpoint.",
            "stale_question" | "already_answered" => "The planning question changed or was already answered. Refresh questions and confirm the current scope.",
            "invalid_answer" | "invalid_scope" | "planning_scope_mismatch" | "planning_verification_missing" => "The service declined the scoped answer. Confirm existing tracked files and a native verification target; no gate override is available.",
            "invalid_request" | "invalid_fields" | "unsupported_command" => "The service refused this request or does not support this contract. No older request form will be substituted.",
            "changed_repository" => "The repository changed during scoped planning. No service was submitted; inspect it before confirming a new task.",
            "stale_correction_target" => "The correction target changed. Refresh status and select an eligible assignment again; the previous request was refused.",
            "steering_unavailable" | "runtime_unsupported" => "No exact eligible live Grok ACP Worker could consume this correction. Native agent questions and gate approvals are unavailable.",
            "changed_evidence" | "changed_head" | "changed_branch" | "unknown_preview" | "apply_unavailable" => "The reviewed candidate or its authority is unavailable or changed. Refresh the preview and explicitly confirm its new identity.",
            "native_unsupported" | "source_unavailable" | "preview_unavailable" | "review_unavailable" | "planning_unavailable" => "The installed service cannot provide the required authenticated native evidence. Use the prepared operator tools to investigate.",
            "issue_content_unavailable" | "issue_lookup_timeout" | "issue_too_large" | "issue_identity_mismatch" | "issue_is_pull_request" | "issue_redirect_refused" | "invalid_issue_response" => "The service could not verify a bounded public GitHub issue snapshot. Private issues, pull requests, and redirects are unsupported.",
            "state_busy" => "The service state is busy. Refresh observations; do not replace request identities or replay uncertain actions.",
            "operator_required" => "The selected workbench must use a non-root Linux operator installation.",
            _ => "The workbench refused the operation. Check the approved installation and configuration with operator tools.",
        };
        // Error codes are projected from an allowlist, never raw messages/diagnostics.
        let code = match error.code.as_str() {
            "prepared_route_unavailable"
            | "prepared_route_unsafe"
            | "invalid_prepared_state"
            | "setup_incomplete"
            | "service_mismatch"
            | "ci_stale_head"
            | "ci_stale_owner"
            | "ci_protected_ref"
            | "ci_permission_denied"
            | "ci_read_unavailable"
            | "ci_identity_mismatch"
            | "ci_ownership_unavailable"
            | "ci_no_failure"
            | "ci_unknown_observation"
            | "stale_identity"
            | "stale_unit"
            | "uncertain_unit"
            | "persistence_failed"
            | "persistence_unavailable"
            | "repository_mismatch"
            | "idempotency_conflict"
            | "unknown_run"
            | "command_timeout"
            | "submission_timeout"
            | "operator_required"
            | "retry_unavailable"
            | "stale_question"
            | "already_answered"
            | "invalid_answer"
            | "invalid_scope"
            | "planning_scope_mismatch"
            | "planning_verification_missing"
            | "invalid_request"
            | "invalid_fields"
            | "unsupported_command"
            | "changed_repository"
            | "stale_correction_target"
            | "steering_unavailable"
            | "runtime_unsupported"
            | "changed_evidence"
            | "changed_head"
            | "changed_branch"
            | "unknown_preview"
            | "apply_unavailable"
            | "native_unsupported"
            | "source_unavailable"
            | "preview_unavailable"
            | "review_unavailable"
            | "planning_unavailable"
            | "issue_content_unavailable"
            | "issue_lookup_timeout"
            | "issue_too_large"
            | "issue_identity_mismatch"
            | "issue_is_pull_request"
            | "issue_redirect_refused"
            | "invalid_issue_response"
            | "state_busy" => error.code,
            _ => "remote_refused".into(),
        };
        return Err(SessionError {
            code: code.clone(),
            message: message.into(),
            ambiguous: !code.starts_with("ci_")
                && !matches!(
                    code.as_str(),
                    "prepared_route_unavailable"
                        | "prepared_route_unsafe"
                        | "invalid_prepared_state"
                        | "setup_incomplete"
                        | "service_mismatch"
                        | "persistence_failed"
                        | "retry_unavailable"
                        | "stale_question"
                        | "already_answered"
                        | "invalid_answer"
                        | "invalid_scope"
                        | "planning_scope_mismatch"
                        | "planning_verification_missing"
                        | "invalid_request"
                        | "invalid_fields"
                        | "unsupported_command"
                        | "changed_repository"
                        | "stale_correction_target"
                        | "steering_unavailable"
                        | "runtime_unsupported"
                        | "changed_evidence"
                        | "changed_head"
                        | "changed_branch"
                        | "unknown_preview"
                        | "apply_unavailable"
                        | "native_unsupported"
                        | "source_unavailable"
                        | "preview_unavailable"
                        | "review_unavailable"
                        | "planning_unavailable"
                        | "repository_mismatch"
                        | "issue_content_unavailable"
                        | "issue_lookup_timeout"
                        | "issue_too_large"
                        | "issue_identity_mismatch"
                        | "issue_is_pull_request"
                        | "issue_redirect_refused"
                        | "invalid_issue_response"
                ),
            run_id: error.run_id.filter(|id| run_id(id)),
            persistence: match error.persistence {
                Some(p) if p.valid() => Some(Box::new(p)),
                Some(_) => return Err(bad_response()),
                None => None,
            },
        });
    }
    if exit != Some(0) {
        return Err(bad_response());
    }
    let mut inbox = None;
    let mut inbox_revision = None;
    let mut questions = None;
    let mut preview = None;
    let mut action = None;
    let mut next_after = None;
    let runs = match (request, wire.result) {
        (SessionRequest::InboxScan { project_path }, Some(WireResult::Inbox(value)))
            if &value.project_path == project_path && value.valid() =>
        {
            inbox = Some(value);
            vec![]
        }
        (
            SessionRequest::InboxRevision {
                project_path,
                observation_id,
                ..
            },
            Some(WireResult::InboxRevision(value)),
        ) if &value.project_path == project_path
            && &value.observation_id == observation_id
            && hash_id(&value.observation_id, "ci-")
            && value.state == "submitted_unconfirmed" =>
        {
            let runs = vec![value.run.clone()];
            inbox_revision = Some(*value);
            runs
        }
        (SessionRequest::Questions { run_id: id }, Some(WireResult::Questions(value)))
            if &value.run_id == id && value.valid() =>
        {
            questions = Some(value);
            vec![]
        }
        (
            SessionRequest::Preview {
                run_id: id,
                assignment_id,
            },
            Some(WireResult::Preview(value)),
        ) if &value.run_id == id && &value.assignment_id == assignment_id && value.valid() => {
            preview = Some(*value);
            vec![]
        }
        (
            SessionRequest::Apply {
                run_id: id,
                preview_id,
                ..
            },
            Some(WireResult::Action(value)),
        ) if &value.run_id == id
            && value.preview_id.as_ref() == Some(preview_id)
            && value.valid() =>
        {
            action = Some(*value);
            vec![]
        }
        (
            SessionRequest::Correction {
                run_id: id,
                assignment_id,
                target,
                ..
            },
            Some(WireResult::Action(value)),
        ) if &value.run_id == id && value.valid_correction(assignment_id, target) => {
            action = Some(*value);
            vec![]
        }
        (
            SessionRequest::List { after, limit },
            Some(WireResult::List {
                runs,
                next_after: cursor,
            }),
        ) => {
            if runs.len() > limit.unwrap_or(100) as usize
                || runs.windows(2).any(|pair| pair[0].run_id >= pair[1].run_id)
                || runs
                    .first()
                    .is_some_and(|run| after.as_ref().is_some_and(|id| &run.run_id <= id))
                || cursor.as_ref().is_some_and(|id| {
                    !run_id(id) || runs.last().is_none_or(|run| &run.run_id != id)
                })
            {
                return Err(bad_response());
            }
            next_after = cursor;
            runs
        }
        (
            SessionRequest::Start { .. }
            | SessionRequest::Status { .. }
            | SessionRequest::Cancel { .. }
            | SessionRequest::Answer { .. }
            | SessionRequest::Retry { .. }
            | SessionRequest::Review { .. },
            Some(WireResult::Run(run)),
        ) => vec![*run],
        _ => return Err(bad_response()),
    };
    for run in &runs {
        if !evidence::valid_run(run)
            || !run_id(&run.run_id)
            || run.native_run_id.as_ref().is_some_and(|id| !run_id(id))
            || run.issue.as_ref().is_some_and(|i| !i.valid())
            || run.persistence.as_ref().is_some_and(|p| !p.valid())
            || run
                .freshness
                .as_ref()
                .is_some_and(|s| !["saved_snapshot", "refreshed"].contains(&s.as_str()))
            || run
                .enrichment_discarded
                .as_ref()
                .is_some_and(|s| s != "observation_changed")
            || [run.observed_at, run.maco_observed_at]
                .iter()
                .flatten()
                .any(|n| !n.is_finite() || *n < 0.0 || *n > 253402300799.0)
            || run.attempt == 0
            || matches!(request, SessionRequest::Status { run_id } | SessionRequest::Cancel { run_id } | SessionRequest::Retry { run_id, .. } | SessionRequest::Answer { run_id, .. } if run_id != &run.run_id)
            || [
                &run.active_state,
                &run.sub_state,
                &run.service_result,
                &run.exec_main_code,
                &run.exec_main_status,
                &run.maco.runtime,
            ]
            .iter()
            .any(|s| s.as_ref().is_some_and(|v| !token(v)))
            || [&run.created_at, &run.started_at, &run.finished_at]
                .iter()
                .any(|s| {
                    s.as_ref().is_some_and(|v| {
                        v.len() > 64
                            || time::OffsetDateTime::parse(
                                v,
                                &time::format_description::well_known::Rfc3339,
                            )
                            .is_err()
                    })
                })
        {
            return Err(bad_response());
        }
    }
    Ok(SessionResponse {
        runs,
        inbox,
        inbox_revision,
        questions,
        preview,
        action,
        capabilities: wire.capabilities.project(),
        next_after,
        route_preference_saved: true,
        binding: None,
        service_id: wire.service_id,
    })
}

pub(crate) fn ssh_program() -> Result<std::path::PathBuf, SessionError> {
    #[cfg(windows)]
    {
        // Fixed OS installation; neither PATH nor a renderer path selects a program.
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| failure("ssh_unavailable", "Windows OpenSSH is unavailable.", false))?;
        Ok(std::path::PathBuf::from(root)
            .join("System32")
            .join("OpenSSH")
            .join("ssh.exe"))
    }
    #[cfg(not(windows))]
    {
        Ok(std::path::PathBuf::from("/usr/bin/ssh"))
    }
}
pub(crate) fn read_capped(mut pipe: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    pipe.by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::other("output limit"));
    }
    Ok(bytes)
}
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}
pub(crate) fn exchange(
    request: SessionRequest,
    route: Option<crate::session_routes::RouteHandle>,
    binding: Option<crate::session_routes::SessionBinding>,
    state: &crate::session_routes::SessionState,
) -> Result<SessionResponse, SessionError> {
    let mut bytes = request.encode()?;
    let execution = state.resolve(route.as_ref())?;
    // A raw renderer route handle is not durable recovery authority. Require
    // the original verified domain on every operation except initial discovery.
    if !matches!(
        request,
        SessionRequest::List { after: None, .. } | SessionRequest::InboxScan { .. }
    ) && binding.is_none()
    {
        return Err(failure("unbound_request", "This request has no verified service binding. Preserve legacy recovery data and investigate with operator tools; do not replay it.", false));
    }
    if let Some(expected) = &binding {
        if !expected.valid() || expected.route != execution.identity {
            return Err(failure("route_mismatch", "Reconnect the original verified route and service. This request cannot be replayed on another route.", false));
        }
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        value["expected_service_id"] = expected.service_id.clone().into();
        bytes = serde_json::to_vec(&value).map_err(|_| invalid())?;
    }
    let is_ssh = execution.is_ssh();
    let captured = capture(execution.command(), bytes, DEADLINE)?;
    if !is_ssh && captured.exit != Some(0) && captured.exit != Some(1) {
        return Err(failure("workbench_unavailable", "The selected WSL workbench is unavailable or not configured. Check the existing operator installation; reconnect using the same request.", true));
    }
    let mut response = decode(&captured.stdout, captured.exit, &request)?;
    if let Some(expected) = &binding {
        if response.service_id.as_ref() != Some(&expected.service_id) {
            return Err(bad_response());
        }
    }
    response.binding =
        response
            .service_id
            .take()
            .map(|service_id| crate::session_routes::SessionBinding {
                route: execution.identity,
                service_id,
            });
    // Old services can still be observed but cannot authorize a new start.
    if response.binding.is_none() {
        response.capabilities.start = false;
    }
    response.route_preference_saved = state
        .remember(route.as_ref().expect("resolved route"))
        .is_ok();
    Ok(response)
}

#[derive(Debug)]
pub(crate) struct Captured {
    pub stdout: Vec<u8>,
    pub exit: Option<i32>,
}

// Only this private function is injected with local fixture commands in tests.
#[cfg(all(test, unix))]
fn communicate(
    command: Command,
    bytes: Vec<u8>,
    request: &SessionRequest,
    timeout: Duration,
) -> Result<SessionResponse, SessionError> {
    let captured = capture(command, bytes, timeout)?;
    decode(&captured.stdout, captured.exit, request)
}

#[path = "session_process.rs"]
mod process;
pub(crate) use process::capture;

#[cfg(all(test, unix))]
#[path = "session_client_fixture.rs"]
mod subprocess_fixture;

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_request(
    request: SessionRequest,
    route: Option<crate::session_routes::RouteHandle>,
    binding: Option<crate::session_routes::SessionBinding>,
    state: tauri::State<'_, crate::session_routes::SessionState>,
) -> Result<SessionResponse, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || exchange(request, route, binding, &state))
        .await
        .map_err(|_| {
            failure(
                "transport_failed",
                "Workbench transport failed; reconnect with the original request.",
                true,
            )
        })?
}

#[cfg(test)]
fn operator_fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../../src/lib/sessions.operator.fixture.json")).unwrap()
}

#[cfg(test)]
mod operator_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pinned_operator_envelopes_preserve_public_status_bounded_progress_and_denial() {
        let f = operator_fixture();
        assert_eq!(
            f["producer_commit"],
            "e1110ca4b3c59f5027d0bb85bafa38b4746bed06"
        );
        for name in [
            "live",
            "refreshed",
            "ineligible",
            "denied",
            "reviews",
            "bounded",
        ] {
            let raw = &f[name];
            let request = SessionRequest::Status {
                run_id: raw["result"]["run_id"].as_str().unwrap().into(),
            };
            let decoded = decode(&serde_json::to_vec(raw).unwrap(), Some(0), &request).unwrap();
            let safe = serde_json::to_value(decoded).unwrap();
            for key in [
                "run_id",
                "native_run_id",
                "attempt",
                "state",
                "terminal",
                "snapshot_generation",
                "correction_target",
                "correction",
            ] {
                assert_eq!(safe["runs"][0][key], raw["result"][key], "{name}: {key}");
            }
            for (key, value) in raw["result"]["maco"].as_object().unwrap() {
                assert_eq!(&safe["runs"][0]["maco"][key], value, "{name}: maco.{key}");
            }
        }
        let decoded = decode(
            &serde_json::to_vec(&f["saved"]).unwrap(),
            Some(0),
            &SessionRequest::List {
                after: None,
                limit: Some(1),
            },
        )
        .unwrap();
        assert_eq!(decoded.runs[0].freshness.as_deref(), Some("saved_snapshot"));
        let request: SessionRequest =
            serde_json::from_value(f["correction_request"].clone()).unwrap();
        let failure =
            decode(&serde_json::to_vec(&f["stale"]).unwrap(), Some(1), &request).unwrap_err();
        assert_eq!(failure.code, "stale_correction_target");
        assert!(!failure.ambiguous);
    }

    #[test]
    fn correction_receipts_require_exact_original_target_and_native_ack() {
        let f = operator_fixture();
        let request: SessionRequest =
            serde_json::from_value(f["correction_request"].clone()).unwrap();
        for name in ["delivered", "acknowledged"] {
            let result = decode(&serde_json::to_vec(&f[name]).unwrap(), Some(0), &request).unwrap();
            let safe = serde_json::to_value(result).unwrap();
            assert_eq!(safe["action"]["target"], f["correction_request"]["target"]);
            assert_eq!(safe["action"]["steered"], json!(name == "acknowledged"));
        }
        for (pointer, value) in [
            ("/result/assignment_id", json!("other-worker")),
            (
                "/result/native_run_id",
                json!(format!("wb-{}", "f".repeat(32))),
            ),
            (
                "/result/target/snapshot_generation",
                f["refreshed"]["result"]["snapshot_generation"].clone(),
            ),
            ("/result/steered", json!(true)),
            ("/result/outcome", json!("arbitrary")),
        ] {
            let mut raw = f["delivered"].clone();
            *raw.pointer_mut(pointer).unwrap() = value;
            assert!(
                decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).is_err(),
                "{pointer}"
            );
        }
        // The authoritative native ack can outlive uncertain dispatch bookkeeping.
        let mut uncertain = f["acknowledged"].clone();
        uncertain["result"]["state"] = json!("dispatch_uncertain");
        assert!(decode(&serde_json::to_vec(&uncertain).unwrap(), Some(0), &request).is_ok());
        // A changed current status must not reinterpret the request's original ID.
        let mut changed = f["correction_request"].clone();
        changed["target"] = f["refreshed"]["result"]["correction_target"].clone();
        let changed = serde_json::from_value(changed).unwrap();
        assert!(decode(
            &serde_json::to_vec(&f["acknowledged"]).unwrap(),
            Some(0),
            &changed
        )
        .is_err());
    }

    #[test]
    fn bounded_evidence_and_qualification_fail_closed_without_leaking_prose() {
        let f = operator_fixture();
        let request = SessionRequest::Status {
            run_id: f["reviews"]["result"]["run_id"].as_str().unwrap().into(),
        };
        for (pointer, value) in [
            ("/result/maco/operator_evidence/version", json!(2)),
            (
                "/result/maco/operator_evidence/progress/source",
                json!("text_log"),
            ),
            (
                "/result/maco/operator_evidence/independent_review/0/qualified",
                json!(false),
            ),
            (
                "/result/maco/operator_evidence/independent_review/0/auditor_id",
                json!("a".repeat(513)),
            ),
            ("/result/correction_target/attempt", json!(2)),
            (
                "/result/correction_target/issue_sha256",
                json!("a".repeat(64)),
            ),
            (
                "/result/maco/resume_gate_denial/retryability",
                json!("retryable"),
            ),
        ] {
            let mut raw = f["reviews"].clone();
            *raw.pointer_mut(pointer).unwrap() = value;
            assert!(
                decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).is_err(),
                "{pointer}"
            );
        }
        let mut too_many = f["bounded"].clone();
        let rows = too_many["result"]["maco"]["operator_evidence"]["independent_review"]
            .as_array_mut()
            .unwrap();
        rows.push(rows[0].clone());
        assert!(decode(&serde_json::to_vec(&too_many).unwrap(), Some(0), &request).is_err());
        let mut raw = f["reviews"].clone();
        raw["result"]["maco"]["operator_evidence"]["reviewer_prose"] = json!("PRIVATE");
        let safe = decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).unwrap();
        assert!(!serde_json::to_string(&safe).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn older_service_missing_evidence_differs_from_explicit_native_unavailability() {
        let f = operator_fixture();
        let mut raw = f["denied"].clone();
        let request = SessionRequest::Status {
            run_id: raw["result"]["run_id"].as_str().unwrap().into(),
        };
        for key in ["snapshot_generation", "correction", "correction_target"] {
            raw["result"].as_object_mut().unwrap().remove(key);
        }
        for key in [
            "operator_evidence",
            "resume_gate_denial",
            "supported_next_action",
        ] {
            raw["result"]["maco"].as_object_mut().unwrap().remove(key);
        }
        let old = decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).unwrap();
        assert!(serde_json::to_value(old).unwrap()["runs"][0]["maco"]
            .get("operator_evidence")
            .is_none());
        raw["result"]["maco"]["operator_evidence"] = serde_json::Value::Null;
        let native = decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).unwrap();
        assert_eq!(
            serde_json::to_value(native).unwrap()["runs"][0]["maco"]["operator_evidence"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn ordinary_scoped_issue_encodes_exact_task_and_rejects_unconfirmed_or_task_scope() {
        let f = operator_fixture();
        let request: SessionRequest = serde_json::from_value(f["scoped_request"].clone()).unwrap();
        let mut expected = f["scoped_request"].clone();
        expected["version"] = json!(1);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&request.encode().unwrap()).unwrap(),
            expected
        );
        decode(
            &serde_json::to_vec(&f["scoped_start"]).unwrap(),
            Some(0),
            &request,
        )
        .unwrap();
        for (pointer, value) in [
            ("/scope/confirmed", json!(false)),
            ("/scope/paths", json!(["../x"])),
            ("/scope/verification_target", json!("elsewhere.rs")),
            ("/scope/task", json!("雪".repeat(1366))),
        ] {
            let mut raw = f["scoped_request"].clone();
            *raw.pointer_mut(pointer).unwrap() = value;
            assert!(serde_json::from_value::<SessionRequest>(raw)
                .unwrap()
                .encode()
                .is_err());
        }
        let mut raw = f["scoped_request"].clone();
        raw.as_object_mut().unwrap().remove("issue");
        raw["task"] = json!("task");
        assert!(serde_json::from_value::<SessionRequest>(raw)
            .unwrap()
            .encode()
            .is_err());
    }
}

#[cfg(test)]
fn test_correction_target(id: &str) -> serde_json::Value {
    let mut target = operator_fixture()["live"]["result"]["correction_target"].clone();
    target["run_id"] = id.into();
    target
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_request_schema_for_every_session_operation() {
        let id = "wb-0123456789abcdef0123456789abcdef";
        for request in [
            json!({"command":"list"}),
            json!({"command":"status","run_id":id}),
            json!({"command":"cancel","run_id":id}),
            json!({"command":"start","request_id":"stable-task",
                "task":"Goal data; $(not a command)\n日本語"}),
            json!({"command":"start","request_id":"stable-issue",
                "issue":{"owner":"Example","repo":"Project","number":42}}),
        ] {
            let parsed: SessionRequest = serde_json::from_value(request.clone()).unwrap();
            let encoded = parsed.encode().unwrap();
            let mut expected = request;
            expected["version"] = json!(1);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&encoded).unwrap(),
                expected
            );
        }
        for request in [
            json!({"command":"list","version":1}),
            json!({"command":"list","task":"ignored?"}),
            json!({"command":"status","run_id":id,"remote_command":"x"}),
            json!({"command":"cancel","run_id":id,"ssh_args":["-R"]}),
            json!({"command":"start","request_id":"x","issue":
                {"owner":"Example","repo":"Project","number":1,"url":"x"}}),
            json!({"command":"start","request_id":"x","issue":
                {"owner":"Example","repo":"Project","number":1.5}}),
        ] {
            assert!(serde_json::from_value::<SessionRequest>(request).is_err());
        }
        for request in [
            json!({"command":"start","request_id":"x"}),
            json!({"command":"start","request_id":"bad key","task":"task"}),
            json!({"command":"start","request_id":"x","task":"a\u{0000}b"}),
            json!({"command":"start","request_id":"x","task":"é".repeat(32769)}),
            json!({"command":"start","request_id":"x","issue":
                {"owner":"https://github.com/x","repo":"Project","number":1}}),
            json!({"command":"start","request_id":"x","issue":
                {"owner":"Example","repo":"Project","number":2147483648_u32}}),
        ] {
            assert!(serde_json::from_value::<SessionRequest>(request)
                .unwrap()
                .encode()
                .is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn pipe_exchange_sends_exact_task_issue_status_and_cancel_json() {
        let id = "wb-0123456789abcdef0123456789abcdef";
        for request in [
            json!({"command":"start","request_id":"stable-task","task":"Goal; $(data)\n日本語"}),
            json!({"command":"start","request_id":"stable-issue",
                "issue":{"owner":"Example","repo":"Project","number":42}}),
            json!({"command":"status","run_id":id}),
            json!({"command":"cancel","run_id":id}),
        ] {
            let parsed = serde_json::from_value(request.clone()).unwrap();
            let mut wire = request;
            wire["version"] = json!(1);
            let result =
                fixture(parsed, &wire, &serde_json::to_vec(&response()).unwrap(), 0).unwrap();
            assert_eq!(result.runs[0].run_id, id);
        }
    }

    #[test]
    fn ipc_allowlist_and_scope() {
        for value in [
            json!({"command":"exec", "args":["anything"]}),
            json!({"command":"list", "url":"https://example.com"}),
            json!({"command":"cancel", "run_id":"; touch /tmp/no"}),
        ] {
            let parsed = serde_json::from_value::<SessionRequest>(value);
            assert!(parsed.is_err() || parsed.unwrap().encode().is_err());
        }
        let start = SessionRequest::Start {
            request_id: "stable-1".into(),
            task: Some("data; $(never executed)".into()),
            scope: None,
            issue: None,
        };
        let value: serde_json::Value = serde_json::from_slice(&start.encode().unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"version":1,"command":"start","request_id":"stable-1","task":"data; $(never executed)"})
        );
        assert!(SessionRequest::Start {
            request_id: "x".into(),
            task: Some("a".repeat(65537)),
            scope: None,
            issue: None
        }
        .encode()
        .is_err());
        assert!(SessionRequest::Start {
            request_id: "x".into(),
            task: Some("task".into()),
            scope: None,
            issue: Some(Issue {
                owner: "Owner".into(),
                repo: "Repo".into(),
                number: 1
            })
        }
        .encode()
        .is_err());
    }
    #[test]
    fn prepared_route_refusals_are_precise_and_never_imply_dispatch() {
        for code in [
            "prepared_route_unavailable",
            "prepared_route_unsafe",
            "invalid_prepared_state",
            "setup_incomplete",
        ] {
            let raw = json!({"version": 1, "ok": false, "error": {"code": code, "message": "PRIVATE"}, "capabilities": {}});
            let error = decode(
                &serde_json::to_vec(&raw).unwrap(),
                Some(1),
                &SessionRequest::List {
                    after: None,
                    limit: None,
                },
            )
            .unwrap_err();
            assert_eq!(error.code, code);
            assert!(!error.ambiguous);
            assert!(!error.message.contains("PRIVATE"));
        }
    }
    fn response() -> serde_json::Value {
        json!({"version":1,"ok":true,"result":{"run_id":"wb-0123456789abcdef0123456789abcdef","kind":"task","attempt":1,"state":"failed","terminal":true,"exec_main_code":"1","exec_main_status":"2","maco":{"available":false,"command_exit_code":1},"task":"private","raw_report":"private"},"capabilities":{"start":"operator_task_or_scoped_github_issue","publication":false}})
    }
    #[test]
    fn outcome_is_not_ack_and_output_is_projected() {
        let raw = response();
        let result = decode(
            &serde_json::to_vec(&raw).unwrap(),
            Some(0),
            &SessionRequest::Start {
                request_id: "x".into(),
                task: Some("t".into()),
                scope: None,
                issue: None,
            },
        )
        .unwrap();
        assert_eq!(result.runs[0].state, RunState::Failed);
        let safe = serde_json::to_string(&result).unwrap();
        assert!(!safe.contains("private"));
        assert!(result.capabilities.start);
        assert!(!result.capabilities.publication);
    }
    #[test]
    fn malformed_mismatched_and_raw_errors_are_safe() {
        let req = SessionRequest::Status {
            run_id: "wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        };
        assert!(decode(&serde_json::to_vec(&response()).unwrap(), Some(0), &req).is_err());
        for raw in [
            b"private diagnostics".as_slice(),
            br#"{"version":2}"#,
            br#"{"version":1,"ok":true,"result":null,"capabilities":{}}"#,
        ] {
            assert!(!serde_json::to_string(
                &decode(
                    raw,
                    Some(0),
                    &SessionRequest::List {
                        after: None,
                        limit: None
                    }
                )
                .unwrap_err()
            )
            .unwrap()
            .contains("private"));
        }
        let raw = br#"{"version":1,"ok":false,"error":{"code":"secret","message":"private","run_id":"wb-0123456789abcdef0123456789abcdef"},"capabilities":{}}"#;
        let error = decode(
            raw,
            Some(1),
            &SessionRequest::List {
                after: None,
                limit: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.code, "remote_refused");
        assert!(error.ambiguous);
        assert!(error.run_id.is_some());
        assert!(!error.message.contains("private"));
    }
    fn producer_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../../src/lib/sessions.fixture.json")).unwrap()
    }

    #[test]
    fn exact_action_requests_and_rejections_use_producer_schema() {
        let fixture = producer_fixture();
        let id = fixture["status"]["result"]["run_id"].as_str().unwrap();
        for value in [
            json!({"command":"questions", "run_id":id}),
            json!({"command":"preview", "run_id":id,"assignment_id":"worker-1"}),
            json!({"command":"correction", "run_id":id,"assignment_id":"worker-1","request_id":"fix-1","text":"Bounded goal data","target":test_correction_target(id)}),
            json!({"command":"review", "run_id":id,"assignment_id":"worker-1","request_id":"review-1"}),
            json!({"command":"retry", "run_id":id,"request_id":"retry-1"}),
            json!({"command":"apply", "run_id":id,"preview_id":fixture["preview"]["result"]["preview_id"],"request_id":"apply-1"}),
            fixture["answer_request"].clone(),
        ] {
            let parsed: SessionRequest = serde_json::from_value(value.clone()).unwrap();
            let mut expected = value;
            expected["version"] = json!(1);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&parsed.encode().unwrap()).unwrap(),
                expected
            );
        }
        for value in [
            json!({"command":"apply","run_id":id,"preview_id":"fresh","request_id":"x"}),
            json!({"command":"correction","run_id":id,"assignment_id":"worker-1","request_id":"x","text":"x".repeat(4097),"target":test_correction_target(id)}),
            json!({"command":"answer","run_id":id,"request_id":"x","question_id":"pq-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","answer":{"confirmed":true,"paths":["../secret"],"verification_target":"../secret","task":"task"}}),
            json!({"command":"answer","run_id":id,"request_id":"x","question_id":"pq-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","answer":{"confirmed":false,"paths":["src/lib.rs"],"verification_target":"src/lib.rs","task":"task"}}),
        ] {
            assert!(serde_json::from_value::<SessionRequest>(value)
                .unwrap()
                .encode()
                .is_err());
        }
        assert!(serde_json::from_value::<SessionRequest>(json!({"command":"apply","run_id":id,"preview_id":"p-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"x","force":true})).is_err());
    }

    #[test]
    fn captured_producer_questions_preview_answer_and_apply_are_typed_and_bound() {
        let f = producer_fixture();
        let id = f["status"]["result"]["run_id"].as_str().unwrap().to_owned();
        let plan = f["planning_status"]["result"]["run_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let requests = [
            ("status", SessionRequest::Status { run_id: id.clone() }),
            (
                "questions",
                SessionRequest::Questions {
                    run_id: plan.clone(),
                },
            ),
            (
                "preview",
                SessionRequest::Preview {
                    run_id: id.clone(),
                    assignment_id: "worker-1".into(),
                },
            ),
            (
                "apply",
                SessionRequest::Apply {
                    run_id: id.clone(),
                    preview_id: f["preview"]["result"]["preview_id"]
                        .as_str()
                        .unwrap()
                        .into(),
                    request_id: "apply-1".into(),
                },
            ),
            (
                "answer",
                serde_json::from_value(f["answer_request"].clone()).unwrap(),
            ),
            (
                "issue_status",
                SessionRequest::Status {
                    run_id: f["issue_status"]["result"]["run_id"]
                        .as_str()
                        .unwrap()
                        .into(),
                },
            ),
            (
                "retry",
                SessionRequest::Retry {
                    run_id: id.clone(),
                    request_id: "fixture-retry".into(),
                },
            ),
            (
                "review",
                SessionRequest::Review {
                    run_id: id.clone(),
                    assignment_id: "worker-1".into(),
                    request_id: "fixture-review".into(),
                },
            ),
        ];
        for (name, request) in requests {
            let response = decode(&serde_json::to_vec(&f[name]).unwrap(), Some(0), &request)
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert!(
                response.capabilities.start
                    && response.capabilities.questions
                    && response.capabilities.answer
                    && response.capabilities.preview
                    && response.capabilities.apply
            );
            let projected = serde_json::to_value(&response).unwrap();
            if name == "preview" {
                assert_eq!(
                    projected["preview"]["validation_facts"][0]["status"],
                    "historical_success"
                );
                assert_eq!(
                    projected["preview"]["validation_facts"][0]["validates_candidate"],
                    false
                );
                assert_eq!(
                    projected["preview"]["candidate_validation_status"],
                    "pending"
                );
            }
            if name == "apply" {
                assert_eq!(projected["action"]["applied"], true);
            }
            if name == "answer" {
                assert_ne!(projected["runs"][0]["native_run_id"], plan);
            }
            assert!(!serde_json::to_string(&projected)
                .unwrap()
                .contains("receipt.json"));
            #[cfg(unix)]
            {
                let expected = serde_json::from_slice(&request.encode().unwrap()).unwrap();
                let piped = fixture(
                    request,
                    &expected,
                    &serde_json::to_vec(&f[name]).unwrap(),
                    0,
                )
                .unwrap();
                assert_eq!(serde_json::to_value(piped).unwrap(), projected);
            }
        }
        let mut swapped = f["preview"].clone();
        swapped["result"]["assignment_id"] = json!("worker-2");
        assert!(decode(
            &serde_json::to_vec(&swapped).unwrap(),
            Some(0),
            &SessionRequest::Preview {
                run_id: id.clone(),
                assignment_id: "worker-1".into()
            }
        )
        .is_err());
        let mut forged = f["apply"].clone();
        forged["result"]["review_bound"] = json!(false);
        assert!(decode(
            &serde_json::to_vec(&forged).unwrap(),
            Some(0),
            &SessionRequest::Apply {
                run_id: id,
                preview_id: f["preview"]["result"]["preview_id"]
                    .as_str()
                    .unwrap()
                    .into(),
                request_id: "apply-1".into()
            }
        )
        .is_err());
    }

    #[test]
    fn real_integrity_stop_shape_does_not_fabricate_resume_authority_or_leak_reports() {
        let f = producer_fixture();
        let mut raw = f["integrity_stop"].clone();
        // The producer fixture received native resume_checkpoint/integrity_failure,
        // but the exact producer head omits that projection. Do not guess fields.
        raw["result"]["raw_report"] = json!({"prompt":"PRIVATE", "credentials":"PRIVATE"});
        let request = SessionRequest::Status {
            run_id: raw["result"]["run_id"].as_str().unwrap().into(),
        };
        let response = decode(&serde_json::to_vec(&raw).unwrap(), Some(0), &request).unwrap();
        assert!(response.runs[0].terminal);
        assert_eq!(response.runs[0].maco.final_report_exists, Some(false));
        assert!(!matches!(
            response.runs[0].maco.lifecycle,
            Some(Lifecycle::Resumable)
        ));
        let safe = serde_json::to_string(&response).unwrap();
        assert!(!safe.contains("PRIVATE") && !safe.contains("resume_gate_denial"));
        let error = decode(
            &serde_json::to_vec(&f["retry_denied"]).unwrap(),
            Some(1),
            &request,
        )
        .unwrap_err();
        assert_eq!(error.code, "retry_unavailable");
        assert!(!error.ambiguous);
    }

    #[test]
    fn captured_real_two_page_v1_service_response_round_trips() {
        // Generated by the real service main()/listing(), with controlled host
        // fixtures: scripts.tests.test_workbench_session_route_binding.
        let pages: serde_json::Value =
            serde_json::from_str(include_str!("../../src/lib/sessions.pages.fixture.json"))
                .unwrap();
        let mut after = None;
        let mut seen = Vec::new();
        for name in ["first", "second"] {
            let request = SessionRequest::List {
                after,
                limit: Some(1),
            };
            let bytes = serde_json::to_vec(&pages[name]).unwrap();
            let result = decode(&bytes, Some(0), &request).unwrap();
            assert_eq!(result.runs.len(), 1);
            assert_eq!(result.runs[0].freshness.as_deref(), Some("saved_snapshot"));
            seen.push(result.runs[0].run_id.clone());
            #[cfg(unix)]
            {
                let expected = serde_json::from_slice(&request.encode().unwrap()).unwrap();
                let piped = fixture(request, &expected, &bytes, 0).unwrap();
                assert_eq!(piped.next_after, result.next_after);
                assert_eq!(piped.runs[0].run_id, result.runs[0].run_id);
            }
            after = result.next_after;
        }
        assert_ne!(seen[0], seen[1]);
        assert!(after.is_none());
    }

    #[test]
    fn paginated_list_and_partial_persistence_are_typed() {
        let first_id = "wb-0123456789abcdef0123456789abcdef";
        let second_id = "wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut first = response();
        let mut run = first["result"].take();
        run["persistence"] =
            json!({"saved":false,"stage":"enrichment","error":"disk_full","execution_saved":true});
        first["result"] = json!({"runs":[run.clone()], "next_after":first_id});
        let request = SessionRequest::List {
            after: None,
            limit: Some(1),
        };
        let page = decode(&serde_json::to_vec(&first).unwrap(), Some(0), &request).unwrap();
        assert_eq!(page.next_after.as_deref(), Some(first_id));
        assert!(page.runs[0].persistence.is_some());
        let next = SessionRequest::List {
            after: page.next_after,
            limit: Some(1),
        };
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&next.encode().unwrap()).unwrap(),
            json!({"version":1,"command":"list","after":first_id,"limit":1})
        );
        run["run_id"] = json!(second_id);
        first["result"] = json!({"runs":[run],"next_after":null});
        let page = decode(&serde_json::to_vec(&first).unwrap(), Some(0), &next).unwrap();
        assert_eq!(page.runs[0].run_id, second_id);
        assert!(page.next_after.is_none());
        first["result"]["next_after"] = json!(first_id);
        assert!(decode(&serde_json::to_vec(&first).unwrap(), Some(0), &next).is_err());
        let refusal = json!({"version":1,"ok":false,"capabilities":{},"error":{
            "code":"persistence_failed","message":"PRIVATE", "persistence":{
                "saved":false,"stage":"reservation","error":"disk_full","execution_saved":false}}});
        let error = decode(&serde_json::to_vec(&refusal).unwrap(), Some(1), &request).unwrap_err();
        assert_eq!(error.code, "persistence_failed");
        assert!(!error.ambiguous);
        let safe = serde_json::to_value(&error).unwrap();
        assert_eq!(safe["persistence"]["stage"], "reservation");
        assert!(!safe.to_string().contains("PRIVATE"));
        for request in [
            SessionRequest::List {
                after: Some("arbitrary".into()),
                limit: None,
            },
            SessionRequest::List {
                after: None,
                limit: Some(0),
            },
            SessionRequest::List {
                after: None,
                limit: Some(101),
            },
        ] {
            assert!(request.encode().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn retained_pipe_ends_do_not_leave_workers_or_target_descendants() {
        let _capture = subprocess_fixture::lock_capture();
        // All three inherited ends stay open until explicitly released after
        // the deadline. Readiness is acknowledged before the direct child
        // exits, so a cold interpreter or a sleep cannot fake this regression.
        for attempt in 0..6 {
            let directory = tempfile::tempdir().unwrap();
            let (command, mut grandchild) = subprocess_fixture::retained_command(directory.path());
            let (bytes, timeout) = if attempt == 0 {
                (vec![b'x'; MAX_INPUT], Duration::from_millis(100))
            } else {
                (vec![], Duration::from_millis(60))
            };
            let before = Instant::now();
            let error = capture(command, bytes, timeout).unwrap_err();
            assert_eq!(error.code, "timeout");
            assert!(error.ambiguous);
            assert!(before.elapsed() < Duration::from_millis(350));
            subprocess_fixture::assert_reaped(directory.path());
            grandchild.expect(b"live");
            // A fresh reply from this exact grandchild after capture returned
            // proves survival, rather than accepting a stale readiness file.
            grandchild.send(b'?');
            grandchild.expect(b"live");
            grandchild.send(b'!');
            grandchild.expect(b"survived");
            grandchild.expect_eof();
        }
    }

    #[test]
    fn bounded_io_and_fixed_ssh() {
        assert!(read_capped(&b"12345"[..], 4).is_err());
        assert_eq!(read_capped(&b"1234"[..], 4).unwrap(), b"1234");
        assert_eq!(
            &SSH_ARGS[SSH_ARGS.len() - 2..],
            &["maco-workbench", "maco-workbench-session"]
        );
        assert!(SSH_ARGS.contains(&"BatchMode=yes"));
        assert!(SSH_ARGS.contains(&"StrictHostKeyChecking=yes"));
    }

    #[cfg(unix)]
    fn fixture(
        request: SessionRequest,
        expected: &serde_json::Value,
        response: &[u8],
        exit: i32,
    ) -> Result<SessionResponse, SessionError> {
        let _capture = subprocess_fixture::lock_capture();
        let directory = tempfile::tempdir().unwrap();
        let bytes = request.encode().unwrap();
        let result = communicate(
            subprocess_fixture::exchange_command(directory.path(), response, exit),
            bytes.clone(),
            &request,
            Duration::from_secs(2),
        );
        subprocess_fixture::assert_reaped(directory.path());
        let input = std::fs::read(directory.path().join("input")).unwrap();
        assert_eq!(input, bytes);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&input).unwrap(),
            *expected
        );
        result
    }

    #[cfg(unix)]
    #[test]
    fn actual_pipe_exchange_closes_stdin_and_projects_failure() {
        let response = fixture(
            SessionRequest::List {
                after: None,
                limit: None,
            },
            &json!({"version":1,"command":"list"}),
            br#"{"version":1,"ok":true,"result":{"runs":[]},"capabilities":{}}"#,
            0,
        )
        .unwrap();
        assert!(response.runs.is_empty());
        assert!(!serde_json::to_string(&response)
            .unwrap()
            .contains("private"));
        let error = fixture(
            SessionRequest::List {
                after: None,
                limit: None,
            },
            &json!({"version":1,"command":"list"}),
            b"",
            255,
        )
        .unwrap_err();
        assert_eq!(error.code, "ssh_failed");
        assert!(!serde_json::to_string(&error).unwrap().contains("private"));
    }

    #[cfg(unix)]
    #[test]
    fn blocked_writer_and_reader_time_out_and_child_is_reaped() {
        let _capture = subprocess_fixture::lock_capture();
        let directory = tempfile::tempdir().unwrap();
        let before = Instant::now();
        let error = capture(
            subprocess_fixture::command("blocked", 0, directory.path()),
            vec![b'x'; MAX_INPUT],
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.code, "timeout");
        assert!(error.ambiguous);
        // Capture reserves the final quarter of this budget for cleanup.
        assert!(before.elapsed() >= Duration::from_millis(1500));
        assert!(before.elapsed() < Duration::from_secs(3));
        subprocess_fixture::assert_reaped(directory.path());
    }

    #[cfg(unix)]
    #[test]
    fn stdout_and_stderr_exact_limits_allow_duplex_progress() {
        let _capture = subprocess_fixture::lock_capture();
        let directory = tempfile::tempdir().unwrap();
        let prefix = subprocess_fixture::stdout_prefix(directory.path());
        // Emit both full streams before reading a full stdin pipe. Successful
        // completion requires the real capture loop to make duplex progress.
        let captured = capture(
            subprocess_fixture::command("duplex", MAX_OUTPUT - prefix.len(), directory.path()),
            vec![b'x'; MAX_INPUT],
            subprocess_fixture::IO_BUDGET,
        )
        .unwrap();
        assert_eq!(captured.exit, Some(0));
        assert_eq!(captured.stdout.len(), MAX_OUTPUT);
        assert!(captured.stdout.starts_with(&prefix));
        assert!(captured.stdout[prefix.len()..].iter().all(|&b| b == b'x'));
        subprocess_fixture::assert_reaped(directory.path());
    }

    #[cfg(unix)]
    #[test]
    fn stdout_and_stderr_overflow_terminate_the_exchange() {
        let _capture = subprocess_fixture::lock_capture();
        let directory = tempfile::tempdir().unwrap();
        let prefix = subprocess_fixture::stdout_prefix(directory.path());
        // The fixture in job 141754960597 put /usr/bin/python3 startup and a
        // 1 MiB transfer in just 1.5s of IO (2s including cleanup). Isolate
        // the byte boundary with a native child and a separate size-test
        // budget; real deadline and reap coverage stays above.
        for (stream, count) in [
            ("stdout", MAX_OUTPUT - prefix.len() + 1),
            ("stderr", MAX_STDERR + 1),
        ] {
            let request = SessionRequest::List {
                after: None,
                limit: None,
            };
            let error = communicate(
                subprocess_fixture::command(stream, count, directory.path()),
                request.encode().unwrap(),
                &request,
                subprocess_fixture::IO_BUDGET,
            )
            .unwrap_err();
            assert_eq!(error.code, "transport_io", "{stream}: {error:?}");
            assert!(error.ambiguous, "{stream}");
            subprocess_fixture::assert_reaped(directory.path());
        }
    }
}

#[cfg(test)]
mod inbox_revision_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inbox_schema_accepts_only_observation_identity_and_fixed_commands() {
        let observation = format!("ci-{}", "a".repeat(64));
        for value in [
            json!({"command":"inbox_scan", "project_path":"/repo"}),
            json!({"command":"inbox_revision", "project_path":"/repo", "observation_id":observation, "request_id":"stable"}),
        ] {
            let request: SessionRequest = serde_json::from_value(value).unwrap();
            assert!(request.encode().is_ok());
        }
        for value in [
            json!({"command":"inbox_scan", "project_path":"/repo", "url":"https://evil.invalid"}),
            json!({"command":"inbox_revision", "project_path":"/repo", "observation_id":"../../other", "request_id":"stable"}),
            json!({"command":"inbox_revision", "project_path":"/repo", "observation_id":observation, "request_id":"stable", "text":"shell"}),
        ] {
            assert!(serde_json::from_value::<SessionRequest>(value)
                .map_or(true, |r| r.encode().is_err()));
        }
    }

    fn observation() -> serde_json::Value {
        json!({"version":1,"ok":true,"capabilities":{},"result":{
        "project_path":"/repo","repository":"example/project","items":[{
            "pr":12,"requestable":true,"reason":"ready","head_sha":"b".repeat(40),
            "checks":[{"id":321,"conclusion":"failure"}],"observation_id":format!("ci-{}", "a".repeat(64)),
            "run_id":format!("wb-{}", "1".repeat(32)),"native_run_id":format!("wb-{}", "2".repeat(32)),
            "attempt":1,"assignment_id":"worker-1"
        }]}})
    }
    #[test]
    fn inbox_projection_refuses_cross_workspace_forged_ready_and_duplicate_checks() {
        let request = SessionRequest::InboxScan {
            project_path: "/repo".into(),
        };
        let good = observation();
        assert!(
            decode(&serde_json::to_vec(&good).unwrap(), Some(0), &request)
                .unwrap()
                .inbox
                .is_some()
        );
        let mut cases = vec![];
        let mut changed = good.clone();
        changed["result"]["project_path"] = json!("/other");
        cases.push(changed);
        let mut changed = good.clone();
        changed["result"]["items"][0]["native_run_id"] = json!("wrong");
        cases.push(changed);
        let mut changed = good.clone();
        changed["result"]["items"][0]["checks"] = json!([]);
        cases.push(changed);
        let mut changed = good.clone();
        changed["result"]["items"][0]["checks"] =
            json!([{"id":321,"conclusion":"failure"},{"id":321,"conclusion":"failure"}]);
        cases.push(changed);
        let mut changed = good.clone();
        changed["result"]["items"][0]["reason"] = json!("PRIVATE PROVIDER");
        cases.push(changed);
        for value in cases {
            assert!(decode(&serde_json::to_vec(&value).unwrap(), Some(0), &request).is_err());
        }
    }
    #[test]
    fn revision_response_requires_exact_project_observation_and_valid_run_identities() {
        let observation = format!("ci-{}", "a".repeat(64));
        let request = SessionRequest::InboxRevision {
            project_path: "/repo".into(),
            observation_id: observation.clone(),
            request_id: observation.clone(),
        };
        let good = json!({"version":1,"ok":true,"capabilities":{},"result":{
            "project_path":"/repo","observation_id":observation,"state":"submitted_unconfirmed",
            "run":{"run_id":format!("wb-{}", "1".repeat(32)),"native_run_id":format!("wb-{}", "2".repeat(32)),
                "kind":"task","attempt":1,"state":"running","terminal":false,"maco":{"available":false}}
        }});
        let response = decode(&serde_json::to_vec(&good).unwrap(), Some(0), &request).unwrap();
        assert_eq!(response.inbox_revision.unwrap().observation_id, observation);
        for (pointer, value) in [
            ("/result/project_path", json!("/foreign")),
            (
                "/result/observation_id",
                json!(format!("ci-{}", "b".repeat(64))),
            ),
            ("/result/state", json!("accepted")),
            ("/result/run/run_id", json!("arbitrary")),
            ("/result/run/native_run_id", json!("wb-; command")),
            ("/result/run/attempt", json!(0)),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                decode(&serde_json::to_vec(&changed).unwrap(), Some(0), &request).is_err(),
                "{pointer}"
            );
        }
    }
    #[test]
    fn ci_refusals_use_only_fixed_operator_diagnostics() {
        let request = SessionRequest::InboxScan {
            project_path: "/repo".into(),
        };
        for code in [
            "ci_stale_head",
            "ci_stale_owner",
            "ci_protected_ref",
            "ci_permission_denied",
            "ci_ownership_unavailable",
        ] {
            let value = json!({"version":1,"ok":false,"capabilities":{},"error":{"code":code,"message":"PRIVATE PROVIDER"}});
            let failure =
                decode(&serde_json::to_vec(&value).unwrap(), Some(1), &request).unwrap_err();
            assert_eq!(failure.code, code);
            assert!(!failure.message.contains("PRIVATE"));
        }
    }
}
