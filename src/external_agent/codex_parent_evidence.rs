//! Parent-captured Codex model, effort, and usage evidence.
//!
//! `codex exec --json` never prints the model or reasoning effort it used. Its durable
//! record is the rollout Codex writes below `$CODEX_HOME/sessions/`. App-server turns are
//! ephemeral and do not write a rollout. Rollout and `thread/start` settings are
//! client configuration, not provider observations. Absent a native provider
//! response, identity uses the exact launch request with requested provenance.
//!
//! Everything here is derived by the parent from descriptor-held captures. Child reports may
//! never assert it; acceptance strips any child-provided value.

use super::codex_app_server::{AppServerOutcome, TurnTerminalStatus};
use crate::secure_output::{CollectLimits, CollectedRegularFile, SecureOutputRoot};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Rollout files live at `sessions/YYYY/MM/DD/rollout-<ts>-<thread_id>.jsonl`.
const CODEX_SESSIONS_DIR: &str = "sessions";
const CODEX_ROLLOUT_PREFIX: &str = "rollout-";
const CODEX_ROLLOUT_SUFFIX: &str = ".jsonl";
/// `YYYY-MM-DDTHH-MM-SS` as written by Codex in rollout file names.
const CODEX_ROLLOUT_TIMESTAMP_LEN: usize = 19;
const CODEX_SESSIONS_COLLECT_LIMITS: CollectLimits = CollectLimits {
    max_depth: 4,
    max_entries: 4096,
    max_files: 256,
    max_file_bytes: 64 * 1024 * 1024,
};
const CODEX_REROUTE_MESSAGE_PREFIX: &str = "model rerouted: ";
const CODEX_REROUTE_MESSAGE_ARROW: &str = " -> ";

/// Parent-owned Codex execution evidence (not child-reportable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CodexParentEvidence {
    /// Codex CLI version verified by the parent's fixed version probe.
    pub codex_version: Option<String>,
    /// Correlated thread ID from the CLI stream or app-server protocol.
    pub thread_id: Option<String>,
    /// Model requested on the command line. Copied, never promoted to an observation.
    pub requested_model: Option<String>,
    /// Reasoning effort requested on the command line. Copied, never promoted.
    pub requested_effort: Option<String>,
    /// Client-resolved model from rollout `turn_context` or app-server start settings.
    pub rollout_model: CodexParentResolvedField,
    /// Client-configured effort from rollout `turn_context` or app-server start settings.
    pub rollout_effort: CodexParentResolvedField,
    /// Provider-reported model, including an explicit server reroute.
    /// Client rollout and thread/start settings never populate this field.
    pub observed_model: CodexParentResolvedField,
    /// Provider-reported response effort; client settings never populate this field.
    pub observed_effort: CodexParentResolvedField,
    /// Server reroute reported through an `item.completed` error item.
    pub server_rerouted_model: Option<CodexServerRerouteEvidence>,
    /// A provider report or client launch setting contradicts the requested model.
    pub model_mismatch: bool,
    pub turn_usage: CodexParentTurnUsage,
    /// One of the `CodexParentResolutionStatus` labels.
    pub resolution_status: String,
}

impl CodexParentEvidence {
    pub(crate) fn identity_matches_request(&self) -> bool {
        !self.model_mismatch
            && self.usage_model().is_some()
            && crate::runtime_adapter::effort_matches_request(
                self.requested_effort.as_deref(),
                self.observed_effort.known(),
            )
            && self
                .rollout_effort
                .known()
                .is_none_or(|effort| Some(effort) == self.requested_effort.as_deref())
    }

    /// Whole-turn allocation requires one resolved identity. A reroute target
    /// alone does not say how the cumulative usage was split between models.
    pub(crate) fn usage_model(&self) -> Option<&str> {
        if self.resolution_status != "complete" || self.server_rerouted_model.is_some() {
            return None;
        }
        let model = self
            .observed_model
            .known()
            .or(self.requested_model.as_deref())?;
        if self
            .rollout_model
            .known()
            .is_some_and(|rollout| rollout != model)
        {
            return None;
        }
        Some(model)
    }
}

/// Externally tagged: `{"known":"<value>"}` or the string `"unknown"` (the same wire shape
/// as `GrokAcpParentResolvedField`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexParentResolvedField {
    Known(String),
    Unknown,
}

impl CodexParentResolvedField {
    pub fn known(&self) -> Option<&str> {
        match self {
            Self::Known(value) => Some(value.as_str()),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CodexServerRerouteEvidence {
    pub from: String,
    pub to: String,
}

/// Cumulative usage from the final `turn.completed` event of the captured stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CodexParentTurnUsage {
    Known {
        input_tokens: u64,
        output_tokens: u64,
        cached_input_tokens: u64,
        reasoning_output_tokens: u64,
    },
    Unknown {
        reason: String,
    },
}

/// Why parent evidence stopped short of `complete`. The highest-priority failure wins, in the
/// declaration order below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodexParentResolutionStatus {
    /// The captured `codex exec --json` stream or the rollout could not be parsed or lacked
    /// its mandatory structure.
    JsonlInvalid,
    /// The stream reported `turn.failed`.
    TurnFailed,
    /// No rollout was written below the parent-owned Codex home.
    RolloutMissing,
    /// No rollout (file name or `session_meta.id`) matched the stream's thread id.
    ThreadIdMismatch,
    /// The rollout cannot be attributed unambiguously: several rollouts matched, its cwd
    /// differs from the launch cwd, or its `turn_context` payloads disagree or omit effort.
    Ambiguous,
    /// `session_meta.cli_version` differs from the version verified by the parent's probe.
    VersionMismatch,
    /// The stream carried no usable `turn.completed` usage.
    UsageUnavailable,
    Complete,
}

impl CodexParentResolutionStatus {
    pub const LABELS: [&'static str; 8] = [
        "complete",
        "rollout_missing",
        "thread_id_mismatch",
        "ambiguous",
        "turn_failed",
        "usage_unavailable",
        "version_mismatch",
        "jsonl_invalid",
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::RolloutMissing => "rollout_missing",
            Self::ThreadIdMismatch => "thread_id_mismatch",
            Self::Ambiguous => "ambiguous",
            Self::TurnFailed => "turn_failed",
            Self::UsageUnavailable => "usage_unavailable",
            Self::VersionMismatch => "version_mismatch",
            Self::JsonlInvalid => "jsonl_invalid",
        }
    }
}

/// Launch facts the parent already holds before reading any child-written byte.
pub(crate) struct CodexParentEvidenceInputs<'a> {
    /// Version verified by the fixed version probe, when the probe ran.
    pub(crate) codex_version: Option<(u64, u64, u64)>,
    pub(crate) cwd: &'a Path,
    pub(crate) requested_model: Option<&'a str>,
    pub(crate) requested_effort: Option<&'a str>,
}

/// Derives the evidence from the captured stdout stream and the parent-owned Codex home.
/// `stdout` is `None` when the bounded capture was truncated and can no longer be trusted.
pub(crate) fn codex_parent_evidence_from_run(
    inputs: &CodexParentEvidenceInputs<'_>,
    stdout: Option<&[u8]>,
    codex_home: &SecureOutputRoot,
) -> CodexParentEvidence {
    let stream = stdout.ok_or(()).and_then(parse_exec_stream);
    codex_parent_evidence_from_stream(inputs, stream, codex_home)
}

/// App-server responses and notifications are not `codex exec --json` events.
/// Ephemeral turns have no rollout. Correlated client settings bind the request;
/// turn notifications supply usage. Client settings are not served identity.
pub(crate) fn codex_parent_evidence_from_app_server_run(
    inputs: &CodexParentEvidenceInputs<'_>,
    outcome: Option<&AppServerOutcome>,
    codex_home: &SecureOutputRoot,
) -> CodexParentEvidence {
    let Some(outcome) = outcome else {
        let mut evidence = codex_parent_evidence_from_stream(inputs, Err(()), codex_home);
        evidence.resolution_status = CodexParentResolutionStatus::TurnFailed.label().to_string();
        return evidence;
    };
    let reroute = outcome
        .reroute_message
        .as_deref()
        .and_then(parse_reroute_message);
    let invalid_reroute = outcome.reroute_message.is_some() && reroute.is_none();
    let start_model = if outcome.resolved_model.is_empty() || outcome.resolved_model.len() > 256 {
        CodexParentResolvedField::Unknown
    } else {
        CodexParentResolvedField::Known(outcome.resolved_model.clone())
    };
    let start_effort = outcome
        .resolved_effort
        .as_deref()
        .filter(|effort| !effort.is_empty() && effort.len() <= 64)
        .map(|effort| CodexParentResolvedField::Known(effort.to_string()))
        .unwrap_or(CodexParentResolvedField::Unknown);
    let observed_model = match &reroute {
        _ if invalid_reroute => CodexParentResolvedField::Unknown,
        Some(reroute) => CodexParentResolvedField::Known(reroute.to.clone()),
        None => CodexParentResolvedField::Unknown,
    };
    let model_mismatch = matches!(
        (inputs.requested_model, observed_model.known()),
        (Some(requested), Some(observed)) if requested != observed
    );
    let model_mismatch = model_mismatch
        || inputs
            .requested_model
            .is_some_and(|requested| start_model.known() != Some(requested));
    let mut status = CodexParentResolutionStatus::Complete;
    if inputs.requested_effort.is_some_and(|requested| {
        start_effort
            .known()
            .is_some_and(|actual| actual != requested)
    }) {
        status = status.min(CodexParentResolutionStatus::Ambiguous);
    }
    if inputs.codex_version.is_none() {
        status = status.min(CodexParentResolutionStatus::VersionMismatch);
    }
    if invalid_reroute
        || matches!(start_model, CodexParentResolvedField::Unknown)
        || reroute
            .as_ref()
            .is_some_and(|reroute| Some(reroute.from.as_str()) != start_model.known())
    {
        status = status.min(CodexParentResolutionStatus::Ambiguous);
    }
    if outcome.status != TurnTerminalStatus::Completed {
        status = status.min(CodexParentResolutionStatus::TurnFailed);
    }
    let turn_usage = match outcome.token_usage {
        Some(usage) if usage.input_tokens > 0 || usage.output_tokens > 0 => {
            CodexParentTurnUsage::Known {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                cached_input_tokens: usage.cached_input_tokens,
                reasoning_output_tokens: usage.reasoning_output_tokens,
            }
        }
        _ => {
            if outcome.status == TurnTerminalStatus::Completed {
                status = status.min(CodexParentResolutionStatus::UsageUnavailable);
            }
            CodexParentTurnUsage::Unknown {
                reason: "the app-server turn had no nonzero correlated cumulative usage"
                    .to_string(),
            }
        }
    };
    CodexParentEvidence {
        codex_version: inputs.codex_version.map(format_version),
        thread_id: Some(outcome.thread_id.clone()),
        requested_model: inputs.requested_model.map(str::to_string),
        requested_effort: inputs.requested_effort.map(str::to_string),
        // Retain client settings separately from provider observations.
        rollout_model: start_model,
        rollout_effort: start_effort,
        observed_model,
        observed_effort: CodexParentResolvedField::Unknown,
        server_rerouted_model: reroute,
        model_mismatch,
        turn_usage,
        resolution_status: status.label().to_string(),
    }
}

fn codex_parent_evidence_from_stream(
    inputs: &CodexParentEvidenceInputs<'_>,
    stream: Result<ExecStreamSummary, ()>,
    codex_home: &SecureOutputRoot,
) -> CodexParentEvidence {
    let rollout = match &stream {
        Ok(stream) => match stream.thread_id.as_deref() {
            Some(thread_id) => {
                match codex_home.collect_regular_files(
                    Path::new(CODEX_SESSIONS_DIR),
                    CODEX_SESSIONS_COLLECT_LIMITS,
                ) {
                    Ok(files) => resolve_rollout(inputs, thread_id, &files),
                    Err(_) => {
                        RolloutResolution::failed(CodexParentResolutionStatus::RolloutMissing)
                    }
                }
            }
            None => RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid),
        },
        Err(()) => RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid),
    };
    assemble_evidence(inputs, stream, rollout)
}

fn assemble_evidence(
    inputs: &CodexParentEvidenceInputs<'_>,
    stream: Result<ExecStreamSummary, ()>,
    rollout: RolloutResolution,
) -> CodexParentEvidence {
    let response = stream
        .as_ref()
        .ok()
        .and_then(|stream| stream.provider_response.as_ref());
    let provider_model = response
        .map(|response| response.0.clone())
        .unwrap_or(CodexParentResolvedField::Unknown);
    let provider_effort = response
        .map(|response| response.1.clone())
        .unwrap_or(CodexParentResolvedField::Unknown);
    let response_missing_model = response.is_some() && provider_model.known().is_none();
    let mut status = CodexParentResolutionStatus::Complete;
    let mut note = |candidate: CodexParentResolutionStatus| {
        status = status.min(candidate);
    };

    let (thread_id, reroute, turn_usage) = match stream {
        Ok(stream) => {
            if stream.thread_started != 1 {
                note(CodexParentResolutionStatus::JsonlInvalid);
            }
            if stream.turn_failed > 0 {
                note(CodexParentResolutionStatus::TurnFailed);
            }
            let turn_usage = if stream.turn_failed > 0 {
                CodexParentTurnUsage::Unknown {
                    reason: "the Codex stream reported turn.failed".to_string(),
                }
            } else {
                match stream.last_usage {
                    None => CodexParentTurnUsage::Unknown {
                        reason: "the Codex stream carried no turn.completed usage".to_string(),
                    },
                    Some(usage) if usage.input_tokens == 0 && usage.output_tokens == 0 => {
                        CodexParentTurnUsage::Unknown {
                            reason:
                                "turn.completed usage was all zero (no token notification arrived)"
                                    .to_string(),
                        }
                    }
                    Some(usage) => CodexParentTurnUsage::Known {
                        input_tokens: usage.input_tokens,
                        output_tokens: usage.output_tokens,
                        cached_input_tokens: usage.cached_input_tokens,
                        reasoning_output_tokens: usage.reasoning_output_tokens,
                    },
                }
            };
            if matches!(turn_usage, CodexParentTurnUsage::Unknown { .. }) && stream.turn_failed == 0
            {
                note(CodexParentResolutionStatus::UsageUnavailable);
            }
            (stream.thread_id, stream.reroute, turn_usage)
        }
        Err(()) => {
            note(CodexParentResolutionStatus::JsonlInvalid);
            (
                None,
                None,
                CodexParentTurnUsage::Unknown {
                    reason: "the Codex stream was not valid JSONL".to_string(),
                },
            )
        }
    };
    if response_missing_model
        || inputs.requested_effort.is_some_and(|requested| {
            rollout
                .effort
                .known()
                .is_some_and(|actual| actual != requested)
        })
    {
        note(CodexParentResolutionStatus::Ambiguous);
    }
    if let Some(failure) = rollout.failure {
        note(failure);
    }

    let observed_model = match &reroute {
        Some(reroute) => CodexParentResolvedField::Known(reroute.to.clone()),
        None => provider_model,
    };
    let observed_effort = provider_effort;
    let model_mismatch = matches!(
        (inputs.requested_model, observed_model.known()),
        (Some(requested), Some(observed)) if requested != observed
    );

    let model_mismatch = model_mismatch
        || matches!(
            (inputs.requested_model, rollout.model.known()),
            (Some(requested), Some(resolved)) if requested != resolved
        );
    CodexParentEvidence {
        codex_version: inputs.codex_version.map(format_version),
        thread_id,
        requested_model: inputs.requested_model.map(str::to_string),
        requested_effort: inputs.requested_effort.map(str::to_string),
        rollout_model: rollout.model,
        rollout_effort: rollout.effort,
        observed_model,
        observed_effort,
        server_rerouted_model: reroute,
        model_mismatch,
        turn_usage,
        resolution_status: status.label().to_string(),
    }
}

fn format_version((major, minor, patch): (u64, u64, u64)) -> String {
    format!("{major}.{minor}.{patch}")
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct StreamUsage {
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    reasoning_output_tokens: u64,
}

#[derive(Debug, Default)]
struct ExecStreamSummary {
    thread_started: usize,
    thread_id: Option<String>,
    turn_failed: usize,
    /// Usage from the last `turn.completed`; Codex reports cumulative totals there.
    last_usage: Option<StreamUsage>,
    reroute: Option<CodexServerRerouteEvidence>,
    provider_response: Option<(CodexParentResolvedField, CodexParentResolvedField)>,
}

// Parse original envelope bytes so duplicate identity keys cannot be collapsed.
#[derive(Deserialize)]
struct ProviderCompletedEvent {
    response: ProviderCompletedResponse,
}
#[derive(Deserialize)]
struct ProviderCompletedResponse {
    status: String,
    model: Option<String>,
    reasoning: Option<ProviderResponseReasoning>,
}
#[derive(Deserialize)]
struct ProviderResponseReasoning {
    effort: Option<String>,
}

/// Summarizes the `codex exec --json` stream. `Err(())` means the capture is not valid JSONL.
fn parse_exec_stream(stdout: &[u8]) -> Result<ExecStreamSummary, ()> {
    let contents = std::str::from_utf8(stdout).map_err(|_| ())?;
    let mut summary = ExecStreamSummary::default();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let event: serde_json::Value = serde_json::from_str(line).map_err(|_| ())?;
        match event.get("type").and_then(serde_json::Value::as_str) {
            Some("thread.started") => {
                summary.thread_started = summary.thread_started.saturating_add(1);
                if summary.thread_id.is_none() {
                    summary.thread_id = event
                        .get("thread_id")
                        .and_then(serde_json::Value::as_str)
                        .filter(|id| !id.is_empty())
                        .map(str::to_string);
                }
            }
            Some("response.completed") => {
                // An optional native Responses envelope, never an agent message
                // or thread/start configuration. Require a single completed response.
                let response = serde_json::from_str::<ProviderCompletedEvent>(line)
                    .map_err(|_| ())?
                    .response;
                if response.status != "completed" || summary.provider_response.is_some() {
                    return Err(());
                }
                let field = |value: Option<String>| -> Result<CodexParentResolvedField, ()> {
                    match value {
                        None => Ok(CodexParentResolvedField::Unknown),
                        Some(value) if !value.is_empty() && value.len() <= 256 => {
                            Ok(CodexParentResolvedField::Known(value))
                        }
                        _ => Err(()),
                    }
                };
                summary.provider_response = Some((
                    field(response.model)?,
                    field(response.reasoning.and_then(|r| r.effort))?,
                ));
            }
            Some("turn.failed") => {
                summary.turn_failed = summary.turn_failed.saturating_add(1);
            }
            Some("turn.completed") => {
                let usage = event.get("usage").ok_or(())?;
                let field = |name: &str| -> Result<u64, ()> {
                    match usage.get(name) {
                        None => Ok(0),
                        Some(value) => value.as_u64().ok_or(()),
                    }
                };
                summary.last_usage = Some(StreamUsage {
                    input_tokens: field("input_tokens")?,
                    output_tokens: field("output_tokens")?,
                    cached_input_tokens: field("cached_input_tokens")?,
                    reasoning_output_tokens: field("reasoning_output_tokens")?,
                });
            }
            Some("item.completed") => {
                let Some(item) = event.get("item") else {
                    continue;
                };
                if item.get("type").and_then(serde_json::Value::as_str) != Some("error") {
                    continue;
                }
                if let Some(message) = item.get("message").and_then(serde_json::Value::as_str) {
                    if message.starts_with(CODEX_REROUTE_MESSAGE_PREFIX) {
                        // A malformed or conflicting notice cannot silently restore the
                        // rollout/requested model as the whole-turn billing identity.
                        let reroute = parse_reroute_message(message).ok_or(())?;
                        if summary.reroute.is_some() {
                            return Err(());
                        }
                        summary.reroute = Some(reroute);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(summary)
}

/// Parses `model rerouted: <from> -> <to> (...)`. Only the exact upstream shape is accepted.
fn parse_reroute_message(message: &str) -> Option<CodexServerRerouteEvidence> {
    let rest = message.strip_prefix(CODEX_REROUTE_MESSAGE_PREFIX)?;
    let (from, rest) = rest.split_once(CODEX_REROUTE_MESSAGE_ARROW)?;
    let to = rest
        .split([' ', '\n', '\r', '\t'])
        .next()
        .unwrap_or_default()
        .trim_end_matches(['.', ',', ';']);
    let from = from.trim();
    if from.is_empty() || to.is_empty() || from.contains(char::is_whitespace) {
        return None;
    }
    Some(CodexServerRerouteEvidence {
        from: from.to_string(),
        to: to.to_string(),
    })
}

#[derive(Debug)]
struct RolloutResolution {
    model: CodexParentResolvedField,
    effort: CodexParentResolvedField,
    failure: Option<CodexParentResolutionStatus>,
}

impl RolloutResolution {
    fn failed(status: CodexParentResolutionStatus) -> Self {
        Self {
            model: CodexParentResolvedField::Unknown,
            effort: CodexParentResolvedField::Unknown,
            failure: Some(status),
        }
    }
}

fn resolve_rollout(
    inputs: &CodexParentEvidenceInputs<'_>,
    thread_id: &str,
    files: &[CollectedRegularFile],
) -> RolloutResolution {
    let rollouts = files
        .iter()
        .filter(|file| rollout_file_thread_id(&file.relative_path).is_some())
        .collect::<Vec<_>>();
    if rollouts.is_empty() {
        return RolloutResolution::failed(CodexParentResolutionStatus::RolloutMissing);
    }
    let matching = rollouts
        .iter()
        .filter(|file| rollout_file_thread_id(&file.relative_path) == Some(thread_id))
        .collect::<Vec<_>>();
    let rollout = match matching.as_slice() {
        [] => return RolloutResolution::failed(CodexParentResolutionStatus::ThreadIdMismatch),
        [single] => **single,
        _ => return RolloutResolution::failed(CodexParentResolutionStatus::Ambiguous),
    };
    let Ok(parsed) = parse_rollout(&rollout.bytes) else {
        return RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid);
    };
    let Some(meta) = parsed.session_meta else {
        return RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid);
    };
    if meta.id.as_deref() != Some(thread_id) {
        return RolloutResolution::failed(CodexParentResolutionStatus::ThreadIdMismatch);
    }
    if meta.cwd.as_deref().map(Path::new) != Some(inputs.cwd) {
        return RolloutResolution::failed(CodexParentResolutionStatus::Ambiguous);
    }
    if parsed.turn_contexts.is_empty() {
        return RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid);
    }
    let model = uniform_value(
        parsed
            .turn_contexts
            .iter()
            .map(|turn| turn.model.as_deref()),
    );
    let effort = uniform_value(
        parsed
            .turn_contexts
            .iter()
            .map(|turn| turn.effort.as_deref()),
    );
    let mut failure = None;
    if model.known().is_none()
        || !crate::runtime_adapter::effort_matches_request(inputs.requested_effort, None)
        || parsed.turn_contexts.iter().any(|turn| {
            turn.effort
                .as_deref()
                .is_some_and(|effort| Some(effort) != inputs.requested_effort)
        })
    {
        failure = Some(CodexParentResolutionStatus::Ambiguous);
    }
    if let (Some(expected), Some(actual)) = (inputs.codex_version, meta.cli_version.as_deref()) {
        if actual.trim().trim_start_matches('v') != format_version(expected) {
            failure = Some(failure.map_or(
                CodexParentResolutionStatus::VersionMismatch,
                |existing: CodexParentResolutionStatus| {
                    existing.min(CodexParentResolutionStatus::VersionMismatch)
                },
            ));
        }
    }
    RolloutResolution {
        model,
        effort,
        failure,
    }
}

/// Known only when every `turn_context` carries the same non-empty value.
fn uniform_value<'a>(values: impl Iterator<Item = Option<&'a str>>) -> CodexParentResolvedField {
    let mut uniform: Option<&str> = None;
    for value in values {
        match value {
            Some(value) if !value.is_empty() => match uniform {
                None => uniform = Some(value),
                Some(existing) if existing == value => {}
                Some(_) => return CodexParentResolvedField::Unknown,
            },
            _ => return CodexParentResolvedField::Unknown,
        }
    }
    uniform.map_or(CodexParentResolvedField::Unknown, |value| {
        CodexParentResolvedField::Known(value.to_string())
    })
}

/// Extracts `<thread_id>` from `rollout-<YYYY-MM-DDTHH-MM-SS>-<thread_id>.jsonl`.
fn rollout_file_thread_id(relative_path: &Path) -> Option<&str> {
    let name = relative_path.file_name()?.to_str()?;
    let stem = name
        .strip_prefix(CODEX_ROLLOUT_PREFIX)?
        .strip_suffix(CODEX_ROLLOUT_SUFFIX)?;
    if stem.len() <= CODEX_ROLLOUT_TIMESTAMP_LEN + 1
        || !stem.is_char_boundary(CODEX_ROLLOUT_TIMESTAMP_LEN)
    {
        return None;
    }
    let (timestamp, rest) = stem.split_at(CODEX_ROLLOUT_TIMESTAMP_LEN);
    let timestamp_shape = timestamp
        .bytes()
        .enumerate()
        .all(|(index, byte)| match index {
            4 | 7 | 13 | 16 => byte == b'-',
            10 => byte == b'T',
            _ => byte.is_ascii_digit(),
        });
    if !timestamp_shape {
        return None;
    }
    let thread_id = rest.strip_prefix('-')?;
    (!thread_id.is_empty()).then_some(thread_id)
}

#[derive(Debug, Default)]
struct RolloutSummary {
    session_meta: Option<RolloutSessionMeta>,
    turn_contexts: Vec<RolloutTurnContext>,
}

#[derive(Debug, Default)]
struct RolloutSessionMeta {
    id: Option<String>,
    cwd: Option<String>,
    cli_version: Option<String>,
}

#[derive(Debug, Default)]
struct RolloutTurnContext {
    model: Option<String>,
    effort: Option<String>,
}

/// Summarizes a rollout. Only `session_meta` and `turn_context` lines are interpreted; every
/// line must still be valid JSON so a truncated or corrupted rollout fails closed.
fn parse_rollout(bytes: &[u8]) -> Result<RolloutSummary, ()> {
    let contents = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut summary = RolloutSummary::default();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let event: serde_json::Value = serde_json::from_str(line).map_err(|_| ())?;
        let payload = event.get("payload");
        let string_field = |name: &str| -> Option<String> {
            payload
                .and_then(|payload| payload.get(name))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        match event.get("type").and_then(serde_json::Value::as_str) {
            Some("session_meta") => {
                if summary.session_meta.is_some() {
                    return Err(());
                }
                summary.session_meta = Some(RolloutSessionMeta {
                    id: string_field("id"),
                    cwd: string_field("cwd"),
                    cli_version: string_field("cli_version"),
                });
            }
            Some("turn_context") => {
                let model = string_field("model");
                if model.is_none() {
                    return Err(());
                }
                summary.turn_contexts.push(RolloutTurnContext {
                    model,
                    effort: string_field("effort"),
                });
            }
            _ => {}
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(cwd: &'a Path) -> CodexParentEvidenceInputs<'a> {
        CodexParentEvidenceInputs {
            codex_version: Some((0, 144, 4)),
            cwd,
            requested_model: Some("gpt-5-codex"),
            requested_effort: Some("high"),
        }
    }

    fn stream(lines: &[&str]) -> ExecStreamSummary {
        parse_exec_stream(lines.join("\n").as_bytes()).expect("valid stream")
    }

    fn rollout_file(name: &str, lines: &[&str]) -> CollectedRegularFile {
        CollectedRegularFile {
            relative_path: Path::new("sessions/2026/09/19").join(name),
            bytes: format!("{}\n", lines.join("\n")).into_bytes(),
        }
    }

    const THREAD: &str = "0199a4b3-7f1e-7c2a-9d0e-3f4a5b6c7d8e";
    const ROLLOUT_NAME: &str =
        "rollout-2026-09-19T07-00-00-0199a4b3-7f1e-7c2a-9d0e-3f4a5b6c7d8e.jsonl";

    fn session_meta(cwd: &Path) -> String {
        format!(
            r#"{{"timestamp":"2026-09-19T07:00:00.000Z","type":"session_meta","payload":{{"id":"{THREAD}","timestamp":"2026-09-19T07:00:00.000Z","cwd":"{}","originator":"codex_exec","cli_version":"0.144.4","source":"exec"}}}}"#,
            cwd.display()
        )
    }

    fn turn_context(cwd: &Path, model: &str, effort: Option<&str>) -> String {
        let effort = effort.map_or("null".to_string(), |effort| format!("\"{effort}\""));
        format!(
            r#"{{"timestamp":"2026-09-19T07:00:01.000Z","type":"turn_context","payload":{{"turn_id":"turn-1","cwd":"{}","approval_policy":"never","sandbox_policy":{{"type":"workspace-write"}},"model":"{model}","effort":{effort},"summary":"auto"}}}}"#,
            cwd.display()
        )
    }

    #[test]
    fn exec_stream_summary_reads_thread_usage_failures_and_reroutes() {
        let summary = stream(&[
            r#"{"type":"thread.started","thread_id":"t-1"}"#,
            r#"{"type":"turn.started"}"#,
            r#"{"type":"item.completed","item":{"id":"item_0","type":"error","message":"model rerouted: gpt-5-codex -> gpt-5-codex-mini (server capacity)"}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":10,"cached_input_tokens":4,"output_tokens":6,"reasoning_output_tokens":2}}"#,
            r#"{"type":"turn.completed","usage":{"input_tokens":30,"cached_input_tokens":8,"output_tokens":12,"reasoning_output_tokens":5}}"#,
        ]);
        assert_eq!(summary.thread_started, 1);
        assert_eq!(summary.thread_id.as_deref(), Some("t-1"));
        assert_eq!(summary.turn_failed, 0);
        assert_eq!(
            summary.last_usage,
            Some(StreamUsage {
                input_tokens: 30,
                output_tokens: 12,
                cached_input_tokens: 8,
                reasoning_output_tokens: 5,
            })
        );
        assert_eq!(
            summary.reroute,
            Some(CodexServerRerouteEvidence {
                from: "gpt-5-codex".to_string(),
                to: "gpt-5-codex-mini".to_string(),
            })
        );

        let failed = stream(&[
            r#"{"type":"thread.started","thread_id":"t-1"}"#,
            r#"{"type":"turn.failed","error":{"message":"boom"}}"#,
        ]);
        assert_eq!(failed.turn_failed, 1);
        assert!(parse_exec_stream(b"{\"type\":\"thread.started\"\n").is_err());
        assert!(parse_exec_stream(b"\xff\xfe").is_err());
        assert!(
            parse_exec_stream(br#"{"type":"turn.completed","usage":{"input_tokens":"ten"}}"#)
                .is_err()
        );
    }

    #[test]
    fn reroute_message_requires_the_exact_upstream_shape() {
        assert_eq!(
            parse_reroute_message("model rerouted: a -> b"),
            Some(CodexServerRerouteEvidence {
                from: "a".to_string(),
                to: "b".to_string(),
            })
        );
        assert_eq!(
            parse_reroute_message("model rerouted: a -> b (quota exhausted)."),
            Some(CodexServerRerouteEvidence {
                from: "a".to_string(),
                to: "b".to_string(),
            })
        );
        assert_eq!(parse_reroute_message("rerouted: a -> b"), None);
        assert_eq!(parse_reroute_message("model rerouted: a b -> c"), None);
        assert_eq!(parse_reroute_message("model rerouted: a -> "), None);
    }

    #[test]
    fn rollout_file_names_yield_their_thread_id() {
        assert_eq!(
            rollout_file_thread_id(Path::new(&format!("sessions/2026/09/19/{ROLLOUT_NAME}"))),
            Some(THREAD)
        );
        assert_eq!(
            rollout_file_thread_id(Path::new("rollout-2026-09-19T07-00-00-thread-1.jsonl")),
            Some("thread-1")
        );
        assert_eq!(
            rollout_file_thread_id(Path::new("rollout-2026-09-19T07-00-00-.jsonl")),
            None
        );
        assert_eq!(
            rollout_file_thread_id(Path::new("rollout-2026-09-19-07-00-00-thread.jsonl")),
            None
        );
        assert_eq!(rollout_file_thread_id(Path::new("history.jsonl")), None);
        assert_eq!(
            rollout_file_thread_id(Path::new("rollout-2026-09-19T07-00-00-thread.json")),
            None
        );
    }

    #[test]
    fn complete_evidence_requires_matching_rollout_and_nonzero_usage() {
        let cwd = Path::new("/work/tree");
        let inputs = inputs(cwd);
        let stream = stream(&[
            format!(r#"{{"type":"thread.started","thread_id":"{THREAD}"}}"#).as_str(),
            r#"{"type":"turn.completed","usage":{"input_tokens":100,"cached_input_tokens":40,"output_tokens":20,"reasoning_output_tokens":7}}"#,
        ]);
        let files = vec![rollout_file(
            ROLLOUT_NAME,
            &[
                &session_meta(cwd),
                &turn_context(cwd, "gpt-5-codex", Some("high")),
                &turn_context(cwd, "gpt-5-codex", Some("high")),
            ],
        )];
        let rollout = resolve_rollout(&inputs, THREAD, &files);
        let evidence = assemble_evidence(&inputs, Ok(stream), rollout);
        assert_eq!(
            evidence,
            CodexParentEvidence {
                codex_version: Some("0.144.4".to_string()),
                thread_id: Some(THREAD.to_string()),
                requested_model: Some("gpt-5-codex".to_string()),
                requested_effort: Some("high".to_string()),
                rollout_model: CodexParentResolvedField::Known("gpt-5-codex".to_string()),
                rollout_effort: CodexParentResolvedField::Known("high".to_string()),
                observed_model: CodexParentResolvedField::Unknown,
                observed_effort: CodexParentResolvedField::Unknown,
                server_rerouted_model: None,
                model_mismatch: false,
                turn_usage: CodexParentTurnUsage::Known {
                    input_tokens: 100,
                    output_tokens: 20,
                    cached_input_tokens: 40,
                    reasoning_output_tokens: 7,
                },
                resolution_status: "complete".to_string(),
            }
        );
    }

    #[test]
    fn native_provider_response_preserves_reports_and_refuses_contradictions_or_missing_model() {
        let cwd = Path::new("/work/tree");
        let inputs = inputs(cwd);
        for (model, effort, accepted) in [
            (Some("gpt-5-codex"), Some("high"), true),
            (Some("gpt-5-codex"), None, true),
            (Some("gpt-5-codex"), Some("low"), false),
            (Some("gpt-5-codex"), Some("xhigh"), false),
            (Some("other-model"), Some("high"), false),
            (None, Some("high"), false),
        ] {
            let lines = [
                format!(r#"{{"type":"thread.started","thread_id":"{THREAD}"}}"#),
                serde_json::json!({"type":"response.completed","response":{
                    "status":"completed","model":model,"reasoning":{"effort":effort}
                }})
                .to_string(),
                r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":2}}"#.into(),
            ];
            let captured = parse_exec_stream(lines.join("\n").as_bytes());
            let rollout = RolloutResolution {
                model: CodexParentResolvedField::Known("gpt-5-codex".into()),
                effort: CodexParentResolvedField::Known("high".into()),
                failure: None,
            };
            let evidence = assemble_evidence(&inputs, captured, rollout);
            assert_eq!(evidence.observed_model.known(), model);
            assert_eq!(evidence.observed_effort.known(), effort);
            assert_eq!(
                evidence.identity_matches_request(),
                accepted,
                "{model:?}/{effort:?}"
            );
        }
        assert!(parse_exec_stream(br#"{"type":"response.completed","response":{"status":"completed","model":"one","model":"two"}}"#).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ephemeral_app_server_settings_are_requested_identity_without_rollout() {
        use super::super::codex_app_server::{
            AppServerTokenUsage, CommandExecutionEvidence, TurnTerminalStatus,
        };

        let temp = tempfile::tempdir().expect("private app-server home fixture");
        let codex_home = SecureOutputRoot::open_or_create(&temp.path().join("codex-home"))
            .expect("private Codex home");
        let inputs = CodexParentEvidenceInputs {
            codex_version: Some((0, 144, 4)),
            cwd: Path::new("/work/tree"),
            requested_model: Some("gpt-5.6-sol"),
            requested_effort: Some("xhigh"),
        };
        let mut outcome = AppServerOutcome {
            protocol_error: None,
            budget_interruption: None,
            weekly_allowance_exhaustion: None,
            thread_id: "ephemeral-thread".to_string(),
            turn_id: "ephemeral-turn".to_string(),
            status: TurnTerminalStatus::Completed,
            resolved_model: "gpt-5.6-sol".to_string(),
            resolved_effort: Some("xhigh".to_string()),
            token_usage: Some(AppServerTokenUsage {
                input_tokens: 25,
                output_tokens: 7,
                cached_input_tokens: 3,
                reasoning_output_tokens: 2,
            }),
            reroute_message: None,
            completed_items: 0,
            item_outcomes: Vec::new(),
            command_execution_evidence: CommandExecutionEvidence {
                thread_id: "ephemeral-thread".to_string(),
                turn_id: "ephemeral-turn".to_string(),
                turn_status: TurnTerminalStatus::Completed,
                observations: Vec::new(),
            },
            refused_ceiling_expansions: 0,
            gate_denials: Vec::new(),
            final_message: None,
            auto_reviews: Vec::new(),
            duplex_fallback_required: false,
            messages_received: 1,
            bytes_received: 1,
        };
        let evidence =
            codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &codex_home);
        assert_eq!(evidence.resolution_status, "complete");
        assert_eq!(evidence.usage_model(), Some("gpt-5.6-sol"));
        outcome.resolved_model = "gpt-5.6-luna".to_string();
        let fallback =
            codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &codex_home);
        assert_eq!(fallback.usage_model(), None);
        assert!(fallback.model_mismatch);
        assert_eq!(fallback.requested_model.as_deref(), Some("gpt-5.6-sol"));
        outcome.resolved_model = "gpt-5.6-sol".to_string();
        assert_eq!(evidence.rollout_model.known(), Some("gpt-5.6-sol"));
        assert_eq!(evidence.rollout_effort.known(), Some("xhigh"));
        assert_eq!(evidence.observed_model, CodexParentResolvedField::Unknown);
        assert_eq!(evidence.observed_effort, CodexParentResolvedField::Unknown);
        assert!(matches!(
            evidence.turn_usage,
            CodexParentTurnUsage::Known {
                input_tokens: 25,
                output_tokens: 7,
                ..
            }
        ));

        outcome.resolved_effort = None;
        assert_eq!(
            codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &codex_home)
                .resolution_status,
            "complete"
        );
        outcome.resolved_effort = Some("xhigh".to_string());
        outcome.token_usage = None;
        assert_eq!(
            codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &codex_home)
                .resolution_status,
            "usage_unavailable"
        );
        outcome.token_usage = Some(AppServerTokenUsage {
            input_tokens: 25,
            output_tokens: 7,
            cached_input_tokens: 3,
            reasoning_output_tokens: 2,
        });
        outcome.reroute_message = Some("model rerouted: other -> gpt-5.6-luna".to_string());
        assert_eq!(
            codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &codex_home)
                .resolution_status,
            "ambiguous"
        );
    }

    #[test]
    fn rollout_resolution_reports_each_failure_with_unknown_fields() {
        let cwd = Path::new("/work/tree");
        let inputs = inputs(cwd);
        let good = |effort| turn_context(cwd, "gpt-5-codex", effort);

        let missing = resolve_rollout(&inputs, THREAD, &[]);
        assert_eq!(
            missing.failure,
            Some(CodexParentResolutionStatus::RolloutMissing)
        );
        assert_eq!(missing.model, CodexParentResolvedField::Unknown);

        let history_only = vec![CollectedRegularFile {
            relative_path: Path::new("sessions/history.jsonl").to_path_buf(),
            bytes: b"{}\n".to_vec(),
        }];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &history_only).failure,
            Some(CodexParentResolutionStatus::RolloutMissing)
        );

        let other_thread = vec![rollout_file(
            "rollout-2026-09-19T07-00-00-other-thread.jsonl",
            &[&session_meta(cwd), &good(Some("high"))],
        )];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &other_thread).failure,
            Some(CodexParentResolutionStatus::ThreadIdMismatch)
        );

        let duplicated = vec![
            rollout_file(ROLLOUT_NAME, &[&session_meta(cwd), &good(Some("high"))]),
            CollectedRegularFile {
                relative_path: Path::new("sessions/2026/09/18").join(ROLLOUT_NAME),
                bytes: format!("{}\n{}\n", session_meta(cwd), good(Some("high"))).into_bytes(),
            },
        ];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &duplicated).failure,
            Some(CodexParentResolutionStatus::Ambiguous)
        );

        let meta_mismatch = vec![rollout_file(
            ROLLOUT_NAME,
            &[
                &session_meta(cwd).replace(THREAD, "someone-else"),
                &good(Some("high")),
            ],
        )];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &meta_mismatch).failure,
            Some(CodexParentResolutionStatus::ThreadIdMismatch)
        );

        let foreign_cwd = vec![rollout_file(
            ROLLOUT_NAME,
            &[
                &session_meta(Path::new("/elsewhere")),
                &turn_context(Path::new("/elsewhere"), "gpt-5-codex", Some("high")),
            ],
        )];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &foreign_cwd).failure,
            Some(CodexParentResolutionStatus::Ambiguous)
        );

        let no_effort = resolve_rollout(
            &inputs,
            THREAD,
            &[rollout_file(
                ROLLOUT_NAME,
                &[&session_meta(cwd), &good(None)],
            )],
        );
        assert_eq!(no_effort.failure, None);
        assert_eq!(
            no_effort.model,
            CodexParentResolvedField::Known("gpt-5-codex".to_string())
        );
        assert_eq!(no_effort.effort, CodexParentResolvedField::Unknown);

        let two_models = resolve_rollout(
            &inputs,
            THREAD,
            &[rollout_file(
                ROLLOUT_NAME,
                &[
                    &session_meta(cwd),
                    &good(Some("high")),
                    &turn_context(cwd, "gpt-5-codex-mini", Some("high")),
                ],
            )],
        );
        assert_eq!(
            two_models.failure,
            Some(CodexParentResolutionStatus::Ambiguous)
        );
        assert_eq!(two_models.model, CodexParentResolvedField::Unknown);
        assert_eq!(
            two_models.effort,
            CodexParentResolvedField::Known("high".to_string())
        );

        let version_drift = resolve_rollout(
            &inputs,
            THREAD,
            &[rollout_file(
                ROLLOUT_NAME,
                &[
                    &session_meta(cwd).replace("0.144.4", "0.145.0"),
                    &good(Some("high")),
                ],
            )],
        );
        assert_eq!(
            version_drift.failure,
            Some(CodexParentResolutionStatus::VersionMismatch)
        );
        assert_eq!(
            version_drift.model,
            CodexParentResolvedField::Known("gpt-5-codex".to_string())
        );
        let unknown_probe = CodexParentEvidenceInputs {
            codex_version: None,
            ..inputs
        };
        assert_eq!(
            resolve_rollout(
                &unknown_probe,
                THREAD,
                &[rollout_file(
                    ROLLOUT_NAME,
                    &[
                        &session_meta(cwd).replace("0.144.4", "0.145.0"),
                        &good(Some("high")),
                    ],
                )],
            )
            .failure,
            None,
            "version comparison needs both sides known"
        );

        let no_session_meta = vec![rollout_file(ROLLOUT_NAME, &[&good(Some("high"))])];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &no_session_meta).failure,
            Some(CodexParentResolutionStatus::JsonlInvalid)
        );
        let no_turn_context = vec![rollout_file(ROLLOUT_NAME, &[&session_meta(cwd)])];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &no_turn_context).failure,
            Some(CodexParentResolutionStatus::JsonlInvalid)
        );
        let corrupt = vec![rollout_file(
            ROLLOUT_NAME,
            &[&session_meta(cwd), "{\"type\":\"turn_context\""],
        )];
        assert_eq!(
            resolve_rollout(&inputs, THREAD, &corrupt).failure,
            Some(CodexParentResolutionStatus::JsonlInvalid)
        );
    }

    #[test]
    fn stream_failures_take_priority_and_reroutes_define_the_observed_model() {
        let cwd = Path::new("/work/tree");
        let inputs = inputs(cwd);
        let rollout = || {
            resolve_rollout(
                &inputs,
                THREAD,
                &[rollout_file(
                    ROLLOUT_NAME,
                    &[
                        &session_meta(cwd),
                        &turn_context(cwd, "gpt-5-codex", Some("high")),
                    ],
                )],
            )
        };
        let started = format!(r#"{{"type":"thread.started","thread_id":"{THREAD}"}}"#);

        let failed = assemble_evidence(
            &inputs,
            Ok(stream(&[
                &started,
                r#"{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":5}}"#,
                r#"{"type":"turn.failed","error":{"message":"boom"}}"#,
            ])),
            rollout(),
        );
        assert_eq!(failed.resolution_status, "turn_failed");
        assert_eq!(
            failed.rollout_model,
            CodexParentResolvedField::Known("gpt-5-codex".to_string())
        );
        assert!(matches!(
            failed.turn_usage,
            CodexParentTurnUsage::Unknown { .. }
        ));

        let zero_usage = assemble_evidence(
            &inputs,
            Ok(stream(&[
                &started,
                r#"{"type":"turn.completed","usage":{"input_tokens":0,"cached_input_tokens":0,"output_tokens":0,"reasoning_output_tokens":0}}"#,
            ])),
            rollout(),
        );
        assert_eq!(zero_usage.resolution_status, "usage_unavailable");
        assert!(matches!(
            zero_usage.turn_usage,
            CodexParentTurnUsage::Unknown { .. }
        ));
        assert_eq!(
            zero_usage.observed_effort,
            CodexParentResolvedField::Unknown
        );

        let no_turn = assemble_evidence(&inputs, Ok(stream(&[&started])), rollout());
        assert_eq!(no_turn.resolution_status, "usage_unavailable");

        let two_threads = assemble_evidence(
            &inputs,
            Ok(stream(&[
                &started,
                &started,
                r#"{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":5}}"#,
            ])),
            rollout(),
        );
        assert_eq!(two_threads.resolution_status, "jsonl_invalid");

        let invalid = assemble_evidence(
            &inputs,
            Err(()),
            RolloutResolution::failed(CodexParentResolutionStatus::JsonlInvalid),
        );
        assert_eq!(invalid.resolution_status, "jsonl_invalid");
        assert_eq!(invalid.thread_id, None);
        assert_eq!(invalid.observed_model, CodexParentResolvedField::Unknown);
        assert!(!invalid.model_mismatch);

        let rerouted = assemble_evidence(
            &inputs,
            Ok(stream(&[
                &started,
                r#"{"type":"item.completed","item":{"id":"item_0","type":"error","message":"model rerouted: gpt-5-codex -> gpt-5-codex-mini (capacity)"}}"#,
                r#"{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":5}}"#,
            ])),
            rollout(),
        );
        assert_eq!(rerouted.resolution_status, "complete");
        assert!(
            rerouted.usage_model().is_none(),
            "a reported target cannot allocate a split turn"
        );
        assert_eq!(
            rerouted.rollout_model,
            CodexParentResolvedField::Known("gpt-5-codex".to_string())
        );
        assert_eq!(
            rerouted.observed_model,
            CodexParentResolvedField::Known("gpt-5-codex-mini".to_string())
        );
        assert_eq!(
            rerouted.server_rerouted_model,
            Some(CodexServerRerouteEvidence {
                from: "gpt-5-codex".to_string(),
                to: "gpt-5-codex-mini".to_string(),
            })
        );
        assert!(rerouted.model_mismatch);

        let rollout_gone = assemble_evidence(
            &inputs,
            Ok(stream(&[
                &started,
                r#"{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":5}}"#,
            ])),
            RolloutResolution::failed(CodexParentResolutionStatus::RolloutMissing),
        );
        assert_eq!(rollout_gone.resolution_status, "rollout_missing");
        assert_eq!(
            rollout_gone.observed_model,
            CodexParentResolvedField::Unknown
        );
        assert_eq!(
            rollout_gone.turn_usage,
            CodexParentTurnUsage::Known {
                input_tokens: 5,
                output_tokens: 5,
                cached_input_tokens: 0,
                reasoning_output_tokens: 0,
            }
        );
    }

    #[test]
    fn model_attribution_cli_malformed_or_conflicting_reroutes_fail_closed() {
        let complete = r#"{"type":"turn.completed","usage":{"input_tokens":7,"output_tokens":3}}"#;
        for notices in [
            vec!["model rerouted: malformed"],
            vec!["model rerouted: a -> b", "model rerouted: b -> c"],
        ] {
            let mut lines = vec![format!(
                r#"{{"type":"thread.started","thread_id":"{THREAD}"}}"#
            )];
            lines.extend(notices.into_iter().map(|message| {
                serde_json::json!({
                    "type": "item.completed", "item": { "type": "error", "message": message }
                })
                .to_string()
            }));
            lines.push(complete.to_string());
            let capture = lines.join("\n");
            assert!(parse_exec_stream(capture.as_bytes()).is_err());
            assert_eq!(
                super::super::codex_usage_from_jsonl(capture.as_bytes())
                    .unwrap()
                    .unwrap()
                    .total_tokens,
                10,
                "identity failure must not erase valid token counters"
            );
        }
    }

    #[test]
    fn wire_round_trip_preserves_known_unknown_and_usage_variants() {
        let evidence = CodexParentEvidence {
            codex_version: None,
            thread_id: Some("t".to_string()),
            requested_model: None,
            requested_effort: Some("xhigh".to_string()),
            rollout_model: CodexParentResolvedField::Known("gpt-5-codex".to_string()),
            rollout_effort: CodexParentResolvedField::Unknown,
            observed_model: CodexParentResolvedField::Known("gpt-5-codex-mini".to_string()),
            observed_effort: CodexParentResolvedField::Unknown,
            server_rerouted_model: Some(CodexServerRerouteEvidence {
                from: "gpt-5-codex".to_string(),
                to: "gpt-5-codex-mini".to_string(),
            }),
            model_mismatch: false,
            turn_usage: CodexParentTurnUsage::Unknown {
                reason: "no usage".to_string(),
            },
            resolution_status: "ambiguous".to_string(),
        };
        let json = serde_json::to_value(&evidence).expect("serialize");
        assert_eq!(
            json["rollout_model"],
            serde_json::json!({"known": "gpt-5-codex"})
        );
        assert_eq!(json["rollout_effort"], serde_json::json!("unknown"));
        assert_eq!(
            json["turn_usage"],
            serde_json::json!({"status": "unknown", "reason": "no usage"})
        );
        let restored: CodexParentEvidence = serde_json::from_value(json).expect("deserialize");
        assert_eq!(restored, evidence);
        assert!(serde_json::from_str::<CodexParentEvidence>(
            r#"{"codex_version":null,"thread_id":null,"requested_model":null,"requested_effort":null,"rollout_model":"unknown","rollout_effort":"unknown","observed_model":"unknown","observed_effort":"unknown","server_rerouted_model":null,"model_mismatch":false,"turn_usage":{"status":"unknown","reason":"x"},"resolution_status":"complete","extra":1}"#
        )
        .is_err());
        for status in CodexParentResolutionStatus::LABELS {
            assert!(!status.is_empty());
        }
    }
}
