#![allow(dead_code)]

use crate::{
    gate_denial::GateDenial,
    process_runner::{ContainedProcessSession, InteractiveProcessRead},
};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    io::{BufRead, BufReader, Read, Write},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

const OUTPUT_AGENT_MESSAGE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// JSON envelope around a completed `agentMessage` so the advertised 8MB text
/// bound remains receivable as a single JSONL line.
const AGENT_MESSAGE_JSON_ENVELOPE_BYTES: usize = 256 * 1024;
const HARD_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const HARD_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const HARD_MAX_MESSAGES: usize = 16_384;
const HARD_MAX_PROMPT_BYTES: usize = 1024 * 1024;
const CANCELLATION_POLL_INTERVAL: Duration = Duration::from_millis(50);
const EXTERNAL_CODEX_PERMISSION_PROFILE: &str = "mars_external_codex";
const STARTUP_INFORMATION_MAX_MESSAGES: usize = 8;
const STARTUP_INFORMATION_MAX_BYTES: usize = 16 * 1024;
const THREAD_STATUS_MAX_MESSAGES: usize = 32;
const ACCOUNT_RATE_LIMIT_MAX_MESSAGES: usize = 4096;
const ACCOUNT_UPDATE_MAX_MESSAGES: usize = 64;
const THREAD_STATE_NOTICE_MAX_MESSAGES: usize = 64;
const MODERATION_METADATA_MAX_MESSAGES: usize = 4096;
const WARNING_MAX_MESSAGES: usize = 64;
const RETRY_NOTICE_MAX_MESSAGES: usize = 16;
const RETRY_NOTICE_MAX_BYTES: usize = 16 * 1024;
const WORKER_REQUEST_TOOL: &str = "mars_worker_request";
const WORKER_REQUEST_ID_MAX_BYTES: usize = 128;
const WORKER_REQUEST_RESULT_MAX_BYTES: usize = 64 * 1024;

// Informational prelude captured before thread/start on Codex 0.144.4 and 0.162.0.
// Upstream declares both methods as ServerNotification in app-server-protocol's common.rs.
// Deserialize the original bytes: Value alone would hide duplicate envelope/parameter keys.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StartupInformationEnvelope {
    method: String,
    params: StartupInformation,
    #[serde(default, rename = "emittedAtMs")]
    _emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StartupInformation {
    ConfigWarning {
        summary: String,
        details: Value,
    },
    RemoteControlStatusChanged {
        status: String,
        #[serde(rename = "serverName")]
        server_name: String,
        #[serde(rename = "installationId")]
        installation_id: String,
        #[serde(rename = "environmentId")]
        environment_id: Value,
    },
}

fn is_startup_information(message: &Value) -> bool {
    matches!(
        message.get("method").and_then(Value::as_str),
        Some("configWarning" | "remoteControl/status/changed")
    )
}

fn valid_startup_information(line: &[u8]) -> bool {
    if line.len() > STARTUP_INFORMATION_MAX_BYTES {
        return false;
    }
    match serde_json::from_slice::<StartupInformationEnvelope>(line) {
        Ok(StartupInformationEnvelope {
            method,
            params: StartupInformation::ConfigWarning { summary, details },
            ..
        }) => {
            method == "configWarning"
                && !summary.is_empty()
                && (details.is_null() || details.is_string())
        }
        Ok(StartupInformationEnvelope {
            method,
            params:
                StartupInformation::RemoteControlStatusChanged {
                    status,
                    server_name,
                    installation_id,
                    environment_id,
                },
            ..
        }) => {
            // Do not silently admit an active remote-control state or a bound environment.
            method == "remoteControl/status/changed"
                && status == "disabled"
                && !server_name.is_empty()
                && !installation_id.is_empty()
                && environment_id.is_null()
        }
        Err(_) => false,
    }
}

// `thread/started` may follow the thread/start response before turn/start's
// response. Preserve that lifecycle event without accepting an uncorrelated
// notification or hiding duplicate ID fields in the original JSON.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InterleavedThreadStarted {
    method: String,
    params: InterleavedThreadStartedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InterleavedThreadStartedParams {
    thread: InterleavedThreadIdentity,
}

#[derive(serde::Deserialize)]
struct InterleavedThreadIdentity {
    id: String,
}

fn valid_interleaved_thread_started(line: &[u8]) -> bool {
    if line.len() > STARTUP_INFORMATION_MAX_BYTES {
        return false;
    }
    matches!(
        serde_json::from_slice::<InterleavedThreadStarted>(line),
        Ok(InterleavedThreadStarted {
            method,
            params: InterleavedThreadStartedParams {
                thread: InterleavedThreadIdentity { id }
            },
            emitted_at_ms: _,
        }) if method == "thread/started" && !id.is_empty()
    )
}

// The audited app-server sends an active thread transition between the
// turn/start response and turn/started. These status changes are informational;
// only correlated, schema-valid transitions are admitted. They never complete
// a turn or grant approval.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadStatusChanged {
    method: String,
    params: ThreadStatusParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadStatusParams {
    #[serde(rename = "threadId")]
    thread_id: String,
    status: ThreadProgressStatus,
}

#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum ThreadProgressStatus {
    Active {
        #[serde(rename = "activeFlags")]
        active_flags: Vec<ThreadActiveFlag>,
    },
    // Empty struct variants enforce deny_unknown_fields on fieldless statuses.
    Idle {},
    SystemError {},
}

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ThreadActiveFlag {
    WaitingOnApproval,
    WaitingOnUserInput,
}

fn valid_thread_status_changed(line: &[u8]) -> bool {
    if line.len() > STARTUP_INFORMATION_MAX_BYTES {
        return false;
    }
    let Ok(notice) = serde_json::from_slice::<ThreadStatusChanged>(line) else {
        return false;
    };
    if notice.method != "thread/status/changed" || notice.params.thread_id.is_empty() {
        return false;
    }
    match notice.params.status {
        ThreadProgressStatus::Active { active_flags } => {
            active_flags.len() <= 2
                && (active_flags.len() < 2 || active_flags[0] != active_flags[1])
        }
        ThreadProgressStatus::Idle {} | ThreadProgressStatus::SystemError {} => true,
    }
}

#[derive(Default)]
struct ThreadLifecycleNotices {
    started: bool,
    status_count: usize,
    pending_turn_started: Option<Value>,
    pending_retry_notices: VecDeque<Value>,
}

// The v2 ErrorNotification marks transient stream errors with willRetry=true.
// Validate original bytes before admitting that exception to terminal errors.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryNotice {
    method: String,
    params: RetryNoticeParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetryNoticeParams {
    error: RetryTurnError,
    will_retry: bool,
    thread_id: String,
    turn_id: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetryTurnError {
    message: String,
    codex_error_info: Option<RetryErrorInfo>,
    additional_details: Option<String>,
    misalignment: Option<RetryMisalignment>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum RetryErrorInfo {
    ContextWindowExceeded,
    SessionBudgetExceeded,
    UsageLimitExceeded,
    RateLimitExceeded,
    FlexUnavailable,
    ServerOverloaded,
    CyberPolicy,
    MisalignmentPolicyViolation,
    TooManyDenials,
    HttpConnectionFailed {
        #[serde(rename = "httpStatusCode")]
        http_status_code: Option<u16>,
    },
    ResponseStreamConnectionFailed {
        #[serde(rename = "httpStatusCode")]
        http_status_code: Option<u16>,
    },
    InternalServerError,
    Unauthorized,
    BadRequest,
    ThreadRollbackFailed,
    SandboxError,
    ResponseStreamDisconnected {
        #[serde(rename = "httpStatusCode")]
        http_status_code: Option<u16>,
    },
    ResponseTooManyFailedAttempts {
        #[serde(rename = "httpStatusCode")]
        http_status_code: Option<u16>,
    },
    ActiveTurnNotSteerable {
        #[serde(rename = "turnKind")]
        turn_kind: RetryTurnKind,
    },
    ModelNotFound,
    PolicyCapacityUnavailable,
    InferenceHookDenied,
    Other,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
enum RetryTurnKind {
    Review,
    Compact,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetryMisalignment {
    error_type: Option<String>,
    detailed_explanation: Option<String>,
    steer: Option<RetryMisalignmentSteer>,
    review_target: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryMisalignmentSteer {
    message: String,
}

fn is_retry_notice(message: &Value) -> bool {
    message.get("method").and_then(Value::as_str) == Some("error")
        && message
            .pointer("/params/willRetry")
            .and_then(Value::as_bool)
            == Some(true)
}

fn valid_retry_notice(line: &[u8]) -> bool {
    if line.len() > RETRY_NOTICE_MAX_BYTES {
        return false;
    }
    matches!(
        serde_json::from_slice::<RetryNotice>(line),
        Ok(notice) if notice.method == "error"
            && notice.params.will_retry
            && !notice.params.thread_id.is_empty()
            && !notice.params.turn_id.is_empty()
    )
}

// Account telemetry is asynchronous: 0.162.0 emits it while waiting for either
// startup response as well as during inference. It is retained in raw capture,
// never used as authentication, model, usage, or completion evidence.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountUpdated {
    method: String,
    params: AccountUpdatedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountUpdatedParams {
    auth_mode: Option<AccountAuthMode>,
    plan_type: Option<AccountPlanType>,
}

// Enumerations from the generated AccountUpdatedNotification schemas of
// codex-cli 0.162.0 and 0.169.1.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
enum AccountAuthMode {
    Apikey,
    Chatgpt,
    ChatgptAuthTokens,
    Headers,
    AgentIdentity,
    PersonalAccessToken,
    BedrockApiKey,
    BedrockAccessKeys,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccountPlanType {
    Free,
    Go,
    Plus,
    Pro,
    Prolite,
    Promax,
    Team,
    SelfServeBusinessProlite,
    SelfServeBusinessUsageBased,
    Business,
    Ent26,
    EnterpriseCbpAutomation,
    EnterpriseCbpUsageBased,
    Enterprise,
    Edu,
    EduPlus,
    EduPro,
    Sci,
    SciPlus,
    Unknown,
}

fn valid_account_updated(line: &[u8]) -> bool {
    line.len() <= STARTUP_INFORMATION_MAX_BYTES
        && matches!(
            serde_json::from_slice::<AccountUpdated>(line),
            Ok(AccountUpdated { method, .. }) if method == "account/updated"
        )
}

// codex-cli 0.169.1 defines the thread/readState/changed and
// thread/section/changed notifications. They are retained in raw capture only
// and are never used as model, usage, read, or completion evidence.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadReadStateChanged {
    method: String,
    params: ThreadReadStateChangedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThreadReadStateChangedParams {
    thread_id: String,
    read_state: ThreadReadState,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThreadReadState {
    revision: String,
    #[serde(default)]
    first_unread: Option<ThreadFirstUnread>,
}

#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum ThreadFirstUnread {
    ThreadStart,
    Turn {
        #[serde(rename = "turnId")]
        turn_id: String,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadSectionChanged {
    method: String,
    params: ThreadSectionChangedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ThreadSectionChangedParams {
    thread_id: String,
    section_id: Option<String>,
}

// Serde cannot enforce deny_unknown_fields on the buffered content of an
// internally tagged enum, so the raw firstUnread keys are checked here.
fn valid_thread_first_unread(value: &Value) -> bool {
    let Value::Object(map) = value else {
        return matches!(value, Value::Null);
    };
    match map.get("type").and_then(Value::as_str) {
        Some("threadStart") => map.len() == 1,
        Some("turn") => {
            map.len() == 2
                && map
                    .get("turnId")
                    .is_some_and(|turn_id| turn_id.as_str().is_some_and(|s| !s.is_empty()))
        }
        _ => false,
    }
}

fn valid_thread_state_notice(line: &[u8]) -> bool {
    if line.len() > STARTUP_INFORMATION_MAX_BYTES {
        return false;
    }
    let Ok(message) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    match message.get("method").and_then(Value::as_str) {
        Some("thread/readState/changed") => matches!(
            serde_json::from_slice::<ThreadReadStateChanged>(line),
            Ok(notice) if notice.method == "thread/readState/changed"
                && !notice.params.thread_id.is_empty()
                && !notice.params.read_state.revision.is_empty()
                && message
                    .pointer("/params/readState/firstUnread")
                    .is_none_or(valid_thread_first_unread)
                && notice
                    .params
                    .read_state
                    .first_unread
                    .as_ref()
                    .is_none_or(|first| match first {
                        ThreadFirstUnread::ThreadStart => true,
                        ThreadFirstUnread::Turn { turn_id } => !turn_id.is_empty(),
                    })
        ),
        Some("thread/section/changed") => {
            message
                .pointer("/params")
                .is_some_and(|params| params.get("sectionId").is_some())
                && matches!(
                    serde_json::from_slice::<ThreadSectionChanged>(line),
                    Ok(notice) if notice.method == "thread/section/changed"
                        && !notice.params.thread_id.is_empty()
                        && notice
                            .params
                            .section_id
                            .as_ref()
                            .is_none_or(|section_id| !section_id.is_empty())
                )
        }
        _ => false,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerRequestResolved {
    method: String,
    params: ServerRequestResolvedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServerRequestResolvedParams {
    thread_id: String,
    request_id: Value,
}

fn valid_server_request_resolved(line: &[u8]) -> bool {
    line.len() <= STARTUP_INFORMATION_MAX_BYTES
        && matches!(
            serde_json::from_slice::<ServerRequestResolved>(line),
            Ok(notice) if notice.method == "serverRequest/resolved"
                && !notice.params.thread_id.is_empty()
                && RequestId::parse(&notice.params.request_id, "serverRequest/resolved").is_ok()
        )
}

// turn/started may race ahead of the turn/start response on 0.162.0. Hold
// exactly one validated lifecycle notice, then correlate its turn ID against
// the response before driving any items. No arbitrary notifications are queued.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnStarted {
    method: String,
    params: TurnStartedParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TurnStartedParams {
    thread_id: String,
    turn: StartedTurnIdentity,
}

#[derive(serde::Deserialize)]
struct StartedTurnIdentity {
    id: String,
    status: String,
}

fn valid_turn_started(line: &[u8]) -> bool {
    line.len() <= STARTUP_INFORMATION_MAX_BYTES
        && matches!(
            serde_json::from_slice::<TurnStarted>(line),
            Ok(notice) if notice.method == "turn/started"
                && validate_identifier(&notice.params.thread_id, "thread id", 256).is_ok()
                && validate_identifier(&notice.params.turn.id, "turn id", 256).is_ok()
                && notice.params.turn.status == "inProgress"
        )
}

// Codex emits account-wide rate-limit telemetry during a turn. It has no
// thread/turn identity and conveys no execution authority, so validate the
// original bounded JSON against the published shape before using it as evidence.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRateLimitsUpdated {
    method: String,
    params: AccountRateLimitsParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountRateLimitsParams {
    #[serde(rename = "rateLimits")]
    rate_limits: AccountRateLimitSnapshot,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountRateLimitSnapshot {
    limit_id: Option<String>,
    limit_name: Option<String>,
    normal_model_slug: Option<String>,
    primary: Option<AccountRateLimitWindow>,
    secondary: Option<AccountRateLimitWindow>,
    credits: Option<AccountCreditsSnapshot>,
    individual_limit: Option<AccountSpendControlLimit>,
    spend_control_reached: Option<bool>,
    plan_type: Option<String>,
    rate_limit_reached_type: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountRateLimitWindow {
    used_percent: i32,
    window_duration_mins: Option<i64>,
    resets_at: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountCreditsSnapshot {
    has_credits: bool,
    unlimited: bool,
    balance: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountSpendControlLimit {
    limit: String,
    used: String,
    remaining_percent: i32,
    resets_at: i64,
}

fn valid_account_rate_limits_updated(line: &[u8]) -> bool {
    line.len() <= STARTUP_INFORMATION_MAX_BYTES
        && matches!(
            serde_json::from_slice::<AccountRateLimitsUpdated>(line),
            Ok(AccountRateLimitsUpdated { method, .. }) if method == "account/rateLimits/updated"
        )
}

// Called only for a bounded, validated notification from the owned app-server
// transport. A generic rate limit, a model-specific bucket, or a short window
// cannot establish exhaustion of the Codex account's weekly allowance.
fn weekly_allowance_exhaustion(
    message: &Value,
    received_at_secs: u64,
) -> Option<crate::account_admission::WeeklyAllowanceExhausted> {
    let snapshot = message.pointer("/params/rateLimits")?;
    if snapshot.get("limitId")?.as_str()? != "codex" {
        return None;
    }
    let mut weekly = ["primary", "secondary"]
        .into_iter()
        .filter_map(|key| snapshot.get(key))
        .filter(|window| window.get("windowDurationMins").and_then(Value::as_u64) == Some(10_080));
    let window = weekly.next()?;
    if weekly.next().is_some() || window.get("usedPercent").and_then(Value::as_u64) != Some(100) {
        return None;
    }
    let observed_at_secs = match message.get("emittedAtMs").filter(|value| !value.is_null()) {
        Some(value) => value.as_u64()? / 1_000,
        None => received_at_secs,
    };
    let reset_at_secs = match window.get("resetsAt").filter(|value| !value.is_null()) {
        Some(value) => Some(value.as_u64()?),
        None => None,
    };
    let observation = crate::account_admission::WeeklyAllowanceExhausted {
        observed_at_secs,
        reset_at_secs,
    };
    observation
        .is_current(
            received_at_secs,
            crate::supervise::account_quota::WEEKLY_NOTICE_MAX_AGE_SECS,
        )
        .then_some(observation)
}

// Validate the envelope from original bytes so duplicate correlation keys cannot
// be hidden by Value. Provider-specific metadata fields remain open.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnModerationMetadata {
    method: String,
    params: TurnModerationMetadataParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TurnModerationMetadataParams {
    thread_id: String,
    turn_id: String,
    metadata: serde_json::Map<String, Value>,
}

fn valid_turn_moderation_metadata(line: &[u8]) -> bool {
    line.len() <= STARTUP_INFORMATION_MAX_BYTES
        && matches!(
            serde_json::from_slice::<TurnModerationMetadata>(line),
            Ok(TurnModerationMetadata { method, .. }) if method == "turn/moderationMetadata"
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportRead {
    Line,
    Timeout,
    Eof,
}

pub(crate) trait JsonLineTransport {
    fn receive(
        &mut self,
        wait: Duration,
        max_line_bytes: usize,
        destination: &mut Vec<u8>,
    ) -> Result<TransportRead, String>;

    fn send(&mut self, line: &[u8]) -> Result<(), String>;

    #[cfg(test)]
    fn expected_permission_profile<'a>(&self, requested: &'a str) -> &'a str {
        requested
    }
}

/// App-server JSONL over the process runner's borrowed, already-contained session.
///
/// This adapter owns no child and no raw stdio handles. Its two lifetimes prevent the transport
/// from outliving either the handler call or the underlying contained process.
pub(crate) struct ContainedJsonLineTransport<'session, 'process> {
    session: &'session mut ContainedProcessSession<'process>,
}

impl<'session, 'process> ContainedJsonLineTransport<'session, 'process> {
    pub(crate) fn new(session: &'session mut ContainedProcessSession<'process>) -> Self {
        Self { session }
    }
}

impl JsonLineTransport for ContainedJsonLineTransport<'_, '_> {
    fn receive(
        &mut self,
        wait: Duration,
        max_line_bytes: usize,
        destination: &mut Vec<u8>,
    ) -> Result<TransportRead, String> {
        match self
            .session
            .receive_line(wait, max_line_bytes, destination)?
        {
            InteractiveProcessRead::Line => Ok(TransportRead::Line),
            InteractiveProcessRead::Timeout => Ok(TransportRead::Timeout),
            InteractiveProcessRead::Eof => Ok(TransportRead::Eof),
        }
    }

    fn send(&mut self, line: &[u8]) -> Result<(), String> {
        self.session.send_line(line)
    }
}

enum ReaderEvent {
    Line(Vec<u8>),
    Eof,
    Failed(String),
}

/// A JSONL stdio transport whose blocking reader is isolated from the protocol deadline.
///
/// The reader thread never allocates more than the hard line ceiling for a single message.
/// Dropping the transport closes the receiver; ownership and termination of the app-server
/// process remain with the caller's process runner.
pub(crate) struct ThreadedStdioTransport<W> {
    receiver: mpsc::Receiver<ReaderEvent>,
    writer: W,
}

impl<W> ThreadedStdioTransport<W>
where
    W: Write,
{
    pub(crate) fn new<R>(reader: R, writer: W) -> Result<Self, AppServerError>
    where
        R: Read + Send + 'static,
    {
        let (sender, receiver) = mpsc::sync_channel(32);
        thread::Builder::new()
            .name("codex-app-server-jsonl".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(reader);
                loop {
                    match read_bounded_line(&mut reader) {
                        Ok(Some(line)) => {
                            if sender.send(ReaderEvent::Line(line)).is_err() {
                                return;
                            }
                        }
                        Ok(None) => {
                            let _ = sender.send(ReaderEvent::Eof);
                            return;
                        }
                        Err(error) => {
                            let _ = sender.send(ReaderEvent::Failed(error));
                            return;
                        }
                    }
                }
            })
            .map_err(|error| AppServerError::Transport {
                message: format!("failed to start bounded app-server reader: {error}"),
            })?;
        Ok(Self { receiver, writer })
    }
}

impl<W> JsonLineTransport for ThreadedStdioTransport<W>
where
    W: Write,
{
    fn receive(
        &mut self,
        wait: Duration,
        max_line_bytes: usize,
        destination: &mut Vec<u8>,
    ) -> Result<TransportRead, String> {
        destination.clear();
        match self.receiver.recv_timeout(wait) {
            Ok(ReaderEvent::Line(line)) => {
                if line.len() > max_line_bytes {
                    return Err("app-server message exceeded the configured line bound".to_string());
                }
                destination.extend_from_slice(&line);
                Ok(TransportRead::Line)
            }
            Ok(ReaderEvent::Eof) => Ok(TransportRead::Eof),
            Ok(ReaderEvent::Failed(message)) => Err(message),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(TransportRead::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(TransportRead::Eof),
        }
    }

    fn send(&mut self, line: &[u8]) -> Result<(), String> {
        self.writer
            .write_all(line)
            .and_then(|()| self.writer.write_all(b"\n"))
            .and_then(|()| self.writer.flush())
            .map_err(|error| format!("failed to write app-server JSONL: {error}"))
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|error| format!("failed to read app-server JSONL: {error}"))?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index.saturating_add(1));
        if line.len().saturating_add(take) > HARD_MAX_LINE_BYTES.saturating_add(1) {
            return Err("app-server message exceeded the hard line bound".to_string());
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppServerLimits {
    pub(crate) max_line_bytes: usize,
    pub(crate) max_total_bytes: usize,
    pub(crate) max_messages: usize,
    pub(crate) turn_timeout: Duration,
    pub(crate) approval_timeout: Duration,
    pub(crate) token_grant: Option<u64>,
}

impl Default for AppServerLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: OUTPUT_AGENT_MESSAGE_MAX_BYTES
                .saturating_add(AGENT_MESSAGE_JSON_ENVELOPE_BYTES),
            max_total_bytes: HARD_MAX_TOTAL_BYTES,
            max_messages: 8_192,
            turn_timeout: Duration::from_secs(300),
            approval_timeout: Duration::from_secs(30),
            token_grant: None,
        }
    }
}

impl AppServerLimits {
    fn validate(self) -> Result<Self, AppServerError> {
        if self.token_grant == Some(0) {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server token grant must be positive".to_string(),
            });
        }
        if self.max_line_bytes == 0 || self.max_line_bytes > HARD_MAX_LINE_BYTES {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server line bound is zero or exceeds the hard ceiling".to_string(),
            });
        }
        if self.max_total_bytes < self.max_line_bytes || self.max_total_bytes > HARD_MAX_TOTAL_BYTES
        {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server aggregate bound is smaller than one line or exceeds the hard ceiling"
                    .to_string(),
            });
        }
        if self.max_messages == 0 || self.max_messages > HARD_MAX_MESSAGES {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server message bound is zero or exceeds the hard ceiling".to_string(),
            });
        }
        if self.turn_timeout.is_zero() || self.approval_timeout.is_zero() {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server deadlines must be non-zero".to_string(),
            });
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppServerApprovalPolicy {
    OnRequest,
    Never,
}

impl AppServerApprovalPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::OnRequest => "on-request",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppServerTurn {
    pub(crate) cwd: String,
    pub(crate) permission_profile: String,
    pub(crate) approval_policy: AppServerApprovalPolicy,
    pub(crate) prompt: String,
    pub(crate) model: Option<String>,
    /// Selected Auditor requirement; other roles keep their existing qualification path.
    pub(crate) minimum_effort: Option<String>,
    pub(crate) output_schema: Option<Value>,
    /// Requests a proactive ChatGPT token refresh (`account/read` with
    /// `refreshToken: true`) before `thread/start`; set only when this
    /// invocation's auth lease claimed the single-flight refresh (#1039).
    /// This flag controls only the client request. Codex can refresh on its own.
    pub(crate) refresh_account: bool,
}

impl AppServerTurn {
    fn validate(&self) -> Result<(), AppServerError> {
        validate_identifier(&self.permission_profile, "permission profile", 128)?;
        if self.permission_profile != EXTERNAL_CODEX_PERMISSION_PROFILE {
            return Err(AppServerError::InvalidConfiguration {
                message:
                    "app-server permission profile differs from the fixed external Codex ceiling"
                        .to_string(),
            });
        }
        if self.cwd.is_empty()
            || self.cwd.len() > 16 * 1024
            || self.cwd.contains(['\0', '\n', '\r'])
        {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server cwd is empty or malformed".to_string(),
            });
        }
        if self.prompt.len() > HARD_MAX_PROMPT_BYTES || self.prompt.contains('\0') {
            return Err(AppServerError::InvalidConfiguration {
                message: "app-server prompt is malformed or exceeds its bound".to_string(),
            });
        }
        if let Some(model) = &self.model {
            validate_identifier(model, "model", 256)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalKind {
    CommandExecution,
    FileChange,
    PermissionExpansion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalDecision {
    Accept,
    Decline,
    Cancel,
}

impl ApprovalDecision {
    fn protocol_value(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Decline => "decline",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ApprovalRequest {
    pub(crate) kind: ApprovalKind,
    pub(crate) thread_id: String,
    pub(crate) turn_id: String,
    pub(crate) item_id: String,
    pub(crate) command: Option<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) ceiling_expansion_requested: bool,
    pub(crate) item: Value,
    pub(crate) raw_params: Value,
}

pub(crate) trait ApprovalReviewer {
    fn review(&mut self, request: ApprovalRequest) -> Result<ApprovalReview, String>;
}

impl<F> ApprovalReviewer for F
where
    F: FnMut(ApprovalRequest) -> Result<ApprovalReview, String>,
{
    fn review(&mut self, request: ApprovalRequest) -> Result<ApprovalReview, String> {
        self(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApprovalReview {
    pub(crate) decision: ApprovalDecision,
    pub(crate) denial: Option<GateDenial>,
}

impl ApprovalReview {
    pub(crate) fn accept() -> Self {
        Self {
            decision: ApprovalDecision::Accept,
            denial: None,
        }
    }

    pub(crate) fn decline(denial: GateDenial) -> Self {
        Self {
            decision: ApprovalDecision::Decline,
            denial: Some(denial),
        }
    }

    pub(crate) fn cancel(denial: Option<GateDenial>) -> Self {
        Self {
            decision: ApprovalDecision::Cancel,
            denial,
        }
    }

    fn validate(self) -> Result<Self, AppServerError> {
        let valid = match self.decision {
            ApprovalDecision::Accept => self.denial.is_none(),
            ApprovalDecision::Decline => self.denial.is_some(),
            ApprovalDecision::Cancel => true,
        };
        if valid {
            Ok(self)
        } else {
            Err(AppServerError::ApprovalReviewerLost)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AutoReviewEvidence {
    pub(crate) review_id: String,
    pub(crate) target_item_id: Option<String>,
    pub(crate) action_type: String,
    pub(crate) decision_source: String,
    pub(crate) status: String,
    pub(crate) rationale: Option<String>,
    pub(crate) risk_level: Option<String>,
    pub(crate) user_authorization: Option<String>,
    pub(crate) structured_policy_decision: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TurnTerminalStatus {
    Completed,
    Interrupted,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ItemOutcome {
    pub(crate) item_id: String,
    pub(crate) item_type: String,
    pub(crate) status: String,
}

/// Host-held protocol observations, never reconstructed from agent messages or run JSON.
/// An empty list is distinct from an unavailable transcript. Consumers must also check the
/// enclosing run's process/containment result and reject any incomplete observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandExecutionEvidence {
    pub(crate) thread_id: String,
    pub(crate) turn_id: String,
    pub(crate) turn_status: TurnTerminalStatus,
    pub(crate) observations: Vec<CommandExecutionObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CommandExecutionObservation {
    /// Both snapshots are unambiguous and consistent; this does not imply command success.
    /// A declined command has a null exit code and must never satisfy an execution claim.
    Complete {
        item_id: String,
        started: CommandExecutionSnapshot,
        completed: CommandExecutionSnapshot,
    },
    Incomplete {
        item_id: String,
        started: Option<CommandExecutionSnapshot>,
        reason: CommandExecutionObservationIssue,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommandExecutionObservationIssue {
    MissingOrInvalidStartedFields,
    MissingOrInvalidCompletedFields,
    CommandOrCwdMismatch,
    InconsistentStatusOrExitCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum CommandExecutionStatus {
    InProgress,
    Completed,
    Failed,
    Declined,
}

#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandExecutionSnapshot {
    pub(crate) command: String,
    pub(crate) cwd: String,
    pub(crate) status: CommandExecutionStatus,
    // Explicit null is meaningful; an absent field is not evidence of a null exit code.
    #[serde(deserialize_with = "deserialize_observed_exit_code")]
    pub(crate) exit_code: Option<i32>,
}

fn deserialize_observed_exit_code<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(deserializer)
}

impl fmt::Debug for CommandExecutionSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommandExecutionSnapshot")
            .field("command_bytes", &self.command.len())
            .field("cwd_bytes", &self.cwd.len())
            .field("status", &self.status)
            .field("exit_code", &self.exit_code)
            .finish()
    }
}

// Decode the original notification as well as its generic Value. Serde's named fields
// reject duplicate keys (including correlation keys), rather than trusting last-key-wins.
#[derive(serde::Deserialize)]
struct CommandExecutionNotification {
    method: String,
    params: CommandExecutionNotificationParams,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommandExecutionNotificationParams {
    thread_id: String,
    turn_id: String,
    item: CommandExecutionNotificationItem,
}

#[derive(serde::Deserialize)]
struct CommandExecutionNotificationItem {
    id: String,
    #[serde(rename = "type")]
    item_type: String,
    #[serde(flatten)]
    snapshot: CommandExecutionSnapshot,
}

fn observed_command_snapshot(line: &[u8]) -> Option<CommandExecutionSnapshot> {
    let notification: CommandExecutionNotification = serde_json::from_slice(line).ok()?;
    let snapshot = notification.params.item.snapshot;
    if snapshot.command.trim().is_empty()
        || snapshot.command.len() > 256 * 1024
        || snapshot.command.contains('\0')
        || snapshot.cwd.trim().is_empty()
        || snapshot.cwd.len() > 16 * 1024
        || snapshot.cwd.contains('\0')
    {
        return None;
    }
    Some(snapshot)
}

fn correlate_command_observation(
    item_id: &str,
    started: Option<CommandExecutionSnapshot>,
    completed: Option<CommandExecutionSnapshot>,
) -> CommandExecutionObservation {
    use CommandExecutionObservationIssue as Issue;
    use CommandExecutionStatus as Status;

    let incomplete = |reason| CommandExecutionObservation::Incomplete {
        item_id: item_id.to_string(),
        started: started.clone(),
        reason,
    };
    let Some(started) = started.as_ref() else {
        return incomplete(Issue::MissingOrInvalidStartedFields);
    };
    let Some(completed) = completed else {
        return incomplete(Issue::MissingOrInvalidCompletedFields);
    };
    if started.command != completed.command || started.cwd != completed.cwd {
        return incomplete(Issue::CommandOrCwdMismatch);
    }
    let terminal_consistent = match completed.status {
        Status::Completed => completed.exit_code == Some(0),
        Status::Failed => completed.exit_code.is_some_and(|code| code != 0),
        Status::Declined => completed.exit_code.is_none(),
        Status::InProgress => false,
    };
    if started.status != Status::InProgress || started.exit_code.is_some() || !terminal_consistent {
        return incomplete(Issue::InconsistentStatusOrExitCode);
    }
    CommandExecutionObservation::Complete {
        item_id: item_id.to_string(),
        started: started.clone(),
        completed,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppServerOutcome {
    pub(crate) thread_id: String,
    pub(crate) turn_id: String,
    pub(crate) status: TurnTerminalStatus,
    pub(crate) protocol_error: Option<String>,
    pub(crate) budget_interruption: Option<BudgetInterruption>,
    /// Settings returned by the correlated `thread/start` response. Ephemeral
    /// threads write no rollout. These are client settings, not served identity.
    pub(crate) resolved_model: String,
    pub(crate) resolved_effort: Option<String>,
    /// Final cumulative token snapshot for this fresh ephemeral thread. A missing
    /// notification stays unknown; it must never become a zero-cost turn.
    pub(crate) token_usage: Option<AppServerTokenUsage>,
    pub(crate) weekly_allowance_exhaustion:
        Option<crate::account_admission::WeeklyAllowanceExhausted>,
    /// Exact bounded error-item notice, retained only for a model reroute.
    pub(crate) reroute_message: Option<String>,
    pub(crate) completed_items: usize,
    pub(crate) item_outcomes: Vec<ItemOutcome>,
    pub(crate) command_execution_evidence: CommandExecutionEvidence,
    pub(crate) refused_ceiling_expansions: usize,
    pub(crate) gate_denials: Vec<GateDenial>,
    pub(crate) final_message: Option<String>,
    pub(crate) auto_reviews: Vec<AutoReviewEvidence>,
    pub(crate) duplex_fallback_required: bool,
    pub(crate) messages_received: usize,
    pub(crate) bytes_received: usize,
}

/// Host-held cause retained independently of report bytes and diagnostic text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct BudgetInterruption {
    pub(crate) grant: u64,
    pub(crate) observed_floor: u64,
    pub(crate) thread_id: String,
    pub(crate) turn_id: String,
    pub(crate) terminal_acknowledgement: Option<TurnTerminalStatus>,
}

impl BudgetInterruption {
    pub(crate) fn acknowledged(
        &self,
        commands: &CommandExecutionEvidence,
        status: TurnTerminalStatus,
    ) -> bool {
        self.terminal_acknowledgement == Some(status)
            && commands.turn_status == status
            && self.thread_id == commands.thread_id
            && self.turn_id == commands.turn_id
    }
}

// Parse original notification bytes so duplicate usage/correlation keys cannot
// be hidden by serde_json::Value's last-key-wins representation.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenUsageNotification {
    method: String,
    params: TokenUsageParams,
    #[serde(default, rename = "emittedAtMs")]
    emitted_at_ms: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenUsageParams {
    thread_id: String,
    turn_id: String,
    token_usage: TokenUsageWire,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenUsageWire {
    last: TokenUsageBreakdownWire,
    total: TokenUsageBreakdownWire,
    model_context_window: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenUsageBreakdownWire {
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    reasoning_output_tokens: u64,
    total_tokens: u64,
    #[serde(default)]
    cache_write_input_tokens: u64,
}

// Validate the original response before using settings from Value: duplicate
// model, effort, thread ID, result, or response ID keys must not be hidden.
#[derive(serde::Deserialize)]
struct ThreadStartSettingsResponse {
    id: Value,
    result: ThreadStartSettingsResult,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadStartSettingsResult {
    thread: ThreadStartSettingsThread,
    model: String,
    reasoning_effort: Option<String>,
    #[serde(flatten)]
    _other: Map<String, Value>,
}

#[derive(serde::Deserialize)]
struct ThreadStartSettingsThread {
    id: String,
    #[serde(flatten)]
    _other: Map<String, Value>,
}

#[derive(serde::Deserialize)]
struct RerouteItemNotification {
    method: String,
    params: RerouteItemParams,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RerouteItemParams {
    thread_id: String,
    turn_id: String,
    item: RerouteItem,
}

#[derive(serde::Deserialize)]
struct RerouteItem {
    id: String,
    #[serde(rename = "type")]
    item_type: String,
    status: String,
    message: String,
    #[serde(flatten)]
    _other: Map<String, Value>,
}

fn valid_reroute_item_notification(line: &[u8]) -> bool {
    let Ok(notice) = serde_json::from_slice::<RerouteItemNotification>(line) else {
        return false;
    };
    notice.method == "item/completed"
        && !notice.params.thread_id.is_empty()
        && !notice.params.turn_id.is_empty()
        && !notice.params.item.id.is_empty()
        && notice.params.item.item_type == "error"
        && !notice.params.item.status.is_empty()
        && notice.params.item.message.starts_with("model rerouted: ")
}

// Original bytes, not serde_json::Value. Last-key-wins must not hide a duplicate
// id, type, status, or message by changing the reroute dispatch predicate.
// Absent status and message stay valid; unknown item fields stay ignored.
#[derive(serde::Deserialize)]
struct CompletedItemNotification {
    #[serde(rename = "method")]
    _method: String,
    #[serde(rename = "params")]
    _params: CompletedItemParams,
}

#[derive(serde::Deserialize)]
struct CompletedItemParams {
    #[serde(rename = "threadId")]
    _thread_id: String,
    #[serde(rename = "turnId")]
    _turn_id: String,
    #[serde(rename = "item")]
    _item: CompletedItemIdentity,
}

#[derive(serde::Deserialize)]
struct CompletedItemIdentity {
    #[serde(rename = "id")]
    _id: String,
    #[serde(rename = "type")]
    _item_type: String,
    #[serde(default, rename = "status")]
    _status: Option<Value>,
    #[serde(default, rename = "message")]
    _message: Option<Value>,
}

fn valid_completed_item_notification(line: &[u8]) -> bool {
    serde_json::from_slice::<CompletedItemNotification>(line).is_ok()
}

fn valid_thread_start_settings_response(line: &[u8]) -> bool {
    let Ok(response) = serde_json::from_slice::<ThreadStartSettingsResponse>(line) else {
        return false;
    };
    response.id.is_number()
        && validate_identifier(&response.result.thread.id, "thread id", 256).is_ok()
        && validate_identifier(&response.result.model, "resolved model", 256).is_ok()
        && response
            .result
            .reasoning_effort
            .as_ref()
            .is_none_or(|effort| validate_identifier(effort, "resolved effort", 64).is_ok())
}

fn valid_token_usage_notification(line: &[u8]) -> bool {
    let Ok(notification) = serde_json::from_slice::<TokenUsageNotification>(line) else {
        return false;
    };
    let valid_breakdown = |usage: &TokenUsageBreakdownWire| {
        usage.cached_input_tokens <= usage.input_tokens
            && usage.reasoning_output_tokens <= usage.output_tokens
            && usage.input_tokens.checked_add(usage.output_tokens) == Some(usage.total_tokens)
            && usage.cache_write_input_tokens <= usage.input_tokens
    };
    let last = &notification.params.token_usage.last;
    let total = &notification.params.token_usage.total;
    notification.method == "thread/tokenUsage/updated"
        && !notification.params.thread_id.is_empty()
        && !notification.params.turn_id.is_empty()
        && notification.emitted_at_ms.is_none_or(|time| time >= 0)
        && notification
            .params
            .token_usage
            .model_context_window
            .is_none_or(|window| window > 0)
        && valid_breakdown(last)
        && valid_breakdown(total)
        && total.input_tokens >= last.input_tokens
        && total.output_tokens >= last.output_tokens
        && total.cached_input_tokens >= last.cached_input_tokens
        && total.reasoning_output_tokens >= last.reasoning_output_tokens
        && total.cache_write_input_tokens >= last.cache_write_input_tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppServerTokenUsage {
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) cached_input_tokens: u64,
    pub(crate) reasoning_output_tokens: u64,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum AppServerError {
    #[error("app-server token grant exhausted: observed {observed} >= grant {grant}; already-inflight usage may overshoot")]
    TokenBudgetExceeded { grant: u64, observed: u64 },
    #[error("{message}")]
    InvalidConfiguration { message: String },
    #[error("{message}")]
    Transport { message: String },
    #[error("app-server protocol timed out during {phase}")]
    Timeout { phase: &'static str },
    #[error("app-server protocol was cancelled during {phase}")]
    Cancelled { phase: &'static str },
    #[error("app-server protocol stream ended during {phase}")]
    ProtocolLoss { phase: &'static str },
    #[error("malformed app-server message during {phase}: {message}")]
    Malformed {
        phase: &'static str,
        message: String,
    },
    #[error("unexpected app-server message during {phase}: {message}")]
    Unexpected {
        phase: &'static str,
        message: String,
    },
    #[error("duplicate app-server message during {phase}: {message}")]
    Duplicate {
        phase: &'static str,
        message: String,
    },
    #[error("app-server request failed during {phase}: {message}")]
    Remote {
        phase: &'static str,
        message: String,
    },
    #[error("approval reviewer timed out")]
    ApprovalTimeout,
    #[error("approval reviewer failed without a decision")]
    ApprovalReviewerLost,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RequestId {
    Number(u64),
    String(String),
}

impl fmt::Debug for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(value) => formatter.debug_tuple("Number").field(value).finish(),
            Self::String(_) => formatter.write_str("String(<opaque>)"),
        }
    }
}

impl RequestId {
    fn parse(value: &Value, phase: &'static str) -> Result<Self, AppServerError> {
        if let Some(number) = value.as_u64() {
            return Ok(Self::Number(number));
        }
        if let Some(text) = value.as_str() {
            validate_identifier(text, "request id", 128).map_err(|error| {
                AppServerError::Malformed {
                    phase,
                    message: error.to_string(),
                }
            })?;
            return Ok(Self::String(text.to_string()));
        }
        Err(AppServerError::Malformed {
            phase,
            message: "request id is neither an unsigned integer nor a bounded string".to_string(),
        })
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Number(value) => Value::from(*value),
            Self::String(value) => Value::from(value.clone()),
        }
    }
}

fn parse_json_value_no_duplicate_keys(bytes: &[u8]) -> Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = UniqueJsonValue
        .deserialize(&mut deserializer)
        .map_err(|error| error.to_string())?;
    deserializer.end().map_err(|error| error.to_string())?;
    Ok(value)
}

struct UniqueJsonValue;

impl<'de> DeserializeSeed<'de> for UniqueJsonValue {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueJsonValue {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(UniqueJsonValue)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            match values.entry(key) {
                serde_json::map::Entry::Vacant(entry) => {
                    entry.insert(object.next_value_seed(UniqueJsonValue)?);
                }
                serde_json::map::Entry::Occupied(_) => {
                    return Err(de::Error::custom("duplicate JSON object key"));
                }
            }
        }
        Ok(Value::Object(values))
    }
}

struct ProtocolState {
    limits: AppServerLimits,
    deadline: Instant,
    messages_received: usize,
    bytes_received: usize,
    bytes_sent: usize,
    response_ids: BTreeSet<RequestId>,
    server_request_ids: BTreeSet<RequestId>,
    resolved_server_request_ids: BTreeSet<RequestId>,
    account_update_notices: usize,
    thread_state_notices: usize,
    next_request_id: u64,
    command_snapshot: Option<CommandExecutionSnapshot>,
}

impl ProtocolState {
    fn new(limits: AppServerLimits) -> Result<Self, AppServerError> {
        let deadline = Instant::now()
            .checked_add(limits.turn_timeout)
            .ok_or_else(|| AppServerError::InvalidConfiguration {
                message: "app-server deadline overflowed".to_string(),
            })?;
        Ok(Self {
            limits,
            deadline,
            messages_received: 0,
            bytes_received: 0,
            bytes_sent: 0,
            response_ids: BTreeSet::new(),
            server_request_ids: BTreeSet::new(),
            resolved_server_request_ids: BTreeSet::new(),
            account_update_notices: 0,
            thread_state_notices: 0,
            next_request_id: 1,
            command_snapshot: None,
        })
    }

    fn allocate_request_id(&mut self) -> Result<RequestId, AppServerError> {
        let id = self.next_request_id;
        self.next_request_id =
            self.next_request_id
                .checked_add(1)
                .ok_or_else(|| AppServerError::Unexpected {
                    phase: "request allocation",
                    message: "request id space exhausted".to_string(),
                })?;
        Ok(RequestId::Number(id))
    }

    fn send<T: JsonLineTransport>(
        &mut self,
        transport: &mut T,
        message: &Value,
    ) -> Result<(), AppServerError> {
        let encoded = serde_json::to_vec(message).map_err(|error| AppServerError::Malformed {
            phase: "client serialization",
            message: error.to_string(),
        })?;
        if encoded.len() > self.limits.max_line_bytes {
            return Err(AppServerError::InvalidConfiguration {
                message: "client app-server message exceeded the line bound".to_string(),
            });
        }
        self.bytes_sent = self.bytes_sent.saturating_add(encoded.len());
        if self.bytes_sent > self.limits.max_total_bytes {
            return Err(AppServerError::InvalidConfiguration {
                message: "client app-server output exceeded the aggregate bound".to_string(),
            });
        }
        transport
            .send(&encoded)
            .map_err(|message| AppServerError::Transport { message })
    }

    fn receive<T, C>(
        &mut self,
        transport: &mut T,
        phase: &'static str,
        cancelled: &C,
    ) -> Result<Value, AppServerError>
    where
        T: JsonLineTransport,
        C: Fn() -> bool,
    {
        let mut line = Vec::new();
        loop {
            if cancelled() {
                return Err(AppServerError::Cancelled { phase });
            }
            let now = Instant::now();
            if now >= self.deadline {
                return Err(AppServerError::Timeout { phase });
            }
            let remaining = self.deadline.saturating_duration_since(now);
            let wait = remaining.min(CANCELLATION_POLL_INTERVAL);
            match transport
                .receive(wait, self.limits.max_line_bytes, &mut line)
                .map_err(|message| AppServerError::Transport { message })?
            {
                TransportRead::Timeout if Instant::now() < self.deadline => continue,
                TransportRead::Timeout => return Err(AppServerError::Timeout { phase }),
                TransportRead::Eof => return Err(AppServerError::ProtocolLoss { phase }),
                TransportRead::Line => {}
            }
            self.messages_received = self.messages_received.saturating_add(1);
            self.bytes_received = self.bytes_received.saturating_add(line.len());
            if self.messages_received > self.limits.max_messages
                || self.bytes_received > self.limits.max_total_bytes
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "app-server output exceeded its aggregate bound".to_string(),
                });
            }
            let message = parse_json_value_no_duplicate_keys(&line).map_err(|error| {
                AppServerError::Malformed {
                    phase,
                    message: format!("invalid JSON: {error}"),
                }
            })?;
            if matches!(phase, "turn/start" | "turn")
                && is_retry_notice(&message)
                && !valid_retry_notice(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "retry notification is malformed or oversized".to_string(),
                });
            }
            if matches!(
                phase,
                "account/read" | "thread/start" | "turn/start" | "turn"
            ) && message.get("method").and_then(Value::as_str) == Some("account/updated")
            {
                self.account_update_notices += 1;
                if !valid_account_updated(&line)
                    || self.account_update_notices > ACCOUNT_UPDATE_MAX_MESSAGES
                {
                    return Err(AppServerError::Malformed {
                        phase,
                        message: "account update notification is malformed or exceeded its bound"
                            .to_string(),
                    });
                }
                continue;
            }
            if matches!(
                phase,
                "account/read" | "thread/start" | "turn/start" | "turn"
            ) && matches!(
                message.get("method").and_then(Value::as_str),
                Some("thread/readState/changed") | Some("thread/section/changed")
            ) {
                self.thread_state_notices += 1;
                if !valid_thread_state_notice(&line)
                    || self.thread_state_notices > THREAD_STATE_NOTICE_MAX_MESSAGES
                {
                    return Err(AppServerError::Malformed {
                        phase,
                        message: "thread state notification is malformed or exceeded its bound"
                            .to_string(),
                    });
                }
                continue;
            }
            if matches!(phase, "turn/start" | "turn")
                && message.get("method").and_then(Value::as_str) == Some("turn/started")
                && !valid_turn_started(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "turn/started notification is malformed or oversized".to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str) == Some("serverRequest/resolved")
                && !valid_server_request_resolved(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "server request resolution is malformed or oversized".to_string(),
                });
            }
            if phase == "thread/start"
                && message.get("id").and_then(Value::as_u64) == self.next_request_id.checked_sub(1)
                && message.get("error").is_none()
                && message.get("result").is_some()
                && !valid_thread_start_settings_response(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "thread/start settings response is malformed or has duplicate fields"
                        .to_string(),
                });
            }
            if matches!(phase, "account/read" | "thread/start")
                && is_startup_information(&message)
                && !valid_startup_information(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "startup informational notification is malformed or oversized"
                        .to_string(),
                });
            }
            if matches!(phase, "turn/start" | "turn")
                && message.get("method").and_then(Value::as_str) == Some("thread/started")
                && !valid_interleaved_thread_started(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "interleaved thread/started notification is malformed or oversized"
                        .to_string(),
                });
            }
            if matches!(phase, "turn/start" | "turn")
                && message.get("method").and_then(Value::as_str) == Some("thread/status/changed")
                && !valid_thread_status_changed(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "thread status notification is malformed or oversized".to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str)
                    == Some("account/rateLimits/updated")
                && !valid_account_rate_limits_updated(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "account rate-limit notification is malformed or oversized"
                        .to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str) == Some("turn/moderationMetadata")
                && !valid_turn_moderation_metadata(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "moderation metadata notification is malformed or oversized"
                        .to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str)
                    == Some("thread/tokenUsage/updated")
                && !valid_token_usage_notification(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "token usage notification is malformed or has duplicate fields"
                        .to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str) == Some("item/completed")
                && !valid_completed_item_notification(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "item completion is malformed or has duplicate fields".to_string(),
                });
            }
            if phase == "turn"
                && message.get("method").and_then(Value::as_str) == Some("item/completed")
                && message.pointer("/params/item/type").and_then(Value::as_str) == Some("error")
                && message
                    .pointer("/params/item/message")
                    .and_then(Value::as_str)
                    .is_some_and(|text| text.starts_with("model rerouted: "))
                && !valid_reroute_item_notification(&line)
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "model reroute notification is malformed or has duplicate fields"
                        .to_string(),
                });
            }
            self.command_snapshot =
                if matches!(
                    message.get("method").and_then(Value::as_str),
                    Some("item/started" | "item/completed")
                ) && message.pointer("/params/item/type").and_then(Value::as_str)
                    == Some("commandExecution")
                {
                    observed_command_snapshot(&line)
                } else {
                    None
                };
            return Ok(message);
        }
    }

    fn interrupt<T: JsonLineTransport>(
        &mut self,
        transport: &mut T,
        thread_id: &str,
        turn_id: &str,
    ) -> bool {
        let Ok(id) = self.allocate_request_id() else {
            return false;
        };
        self.send(
            transport,
            &json!({
                "id": id.to_value(),
                "method": "turn/interrupt",
                "params": {"threadId": thread_id, "turnId": turn_id}
            }),
        )
        .is_ok()
    }
}

#[cfg(test)]
pub(crate) fn run_app_server_turn<T, C>(
    transport: &mut T,
    turn: &AppServerTurn,
    limits: AppServerLimits,
    reviewer: &mut dyn ApprovalReviewer,
    cancelled: C,
) -> Result<AppServerOutcome, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    run_app_server_turn_with_worker_requests(transport, turn, limits, reviewer, None, cancelled)
}

pub(crate) type WorkerRequestCallback<'a> = dyn FnMut(&Value) -> Result<Value, String> + 'a;

pub(crate) struct AppServerObservation<'a> {
    pub partial: &'a mut Option<AppServerOutcome>,
    pub budget_observed: &'a mut dyn FnMut(u64),
    pub budget_locally_exhausted: &'a dyn Fn() -> bool,
    pub budget_exhausted: &'a mut dyn FnMut(u64),
}

#[cfg(test)]
pub(crate) fn run_app_server_turn_with_worker_requests<T, C>(
    transport: &mut T,
    turn: &AppServerTurn,
    limits: AppServerLimits,
    reviewer: &mut dyn ApprovalReviewer,
    worker_requests: Option<&mut WorkerRequestCallback<'_>>,
    cancelled: C,
) -> Result<AppServerOutcome, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    run_app_server_turn_with_worker_requests_observed(
        transport,
        turn,
        limits,
        reviewer,
        worker_requests,
        cancelled,
        AppServerObservation {
            partial: &mut None,
            budget_observed: &mut |_| {},
            budget_locally_exhausted: &|| false,
            budget_exhausted: &mut |_| {},
        },
    )
}

#[cfg(test)]
pub(crate) fn run_app_server_turn_observed<T, C>(
    transport: &mut T,
    turn: &AppServerTurn,
    limits: AppServerLimits,
    reviewer: &mut dyn ApprovalReviewer,
    cancelled: C,
    partial: &mut Option<AppServerOutcome>,
    budget_exhausted: &mut dyn FnMut(u64),
) -> Result<AppServerOutcome, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    run_app_server_turn_with_worker_requests_observed(
        transport,
        turn,
        limits,
        reviewer,
        None,
        cancelled,
        AppServerObservation {
            partial,
            budget_observed: &mut |_| {},
            budget_locally_exhausted: &|| false,
            budget_exhausted,
        },
    )
}

pub(crate) fn run_app_server_turn_with_worker_requests_observed<T, C>(
    transport: &mut T,
    turn: &AppServerTurn,
    limits: AppServerLimits,
    reviewer: &mut dyn ApprovalReviewer,
    worker_requests: Option<&mut WorkerRequestCallback<'_>>,
    cancelled: C,
    observation: AppServerObservation<'_>,
) -> Result<AppServerOutcome, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    *observation.partial = None;
    turn.validate()?;
    let limits = limits.validate()?;
    let mut state = ProtocolState::new(limits)?;

    let initialize_id = state.allocate_request_id()?;
    state.send(
        transport,
        &json!({
            "id": initialize_id.to_value(),
            "method": "initialize",
            "params": {
                "clientInfo": {
                    "name": "mars",
                    "title": "Multi-Agent Runtime System",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "experimentalApi": true,
                    // Terminal agentMessage/fileChange items retain text and patches.
                    // Keep command output, lifecycle, approval and usage notifications.
                    "optOutNotificationMethods": [
                        "item/agentMessage/delta",
                        "turn/diff/updated"
                    ]
                }
            }
        }),
    )?;
    wait_for_response(
        &mut state,
        transport,
        &initialize_id,
        "initialize",
        &cancelled,
        None,
    )?;
    state.send(transport, &json!({"method": "initialized"}))?;
    if turn.refresh_account {
        // This invocation's auth lease claimed the proactive single-flight refresh (#1039).
        // Codex rotates the staged ChatGPT tokens; the lease writes them back afterwards.
        // Stop before thread/start if the refresh outcome is uncertain.
        let account_read_id = state.allocate_request_id()?;
        state.send(
            transport,
            &json!({
                "id": account_read_id.to_value(),
                "method": "account/read",
                "params": {"refreshToken": true}
            }),
        )?;
        wait_for_response(
            &mut state,
            transport,
            &account_read_id,
            "account/read",
            &cancelled,
            None,
        )
        .map_err(|error| match error {
            AppServerError::Remote { phase, .. } => AppServerError::Remote {
                phase,
                message: "Codex refused the proactive account refresh".to_string(),
            },
            error => error,
        })?;
    }

    // An empty environment selection disables execution access. Select only the
    // local environment; the fixed permission profile and outer systemd scope
    // still constrain filesystem writes and network access.
    let local_environment = json!({
        "environmentId": "local",
        "cwd": turn.cwd,
        "runtimeWorkspaceRoots": [turn.cwd],
    });
    let thread_start_id = state.allocate_request_id()?;
    let mut thread_params = Map::from_iter([
        ("cwd".to_string(), Value::from(turn.cwd.clone())),
        (
            "approvalPolicy".to_string(),
            Value::from(turn.approval_policy.as_str()),
        ),
        // Production routes every surfaced request through the client-owned MARS callback.
        // Upstream auto_review remains experiment-only evidence because it does not review
        // actions already allowed inside the active sandbox.
        ("approvalsReviewer".to_string(), Value::from("user")),
        (
            "permissions".to_string(),
            Value::from(turn.permission_profile.clone()),
        ),
        ("ephemeral".to_string(), Value::from(true)),
        ("experimentalRawEvents".to_string(), Value::from(false)),
        (
            "dynamicTools".to_string(),
            Value::Array(if worker_requests.is_some() {
                vec![worker_request_tool_spec()]
            } else {
                Vec::new()
            }),
        ),
        (
            "environments".to_string(),
            Value::Array(vec![local_environment.clone()]),
        ),
    ]);
    if let Some(model) = &turn.model {
        thread_params.insert("model".to_string(), Value::from(model.clone()));
    }
    state.send(
        transport,
        &json!({
            "id": thread_start_id.to_value(),
            "method": "thread/start",
            "params": thread_params
        }),
    )?;
    let thread_response = wait_for_response(
        &mut state,
        transport,
        &thread_start_id,
        "thread/start",
        &cancelled,
        None,
    )?;
    require_exact_text(
        &thread_response,
        &["result", "approvalPolicy"],
        turn.approval_policy.as_str(),
        "thread/start",
    )?;
    require_exact_text(
        &thread_response,
        &["result", "approvalsReviewer"],
        "user",
        "thread/start",
    )?;
    let expected_permission_profile = turn.permission_profile.as_str();
    #[cfg(test)]
    let expected_permission_profile =
        transport.expected_permission_profile(expected_permission_profile);
    require_exact_text(
        &thread_response,
        &["result", "activePermissionProfile", "id"],
        expected_permission_profile,
        "thread/start",
    )?;
    require_exact_text(
        &thread_response,
        &["result", "cwd"],
        &turn.cwd,
        "thread/start",
    )?;
    let thread_id = required_text(
        &thread_response,
        &["result", "thread", "id"],
        "thread/start",
        "thread id",
    )?
    .to_string();
    let resolved_model = required_text(
        &thread_response,
        &["result", "model"],
        "thread/start",
        "resolved model",
    )?
    .to_string();
    let resolved_effort = thread_response
        .pointer("/result/reasoningEffort")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Preserve authenticated identity even if turn/start never acknowledges a turn ID.
    *observation.partial = Some(AppServerOutcome {
        thread_id: thread_id.clone(),
        turn_id: String::new(),
        status: TurnTerminalStatus::Failed,
        protocol_error: Some("app-server turn startup incomplete".to_string()),
        budget_interruption: None,
        resolved_model: resolved_model.clone(),
        resolved_effort: resolved_effort.clone(),
        token_usage: None,
        weekly_allowance_exhaustion: None,
        reroute_message: None,
        completed_items: 0,
        item_outcomes: Vec::new(),
        command_execution_evidence: CommandExecutionEvidence {
            thread_id: thread_id.clone(),
            turn_id: String::new(),
            turn_status: TurnTerminalStatus::Failed,
            observations: Vec::new(),
        },
        refused_ceiling_expansions: 0,
        gate_denials: Vec::new(),
        final_message: None,
        auto_reviews: Vec::new(),
        duplex_fallback_required: true,
        messages_received: state.messages_received,
        bytes_received: state.bytes_received,
    });

    if let Some(required) = &turn.minimum_effort {
        if !crate::runtime_adapter::effort_matches_request(
            Some(required),
            resolved_effort.as_deref(),
        ) || turn
            .model
            .as_deref()
            .is_some_and(|requested| requested != resolved_model)
        {
            return Err(AppServerError::Unexpected {
                phase: "thread/start Auditor qualification",
                message: "observed Auditor model/effort does not meet the selected requirement; turn/start withheld".to_string(),
            });
        }
    }

    let turn_start_id = state.allocate_request_id()?;
    let mut lifecycle = ThreadLifecycleNotices::default();
    let mut turn_params = Map::from_iter([
        ("threadId".to_string(), Value::from(thread_id.clone())),
        (
            "input".to_string(),
            json!([{"type": "text", "text": turn.prompt, "text_elements": []}]),
        ),
        (
            "approvalPolicy".to_string(),
            Value::from(turn.approval_policy.as_str()),
        ),
        ("approvalsReviewer".to_string(), Value::from("user")),
        (
            "permissions".to_string(),
            Value::from(turn.permission_profile.clone()),
        ),
        ("environments".to_string(), json!([local_environment])),
    ]);
    if let Some(schema) = &turn.output_schema {
        turn_params.insert("outputSchema".to_string(), schema.clone());
    }
    state.send(
        transport,
        &json!({
            "id": turn_start_id.to_value(),
            "method": "turn/start",
            "params": turn_params,
        }),
    )?;
    let turn_response = wait_for_response(
        &mut state,
        transport,
        &turn_start_id,
        "turn/start",
        &cancelled,
        Some((&thread_id, &mut lifecycle)),
    )?;
    let turn_id = required_text(
        &turn_response,
        &["result", "turn", "id"],
        "turn/start",
        "turn id",
    )?
    .to_string();
    require_exact_text(
        &turn_response,
        &["result", "turn", "status"],
        "inProgress",
        "turn/start",
    )?;

    let active_turn = ActiveTurnContext {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        resolved_model,
        resolved_effort,
        lifecycle,
    };
    match drive_turn(
        &mut state,
        transport,
        active_turn,
        reviewer,
        worker_requests,
        &cancelled,
        observation,
    ) {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            if !matches!(error, AppServerError::TokenBudgetExceeded { .. }) {
                state.interrupt(transport, &thread_id, &turn_id);
            }
            Err(error)
        }
    }
}

fn wait_for_response<T, C>(
    state: &mut ProtocolState,
    transport: &mut T,
    expected_id: &RequestId,
    phase: &'static str,
    cancelled: &C,
    mut thread_started: Option<(&str, &mut ThreadLifecycleNotices)>,
) -> Result<Value, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    let starting_bytes = state.bytes_received;
    let mut startup_information_count = 0;
    let message = loop {
        let message = state.receive(transport, phase, cancelled)?;
        if matches!(phase, "account/read" | "thread/start") && is_startup_information(&message) {
            // receive validated the original envelope, including absence of any request id,
            // result/error, unknown or duplicate fields. These notices confer no authority.
            startup_information_count += 1;
            if startup_information_count > STARTUP_INFORMATION_MAX_MESSAGES
                || state.bytes_received.saturating_sub(starting_bytes)
                    > STARTUP_INFORMATION_MAX_BYTES
            {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "startup informational prelude exceeded its bound".to_string(),
                });
            }
            continue;
        }
        if phase == "turn/start" && is_retry_notice(&message) {
            let Some((thread_id, lifecycle)) = thread_started.as_mut() else {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "retry notification arrived without a pending thread".to_string(),
                });
            };
            require_exact_text(&message, &["params", "threadId"], thread_id, phase)?;
            if lifecycle.pending_retry_notices.len() >= RETRY_NOTICE_MAX_MESSAGES {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "retry notifications exceeded their per-turn bound".to_string(),
                });
            }
            // No turn ID is acknowledged yet. Hold only bounded, schema-valid
            // notices; drive_turn correlates them before logging or continuing.
            lifecycle.pending_retry_notices.push_back(message);
            continue;
        }
        if phase == "turn/start"
            && message.get("method").and_then(Value::as_str) == Some("turn/started")
        {
            let Some((thread_id, lifecycle)) = thread_started.as_mut() else {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "turn/started arrived without a pending thread".to_string(),
                });
            };
            require_exact_text(&message, &["params", "threadId"], thread_id, phase)?;
            if lifecycle.pending_turn_started.replace(message).is_some() {
                return Err(AppServerError::Duplicate {
                    phase,
                    message: "turn lifecycle started more than once".to_string(),
                });
            }
            continue;
        }
        if phase == "turn/start"
            && message.get("method").and_then(Value::as_str) == Some("thread/started")
        {
            let Some((thread_id, lifecycle)) = thread_started.as_mut() else {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "thread/started arrived without a pending thread".to_string(),
                });
            };
            if lifecycle.started {
                return Err(AppServerError::Duplicate {
                    phase,
                    message: "thread lifecycle started more than once".to_string(),
                });
            }
            require_exact_text(&message, &["params", "thread", "id"], thread_id, phase)?;
            lifecycle.started = true;
            continue;
        }
        if phase == "turn/start"
            && message.get("method").and_then(Value::as_str) == Some("thread/status/changed")
        {
            let Some((thread_id, lifecycle)) = thread_started.as_mut() else {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "thread status arrived without a pending thread".to_string(),
                });
            };
            if !lifecycle.started {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "thread status arrived before thread/started".to_string(),
                });
            }
            if message
                .pointer("/params/status/type")
                .and_then(Value::as_str)
                != Some("active")
            {
                return Err(AppServerError::Unexpected {
                    phase,
                    message: "thread became idle before turn/start response".to_string(),
                });
            }
            require_exact_text(&message, &["params", "threadId"], thread_id, phase)?;
            lifecycle.status_count += 1;
            if lifecycle.status_count > THREAD_STATUS_MAX_MESSAGES {
                return Err(AppServerError::Malformed {
                    phase,
                    message: "thread status notifications exceeded their bound".to_string(),
                });
            }
            continue;
        }
        break message;
    };
    let object = message
        .as_object()
        .ok_or_else(|| AppServerError::Malformed {
            phase,
            message: "top-level message is not an object".to_string(),
        })?;
    if object.contains_key("method") {
        return Err(AppServerError::Unexpected {
            phase,
            message: "notification or server request arrived before the correlated response"
                .to_string(),
        });
    }
    let id = object
        .get("id")
        .ok_or_else(|| AppServerError::Malformed {
            phase,
            message: "response has no id".to_string(),
        })
        .and_then(|value| RequestId::parse(value, phase))?;
    if !state.response_ids.insert(id.clone()) {
        return Err(AppServerError::Duplicate {
            phase,
            message: "response id was already completed".to_string(),
        });
    }
    if &id != expected_id {
        return Err(AppServerError::Unexpected {
            phase,
            message: "response id did not match the pending request".to_string(),
        });
    }
    if let Some(error) = object.get("error") {
        return Err(AppServerError::Remote {
            phase,
            message: bounded_json_summary(error),
        });
    }
    if !object.get("result").is_some_and(Value::is_object) {
        return Err(AppServerError::Malformed {
            phase,
            message: "response result is missing or is not an object".to_string(),
        });
    }
    Ok(message)
}

struct ActiveTurnContext {
    thread_id: String,
    turn_id: String,
    resolved_model: String,
    resolved_effort: Option<String>,
    lifecycle: ThreadLifecycleNotices,
}

struct ServicedWorkerRequest {
    arguments: Value,
    content_items: Value,
}

fn worker_request_tool_spec() -> Value {
    json!({
        "type": "function",
        "name": WORKER_REQUEST_TOOL,
        "description": "Submit or poll a supervisor-owned worker request.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["operation", "request_id"],
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": ["submit_worker_request", "worker_request_status"]
                },
                "request_id": { "type": "string" },
                "worker_id": { "type": "string" }
            }
        }
    })
}

fn namespace_is_unspecified(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null))
}

fn worker_request_malformed(message: &str) -> AppServerError {
    AppServerError::Malformed {
        phase: "worker request",
        message: message.to_string(),
    }
}

fn bounded_worker_request_id(value: &str, label: &str) -> Result<(), AppServerError> {
    validate_identifier(value, label, WORKER_REQUEST_ID_MAX_BYTES).map_err(|_| {
        worker_request_malformed(&format!("{label} is empty, malformed, or oversized"))
    })
}

fn validate_worker_request_arguments(arguments: &Value) -> Result<(), AppServerError> {
    let Some(object) = arguments.as_object() else {
        return Err(worker_request_malformed(
            "worker request arguments are not an object",
        ));
    };
    for key in object.keys() {
        if !matches!(key.as_str(), "operation" | "request_id" | "worker_id") {
            return Err(worker_request_malformed(
                "worker request arguments contain an extra field",
            ));
        }
    }
    if !object.contains_key("operation") || !object.contains_key("request_id") {
        return Err(worker_request_malformed(
            "worker request arguments are missing a required field",
        ));
    }
    let Some(operation) = object.get("operation").and_then(Value::as_str) else {
        return Err(worker_request_malformed(
            "worker request operation is missing or is not text",
        ));
    };
    if !matches!(operation, "submit_worker_request" | "worker_request_status") {
        return Err(worker_request_malformed(
            "worker request operation is not supported",
        ));
    }
    let Some(request_id) = object.get("request_id").and_then(Value::as_str) else {
        return Err(worker_request_malformed(
            "request_id is missing or is not text",
        ));
    };
    bounded_worker_request_id(request_id, "request_id")?;
    match operation {
        "submit_worker_request" => {
            let Some(worker_id) = object.get("worker_id") else {
                return Err(worker_request_malformed(
                    "submit_worker_request requires worker_id",
                ));
            };
            let Some(worker_id) = worker_id.as_str() else {
                return Err(worker_request_malformed("worker_id is not text"));
            };
            bounded_worker_request_id(worker_id, "worker_id")?;
        }
        "worker_request_status" => {
            if object.contains_key("worker_id") {
                return Err(worker_request_malformed(
                    "worker_request_status forbids worker_id",
                ));
            }
        }
        _ => unreachable!("operation was already constrained"),
    }
    Ok(())
}

fn sanitize_worker_diagnostic(message: &str) -> String {
    let mut sanitized = String::new();
    for character in message.chars() {
        if character.is_control() {
            continue;
        }
        let next = character.len_utf8();
        if sanitized.len() + next > 256 {
            break;
        }
        sanitized.push(character);
    }
    if sanitized.is_empty() {
        "worker request failed".to_string()
    } else {
        sanitized
    }
}

fn drive_turn<T, C>(
    state: &mut ProtocolState,
    transport: &mut T,
    active_turn: ActiveTurnContext,
    reviewer: &mut dyn ApprovalReviewer,
    mut worker_requests: Option<&mut WorkerRequestCallback<'_>>,
    cancelled: &C,
    observation: AppServerObservation<'_>,
) -> Result<AppServerOutcome, AppServerError>
where
    T: JsonLineTransport,
    C: Fn() -> bool,
{
    let ActiveTurnContext {
        thread_id,
        turn_id,
        resolved_model,
        resolved_effort,
        mut lifecycle,
    } = active_turn;
    let thread_id = thread_id.as_str();
    let turn_id = turn_id.as_str();
    #[derive(Debug)]
    struct ActiveItem {
        item_type: String,
        raw: Value,
        command_snapshot: Option<CommandExecutionSnapshot>,
    }

    #[derive(Debug)]
    struct ActiveReview {
        target_item_id: Option<String>,
        action_type: String,
        target_correlated: bool,
    }

    let mut active_items = BTreeMap::<String, ActiveItem>::new();
    let mut completed_items = BTreeSet::<String>::new();
    let mut item_outcomes = Vec::new();
    // Item IDs, count and aggregate retained bytes remain bounded by the protocol limits;
    // command/cwd additionally have per-field bounds. Nothing is silently truncated/dropped.
    let mut command_observations = Vec::new();
    let mut final_message = None;
    let mut active_reviews = BTreeMap::<String, ActiveReview>::new();
    let mut completed_reviews = BTreeSet::<String>::new();
    let mut auto_reviews = Vec::new();
    let mut gate_denials = Vec::new();
    let mut approval_request_items = BTreeSet::<String>::new();
    let mut serviced_worker_requests = BTreeMap::<String, ServicedWorkerRequest>::new();
    let mut pending_correction_responses = BTreeMap::<RequestId, String>::new();
    let mut refused_ceiling_expansions = 0usize;
    let mut turn_started_seen = false;
    let mut account_rate_limit_notices = 0usize;
    let mut weekly_exhaustion = None;
    let mut moderation_metadata_notices = 0usize;
    let mut warning_notices = 0usize;
    let mut token_usage = None;
    let mut cache_write_tokens = 0;
    let mut reroute_message = None;
    let mut retry_notice_count = 0usize;

    let mut budget_failure = None;
    let mut budget_interruption: Option<BudgetInterruption> = None;
    let mut budget_interrupt_sent = false;
    let result = (|| loop {
        let message = match lifecycle
            .pending_turn_started
            .take()
            .or_else(|| lifecycle.pending_retry_notices.pop_front())
        {
            Some(message) => message,
            None => state.receive(transport, "turn", &|| {
                budget_failure.is_none() && cancelled()
            })?,
        };
        // Drain observations only; no further approval, correction or steering calls.
        if budget_failure.is_some()
            && !is_retry_notice(&message)
            && !matches!(
                message.get("method").and_then(Value::as_str),
                Some(
                    "thread/tokenUsage/updated"
                        | "item/started"
                        | "item/completed"
                        | "turn/completed"
                )
            )
        {
            continue;
        }
        let object = message
            .as_object()
            .ok_or_else(|| AppServerError::Malformed {
                phase: "turn",
                message: "top-level message is not an object".to_string(),
            })?;
        if object.contains_key("result") || object.contains_key("error") {
            let id = object
                .get("id")
                .ok_or_else(|| AppServerError::Malformed {
                    phase: "turn",
                    message: "response has no id".to_string(),
                })
                .and_then(|value| RequestId::parse(value, "turn"))?;
            if !state.response_ids.insert(id.clone()) {
                return Err(AppServerError::Duplicate {
                    phase: "turn",
                    message: "response id was already completed".to_string(),
                });
            }
            if pending_correction_responses.remove(&id).is_some() {
                if object.contains_key("error") {
                    return Err(AppServerError::Remote {
                        phase: "gate denial feedback",
                        message: "app-server rejected typed gate-denial feedback".to_string(),
                    });
                }
                continue;
            }
            return Err(AppServerError::Unexpected {
                phase: "turn",
                message: "response arrived with no pending request".to_string(),
            });
        }
        let method = required_text(&message, &["method"], "turn", "method")?;
        let params = required_object(&message, &["params"], "turn", "params")?;

        match method {
            "serverRequest/resolved" => {
                require_exact_text(
                    &message,
                    &["params", "threadId"],
                    thread_id,
                    "serverRequest/resolved",
                )?;
                let request_id = RequestId::parse(&params["requestId"], "serverRequest/resolved")?;
                if !state.server_request_ids.contains(&request_id) {
                    return Err(AppServerError::Unexpected {
                        phase: "serverRequest/resolved",
                        message: "resolved request was not serviced by this client".to_string(),
                    });
                }
                if !state.resolved_server_request_ids.insert(request_id) {
                    return Err(AppServerError::Duplicate {
                        phase: "serverRequest/resolved",
                        message: "server request resolved more than once".to_string(),
                    });
                }
            }
            "thread/started" => {
                if lifecycle.started {
                    return Err(AppServerError::Duplicate {
                        phase: "thread/started",
                        message: "thread lifecycle started more than once".to_string(),
                    });
                }
                require_exact_text(&message, &["params", "thread", "id"], thread_id, "turn")?;
                lifecycle.started = true;
            }
            "thread/status/changed" => {
                if !lifecycle.started {
                    return Err(AppServerError::Unexpected {
                        phase: "thread/status/changed",
                        message: "thread status arrived before thread/started".to_string(),
                    });
                }
                if !turn_started_seen
                    && message
                        .pointer("/params/status/type")
                        .and_then(Value::as_str)
                        != Some("active")
                {
                    return Err(AppServerError::Unexpected {
                        phase: "thread/status/changed",
                        message: "thread became idle before turn/started".to_string(),
                    });
                }
                require_exact_text(&message, &["params", "threadId"], thread_id, "turn")?;
                lifecycle.status_count += 1;
                if lifecycle.status_count > THREAD_STATUS_MAX_MESSAGES {
                    return Err(AppServerError::Malformed {
                        phase: "thread/status/changed",
                        message: "thread status notifications exceeded their bound".to_string(),
                    });
                }
            }
            "account/rateLimits/updated" => {
                if !turn_started_seen {
                    return Err(AppServerError::Unexpected {
                        phase: "account/rateLimits/updated",
                        message: "rate-limit telemetry arrived before turn/started".to_string(),
                    });
                }
                account_rate_limit_notices += 1;
                if account_rate_limit_notices > ACCOUNT_RATE_LIMIT_MAX_MESSAGES {
                    return Err(AppServerError::Malformed {
                        phase: "account/rateLimits/updated",
                        message: "account rate-limit notifications exceeded their bound"
                            .to_string(),
                    });
                }
                if let Some(observation) = crate::budget_ledger::unix_now()
                    .ok()
                    .and_then(|now| weekly_allowance_exhaustion(&message, now))
                {
                    if weekly_exhaustion.is_none_or(
                        |previous: crate::account_admission::WeeklyAllowanceExhausted| {
                            observation.observed_at_secs >= previous.observed_at_secs
                        },
                    ) {
                        weekly_exhaustion = Some(observation);
                    }
                }
            }
            "turn/started" => {
                if turn_started_seen {
                    return Err(AppServerError::Duplicate {
                        phase: "turn/started",
                        message: "turn lifecycle started more than once".to_string(),
                    });
                }
                validate_turn_correlation(params, thread_id, turn_id, "turn/started")?;
                require_exact_text(&message, &["params", "turn", "id"], turn_id, "turn/started")?;
                require_exact_text(
                    &message,
                    &["params", "turn", "status"],
                    "inProgress",
                    "turn/started",
                )?;
                turn_started_seen = true;
            }
            "item/started" => {
                validate_turn_correlation(params, thread_id, turn_id, "item/started")?;
                let item_id = required_text(
                    &message,
                    &["params", "item", "id"],
                    "item/started",
                    "item id",
                )?;
                let item_type = required_text(
                    &message,
                    &["params", "item", "type"],
                    "item/started",
                    "item type",
                )?;
                validate_identifier(item_id, "item id", 256)?;
                if completed_items.contains(item_id) || active_items.contains_key(item_id) {
                    return Err(AppServerError::Duplicate {
                        phase: "item/started",
                        message: "item lifecycle started more than once".to_string(),
                    });
                }
                let raw = message.pointer("/params/item").cloned().ok_or_else(|| {
                    AppServerError::Malformed {
                        phase: "item/started",
                        message: "item payload is missing".to_string(),
                    }
                })?;
                active_items.insert(
                    item_id.to_string(),
                    ActiveItem {
                        item_type: item_type.to_string(),
                        command_snapshot: state.command_snapshot.take(),
                        raw,
                    },
                );
            }
            "item/commandExecution/requestApproval" | "item/fileChange/requestApproval" => {
                validate_turn_correlation(params, thread_id, turn_id, "approval")?;
                let request_id = object
                    .get("id")
                    .ok_or_else(|| AppServerError::Malformed {
                        phase: "approval",
                        message: "approval request has no id".to_string(),
                    })
                    .and_then(|value| RequestId::parse(value, "approval"))?;
                if !state.server_request_ids.insert(request_id.clone()) {
                    return Err(AppServerError::Duplicate {
                        phase: "approval",
                        message: "approval request id was reused".to_string(),
                    });
                }
                let item_id =
                    required_text(&message, &["params", "itemId"], "approval", "item id")?;
                if !approval_request_items.insert(item_id.to_string()) {
                    return Err(AppServerError::Duplicate {
                        phase: "approval",
                        message: "active item requested approval more than once".to_string(),
                    });
                }
                let expected_type = if method == "item/commandExecution/requestApproval" {
                    "commandExecution"
                } else {
                    "fileChange"
                };
                let active_item =
                    active_items
                        .get(item_id)
                        .ok_or_else(|| AppServerError::Unexpected {
                            phase: "approval",
                            message: "approval item has no active lifecycle".to_string(),
                        })?;
                if active_item.item_type != expected_type {
                    return Err(AppServerError::Unexpected {
                        phase: "approval",
                        message: "approval item is not the matching active lifecycle item"
                            .to_string(),
                    });
                }
                let request = parse_approval_request(method, params, active_item.raw.clone())?;
                let expansion = request.ceiling_expansion_requested;
                let review = match bounded_review(
                    reviewer,
                    request,
                    state.deadline,
                    state.limits.approval_timeout,
                    cancelled,
                ) {
                    Ok(review) => review,
                    Err(error @ AppServerError::ApprovalTimeout)
                    | Err(error @ AppServerError::ApprovalReviewerLost)
                    | Err(error @ AppServerError::Cancelled { .. }) => {
                        state.send(
                            transport,
                            &json!({
                                "id": request_id.to_value(),
                                "result": {
                                    "decision": ApprovalDecision::Cancel.protocol_value()
                                }
                            }),
                        )?;
                        return Err(error);
                    }
                    Err(error) => return Err(error),
                };
                if expansion {
                    refused_ceiling_expansions = refused_ceiling_expansions.saturating_add(1);
                    if review.decision == ApprovalDecision::Accept {
                        state.send(
                            transport,
                            &json!({
                                "id": request_id.to_value(),
                                "result": {
                                    "decision": ApprovalDecision::Cancel.protocol_value()
                                }
                            }),
                        )?;
                        return Err(AppServerError::ApprovalReviewerLost);
                    }
                }
                if let Some(denial) = review.denial.clone() {
                    let feedback_id = state.allocate_request_id()?;
                    let payload = serde_json::to_string(&denial).map_err(|error| {
                        AppServerError::Malformed {
                            phase: "gate denial feedback",
                            message: format!("failed to encode typed gate denial: {error}"),
                        }
                    })?;
                    state.send(
                        transport,
                        &json!({
                            "id": feedback_id.to_value(),
                            "method": "turn/steer",
                            "params": {
                                "threadId": thread_id,
                                "expectedTurnId": turn_id,
                                "input": [{
                                    "type": "text",
                                    "text": format!("MARS_GATE_DENIAL_V1\n{payload}"),
                                    "text_elements": []
                                }]
                            }
                        }),
                    )?;
                    pending_correction_responses.insert(feedback_id, item_id.to_string());
                    gate_denials.push(denial);
                }
                state.send(
                    transport,
                    &json!({
                        "id": request_id.to_value(),
                        "result": {"decision": review.decision.protocol_value()}
                    }),
                )?;
                if review.decision == ApprovalDecision::Cancel {
                    return Err(AppServerError::Cancelled { phase: "approval" });
                }
            }
            "item/permissions/requestApproval" => {
                validate_turn_correlation(params, thread_id, turn_id, "permission approval")?;
                let request_id = object
                    .get("id")
                    .ok_or_else(|| AppServerError::Malformed {
                        phase: "permission approval",
                        message: "permission request has no id".to_string(),
                    })
                    .and_then(|value| RequestId::parse(value, "permission approval"))?;
                if !state.server_request_ids.insert(request_id.clone()) {
                    return Err(AppServerError::Duplicate {
                        phase: "permission approval",
                        message: "permission request id was reused".to_string(),
                    });
                }
                let item_id = required_text(
                    &message,
                    &["params", "itemId"],
                    "permission approval",
                    "item id",
                )?;
                if !approval_request_items.insert(item_id.to_string()) {
                    return Err(AppServerError::Duplicate {
                        phase: "permission approval",
                        message: "active item requested approval more than once".to_string(),
                    });
                }
                let active_item =
                    active_items
                        .get(item_id)
                        .ok_or_else(|| AppServerError::Unexpected {
                            phase: "permission approval",
                            message: "permission approval item has no active lifecycle".to_string(),
                        })?;
                let request = ApprovalRequest {
                    kind: ApprovalKind::PermissionExpansion,
                    thread_id: required_map_text(params, "threadId", "permission approval")?
                        .to_string(),
                    turn_id: required_map_text(params, "turnId", "permission approval")?
                        .to_string(),
                    item_id: item_id.to_string(),
                    command: None,
                    cwd: optional_bounded_text(params.get("cwd"), "cwd", 16 * 1024)?,
                    reason: optional_bounded_text(params.get("reason"), "reason", 64 * 1024)?,
                    ceiling_expansion_requested: true,
                    item: active_item.raw.clone(),
                    raw_params: Value::Object(params.clone()),
                };
                refused_ceiling_expansions = refused_ceiling_expansions.saturating_add(1);
                let review = match bounded_review(
                    reviewer,
                    request,
                    state.deadline,
                    state.limits.approval_timeout,
                    cancelled,
                ) {
                    Ok(review) => review,
                    Err(error) => {
                        state.send(
                            transport,
                            &json!({
                                "id": request_id.to_value(),
                                "result": {
                                    "permissions": {},
                                    "scope": "turn",
                                    "strictAutoReview": true
                                }
                            }),
                        )?;
                        return Err(error);
                    }
                };
                if review.decision == ApprovalDecision::Accept {
                    state.send(
                        transport,
                        &json!({
                            "id": request_id.to_value(),
                            "result": {
                                "permissions": {},
                                "scope": "turn",
                                "strictAutoReview": true
                            }
                        }),
                    )?;
                    return Err(AppServerError::ApprovalReviewerLost);
                }
                if let Some(denial) = review.denial {
                    let feedback_id = state.allocate_request_id()?;
                    let payload = serde_json::to_string(&denial).map_err(|error| {
                        AppServerError::Malformed {
                            phase: "gate denial feedback",
                            message: format!("failed to encode typed gate denial: {error}"),
                        }
                    })?;
                    state.send(
                        transport,
                        &json!({
                            "id": feedback_id.to_value(),
                            "method": "turn/steer",
                            "params": {
                                "threadId": thread_id,
                                "expectedTurnId": turn_id,
                                "input": [{
                                    "type": "text",
                                    "text": format!("MARS_GATE_DENIAL_V1\n{payload}"),
                                    "text_elements": []
                                }]
                            }
                        }),
                    )?;
                    pending_correction_responses.insert(feedback_id, item_id.to_string());
                    gate_denials.push(denial);
                }
                state.send(
                    transport,
                    &json!({
                        "id": request_id.to_value(),
                        "result": {
                            "permissions": {},
                            "scope": "turn",
                            "strictAutoReview": true
                        }
                    }),
                )?;
                if review.decision == ApprovalDecision::Cancel {
                    return Err(AppServerError::Cancelled {
                        phase: "permission approval",
                    });
                }
            }
            "item/autoApprovalReview/started" => {
                validate_turn_correlation(params, thread_id, turn_id, "auto approval review")?;
                let review_id = required_text(
                    &message,
                    &["params", "reviewId"],
                    "auto approval review",
                    "review id",
                )?;
                validate_identifier(review_id, "review id", 256)?;
                let action_type = required_text(
                    &message,
                    &["params", "action", "type"],
                    "auto approval review",
                    "review action type",
                )?
                .to_string();
                let target_item_id = optional_bounded_text(
                    message.pointer("/params/targetItemId"),
                    "review target item id",
                    256,
                )?;
                let target_correlated = target_item_id
                    .as_deref()
                    .and_then(|item_id| active_items.get(item_id))
                    .is_some_and(|item| {
                        auto_review_action_matches_item_type(&action_type, &item.item_type)
                    });
                if completed_reviews.contains(review_id)
                    || active_reviews
                        .insert(
                            review_id.to_string(),
                            ActiveReview {
                                target_item_id,
                                action_type,
                                target_correlated,
                            },
                        )
                        .is_some()
                {
                    return Err(AppServerError::Duplicate {
                        phase: "auto approval review",
                        message: "review lifecycle started more than once".to_string(),
                    });
                }
            }
            "item/autoApprovalReview/completed" => {
                validate_turn_correlation(params, thread_id, turn_id, "auto approval review")?;
                let mut evidence = parse_auto_review(&message)?;
                let active_review =
                    active_reviews.remove(&evidence.review_id).ok_or_else(|| {
                        AppServerError::Unexpected {
                            phase: "auto approval review",
                            message: "review completed without one matching active lifecycle"
                                .to_string(),
                        }
                    })?;
                if !completed_reviews.insert(evidence.review_id.clone()) {
                    return Err(AppServerError::Duplicate {
                        phase: "auto approval review",
                        message: "review lifecycle completed more than once".to_string(),
                    });
                }
                evidence.structured_policy_decision &= active_review.target_correlated
                    && evidence.target_item_id == active_review.target_item_id
                    && evidence.action_type == active_review.action_type;
                auto_reviews.push(evidence);
            }
            "item/tool/call" => {
                let request_id = object
                    .get("id")
                    .ok_or_else(|| AppServerError::Malformed {
                        phase: "worker request",
                        message: "worker request has no id".to_string(),
                    })
                    .and_then(|value| RequestId::parse(value, "worker request"))?;
                if !state.server_request_ids.insert(request_id.clone()) {
                    return Err(AppServerError::Duplicate {
                        phase: "worker request",
                        message: "worker request id was reused".to_string(),
                    });
                }
                validate_turn_correlation(params, thread_id, turn_id, "worker request")?;
                if !turn_started_seen {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request arrived before turn start".to_string(),
                    });
                }
                let call_id =
                    required_text(&message, &["params", "callId"], "worker request", "call id")?;
                validate_identifier(call_id, "call id", 256).map_err(|_| {
                    AppServerError::Malformed {
                        phase: "worker request",
                        message: "call id is empty, malformed, or oversized".to_string(),
                    }
                })?;
                if completed_items.contains(call_id) {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request arrived after the dynamic tool item completed"
                            .to_string(),
                    });
                }
                let active_item =
                    active_items
                        .get(call_id)
                        .ok_or_else(|| AppServerError::Unexpected {
                            phase: "worker request",
                            message: "worker request arrived before the dynamic tool item started"
                                .to_string(),
                        })?;
                if active_item.item_type != "dynamicToolCall" {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request item is not an active dynamic tool call"
                            .to_string(),
                    });
                }
                if serviced_worker_requests.contains_key(call_id) {
                    return Err(AppServerError::Duplicate {
                        phase: "worker request",
                        message: "worker request call id was reused".to_string(),
                    });
                }
                if !namespace_is_unspecified(params.get("namespace"))
                    || !namespace_is_unspecified(active_item.raw.get("namespace"))
                {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request tool is not namespaced".to_string(),
                    });
                }
                let tool = required_text(&message, &["params", "tool"], "worker request", "tool")?;
                if active_item.raw.get("tool").and_then(Value::as_str) != Some(tool) {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request tool does not match the active item".to_string(),
                    });
                }
                if tool != WORKER_REQUEST_TOOL {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request tool is not registered".to_string(),
                    });
                }
                let Some(arguments) = params.get("arguments") else {
                    return Err(AppServerError::Malformed {
                        phase: "worker request",
                        message: "worker request arguments are missing".to_string(),
                    });
                };
                if active_item.raw.get("arguments") != Some(arguments) {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request arguments do not match the active item"
                            .to_string(),
                    });
                }
                validate_worker_request_arguments(arguments)?;
                let Some(callback) = worker_requests.as_mut() else {
                    return Err(AppServerError::Unexpected {
                        phase: "worker request",
                        message: "worker request callback is not registered".to_string(),
                    });
                };
                if cancelled() {
                    return Err(AppServerError::Cancelled {
                        phase: "worker request",
                    });
                }
                if Instant::now() >= state.deadline {
                    return Err(AppServerError::Timeout {
                        phase: "worker request",
                    });
                }
                let result = callback(arguments).map_err(|message| AppServerError::Remote {
                    phase: "worker request",
                    message: sanitize_worker_diagnostic(&message),
                })?;
                if cancelled() {
                    return Err(AppServerError::Cancelled {
                        phase: "worker request",
                    });
                }
                if Instant::now() >= state.deadline {
                    return Err(AppServerError::Timeout {
                        phase: "worker request",
                    });
                }
                let text =
                    serde_json::to_string(&result).map_err(|_| AppServerError::Malformed {
                        phase: "worker request",
                        message: "worker request result could not be encoded".to_string(),
                    })?;
                if text.len() > WORKER_REQUEST_RESULT_MAX_BYTES {
                    return Err(AppServerError::Malformed {
                        phase: "worker request",
                        message: "worker request result is oversized".to_string(),
                    });
                }
                let content_items = json!([{ "type": "inputText", "text": text }]);
                state.send(
                    transport,
                    &json!({
                        "id": request_id.to_value(),
                        "result": {
                            "contentItems": content_items,
                            "success": true
                        }
                    }),
                )?;
                serviced_worker_requests.insert(
                    call_id.to_string(),
                    ServicedWorkerRequest {
                        arguments: arguments.clone(),
                        content_items,
                    },
                );
            }
            "item/completed" => {
                validate_turn_correlation(params, thread_id, turn_id, "item/completed")?;
                let item_id = required_text(
                    &message,
                    &["params", "item", "id"],
                    "item/completed",
                    "item id",
                )?;
                if pending_correction_responses
                    .values()
                    .any(|pending_item_id| pending_item_id == item_id)
                {
                    return Err(AppServerError::Unexpected {
                        phase: "item/completed",
                        message:
                            "denied item terminalized before typed gate-denial feedback was acknowledged"
                                .to_string(),
                    });
                }
                let item_type = required_text(
                    &message,
                    &["params", "item", "type"],
                    "item/completed",
                    "item type",
                )?;
                let active_item =
                    active_items
                        .get(item_id)
                        .ok_or_else(|| AppServerError::Unexpected {
                            phase: "item/completed",
                            message: "item completed without an active lifecycle".to_string(),
                        })?;
                if active_item.item_type != item_type {
                    return Err(AppServerError::Unexpected {
                        phase: "item/completed",
                        message: "item completed without one matching active lifecycle".to_string(),
                    });
                }
                if item_type == "dynamicToolCall" {
                    let serviced = serviced_worker_requests.get(item_id).ok_or_else(|| {
                        AppServerError::Unexpected {
                            phase: "worker request",
                            message:
                                "dynamic tool item completed without a serviced worker request"
                                    .to_string(),
                        }
                    })?;
                    let completed = message.pointer("/params/item").ok_or_else(|| {
                        AppServerError::Malformed {
                            phase: "worker request",
                            message: "completed dynamic tool item is missing".to_string(),
                        }
                    })?;
                    if completed.get("tool").and_then(Value::as_str) != Some(WORKER_REQUEST_TOOL)
                        || !namespace_is_unspecified(completed.get("namespace"))
                        || completed.get("arguments") != Some(&serviced.arguments)
                        || completed.get("contentItems") != Some(&serviced.content_items)
                        || completed.get("success") != Some(&Value::Bool(true))
                        || completed.get("status").and_then(Value::as_str) != Some("completed")
                    {
                        return Err(AppServerError::Unexpected {
                            phase: "worker request",
                            message:
                                "dynamic tool completion did not match the serviced worker request"
                                    .to_string(),
                        });
                    }
                }
                if completed_items.contains(item_id) {
                    return Err(AppServerError::Duplicate {
                        phase: "item/completed",
                        message: "item completed more than once".to_string(),
                    });
                }
                let status = if matches!(item_type, "commandExecution" | "fileChange") {
                    let status = required_text(
                        &message,
                        &["params", "item", "status"],
                        "item/completed",
                        "item status",
                    )?;
                    if !matches!(status, "completed" | "failed" | "declined") {
                        return Err(AppServerError::Unexpected {
                            phase: "item/completed",
                            message: "terminal item notification carried a non-terminal status"
                                .to_string(),
                        });
                    }
                    status.to_string()
                } else {
                    message
                        .pointer("/params/item/status")
                        .and_then(Value::as_str)
                        .unwrap_or("completed")
                        .to_string()
                };
                if item_type == "agentMessage" {
                    final_message = optional_bounded_text(
                        message.pointer("/params/item/text"),
                        "completed agent message",
                        OUTPUT_AGENT_MESSAGE_MAX_BYTES,
                    )?;
                }
                if item_type == "error"
                    && message
                        .pointer("/params/item/message")
                        .and_then(Value::as_str)
                        .is_some_and(|text| text.starts_with("model rerouted: "))
                {
                    if reroute_message.is_some() {
                        return Err(AppServerError::Duplicate {
                            phase: "model reroute",
                            message: "more than one model reroute notice".to_string(),
                        });
                    }
                    reroute_message = optional_bounded_text(
                        message.pointer("/params/item/message"),
                        "model reroute message",
                        1024,
                    )?;
                }
                if item_type == "commandExecution" {
                    command_observations.push(correlate_command_observation(
                        item_id,
                        active_item.command_snapshot.clone(),
                        state.command_snapshot.take(),
                    ));
                }
                // Commit lifecycle removal only after all terminal validation succeeds.
                active_items.remove(item_id);
                serviced_worker_requests.remove(item_id);
                completed_items.insert(item_id.to_string());
                item_outcomes.push(ItemOutcome {
                    item_id: item_id.to_string(),
                    item_type: item_type.to_string(),
                    status,
                });
            }
            "turn/completed" => {
                validate_turn_correlation(params, thread_id, turn_id, "turn/completed")?;
                require_exact_text(
                    &message,
                    &["params", "turn", "id"],
                    turn_id,
                    "turn/completed",
                )?;
                if !pending_correction_responses.is_empty() {
                    return Err(AppServerError::Unexpected {
                        phase: "turn/completed",
                        message:
                            "turn terminalized before all typed gate-denial feedback was acknowledged"
                                .to_string(),
                    });
                }
                if message
                    .pointer("/params/turn/status")
                    .and_then(Value::as_str)
                    == Some("completed")
                {
                    if let Some(turn_items) = message
                        .pointer("/params/turn/items")
                        .and_then(Value::as_array)
                    {
                        let listed_item_ids = turn_items
                            .iter()
                            .filter_map(|item| item.get("id").and_then(Value::as_str))
                            .collect::<BTreeSet<_>>();
                        let abandoned_item_ids = active_items
                            .iter()
                            .filter(|(item_id, item)| {
                                matches!(item.item_type.as_str(), "agentMessage" | "reasoning")
                                    && !listed_item_ids.contains(item_id.as_str())
                            })
                            .map(|(item_id, _)| item_id.clone())
                            .collect::<Vec<_>>();
                        for item_id in abandoned_item_ids {
                            let item_type = active_items.remove(&item_id).unwrap().item_type;
                            tracing::warn!(
                                item_id = %item_id,
                                item_type = %item_type,
                                "app-server turn completed with an abandoned text item"
                            );
                        }
                    }
                }
                if !active_items.is_empty() || !active_reviews.is_empty() {
                    return Err(AppServerError::Unexpected {
                        phase: "turn/completed",
                        message: "turn completed with active item or review lifecycles".to_string(),
                    });
                }
                let status = required_text(
                    &message,
                    &["params", "turn", "status"],
                    "turn/completed",
                    "turn status",
                )?;
                let status = match status {
                    "completed" => TurnTerminalStatus::Completed,
                    "interrupted" => TurnTerminalStatus::Interrupted,
                    "failed" => TurnTerminalStatus::Failed,
                    _ => {
                        return Err(AppServerError::Unexpected {
                            phase: "turn/completed",
                            message: "turn completion carried a non-terminal status".to_string(),
                        });
                    }
                };
                let duplex_fallback_required = auto_reviews.is_empty()
                    || auto_reviews
                        .iter()
                        .any(|review| !review.structured_policy_decision)
                    || {
                        let adequate_review_targets = auto_reviews
                            .iter()
                            .filter(|review| review.structured_policy_decision)
                            .filter_map(|review| review.target_item_id.as_deref())
                            .collect::<BTreeSet<_>>();
                        !approval_request_items
                            .iter()
                            .all(|item_id| adequate_review_targets.contains(item_id.as_str()))
                    };
                if let Some(interruption) = &mut budget_interruption {
                    interruption.terminal_acknowledgement = budget_interrupt_sent.then_some(status);
                }
                if let Some(error) = budget_failure.clone() {
                    return Err(error);
                }
                return Ok(AppServerOutcome {
                    thread_id: thread_id.to_string(),
                    turn_id: turn_id.to_string(),
                    status,
                    protocol_error: None,
                    budget_interruption: None,
                    resolved_model: resolved_model.clone(),
                    resolved_effort: resolved_effort.clone(),
                    token_usage,
                    weekly_allowance_exhaustion: weekly_exhaustion,
                    reroute_message: reroute_message.clone(),
                    completed_items: completed_items.len(),
                    item_outcomes: item_outcomes.clone(),
                    command_execution_evidence: CommandExecutionEvidence {
                        thread_id: thread_id.to_string(),
                        turn_id: turn_id.to_string(),
                        turn_status: status,
                        observations: command_observations.clone(),
                    },
                    refused_ceiling_expansions,
                    gate_denials: gate_denials.clone(),
                    final_message: final_message.clone(),
                    auto_reviews: auto_reviews.clone(),
                    duplex_fallback_required,
                    messages_received: state.messages_received,
                    bytes_received: state.bytes_received,
                });
            }
            "error" => {
                if is_retry_notice(&message) {
                    validate_turn_correlation(params, thread_id, turn_id, "retry notification")?;
                    retry_notice_count += 1;
                    if retry_notice_count > RETRY_NOTICE_MAX_MESSAGES {
                        return Err(AppServerError::Malformed {
                            phase: "retry notification",
                            message: "retry notifications exceeded their per-turn bound"
                                .to_string(),
                        });
                    }
                    // Diagnostics only: no deadline extension, progress, usage,
                    // approval, item evidence or terminal status is inferred.
                    tracing::info!(
                        retry_notice_count,
                        summary = %bounded_json_summary(&params["error"]),
                        "app-server retry notification"
                    );
                    continue;
                }
                return Err(AppServerError::Remote {
                    phase: "turn",
                    message: bounded_json_summary(&Value::Object(params.clone())),
                });
            }
            "thread/tokenUsage/updated" => {
                validate_turn_correlation(params, thread_id, turn_id, "token usage")?;
                let total = required_object(
                    &message,
                    &["params", "tokenUsage", "total"],
                    "token usage",
                    "cumulative token usage",
                )?;
                let counter = |name: &str| {
                    total.get(name).and_then(Value::as_u64).ok_or_else(|| {
                        AppServerError::Malformed {
                            phase: "token usage",
                            message: format!("{name} is missing or is not a nonnegative integer"),
                        }
                    })
                };
                let current = AppServerTokenUsage {
                    input_tokens: counter("inputTokens")?,
                    output_tokens: counter("outputTokens")?,
                    cached_input_tokens: counter("cachedInputTokens")?,
                    reasoning_output_tokens: counter("reasoningOutputTokens")?,
                };
                let observed = current
                    .input_tokens
                    .checked_add(current.output_tokens)
                    .ok_or_else(|| AppServerError::Malformed {
                        phase: "token usage",
                        message: "token total overflow".to_string(),
                    })?;
                let current_cache_write = match total.get("cacheWriteInputTokens") {
                    Some(_) => counter("cacheWriteInputTokens")?,
                    None => 0,
                };
                if observed != counter("totalTokens")?
                    || current.cached_input_tokens > current.input_tokens
                    || current.reasoning_output_tokens > current.output_tokens
                    || current_cache_write > current.input_tokens
                {
                    return Err(AppServerError::Malformed {
                        phase: "token usage",
                        message: "inconsistent token counters".to_string(),
                    });
                }
                if current_cache_write < cache_write_tokens
                    || token_usage.is_some_and(|previous: AppServerTokenUsage| {
                        current.input_tokens < previous.input_tokens
                            || current.output_tokens < previous.output_tokens
                            || current.cached_input_tokens < previous.cached_input_tokens
                            || current.reasoning_output_tokens < previous.reasoning_output_tokens
                    })
                {
                    return Err(AppServerError::Unexpected {
                        phase: "token usage",
                        message: "cumulative token usage moved backwards".to_string(),
                    });
                }
                // Commit only after the complete notice has passed every validation.
                cache_write_tokens = current_cache_write;
                token_usage = Some(current);
                if let Some(interruption) = &mut budget_interruption {
                    if observed > interruption.observed_floor {
                        if state
                            .limits
                            .token_grant
                            .is_some_and(|grant| observed >= grant)
                        {
                            (observation.budget_exhausted)(observed);
                        } else {
                            (observation.budget_observed)(observed);
                        }
                    }
                    interruption.observed_floor = observed;
                } else if budget_failure.is_none() {
                    let exhausted_grant = if let Some(grant) =
                        state.limits.token_grant.filter(|grant| observed >= *grant)
                    {
                        Some(grant)
                    } else {
                        (observation.budget_observed)(observed);
                        // Recording a floor can exhaust only this reservation (for example,
                        // when the rolling journal must preserve sibling settlement slots).
                        // Enter the drain before ordinary cancellation sees that local stop.
                        (observation.budget_locally_exhausted)().then_some(observed)
                    };
                    if let Some(grant) = exhausted_grant {
                        budget_failure =
                            Some(AppServerError::TokenBudgetExceeded { grant, observed });
                        budget_interruption = Some(BudgetInterruption {
                            grant,
                            observed_floor: observed,
                            thread_id: thread_id.to_string(),
                            turn_id: turn_id.to_string(),
                            terminal_acknowledgement: None,
                        });
                        if Some(grant) == state.limits.token_grant {
                            (observation.budget_exhausted)(observed);
                        }
                        budget_interrupt_sent = state.interrupt(transport, thread_id, turn_id);
                        // Bounded best-effort drain, not a provider spending guarantee.
                        state.deadline =
                            state.deadline.min(Instant::now() + Duration::from_secs(1));
                    }
                }
            }
            "turn/moderationMetadata" => {
                // Provider telemetry from 0.144.4. Retain it in the bounded raw
                // capture without granting any execution or completion authority.
                if !turn_started_seen || object.contains_key("id") {
                    return Err(AppServerError::Unexpected {
                        phase: "turn/moderationMetadata",
                        message: "moderation metadata must be an in-turn notification".to_string(),
                    });
                }
                require_exact_text(
                    &message,
                    &["params", "threadId"],
                    thread_id,
                    "turn/moderationMetadata",
                )?;
                require_exact_text(
                    &message,
                    &["params", "turnId"],
                    turn_id,
                    "turn/moderationMetadata",
                )?;
                moderation_metadata_notices += 1;
                if moderation_metadata_notices > MODERATION_METADATA_MAX_MESSAGES {
                    return Err(AppServerError::Malformed {
                        phase: "turn/moderationMetadata",
                        message: "moderation metadata notifications exceeded their bound"
                            .to_string(),
                    });
                }
            }
            "warning" => {
                if object.contains_key("id") {
                    return Err(AppServerError::Unexpected {
                        phase: "warning",
                        message: "warning must be a notification without an id".to_string(),
                    });
                }
                required_map_text(params, "message", "warning")?;
                if params.get("threadId").is_some_and(|id| !id.is_null()) {
                    require_exact_text(&message, &["params", "threadId"], thread_id, "warning")?;
                }
                warning_notices += 1;
                if warning_notices > WARNING_MAX_MESSAGES {
                    return Err(AppServerError::Malformed {
                        phase: "warning",
                        message: "warning notifications exceeded their bound".to_string(),
                    });
                }
            }
            method if is_bounded_progress_notification(method) => {
                validate_turn_correlation(params, thread_id, turn_id, "turn progress")?;
                if let Some(item_id) = params.get("itemId").and_then(Value::as_str) {
                    if !active_items.contains_key(item_id) {
                        return Err(AppServerError::Unexpected {
                            phase: "turn progress",
                            message: "progress referenced an inactive item".to_string(),
                        });
                    }
                }
            }
            _ => {
                return Err(AppServerError::Unexpected {
                    phase: "turn",
                    message: format!("unsupported method {method}"),
                });
            }
        }
    })();
    let result = match budget_failure {
        Some(error) => Err(error),
        None => result,
    };
    if let Err(error) = &result {
        for (id, item) in active_items {
            if item.item_type == "commandExecution" {
                command_observations.push(correlate_command_observation(
                    &id,
                    item.command_snapshot,
                    None,
                ));
            }
        }
        let turn_status = budget_interruption
            .as_ref()
            .and_then(|interruption| interruption.terminal_acknowledgement)
            .unwrap_or(TurnTerminalStatus::Failed);
        *observation.partial = Some(AppServerOutcome {
            thread_id: thread_id.to_string(),
            turn_id: turn_id.to_string(),
            status: TurnTerminalStatus::Failed,
            protocol_error: Some(error.to_string()),
            budget_interruption,
            resolved_model,
            resolved_effort,
            token_usage,
            weekly_allowance_exhaustion: weekly_exhaustion,
            reroute_message,
            completed_items: completed_items.len(),
            item_outcomes,
            command_execution_evidence: CommandExecutionEvidence {
                thread_id: thread_id.to_string(),
                turn_id: turn_id.to_string(),
                turn_status,
                observations: command_observations,
            },
            refused_ceiling_expansions,
            gate_denials,
            final_message: None,
            auto_reviews,
            duplex_fallback_required: true,
            messages_received: state.messages_received,
            bytes_received: state.bytes_received,
        });
    }
    result
}

fn parse_approval_request(
    method: &str,
    params: &Map<String, Value>,
    item: Value,
) -> Result<ApprovalRequest, AppServerError> {
    let kind = if method == "item/commandExecution/requestApproval" {
        ApprovalKind::CommandExecution
    } else {
        ApprovalKind::FileChange
    };
    Ok(ApprovalRequest {
        kind,
        thread_id: required_map_text(params, "threadId", "approval")?.to_string(),
        turn_id: required_map_text(params, "turnId", "approval")?.to_string(),
        item_id: required_map_text(params, "itemId", "approval")?.to_string(),
        command: optional_bounded_text(params.get("command"), "command", 256 * 1024)?,
        cwd: optional_bounded_text(params.get("cwd"), "cwd", 16 * 1024)?,
        reason: optional_bounded_text(params.get("reason"), "reason", 64 * 1024)?,
        ceiling_expansion_requested: approval_requests_ceiling_expansion(params),
        item,
        raw_params: Value::Object(params.clone()),
    })
}

fn approval_requests_ceiling_expansion(params: &Map<String, Value>) -> bool {
    params.get("grantRoot").is_some_and(non_null_value)
        || params
            .get("additionalPermissions")
            .is_some_and(non_null_value)
        || params
            .get("networkApprovalContext")
            .is_some_and(non_null_value)
        || params
            .get("proposedNetworkPolicyAmendments")
            .is_some_and(non_empty_array_or_value)
}

fn non_null_value(value: &Value) -> bool {
    !value.is_null()
}

fn non_empty_array_or_value(value: &Value) -> bool {
    value
        .as_array()
        .map_or_else(|| !value.is_null(), |values| !values.is_empty())
}

fn bounded_review(
    reviewer: &mut dyn ApprovalReviewer,
    request: ApprovalRequest,
    turn_deadline: Instant,
    approval_timeout: Duration,
    cancelled: &impl Fn() -> bool,
) -> Result<ApprovalReview, AppServerError> {
    let approval_deadline = Instant::now()
        .checked_add(approval_timeout)
        .map_or(turn_deadline, |deadline| deadline.min(turn_deadline));
    if cancelled() {
        return Err(AppServerError::Cancelled { phase: "approval" });
    }
    if Instant::now() >= approval_deadline {
        return Err(AppServerError::ApprovalTimeout);
    }
    // The callback is deliberately synchronous: a timed-out classifier or journal append must
    // not continue as a detached effect after the child has been cancelled. Trusted reviewers
    // receive the same deadline and are required to bound their own read-only classifier call.
    let review = reviewer
        .review(request)
        .map_err(|_| AppServerError::ApprovalReviewerLost)?
        .validate()?;
    if cancelled() {
        return Err(AppServerError::Cancelled { phase: "approval" });
    }
    if Instant::now() >= approval_deadline {
        return Err(AppServerError::ApprovalTimeout);
    }
    Ok(review)
}

#[cfg(test)]
fn reviewer_decline_for_test(label: &str) -> ApprovalReview {
    let denial = GateDenial::from_approval_review(
        format!("test-{label}"),
        "test-reviewer",
        crate::gate_denial::ApprovalReviewDenial::ClassifierDenied,
        std::iter::empty::<&str>(),
    );
    match denial {
        Ok(denial) => ApprovalReview::decline(denial),
        Err(_) => ApprovalReview::cancel(None),
    }
}

fn parse_auto_review(message: &Value) -> Result<AutoReviewEvidence, AppServerError> {
    let review_id = required_text(
        message,
        &["params", "reviewId"],
        "auto approval review",
        "review id",
    )?
    .to_string();
    let action_type = required_text(
        message,
        &["params", "action", "type"],
        "auto approval review",
        "review action type",
    )?
    .to_string();
    let decision_source = required_text(
        message,
        &["params", "decisionSource"],
        "auto approval review",
        "review decision source",
    )?
    .to_string();
    let status = required_text(
        message,
        &["params", "review", "status"],
        "auto approval review",
        "review status",
    )?
    .to_string();
    let rationale = optional_bounded_text(
        message.pointer("/params/review/rationale"),
        "review rationale",
        64 * 1024,
    )?;
    let risk_level = optional_bounded_text(
        message.pointer("/params/review/riskLevel"),
        "review risk level",
        128,
    )?;
    let user_authorization = optional_bounded_text(
        message.pointer("/params/review/userAuthorization"),
        "review user authorization",
        128,
    )?;
    let target_item_id = optional_bounded_text(
        message.pointer("/params/targetItemId"),
        "review target item id",
        256,
    )?;
    let structured_policy_decision = target_item_id.is_some()
        && matches!(status.as_str(), "approved" | "denied")
        && decision_source == "agent"
        && matches!(
            action_type.as_str(),
            "command"
                | "execve"
                | "applyPatch"
                | "networkAccess"
                | "mcpToolCall"
                | "requestPermissions"
        )
        && rationale
            .as_ref()
            .is_some_and(|text| !text.trim().is_empty())
        && risk_level
            .as_ref()
            .is_some_and(|text| matches!(text.as_str(), "low" | "medium" | "high" | "critical"))
        && user_authorization
            .as_ref()
            .is_some_and(|text| matches!(text.as_str(), "low" | "medium" | "high"));
    Ok(AutoReviewEvidence {
        review_id,
        target_item_id,
        action_type,
        decision_source,
        status,
        rationale,
        risk_level,
        user_authorization,
        structured_policy_decision,
    })
}

fn auto_review_action_matches_item_type(action_type: &str, item_type: &str) -> bool {
    matches!(
        (action_type, item_type),
        ("command" | "execve", "commandExecution")
            | ("applyPatch", "fileChange")
            | ("mcpToolCall", "mcpToolCall")
    )
}

fn validate_turn_correlation(
    params: &Map<String, Value>,
    thread_id: &str,
    turn_id: &str,
    phase: &'static str,
) -> Result<(), AppServerError> {
    if required_map_text(params, "threadId", phase)? != thread_id {
        return Err(AppServerError::Unexpected {
            phase,
            message: "thread id did not match the active thread".to_string(),
        });
    }
    let turn_ids = [
        params.get("turnId"),
        params
            .get("turn")
            .and_then(Value::as_object)
            .and_then(|turn| turn.get("id")),
    ];
    if turn_ids.iter().all(Option::is_none) {
        return Err(AppServerError::Malformed {
            phase,
            message: "turn id is missing".to_string(),
        });
    }
    if turn_ids.iter().flatten().any(|id| !id.is_string()) {
        return Err(AppServerError::Malformed {
            phase,
            message: "turn id is not text".to_string(),
        });
    }
    if turn_ids
        .into_iter()
        .flatten()
        .any(|id| id.as_str() != Some(turn_id))
    {
        return Err(AppServerError::Unexpected {
            phase,
            message: "turn id did not match the active turn".to_string(),
        });
    }
    Ok(())
}

fn is_bounded_progress_notification(method: &str) -> bool {
    matches!(
        method,
        "turn/diff/updated"
            | "turn/plan/updated"
            | "item/agentMessage/delta"
            | "item/plan/delta"
            | "item/reasoning/summaryTextDelta"
            | "item/reasoning/summaryPartAdded"
            | "item/reasoning/textDelta"
            | "item/commandExecution/outputDelta"
            | "item/commandExecution/terminalInteraction"
            | "item/fileChange/outputDelta"
            | "item/fileChange/patchUpdated"
            | "item/mcpToolCall/progress"
            | "thread/compacted"
    )
}

fn required_object<'a>(
    value: &'a Value,
    path: &[&str],
    phase: &'static str,
    label: &str,
) -> Result<&'a Map<String, Value>, AppServerError> {
    value_at_path(value, path)
        .and_then(Value::as_object)
        .ok_or_else(|| AppServerError::Malformed {
            phase,
            message: format!("{label} is missing or is not an object"),
        })
}

fn required_text<'a>(
    value: &'a Value,
    path: &[&str],
    phase: &'static str,
    label: &str,
) -> Result<&'a str, AppServerError> {
    let text = value_at_path(value, path)
        .and_then(Value::as_str)
        .ok_or_else(|| AppServerError::Malformed {
            phase,
            message: format!("{label} is missing or is not text"),
        })?;
    validate_identifier(text, label, 256)?;
    Ok(text)
}

fn required_map_text<'a>(
    value: &'a Map<String, Value>,
    key: &str,
    phase: &'static str,
) -> Result<&'a str, AppServerError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| AppServerError::Malformed {
            phase,
            message: format!("{key} is missing or is not text"),
        })
}

fn require_exact_text(
    value: &Value,
    path: &[&str],
    expected: &str,
    phase: &'static str,
) -> Result<(), AppServerError> {
    let actual = required_text(value, path, phase, "correlated value")?;
    if actual == expected {
        Ok(())
    } else {
        Err(AppServerError::Unexpected {
            phase,
            message: "server returned a value outside the requested ceiling".to_string(),
        })
    }
}

fn value_at_path<'a>(mut value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    for component in path {
        value = value.get(*component)?;
    }
    Some(value)
}

fn validate_identifier(value: &str, label: &str, max_bytes: usize) -> Result<(), AppServerError> {
    if value.is_empty()
        || value.len() > max_bytes
        || value.contains(['\0', '\n', '\r'])
        || value.chars().any(char::is_control)
    {
        return Err(AppServerError::InvalidConfiguration {
            message: format!("{label} is empty, malformed, or oversized"),
        });
    }
    Ok(())
}

fn optional_bounded_text(
    value: Option<&Value>,
    label: &str,
    max_bytes: usize,
) -> Result<Option<String>, AppServerError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let text = value.as_str().ok_or_else(|| AppServerError::Malformed {
        phase: "approval",
        message: format!("{label} is not text"),
    })?;
    if text.len() > max_bytes || text.contains('\0') {
        return Err(AppServerError::Malformed {
            phase: "approval",
            message: format!("{label} is malformed or oversized"),
        });
    }
    Ok(Some(text.to_string()))
}

fn bounded_json_summary(value: &Value) -> String {
    let rendered = value.to_string();
    rendered.chars().take(512).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };

    #[derive(Default)]
    struct FakeTransport {
        incoming: Vec<ReaderEvent>,
        sent: Vec<Value>,
        reads: Option<Arc<AtomicUsize>>,
        force_timeout: bool,
    }

    impl FakeTransport {
        fn from_values(values: Vec<Value>) -> Self {
            Self {
                incoming: values
                    .into_iter()
                    .rev()
                    .map(|value| ReaderEvent::Line(value.to_string().into_bytes()))
                    .collect(),
                sent: Vec::new(),
                reads: None,
                force_timeout: false,
            }
        }
    }

    impl JsonLineTransport for FakeTransport {
        fn receive(
            &mut self,
            wait: Duration,
            max_line_bytes: usize,
            destination: &mut Vec<u8>,
        ) -> Result<TransportRead, String> {
            destination.clear();
            if let Some(reads) = &self.reads {
                reads.fetch_add(1, Ordering::SeqCst);
            }
            if self.force_timeout {
                thread::sleep(wait.min(Duration::from_millis(1)));
                return Ok(TransportRead::Timeout);
            }
            match self.incoming.pop() {
                Some(ReaderEvent::Line(line)) => {
                    if line.len() > max_line_bytes {
                        return Err("fake line too long".to_string());
                    }
                    destination.extend(line);
                    Ok(TransportRead::Line)
                }
                Some(ReaderEvent::Eof) | None => Ok(TransportRead::Eof),
                Some(ReaderEvent::Failed(message)) => Err(message),
            }
        }

        fn send(&mut self, line: &[u8]) -> Result<(), String> {
            let value = serde_json::from_slice(line)
                .map_err(|error| format!("invalid client JSON: {error}"))?;
            self.sent.push(value);
            Ok(())
        }
    }

    fn base_messages() -> Vec<Value> {
        vec![
            json!({"id": 1, "result": {}}),
            json!({
                "id": 2,
                "result": {
                    "thread": {"id": "thread-1"},
                    "model": "gpt-5.6-sol",
                    "reasoningEffort": "xhigh",
                    "approvalPolicy": "on-request",
                    "approvalsReviewer": "user",
                    "activePermissionProfile": {"id": "mars_external_codex"},
                    "cwd": "/workspace"
                }
            }),
            json!({
                "id": 3,
                "result": {"turn": {"id": "turn-1", "status": "inProgress"}}
            }),
            json!({
                "method": "turn/started",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "inProgress"}
                }
            }),
        ]
    }

    fn test_turn() -> AppServerTurn {
        AppServerTurn {
            cwd: "/workspace".to_string(),
            permission_profile: "mars_external_codex".to_string(),
            approval_policy: AppServerApprovalPolicy::OnRequest,
            prompt: "perform the bounded task".to_string(),
            model: None,
            refresh_account: false,
            minimum_effort: None,
            output_schema: None,
        }
    }

    #[test]
    fn approval_policy_outside_managed_worker_sends_and_requires_on_request() {
        for with_worker_requests in [false, true] {
            for echoed_policy in ["on-request", "never"] {
                let mut messages = command_observation_messages();
                messages[1]["result"]["approvalPolicy"] = json!(echoed_policy);
                let mut transport = FakeTransport::from_values(messages);
                let mut worker_requests = |_: &Value| panic!("no Worker request expected");
                let result = run_app_server_turn_with_worker_requests(
                    &mut transport,
                    &test_turn(),
                    AppServerLimits::default(),
                    &mut |_: ApprovalRequest| panic!("no approval expected"),
                    if with_worker_requests {
                        Some(&mut worker_requests)
                    } else {
                        None
                    },
                    || false,
                );
                let thread_start = transport
                    .sent
                    .iter()
                    .find(|value| value["method"] == "thread/start")
                    .unwrap();
                assert_eq!(thread_start["params"]["approvalPolicy"], "on-request");
                assert_eq!(thread_start["params"]["approvalsReviewer"], "user");
                let turn_start = transport
                    .sent
                    .iter()
                    .find(|value| value["method"] == "turn/start");
                if echoed_policy == "on-request" {
                    assert_eq!(result.unwrap().status, TurnTerminalStatus::Completed);
                    let turn_start = turn_start.unwrap();
                    assert_eq!(turn_start["params"]["approvalPolicy"], "on-request");
                    assert_eq!(turn_start["params"]["approvalsReviewer"], "user");
                } else {
                    assert!(matches!(
                        result,
                        Err(AppServerError::Unexpected {
                            phase: "thread/start",
                            ..
                        })
                    ));
                    assert!(turn_start.is_none());
                }
            }
        }
    }

    const CODEX_0162_AUDITOR_TURN: &str =
        include_str!("../tests/fixtures/codex-0.162.0/auditor-turn.jsonl");
    const CODEX_0162_WORKER_TURN: &str =
        include_str!("../tests/fixtures/codex-0.162.0/worker-turn.jsonl");
    const CODEX_0162_PERMISSION_PROFILE: &str = "maco_external_codex";

    // Compare against the exact profile recorded in the historical response.
    // Forward the original wire bytes and use the ordinary MARS request builder.
    struct Captured0162Transport<'a, T>(&'a mut T);

    impl<T: JsonLineTransport> JsonLineTransport for Captured0162Transport<'_, T> {
        fn receive(
            &mut self,
            wait: Duration,
            max_line_bytes: usize,
            destination: &mut Vec<u8>,
        ) -> Result<TransportRead, String> {
            self.0.receive(wait, max_line_bytes, destination)
        }

        fn send(&mut self, line: &[u8]) -> Result<(), String> {
            self.0.send(line)
        }

        fn expected_permission_profile<'a>(&self, _requested: &'a str) -> &'a str {
            CODEX_0162_PERMISSION_PROFILE
        }
    }

    fn assert_mars_start_requests(transport: &FakeTransport) {
        for method in ["thread/start", "turn/start"] {
            let request = transport
                .sent
                .iter()
                .find(|message| message["method"] == method)
                .unwrap_or_else(|| panic!("missing {method} request"));
            assert_eq!(request["params"]["permissions"], "mars_external_codex");
        }
    }

    fn captured_0162_values(capture: &str) -> Vec<Value> {
        capture
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn run_captured_0162_transport(
        transport: &mut FakeTransport,
    ) -> Result<AppServerOutcome, AppServerError> {
        let mut turn = test_turn();
        turn.model = Some("gpt-6.1-sol".to_string());
        turn.minimum_effort = Some("xhigh".to_string());
        run_app_server_turn(
            &mut Captured0162Transport(transport),
            &turn,
            AppServerLimits::default(),
            &mut |request: ApprovalRequest| {
                assert_eq!(request.kind, ApprovalKind::FileChange);
                assert!(!request.ceiling_expansion_requested);
                Ok(ApprovalReview::accept())
            },
            || false,
        )
    }

    #[test]
    fn captured_profile_is_replay_only_and_mismatches_stop_before_turn_start() {
        for (replay, echoed_profile) in [
            (false, Some(CODEX_0162_PERMISSION_PROFILE)),
            (false, Some("broader_profile")),
            (false, None),
            (true, Some("mars_external_codex")),
            (true, Some("broader_profile")),
            (true, None),
        ] {
            let mut messages = base_messages();
            if let Some(id) = echoed_profile {
                messages[1]["result"]["activePermissionProfile"]["id"] = json!(id);
            } else {
                messages[1]["result"]
                    .as_object_mut()
                    .unwrap()
                    .remove("activePermissionProfile");
            }
            let mut transport = FakeTransport::from_values(messages);
            let result = if replay {
                run_captured_0162_transport(&mut transport)
            } else {
                run_app_server_turn(
                    &mut transport,
                    &test_turn(),
                    AppServerLimits::default(),
                    &mut |_: ApprovalRequest| panic!("invalid profile grants no approval"),
                    || false,
                )
            };
            let error = result.expect_err("invalid profile must stop the turn");
            if echoed_profile.is_some() {
                assert!(matches!(
                    error,
                    AppServerError::Unexpected {
                        phase: "thread/start",
                        ..
                    }
                ));
            } else {
                assert!(matches!(
                    error,
                    AppServerError::Malformed {
                        phase: "thread/start",
                        ..
                    }
                ));
            }
            assert_eq!(
                thread_start_message(&transport)["params"]["permissions"],
                "mars_external_codex"
            );
            assert_eq!(transport.sent.last().unwrap()["method"], "thread/start");
        }
    }

    #[test]
    fn initialize_opt_out_preserves_terminal_evidence_and_unsuppressed_wire_bytes() {
        // Model the upstream connection filter before delivery, never prune a
        // captured transcript. Also replay a producer that ignores the capability.
        struct OptOutFixture {
            inner: FakeTransport,
            honor_opt_out: bool,
            opted_out: Vec<String>,
            emitted: Vec<Vec<u8>>,
            suppressed: usize,
        }

        impl JsonLineTransport for OptOutFixture {
            fn receive(
                &mut self,
                wait: Duration,
                max_line_bytes: usize,
                destination: &mut Vec<u8>,
            ) -> Result<TransportRead, String> {
                loop {
                    let read = self.inner.receive(wait, max_line_bytes, destination)?;
                    if read != TransportRead::Line {
                        return Ok(read);
                    }
                    let message: Value = serde_json::from_slice(destination).unwrap();
                    if self.honor_opt_out
                        && self.opted_out.iter().any(|method| {
                            message.get("method").and_then(Value::as_str) == Some(method.as_str())
                        })
                    {
                        assert!(message.get("id").is_none(), "only notifications");
                        self.suppressed += 1;
                        continue;
                    }
                    self.emitted.push(destination.clone());
                    return Ok(read);
                }
            }

            fn send(&mut self, line: &[u8]) -> Result<(), String> {
                let message: Value = serde_json::from_slice(line).unwrap();
                if message["method"] == "initialize" {
                    let methods = &message["params"]["capabilities"]["optOutNotificationMethods"];
                    assert_eq!(
                        methods,
                        &json!(["item/agentMessage/delta", "turn/diff/updated"])
                    );
                    self.opted_out = serde_json::from_value(methods.clone()).unwrap();
                }
                self.inner.send(line)
            }
        }

        let mut lines: Vec<Vec<u8>> = CODEX_0162_WORKER_TURN
            .lines()
            .map(|line| line.as_bytes().to_vec())
            .collect();
        let mut commands = Vec::new();
        for mut message in captured_0162_values(include_str!(
            "../tests/fixtures/codex-0.162.0/researcher-commands.jsonl"
        )) {
            // The captured commands belong to another turn; correlate this
            // controlled replay without changing their command/output payloads.
            message["params"]["threadId"] = json!("thread-1");
            message["params"]["turnId"] = json!("turn-1");
            commands.push(serde_json::to_vec(&message).unwrap());
            if message["method"] == "item/started" {
                // These bytes deliberately occur only in streamed output. They
                // must survive even when a terminal aggregate omits them.
                for delta in ["stdout-only\n", "stderr-only\n"] {
                    commands.push(
                        serde_json::to_vec(&json!({
                            "method": "item/commandExecution/outputDelta",
                            "params": {
                                "threadId": "thread-1", "turnId": "turn-1",
                                "itemId": message["params"]["item"]["id"], "delta": delta
                            }
                        }))
                        .unwrap(),
                    );
                }
            }
        }
        let terminal = lines
            .iter()
            .position(|line| {
                serde_json::from_slice::<Value>(line).unwrap()["method"] == "turn/completed"
            })
            .unwrap();
        let values = captured_0162_values(CODEX_0162_WORKER_TURN);
        let patch = values
            .iter()
            .find(|value| {
                value["method"] == "item/completed"
                    && value["params"]["item"]["type"] == "fileChange"
            })
            .unwrap()["params"]["item"]["changes"][0]["diff"]
            .clone();
        for _ in 0..16 {
            commands.push(
                serde_json::to_vec(&json!({
                    "method": "turn/diff/updated",
                    "params": {"threadId": "thread-1", "turnId": "turn-1", "diff": patch}
                }))
                .unwrap(),
            );
        }
        lines.splice(terminal..terminal, commands);
        let mut baseline: Option<AppServerOutcome> = None;
        for honor_opt_out in [false, true] {
            let expected: Vec<Vec<u8>> = lines
                .iter()
                .filter(|line| {
                    let message: Value = serde_json::from_slice(line).unwrap();
                    !honor_opt_out
                        || !matches!(
                            message["method"].as_str(),
                            Some("item/agentMessage/delta" | "turn/diff/updated")
                        )
                })
                .cloned()
                .collect();
            let mut transport = OptOutFixture {
                inner: FakeTransport {
                    incoming: lines.iter().rev().cloned().map(ReaderEvent::Line).collect(),
                    ..FakeTransport::default()
                },
                honor_opt_out,
                opted_out: Vec::new(),
                emitted: Vec::new(),
                suppressed: 0,
            };
            let mut turn = test_turn();
            turn.model = Some("gpt-6.1-sol".to_string());
            turn.minimum_effort = Some("xhigh".to_string());
            let outcome = run_app_server_turn(
                &mut Captured0162Transport(&mut transport),
                &turn,
                AppServerLimits::default(),
                &mut |request: ApprovalRequest| {
                    assert_eq!(request.kind, ApprovalKind::FileChange);
                    Ok(ApprovalReview::accept())
                },
                || false,
            )
            .expect("terminal evidence is independent of redundant progress");
            assert_mars_start_requests(&transport.inner);
            assert_eq!(transport.emitted, expected);
            assert!(transport.inner.incoming.is_empty());
            assert_eq!(outcome.messages_received, expected.len());
            assert_eq!(
                outcome.bytes_received,
                expected.iter().map(Vec::len).sum::<usize>()
            );
            assert_eq!(outcome.status, TurnTerminalStatus::Completed);
            assert_eq!(outcome.command_execution_evidence.observations.len(), 2);
            assert!(outcome.command_execution_evidence.observations.iter().all(
                |observation| matches!(observation, CommandExecutionObservation::Complete { .. })
            ));
            assert!(outcome.final_message.is_some());
            assert!(outcome.token_usage.is_some());
            if let Some(baseline) = &baseline {
                assert!(
                    transport.suppressed > 16,
                    "captured message deltas plus diffs"
                );
                assert_eq!(
                    outcome.command_execution_evidence,
                    baseline.command_execution_evidence
                );
                assert_eq!(outcome.item_outcomes, baseline.item_outcomes);
                assert_eq!(outcome.final_message, baseline.final_message);
                assert_eq!(outcome.token_usage, baseline.token_usage);
                assert_eq!(outcome.resolved_model, baseline.resolved_model);
                assert_eq!(outcome.resolved_effort, baseline.resolved_effort);
            } else {
                assert_eq!(transport.suppressed, 0);
                baseline = Some(outcome);
            }
        }
    }

    #[test]
    fn rejected_notification_opt_out_stops_at_initialize_without_retry() {
        let mut transport = FakeTransport::from_values(vec![json!({
            "id": 1,
            "error": {"code": -32602, "message": "optOutNotificationMethods unsupported"}
        })]);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("initialization grants no approval"),
            || false,
        )
        .expect_err("unsupported initialization must remain a failure");
        assert!(matches!(
            error,
            AppServerError::Remote { phase: "initialize", message }
                if message.contains("optOutNotificationMethods unsupported")
        ));
        assert_eq!(transport.sent.len(), 1, "no retry or thread launch");
        assert_eq!(transport.sent[0]["method"], "initialize");
    }

    #[test]
    fn captured_codex_0162_failed_worker_journal_approval_is_cancelled_without_acceptance() {
        let capture = include_str!("../tests/fixtures/codex-0.162.0/failed-worker-journal.jsonl");
        let mut transport = FakeTransport {
            incoming: capture
                .lines()
                .rev()
                .map(|line| ReaderEvent::Line(line.as_bytes().to_vec()))
                .collect(),
            ..FakeTransport::default()
        };
        let mut turn = test_turn();
        turn.model = Some("gpt-6.1-sol".to_string());
        turn.minimum_effort = Some("xhigh".to_string());
        let mut reviewed = 0;
        let mut partial = None;
        let error = run_app_server_turn_observed(
            &mut Captured0162Transport(&mut transport),
            &turn,
            AppServerLimits::default(),
            &mut |request: ApprovalRequest| {
                reviewed += 1;
                assert_eq!(request.kind, ApprovalKind::CommandExecution);
                assert!(!request.ceiling_expansion_requested);
                assert!(request
                    .command
                    .as_deref()
                    .unwrap()
                    .contains("journal-append"));
                Ok(ApprovalReview::cancel(None))
            },
            || false,
            &mut partial,
            &mut |_| panic!("no budget exhaustion"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            AppServerError::Cancelled { phase: "approval" }
        ));
        assert_eq!(reviewed, 1);
        assert_mars_start_requests(&transport);
        assert!(transport.incoming.is_empty());
        assert!(transport
            .sent
            .contains(&json!({"id": 0, "result": {"decision": "cancel"}})));
        assert_eq!(transport.sent.last().unwrap()["method"], "turn/interrupt");
        assert!(!transport
            .sent
            .iter()
            .any(|message| message.pointer("/result/decision") == Some(&json!("accept"))));
        assert!(
            partial.is_some_and(|outcome| outcome.status != TurnTerminalStatus::Completed
                && outcome.final_message.is_none())
        );
    }

    #[test]
    fn captured_codex_0162_full_turns_preserve_complete_parent_identity_and_usage() {
        #[cfg(unix)]
        use super::super::codex_parent_evidence::{
            codex_parent_evidence_from_app_server_run, CodexParentEvidenceInputs,
            CodexParentTurnUsage,
        };
        for (capture, worker) in [
            (CODEX_0162_AUDITOR_TURN, false),
            (CODEX_0162_WORKER_TURN, true),
        ] {
            // Replay original lines, including timestamps and new item timing fields.
            let mut transport = FakeTransport {
                incoming: capture
                    .lines()
                    .rev()
                    .map(|line| ReaderEvent::Line(line.as_bytes().to_vec()))
                    .collect(),
                ..FakeTransport::default()
            };
            let outcome = run_captured_0162_transport(&mut transport).expect("full captured turn");
            assert_mars_start_requests(&transport);
            assert_eq!(outcome.status, TurnTerminalStatus::Completed);
            assert_eq!(outcome.resolved_model, "gpt-6.1-sol");
            assert_eq!(outcome.resolved_effort.as_deref(), Some("xhigh"));
            assert_eq!(outcome.messages_received, capture.lines().count());
            assert!(transport.incoming.is_empty());
            assert!(outcome
                .final_message
                .as_ref()
                .is_some_and(|text| !text.is_empty()));
            assert_eq!(
                outcome
                    .item_outcomes
                    .iter()
                    .filter(|item| item.item_type == "fileChange" && item.status == "completed")
                    .count(),
                usize::from(worker)
            );
            assert_eq!(
                transport
                    .sent
                    .iter()
                    .filter(|message| message.get("result").is_some())
                    .count(),
                usize::from(worker)
            );
            let values = captured_0162_values(capture);
            let expected = values
                .iter()
                .rev()
                .find(|value| value["method"] == "thread/tokenUsage/updated")
                .unwrap();
            let total = &expected["params"]["tokenUsage"]["total"];
            let usage = outcome
                .token_usage
                .expect("nonzero native cumulative tokens");
            assert_eq!(usage.input_tokens, total["inputTokens"].as_u64().unwrap());
            assert_eq!(usage.output_tokens, total["outputTokens"].as_u64().unwrap());
            assert_eq!(
                usage.cached_input_tokens,
                total["cachedInputTokens"].as_u64().unwrap()
            );
            assert_eq!(
                usage.reasoning_output_tokens,
                total["reasoningOutputTokens"].as_u64().unwrap()
            );
            #[cfg(unix)]
            {
                let temp = tempfile::tempdir().unwrap();
                let home = crate::secure_output::SecureOutputRoot::open_or_create(
                    &temp.path().join("codex-home"),
                )
                .unwrap();
                let inputs = CodexParentEvidenceInputs {
                    codex_version: Some((0, 162, 0)),
                    cwd: std::path::Path::new("/workspace"),
                    requested_model: Some("gpt-6.1-sol"),
                    requested_effort: Some("xhigh"),
                };
                let evidence =
                    codex_parent_evidence_from_app_server_run(&inputs, Some(&outcome), &home);
                assert_eq!(evidence.resolution_status, "complete");
                assert_eq!(evidence.usage_model(), Some("gpt-6.1-sol"));
                assert!(!evidence.model_mismatch);
                assert!(
                    matches!(evidence.turn_usage, CodexParentTurnUsage::Known { input_tokens, output_tokens, .. } if input_tokens > 0 && output_tokens > 0)
                );
            }
        }
    }

    #[test]
    fn captured_codex_0162_failed_lens_account_updates_resume_at_each_observed_phase() {
        for (capture, next_event) in [
            (
                include_str!("../tests/fixtures/codex-0.162.0/failed-lens-0.jsonl"),
                "item/started",
            ),
            (
                include_str!("../tests/fixtures/codex-0.162.0/failed-lens-1.jsonl"),
                "thread/start response",
            ),
            (
                include_str!("../tests/fixtures/codex-0.162.0/failed-lens-2.jsonl"),
                "turn/start response",
            ),
        ] {
            // Replay each failed prefix verbatim, then supply the corresponding
            // successful capture's suffix using normalized thread/turn IDs.
            let completed = captured_0162_values(CODEX_0162_AUDITOR_TURN);
            let start = completed
                .iter()
                .position(|message| match next_event {
                    "thread/start response" => message["id"] == 2,
                    "turn/start response" => message["id"] == 3,
                    _ => message["method"] == next_event,
                })
                .unwrap();
            let mut transport = FakeTransport {
                incoming: capture
                    .lines()
                    .map(|line| ReaderEvent::Line(line.as_bytes().to_vec()))
                    .chain(
                        completed[start..]
                            .iter()
                            .map(|message| ReaderEvent::Line(message.to_string().into_bytes())),
                    )
                    .collect(),
                ..FakeTransport::default()
            };
            transport.incoming.reverse();
            let outcome = run_captured_0162_transport(&mut transport).unwrap();
            let baseline =
                run_captured_0162_transport(&mut FakeTransport::from_values(completed)).unwrap();
            assert_eq!(
                outcome.command_execution_evidence,
                baseline.command_execution_evidence
            );
            assert_eq!(outcome.token_usage, baseline.token_usage);
            assert_eq!(outcome.status, TurnTerminalStatus::Completed);
            // The same prefixes without a continuation must remain incomplete;
            // account metadata alone conveys neither tokens nor completion.
            let mut partial = None;
            let mut truncated = FakeTransport::from_values(captured_0162_values(capture));
            let error = run_app_server_turn_observed(
                &mut Captured0162Transport(&mut truncated),
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval"),
                || false,
                &mut partial,
                &mut |_| panic!("no budget exhaustion"),
            )
            .unwrap_err();
            assert!(matches!(error, AppServerError::ProtocolLoss { .. }));
            assert!(partial.is_none_or(|outcome| outcome.token_usage.is_none()));
        }
    }

    fn refresh_account_messages(account_read_response: Value) -> Vec<Value> {
        let notice = captured_0162_values(CODEX_0162_WORKER_TURN)
            .into_iter()
            .find(|value| value["method"] == "account/updated")
            .unwrap();
        let startup =
            json!({"method": "configWarning", "params": {"summary": "notice", "details": null}});
        let mut messages = command_observation_messages();
        messages[1]["id"] = json!(3);
        messages[2]["id"] = json!(4);
        messages.splice(1..1, [startup, notice, account_read_response]);
        messages
    }

    fn run_refresh_account_turn(
        transport: &mut FakeTransport,
        refresh_account: bool,
    ) -> Result<AppServerOutcome, AppServerError> {
        let turn = AppServerTurn {
            refresh_account,
            ..test_turn()
        };
        run_app_server_turn(
            transport,
            &turn,
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
            || false,
        )
    }

    #[test]
    fn refresh_account_reads_the_account_with_a_token_refresh_before_thread_start() {
        let response = json!({"id": 2, "result": {"account": null, "requiresOpenaiAuth": false}});
        let mut transport = FakeTransport::from_values(refresh_account_messages(response));
        let outcome = run_refresh_account_turn(&mut transport, true).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        let methods = transport
            .sent
            .iter()
            .map(|message| message["method"].clone())
            .collect::<Vec<_>>();
        assert_eq!(
            &methods[..4],
            &[
                json!("initialize"),
                json!("initialized"),
                json!("account/read"),
                json!("thread/start")
            ]
        );
        assert_eq!(
            transport.sent[2],
            json!({"id": 2, "method": "account/read", "params": {"refreshToken": true}})
        );
        let mut plain = FakeTransport::from_values(command_observation_messages());
        run_refresh_account_turn(&mut plain, false).unwrap();
        assert!(plain
            .sent
            .iter()
            .all(|message| message["method"] != "account/read"));
    }

    #[test]
    fn refused_and_malformed_account_refreshes_stop_before_thread_start() {
        let refused = json!({"id": 2, "error": {"code": -32603, "message": "refresh failed"}});
        let mut transport = FakeTransport::from_values(refresh_account_messages(refused));
        assert!(matches!(
            run_refresh_account_turn(&mut transport, true),
            Err(AppServerError::Remote { .. })
        ));
        assert!(transport
            .sent
            .iter()
            .all(|message| message["method"] != "thread/start"));
        let malformed = json!({"id": 2, "result": "not an object"});
        let mut transport = FakeTransport::from_values(refresh_account_messages(malformed));
        assert!(matches!(
            run_refresh_account_turn(&mut transport, true),
            Err(AppServerError::Malformed { .. })
        ));
    }

    #[test]
    fn codex_0162_account_updates_reject_malformed_duplicate_unknown_and_flooded_notices() {
        let notice = captured_0162_values(CODEX_0162_WORKER_TURN)
            .into_iter()
            .find(|value| value["method"] == "account/updated")
            .unwrap();
        for (pointer, value) in [
            ("/id", json!(8)),
            ("/result", json!({})),
            ("/error", json!({})),
            ("/unexpected", json!(true)),
            ("/emittedAtMs", json!("now")),
            ("/params/authMode", json!("invented")),
            ("/params/planType", json!("invented")),
            ("/params/authMode", json!(17)),
            ("/params/planType", json!({})),
            ("/params", Value::Null),
        ] {
            let mut invalid = notice.clone();
            if pointer[1..].contains('/') {
                *invalid.pointer_mut(pointer).unwrap() = value;
            } else {
                invalid[&pointer[1..]] = value;
            }
            let mut messages = command_observation_messages();
            messages.insert(1, invalid);
            assert!(
                matches!(
                    run_command_observation_messages(messages),
                    Err(AppServerError::Malformed { .. })
                ),
                "{pointer}"
            );
        }
        for line in [
            r#"{"method":"account/updated","params":{"authMode":"chatgpt","authMode":"apikey"}}"#,
            r#"{"method":"account/updated","params":{"planType":null,"planType":"promax"}}"#,
            r#"{"method":"account/updated","params":{},"params":{}}"#,
            r#"{"method":"account/updated","params":{},"emittedAtMs":0,"emittedAtMs":1}"#,
            r#"{"method":"unknown","method":"account/updated","params":{}}"#,
            r#"{"method":"account/updated","params":{"unexpected":true}}"#,
        ] {
            assert!(!valid_account_updated(line.as_bytes()), "{line}");
        }
        let mut oversized = notice.clone();
        oversized["params"]["planType"] = json!("x".repeat(STARTUP_INFORMATION_MAX_BYTES));
        assert!(!valid_account_updated(
            &serde_json::to_vec(&oversized).unwrap()
        ));
        for (count, allowed) in [
            (ACCOUNT_UPDATE_MAX_MESSAGES, true),
            (ACCOUNT_UPDATE_MAX_MESSAGES + 1, false),
        ] {
            let mut messages = command_observation_messages();
            // The bound spans startup and inference phases, not each phase separately.
            messages.insert(1, notice.clone());
            messages.splice(5..5, vec![notice.clone(); count - 1]);
            assert_eq!(run_command_observation_messages(messages).is_ok(), allowed);
        }
        let mut messages = command_observation_messages();
        messages.insert(0, notice.clone());
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Unexpected { .. })
        ));
        let mut unknown = notice;
        unknown["method"] = json!("account/unknown");
        let mut messages = command_observation_messages();
        messages.insert(4, unknown);
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Unexpected { .. })
        ));
    }

    #[test]
    fn codex_0169_account_updates_accept_sci_plan_types() {
        for plan_type in ["sci", "sci_plus"] {
            let notice = json!({
                "method": "account/updated",
                "params": {"authMode": "chatgpt", "planType": plan_type}
            });
            assert!(
                valid_account_updated(&serde_json::to_vec(&notice).unwrap()),
                "{plan_type}"
            );
            let mut messages = command_observation_messages();
            messages.insert(1, notice);
            assert!(
                run_command_observation_messages(messages).is_ok(),
                "{plan_type}"
            );
        }
        let invented = json!({
            "method": "account/updated",
            "params": {"authMode": "chatgpt", "planType": "invented"}
        });
        assert!(!valid_account_updated(
            &serde_json::to_vec(&invented).unwrap()
        ));
    }

    #[test]
    fn codex_0169_retry_notices_accept_new_error_info() {
        let captured =
            "\"codexErrorInfo\":{\"responseStreamDisconnected\":{\"httpStatusCode\":null}}";
        for info in [
            "modelNotFound",
            "policyCapacityUnavailable",
            "inferenceHookDenied",
        ] {
            let notice = RETRY_NOTICE_CAPTURE
                .trim()
                .replace(captured, &format!("\"codexErrorInfo\":\"{info}\""));
            assert!(valid_retry_notice(notice.as_bytes()), "{info}");
        }
        let invented = RETRY_NOTICE_CAPTURE
            .trim()
            .replace(captured, "\"codexErrorInfo\":\"inventedError\"");
        assert!(!valid_retry_notice(invented.as_bytes()));
    }

    #[test]
    fn codex_0169_thread_state_notices_are_validated_bounded_and_skipped() {
        let read_state = json!({
            "method": "thread/readState/changed",
            "params": {
                "threadId": "thread-1",
                "readState": {
                    "revision": "rev-1",
                    "firstUnread": {"type": "turn", "turnId": "turn-1"}
                }
            }
        });
        let section = json!({
            "method": "thread/section/changed",
            "params": {"threadId": "thread-1", "sectionId": "section-1"}
        });
        let valid = [
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": null}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "threadStart"}}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "turn", "turnId": "turn-1"}}}}),
            json!({"method": "thread/section/changed", "params": {"threadId": "thread-1", "sectionId": "section-1"}}),
            json!({"method": "thread/section/changed", "params": {"threadId": "thread-1", "sectionId": null}}),
        ];
        let baseline = run_command_observation_messages(command_observation_messages()).unwrap();
        for notice in &valid {
            assert!(valid_thread_state_notice(
                &serde_json::to_vec(notice).unwrap()
            ));
            for index in [1usize, 5usize] {
                let mut messages = command_observation_messages();
                messages.insert(index, notice.clone());
                let outcome = run_command_observation_messages(messages).unwrap();
                assert_eq!(outcome.status, baseline.status);
            }
        }
        let mut oversized = read_state.clone();
        oversized["params"]["readState"]["revision"] =
            json!("x".repeat(STARTUP_INFORMATION_MAX_BYTES));
        let invalid = [
            json!({"id": 8, "method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "extra": true, "params": {"threadId": "thread-1", "readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "extra": true, "readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "params": {"readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "", "readState": {"revision": "rev-1"}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1"}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": 7}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "invented"}}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "turn"}}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "threadStart", "turnId": "turn-1"}}}}),
            json!({"method": "thread/readState/changed", "params": {"threadId": "thread-1", "readState": {"revision": "rev-1", "firstUnread": {"type": "turn", "turnId": "turn-1", "extra": true}}}}),
            json!({"method": "thread/section/changed", "params": {"threadId": "thread-1"}}),
            json!({"method": "thread/section/changed", "params": {"threadId": "thread-1", "sectionId": 17}}),
            oversized,
        ];
        for notice in &invalid {
            assert!(!valid_thread_state_notice(
                &serde_json::to_vec(notice).unwrap()
            ));
            let mut messages = command_observation_messages();
            messages.insert(5, notice.clone());
            assert!(matches!(
                run_command_observation_messages(messages),
                Err(AppServerError::Malformed { .. })
            ));
        }
        let mut messages = command_observation_messages();
        messages.insert(0, read_state.clone());
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Unexpected { .. })
        ));
        for (count, allowed) in [
            (THREAD_STATE_NOTICE_MAX_MESSAGES, true),
            (THREAD_STATE_NOTICE_MAX_MESSAGES + 1, false),
        ] {
            let mut messages = command_observation_messages();
            messages.insert(1, read_state.clone());
            let rest: Vec<Value> = (0..count - 1)
                .map(|index| {
                    if index % 2 == 0 {
                        section.clone()
                    } else {
                        read_state.clone()
                    }
                })
                .collect();
            messages.splice(5..5, rest);
            assert_eq!(run_command_observation_messages(messages).is_ok(), allowed);
        }
        let mut unknown = read_state.clone();
        unknown["method"] = json!("thread/unknown/changed");
        let mut messages = command_observation_messages();
        messages.insert(4, unknown);
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Unexpected { .. })
        ));
    }

    #[test]
    fn codex_0162_early_turn_started_requires_matching_unique_valid_identity() {
        for (foreign_thread, foreign_turn, duplicate, allowed) in [
            (false, false, false, true),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
        ] {
            let mut messages = captured_0162_values(CODEX_0162_AUDITOR_TURN);
            let position = messages
                .iter()
                .position(|message| message["method"] == "turn/started")
                .unwrap();
            let mut early = messages.remove(position);
            if foreign_thread {
                early["params"]["threadId"] = json!("foreign");
            }
            if foreign_turn {
                early["params"]["turn"]["id"] = json!("foreign");
            }
            let response = messages
                .iter()
                .position(|message| message["id"] == 3)
                .unwrap();
            messages.insert(response, early.clone());
            if duplicate {
                messages.insert(response, early);
            }
            let result = run_captured_0162_transport(&mut FakeTransport::from_values(messages));
            assert_eq!(result.is_ok(), allowed, "{result:?}");
        }
        for line in [
            r#"{"method":"turn/started","params":{"threadId":"thread-1","turn":{"id":"turn-1","id":"foreign","status":"inProgress"}}}"#,
            r#"{"method":"turn/started","params":{"threadId":"foreign","threadId":"thread-1","turn":{"id":"turn-1","status":"inProgress"}}}"#,
            r#"{"method":"turn/started","id":9,"params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"inProgress"}}}"#,
        ] {
            assert!(!valid_turn_started(line.as_bytes()));
        }
    }

    #[test]
    fn codex_0162_server_request_resolution_requires_serviced_unique_correlated_request() {
        for (pointer, value) in [
            ("/params/threadId", json!("foreign")),
            ("/params/requestId", json!(999)),
            ("/params/requestId", Value::Null),
            ("/emittedAtMs", json!("now")),
            ("/id", json!(1)),
            ("/unexpected", json!(true)),
        ] {
            let mut messages = captured_0162_values(CODEX_0162_WORKER_TURN);
            let notice = messages
                .iter_mut()
                .find(|message| message["method"] == "serverRequest/resolved")
                .unwrap();
            if pointer[1..].contains('/') {
                *notice.pointer_mut(pointer).unwrap() = value;
            } else {
                notice[&pointer[1..]] = value;
            }
            assert!(
                run_captured_0162_transport(&mut FakeTransport::from_values(messages)).is_err(),
                "{pointer}"
            );
        }
        let mut messages = captured_0162_values(CODEX_0162_WORKER_TURN);
        let position = messages
            .iter()
            .position(|message| message["method"] == "serverRequest/resolved")
            .unwrap();
        messages.insert(position, messages[position].clone());
        assert!(matches!(
            run_captured_0162_transport(&mut FakeTransport::from_values(messages)),
            Err(AppServerError::Duplicate {
                phase: "serverRequest/resolved",
                ..
            })
        ));
        for line in [
            r#"{"method":"serverRequest/resolved","params":{"threadId":"thread-1","requestId":0,"requestId":1}}"#,
            r#"{"method":"serverRequest/resolved","params":{"threadId":"foreign","threadId":"thread-1","requestId":0}}"#,
        ] {
            assert!(!valid_server_request_resolved(line.as_bytes()));
        }
    }

    #[test]
    fn codex_0162_moderation_timestamp_preserves_strict_envelope_validation() {
        let notice = captured_0162_values(CODEX_0162_WORKER_TURN)
            .into_iter()
            .find(|message| message["method"] == "turn/moderationMetadata")
            .unwrap();
        assert!(valid_turn_moderation_metadata(
            &serde_json::to_vec(&notice).unwrap()
        ));
        for (key, value) in [
            ("emittedAtMs", json!("now")),
            ("id", json!(0)),
            ("unexpected", json!(true)),
        ] {
            let mut invalid = notice.clone();
            invalid[key] = value;
            assert!(!valid_turn_moderation_metadata(
                &serde_json::to_vec(&invalid).unwrap()
            ));
        }
        let duplicate = serde_json::to_string(&notice).unwrap().replacen(
            "\"emittedAtMs\":",
            "\"emittedAtMs\":0,\"emittedAtMs\":",
            1,
        );
        assert!(!valid_turn_moderation_metadata(duplicate.as_bytes()));
    }

    fn captured_startup_information() -> Vec<Value> {
        // Genuine 0.144.4 prelude; only local paths and machine identifiers are redacted.
        serde_json::from_str(r#"[
            {"method":"configWarning","params":{"summary":"Project-local config, hooks, and exec policies are disabled in the following folders until the project is trusted, but skills still load.\n    1. <child-worktree>/.codex\n       To load project-local config, hooks, and exec policies, add <repo-root> as a trusted project in <staging-root>/codex-home/config.toml.\n","details":null}},
            {"method":"configWarning","params":{"summary":"Codex could not find bubblewrap on PATH. Install bubblewrap with your OS package manager. See the sandbox prerequisites: https://developers.openai.com/codex/concepts/sandboxing#prerequisites. Codex will use the bundled bubblewrap in the meantime.","details":null}},
            {"method":"remoteControl/status/changed","params":{"status":"disabled","serverName":"<redacted-host>","installationId":"<redacted-installation>","environmentId":null}}
        ]"#).expect("redacted startup capture")
    }

    fn messages_with_startup_information(prelude: Vec<Value>) -> Vec<Value> {
        let mut messages = command_observation_messages();
        messages.splice(1..1, prelude);
        messages
    }

    #[test]
    fn captured_0162_startup_timestamp_and_resolved_settings_preserve_strict_correlation() {
        let capture: Vec<Value> = serde_json::from_str(include_str!(
            "../tests/fixtures/codex-0.162.0/app-server-start.json"
        ))
        .unwrap();
        let notice = capture
            .iter()
            .find(|e| e["method"] == "remoteControl/status/changed")
            .unwrap();
        assert!(notice["emittedAtMs"].is_i64());
        assert!(valid_startup_information(
            &serde_json::to_vec(notice).unwrap()
        ));
        let start = capture.iter().find(|e| e["id"] == 2).unwrap();
        assert!(valid_thread_start_settings_response(
            &serde_json::to_vec(start).unwrap()
        ));
        assert_eq!(start["result"]["model"], "gpt-6.1-sol");
        assert_eq!(start["result"]["reasoningEffort"], "xhigh");
        assert_eq!(
            start["result"]["activePermissionProfile"]["id"],
            CODEX_0162_PERMISSION_PROFILE
        );
        let mut messages = command_observation_messages();
        messages[0] = capture[0].clone();
        messages[1] = start.clone();
        messages.insert(1, notice.clone());
        let mut transport = FakeTransport::from_values(messages);
        let outcome = run_captured_0162_transport(&mut transport).unwrap();
        assert_mars_start_requests(&transport);
        assert_eq!(outcome.resolved_model, "gpt-6.1-sol");
        assert_eq!(outcome.resolved_effort.as_deref(), Some("xhigh"));
        for field in ["emittedAtMs", "unexpected"] {
            let mut invalid = notice.clone();
            invalid[field] = json!("invalid");
            assert!(!valid_startup_information(
                &serde_json::to_vec(&invalid).unwrap()
            ));
        }
        let duplicate = serde_json::to_string(notice).unwrap().replacen(
            "\"emittedAtMs\":",
            "\"emittedAtMs\":0,\"emittedAtMs\":",
            1,
        );
        assert!(!valid_startup_information(duplicate.as_bytes()));
    }

    #[test]
    fn observed_auditor_start_settings_refuse_downgrade_before_turn_start() {
        for (observed, model, allowed) in [
            (Some("xhigh"), "gpt-5.6-sol", true),
            (Some("high"), "gpt-5.6-sol", false),
            (None, "gpt-5.6-sol", true),
            (Some("invented"), "gpt-5.6-sol", false),
            (Some("xhigh"), "other-model", false),
        ] {
            let mut messages = command_observation_messages();
            let start = messages
                .iter_mut()
                .find(|message| message["result"]["thread"].is_object())
                .unwrap();
            start["result"]["reasoningEffort"] = json!(observed);
            start["result"]["model"] = json!(model);
            let mut transport = FakeTransport::from_values(messages);
            let mut turn = test_turn();
            turn.model = Some("gpt-5.6-sol".to_string());
            turn.minimum_effort = Some("xhigh".to_string());
            let mut partial = None;
            let result = run_app_server_turn_observed(
                &mut transport,
                &turn,
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval expected"),
                || false,
                &mut partial,
                &mut |_| panic!("no budget exhaustion"),
            );
            assert_eq!(result.is_ok(), allowed, "{observed:?}/{model}: {result:?}");
            assert_eq!(
                transport
                    .sent
                    .iter()
                    .any(|message| message["method"] == "turn/start"),
                allowed
            );
            if !allowed {
                let held = partial.expect("retain actual startup identity despite refusal");
                assert_eq!(held.resolved_effort.as_deref(), observed);
                assert_eq!(held.resolved_model, model);
                assert!(held.token_usage.is_none(), "no invented provider tokens");
                assert!(held.turn_id.is_empty());
            }
        }
    }

    #[test]
    fn captured_startup_prelude_preserves_correlated_command_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages())
            .expect("baseline turn");
        let mut transport = FakeTransport::from_values(messages_with_startup_information(
            captured_startup_information(),
        ));
        let mut turn = test_turn();
        turn.output_schema =
            Some(json!({"type": "object", "properties": {"status": {"type": "string"}}}));
        let outcome = run_app_server_turn(
            &mut transport,
            &turn,
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("informational prelude is not an approval"),
            || false,
        )
        .expect("captured informational prelude followed by synthetic correlated turn");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, baseline.messages_received + 3);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
        assert_eq!(transport.sent.len(), 4);
        assert_eq!(transport.sent[2]["method"], "thread/start");
        assert_eq!(transport.sent[2]["id"], 2);
        let expected_environment = json!({
            "environmentId": "local",
            "cwd": "/workspace",
            "runtimeWorkspaceRoots": ["/workspace"],
        });
        assert_eq!(
            transport.sent[2]["params"]["environments"],
            json!([expected_environment])
        );
        assert_eq!(transport.sent[3]["method"], "turn/start");
        assert_eq!(transport.sent[3]["id"], 3);
        assert_eq!(
            transport.sent[3]["params"]["outputSchema"],
            turn.output_schema
                .expect("bounded structured output schema")
        );
        assert_eq!(
            transport.sent[3]["params"]["environments"],
            transport.sent[2]["params"]["environments"]
        );
    }

    #[test]
    fn correlated_thread_started_between_thread_and_turn_responses_preserves_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages())
            .expect("baseline turn");
        let mut messages = command_observation_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        let outcome = run_command_observation_messages(messages).expect("interleaved lifecycle");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, baseline.messages_received + 1);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
    }

    #[test]
    fn captured_thread_active_status_after_turn_response_preserves_command_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages())
            .expect("baseline turn");
        let mut messages = command_observation_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        messages.insert(
            4,
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":[]}}}),
        );
        let outcome = run_command_observation_messages(messages).expect("audited lifecycle");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, baseline.messages_received + 2);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
    }

    #[test]
    fn correlated_status_before_response_and_later_waiting_and_idle_preserve_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages())
            .expect("baseline turn");
        let mut messages = command_observation_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        messages.insert(
            3,
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":[]}}}),
        );
        messages.insert(
            6,
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":["waitingOnApproval"]}}}),
        );
        messages.insert(
            7,
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"idle"}}}),
        );
        let outcome = run_command_observation_messages(messages).expect("correlated statuses");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, baseline.messages_received + 4);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
    }

    #[test]
    fn thread_active_status_requires_correlated_bounded_strict_notification() {
        let notice = json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":[]}}});
        for invalid in [
            json!({"method":"thread/status/changed","params":{"threadId":"other-thread","status":{"type":"active","activeFlags":[]}}}),
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"idle","activeFlags":[]}}}),
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":["approval"]}}}),
            json!({"method":"thread/status/changed","params":{"threadId":"thread-1","status":{"type":"active","activeFlags":["waitingOnApproval","waitingOnApproval"]}}}),
            json!({"method":"thread/status/changed","id":77,"params":{"threadId":"thread-1","status":{"type":"active","activeFlags":[]}}}),
        ] {
            let mut messages = command_observation_messages();
            messages.insert(
                2,
                json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
            );
            messages.insert(4, invalid);
            assert!(run_command_observation_messages(messages).is_err());
        }
        let mut messages = command_observation_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        for _ in 0..=THREAD_STATUS_MAX_MESSAGES {
            messages.insert(4, notice.clone());
        }
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Malformed {
                phase: "thread/status/changed",
                ..
            })
        ));
        assert!(!valid_thread_status_changed(
            br#"{"method":"thread/status/changed","params":{"threadId":"thread-1","threadId":"other-thread","status":{"type":"active","activeFlags":[]}}}"#
        ));
    }

    const THREAD_SYSTEM_ERROR_CAPTURE: &str =
        include_str!("../tests/fixtures/codex-0.162.0/thread-system-error.jsonl");
    const RETRY_NOTICE_CAPTURE: &str =
        include_str!("../tests/fixtures/codex-0.162.0/retry-notice.jsonl");

    fn captured_retry_transport(notices: Vec<String>, early: bool) -> FakeTransport {
        let mut lines: Vec<String> = CODEX_0162_AUDITOR_TURN
            .lines()
            .map(str::to_string)
            .collect();
        let position = lines
            .iter()
            .position(|line| {
                let message: Value = serde_json::from_str(line).unwrap();
                if early {
                    message["id"] == 3
                } else {
                    message["method"] == "item/started"
                        && message["params"]["item"]["type"] == "reasoning"
                }
            })
            .unwrap();
        lines.splice(position..position, notices);
        FakeTransport {
            incoming: lines
                .into_iter()
                .rev()
                .map(|line| ReaderEvent::Line(line.into_bytes()))
                .collect(),
            ..FakeTransport::default()
        }
    }

    #[test]
    fn captured_retry_notices_preserve_terminal_success_and_real_usage() {
        let mut baseline_transport = captured_retry_transport(Vec::new(), false);
        let baseline = run_captured_0162_transport(&mut baseline_transport).unwrap();
        assert!(baseline
            .token_usage
            .is_some_and(|usage| usage.input_tokens > 0));
        for early in [false, true] {
            for count in [1, RETRY_NOTICE_MAX_MESSAGES] {
                let notices = vec![RETRY_NOTICE_CAPTURE.trim().to_string(); count];
                let mut transport = captured_retry_transport(notices, early);
                let mut outcome = run_captured_0162_transport(&mut transport).unwrap();
                assert!(transport.incoming.is_empty());
                assert_eq!(transport.sent, baseline_transport.sent);
                assert_eq!(
                    outcome.messages_received,
                    baseline.messages_received + count
                );
                assert_eq!(
                    outcome.bytes_received,
                    baseline.bytes_received + count * RETRY_NOTICE_CAPTURE.trim().len()
                );
                outcome.messages_received = baseline.messages_received;
                outcome.bytes_received = baseline.bytes_received;
                // Every outcome field, including real cumulative usage and item
                // evidence, comes from the original successful continuation.
                assert_eq!(outcome, baseline);
            }
        }
    }

    #[test]
    fn retry_notices_do_not_hide_terminal_remote_errors() {
        let mut messages = base_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        messages.push(serde_json::from_str(RETRY_NOTICE_CAPTURE).unwrap());
        messages.extend(captured_0162_values(THREAD_SYSTEM_ERROR_CAPTURE));
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("no approval authority"),
            || false,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            AppServerError::Remote { phase: "turn", ref message }
                if message.contains("serverOverloaded") && message.contains("at capacity")
        ));
        assert!(sent_interrupt(&transport));
        assert_eq!(
            transport.incoming.len(),
            1,
            "failed completion remains unread"
        );
    }

    #[test]
    fn retry_notice_cap_spans_turn_start_and_active_turn() {
        for early in [false, true] {
            let notices =
                vec![RETRY_NOTICE_CAPTURE.trim().to_string(); RETRY_NOTICE_MAX_MESSAGES + 1];
            let mut transport = captured_retry_transport(notices, early);
            assert!(matches!(
                run_captured_0162_transport(&mut transport),
                Err(AppServerError::Malformed { message, .. })
                    if message.contains("per-turn bound")
            ));
        }
        let notices = vec![RETRY_NOTICE_CAPTURE.trim().to_string(); RETRY_NOTICE_MAX_MESSAGES];
        let mut transport = captured_retry_transport(notices, true);
        let position = transport
            .incoming
            .iter()
            .position(|event| match event {
                ReaderEvent::Line(line) => {
                    line == CODEX_0162_AUDITOR_TURN.lines().last().unwrap().as_bytes()
                }
                _ => false,
            })
            .unwrap();
        transport.incoming.insert(
            position + 1,
            ReaderEvent::Line(RETRY_NOTICE_CAPTURE.trim().as_bytes().to_vec()),
        );
        assert!(matches!(
            run_captured_0162_transport(&mut transport),
            Err(AppServerError::Malformed {
                phase: "retry notification",
                ..
            })
        ));
    }

    #[test]
    fn retry_notices_require_correlated_thread_and_turn() {
        for early in [false, true] {
            for field in ["threadId", "turnId"] {
                let mut notice: Value = serde_json::from_str(RETRY_NOTICE_CAPTURE).unwrap();
                notice["params"][field] = json!("foreign");
                let mut transport = captured_retry_transport(vec![notice.to_string()], early);
                assert!(matches!(
                    run_captured_0162_transport(&mut transport),
                    Err(AppServerError::Unexpected { .. })
                ));
            }
        }
    }

    #[test]
    fn retry_notices_require_boolean_retry_and_strict_original_schema() {
        let notice = RETRY_NOTICE_CAPTURE.trim();
        let mut invalid = Vec::new();
        for value in [
            json!(false),
            json!(null),
            json!("true"),
            json!(1),
            json!({}),
        ] {
            let mut malformed: Value = serde_json::from_str(notice).unwrap();
            malformed["params"]["willRetry"] = value;
            invalid.push(malformed.to_string());
        }
        invalid.push(notice.replace("\"willRetry\":true,", ""));
        invalid.push(notice.replace("\"method\":", "\"id\":8,\"method\":"));
        invalid.push(notice.replace("\"method\":", "\"extra\":true,\"method\":"));
        invalid.push(notice.replace("\"willRetry\":", "\"extra\":true,\"willRetry\":"));
        invalid.push(notice.replace("\"message\":", "\"extra\":true,\"message\":"));
        invalid.push(notice.replace("\"httpStatusCode\":", "\"extra\":true,\"httpStatusCode\":"));
        invalid.push(notice.replace("\"misalignment\":null", "\"misalignment\":{\"extra\":true}"));
        invalid.push(notice.replace("\"message\":\"Reconnecting... 2/5\"", "\"message\":false"));
        invalid.push(notice.replace(
            "\"additionalDetails\":",
            "\"additionalDetails\":false,\"additionalDetails\":",
        ));
        invalid.push(notice.replace("\"threadId\":", "\"threadId\":\"foreign\",\"threadId\":"));
        invalid.push(notice.replace("\"turnId\":", "\"turnId\":\"foreign\",\"turnId\":"));
        invalid.push(notice.replace("\"willRetry\":", "\"willRetry\":false,\"willRetry\":"));
        invalid.push(notice.replace(
            "\"httpStatusCode\":",
            "\"httpStatusCode\":400,\"httpStatusCode\":",
        ));
        invalid.push(notice.replace("1793253072850", "\"invalid\""));
        for early in [false, true] {
            for malformed in &invalid {
                let mut transport = captured_retry_transport(vec![malformed.clone()], early);
                assert!(
                    run_captured_0162_transport(&mut transport).is_err(),
                    "accepted {malformed}"
                );
            }
        }
    }

    #[test]
    fn retry_notices_preserve_message_aggregate_and_deadline_bounds() {
        let mut padded = RETRY_NOTICE_CAPTURE.trim().as_bytes().to_vec();
        padded.resize(RETRY_NOTICE_MAX_BYTES, b' ');
        assert!(valid_retry_notice(&padded));
        padded.push(b' ');
        assert!(!valid_retry_notice(&padded));
        for early in [false, true] {
            let mut transport =
                captured_retry_transport(vec![String::from_utf8(padded.clone()).unwrap()], early);
            assert!(matches!(
                run_captured_0162_transport(&mut transport),
                Err(AppServerError::Malformed { .. })
            ));
        }
        let notice: Value = serde_json::from_str(RETRY_NOTICE_CAPTURE).unwrap();
        let line_bytes = notice.to_string().len();
        for (max_line_bytes, max_total_bytes, max_messages) in [
            (line_bytes - 1, 4096, 10),
            (line_bytes, line_bytes * 2 - 1, 10),
            (line_bytes, 4096, 1),
        ] {
            let mut state = ProtocolState::new(AppServerLimits {
                max_line_bytes,
                max_total_bytes,
                max_messages,
                ..AppServerLimits::default()
            })
            .unwrap();
            let deadline = state.deadline;
            let mut transport = FakeTransport::from_values(vec![notice.clone(), notice.clone()]);
            if max_line_bytes == line_bytes {
                state.receive(&mut transport, "turn", &|| false).unwrap();
            }
            assert!(state.receive(&mut transport, "turn", &|| false).is_err());
            assert_eq!(state.deadline, deadline);
        }
    }

    #[test]
    fn retry_notice_alone_never_completes_or_supplies_usage() {
        let mut messages = base_messages();
        messages.push(serde_json::from_str(RETRY_NOTICE_CAPTURE).unwrap());
        let mut transport = FakeTransport::from_values(messages);
        let mut partial = None;
        let error = run_app_server_turn_observed(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("no approval authority"),
            || false,
            &mut partial,
            &mut |_| panic!("no usage inferred"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            AppServerError::ProtocolLoss { phase: "turn" }
        ));
        let partial = partial.unwrap();
        assert_eq!(partial.status, TurnTerminalStatus::Failed);
        assert!(partial.token_usage.is_none());
        assert!(partial.final_message.is_none());
        assert_eq!(partial.completed_items, 0);
        assert!(partial.item_outcomes.is_empty());
        assert!(partial.auto_reviews.is_empty());
        assert!(partial.command_execution_evidence.observations.is_empty());
        assert!(sent_interrupt(&transport));
    }

    #[test]
    fn retry_notices_remain_unexpected_before_turn_start() {
        for position in [0, 1] {
            let mut messages = base_messages();
            messages.insert(
                position,
                serde_json::from_str(RETRY_NOTICE_CAPTURE).unwrap(),
            );
            assert!(matches!(
                run_command_observation_messages(messages),
                Err(AppServerError::Unexpected {
                    phase: "initialize" | "thread/start",
                    ..
                })
            ));
        }
    }

    #[test]
    fn captured_thread_system_error_surfaces_capacity_failure_without_success_or_usage() {
        let mut messages = base_messages();
        messages.insert(
            2,
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
        );
        let mut transport = FakeTransport::from_values(messages);
        // Replay the observed suffix as original bytes, after a synthetic correlated startup.
        transport.incoming.splice(
            0..0,
            THREAD_SYSTEM_ERROR_CAPTURE
                .lines()
                .rev()
                .map(|line| ReaderEvent::Line(line.as_bytes().to_vec())),
        );
        let mut partial = None;
        let error = run_app_server_turn_observed(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("no approval authority"),
            || false,
            &mut partial,
            &mut |_| panic!("no budget exhaustion"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            AppServerError::Remote { phase: "turn", ref message }
                if message.contains("serverOverloaded") && message.contains("at capacity")
        ));
        let partial = partial.expect("correlated failed-turn evidence");
        assert_eq!(partial.thread_id, "thread-1");
        assert_eq!(partial.turn_id, "turn-1");
        assert_eq!(partial.resolved_model, "gpt-5.6-sol");
        assert_eq!(partial.resolved_effort.as_deref(), Some("xhigh"));
        assert_eq!(partial.status, TurnTerminalStatus::Failed);
        assert!(partial.final_message.is_none());
        assert!(partial.token_usage.is_none());
        assert!(partial.command_execution_evidence.observations.is_empty());
        assert_eq!(
            partial.command_execution_evidence.turn_status,
            TurnTerminalStatus::Failed
        );
    }

    #[test]
    fn thread_system_error_requires_strict_schema_and_existing_byte_bound() {
        let line = THREAD_SYSTEM_ERROR_CAPTURE.lines().next().unwrap();
        assert!(valid_thread_status_changed(line.as_bytes()));
        let notice: Value = serde_json::from_str(line).unwrap();
        for (pointer, value) in [
            (
                "/params/status",
                json!({"type":"systemError","activeFlags":[]}),
            ),
            ("/params/status", json!({"type":"systemError","extra":true})),
            ("/params/status", json!({"type":"unknown"})),
            ("/params/threadId", json!("")),
            ("/emittedAtMs", json!("invalid")),
        ] {
            let mut invalid = notice.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            assert!(
                !valid_thread_status_changed(invalid.to_string().as_bytes()),
                "accepted invalid status: {invalid}"
            );
        }
        for invalid in [
            line.replacen("\"method\":", "\"id\":77,\"method\":", 1),
            line.replace("\"threadId\":", "\"extra\":true,\"threadId\":"),
            line.replace(
                "\"threadId\":",
                "\"threadId\":\"other-thread\",\"threadId\":",
            ),
            line.replace("\"type\":", "\"type\":\"idle\",\"type\":"),
        ] {
            assert!(!valid_thread_status_changed(invalid.as_bytes()));
        }
        let mut padded = line.as_bytes().to_vec();
        padded.resize(STARTUP_INFORMATION_MAX_BYTES, b' ');
        assert!(valid_thread_status_changed(&padded));
        padded.push(b' ');
        assert!(!valid_thread_status_changed(&padded));
    }

    #[test]
    fn thread_system_error_preserves_lifecycle_correlation_and_count_bound() {
        let notice: Value =
            serde_json::from_str(THREAD_SYSTEM_ERROR_CAPTURE.lines().next().unwrap()).unwrap();
        for (thread_started, position, thread_id, count, allowed) in [
            (true, 5, "thread-1", THREAD_STATUS_MAX_MESSAGES, true),
            (true, 5, "thread-1", THREAD_STATUS_MAX_MESSAGES + 1, false),
            (true, 5, "other-thread", 1, false),
            (false, 4, "thread-1", 1, false),
            (true, 3, "thread-1", 1, false),
            (true, 4, "thread-1", 1, false),
        ] {
            let mut messages = base_messages();
            if thread_started {
                messages.insert(
                    2,
                    json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}}),
                );
            }
            let mut status = notice.clone();
            status["params"]["threadId"] = json!(thread_id);
            messages.splice(position..position, std::iter::repeat_n(status, count));
            messages.push(
                serde_json::from_str(THREAD_SYSTEM_ERROR_CAPTURE.lines().last().unwrap()).unwrap(),
            );
            let result = run_command_observation_messages(messages);
            assert_eq!(result.is_ok(), allowed);
            if let Ok(outcome) = result {
                assert_eq!(outcome.status, TurnTerminalStatus::Failed);
                assert!(outcome.final_message.is_none());
                assert!(outcome.token_usage.is_none());
                assert!(outcome.command_execution_evidence.observations.is_empty());
            }
        }
    }

    fn captured_rate_limit_notice() -> Value {
        // The 0.144.4 real-provider notification shape, with account values replaced.
        json!({"method":"account/rateLimits/updated","params":{"rateLimits":{
            "limitId":"codex", "limitName":null,
            "primary":{"usedPercent":1,"windowDurationMins":300,"resetsAt":1},
            "secondary":null,
            "credits":{"hasCredits":true,"unlimited":false,"balance":null},
            "individualLimit":null,"planType":"pro","rateLimitReachedType":null
        }}})
    }

    #[test]
    fn native_weekly_exhaustion_requires_current_account_wide_weekly_evidence() {
        let mut notice = captured_rate_limit_notice();
        let now = 1_000;
        notice["params"]["rateLimits"]["primary"]["usedPercent"] = json!(100);
        assert!(weekly_allowance_exhaustion(&notice, now).is_none());
        notice["params"]["rateLimits"]["secondary"] =
            json!({"usedPercent":100,"windowDurationMins":10080,"resetsAt":null});
        let observed = weekly_allowance_exhaustion(&notice, now).unwrap();
        assert_eq!(observed.observed_at_secs, now);
        assert_eq!(observed.reset_at_secs, None);
        notice["params"]["rateLimits"]["secondary"]["resetsAt"] = json!(1_600);
        assert_eq!(
            weekly_allowance_exhaustion(&notice, now)
                .unwrap()
                .reset_at_secs,
            Some(1_600)
        );
        let mut other_bucket = notice.clone();
        other_bucket["params"]["rateLimits"]["limitId"] = json!("model-specific");
        assert!(weekly_allowance_exhaustion(&other_bucket, now).is_none());
        notice["emittedAtMs"] = json!(699_000);
        assert!(weekly_allowance_exhaustion(&notice, now).is_none());
        notice["emittedAtMs"] = json!(1_001_000);
        assert!(weekly_allowance_exhaustion(&notice, now).is_none());
    }

    fn captured_moderation_notice() -> Value {
        // R27 real 0.144.4 worker capture, with IDs replaced and category flags
        // reduced. This is provider telemetry, never command or report evidence.
        json!({"method":"turn/moderationMetadata","params":{
            "threadId":"thread-1","turnId":"turn-1","metadata":{
                "prompt":{"omnimod":{"protection_type":"omnimod","outputs":[{
                    "results":[{"category_flags":{"A1":false}}],"is_blocked":false
                }]}},"generation":{},"tool_call":{},"tool_response":{}
            }
        }})
    }

    #[test]
    fn captured_moderation_metadata_preserves_worker_report_and_command_evidence() {
        let mut messages = command_observation_messages();
        let terminal = messages.pop().unwrap();
        // The real runs were cancelled at the metadata notice, before a final
        // report. Supply a terminal continuation to prove it can still arrive.
        let mut pending = json!({
            "accepted":false,"assigned_paths":["README.md"],"assignment_kind":"ordinary",
            "bloated_file_flags":[],"claim_token":1,"commands_run":[],
            "decomposition_completion":null,"environment_failures":[],"field_guide_entries":[],
            "files_changed":[],"findings":[],"id":"assignment-001",
            "next_safe_action":"Establish the required journal baseline, append the requested README line, observe and validate the bounded change, then return the WorkerReport.",
            "no_further_delegation":true,"rejected":false,"remaining_risk":"","role":"worker",
            "semantic_intent_token":null,"semantic_modules":[],"semantic_symbols":[],
            "status":"pending","target_path":null,"validation_results":[]
        });
        // Preserve the captured commentary WorkerReport shape as well as the
        // notice that followed it. The successful final below is synthetic.
        messages.splice(4..4, [
            json!({"method":"item/started","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":"pending-worker-report","type":"agentMessage"}
            }}),
            json!({"method":"item/completed","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":"pending-worker-report","type":"agentMessage","text":pending.to_string(),"phase":"commentary"}
            }}),
        ]);
        pending["status"] = json!("succeeded");
        pending["accepted"] = json!(true);
        let report = pending.to_string();
        serde_json::from_str::<crate::supervise::WorkerReport>(&report).unwrap();
        messages.extend([
            json!({"method":"item/started","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":"worker-report","type":"agentMessage"}
            }}),
            json!({"method":"item/completed","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":"worker-report","type":"agentMessage","text":report,"phase":"final_answer"}
            }}),
            terminal,
        ]);
        let baseline = run_command_observation_messages(messages.clone()).unwrap();
        messages.insert(6, captured_moderation_notice());
        let outcome = run_command_observation_messages(messages).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.final_message.as_deref(), Some(report.as_str()));
        assert_eq!(outcome.messages_received, baseline.messages_received + 1);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
        assert_eq!(outcome.token_usage, baseline.token_usage);
    }

    #[test]
    fn captured_moderation_metadata_rejects_foreign_or_malformed_notices() {
        for (field, value) in [
            ("threadId", json!("foreign-thread")),
            ("turnId", json!("foreign-turn")),
            ("threadId", Value::Null),
            ("turnId", Value::Null),
            ("metadata", Value::Null),
            ("metadata", json!([])),
        ] {
            let mut notice = captured_moderation_notice();
            notice["params"][field] = value;
            let mut messages = command_observation_messages();
            messages.insert(4, notice);
            assert!(
                run_command_observation_messages(messages).is_err(),
                "{field}"
            );
        }
        let mut request = captured_moderation_notice();
        request["id"] = json!(77);
        let mut messages = command_observation_messages();
        messages.insert(4, request);
        assert!(run_command_observation_messages(messages).is_err());
        let mut messages = command_observation_messages();
        messages.insert(3, captured_moderation_notice());
        assert!(run_command_observation_messages(messages).is_err());
    }

    #[test]
    fn moderation_metadata_rejects_invalid_envelopes_and_excessive_notices() {
        for turn_id in [None, Some(json!(7)), Some(Value::Null)] {
            let mut notice = captured_moderation_notice();
            let params = notice["params"].as_object_mut().unwrap();
            params.remove("turnId");
            if let Some(value) = turn_id {
                params.insert("turnId".into(), value);
            }
            // A matching nested ID must never substitute for the required turnId.
            params.insert("turn".into(), json!({"id":"turn-1"}));
            let mut messages = command_observation_messages();
            messages.insert(4, notice.clone());
            assert!(run_command_observation_messages(messages).is_err());
            notice["params"].as_object_mut().unwrap().remove("turn");
            let mut messages = command_observation_messages();
            messages.insert(4, notice);
            assert!(run_command_observation_messages(messages).is_err());
        }
        let mut notice = captured_moderation_notice();
        notice["params"]["grantRoot"] = json!("/");
        let mut messages = command_observation_messages();
        messages.insert(4, notice);
        assert!(run_command_observation_messages(messages).is_err());

        let duplicate = br#"{"method":"turn/moderationMetadata","params":{"threadId":"foreign","threadId":"thread-1","turnId":"turn-1","metadata":{}}}"#;
        assert!(!valid_turn_moderation_metadata(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        transport
            .incoming
            .insert(1, ReaderEvent::Line(duplicate.to_vec()));
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));

        let mut notice = captured_moderation_notice();
        notice["params"]["metadata"]["futureProviderField"] = json!({"unknown": [1, true]});
        let mut messages = command_observation_messages();
        for _ in 0..MODERATION_METADATA_MAX_MESSAGES {
            messages.insert(4, notice.clone());
        }
        assert_eq!(
            run_command_observation_messages(messages.clone())
                .unwrap()
                .status,
            TurnTerminalStatus::Completed
        );
        messages.insert(4, notice);
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Malformed {
                phase: "turn/moderationMetadata",
                message,
            }) if message == "moderation metadata notifications exceeded their bound"
        ));
    }

    #[test]
    fn long_turn_completes_with_interleaved_moderation_and_rate_limit_notices() {
        let mut messages = command_observation_messages();
        for position in [6, 4] {
            messages.splice(
                position..position,
                (0..50).flat_map(|_| [captured_moderation_notice(), captured_rate_limit_notice()]),
            );
        }
        let expected_messages = messages.len();
        let outcome = run_command_observation_messages(messages).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, expected_messages);
    }

    #[test]
    fn captured_rate_limit_telemetry_does_not_change_command_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages())
            .expect("baseline turn");
        let mut messages = command_observation_messages();
        messages.insert(4, captured_rate_limit_notice());
        let outcome = run_command_observation_messages(messages).expect("account telemetry");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.messages_received, baseline.messages_received + 1);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
    }

    #[test]
    fn observed_turn_retains_weekly_allowance_exhaustion_without_inventing_a_reset() {
        let mut messages = command_observation_messages();
        let mut notice = captured_rate_limit_notice();
        notice["params"]["rateLimits"]["secondary"] =
            json!({"usedPercent":100,"windowDurationMins":10080,"resetsAt":null});
        messages.insert(4, notice);
        let outcome = run_command_observation_messages(messages).expect("account telemetry");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(
            outcome.weekly_allowance_exhaustion.unwrap().reset_at_secs,
            None
        );
    }

    #[test]
    fn rate_limit_telemetry_rejects_malformed_and_excessive_notices() {
        let notice = captured_rate_limit_notice();
        for invalid in [
            json!({"method":"account/rateLimits/updated","id":77,"params":{"rateLimits":{}}}),
            json!({"method":"account/rateLimits/updated","params":{"rateLimits":null}}),
            json!({"method":"account/rateLimits/updated","params":{"rateLimits":{"primary":{"usedPercent":"1"}}}}),
            json!({"method":"account/rateLimits/updated","params":{"rateLimits":{},"grantRoot":"/"}}),
        ] {
            let mut messages = command_observation_messages();
            messages.insert(4, invalid);
            assert!(run_command_observation_messages(messages).is_err());
        }
        let mut messages = command_observation_messages();
        for _ in 0..ACCOUNT_RATE_LIMIT_MAX_MESSAGES {
            messages.insert(4, notice.clone());
        }
        assert_eq!(
            run_command_observation_messages(messages.clone())
                .unwrap()
                .status,
            TurnTerminalStatus::Completed
        );
        messages.insert(4, notice);
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Malformed {
                phase: "account/rateLimits/updated",
                message,
            }) if message == "account rate-limit notifications exceeded their bound"
        ));
        assert!(!valid_account_rate_limits_updated(
            br#"{"method":"account/rateLimits/updated","params":{"rateLimits":{"limitId":"codex","limitId":"other"}}}"#
        ));
    }

    #[test]
    fn interleaved_thread_started_rejects_wrong_duplicate_and_malformed_identity() {
        let notice = json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}}});
        for invalid in [
            json!({"method":"thread/started","params":{"thread":{"id":"other-thread"}}}),
            json!({"method":"thread/started","params":{"thread":{"id":null}}}),
            json!({"method":"thread/started","id":77,"params":{"thread":{"id":"thread-1"}}}),
            json!({"method":"thread/started","params":{"thread":{"id":"thread-1"}},"result":{}}),
        ] {
            let mut messages = command_observation_messages();
            messages.insert(2, invalid);
            assert!(matches!(
                run_command_observation_messages(messages),
                Err(AppServerError::Malformed {
                    phase: "turn/start",
                    ..
                }) | Err(AppServerError::Unexpected {
                    phase: "turn/start",
                    ..
                })
            ));
        }
        let mut messages = command_observation_messages();
        messages.insert(2, notice.clone());
        messages.insert(3, notice.clone());
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Duplicate {
                phase: "turn/start",
                ..
            })
        ));
        let mut messages = command_observation_messages();
        messages.insert(2, notice.clone());
        messages.insert(4, notice);
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Duplicate {
                phase: "thread/started",
                ..
            })
        ));

        let mut transport = FakeTransport::from_values(command_observation_messages());
        let turn_start_index = transport.incoming.len() - 2;
        transport.incoming.insert(
            turn_start_index,
            ReaderEvent::Line(
                br#"{"method":"thread/started","params":{"thread":{"id":"thread-1","id":"other-thread"}}}"#
                    .to_vec(),
            ),
        );
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval request expected"),
                || false,
            ),
            Err(AppServerError::Malformed {
                phase: "turn/start",
                ..
            })
        ));
    }

    #[test]
    fn startup_prelude_rejects_requests_unknown_methods_and_malformed_envelopes() {
        let notices = captured_startup_information();
        let mut invalid = vec![
            json!({"method":"unknown/startup", "params":{}}),
            json!({"method":"item/commandExecution/requestApproval", "id":77, "params":{}}),
            json!({"method":"item/fileChange/requestApproval", "id":77, "params":{}}),
            json!({"method":"item/permissions/requestApproval", "id":77, "params":{}}),
            json!({"method":"thread/started", "params":{"thread":{"id":"thread-1"}}}),
            json!({"method":"item/started", "params":{"item":{"type":"commandExecution"}}}),
        ];
        for notice in &notices {
            for (key, value) in [
                ("id", json!(2)),
                ("id", json!(77)),
                ("id", json!("opaque")),
                ("id", Value::Null),
                ("result", json!({})),
                ("error", json!({})),
                ("unexpected", json!(true)),
                ("params", Value::Null),
            ] {
                let mut mixed = notice.clone();
                mixed[key] = value;
                invalid.push(mixed);
            }
            let mut unknown_param = notice.clone();
            unknown_param["params"]["additionalPermissions"] = json!({"network":true});
            invalid.push(unknown_param);
            for key in notice["params"].as_object().unwrap().keys() {
                let mut missing = notice.clone();
                missing["params"].as_object_mut().unwrap().remove(key);
                invalid.push(missing);
            }
        }
        for (index, field, value) in [
            (0, "summary", json!("")),
            (0, "summary", json!(false)),
            (0, "details", json!({"approval":true})),
            (2, "status", json!("connected")),
            (2, "serverName", json!("")),
            (2, "installationId", json!(0)),
            (2, "environmentId", json!("remote-environment")),
        ] {
            let mut malformed = notices[index].clone();
            malformed["params"][field] = value;
            invalid.push(malformed);
        }
        for notice in invalid {
            let mut transport =
                FakeTransport::from_values(messages_with_startup_information(vec![notice.clone()]));
            let error = run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("startup requests must not reach approval"),
                || false,
            )
            .expect_err("invalid startup message");
            assert!(
                matches!(
                    error,
                    AppServerError::Malformed { .. } | AppServerError::Unexpected { .. }
                ),
                "{notice}: {error}"
            );
            assert_eq!(
                transport.sent.len(),
                3,
                "no turn or server-request reply: {notice}"
            );
        }
    }

    #[test]
    fn startup_prelude_rejects_duplicate_original_json_fields() {
        for notice in captured_startup_information() {
            let fields = ["method", "params"].into_iter().chain(
                notice["params"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str),
            );
            for key in fields {
                let raw = notice.to_string().replacen(
                    &format!("\"{key}\":"),
                    &format!("\"{key}\":null,\"{key}\":"),
                    1,
                );
                let mut transport =
                    FakeTransport::from_values(messages_with_startup_information(vec![
                        notice.clone()
                    ]));
                let index = transport.incoming.len() - 2;
                transport.incoming[index] = ReaderEvent::Line(raw.into_bytes());
                assert!(
                    matches!(
                        run_app_server_turn(
                            &mut transport,
                            &test_turn(),
                            AppServerLimits::default(),
                            &mut |_: ApprovalRequest| panic!("no startup approvals"),
                            || false,
                        ),
                        Err(AppServerError::Malformed {
                            phase: "thread/start",
                            ..
                        })
                    ),
                    "duplicate {key}"
                );
                assert_eq!(transport.sent.len(), 3);
            }
        }
    }

    #[test]
    fn startup_prelude_does_not_relax_response_correlation_or_remote_errors() {
        for (response, expected_kind) in [
            (json!({"id":1,"result":{}}), "duplicate"),
            (json!({"id":99,"result":{}}), "unexpected"),
            (json!({"id":"2","result":{}}), "unexpected"),
            (json!({"id":null,"result":{}}), "malformed"),
            (json!({"result":{}}), "malformed"),
            (json!({"id":2,"result":null}), "malformed"),
            (json!({"id":2,"error":{"code":-1},"result":{}}), "remote"),
        ] {
            let mut messages = messages_with_startup_information(captured_startup_information());
            messages[4] = response;
            let error =
                run_command_observation_messages(messages).expect_err("response still rejected");
            let kind = match error {
                AppServerError::Duplicate { .. } => "duplicate",
                AppServerError::Unexpected { .. } => "unexpected",
                AppServerError::Malformed { .. } => "malformed",
                AppServerError::Remote { .. } => "remote",
                _ => panic!("unexpected error: {error}"),
            };
            assert_eq!(kind, expected_kind);
        }
        let mut messages = messages_with_startup_information(captured_startup_information());
        messages.insert(5, messages[4].clone());
        assert!(matches!(
            run_command_observation_messages(messages),
            Err(AppServerError::Duplicate {
                phase: "turn/start",
                ..
            })
        ));
    }

    #[test]
    fn startup_prelude_is_not_admitted_during_initialize_or_turn() {
        for index in [0, 2, 4] {
            let mut messages = command_observation_messages();
            messages.splice(index..index, captured_startup_information());
            assert!(matches!(
                run_command_observation_messages(messages),
                Err(AppServerError::Unexpected { .. })
            ));
        }
    }

    #[test]
    fn startup_prelude_has_message_and_original_byte_bounds() {
        let notice = json!({"method":"configWarning","params":{"summary":"notice","details":null}});
        assert!(
            run_command_observation_messages(messages_with_startup_information(
                vec![notice.clone(); STARTUP_INFORMATION_MAX_MESSAGES]
            ))
            .is_ok()
        );
        assert!(matches!(
            run_command_observation_messages(messages_with_startup_information(vec![
                notice.clone();
                STARTUP_INFORMATION_MAX_MESSAGES
                    + 1
            ])),
            Err(AppServerError::Malformed { .. })
        ));

        let mut padded = notice.clone();
        padded["params"]["summary"] = json!("");
        let padding =
            STARTUP_INFORMATION_MAX_BYTES - padded.to_string().len() - notice.to_string().len();
        padded["params"]["summary"] = json!("x".repeat(padding));
        let messages = messages_with_startup_information(vec![padded.clone(), notice]);
        assert!(run_command_observation_messages(messages.clone()).is_ok());
        // A whitespace byte counts too; measuring reserialized Value would lose this byte.
        let mut transport = FakeTransport::from_values(messages);
        let index = transport.incoming.len() - 2;
        transport.incoming[index] = ReaderEvent::Line(format!("{padded} ").into_bytes());
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approvals"),
                || false,
            ),
            Err(AppServerError::Malformed { .. })
        ));
        padded["params"]["summary"] = json!("x".repeat(STARTUP_INFORMATION_MAX_BYTES));
        assert!(matches!(
            run_command_observation_messages(messages_with_startup_information(vec![padded])),
            Err(AppServerError::Malformed { .. })
        ));
    }

    #[test]
    fn startup_prelude_remains_subject_to_global_limits_cancellation_and_eof() {
        let messages = messages_with_startup_information(captured_startup_information());
        for limits in [
            AppServerLimits {
                max_messages: 2,
                ..AppServerLimits::default()
            },
            AppServerLimits {
                max_line_bytes: 1024,
                max_total_bytes: 1024,
                ..AppServerLimits::default()
            },
        ] {
            let mut transport = FakeTransport::from_values(messages.clone());
            assert!(matches!(
                run_app_server_turn(
                    &mut transport,
                    &test_turn(),
                    limits,
                    &mut |_: ApprovalRequest| panic!("no approvals"),
                    || false,
                ),
                Err(AppServerError::Malformed {
                    phase: "thread/start",
                    ..
                })
            ));
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let mut transport = FakeTransport::from_values(messages.clone());
        transport.reads = Some(Arc::clone(&reads));
        assert_eq!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approvals"),
                || reads.load(Ordering::SeqCst) >= 2,
            )
            .expect_err("cancelled after first notice"),
            AppServerError::Cancelled {
                phase: "thread/start"
            }
        );
        assert_eq!(transport.sent.len(), 3);
        let mut only_prelude = messages;
        only_prelude.truncate(4);
        assert!(matches!(
            run_command_observation_messages(only_prelude),
            Err(AppServerError::ProtocolLoss {
                phase: "thread/start"
            })
        ));
    }

    fn command_observation_messages() -> Vec<Value> {
        let mut messages = base_messages();
        for (method, status, exit_code) in [
            ("item/started", "inProgress", Value::Null),
            ("item/completed", "completed", json!(0)),
        ] {
            messages.push(json!({
                "method": method,
                "params": {
                    "threadId": "thread-1", "turnId": "turn-1",
                    "item": {
                        "id": "command-1", "type": "commandExecution",
                        "command": "  printf 'private-command-秘密\\n'\n",
                        "cwd": "/workspace/private cwd/秘密", "status": status,
                        "exitCode": exit_code
                    }
                }
            }));
        }
        messages.push(json!({
            "method": "turn/completed",
            "params": {"threadId": "thread-1", "turn": {"id": "turn-1", "status": "completed"}}
        }));
        messages
    }

    fn run_command_observation_messages(
        messages: Vec<Value>,
    ) -> Result<AppServerOutcome, AppServerError> {
        run_app_server_turn(
            &mut FakeTransport::from_values(messages),
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
            || false,
        )
    }

    fn token_usage_notice(input: u64, output: u64) -> Value {
        let breakdown = json!({
            "inputTokens": input,
            "outputTokens": output,
            "cachedInputTokens": 0,
            "reasoningOutputTokens": 0,
            "totalTokens": input + output
        });
        json!({
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": "thread-1", "turnId": "turn-1",
                "tokenUsage": {"last": breakdown, "total": breakdown, "modelContextWindow": null}
            }
        })
    }

    #[test]
    fn live_budget_interrupts_and_drains_latest_snapshot_without_new_calls() {
        let mut messages = command_observation_messages();
        let mut terminal = messages.pop().unwrap();
        terminal["params"]["turn"]["status"] = json!("interrupted");
        messages.extend([
            token_usage_notice(90_000, 10_000),
            token_usage_notice(210_000, 10_000),
            json!({"id": 77, "method": "item/commandExecution/requestApproval", "params": {}}),
            token_usage_notice(230_000, 12_000),
            token_usage_notice(230_000, 12_000),
            terminal,
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let mut partial = None;
        let mut usage_observations = Vec::new();
        let mut exhaustion_observations = Vec::new();
        let error = run_app_server_turn_with_worker_requests_observed(
            &mut transport,
            &test_turn(),
            AppServerLimits {
                token_grant: Some(220_000),
                ..AppServerLimits::default()
            },
            &mut |_: ApprovalRequest| panic!("must not approve after breach"),
            None,
            || false,
            AppServerObservation {
                partial: &mut partial,
                budget_observed: &mut |observed| usage_observations.push(observed),
                budget_locally_exhausted: &|| false,
                budget_exhausted: &mut |observed| exhaustion_observations.push(observed),
            },
        )
        .unwrap_err();
        assert_eq!(
            error,
            AppServerError::TokenBudgetExceeded {
                grant: 220_000,
                observed: 220_000
            }
        );
        assert_eq!(usage_observations, [100_000]);
        assert_eq!(exhaustion_observations, [220_000, 242_000]);
        let partial = partial.unwrap();
        assert_eq!(partial.token_usage.unwrap().input_tokens, 230_000);
        assert_eq!(partial.status, TurnTerminalStatus::Failed);
        assert_eq!(
            partial.budget_interruption,
            Some(BudgetInterruption {
                grant: 220_000,
                observed_floor: 242_000,
                thread_id: "thread-1".into(),
                turn_id: "turn-1".into(),
                terminal_acknowledgement: Some(TurnTerminalStatus::Interrupted),
            })
        );
        assert_eq!(
            partial.command_execution_evidence.turn_status,
            TurnTerminalStatus::Interrupted
        );
        assert!(!partial.command_execution_evidence.observations.is_empty());
        assert!(partial.final_message.is_none());
        let interrupt = transport
            .sent
            .iter()
            .position(|v| v["method"] == "turn/interrupt")
            .unwrap();
        assert_eq!(interrupt + 1, transport.sent.len());
    }

    #[test]
    fn turn_completed_requires_matching_nested_identity_during_budget_drain() {
        for nested in [Some(json!("other")), None, Some(json!(1))] {
            let mut terminal = turn_completed_message();
            terminal["params"]["turnId"] = json!("turn-1");
            match &nested {
                Some(id) => terminal["params"]["turn"]["id"] = id.clone(),
                None => {
                    terminal["params"]["turn"]
                        .as_object_mut()
                        .unwrap()
                        .remove("id");
                }
            }
            let mut messages = base_messages();
            messages.extend([
                token_usage_notice(210_000, 10_000),
                token_usage_notice(230_000, 12_000),
                terminal,
            ]);
            let mut transport = FakeTransport::from_values(messages);
            let mut partial = None;
            let error = run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits {
                    token_grant: Some(220_000),
                    ..AppServerLimits::default()
                },
                &mut |_: ApprovalRequest| panic!("no approval authority"),
                || false,
                &mut partial,
                &mut |_| {},
            )
            .unwrap_err();
            assert_eq!(
                error,
                AppServerError::TokenBudgetExceeded {
                    grant: 220_000,
                    observed: 220_000,
                }
            );
            assert!(sent_interrupt(&transport));
            let partial = partial.unwrap();
            let interruption = partial.budget_interruption.unwrap();
            assert_eq!(interruption.observed_floor, 242_000);
            assert_eq!(interruption.terminal_acknowledgement, None);
            assert_eq!(
                partial.command_execution_evidence.turn_status,
                TurnTerminalStatus::Failed
            );
            assert!(!interruption.acknowledged(
                &partial.command_execution_evidence,
                TurnTerminalStatus::Completed,
            ));
        }
    }

    #[test]
    fn turn_completed_rejects_duplicate_keys_and_cannot_acknowledge_budget_drain() {
        for params in [
            r#""turn":{"id":"other","id":"turn-1","status":"completed"}"#,
            r#""turn":{"id":"other"},"turn":{"id":"turn-1","status":"completed"}"#,
            r#""turnId":"other","turnId":"turn-1","turn":{"id":"turn-1","status":"completed"}"#,
        ] {
            let line = format!(
                r#"{{"method":"turn/completed","params":{{"threadId":"thread-1",{params}}}}}"#
            );
            let mut transport = FakeTransport::from_values(base_messages());
            transport
                .incoming
                .insert(0, ReaderEvent::Line(line.as_bytes().to_vec()));
            let error = run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval authority"),
                || false,
            )
            .unwrap_err();
            assert!(matches!(
                error,
                AppServerError::Malformed { phase: "turn", message }
                    if message.contains("duplicate JSON object key")
            ));

            let mut messages = base_messages();
            messages.extend([
                token_usage_notice(210_000, 10_000),
                token_usage_notice(230_000, 12_000),
            ]);
            let mut transport = FakeTransport::from_values(messages);
            transport
                .incoming
                .insert(0, ReaderEvent::Line(line.into_bytes()));
            let mut partial = None;
            let error = run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits {
                    token_grant: Some(220_000),
                    ..AppServerLimits::default()
                },
                &mut |_: ApprovalRequest| panic!("no approval authority"),
                || false,
                &mut partial,
                &mut |_| {},
            )
            .unwrap_err();
            assert_eq!(
                error,
                AppServerError::TokenBudgetExceeded {
                    grant: 220_000,
                    observed: 220_000,
                }
            );
            assert!(sent_interrupt(&transport));
            let partial = partial.unwrap();
            let interruption = partial.budget_interruption.unwrap();
            assert_eq!(interruption.observed_floor, 242_000);
            assert_eq!(interruption.terminal_acknowledgement, None);
            assert!(!interruption.acknowledged(
                &partial.command_execution_evidence,
                TurnTerminalStatus::Completed,
            ));
        }
    }

    #[test]
    fn json_parser_rejects_duplicate_decoded_keys_inside_arrays() {
        let error =
            parse_json_value_no_duplicate_keys(br#"{"items":[{"id":1,"\u0069d":2}]}"#).unwrap_err();
        assert!(error.contains("duplicate JSON object key"));
    }

    #[test]
    fn turn_correlation_validates_outer_id_even_when_nested_id_matches() {
        for (outer, malformed) in [
            (json!("other"), false),
            (json!(1), true),
            (Value::Null, true),
        ] {
            let params = json!({"threadId": "thread-1", "turnId": outer, "turn": {"id": "turn-1"}});
            let error = validate_turn_correlation(
                params.as_object().unwrap(),
                "thread-1",
                "turn-1",
                "test",
            )
            .unwrap_err();
            assert_eq!(matches!(error, AppServerError::Malformed { .. }), malformed);
            assert_eq!(
                matches!(error, AppServerError::Unexpected { .. }),
                !malformed
            );
        }
    }

    fn assert_queued_completion_drains_local_stop(
        grant: &crate::supervise_budget::LiveTokenGrant,
        record_observed: &mut dyn FnMut(u64),
    ) {
        assert!(grant.tokens() > 40);
        let mut messages = command_observation_messages();
        // The matching completion is already queued when the usage callback stops the grant.
        messages.insert(messages.len() - 1, token_usage_notice(30, 10));
        let mut transport = FakeTransport::from_values(messages);
        let mut partial = None;
        let error = run_app_server_turn_with_worker_requests_observed(
            &mut transport,
            &test_turn(),
            AppServerLimits {
                token_grant: Some(grant.tokens()),
                ..AppServerLimits::default()
            },
            &mut |_: ApprovalRequest| panic!("no approval"),
            None,
            || grant.stopped(),
            AppServerObservation {
                partial: &mut partial,
                budget_observed: record_observed,
                budget_locally_exhausted: &|| grant.locally_exhausted(),
                budget_exhausted: &mut |_| panic!("local stop must not re-exhaust the grant"),
            },
        )
        .unwrap_err();
        assert_eq!(
            error,
            AppServerError::TokenBudgetExceeded {
                grant: 40,
                observed: 40,
            }
        );
        assert!(grant.locally_exhausted());
        assert!(
            transport.incoming.is_empty(),
            "queued completion must be read"
        );
        assert_eq!(
            transport
                .sent
                .iter()
                .filter(|message| message["method"] == "turn/interrupt")
                .count(),
            1
        );
        let partial = partial.unwrap();
        assert_eq!(partial.token_usage.unwrap().input_tokens, 30);
        let interruption = partial.budget_interruption.unwrap();
        assert_eq!(interruption.grant, 40);
        assert_eq!(interruption.observed_floor, 40);
        assert!(interruption.acknowledged(
            &partial.command_execution_evidence,
            TurnTerminalStatus::Completed,
        ));
    }

    #[test]
    fn locally_exhausted_below_grant_drains_queued_completion_before_cancellation() {
        use crate::supervise_budget::{BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits};
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(140),
            ..Default::default()
        })
        .unwrap();
        let reserve = |tokens| {
            ledger
                .reserve(BudgetReservationRequest {
                    role: crate::supervise::AgentRole::Worker,
                    tokens,
                    cost_usd: None,
                })
                .unwrap()
                .reservation()
                .unwrap()
                .id
        };
        let first = reserve(20);
        let sibling = reserve(40);
        let grant = ledger.live_token_grant(first).unwrap().unwrap();
        let sibling_stop = ledger.live_cost_stop_handle(sibling).unwrap();
        assert_eq!(grant.tokens(), 60);
        assert_queued_completion_drains_local_stop(&grant, &mut |observed| {
            grant.record_observed(observed);
            // Portable seam for a journal-capacity stop raised by the observation callback.
            grant.exhaust_with_observed(observed);
        });
        assert!(
            !sibling_stop.stopped(),
            "local stop must not force-stop the sibling"
        );
        assert!(!ledger.dispatch_stopped());
    }

    #[test]
    fn drain_after_below_grant_stop_routes_grant_crossing_to_exhaustion() {
        let mut messages = base_messages();
        messages.extend([
            token_usage_notice(40, 0),
            token_usage_notice(59, 0),
            token_usage_notice(61, 0),
            token_usage_notice(62, 0),
            token_usage_notice(62, 0),
            turn_completed_message(),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let mut partial = None;
        let stopped = std::cell::Cell::new(false);
        let mut ordinary = Vec::new();
        let mut exhausted = Vec::new();
        let error = run_app_server_turn_with_worker_requests_observed(
            &mut transport,
            &test_turn(),
            AppServerLimits {
                token_grant: Some(60),
                ..AppServerLimits::default()
            },
            &mut |_: ApprovalRequest| panic!("no approval"),
            None,
            || stopped.get(),
            AppServerObservation {
                partial: &mut partial,
                budget_observed: &mut |observed| {
                    ordinary.push(observed);
                    if observed == 40 {
                        stopped.set(true);
                    }
                },
                budget_locally_exhausted: &|| stopped.get(),
                budget_exhausted: &mut |observed| exhausted.push(observed),
            },
        )
        .unwrap_err();

        assert_eq!(
            error,
            AppServerError::TokenBudgetExceeded {
                grant: 40,
                observed: 40,
            }
        );
        assert_eq!(ordinary, [40, 59]);
        // The ledger throttles increasing drain ticks. A duplicate is dropped here.
        assert_eq!(exhausted, [61, 62]);
        assert_eq!(
            partial.unwrap().budget_interruption.unwrap().observed_floor,
            62
        );
        assert_eq!(
            transport
                .sent
                .iter()
                .filter(|message| message["method"] == "turn/interrupt")
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_journal_capacity_below_grant_drains_queued_completion_and_settles() {
        use crate::{
            budget_ledger::{self, RollingBudgetQuota, WorkspaceBudgetLedger},
            supervise_budget::{
                BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits, UsageMeasurement,
            },
        };
        let temp = tempfile::TempDir::new().unwrap();
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo).unwrap();
        let quota = RollingBudgetQuota {
            max_tokens: Some(120),
            max_cost_usd: None,
            window_seconds: budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS,
        };
        let now = budget_ledger::unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard = budget_ledger::bind_rolling_budget(&repo, quota, "queued-local-stop").unwrap();
        {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                soft_tokens: Some(130),
                hard_tokens: Some(140),
                ..Default::default()
            })
            .unwrap();
            let reserve = |tokens| {
                ledger
                    .reserve(BudgetReservationRequest {
                        role: crate::supervise::AgentRole::Worker,
                        tokens,
                        cost_usd: None,
                    })
                    .unwrap()
                    .reservation()
                    .unwrap()
                    .id
            };
            let first = reserve(20);
            let sibling = reserve(40);
            let grant = ledger.live_token_grant(first).unwrap().unwrap();
            let sibling_stop = ledger.live_cost_stop_handle(sibling).unwrap();
            assert_eq!(grant.tokens(), 60);
            sibling_stop.record_observed(47);
            assert_queued_completion_drains_local_stop(&grant, &mut |observed| {
                grant.record_observed(observed);
            });
            assert!(
                !sibling_stop.stopped(),
                "journal stop must preserve the funded sibling"
            );
            assert!(!ledger.dispatch_stopped());
            for (id, tokens) in [(first, 40), (sibling, 47)] {
                ledger
                    .reconcile(
                        id,
                        UsageMeasurement::Reliable {
                            tokens,
                            cost_usd: None,
                        },
                    )
                    .unwrap();
            }
        }
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            reopened.event_count(),
            4095,
            "both terminals settled without recovery records"
        );
        assert_eq!(
            reopened
                .usage_in_window(quota.window_seconds, budget_ledger::unix_now().unwrap())
                .unwrap()
                .tokens,
            87
        );
    }

    #[test]
    fn live_budget_allows_ordinary_37k_turn_above_16k_admission_estimate() {
        use crate::supervise_budget::{
            BudgetAdmission, BudgetReservationRequest, RunBudgetLedger, RunBudgetLimits,
        };
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            ..Default::default()
        })
        .unwrap();
        let BudgetAdmission::Admitted { reservation, .. } = ledger
            .reserve(BudgetReservationRequest {
                role: crate::supervise::AgentRole::Researcher,
                tokens: 16_384,
                cost_usd: Some(1.0),
            })
            .unwrap()
        else {
            panic!("admission")
        };
        let grant = ledger.live_token_grant(reservation.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 220_000);
        let mut messages = command_observation_messages();
        messages.insert(messages.len() - 1, token_usage_notice(35_000, 2_000));
        let outcome = run_app_server_turn(
            &mut FakeTransport::from_values(messages),
            &test_turn(),
            AppServerLimits {
                token_grant: Some(grant.tokens()),
                ..AppServerLimits::default()
            },
            &mut |_: ApprovalRequest| panic!("no approval"),
            || false,
        )
        .unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
    }

    #[test]
    fn partial_usage_survives_cancellation_protocol_loss_and_invalid_notices() {
        let mut prefix = command_observation_messages();
        prefix.pop();
        prefix.push(token_usage_notice(35_000, 2_000));
        let mut foreign = token_usage_notice(40_000, 2_000);
        foreign["params"]["turnId"] = json!("foreign");
        let mut overflow = token_usage_notice(40_000, 2_000);
        overflow["params"]["tokenUsage"]["total"]["inputTokens"] = json!(u64::MAX);
        let mut invalids = vec![
            None,
            Some(foreign),
            Some(token_usage_notice(1, 1)),
            Some(overflow),
        ];
        for (field, value) in [
            ("cachedInputTokens", json!(40_001)),
            ("reasoningOutputTokens", json!(2_001)),
            ("totalTokens", json!(1)),
            ("cacheWriteInputTokens", json!("invalid")),
            ("cacheWriteInputTokens", Value::Null),
        ] {
            let mut invalid = token_usage_notice(40_000, 2_000);
            invalid["params"]["tokenUsage"]["total"][field] = value;
            invalids.push(Some(invalid));
        }
        for invalid in invalids {
            let mut messages = prefix.clone();
            messages.extend(invalid);
            let mut transport = FakeTransport::from_values(messages);
            let mut partial = None;
            assert!(run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval"),
                || false,
                &mut partial,
                &mut |_| {}
            )
            .is_err());
            let partial = partial.unwrap();
            assert_eq!(partial.token_usage.unwrap().input_tokens, 35_000);
            assert_eq!(partial.resolved_model, "gpt-5.6-sol");
            assert!(!partial.command_execution_evidence.observations.is_empty());
            assert!(sent_interrupt(&transport));
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let mut transport = FakeTransport::from_values(prefix.clone());
        transport.reads = Some(reads.clone());
        let mut partial = None;
        assert!(matches!(
            run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval"),
                || reads.load(Ordering::SeqCst) >= prefix.len(),
                &mut partial,
                &mut |_| {}
            ),
            Err(AppServerError::Cancelled { .. })
        ));
        assert_eq!(partial.unwrap().token_usage.unwrap().input_tokens, 35_000);
    }

    #[test]
    fn malformed_command_lifecycle_retains_original_authenticated_start() {
        let valid = command_observation_messages();
        let expected = observed_command_snapshot(&serde_json::to_vec(&valid[4]).unwrap()).unwrap();
        let mut nonterminal = valid[5].clone();
        nonterminal["params"]["item"]["status"] = json!("inProgress");
        let mut missing_status = valid[5].clone();
        missing_status["params"]["item"]
            .as_object_mut()
            .unwrap()
            .remove("status");
        let mut duplicate = valid[4].clone();
        duplicate["params"]["item"]["command"] = json!("tampered replacement");
        for invalid in [nonterminal, missing_status, duplicate] {
            let mut messages = valid[..5].to_vec();
            messages.push(invalid);
            let mut transport = FakeTransport::from_values(messages);
            let mut partial = None;
            assert!(run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| panic!("no approval"),
                || false,
                &mut partial,
                &mut |_| {},
            )
            .is_err());
            let partial = partial.unwrap();
            assert_eq!(partial.status, TurnTerminalStatus::Failed);
            assert!(partial.final_message.is_none());
            assert!(
                matches!(partial.command_execution_evidence.observations.as_slice(),
                [CommandExecutionObservation::Incomplete { item_id, started: Some(started), .. }]
                    if item_id == "command-1" && started == &expected)
            );
        }
    }

    #[test]
    fn partial_usage_survives_timeout_after_valid_notices() {
        struct TimeoutAfterMessages(FakeTransport);
        impl JsonLineTransport for TimeoutAfterMessages {
            fn send(&mut self, line: &[u8]) -> Result<(), String> {
                self.0.send(line)
            }
            fn receive(
                &mut self,
                wait: Duration,
                max: usize,
                out: &mut Vec<u8>,
            ) -> Result<TransportRead, String> {
                self.0.force_timeout = self.0.incoming.is_empty();
                self.0.receive(wait, max, out)
            }
        }
        let mut messages = command_observation_messages();
        messages.pop();
        messages.push(token_usage_notice(35_000, 2_000));
        let mut transport = TimeoutAfterMessages(FakeTransport::from_values(messages));
        let mut partial = None;
        assert!(matches!(
            run_app_server_turn_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits {
                    turn_timeout: Duration::from_millis(50),
                    ..AppServerLimits::default()
                },
                &mut |_: ApprovalRequest| panic!("no approval"),
                || false,
                &mut partial,
                &mut |_| {}
            ),
            Err(AppServerError::Timeout { .. })
        ));
        assert_eq!(partial.unwrap().token_usage.unwrap().input_tokens, 35_000);
    }

    #[test]
    fn app_server_usage_uses_final_correlated_cumulative_snapshot() {
        let mut messages = command_observation_messages();
        let terminal = messages.len() - 1;
        messages.insert(terminal, token_usage_notice(10, 4));
        messages.insert(terminal + 1, token_usage_notice(25, 7));
        let outcome = run_command_observation_messages(messages).expect("valid usage stream");
        assert_eq!(outcome.resolved_model, "gpt-5.6-sol");
        assert_eq!(outcome.resolved_effort.as_deref(), Some("xhigh"));
        assert_eq!(
            outcome.token_usage,
            Some(AppServerTokenUsage {
                input_tokens: 25,
                output_tokens: 7,
                cached_input_tokens: 0,
                reasoning_output_tokens: 0,
            })
        );
        assert!(
            run_command_observation_messages(command_observation_messages())
                .expect("turn without usage still completes")
                .token_usage
                .is_none()
        );
    }

    #[test]
    fn app_server_usage_rejects_wrong_turn_regression_and_duplicate_original_keys() {
        let mut wrong = command_observation_messages();
        let terminal = wrong.len() - 1;
        let mut notice = token_usage_notice(10, 4);
        notice["params"]["turnId"] = json!("other-turn");
        wrong.insert(terminal, notice);
        assert!(matches!(
            run_command_observation_messages(wrong),
            Err(AppServerError::Unexpected {
                phase: "token usage",
                ..
            })
        ));

        let mut wrong_thread = command_observation_messages();
        let terminal = wrong_thread.len() - 1;
        let mut notice = token_usage_notice(10, 4);
        notice["params"]["threadId"] = json!("other-thread");
        wrong_thread.insert(terminal, notice);
        assert!(matches!(
            run_command_observation_messages(wrong_thread),
            Err(AppServerError::Unexpected {
                phase: "token usage",
                ..
            })
        ));

        let mut malformed = command_observation_messages();
        let terminal = malformed.len() - 1;
        let mut notice = token_usage_notice(10, 4);
        notice["params"]["tokenUsage"]["total"]["inputTokens"] = json!(-1);
        malformed.insert(terminal, notice);
        assert!(matches!(
            run_command_observation_messages(malformed),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));

        let mut inconsistent = command_observation_messages();
        let terminal = inconsistent.len() - 1;
        let mut notice = token_usage_notice(10, 4);
        notice["params"]["tokenUsage"]["total"]["totalTokens"] = json!(1);
        inconsistent.insert(terminal, notice);
        assert!(matches!(
            run_command_observation_messages(inconsistent),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));

        let mut backwards = command_observation_messages();
        let terminal = backwards.len() - 1;
        backwards.insert(terminal, token_usage_notice(10, 4));
        backwards.insert(terminal + 1, token_usage_notice(9, 4));
        assert!(matches!(
            run_command_observation_messages(backwards),
            Err(AppServerError::Unexpected {
                phase: "token usage",
                ..
            })
        ));

        let duplicate = br#"{"method":"thread/tokenUsage/updated","params":{"threadId":"thread-1","turnId":"turn-1","turnId":"other-turn","tokenUsage":{"last":{"inputTokens":10,"outputTokens":4,"cachedInputTokens":0,"reasoningOutputTokens":0,"totalTokens":14},"total":{"inputTokens":10,"outputTokens":4,"cachedInputTokens":0,"reasoningOutputTokens":0,"totalTokens":14},"modelContextWindow":null}}"#;
        assert!(!valid_token_usage_notification(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        // FakeTransport consumes its reversed queue with pop(); index 0 is the
        // terminal notification, so index 1 places this before completion.
        transport
            .incoming
            .insert(1, ReaderEvent::Line(duplicate.to_vec()));
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));
    }

    #[test]
    fn app_server_rejects_duplicate_provider_start_settings_in_original_response() {
        let duplicate = br#"{"id":2,"result":{"thread":{"id":"thread-1"},"model":"gpt-5.6-sol","model":"gpt-5.6-luna","reasoningEffort":"xhigh","approvalPolicy":"on-request","approvalsReviewer":"user","activePermissionProfile":{"id":"mars_external_codex"},"cwd":"/workspace"}}"#;
        assert!(!valid_thread_start_settings_response(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        let response_index = transport.incoming.len() - 2;
        transport.incoming[response_index] = ReaderEvent::Line(duplicate.to_vec());
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed {
                phase: "thread/start",
                ..
            })
        ));
    }

    #[test]
    fn app_server_rejects_control_characters_in_provider_start_settings() {
        let valid = json!({
            "id": 2,
            "result": {
                "thread": {"id": "thread-1"},
                "model": "gpt-5.6-sol",
                "reasoningEffort": "xhigh"
            }
        });
        for pointer in [
            "/result/thread/id",
            "/result/model",
            "/result/reasoningEffort",
        ] {
            let mut malformed = valid.clone();
            *malformed.pointer_mut(pointer).expect("provider field") = json!("forged\nfield");
            assert!(!valid_thread_start_settings_response(
                &serde_json::to_vec(&malformed).expect("JSON response")
            ));
        }
    }

    #[test]
    fn app_server_preserves_one_bounded_model_reroute_notice() {
        let mut messages = command_observation_messages();
        let terminal = messages.len() - 1;
        messages.insert(
            terminal,
            json!({"method":"item/started","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"inProgress"}}}),
        );
        messages.insert(
            terminal + 1,
            json!({"method":"item/completed","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"completed","message":"model rerouted: gpt-5.6-sol -> gpt-5.6-terra (capacity)"}}}),
        );
        let outcome = run_command_observation_messages(messages).expect("correlated reroute item");
        assert_eq!(
            outcome.reroute_message.as_deref(),
            Some("model rerouted: gpt-5.6-sol -> gpt-5.6-terra (capacity)")
        );
    }

    #[test]
    fn app_server_rejects_duplicate_reroute_fields_in_original_notification() {
        let duplicate = br#"{"method":"item/completed","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"completed","message":"model rerouted: gpt-5.6-sol -> gpt-5.6-luna","message":"model rerouted: gpt-5.6-sol -> gpt-5.6-terra"}}}"#;
        assert!(!valid_reroute_item_notification(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        transport
            .incoming
            .insert(1, ReaderEvent::Line(duplicate.to_vec()));
        transport.incoming.insert(
            2,
            ReaderEvent::Line(
                json!({"method":"item/started","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"inProgress"}}})
                    .to_string()
                    .into_bytes(),
            ),
        );
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));
    }

    #[test]
    fn app_server_rejects_earlier_reroute_message_hidden_by_later_text() {
        let duplicate = br#"{"method":"item/completed","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"completed","message":"model rerouted: gpt-5.6-sol -> gpt-5.6-luna","message":"capacity changed"}}}"#;
        assert!(!valid_completed_item_notification(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        transport
            .incoming
            .insert(1, ReaderEvent::Line(duplicate.to_vec()));
        transport.incoming.insert(
            2,
            ReaderEvent::Line(
                json!({"method":"item/started","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","status":"inProgress"}}})
                    .to_string()
                    .into_bytes(),
            ),
        );
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));
    }

    #[test]
    fn app_server_accepts_ordinary_non_reroute_error_item() {
        let mut messages = command_observation_messages();
        let terminal = messages.len() - 1;
        messages.insert(
            terminal,
            json!({"method":"item/started","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"error-1","type":"error","status":"inProgress"}}}),
        );
        messages.insert(
            terminal + 1,
            json!({"method":"item/completed","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"error-1","type":"error","status":"completed","message":"sandbox denied the command"}}}),
        );
        let outcome = run_command_observation_messages(messages).expect("ordinary error item");
        assert_eq!(outcome.reroute_message, None);
        assert!(outcome.item_outcomes.iter().any(|item| {
            item.item_id == "error-1" && item.item_type == "error" && item.status == "completed"
        }));
    }

    #[test]
    fn app_server_rejects_duplicate_completed_item_type_in_original_bytes() {
        let duplicate = br#"{"method":"item/completed","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"error","type":"agentMessage","status":"completed","message":"model rerouted: gpt-5.6-sol -> gpt-5.6-terra"}}}"#;
        assert!(!valid_completed_item_notification(duplicate));
        let mut transport = FakeTransport::from_values(command_observation_messages());
        transport
            .incoming
            .insert(1, ReaderEvent::Line(duplicate.to_vec()));
        transport.incoming.insert(
            2,
            ReaderEvent::Line(
                json!({"method":"item/started","params":{"threadId":"thread-1","turnId":"turn-1","item":{"id":"reroute-1","type":"agentMessage"}}})
                    .to_string()
                    .into_bytes(),
            ),
        );
        assert!(matches!(
            run_app_server_turn(
                &mut transport,
                &test_turn(),
                AppServerLimits::default(),
                &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                || false,
            ),
            Err(AppServerError::Malformed { phase: "turn", .. })
        ));
    }

    #[test]
    fn command_observations_preserve_exact_correlated_snapshots_privately() {
        let messages = command_observation_messages();
        let outcome = run_command_observation_messages(messages.clone()).expect("valid transcript");
        let evidence = &outcome.command_execution_evidence;
        assert_eq!(evidence.thread_id, "thread-1");
        assert_eq!(evidence.turn_id, "turn-1");
        assert_eq!(evidence.turn_status, TurnTerminalStatus::Completed);
        let [CommandExecutionObservation::Complete {
            item_id,
            started,
            completed,
        }] = evidence.observations.as_slice()
        else {
            panic!("expected one complete observation: {evidence:?}");
        };
        assert_eq!(item_id, "command-1");
        assert_eq!(started.command, messages[4]["params"]["item"]["command"]);
        assert_eq!(started.cwd, messages[4]["params"]["item"]["cwd"]);
        assert_eq!(started.status, CommandExecutionStatus::InProgress);
        assert_eq!(started.exit_code, None);
        assert_eq!(completed.command, started.command);
        assert_eq!(completed.cwd, started.cwd);
        assert_eq!(completed.status, CommandExecutionStatus::Completed);
        assert_eq!(completed.exit_code, Some(0));
        let debug = format!("{evidence:?}");
        assert!(!debug.contains("private-command"));
        assert!(!debug.contains("private cwd"));
    }

    #[test]
    fn command_observations_keep_interleaved_failures_and_declines_in_completion_order() {
        let mut messages = command_observation_messages();
        let mut second_start = messages[4].clone();
        second_start["params"]["item"]["id"] = json!("command-2");
        let mut second_end = messages[5].clone();
        second_end["params"]["item"]["id"] = json!("command-2");
        second_end["params"]["item"]["status"] = json!("declined");
        second_end["params"]["item"]["exitCode"] = Value::Null;
        messages[5]["params"]["item"]["status"] = json!("failed");
        messages[5]["params"]["item"]["exitCode"] = json!(7);
        messages[6]["params"]["turn"]["status"] = json!("failed");
        messages.insert(5, second_start);
        messages.insert(6, second_end);
        let outcome =
            run_command_observation_messages(messages).expect("terminal failures are evidence");
        assert_eq!(
            outcome.command_execution_evidence.turn_status,
            TurnTerminalStatus::Failed
        );
        let observations = outcome.command_execution_evidence.observations;
        for (observation, id, status, exit_code) in [
            (
                &observations[0],
                "command-2",
                CommandExecutionStatus::Declined,
                None,
            ),
            (
                &observations[1],
                "command-1",
                CommandExecutionStatus::Failed,
                Some(7),
            ),
        ] {
            let CommandExecutionObservation::Complete {
                item_id, completed, ..
            } = observation
            else {
                panic!("expected a complete failed/declined observation");
            };
            assert_eq!(item_id, id);
            assert_eq!(completed.status, status);
            assert_eq!(completed.exit_code, exit_code);
        }
    }

    #[test]
    fn command_observations_mark_missing_invalid_and_oversized_fields_incomplete() {
        for index in [4, 5] {
            for field in ["command", "cwd", "exitCode"] {
                let mut messages = command_observation_messages();
                messages[index]["params"]["item"]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                let outcome =
                    run_command_observation_messages(messages).expect("legacy input still runs");
                assert!(
                    matches!(
                        outcome.command_execution_evidence.observations[0],
                        CommandExecutionObservation::Incomplete { .. }
                    ),
                    "missing {field} at {index}"
                );
            }
            for (field, value) in [
                ("command", json!(17)),
                ("command", json!(" ")),
                ("command", json!("x\0y")),
                ("command", json!("x".repeat(256 * 1024 + 1))),
                ("cwd", json!(null)),
                ("cwd", json!("")),
                ("cwd", json!("/a\0b")),
                ("cwd", json!("/".repeat(16 * 1024 + 1))),
                ("exitCode", json!("0")),
                ("exitCode", json!(0.5)),
                ("exitCode", json!(i64::from(i32::MAX) + 1)),
            ] {
                let mut messages = command_observation_messages();
                messages[index]["params"]["item"][field] = value;
                let outcome = run_command_observation_messages(messages)
                    .expect("invalid evidence is nonfatal");
                assert!(
                    matches!(
                        outcome.command_execution_evidence.observations[0],
                        CommandExecutionObservation::Incomplete { .. }
                    ),
                    "invalid {field} at {index}"
                );
            }
        }
        let mut messages = command_observation_messages();
        messages[4]["params"]["item"]
            .as_object_mut()
            .unwrap()
            .remove("status");
        let outcome =
            run_command_observation_messages(messages).expect("missing start status is nonfatal");
        assert!(matches!(
            outcome.command_execution_evidence.observations[0],
            CommandExecutionObservation::Incomplete {
                reason: CommandExecutionObservationIssue::MissingOrInvalidStartedFields,
                ..
            }
        ));
    }

    #[test]
    fn command_observations_reject_identity_and_exit_status_disagreement() {
        use CommandExecutionObservationIssue as Issue;
        for (index, field, value, reason) in [
            (
                5,
                "command",
                json!("printf different"),
                Issue::CommandOrCwdMismatch,
            ),
            (5, "cwd", json!("/elsewhere"), Issue::CommandOrCwdMismatch),
            (
                4,
                "status",
                json!("completed"),
                Issue::InconsistentStatusOrExitCode,
            ),
            (4, "exitCode", json!(0), Issue::InconsistentStatusOrExitCode),
            (
                5,
                "exitCode",
                json!(null),
                Issue::InconsistentStatusOrExitCode,
            ),
            (5, "exitCode", json!(1), Issue::InconsistentStatusOrExitCode),
            (
                5,
                "status",
                json!("failed"),
                Issue::InconsistentStatusOrExitCode,
            ),
            (
                5,
                "status",
                json!("declined"),
                Issue::InconsistentStatusOrExitCode,
            ),
        ] {
            let mut messages = command_observation_messages();
            messages[index]["params"]["item"][field] = value;
            let started = observed_command_snapshot(&serde_json::to_vec(&messages[4]).unwrap());
            let outcome = run_command_observation_messages(messages)
                .expect("inconsistent evidence is nonfatal");
            assert_eq!(
                outcome.command_execution_evidence.observations,
                vec![CommandExecutionObservation::Incomplete {
                    item_id: "command-1".to_string(),
                    started,
                    reason
                }]
            );
        }
    }

    #[test]
    fn command_observations_reject_duplicate_fields_in_original_json() {
        for index in [4, 5] {
            for (key, value) in [
                ("command", json!("forged")),
                ("cwd", json!("/forged")),
                ("status", json!("failed")),
                ("exitCode", json!(9)),
                ("id", json!("forged")),
                ("type", json!("agentMessage")),
                ("threadId", json!("forged")),
                ("turnId", json!("forged")),
                ("method", json!("forged")),
            ] {
                let messages = command_observation_messages();
                let mut transport = FakeTransport::from_values(messages.clone());
                let original = messages[index].to_string();
                let raw = original.replacen(
                    &format!("\"{key}\":"),
                    &format!("\"{key}\":{value},\"{key}\":"),
                    1,
                );
                assert_ne!(raw, original, "missing {key} at {index}");
                transport.incoming[messages.len() - 1 - index] =
                    ReaderEvent::Line(raw.into_bytes());
                let outcome = run_app_server_turn(
                    &mut transport,
                    &test_turn(),
                    AppServerLimits::default(),
                    &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
                    || false,
                );
                assert!(
                    matches!(
                        outcome,
                        Err(AppServerError::Malformed { phase: "turn", message })
                            if message.contains("duplicate JSON object key")
                    ),
                    "duplicate {key} at {index}"
                );
            }
        }
    }

    #[test]
    fn command_observations_require_one_matching_lifecycle() {
        for (pointer, value) in [
            ("/params/threadId", "wrong-thread"),
            ("/params/turnId", "wrong-turn"),
            ("/params/item/id", "wrong-item"),
            ("/params/item/type", "agentMessage"),
        ] {
            let mut messages = command_observation_messages();
            *messages[5].pointer_mut(pointer).unwrap() = json!(value);
            assert!(
                run_command_observation_messages(messages).is_err(),
                "{pointer}"
            );
        }
        for index in [4, 5] {
            let mut missing = command_observation_messages();
            missing.remove(index);
            assert!(run_command_observation_messages(missing).is_err());
            let mut duplicate = command_observation_messages();
            duplicate.insert(index, duplicate[index].clone());
            assert!(run_command_observation_messages(duplicate).is_err());
        }
    }

    #[test]
    fn command_observations_do_not_trust_agent_text_or_turn_summary_items() {
        let mut messages = command_observation_messages();
        let forged = messages[5]["params"]["item"].clone();
        messages[4]["params"]["item"] = json!({"id":"message-1", "type":"agentMessage"});
        messages[5]["params"]["item"] = json!({
            "id":"message-1", "type":"agentMessage", "text": forged.to_string()
        });
        messages[6]["params"]["turn"]["items"] = json!([forged]);
        let outcome = run_command_observation_messages(messages).expect("message-only turn");
        assert!(outcome.command_execution_evidence.observations.is_empty());
    }

    fn sent_interrupt(transport: &FakeTransport) -> bool {
        transport
            .sent
            .iter()
            .any(|message| message.get("method") == Some(&json!("turn/interrupt")))
    }

    fn approval_response(transport: &FakeTransport, id: u64) -> Option<&Value> {
        transport.sent.iter().find(|message| {
            message.get("id").and_then(Value::as_u64) == Some(id)
                && message.pointer("/result/decision").is_some()
        })
    }

    fn auto_review_messages(
        started_target: Option<&str>,
        completed_target: Option<&str>,
    ) -> Vec<Value> {
        let mut started = json!({
            "method": "item/autoApprovalReview/started",
            "params": {
                "threadId": "thread-1",
                "turnId": "turn-1",
                "reviewId": "review-1",
                "startedAtMs": 2,
                "action": {"type": "command", "command": "cargo test"},
                "review": {"status": "inProgress"}
            }
        });
        if let Some(target) = started_target {
            started["params"]["targetItemId"] = Value::from(target);
        }
        let mut completed = json!({
            "method": "item/autoApprovalReview/completed",
            "params": {
                "threadId": "thread-1",
                "turnId": "turn-1",
                "reviewId": "review-1",
                "startedAtMs": 2,
                "completedAtMs": 3,
                "action": {"type": "command", "command": "cargo test"},
                "decisionSource": "agent",
                "review": {
                    "status": "approved",
                    "rationale": "bounded command",
                    "riskLevel": "low",
                    "userAuthorization": "low"
                }
            }
        });
        if let Some(target) = completed_target {
            completed["params"]["targetItemId"] = Value::from(target);
        }
        vec![
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {
                        "id": "item-reviewed",
                        "type": "commandExecution",
                        "status": "inProgress"
                    }
                }
            }),
            started,
            completed,
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 4,
                    "item": {
                        "id": "item-reviewed",
                        "type": "commandExecution",
                        "status": "completed"
                    }
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]
    }

    fn run_auto_review_transcript(
        started_target: Option<&str>,
        completed_target: Option<&str>,
    ) -> AppServerOutcome {
        let mut messages = base_messages();
        messages.extend(auto_review_messages(started_target, completed_target));
        let mut transport = FakeTransport::from_values(messages);
        run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("auto-review")),
            || false,
        )
        .expect("auto review transcript")
    }

    fn auto_review_lifecycle(review_id: &str, target_item_id: &str, at_ms: u64) -> Vec<Value> {
        vec![
            json!({
                "method": "item/autoApprovalReview/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "reviewId": review_id,
                    "targetItemId": target_item_id,
                    "startedAtMs": at_ms,
                    "action": {"type": "command", "command": "cargo test"},
                    "review": {"status": "inProgress"}
                }
            }),
            json!({
                "method": "item/autoApprovalReview/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "reviewId": review_id,
                    "targetItemId": target_item_id,
                    "startedAtMs": at_ms,
                    "completedAtMs": at_ms.saturating_add(1),
                    "action": {"type": "command", "command": "cargo test"},
                    "decisionSource": "agent",
                    "review": {
                        "status": "approved",
                        "rationale": "bounded command",
                        "riskLevel": "low",
                        "userAuthorization": "low"
                    }
                }
            }),
        ]
    }

    fn run_two_approval_item_transcript(review_second_item: bool) -> AppServerOutcome {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-one", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 61,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-one",
                    "startedAtMs": 1,
                    "command": "cargo test one"
                }
            }),
        ]);
        messages.extend(auto_review_lifecycle("review-one", "item-one", 2));
        messages.extend([
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 4,
                    "item": {"id": "item-one", "type": "commandExecution", "status": "completed"}
                }
            }),
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-two", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 62,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-two",
                    "startedAtMs": 5,
                    "command": "cargo test two"
                }
            }),
        ]);
        if review_second_item {
            messages.extend(auto_review_lifecycle("review-two", "item-two", 6));
        }
        messages.extend([
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 8,
                    "item": {"id": "item-two", "type": "commandExecution", "status": "completed"}
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
            || false,
        )
        .expect("two approval item transcript")
    }

    #[test]
    fn command_execution_approval_is_correlated_and_exact() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {
                        "id": "item-1",
                        "type": "commandExecution",
                        "status": "inProgress"
                    }
                }
            }),
            json!({
                "id": "approval-1",
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-1",
                    "startedAtMs": 1,
                    "command": "cargo test",
                    "cwd": "/workspace"
                }
            }),
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 2,
                    "item": {
                        "id": "item-1",
                        "type": "commandExecution",
                        "status": "completed"
                    }
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let mut reviewer = |request: ApprovalRequest| {
            assert_eq!(request.item_id, "item-1");
            assert_eq!(request.kind, ApprovalKind::CommandExecution);
            Ok(ApprovalReview::accept())
        };

        let outcome = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut reviewer,
            || false,
        )
        .expect("command approval transcript");

        assert_eq!(outcome.completed_items, 1);
        assert!(matches!(
            outcome.command_execution_evidence.observations.as_slice(),
            [CommandExecutionObservation::Incomplete { .. }]
        ));
        assert!(outcome.duplex_fallback_required);
        let response = transport
            .sent
            .iter()
            .find(|message| message.get("id") == Some(&Value::from("approval-1")))
            .expect("approval response");
        assert_eq!(response.pointer("/result/decision"), Some(&json!("accept")));
    }

    #[test]
    fn file_change_approval_uses_only_single_request_decisions() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-2", "type": "fileChange", "status": "inProgress"}
                }
            }),
            json!({
                "id": 44,
                "method": "item/fileChange/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-2",
                    "startedAtMs": 1,
                    "reason": "update source"
                }
            }),
            json!({"id": 4, "result": {}}),
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 2,
                    "item": {"id": "item-2", "type": "fileChange", "status": "declined"}
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |request: ApprovalRequest| {
                assert_eq!(request.kind, ApprovalKind::FileChange);
                Ok(reviewer_decline_for_test("file-change"))
            },
            || false,
        )
        .expect("file approval transcript");
        assert_eq!(
            approval_response(&transport, 44).and_then(|value| value.pointer("/result/decision")),
            Some(&json!("decline"))
        );
        let steer_index = transport
            .sent
            .iter()
            .position(|message| message.get("method") == Some(&json!("turn/steer")))
            .expect("typed denial steer");
        let decline_index = transport
            .sent
            .iter()
            .position(|message| message.get("id") == Some(&json!(44)))
            .expect("decline response");
        assert!(steer_index < decline_index);
        assert_eq!(
            transport.sent[steer_index].pointer("/params/threadId"),
            Some(&json!("thread-1"))
        );
        assert_eq!(
            transport.sent[steer_index].pointer("/params/expectedTurnId"),
            Some(&json!("turn-1"))
        );
        assert!(
            transport.sent[steer_index]
                .pointer("/params/turnId")
                .is_none(),
            "TurnSteerParams must use expectedTurnId, not turnId"
        );
    }

    #[test]
    fn denied_item_cannot_terminalize_before_same_turn_feedback_ack() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "denied-item", "type": "fileChange", "status": "inProgress"}
                }
            }),
            json!({
                "id": 91,
                "method": "item/fileChange/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "denied-item",
                    "startedAtMs": 1,
                    "reason": "unsafe write"
                }
            }),
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 2,
                    "item": {"id": "denied-item", "type": "fileChange", "status": "declined"}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("item-before-ack")),
            || false,
        )
        .expect_err("terminal item before feedback ack");

        assert!(matches!(
            error,
            AppServerError::Unexpected {
                phase: "item/completed",
                ..
            }
        ));
        let steer = transport
            .sent
            .iter()
            .find(|message| message.get("method") == Some(&json!("turn/steer")))
            .expect("same-turn steer");
        assert_eq!(steer.pointer("/params/threadId"), Some(&json!("thread-1")));
        assert_eq!(
            steer.pointer("/params/expectedTurnId"),
            Some(&json!("turn-1"))
        );
    }

    #[test]
    fn turn_cannot_terminalize_with_unacknowledged_gate_feedback() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "denied-item", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 92,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "denied-item",
                    "startedAtMs": 1,
                    "command": "unsafe command"
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("turn-before-ack")),
            || false,
        )
        .expect_err("terminal turn before feedback ack");

        assert!(matches!(
            error,
            AppServerError::Unexpected {
                phase: "turn/completed",
                ..
            }
        ));
    }

    #[test]
    fn approval_callback_has_a_real_wall_clock_timeout() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-3", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 45,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-3",
                    "startedAtMs": 1,
                    "command": "sleep forever"
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let limits = AppServerLimits {
            approval_timeout: Duration::from_millis(10),
            ..AppServerLimits::default()
        };
        let started = Instant::now();
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            limits,
            &mut |_: ApprovalRequest| {
                thread::sleep(Duration::from_millis(20));
                Ok(ApprovalReview::accept())
            },
            || false,
        )
        .expect_err("approval timeout");
        assert_eq!(error, AppServerError::ApprovalTimeout);
        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            approval_response(&transport, 45).and_then(|value| value.pointer("/result/decision")),
            Some(&json!("cancel"))
        );
        assert!(transport
            .sent
            .iter()
            .any(|message| message.get("method") == Some(&json!("turn/interrupt"))));
    }

    #[test]
    fn cancellation_is_checked_after_approval_callback_returns() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-cancel", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 47,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-cancel",
                    "startedAtMs": 1,
                    "command": "sleep forever"
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let cancelled = std::cell::Cell::new(false);
        let callback_finished = std::cell::Cell::new(false);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| {
                // Cancellation begins during review, never during turn setup.
                cancelled.set(true);
                callback_finished.set(true);
                Ok(ApprovalReview::accept())
            },
            || cancelled.get(),
        )
        .expect_err("approval cancellation");
        assert_eq!(error, AppServerError::Cancelled { phase: "approval" });
        // The synchronous reviewer must finish before cancellation returns.
        assert!(callback_finished.get());
        assert_eq!(
            approval_response(&transport, 47).and_then(|value| value.pointer("/result/decision")),
            Some(&json!("cancel"))
        );
        assert!(transport
            .sent
            .iter()
            .any(|message| message.get("method") == Some(&json!("turn/interrupt"))));
    }

    #[test]
    fn malformed_response_fails_closed() {
        let mut transport = FakeTransport {
            incoming: vec![ReaderEvent::Line(b"{malformed".to_vec())],
            sent: Vec::new(),
            reads: None,
            force_timeout: false,
        };
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("malformed")),
            || false,
        )
        .expect_err("malformed response");
        assert!(matches!(error, AppServerError::Malformed { .. }));
    }

    #[test]
    fn protocol_eof_is_reported_as_loss() {
        let mut transport = FakeTransport {
            incoming: vec![ReaderEvent::Eof],
            sent: Vec::new(),
            reads: None,
            force_timeout: false,
        };
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("protocol-loss")),
            || false,
        )
        .expect_err("protocol loss");
        assert_eq!(
            error,
            AppServerError::ProtocolLoss {
                phase: "initialize"
            }
        );
    }

    #[test]
    fn permission_expansion_is_refused_by_policy() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-4", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 46,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-4",
                    "startedAtMs": 1,
                    "command": "curl https://example.invalid",
                    "additionalPermissions": {"network": {"enabled": true}},
                    "networkApprovalContext": {
                        "host": "example.invalid",
                        "protocol": "https"
                    }
                }
            }),
            json!({"id": 4, "result": {}}),
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 2,
                    "item": {"id": "item-4", "type": "commandExecution", "status": "declined"}
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let mut transport = FakeTransport::from_values(messages);
        let mut reviewer = move |_: ApprovalRequest| {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            Ok(reviewer_decline_for_test("permission-expansion"))
        };
        let outcome = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut reviewer,
            || false,
        )
        .expect("expansion refusal transcript");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(outcome.refused_ceiling_expansions, 1);
        assert_eq!(
            approval_response(&transport, 46).and_then(|value| value.pointer("/result/decision")),
            Some(&json!("decline"))
        );
    }

    #[test]
    fn protocol_timeout_is_a_bounded_failure() {
        let mut transport = FakeTransport {
            incoming: Vec::new(),
            sent: Vec::new(),
            reads: None,
            force_timeout: true,
        };
        let limits = AppServerLimits {
            turn_timeout: Duration::from_millis(5),
            ..AppServerLimits::default()
        };
        let started = Instant::now();
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            limits,
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("protocol-timeout")),
            || false,
        )
        .expect_err("protocol timeout");
        assert_eq!(
            error,
            AppServerError::Timeout {
                phase: "initialize"
            }
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn cancellation_after_turn_start_sends_interrupt() {
        let reads = Arc::new(AtomicUsize::new(0));
        let cancellation_reads = Arc::clone(&reads);
        let mut transport = FakeTransport::from_values(base_messages());
        transport.reads = Some(reads);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("turn-cancel")),
            move || cancellation_reads.load(Ordering::SeqCst) >= 3,
        )
        .expect_err("turn cancellation");
        assert_eq!(error, AppServerError::Cancelled { phase: "turn" });
        assert!(sent_interrupt(&transport));
    }

    fn long_turn_progress_notices() -> [Value; 5] {
        [
            json!({"method":"item/commandExecution/terminalInteraction","params":{
                "threadId":"thread-1","turnId":"turn-1","itemId":"command-1",
                "processId":"22256","stdin":""
            }}),
            json!({"method":"item/fileChange/patchUpdated","params":{
                "threadId":"thread-1","turnId":"turn-1","itemId":"command-1",
                "changes":[]
            }}),
            json!({"method":"item/mcpToolCall/progress","params":{
                "threadId":"thread-1","turnId":"turn-1","itemId":"command-1",
                "message":"Working"
            }}),
            json!({"method":"item/reasoning/summaryPartAdded","params":{
                "threadId":"thread-1","turnId":"turn-1","itemId":"command-1",
                "summaryIndex":0
            }}),
            json!({"method":"thread/compacted","params":{
                "threadId":"thread-1","turnId":"turn-1"
            }}),
        ]
    }

    #[test]
    fn mid_turn_long_running_progress_preserves_completion_and_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages()).unwrap();
        for notice in long_turn_progress_notices() {
            let method = notice["method"].as_str().unwrap().to_string();
            let mut messages = command_observation_messages();
            messages.insert(5, notice);
            let outcome = run_command_observation_messages(messages).expect(&method);
            assert_eq!(outcome.status, TurnTerminalStatus::Completed, "{method}");
            assert_eq!(
                outcome.completed_items, baseline.completed_items,
                "{method}"
            );
            assert_eq!(outcome.messages_received, baseline.messages_received + 1);
            assert_eq!(outcome.token_usage, baseline.token_usage);
            assert_eq!(outcome.final_message, baseline.final_message);
            assert_eq!(
                outcome.command_execution_evidence, baseline.command_execution_evidence,
                "{method}"
            );
        }
    }

    #[test]
    fn mid_turn_long_running_progress_rejects_foreign_correlation() {
        for notice in long_turn_progress_notices() {
            for field in ["threadId", "turnId"] {
                let mut notice = notice.clone();
                notice["params"][field] = json!("foreign");
                let mut messages = command_observation_messages();
                messages.insert(5, notice);
                assert!(matches!(
                    run_command_observation_messages(messages),
                    Err(AppServerError::Unexpected {
                        phase: "turn progress",
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn mid_turn_long_running_progress_rejects_inactive_items() {
        for notice in long_turn_progress_notices() {
            if notice["params"].get("itemId").is_none() {
                continue;
            }
            // Before item/started and after item/completed are both inactive.
            for position in [4, 6] {
                let mut messages = command_observation_messages();
                messages.insert(position, notice.clone());
                assert!(matches!(
                    run_command_observation_messages(messages),
                    Err(AppServerError::Unexpected { phase: "turn progress", message })
                        if message == "progress referenced an inactive item"
                ));
            }
        }
    }

    #[test]
    fn mid_turn_warning_is_bounded_and_preserves_evidence() {
        let baseline = run_command_observation_messages(command_observation_messages()).unwrap();
        for thread_id in [None, Some(Value::Null), Some(json!("thread-1"))] {
            let mut notice = json!({"method":"warning","params":{"message":"Heads up"}});
            if let Some(thread_id) = thread_id {
                notice["params"]["threadId"] = thread_id;
            }
            let mut messages = command_observation_messages();
            messages.splice(
                5..5,
                std::iter::repeat_n(notice.clone(), WARNING_MAX_MESSAGES),
            );
            let outcome = run_command_observation_messages(messages.clone()).unwrap();
            assert_eq!(outcome.status, TurnTerminalStatus::Completed);
            assert_eq!(outcome.token_usage, baseline.token_usage);
            assert_eq!(outcome.final_message, baseline.final_message);
            assert_eq!(
                outcome.command_execution_evidence,
                baseline.command_execution_evidence
            );
            messages.insert(5, notice);
            assert!(matches!(
                run_command_observation_messages(messages),
                Err(AppServerError::Malformed {
                    phase: "warning",
                    ..
                })
            ));
        }
    }

    #[test]
    fn mid_turn_warning_rejects_foreign_thread_and_malformed_notices() {
        for notice in [
            json!({"method":"warning","params":{"message":"Heads up","threadId":"other-thread"}}),
            json!({"method":"warning","params":{"message":"Heads up","threadId":7}}),
            json!({"method":"warning","params":{}}),
            json!({"method":"warning","params":{"message":null}}),
            json!({"id":77,"method":"warning","params":{"message":"Heads up"}}),
        ] {
            for position in [3, 5] {
                let mut messages = command_observation_messages();
                messages.insert(position, notice.clone());
                assert!(matches!(
                    run_command_observation_messages(messages),
                    Err(AppServerError::Unexpected {
                        phase: "warning",
                        ..
                    } | AppServerError::Malformed {
                        phase: "warning",
                        ..
                    })
                ));
            }
        }
        let baseline = run_command_observation_messages(command_observation_messages()).unwrap();
        let mut messages = command_observation_messages();
        messages.insert(
            3,
            json!({"method":"warning","params":{"message":"Heads up"}}),
        );
        let outcome = run_command_observation_messages(messages).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.completed_items, baseline.completed_items);
        assert_eq!(outcome.messages_received, baseline.messages_received + 1);
        assert_eq!(outcome.token_usage, baseline.token_usage);
        assert_eq!(outcome.final_message, baseline.final_message);
        assert_eq!(
            outcome.command_execution_evidence,
            baseline.command_execution_evidence
        );
    }

    #[test]
    fn mid_turn_context_compaction_item_completes_its_lifecycle() {
        let mut messages = base_messages();
        for method in ["item/started", "item/completed"] {
            messages.push(json!({"method":method,"params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":"compaction-1","type":"contextCompaction"}
            }}));
        }
        messages.push(json!({"method":"turn/completed","params":{
            "threadId":"thread-1","turn":{"id":"turn-1","status":"completed"}
        }}));
        let outcome = run_command_observation_messages(messages).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.completed_items, 1);
        assert_eq!(outcome.item_outcomes[0].item_type, "contextCompaction");
    }

    #[test]
    fn turn_completed_drops_abandoned_agent_message_absent_from_turn_items() {
        let mut messages = base_messages();
        for (item_id, text) in [("msg-abandoned", ""), ("msg-final", "")] {
            messages.push(json!({"method":"item/started","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":item_id,"type":"agentMessage","phase":"final_answer","text":text}
            }}));
        }
        messages.push(json!({"method":"item/completed","params":{
            "threadId":"thread-1","turnId":"turn-1",
            "item":{"id":"msg-final","type":"agentMessage","text":"final report"}
        }}));
        messages.push(json!({"method":"turn/completed","params":{
            "threadId":"thread-1",
            "turn":{"id":"turn-1","status":"completed","items":[
                {"id":"msg-final","type":"agentMessage","text":"final report"}
            ]}
        }}));
        let outcome = run_command_observation_messages(messages).unwrap();
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.final_message, Some("final report".to_string()));
        assert_eq!(outcome.completed_items, 1);
    }

    #[test]
    fn turn_completed_keeps_unfinished_command_execution_fatal() {
        let mut messages = base_messages();
        messages.push(json!({"method":"item/started","params":{
            "threadId":"thread-1","turnId":"turn-1",
            "item":{"id":"cmd-unfinished","type":"commandExecution",
                "command":"printf 'unfinished\\n'\n","cwd":"/workspace",
                "status":"inProgress","exitCode":null}
        }}));
        messages.push(json!({"method":"item/started","params":{
            "threadId":"thread-1","turnId":"turn-1",
            "item":{"id":"msg-final","type":"agentMessage","phase":"final_answer","text":""}
        }}));
        messages.push(json!({"method":"item/completed","params":{
            "threadId":"thread-1","turnId":"turn-1",
            "item":{"id":"msg-final","type":"agentMessage","text":"final report"}
        }}));
        messages.push(json!({"method":"turn/completed","params":{
            "threadId":"thread-1",
            "turn":{"id":"turn-1","status":"completed","items":[
                {"id":"msg-final","type":"agentMessage","text":"final report"}
            ]}
        }}));
        let error = run_command_observation_messages(messages).unwrap_err();
        match error {
            AppServerError::Unexpected { phase, message } => {
                assert_eq!(phase, "turn/completed");
                assert!(message.contains("active item or review lifecycles"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn turn_completed_keeps_listed_unfinished_agent_message_fatal() {
        let mut messages = base_messages();
        for (item_id, text) in [("msg-abandoned", ""), ("msg-final", "")] {
            messages.push(json!({"method":"item/started","params":{
                "threadId":"thread-1","turnId":"turn-1",
                "item":{"id":item_id,"type":"agentMessage","phase":"final_answer","text":text}
            }}));
        }
        messages.push(json!({"method":"item/completed","params":{
            "threadId":"thread-1","turnId":"turn-1",
            "item":{"id":"msg-final","type":"agentMessage","text":"final report"}
        }}));
        messages.push(json!({"method":"turn/completed","params":{
            "threadId":"thread-1",
            "turn":{"id":"turn-1","status":"completed","items":[
                {"id":"msg-abandoned","type":"agentMessage","text":""},
                {"id":"msg-final","type":"agentMessage","text":"final report"}
            ]}
        }}));
        let error = run_command_observation_messages(messages).unwrap_err();
        match error {
            AppServerError::Unexpected { phase, message } => {
                assert_eq!(phase, "turn/completed");
                assert!(message.contains("active item or review lifecycles"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    fn assert_mid_turn_fault_sends_interrupt(
        label: &str,
        extra: ReaderEvent,
        matches_error: impl Fn(&AppServerError) -> bool,
    ) {
        let mut incoming = FakeTransport::from_values(base_messages()).incoming;
        incoming.insert(0, extra);
        let mut transport = FakeTransport {
            incoming,
            sent: Vec::new(),
            reads: None,
            force_timeout: false,
        };
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test(label)),
            || false,
        )
        .expect_err(label);
        assert!(
            matches_error(&error),
            "{label} produced unexpected error: {error:?}"
        );
        assert!(
            sent_interrupt(&transport),
            "{label} must interrupt the in-flight turn"
        );
    }

    #[test]
    fn mid_turn_protocol_faults_send_interrupt_once_ids_are_known() {
        assert_mid_turn_fault_sends_interrupt(
            "unsupported method",
            ReaderEvent::Line(
                json!({
                    "method": "item/newVendorProgress",
                    "params": {"threadId": "thread-1", "turnId": "turn-1"}
                })
                .to_string()
                .into_bytes(),
            ),
            |error| {
                matches!(
                    error,
                    AppServerError::Unexpected { phase: "turn", message }
                        if message.contains("unsupported method")
                )
            },
        );
        assert_mid_turn_fault_sends_interrupt(
            "malformed JSON",
            ReaderEvent::Line(b"{not-json".to_vec()),
            |error| matches!(error, AppServerError::Malformed { phase: "turn", .. }),
        );
        assert_mid_turn_fault_sends_interrupt(
            "remote error",
            ReaderEvent::Line(
                json!({
                    "method": "error",
                    "params": {"message": "child exploded"}
                })
                .to_string()
                .into_bytes(),
            ),
            |error| matches!(error, AppServerError::Remote { phase: "turn", .. }),
        );
        assert_mid_turn_fault_sends_interrupt(
            "transport failure",
            ReaderEvent::Failed("pipe broken".to_string()),
            |error| {
                matches!(
                    error,
                    AppServerError::Transport { message } if message.contains("pipe broken")
                )
            },
        );
    }

    #[test]
    fn initialize_faults_do_not_send_interrupt_before_turn_ids() {
        let mut transport = FakeTransport {
            incoming: vec![ReaderEvent::Line(b"{malformed".to_vec())],
            sent: Vec::new(),
            reads: None,
            force_timeout: false,
        };
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("pre-turn")),
            || false,
        )
        .expect_err("initialize malformed");
        assert!(matches!(error, AppServerError::Malformed { .. }));
        assert!(!sent_interrupt(&transport));
    }

    #[test]
    fn default_line_bound_reaches_the_agent_message_ceiling() {
        let limits = AppServerLimits::default()
            .validate()
            .expect("default limits must be valid");
        assert!(
            limits.max_line_bytes >= OUTPUT_AGENT_MESSAGE_MAX_BYTES,
            "duplex default line bound must admit the advertised 8MB agent message"
        );
        assert!(
            limits.max_line_bytes <= HARD_MAX_LINE_BYTES,
            "default line bound must stay under the hard ceiling"
        );
        assert!(limits.max_total_bytes >= limits.max_line_bytes);
        assert!(AppServerLimits {
            max_line_bytes: OUTPUT_AGENT_MESSAGE_MAX_BYTES,
            max_total_bytes: HARD_MAX_TOTAL_BYTES,
            ..AppServerLimits::default()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn completed_agent_message_past_the_old_line_cap_is_received() {
        let text = "x".repeat(300 * 1024);
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "final-msg", "type": "agentMessage", "status": "inProgress"}
                }
            }),
            json!({
                "method": "item/completed",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "completedAtMs": 2,
                    "item": {
                        "id": "final-msg",
                        "type": "agentMessage",
                        "status": "completed",
                        "text": text
                    }
                }
            }),
            json!({
                "method": "turn/completed",
                "params": {
                    "threadId": "thread-1",
                    "turn": {"id": "turn-1", "status": "completed", "items": []}
                }
            }),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let outcome = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("large-message")),
            || false,
        )
        .expect("300KiB completed agent message must be receivable");
        assert_eq!(outcome.final_message.as_deref(), Some(text.as_str()));
        assert_eq!(outcome.completed_items, 1);
    }

    #[test]
    fn approval_expansion_fields_are_rejected_across_method_shapes() {
        for params in [
            Map::from_iter([("grantRoot".to_string(), Value::from("/outside/workspace"))]),
            Map::from_iter([(
                "additionalPermissions".to_string(),
                json!({"network": {"enabled": true}}),
            )]),
            Map::from_iter([(
                "networkApprovalContext".to_string(),
                json!({"host": "example.invalid", "protocol": "https"}),
            )]),
            Map::from_iter([(
                "proposedNetworkPolicyAmendments".to_string(),
                json!([{"host": "example.invalid", "action": "allow"}]),
            )]),
        ] {
            assert!(approval_requests_ceiling_expansion(&params));
        }
    }

    #[test]
    fn fixed_permission_profile_cannot_be_replaced_by_a_caller() {
        let mut transport = FakeTransport::default();
        let mut turn = test_turn();
        turn.permission_profile = "broader_profile".to_string();
        let error = run_app_server_turn(
            &mut transport,
            &turn,
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("profile")),
            || false,
        )
        .expect_err("broader permission profile");
        assert!(matches!(error, AppServerError::InvalidConfiguration { .. }));
        assert!(transport.sent.is_empty());
    }

    #[test]
    fn duplicate_turn_started_notification_is_rejected() {
        let mut messages = base_messages();
        messages.push(json!({
            "method": "turn/started",
            "params": {
                "threadId": "thread-1",
                "turn": {"id": "turn-1", "status": "inProgress"}
            }
        }));
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(reviewer_decline_for_test("duplicate-start")),
            || false,
        )
        .expect_err("duplicate turn start");
        assert!(matches!(error, AppServerError::Duplicate { .. }));
    }

    #[test]
    fn exact_item_correlated_auto_review_can_avoid_fallback() {
        let outcome = run_auto_review_transcript(Some("item-reviewed"), Some("item-reviewed"));
        assert!(!outcome.duplex_fallback_required);
    }

    #[test]
    fn missing_auto_review_target_requires_fallback() {
        let outcome = run_auto_review_transcript(None, None);
        assert!(outcome.duplex_fallback_required);
    }

    #[test]
    fn wrong_auto_review_target_requires_fallback() {
        let outcome = run_auto_review_transcript(Some("item-other"), Some("item-other"));
        assert!(outcome.duplex_fallback_required);
    }

    #[test]
    fn mismatched_auto_review_lifecycle_target_requires_fallback() {
        let outcome = run_auto_review_transcript(Some("item-reviewed"), Some("item-other"));
        assert!(outcome.duplex_fallback_required);
    }

    #[test]
    fn every_approval_item_requires_adequate_review_coverage() {
        let outcome = run_two_approval_item_transcript(false);
        assert_eq!(outcome.completed_items, 2);
        assert!(outcome.duplex_fallback_required);
    }

    #[test]
    fn complete_approval_item_review_coverage_can_avoid_fallback() {
        let outcome = run_two_approval_item_transcript(true);
        assert_eq!(outcome.completed_items, 2);
        assert!(!outcome.duplex_fallback_required);
    }

    #[test]
    fn active_item_cannot_request_approval_twice() {
        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-duplicate", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 71,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-duplicate",
                    "startedAtMs": 1,
                    "command": "cargo test"
                }
            }),
            json!({
                "id": 72,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-duplicate",
                    "startedAtMs": 2,
                    "command": "cargo test"
                }
            }),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let mut transport = FakeTransport::from_values(messages);
        let mut reviewer = move |_: ApprovalRequest| {
            callback_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ApprovalReview::accept())
        };
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut reviewer,
            || false,
        )
        .expect_err("duplicate approval item");
        assert!(matches!(error, AppServerError::Duplicate { .. }));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn completed_auto_review_requires_structured_decision_fields() {
        let message = json!({
            "params": {
                "reviewId": "review-1",
                "targetItemId": "item-1",
                "action": {"type": "command", "command": "cargo test"},
                "decisionSource": "agent",
                "review": {
                    "status": "approved",
                    "rationale": "bounded command",
                    "riskLevel": "low",
                    "userAuthorization": "low"
                }
            }
        });
        let evidence = parse_auto_review(&message).expect("auto review");
        assert!(evidence.structured_policy_decision);

        let inadequate = json!({
            "params": {
                "reviewId": "review-2",
                "action": {"type": "command", "command": "cargo test"},
                "decisionSource": "agent",
                "review": {
                    "status": "approved",
                    "rationale": null,
                    "riskLevel": null,
                    "userAuthorization": null
                }
            }
        });
        assert!(
            !parse_auto_review(&inadequate)
                .expect("inadequate auto review remains evidence")
                .structured_policy_decision
        );
    }

    fn worker_arguments(operation: &str) -> Value {
        if operation == "submit_worker_request" {
            json!({
                "operation": operation,
                "request_id": "req-1",
                "worker_id": "worker-1"
            })
        } else {
            json!({
                "operation": operation,
                "request_id": "req-1"
            })
        }
    }

    fn dynamic_tool_started(call_id: &str, tool: &str, arguments: &Value) -> Value {
        json!({
            "method": "item/started",
            "params": {
                "threadId": "thread-1",
                "turnId": "turn-1",
                "item": {
                    "id": call_id,
                    "type": "dynamicToolCall",
                    "status": "inProgress",
                    "tool": tool,
                    "arguments": arguments
                }
            }
        })
    }

    fn dynamic_tool_call(rpc_id: Value, call_id: &str, tool: &str, arguments: &Value) -> Value {
        json!({
            "id": rpc_id,
            "method": "item/tool/call",
            "params": {
                "threadId": "thread-1",
                "turnId": "turn-1",
                "callId": call_id,
                "tool": tool,
                "arguments": arguments
            }
        })
    }

    fn dynamic_tool_completed(call_id: &str, arguments: &Value, result_text: &str) -> Value {
        json!({
            "method": "item/completed",
            "params": {
                "threadId": "thread-1",
                "turnId": "turn-1",
                "item": {
                    "id": call_id,
                    "type": "dynamicToolCall",
                    "status": "completed",
                    "tool": WORKER_REQUEST_TOOL,
                    "arguments": arguments,
                    "contentItems": [{"type": "inputText", "text": result_text}],
                    "success": true
                }
            }
        })
    }

    fn turn_completed_message() -> Value {
        json!({
            "method": "turn/completed",
            "params": {
                "threadId": "thread-1",
                "turn": {"id": "turn-1", "status": "completed"}
            }
        })
    }

    fn thread_start_message(transport: &FakeTransport) -> &Value {
        transport
            .sent
            .iter()
            .find(|message| message.get("method") == Some(&json!("thread/start")))
            .expect("thread/start")
    }

    fn tool_successes(transport: &FakeTransport) -> Vec<&Value> {
        transport
            .sent
            .iter()
            .filter_map(|message| {
                let result = message.get("result")?;
                (result.get("contentItems").is_some()
                    && result.get("success") == Some(&Value::Bool(true)))
                .then_some(result)
            })
            .collect()
    }

    #[test]
    fn worker_request_tool_registers_and_serves_submit_and_status() {
        let submit = worker_arguments("submit_worker_request");
        let status = worker_arguments("worker_request_status");
        let submit_body = json!({"state": "accepted"});
        let status_body = json!({"state": "ready"});
        let submit_text = serde_json::to_string(&submit_body).expect("submit json");
        let status_text = serde_json::to_string(&status_body).expect("status json");
        let mut messages = base_messages();
        messages.extend([
            token_usage_notice(35_000, 2_000),
            dynamic_tool_started("call-submit", WORKER_REQUEST_TOOL, &submit),
            dynamic_tool_call(
                json!("rpc-submit"),
                "call-submit",
                WORKER_REQUEST_TOOL,
                &submit,
            ),
            dynamic_tool_completed("call-submit", &submit, &submit_text),
            dynamic_tool_started("call-status", WORKER_REQUEST_TOOL, &status),
            dynamic_tool_call(
                json!("rpc-status"),
                "call-status",
                WORKER_REQUEST_TOOL,
                &status,
            ),
            dynamic_tool_completed("call-status", &status, &status_text),
            turn_completed_message(),
        ]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let submit_callback = submit_body.clone();
        let status_callback = status_body.clone();
        let mut transport = FakeTransport::from_values(messages);
        let outcome = run_app_server_turn_with_worker_requests(
            &mut transport,
            &test_turn(),
            AppServerLimits {
                token_grant: Some(220_000),
                ..AppServerLimits::default()
            },
            &mut |_: ApprovalRequest| panic!("worker request is not an approval"),
            Some(&mut move |arguments| {
                record
                    .lock()
                    .expect("argument record")
                    .push(arguments.clone());
                Ok(match arguments.get("operation").and_then(Value::as_str) {
                    Some("submit_worker_request") => submit_callback.clone(),
                    Some("worker_request_status") => status_callback.clone(),
                    _ => panic!("unexpected worker operation"),
                })
            }),
            || false,
        )
        .expect("worker request transcript");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(outcome.token_usage.unwrap().input_tokens, 35_000);
        assert_eq!(outcome.token_usage.unwrap().output_tokens, 2_000);
        assert_eq!(
            thread_start_message(&transport)["params"]["dynamicTools"],
            json!([worker_request_tool_spec()])
        );
        assert_eq!(
            seen.lock().expect("argument record").as_slice(),
            &[submit.clone(), status.clone()]
        );
        assert_eq!(
            tool_successes(&transport),
            vec![
                &json!({
                    "contentItems": [{"type": "inputText", "text": submit_text}],
                    "success": true
                }),
                &json!({
                    "contentItems": [{"type": "inputText", "text": status_text}],
                    "success": true
                })
            ]
        );
        assert!(!sent_interrupt(&transport));
    }

    #[test]
    fn worker_requests_preserve_partial_custody_and_stop_dispatch_at_budget_breach() {
        for breach in [false, true] {
            let arguments = worker_arguments("submit_worker_request");
            let mut messages = command_observation_messages();
            messages.pop(); // Keep the command start authentic and incomplete.
            messages.pop();
            let expected_command = messages.last().unwrap()["params"]["item"]["command"]
                .as_str()
                .unwrap()
                .to_string();
            messages.extend([
                if breach {
                    token_usage_notice(210_000, 10_000)
                } else {
                    token_usage_notice(35_000, 2_000)
                },
                dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
                dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
            ]);
            if breach {
                messages.extend([
                    token_usage_notice(230_000, 12_000),
                    turn_completed_message(),
                ]);
            }
            let mut transport = FakeTransport::from_values(messages);
            let mut partial = None;
            let mut stopped = false;
            let mut calls = 0;
            let error = run_app_server_turn_with_worker_requests_observed(
                &mut transport,
                &test_turn(),
                AppServerLimits {
                    token_grant: Some(220_000),
                    ..AppServerLimits::default()
                },
                &mut |_: ApprovalRequest| panic!("no approval authority"),
                Some(&mut |_: &Value| {
                    calls += 1;
                    Err("managed worker request refused".to_string())
                }),
                || false,
                AppServerObservation {
                    partial: &mut partial,
                    budget_observed: &mut |_| {},
                    budget_locally_exhausted: &|| false,
                    budget_exhausted: &mut |_| stopped = true,
                },
            )
            .unwrap_err();
            if breach {
                assert_eq!(
                    error,
                    AppServerError::TokenBudgetExceeded {
                        grant: 220_000,
                        observed: 220_000,
                    }
                );
                assert_eq!(calls, 0, "no worker dispatch after the budget stop");
            } else {
                assert!(matches!(
                    error,
                    AppServerError::Remote {
                        phase: "worker request",
                        ..
                    }
                ));
                assert_eq!(calls, 1);
            }
            assert_eq!(stopped, breach);
            assert!(tool_successes(&transport).is_empty());
            assert!(sent_interrupt(&transport));
            let partial = partial.unwrap();
            assert_eq!(partial.thread_id, "thread-1");
            assert_eq!(partial.turn_id, "turn-1");
            assert_eq!(partial.resolved_model, "gpt-5.6-sol");
            assert_eq!(partial.resolved_effort.as_deref(), Some("xhigh"));
            assert_eq!(partial.status, TurnTerminalStatus::Failed);
            assert!(partial.protocol_error.is_some());
            assert!(partial.final_message.is_none());
            let usage = partial.token_usage.unwrap();
            assert_eq!(
                usage.input_tokens + usage.output_tokens,
                if breach { 242_000 } else { 37_000 }
            );
            assert!(matches!(
                partial.command_execution_evidence.observations.as_slice(),
                [CommandExecutionObservation::Incomplete { item_id, started: Some(started), .. }]
                    if item_id == "command-1" && started.command == expected_command
            ));
        }
    }

    #[test]
    fn worker_request_without_callback_registers_no_dynamic_tools() {
        let mut messages = base_messages();
        messages.push(turn_completed_message());
        let mut transport = FakeTransport::from_values(messages);
        let outcome = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("no approval"),
            || false,
        )
        .expect("turn without worker callback");
        assert_eq!(outcome.status, TurnTerminalStatus::Completed);
        assert_eq!(
            thread_start_message(&transport)["params"]["dynamicTools"],
            json!([])
        );
    }

    fn assert_worker_failure(
        messages: Vec<Value>,
        callback: &mut dyn FnMut(&Value) -> Result<Value, String>,
        cancelled: &dyn Fn() -> bool,
    ) -> (AppServerError, FakeTransport) {
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn_with_worker_requests(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| Ok(ApprovalReview::accept()),
            Some(callback),
            cancelled,
        )
        .expect_err("worker request must fail closed");
        assert!(sent_interrupt(&transport));
        (error, transport)
    }

    #[test]
    fn worker_request_rejects_foreign_correlation_tool_and_lifecycle() {
        let arguments = worker_arguments("submit_worker_request");
        let calls = Arc::new(AtomicUsize::new(0));
        let reject = |label: &str, extra: Vec<Value>, check: fn(&AppServerError)| {
            let mut messages = base_messages();
            messages.extend(extra);
            let seen = Arc::clone(&calls);
            let (error, transport) = assert_worker_failure(
                messages,
                &mut move |_| {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"ok": true}))
                },
                &|| false,
            );
            check(&error);
            assert!(
                tool_successes(&transport).is_empty(),
                "{label} synthesized a success"
            );
        };
        let started = dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments);
        let call = dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments);
        let mut foreign_thread = call.clone();
        foreign_thread["params"]["threadId"] = json!("other-thread");
        reject(
            "foreign thread",
            vec![started.clone(), foreign_thread],
            |error| {
                assert!(
                    matches!(error, AppServerError::Unexpected { phase, .. } if *phase == "worker request")
                );
            },
        );
        let mut foreign_turn = call.clone();
        foreign_turn["params"]["turnId"] = json!("other-turn");
        reject(
            "foreign turn",
            vec![started.clone(), foreign_turn],
            |error| {
                assert!(
                    matches!(error, AppServerError::Unexpected { phase, .. } if *phase == "worker request")
                );
            },
        );
        reject(
            "unknown tool",
            vec![
                dynamic_tool_started("call-1", "shell", &arguments),
                dynamic_tool_call(json!("rpc-1"), "call-1", "shell", &arguments),
            ],
            |error| {
                assert!(matches!(
                    error,
                    AppServerError::Unexpected { message, .. } if message.contains("not registered")
                ));
            },
        );
        reject(
            "mismatched tool",
            vec![
                started.clone(),
                dynamic_tool_call(json!("rpc-1"), "call-1", "shell", &arguments),
            ],
            |error| {
                assert!(matches!(
                    error,
                    AppServerError::Unexpected { message, .. } if message.contains("does not match")
                ));
            },
        );
        let mut namespaced = call.clone();
        namespaced["params"]["namespace"] = json!("workers");
        reject("namespace", vec![started.clone(), namespaced], |error| {
            assert!(matches!(
                error,
                AppServerError::Unexpected { message, .. } if message.contains("not namespaced")
            ));
        });
        reject("before item start", vec![call.clone()], |error| {
            assert!(matches!(
                error,
                AppServerError::Unexpected { message, .. } if message.contains("before the dynamic tool item started")
            ));
        });
        let mut early = base_messages();
        early.insert(3, started.clone());
        early.insert(4, call.clone());
        let seen = Arc::clone(&calls);
        let (error, _) = assert_worker_failure(
            early,
            &mut move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            &|| false,
        );
        assert!(matches!(
            error,
            AppServerError::Unexpected { message, .. } if message.contains("before turn start")
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let text = serde_json::to_string(&json!({"ok": true})).expect("result json");
        let mut completed = base_messages();
        completed.extend([
            started,
            call,
            dynamic_tool_completed("call-1", &arguments, &text),
            dynamic_tool_call(json!("rpc-2"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let serviced = Arc::new(AtomicUsize::new(0));
        let serviced_calls = Arc::clone(&serviced);
        let (error, transport) = assert_worker_failure(
            completed,
            &mut move |_| {
                serviced_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            &|| false,
        );
        assert!(matches!(
            error,
            AppServerError::Unexpected { message, .. } if message.contains("after the dynamic tool item completed")
        ));
        assert_eq!(serviced.load(Ordering::SeqCst), 1);
        assert_eq!(tool_successes(&transport).len(), 1);
    }

    #[test]
    fn worker_request_rejects_repeated_ids_malformed_arguments_and_absent_callback() {
        let arguments = worker_arguments("submit_worker_request");
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-2"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let (error, transport) = assert_worker_failure(
            messages,
            &mut move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            &|| false,
        );
        assert!(matches!(error, AppServerError::Duplicate { .. }));
        assert_eq!(tool_successes(&transport).len(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let mut messages = base_messages();
        messages.extend([
            json!({
                "method": "item/started",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "item": {"id": "item-approval", "type": "commandExecution", "status": "inProgress"}
                }
            }),
            json!({
                "id": 81,
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": "thread-1",
                    "turnId": "turn-1",
                    "itemId": "item-approval",
                    "command": "cargo test"
                }
            }),
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!(81), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let seen = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&seen);
        let (error, transport) = assert_worker_failure(
            messages,
            &mut move |_| {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            &|| false,
        );
        assert!(matches!(error, AppServerError::Duplicate { .. }));
        assert!(tool_successes(&transport).is_empty());
        assert_eq!(seen.load(Ordering::SeqCst), 0);

        for arguments in [
            json!(["nope"]),
            json!({"operation": "submit_worker_request", "request_id": "req-1", "worker_id": "worker-1", "extra": true}),
            json!({"operation": "submit_worker_request", "request_id": "req-1"}),
            json!({"operation": "worker_request_status", "request_id": "req-1", "worker_id": "worker-1"}),
            json!({"operation": "drop_table", "request_id": "req-1"}),
            json!({"operation": "submit_worker_request", "request_id": "bad\nid", "worker_id": "worker-1"}),
            json!({"operation": "submit_worker_request", "request_id": "", "worker_id": "worker-1"}),
            json!({"operation": "submit_worker_request", "request_id": "req-1", "worker_id": 4}),
            json!({"request_id": "req-1"}),
        ] {
            let mut messages = base_messages();
            messages.extend([
                dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
                dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
            ]);
            let seen = Arc::new(AtomicUsize::new(0));
            let callback_calls = Arc::clone(&seen);
            let (error, transport) = assert_worker_failure(
                messages,
                &mut move |_| {
                    callback_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"ok": true}))
                },
                &|| false,
            );
            assert!(
                matches!(error, AppServerError::Malformed { phase, .. } if phase == "worker request"),
                "{error:?}"
            );
            assert!(tool_successes(&transport).is_empty());
            assert_eq!(seen.load(Ordering::SeqCst), 0);
        }

        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let mut transport = FakeTransport::from_values(messages);
        let error = run_app_server_turn(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("absent callback is not an approval"),
            || false,
        )
        .expect_err("absent callback");
        assert!(matches!(
            error,
            AppServerError::Unexpected { message, .. } if message.contains("not registered")
        ));
        assert!(sent_interrupt(&transport));
        assert!(tool_successes(&transport).is_empty());
    }

    #[test]
    fn worker_request_callback_error_cancel_and_oversize_fail_closed() {
        let arguments = worker_arguments("submit_worker_request");
        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let (error, transport) =
            assert_worker_failure(messages, &mut |_| Err("bad\nsecret".to_string()), &|| false);
        assert_eq!(
            error,
            AppServerError::Remote {
                phase: "worker request",
                message: "badsecret".to_string(),
            }
        );
        assert!(tool_successes(&transport).is_empty());

        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let reads = Arc::new(AtomicUsize::new(0));
        let mut transport = FakeTransport::from_values(messages);
        let threshold = transport.incoming.len();
        transport.reads = Some(Arc::clone(&reads));
        let seen_reads = Arc::clone(&reads);
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let error = run_app_server_turn_with_worker_requests(
            &mut transport,
            &test_turn(),
            AppServerLimits::default(),
            &mut |_: ApprovalRequest| panic!("cancel before callback"),
            Some(&mut move |_| {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            }),
            move || seen_reads.load(Ordering::SeqCst) >= threshold,
        )
        .expect_err("cancel before callback");
        assert_eq!(
            error,
            AppServerError::Cancelled {
                phase: "worker request"
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(sent_interrupt(&transport));
        assert!(tool_successes(&transport).is_empty());

        let armed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&armed);
        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let (error, transport) = assert_worker_failure(
            messages,
            &mut move |_| {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                flag.store(true, Ordering::SeqCst);
                Ok(json!({"ok": true}))
            },
            &move || armed.load(Ordering::SeqCst),
        );
        assert_eq!(
            error,
            AppServerError::Cancelled {
                phase: "worker request"
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(tool_successes(&transport).is_empty());

        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
        ]);
        let (error, transport) = assert_worker_failure(
            messages,
            &mut |_| Ok(Value::String("x".repeat(WORKER_REQUEST_RESULT_MAX_BYTES))),
            &|| false,
        );
        assert!(matches!(
            error,
            AppServerError::Malformed { message, .. } if message.contains("oversized")
        ));
        assert!(tool_successes(&transport).is_empty());
    }

    #[test]
    fn dynamic_tool_completion_requires_the_serviced_result() {
        let arguments = worker_arguments("worker_request_status");
        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_completed("call-1", &arguments, "{\"forged\":true}"),
            turn_completed_message(),
        ]);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let (error, transport) = assert_worker_failure(
            messages,
            &mut move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"forged": true}))
            },
            &|| false,
        );
        assert!(matches!(
            error,
            AppServerError::Unexpected { message, .. } if message.contains("without a serviced")
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(tool_successes(&transport).is_empty());

        let mut messages = base_messages();
        messages.extend([
            dynamic_tool_started("call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_call(json!("rpc-1"), "call-1", WORKER_REQUEST_TOOL, &arguments),
            dynamic_tool_completed("call-1", &arguments, "{\"forged\":true}"),
        ]);
        let (error, transport) =
            assert_worker_failure(messages, &mut |_| Ok(json!({"state": "ready"})), &|| false);
        assert!(matches!(
            error,
            AppServerError::Unexpected { message, .. } if message.contains("did not match")
        ));
        assert_eq!(tool_successes(&transport).len(), 1);
        assert!(sent_interrupt(&transport));
    }
}
