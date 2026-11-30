//! Fixed, bounded OS-SSH / explicit WSL transport for the operator workbench v1 protocol.
//! No endpoint, executable, argv, environment, or shell text comes from IPC.
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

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
    Start {
        request_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        task: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        issue: Option<Issue>,
    },
    List {},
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
}
pub(crate) fn failure(code: &str, message: &str, ambiguous: bool) -> SessionError {
    SessionError {
        code: code.into(),
        message: message.into(),
        ambiguous,
        run_id: None,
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
            Self::Start {
                request_id,
                task,
                issue,
            } => {
                token(request_id)
                    && match (task, issue) {
                        (Some(text), None) => {
                            !text.trim().is_empty() && !text.contains('\0') && text.len() <= 65536
                        }
                        (None, Some(i)) => valid_issue(i),
                        _ => false,
                    }
            }
            Self::List {} => true,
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
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRun {
    pub run_id: String,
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
}
#[derive(Deserialize)]
struct WireCapabilities {
    start: Option<String>,
    cancel: Option<String>,
    correction: Option<String>,
    retry: Option<String>,
    review: Option<String>,
    publication: Option<bool>,
}
impl WireCapabilities {
    fn project(self) -> Capabilities {
        // Recognize exact protocol values; never forward arbitrary server strings.
        let _ = (self.correction, self.publication);
        Capabilities {
            start: self.start.as_deref() == Some("operator_task_or_scoped_github_issue"),
            cancel: self.cancel.as_deref() == Some("stop_only_this_run_unit_and_its_cgroup"),
            correction: false,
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
    Run(SessionRun),
    List { runs: Vec<SessionRun> },
}
#[derive(Deserialize)]
struct WireError {
    code: String,
    run_id: Option<String>,
}
#[derive(Deserialize)]
struct WireResponse {
    version: u32,
    ok: bool,
    result: Option<WireResult>,
    error: Option<WireError>,
    capabilities: WireCapabilities,
}
#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub runs: Vec<SessionRun>,
    pub capabilities: Capabilities,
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
    if wire.version != 1 || wire.ok != wire.error.is_none() || wire.ok != wire.result.is_some() {
        return Err(bad_response());
    }
    if let Some(error) = wire.error {
        if exit != Some(1) {
            return Err(bad_response());
        }
        let message = match error.code.as_str() {
            "stale_identity" => "The installed configuration or repository identity changed. Resolve existing runs with the operator tools.",
            "stale_unit" | "uncertain_unit" => "The service could not verify the run unit identity; operator investigation is required.",
            "persistence_unavailable" => "The Linux operator needs an existing lingering systemd user manager.",
            "repository_mismatch" => "The issue does not match the operator's configured repository.",
            "idempotency_conflict" => "This request ID is already bound to different input. Preserve the original request and investigate.",
            "unknown_run" => "This run is not owned by the configured service state domain.",
            "command_timeout" | "submission_timeout" => "The remote command timed out. Reconnect using the same request ID; do not submit a replacement.",
            "operator_required" => "The selected workbench must use a non-root Linux operator installation.",
            _ => "The workbench refused the operation. Check the approved installation and configuration with operator tools.",
        };
        // Error codes are projected from an allowlist, never raw messages/diagnostics.
        let code = match error.code.as_str() {
            "stale_identity"
            | "stale_unit"
            | "uncertain_unit"
            | "persistence_unavailable"
            | "repository_mismatch"
            | "idempotency_conflict"
            | "unknown_run"
            | "command_timeout"
            | "submission_timeout"
            | "operator_required" => error.code,
            _ => "remote_refused".into(),
        };
        return Err(SessionError {
            code,
            message: message.into(),
            ambiguous: true,
            run_id: error.run_id.filter(|id| run_id(id)),
        });
    }
    if exit != Some(0) {
        return Err(bad_response());
    }
    let runs = match (request, wire.result) {
        (SessionRequest::List {}, Some(WireResult::List { runs })) => runs,
        (
            SessionRequest::Start { .. }
            | SessionRequest::Status { .. }
            | SessionRequest::Cancel { .. },
            Some(WireResult::Run(run)),
        ) => vec![run],
        _ => return Err(bad_response()),
    };
    for run in &runs {
        if !run_id(&run.run_id)
            || run.attempt == 0
            || matches!(request, SessionRequest::Status { run_id } | SessionRequest::Cancel { run_id } if run_id != &run.run_id)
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
        capabilities: wire.capabilities.project(),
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
fn exchange(
    request: SessionRequest,
    route: Option<crate::session_routes::RouteHandle>,
    state: &crate::session_routes::SessionState,
) -> Result<SessionResponse, SessionError> {
    let bytes = request.encode()?;
    let execution = state.resolve(route.as_ref())?;
    let is_ssh = execution.is_ssh();
    let captured = capture(execution.command(), bytes, DEADLINE)?;
    if !is_ssh && captured.exit != Some(0) && captured.exit != Some(1) {
        return Err(failure("workbench_unavailable", "The selected WSL workbench is unavailable or not configured. Check the existing operator installation; reconnect using the same request.", true));
    }
    let response = decode(&captured.stdout, captured.exit, &request)?;
    state.remember(route.as_ref().expect("resolved route"))?;
    Ok(response)
}

#[derive(Debug)]
pub(crate) struct Captured {
    pub stdout: Vec<u8>,
    pub exit: Option<i32>,
}

// Only this private function is injected with local fixture commands in tests.
#[cfg(test)]
fn communicate(
    command: Command,
    bytes: Vec<u8>,
    request: &SessionRequest,
    timeout: Duration,
) -> Result<SessionResponse, SessionError> {
    let captured = capture(command, bytes, timeout)?;
    decode(&captured.stdout, captured.exit, request)
}

pub(crate) fn capture(
    mut command: Command,
    bytes: Vec<u8>,
    timeout: Duration,
) -> Result<Captured, SessionError> {
    if bytes.len() > MAX_INPUT {
        return Err(invalid());
    }
    if ACTIVE
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < 4).then_some(n + 1)
        })
        .is_err()
    {
        return Err(failure(
            "busy",
            "Too many workbench requests. Wait for the current request to finish.",
            false,
        ));
    }
    let _slot = Slot;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|_| {
        failure(
            "transport_unavailable",
            "Could not start the installed system transport. Check operator setup.",
            false,
        )
    })?;
    let deadline = Instant::now() + timeout;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    let writer = tx.clone();
    std::thread::spawn(move || {
        let result = stdin.write_all(&bytes).map(|_| Vec::new());
        drop(stdin);
        let _ = writer.send((0, result));
    });
    let out = tx.clone();
    std::thread::spawn(move || {
        let _ = out.send((1, read_capped(stdout, MAX_OUTPUT)));
    });
    std::thread::spawn(move || {
        let _ = tx.send((2, read_capped(stderr, MAX_STDERR)));
    });
    let mut output = None;
    let mut received = 0;
    let result = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok((kind, Ok(bytes))) => { received += 1; if kind == 1 { output = Some(bytes); } },
            Ok((_, Err(_))) => break Err(failure("transport_io", "Workbench IO failed or exceeded its limit. The operation may have been dispatched; reconnect with the same request.", true)),
            Err(mpsc::RecvTimeoutError::Timeout) => {},
            Err(mpsc::RecvTimeoutError::Disconnected) if received < 3 => break Err(bad_response()),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
        match child.try_wait() {
            Ok(Some(status)) if received == 3 => {
                break Ok(Captured {
                    stdout: output.unwrap_or_default(),
                    exit: status.code(),
                });
            }
            Err(_) => break Err(bad_response()),
            _ => {}
        }
        if Instant::now() >= deadline {
            break Err(failure("timeout", "Workbench transport timed out. The operation may have been dispatched; reconnect with the same request ID.", true));
        }
    };
    // Terminating this transport client never cancels the persistent Linux run.
    let _ = child.kill();
    let _ = child.wait();
    result
}

#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_request(
    request: SessionRequest,
    route: Option<crate::session_routes::RouteHandle>,
    state: tauri::State<'_, crate::session_routes::SessionState>,
) -> Result<SessionResponse, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || exchange(request, route, &state))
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
            let script = format!(
                "import sys, json\nassert json.load(sys.stdin) == json.loads({:?})\nprint({:?})",
                wire.to_string(),
                response().to_string()
            );
            let result = fixture(&script, parsed, Duration::from_secs(2)).unwrap();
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
            issue: None
        }
        .encode()
        .is_err());
        assert!(SessionRequest::Start {
            request_id: "x".into(),
            task: Some("task".into()),
            issue: Some(Issue {
                owner: "Owner".into(),
                repo: "Repo".into(),
                number: 1
            })
        }
        .encode()
        .is_err());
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
                &decode(raw, Some(0), &SessionRequest::List {}).unwrap_err()
            )
            .unwrap()
            .contains("private"));
        }
        let raw = br#"{"version":1,"ok":false,"error":{"code":"secret","message":"private","run_id":"wb-0123456789abcdef0123456789abcdef"},"capabilities":{}}"#;
        let error = decode(raw, Some(1), &SessionRequest::List {}).unwrap_err();
        assert_eq!(error.code, "remote_refused");
        assert!(error.ambiguous);
        assert!(error.run_id.is_some());
        assert!(!error.message.contains("private"));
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
        script: &str,
        request: SessionRequest,
        timeout: Duration,
    ) -> Result<SessionResponse, SessionError> {
        // Local stdlib fixture only: no SSH, agents, credential access, or system changes.
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-I", "-c", script]);
        communicate(command, request.encode().unwrap(), &request, timeout)
    }

    #[cfg(unix)]
    #[test]
    fn actual_pipe_exchange_closes_stdin_and_projects_failure() {
        let response = fixture(
            r#"
import sys, json
request = json.load(sys.stdin)
assert request == {'version': 1, 'command': 'list'}
print(json.dumps({'version': 1, 'ok': True, 'result': {'runs': []}, 'capabilities': {}}))
print('private stderr diagnostics', file=sys.stderr)
"#,
            SessionRequest::List {},
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(response.runs.is_empty());
        let error = fixture(
            "import sys; sys.stdin.read(); print('private stderr', file=sys.stderr); sys.exit(255)",
            SessionRequest::List {},
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.code, "ssh_failed");
        assert!(!error.message.contains("private"));
    }

    #[cfg(unix)]
    #[test]
    fn blocked_writer_and_reader_time_out_and_child_is_reaped() {
        let before = Instant::now();
        let error = fixture(
            "import time; time.sleep(10)",
            SessionRequest::Start {
                request_id: "stable-timeout".into(),
                task: Some("x".repeat(65536)),
                issue: None,
            },
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert_eq!(error.code, "timeout");
        assert!(error.ambiguous);
        assert!(before.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn stdout_and_stderr_overflow_terminate_the_exchange() {
        for script in [
            "import sys; sys.stdin.read(); sys.stdout.write('x' * (1024*1024+1)); sys.stdout.flush()",
            "import sys; sys.stdin.read(); sys.stderr.write('x' * (64*1024+1)); sys.stderr.flush()",
        ] {
            let error = fixture(script, SessionRequest::List {}, Duration::from_secs(2)).unwrap_err();
            assert_eq!(error.code, "transport_io");
            assert!(error.ambiguous);
        }
    }
}
