use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tokio::runtime::Runtime;

use crate::login::{LoginAccountBinding, LoginService, LoginStartRequest, LoginState};
use crate::model::{AuthKind, StoredAccountState};
use crate::paths;
use crate::providers::{
    claude_code::ClaudeCodeAdapter, codex_cli::CodexCliAdapter, gemini_cli::GeminiCliAdapter,
    grok_cli::GrokCliAdapter, ProviderAdapter, StoredAccountRegistry,
};

use super::LoginStatus;
#[cfg(unix)]
use super::{run_vendor_oauth_handoff, LoginUrlHandoff, OAuthLoginRunError};
use super::{
    vendor_authorization_url, ActiveLoginAuthorization, LoginAuthorization, LoginBrowserMode,
};

const PROVIDER_ID: &str = "gemini-cli";
const CODEX_PROVIDER_ID: &str = "codex-cli";
const CODEX_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/codex-cli/managed-oauth/auth.json"
);
const CLAUDE_PROVIDER_ID: &str = "claude-code";
const CLAUDE_OAUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/claude-code/managed-oauth"
);
const GROK_PROVIDER_ID: &str = "grok-cli";
const GROK_AUTH_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/grok/valid-auth.json"
);

fn oauth_adapter(
    completer: fn(&Path) -> crate::error::Result<()>,
) -> (tempfile::TempDir, GeminiCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("workspace");
    std::fs::create_dir_all(home.join(".gemini")).expect("home settings dir");
    std::fs::create_dir_all(cwd.join(".gemini")).expect("workspace settings dir");
    std::fs::write(
        home.join(".gemini/settings.json"),
        r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
    )
    .expect("settings");
    let adapter = GeminiCliAdapter::with_test_context(
        home,
        data.clone(),
        cwd,
        dir.path().join("system/settings.json"),
        dir.path().join("system/system-defaults.json"),
        None,
    )
    .with_oauth_completer(completer);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn cancel_driver_adapter() -> (tempfile::TempDir, GeminiCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let cwd = dir.path().join("workspace");
    std::fs::create_dir_all(home.join(".gemini")).expect("home settings dir");
    std::fs::create_dir_all(cwd.join(".gemini")).expect("workspace settings dir");
    std::fs::write(
        home.join(".gemini/settings.json"),
        r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
    )
    .expect("settings");
    let adapter = GeminiCliAdapter::with_test_context(
        home,
        data.clone(),
        cwd,
        dir.path().join("system/settings.json"),
        dir.path().join("system/system-defaults.json"),
        None,
    )
    .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn service(registry: &StoredAccountRegistry) -> (Runtime, LoginService) {
    let runtime = Runtime::new().expect("runtime");
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    (runtime, service)
}

fn service_with_retain(
    registry: &StoredAccountRegistry,
    retain: Duration,
) -> (Runtime, LoginService) {
    let runtime = Runtime::new().expect("runtime");
    let service = LoginService::with_operation_retain(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
        retain,
    );
    (runtime, service)
}

fn start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
    }
}

fn codex_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, CodexCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".codex")).expect("home settings dir");
    let adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn codex_cancel_driver_adapter() -> (tempfile::TempDir, CodexCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".codex")).expect("home settings dir");
    let adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn codex_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: CODEX_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
    }
}

fn write_codex_auth_fixture(home: &Path) -> std::io::Result<i32> {
    std::fs::copy(CODEX_AUTH_FIXTURE, home.join("auth.json"))?;
    Ok(0)
}

fn claude_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, ClaudeCodeAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".claude")).expect("home config dir");
    let adapter = ClaudeCodeAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn claude_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: CLAUDE_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
    }
}

fn write_claude_oauth_fixture(home: &Path) -> std::io::Result<i32> {
    let src = Path::new(CLAUDE_OAUTH_FIXTURE);
    std::fs::copy(
        src.join(".credentials.json"),
        home.join(".credentials.json"),
    )?;
    std::fs::copy(src.join(".claude.json"), home.join(".claude.json"))?;
    Ok(0)
}

fn grok_oauth_adapter(
    runner: fn(&Path) -> std::io::Result<i32>,
) -> (tempfile::TempDir, GrokCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".grok")).expect("home settings dir");
    let adapter = GrokCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_login_runner(runner);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn grok_cancel_driver_adapter() -> (tempfile::TempDir, GrokCliAdapter, StoredAccountRegistry) {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    std::fs::create_dir_all(home.join(".grok")).expect("home settings dir");
    let adapter = GrokCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_test_oauth_watch_cancel_driver();
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    (dir, adapter, registry)
}

fn grok_start_request(account_id: &str, key: &str) -> LoginStartRequest {
    LoginStartRequest {
        provider_id: GROK_PROVIDER_ID.to_string(),
        account_id: account_id.to_string(),
        label: account_id.to_string(),
        auth_kind: AuthKind::OAuth,
        idempotency_key: key.to_string(),
    }
}

fn write_grok_auth_fixture(home: &Path) -> std::io::Result<i32> {
    std::fs::copy(GROK_AUTH_FIXTURE, home.join("auth.json"))?;
    Ok(0)
}

fn wait_for_state(
    runtime: &Runtime,
    service: &LoginService,
    status: &LoginStatus,
    target: LoginState,
) {
    for _ in 0..200 {
        let current = service
            .status(&status.handle, &status.binding)
            .expect("status");
        if current.state == target {
            return;
        }
        assert!(
            !matches!(
                current.state,
                LoginState::Ready
                    | LoginState::Failed
                    | LoginState::Cancelled
                    | LoginState::Unknown
            ),
            "expected {target:?}, observed {:?}: {:?}",
            current.state,
            current.failure_reason
        );
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
    }
    let current = service
        .status(&status.handle, &status.binding)
        .expect("status");
    panic!(
        "timed out waiting for {target:?}, observed {:?}: {:?}",
        current.state, current.failure_reason
    );
}

fn write_oauth_files(home: &Path) -> crate::error::Result<()> {
    crate::providers::gemini_oauth::write_fake_oauth_home(home, None)
}

fn fail_oauth(_home: &Path) -> crate::error::Result<()> {
    Err(crate::error::Error::ConfigWrite {
        provider: PROVIDER_ID.to_string(),
        reason: "injected FAKE-token at /tmp/secret/oauth failed".to_string(),
    })
}

fn panic_if_oauth_runs(_home: &Path) -> crate::error::Result<()> {
    panic!("interactive OAuth must not run for a recovered home marker")
}

static GATED_COMPLETER_READY: AtomicBool = AtomicBool::new(false);
static GATED_COMPLETER_RELEASE: AtomicBool = AtomicBool::new(false);
static RACE_COMPLETER_STARTED: AtomicBool = AtomicBool::new(false);
static RACE_COMPLETER_RELEASE: AtomicBool = AtomicBool::new(false);

static COMPLETER_SYNC_GLOBALS: Mutex<()> = Mutex::new(());

struct CompleterSyncGuard {
    _lock: MutexGuard<'static, ()>,
}

impl CompleterSyncGuard {
    fn acquire() -> Self {
        let lock = COMPLETER_SYNC_GLOBALS.lock().expect("completer sync");
        GATED_COMPLETER_READY.store(false, Ordering::SeqCst);
        GATED_COMPLETER_RELEASE.store(false, Ordering::SeqCst);
        RACE_COMPLETER_STARTED.store(false, Ordering::SeqCst);
        RACE_COMPLETER_RELEASE.store(false, Ordering::SeqCst);
        Self { _lock: lock }
    }
}

impl Drop for CompleterSyncGuard {
    fn drop(&mut self) {
        GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
        RACE_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    }
}

const COMPLETER_SYNC_WAIT: Duration = Duration::from_secs(5);

fn wait_for_completer_flag(flag: &AtomicBool) {
    let deadline = std::time::Instant::now() + COMPLETER_SYNC_WAIT;
    while !flag.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for completer synchronization");
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn gated_completer(home: &Path) -> crate::error::Result<()> {
    GATED_COMPLETER_READY.store(true, Ordering::SeqCst);
    while !GATED_COMPLETER_RELEASE.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    write_oauth_files(home)
}

#[test]
fn ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry.account(PROVIDER_ID, "work").expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry.selected(PROVIDER_ID).expect("selected").is_none());
}

#[test]
fn idempotency_replay_returns_same_handle_without_second_pending_row() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let first = service
        .start(start_request("work", "same-key"), &adapter)
        .expect("first start");
    let second = service
        .start(start_request("work", "same-key"), &adapter)
        .expect("replay");
    assert_eq!(first.handle, second.handle);
    assert_eq!(first.binding, second.binding);
    wait_for_state(&runtime, &service, &first, LoginState::Ready);
    let rows: Vec<_> = registry
        .load()
        .expect("load")
        .into_iter()
        .filter(|row| row.id == "work")
        .collect();
    assert_eq!(rows.len(), 1);
}

#[test]
fn idempotency_mismatch_is_refused_without_extra_pending_row() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    service
        .start(start_request("work", "same-key"), &adapter)
        .expect("start");
    let mut replay = start_request("work", "same-key");
    replay.label = "different-label".to_string();
    assert!(service.start(replay, &adapter).is_err());
    assert_eq!(
        registry
            .load()
            .expect("load")
            .into_iter()
            .filter(|row| row.id == "work")
            .count(),
        1
    );
}

#[test]
fn concurrent_idempotency_duplicate_start_is_serialized() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let service = Arc::new(service);
    let adapter = Arc::new(adapter);
    let barrier = Arc::new(Barrier::new(2));
    let request = start_request("work", "concurrent-key");
    let mut handles = Vec::new();
    for _ in 0..2 {
        let service = Arc::clone(&service);
        let adapter = Arc::clone(&adapter);
        let barrier = Arc::clone(&barrier);
        let request = request.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            service.start(request, adapter.as_ref())
        }));
    }
    let first = handles.pop().expect("thread").join().expect("join");
    let second = handles.pop().expect("thread").join().expect("join");
    match (first, second) {
        (Ok(left), Ok(right)) => assert_eq!(left.handle, right.handle),
        (Ok(_), Err(crate::error::Error::AccountAuthorityBusy { .. }))
        | (Err(crate::error::Error::AccountAuthorityBusy { .. }), Ok(_)) => {}
        (Err(left), Err(right)) => panic!("both failed: {left:?} {right:?}"),
        other => panic!("unexpected concurrent login results: {other:?}"),
    }
    let _ = runtime;
}

#[test]
fn failed_login_leaves_recoverable_pending_row_and_terminal_state() {
    let (_dir, adapter, registry) = oauth_adapter(fail_oauth);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-fail"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Failed);
    let status = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_eq!(status.state, LoginState::Failed);
    let reason = status.failure_reason.expect("reason");
    assert!(!reason.contains("FAKE-"));
    assert!(!reason.contains("/tmp/secret"));
    let row = registry.account(PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry.account(PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn cancel_does_not_prematurely_report_cancelled_before_oauth_finishes() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(gated_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-gated-cancel"), &adapter)
        .expect("start");
    wait_for_completer_flag(&GATED_COMPLETER_READY);
    let mid = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(mid.state, LoginState::Cancelled);
    assert_ne!(mid.state, LoginState::Ready);
    GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
}

fn race_completer(home: &Path) -> crate::error::Result<()> {
    RACE_COMPLETER_STARTED.store(true, Ordering::SeqCst);
    while !RACE_COMPLETER_RELEASE.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    write_oauth_files(home)
}

#[test]
fn cancel_vs_ready_race_reports_ready_after_commit() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(race_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-race"), &adapter)
        .expect("start");
    wait_for_completer_flag(&RACE_COMPLETER_STARTED);
    let mid = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(mid.state, LoginState::Ready);
    RACE_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let final_status = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel after ready");
    assert_eq!(final_status.state, LoginState::Ready);
}

#[test]
fn validate_start_request_accepts_gemini_codex_claude_grok_cursor_and_github_copilot() {
    for provider_id in [
        "gemini-cli",
        "codex-cli",
        "claude-code",
        "grok-cli",
        "cursor",
        "github-copilot",
    ] {
        let mut request = start_request("work", "key");
        request.provider_id = provider_id.to_string();
        assert!(
            super::validate_start_request(&request).is_ok(),
            "{provider_id} must be allow-listed"
        );
    }
}

#[test]
fn github_copilot_login_start_is_not_implemented() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    let mut request = start_request("work", "key");
    request.provider_id = "github-copilot".to_string();
    let error = service.start(request, &adapter).expect_err("start");
    assert!(
        matches!(error, crate::error::Error::NotImplemented("login.start")),
        "github-copilot login.start must be NotImplemented, not {error:?}"
    );
}

#[test]
fn claude_cursor_and_grok_start_with_gemini_adapter_is_unknown_provider() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    for provider_id in ["claude-code", "cursor", "grok-cli"] {
        let mut request = start_request("work", "key");
        request.provider_id = provider_id.to_string();
        assert!(
            matches!(
                service.start(request, &adapter),
                Err(crate::error::Error::UnknownProvider(id)) if id == provider_id
            ),
            "{provider_id} must not start Gemini OAuth"
        );
    }
}

#[test]
fn claude_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = claude_oauth_adapter(write_claude_oauth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(claude_start_request("work", "key-claude-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry
        .account(CLAUDE_PROVIDER_ID, "work")
        .expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(CLAUDE_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn codex_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = codex_oauth_adapter(write_codex_auth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(codex_start_request("work", "key-codex-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry
        .account(CODEX_PROVIDER_ID, "work")
        .expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(CODEX_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn codex_oauth_cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = codex_cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(codex_start_request("work", "key-codex-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry
        .account(CODEX_PROVIDER_ID, "work")
        .expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn grok_oauth_ready_completes_registry_row_without_changing_selection() {
    let (_dir, adapter, registry) = grok_oauth_adapter(write_grok_auth_fixture);
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(grok_start_request("work", "key-grok-ready"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let row = registry.account(GROK_PROVIDER_ID, "work").expect("account");
    assert_eq!(row.state, StoredAccountState::Complete);
    assert!(!row.is_selected);
    assert!(registry
        .selected(GROK_PROVIDER_ID)
        .expect("selected")
        .is_none());
}

#[test]
fn grok_oauth_cancelled_login_confirmed_by_owned_async_oauth_fixture() {
    let (_dir, adapter, registry) = grok_cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start_pending_oauth(grok_start_request("work", "key-grok-cancel"), &adapter)
        .expect("start");
    service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    let row = registry.account(GROK_PROVIDER_ID, "work").expect("pending");
    assert_eq!(row.state, StoredAccountState::Pending);
}

#[test]
fn unknown_handle_cancel_reports_unknown_without_registry_mutation() {
    let (_dir, _adapter, registry) = oauth_adapter(write_oauth_files);
    let (_runtime, service) = service(&registry);
    let binding = LoginAccountBinding {
        provider_id: PROVIDER_ID.to_string(),
        account_id: "missing".to_string(),
        account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
    };
    let handle = crate::login::LoginHandle("unknown-handle".to_string());
    let status = service.cancel(&handle, &binding).expect("cancel");
    assert_eq!(status.state, LoginState::Unknown);
    assert!(registry.load().expect("load").is_empty());
}

#[test]
fn cancel_after_ready_reports_ready() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-ready-cancel"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    let status = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_eq!(status.state, LoginState::Ready);
}

#[test]
fn active_login_blocks_delete_until_async_login_settles() {
    let _sync = CompleterSyncGuard::acquire();
    let (_dir, adapter, registry) = oauth_adapter(gated_completer);
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-delete-block"), &adapter)
        .expect("start");
    wait_for_completer_flag(&GATED_COMPLETER_READY);
    assert!(registry.begin_delete(PROVIDER_ID, "work").is_err());
    GATED_COMPLETER_RELEASE.store(true, Ordering::SeqCst);
    wait_for_state(&runtime, &service, &started, LoginState::Ready);
    registry
        .begin_delete(PROVIDER_ID, "work")
        .expect("delete after settle");
}

#[test]
fn service_drop_leaves_unknown_status_without_aborting_inflight_writer() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service(&registry);
    let started = service
        .start(start_request("work", "key-drop"), &adapter)
        .expect("start");
    drop(service);
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        runtime.handle().clone(),
    );
    let status = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_eq!(status.state, LoginState::Unknown);
}

#[test]
fn unfinished_expiry_signals_cancel_and_retains_handle_until_settled() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (runtime, service) = service_with_retain(&registry, Duration::from_millis(400));
    let started = service
        .start(start_request("work", "key-expiry"), &adapter)
        .expect("start");
    runtime.block_on(async { tokio::time::sleep(Duration::from_millis(450)).await });
    let mid = service
        .status(&started.handle, &started.binding)
        .expect("status");
    assert_ne!(mid.state, LoginState::Unknown);
    let cancel = service
        .cancel(&started.handle, &started.binding)
        .expect("cancel");
    assert_ne!(cancel.state, LoginState::Unknown);
    wait_for_state(&runtime, &service, &started, LoginState::Cancelled);
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
}

#[test]
fn recovered_valid_home_marker_completes_without_oauth_completer() {
    let (_dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let (runtime, service) = service(&registry);
    let first = service
        .start(start_request("work", "key-first"), &adapter)
        .expect("start");
    wait_for_state(&runtime, &service, &first, LoginState::Ready);
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
    registry.finish_delete(PROVIDER_ID, "work").expect("finish");
    let adapter = adapter.with_oauth_completer(panic_if_oauth_runs);
    let second = service
        .start(start_request("work", "key-recover"), &adapter)
        .expect("recover");
    wait_for_state(&runtime, &service, &second, LoginState::Ready);
    assert!(registry.selected(PROVIDER_ID).expect("selected").is_none());
}

#[cfg(unix)]
#[test]
fn corrupt_oauth_marker_prepare_is_fail_closed() {
    use std::os::unix::fs::symlink;
    let (dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let account = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("pending");
    let data = dir.path().join("data");
    let home = crate::providers::managed_account_dir(&data, PROVIDER_ID, "work");
    std::fs::create_dir_all(home.join(".gemini")).expect("dir");
    symlink(home.as_path(), home.join(".gemini/oauth_creds.json")).expect("symlink");
    assert!(adapter.prepare_pending_oauth_home(&account).is_err());
}

#[test]
fn stale_incarnation_commit_with_material_is_outcome_unknown() {
    let (dir, adapter, registry) = oauth_adapter(write_oauth_files);
    let data = dir.path().join("data");
    let first = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    let home = crate::providers::managed_account_dir(&data, PROVIDER_ID, "work");
    std::fs::create_dir_all(home.join(".gemini")).expect("dir");
    crate::providers::gemini_oauth::write_fake_oauth_home(&home, None).expect("marker");
    registry.begin_delete(PROVIDER_ID, "work").expect("delete");
    registry.finish_delete(PROVIDER_ID, "work").expect("finish");
    let second = registry
        .begin_add(
            PROVIDER_ID,
            "work",
            "Work",
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        )
        .expect("readd");
    assert!(matches!(
        registry.complete_pending_if_incarnation_matches(
            PROVIDER_ID,
            "work",
            &first.account_incarnation,
            AuthKind::OAuth,
            crate::model::StoredAccountMaterial::VendorHome,
        ),
        Err(crate::error::Error::StaleAccount { .. })
    ));
    assert!(home.join(".gemini/oauth_creds.json").is_file());
    assert_ne!(second.account_incarnation, first.account_incarnation);

    assert!(matches!(
        super::commit_managed_login_after_oauth(
            &registry,
            &adapter as &dyn ProviderAdapter,
            &home,
            &first,
        ),
        super::ManagedLoginCommitOutcome::OutcomeUnknown
    ));
    assert_eq!(
        registry
            .account(PROVIDER_ID, "work")
            .expect("replacement row")
            .state,
        StoredAccountState::Pending
    );
}

#[test]
fn caller_managed_url_is_bound_to_handle_incarnation_and_live_deadline() {
    let (_dir, adapter, registry) = cancel_driver_adapter();
    let (_runtime, service) = service(&registry);
    let status = service
        .start_with_browser_mode(
            start_request("handoff", "handoff-key"),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("start");
    let operation = Arc::clone(
        service
            .inner
            .lock()
            .expect("inner")
            .operations
            .get(&status.handle)
            .expect("operation"),
    );
    let handoff = operation.url_handoff();
    let publish = || ActiveLoginAuthorization {
        public: LoginAuthorization {
            authorization_url: "https://accounts.google.com/o/oauth2/v2/auth?state=FAKE-handoff"
                .into(),
            expires_at_unix_ms: None,
        },
        valid_until: std::time::Instant::now() + Duration::from_secs(5),
    };
    assert!(handoff.publish(publish()));
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("bound URL")
        .is_some());
    let mut wrong = status.binding.clone();
    wrong.account_incarnation = "fedcba9876543210fedcba9876543210".into();
    assert!(service.authorization(&status.handle, &wrong).is_err());
    let unknown = serde_json::from_str("\"unrecognized-handle\"").expect("handle");
    assert!(service
        .authorization(&unknown, &status.binding)
        .expect("unknown")
        .is_none());
    assert!(
        service
            .start(start_request("handoff", "handoff-key"), &adapter)
            .is_err(),
        "idempotent replay may not change browser ownership"
    );
    operation
        .state
        .lock()
        .expect("state")
        .authorization
        .as_mut()
        .expect("URL")
        .valid_until = std::time::Instant::now();
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("expired URL")
        .is_none());
    assert!(handoff.publish(publish()));
    service
        .cancel(&status.handle, &status.binding)
        .expect("cancel");
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("cancelled URL")
        .is_none());
    assert!(
        !handoff.publish(publish()),
        "late publication after cancellation refused"
    );
}

#[test]
fn caller_managed_url_is_removed_for_every_terminal_outcome_and_producer_drop() {
    for terminal in ["ready", "failed", "cancelled", "unknown", "drop"] {
        let (_dir, adapter, registry) = cancel_driver_adapter();
        let (_runtime, service) = service(&registry);
        let status = service
            .start_with_browser_mode(
                start_request("handoff", "handoff-key"),
                &adapter,
                LoginBrowserMode::CallerManaged,
            )
            .expect("start");
        let operation = Arc::clone(
            service
                .inner
                .lock()
                .expect("inner")
                .operations
                .get(&status.handle)
                .expect("operation"),
        );
        let handoff = operation.url_handoff();
        assert!(handoff.publish(ActiveLoginAuthorization {
            public: LoginAuthorization {
                authorization_url:
                    "https://accounts.google.com/o/oauth2/v2/auth?state=FAKE-terminal".into(),
                expires_at_unix_ms: None
            },
            valid_until: std::time::Instant::now() + Duration::from_secs(5),
        }));
        assert!(service
            .authorization(&status.handle, &status.binding)
            .expect("URL")
            .is_some());
        match terminal {
            "ready" => operation.mark_ready(),
            "failed" => operation.mark_failed("fixture failure".into()),
            "cancelled" => operation.mark_cancelled(),
            "unknown" => operation.mark_commit_outcome_unknown(),
            "drop" => drop(handoff),
            _ => unreachable!(),
        }
        assert!(service
            .authorization(&status.handle, &status.binding)
            .expect("terminal URL")
            .is_none());
    }
}

fn native_authorization_fixture(provider: &str) -> String {
    let (endpoint, callback) = match provider {
        "codex-cli" => (
            "https://auth.openai.com/oauth/authorize",
            "http://localhost:1455/auth/callback",
        ),
        "grok-cli" => (
            "https://auth.x.ai/oauth2/authorize",
            "http://127.0.0.1:32123/callback",
        ),
        "gemini-cli" => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "http://127.0.0.1:32123/oauth2callback",
        ),
        _ => unreachable!(),
    };
    let mut url = reqwest::Url::parse(endpoint).expect("fixture endpoint");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", "fixture-client"),
        ("redirect_uri", callback),
        ("state", "fixture-state"),
        ("code_challenge_method", "S256"),
        (
            "code_challenge",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ]);
    url.to_string()
}

#[test]
fn native_handoff_accepts_only_official_pkce_authorization_without_secret_fields() {
    for provider in ["codex-cli", "grok-cli", "gemini-cli"] {
        let url = native_authorization_fixture(provider);
        assert_eq!(
            vendor_authorization_url(provider, &format!("  {url}")),
            Some(url.clone())
        );
        for field in [
            "code",
            "access_token",
            "refresh_token",
            "id_token",
            "client_secret",
            "code_verifier",
        ] {
            assert!(vendor_authorization_url(
                provider,
                &format!("{url}&{field}=FAKE-private-material")
            )
            .is_none());
        }
        assert!(vendor_authorization_url(provider, &url.replace("https://", "http://")).is_none());
        assert!(
            vendor_authorization_url(provider, &format!("{url}#FAKE-private-fragment")).is_none()
        );
        assert!(vendor_authorization_url(provider, &url.replace("S256", "plain")).is_none());
        let mut hostile_redirect = reqwest::Url::parse(&url).expect("URL");
        let pairs: Vec<_> = hostile_redirect
            .query_pairs()
            .into_owned()
            .map(|(key, value)| {
                let value = if key == "redirect_uri" {
                    "https://example.invalid/callback".to_string()
                } else {
                    value
                };
                (key, value)
            })
            .collect();
        hostile_redirect
            .query_pairs_mut()
            .clear()
            .extend_pairs(pairs);
        assert!(vendor_authorization_url(provider, hostile_redirect.as_str()).is_none());
        let wrong_provider = if provider == "codex-cli" {
            "grok-cli"
        } else {
            "codex-cli"
        };
        assert!(vendor_authorization_url(wrong_provider, &url).is_none());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn native_handoff_discards_raw_output_and_cancels_only_its_owned_fixture_child() {
    let url = native_authorization_fixture("codex-cli");
    let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
    let handoff = LoginUrlHandoff::new(move |authorization| {
        published_tx
            .send(authorization.map(|value| value.public.authorization_url))
            .is_ok()
    });
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut command = std::process::Command::new("/bin/sh");
    command.args([
        "-c", "test \"$BROWSER\" = /bin/true || exit 7; printf 'FAKE-BEARER-PRIVATE\\n'; printf 'FAKE-CODE-PRIVATE\\n%s\\n' \"$1\" >&2; exec sleep 30",
        "owned-native-login-fixture", &url,
    ]);
    let task = tokio::spawn(run_vendor_oauth_handoff(
        command,
        "codex-cli",
        cancel_rx,
        handoff,
    ));
    let published = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
        .await
        .expect("bounded publication")
        .expect("publication");
    assert_eq!(published, Some(url));
    cancel_tx.send(true).expect("owned cancel");
    let result = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("bounded owned-child cancellation")
        .expect("task");
    assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
    assert_eq!(
        published_rx.recv().await,
        Some(None),
        "producer drop invalidates URL"
    );
    assert!(
        published_rx.recv().await.is_none(),
        "raw output never entered the handoff"
    );
}

fn cursor_authorization_fixture() -> String {
    format!(
        "https://cursor.com/loginDeepControl?challenge={}&uuid=01234567-89ab-4cde-8fab-0123456789ab&mode=login&redirectTarget=cli",
        "A".repeat(43),
    )
}

#[test]
fn cursor_handoff_accepts_only_public_native_cli_challenge_requests() {
    let url = cursor_authorization_fixture();
    assert_eq!(vendor_authorization_url("cursor", &url), Some(url.clone()));
    assert_eq!(
        vendor_authorization_url(
            "cursor",
            &format!("Open a browser and navigate to this link: {url}")
        ),
        Some(url.clone()),
    );
    for rejected in [
        url.replace("https://", "http://"),
        url.replace("cursor.com", "cursor.com.example.invalid"),
        url.replace("cursor.com", "auth.cursor.com"),
        url.replace("cursor.com", "owner@cursor.com"),
        url.replace("cursor.com", "cursor.com:444"),
        url.replace("/loginDeepControl", "/callback"),
        url.replace("mode=login", "mode=other"),
        url.replace("redirectTarget=cli", "redirectTarget=editor"),
        url.replace("&mode=login", ""),
        url.replace("01234567-89ab-4cde-8fab-0123456789ab", "not-a-uuid"),
        url.replace("-4cde-", "-1cde-"),
        url.replace("-8fab-", "-0fab-"),
        url.replace(&"A".repeat(43), &"A".repeat(42)),
        url.replace(&"A".repeat(43), &"!".repeat(43)),
        format!("{url}#private-fragment"),
        format!("{url}&uuid=01234567-89ab-4cde-8fab-0123456789ab"),
        format!("{url}&redirectTarget=https://example.invalid"),
        format!("{url}&supportsSelectedTeamLogin=true"),
        format!("unrecognized output {url}"),
        format!("{url}\x1b[0m"),
    ] {
        assert!(vendor_authorization_url("cursor", &rejected).is_none());
    }
    for secret in [
        "verifier",
        "code",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
    ] {
        assert!(
            vendor_authorization_url("cursor", &format!("{url}&{secret}=FAKE-private")).is_none()
        );
    }
    assert!(
        vendor_authorization_url("cursor", &native_authorization_fixture("codex-cli")).is_none()
    );
    assert!(vendor_authorization_url("codex-cli", &url).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn cursor_native_handoff_reads_separate_output_channels_and_reaps_on_cancel() {
    for channel in ["stdout", "stderr"] {
        let url = cursor_authorization_fixture();
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = std::process::Command::new("/bin/sh");
        command.args([
            "-c",
            "printf 'FAKE-PRIVATE-STDERR\\n' >&2; printf 'FAKE-PRIVATE-STDOUT\\n'; if test \"$2\" = stderr; then printf 'Open a browser and navigate to this link: %s\\n' \"$1\" >&2; else printf 'Open a browser and navigate to this link: %s\\n' \"$1\"; fi; exec sleep 30",
            "owned-cursor-login-fixture", &url, channel,
        ]);
        let task = tokio::spawn(run_vendor_oauth_handoff(
            command, "cursor", cancel_rx, handoff,
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
                .await
                .expect("bounded URL"),
            Some(Some(url)),
        );
        cancel_tx.send(true).expect("cancel owned child");
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("bounded kill and reap")
            .expect("task");
        assert!(matches!(result, Err(OAuthLoginRunError::Cancelled)));
        assert_eq!(published_rx.recv().await, Some(None));
        assert!(
            published_rx.recv().await.is_none(),
            "raw output was never published"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn cursor_caller_managed_operation_binds_native_url_and_refuses_stale_or_late_actions() {
    use crate::providers::cursor::CursorAdapter;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("owned fixture");
    let root = std::fs::canonicalize(dir.path()).expect("fresh trusted root");
    let data = root.join("data");
    let cwd = root.join("workspace");
    std::fs::create_dir(&cwd).expect("workspace");
    let program = root.join("inert-cursor-login");
    let url = cursor_authorization_fixture();
    std::fs::write(&program, format!(
        "#!/bin/sh\ntest \"$1\" = login && test \"$NO_OPEN_BROWSER\" = 1 && test \"$BROWSER\" = /bin/true && test \"$AGENT_CLI_CREDENTIAL_STORE\" = file && test \"$CURSOR_CONFIG_DIR\" = \"$HOME/.cursor\" && test -z \"${{CURSOR_API_KEY+x}}\" || exit 7\nprintf 'FAKE-PRIVATE-NOT-A-URL\\n' >&2\nprintf 'Open a browser and navigate to this link: %s\\n' '{url}'\nexec sleep 30\n",
    )).expect("inert script, no provider or credential writes");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
        .expect("owned executable");
    let adapter = CursorAdapter::default()
        .with_data_dir(&data)
        .with_working_directory(&cwd)
        .with_program(program);
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        tokio::runtime::Handle::current(),
    );
    let request = LoginStartRequest {
        provider_id: "cursor".into(),
        ..start_request("handoff", "cursor-handoff")
    };
    let status = service
        .start_pending_oauth_with_browser_mode(
            request.clone(),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("Cursor caller-managed start");
    let authorization = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(value) = service
                .authorization(&status.handle, &status.binding)
                .expect("bound action")
            {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("actual adapter stdout reached operation");
    assert_eq!(authorization.authorization_url, url);
    assert!(authorization.expires_at_unix_ms.is_some());
    let public_status = service
        .status(&status.handle, &status.binding)
        .expect("bound live status");
    assert!(!format!("{public_status:?}").contains("cursor.com"));
    let replay = service
        .start_pending_oauth_with_browser_mode(
            request.clone(),
            &adapter,
            LoginBrowserMode::CallerManaged,
        )
        .expect("same-mode idempotency");
    assert_eq!(replay.handle, status.handle);
    assert!(
        service.start_pending_oauth(request, &adapter).is_err(),
        "automatic replay cannot steal browser ownership"
    );
    let mut stale = status.binding.clone();
    stale.account_incarnation = "stale-incarnation".into();
    assert!(service.authorization(&status.handle, &stale).is_err());
    assert!(service.cancel(&status.handle, &stale).is_err());
    let unknown = serde_json::from_str("\"stale-cursor-handle\"").expect("opaque handle");
    assert!(service
        .authorization(&unknown, &status.binding)
        .expect("unknown handle")
        .is_none());
    let operation = Arc::clone(
        service
            .inner
            .lock()
            .expect("inner")
            .operations
            .get(&status.handle)
            .expect("operation"),
    );
    operation
        .state
        .lock()
        .expect("state")
        .authorization
        .as_mut()
        .expect("URL")
        .valid_until = std::time::Instant::now();
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("expired")
        .is_none());
    service
        .cancel(&status.handle, &status.binding)
        .expect("cancel");
    assert!(service
        .authorization(&status.handle, &status.binding)
        .expect("cancelled")
        .is_none());
    let late = operation.url_handoff();
    assert!(!late.publish(ActiveLoginAuthorization {
        public: LoginAuthorization {
            authorization_url: url,
            expires_at_unix_ms: None
        },
        valid_until: std::time::Instant::now() + Duration::from_secs(5),
    }));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if service
                .status(&status.handle, &status.binding)
                .expect("status")
                .state
                == LoginState::Cancelled
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("owned child reaped before terminal cancellation");
    assert_eq!(
        registry
            .account("cursor", "handoff")
            .expect("pending account")
            .state,
        StoredAccountState::Pending
    );
    assert!(
        !data
            .join("accounts/cursor/handoff/.cursor/auth.json")
            .exists(),
        "fixture never manufactures authentication"
    );
}

#[tokio::test]
async fn authority_login_port_carries_cursor_caller_mode_without_starting_a_provider() {
    use crate::account_authority::{GeminiLoginPort, LoginPort};
    use crate::providers::cursor::CursorAdapter;

    let dir = tempfile::tempdir().expect("owned fixture");
    let root = std::fs::canonicalize(dir.path()).expect("fresh trusted root");
    let data = root.join("data");
    let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data));
    let service = LoginService::new(
        StoredAccountRegistry::new(registry.metadata_path().to_path_buf()),
        tokio::runtime::Handle::current(),
    );
    let cursor = CursorAdapter::with_home(&root)
        .with_data_dir(&data)
        .with_working_directory(&root)
        .with_test_oauth_watch_cancel_driver();
    let port = GeminiLoginPort::new(
        service,
        GeminiCliAdapter::default(),
        ClaudeCodeAdapter::default(),
    )
    .with_cursor_adapter(cursor);
    let request = LoginStartRequest {
        provider_id: "cursor".into(),
        ..start_request("port-handoff", "cursor-port-handoff")
    };
    let status = port
        .start_with_browser_mode(request.clone(), LoginBrowserMode::CallerManaged)
        .expect("concrete authority port admits Cursor owner-managed mode");
    assert_eq!(status.binding.provider_id, "cursor");
    assert_eq!(status.binding.account_id, "port-handoff");
    assert_eq!(status.state, LoginState::WaitingForUser);
    assert!(port
        .authorization(&status.handle, &status.binding)
        .expect("no invented URL")
        .is_none());
    assert_eq!(
        port.start_with_browser_mode(request.clone(), LoginBrowserMode::CallerManaged)
            .expect("same-mode replay")
            .handle,
        status.handle,
    );
    assert!(
        port.start(request).is_err(),
        "automatic replay cannot change browser ownership"
    );
    let mut stale = status.binding.clone();
    stale.account_incarnation = "stale-incarnation".into();
    assert!(port.cancel(&status.handle, &stale).is_err());
    port.cancel(&status.handle, &status.binding)
        .expect("owned cancel");
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if port
                .status(&status.handle, &status.binding)
                .expect("bound status")
                .state
                == LoginState::Cancelled
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("inert driver honours cancellation");
    assert_eq!(
        registry
            .account("cursor", "port-handoff")
            .expect("pending row")
            .state,
        StoredAccountState::Pending
    );
}
