use super::*;
use crate::workbench::Operation as CliOperation;
use serde_json::json;
use std::{collections::VecDeque, path::Path};

struct FakeCli(VecDeque<(CliOperation, Result<Vec<u8>>)>);
impl Cli for FakeCli {
    fn run(&mut self, executable: &Path, operation: CliOperation) -> Result<Vec<u8>> {
        assert_eq!(
            executable,
            Path::new("C:/fixture/orca/resources/bin/orca.exe")
        );
        let (expected, response) = self.0.pop_front().expect("unexpected CLI invocation");
        assert_eq!(expected, operation);
        response
    }
}
impl Drop for FakeCli {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.0.is_empty(), "all expected operations consumed");
        }
    }
}
fn bytes(value: Value) -> Result<Vec<u8>> {
    Ok(
        serde_json::to_vec(&json!({"ok":true,"result":value,"runtimeToken":"FIXTURE-SECRET"}))
            .unwrap(),
    )
}
fn block(selected: Option<&str>) -> Value {
    json!({"accounts":[
        {"id":"private-id-1","displayName":"Work","email":"fixture@example.invalid","workspaceLabel":"Team One","needsSignIn":false,"credentials":"FIXTURE-SECRET","usage":{"private":"FIXTURE-SECRET"}},
        {"id":"private-id-2","displayName":"Personal","email":"fixture@example.invalid","workspaceLabel":"Team Two","needsSignIn":false}
    ],"activeAccountId":selected,"activeAccountIdsByRuntime":{"host":selected,"wsl":{"Ubuntu":"unrelated-wsl-id"}},"systemAccount":{"email":"DO-NOT-PROJECT"}})
}
fn list(provider: Provider) -> CliOperation {
    CliOperation::Accounts(Operation::List(provider))
}
fn select(provider: Provider, id: &str) -> CliOperation {
    CliOperation::Accounts(Operation::Select(provider, id.into()))
}
fn service(steps: Vec<(CliOperation, Result<Vec<u8>>)>) -> Service {
    Service {
        cli: Box::new(FakeCli(steps.into())),
        sign_in: Box::new(RejectSignIn),
        runtimes: vec![Runtime {
            choice: RuntimeChoice {
                id: "fixture-runtime".into(),
                label: "Fixture".into(),
            },
            executable: "C:/fixture/orca/resources/bin/orca.exe".into(),
        }],
        retained: vec![],
        sequence: 0,
    }
}
struct RejectSignIn;
impl sign_in::Launcher for RejectSignIn {
    fn open(&mut self, _: &Path, _: sign_in::Action) -> Result<()> {
        panic!("unexpected sign-in handoff")
    }
}

type Handoffs = Arc<Mutex<Vec<(std::path::PathBuf, sign_in::Action)>>>;
struct FakeSignIn {
    calls: Handoffs,
    fail: bool,
}
impl sign_in::Launcher for FakeSignIn {
    fn open(&mut self, executable: &Path, action: sign_in::Action) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push((executable.to_owned(), action));
        if self.fail {
            Err(workbench::error(
                "signInUnavailable",
                "Static fixture error",
            ))
        } else {
            Ok(())
        }
    }
}
#[test]
fn explicit_sign_in_handoffs_are_provider_scoped_and_never_saved_account_results() {
    for provider in [
        Provider::Claude,
        Provider::Codex,
        Provider::Opencode,
        Provider::Devin,
        Provider::Antigravity,
    ] {
        let mut service = service(vec![version()]);
        let calls = Arc::new(Mutex::new(vec![]));
        service.sign_in = Box::new(FakeSignIn {
            calls: calls.clone(),
            fail: false,
        });
        let opened = service.open_sign_in("fixture-runtime", provider).unwrap();
        assert_eq!(opened.provider, provider);
        let action = sign_in::Action::for_provider(provider);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, action);
        if provider == Provider::Antigravity {
            assert_eq!(calls[0].0, Path::new("C:/fixture/orca/Orca.exe"));
            assert!(action.args().is_empty());
            assert_eq!(opened.destination, SignInDestination::OrcaApp);
        } else {
            assert_eq!(
                calls[0].0,
                Path::new("C:/fixture/orca/resources/bin/orca.exe")
            );
            assert_eq!(
                action.args(),
                ["account", "add", "--agent", provider.argument()]
            );
            assert_eq!(opened.destination, SignInDestination::NativeConsole);
        }
        assert!(service.retained.is_empty());
        let json = serde_json::to_value(opened).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 2);
        assert!(json.get("choices").is_none());
        assert!(json.get("accountId").is_none());
    }
    for raw in [
        "\"gemini\"",
        "\"claude --answer token=secret\"",
        "\"orca://settings\"",
    ] {
        assert!(serde_json::from_str::<Provider>(raw).is_err());
    }
}
#[test]
fn sign_in_rechecks_version_rejects_unknown_installations_and_consumes_stale_choices() {
    let mut unknown = service(vec![]);
    assert!(unknown
        .open_sign_in("untrusted.exe", Provider::Claude)
        .is_err());
    let mut wrong = service(vec![(CliOperation::Version, Ok(b"1.4.283\n".to_vec()))]);
    assert!(wrong
        .open_sign_in("fixture-runtime", Provider::Codex)
        .is_err());
    for fail in [false, true] {
        let mut service = service(vec![
            version(),
            (list(Provider::Claude), bytes(block(None))),
            version(),
        ]);
        let old = service.list("fixture-runtime", Provider::Claude).unwrap();
        let calls = Arc::new(Mutex::new(vec![]));
        service.sign_in = Box::new(FakeSignIn {
            calls: calls.clone(),
            fail,
        });
        assert_eq!(
            service
                .open_sign_in("fixture-runtime", Provider::Codex)
                .is_err(),
            fail
        );
        assert_eq!(
            service.select(&old.choices[1].handle).err().unwrap(),
            stale()
        );
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "no automatic retry or account listing"
        );
    }
}
#[test]
fn production_registry_keeps_account_state_and_all_existing_handlers() {
    // Inspect the actual production registry, also compiled by desktop cargo check.
    // This runs in the headless fixture suite without constructing a GUI or authority.
    let source = include_str!("commands.rs");
    let setup = source
        .split(".setup(|app| {")
        .nth(1)
        .unwrap()
        .split(".invoke_handler(")
        .next()
        .unwrap();
    for state in [
        "WorkbenchState::default()",
        "OrcaAccountsState::default()",
        "ManagedLaunchService::new(account_authority()?)",
        "build_managed_login_service(account_authority()?)",
    ] {
        assert!(setup.contains(state), "missing managed state: {state}");
    }
    let handler = source
        .split("tauri::generate_handler![")
        .nth(1)
        .unwrap()
        .split("])")
        .next()
        .unwrap();
    for command in [
        "orca_accounts_commands::orca_accounts_runtimes",
        "orca_accounts_commands::orca_accounts_list",
        "orca_accounts_commands::orca_accounts_select",
        "orca_accounts_commands::orca_accounts_open_sign_in",
        "workbench_commands::workbench_runtimes",
        "workbench_commands::workbench_connect",
        "workbench_commands::workbench_projects",
        "workbench_commands::workbench_worktrees",
        "workbench_commands::workbench_enter",
        "list_providers",
        "list_accounts",
        "add_account",
        "activate_account",
        "delete_account",
        "launch_provider",
        "launch_status",
        "launch_cancel",
        "list_quota",
        "list_route_rules",
        "replace_route_rules",
        "start_relay",
        "stop_relay",
        "relay_status",
        "login_commands::login_start",
        "login_commands::login_status",
        "login_commands::login_cancel",
        "login_commands::login_open_authorization",
        "observe_commands::observe_account",
        "observe_commands::selected_account_binding",
    ] {
        assert!(
            handler
                .lines()
                .any(|line| line.trim().trim_end_matches(',') == command),
            "missing production handler: {command}"
        );
    }
}
fn version() -> (CliOperation, Result<Vec<u8>>) {
    (CliOperation::Version, Ok(b"1.4.282\r\n".to_vec()))
}
#[test]
fn exact_fixed_account_vocabulary_never_routes_to_environment_or_accepts_raw_selectors() {
    for provider in [
        Provider::Claude,
        Provider::Codex,
        Provider::Opencode,
        Provider::Devin,
        Provider::Antigravity,
    ] {
        assert_eq!(
            Operation::List(provider).args(),
            ["account", "list", "--agent", provider.argument(), "--json"]
        );
        assert_eq!(
            Operation::Select(provider, "saved-id".into()).args(),
            [
                "account",
                "select",
                "--agent",
                provider.argument(),
                "--account",
                "saved-id",
                "--json"
            ]
        );
    }
    assert!(serde_json::from_str::<Provider>("\"claude --environment remote\"").is_err());
    let mut service = service(vec![]);
    assert_eq!(service.select("system").err().unwrap(), stale());
    assert_eq!(service.select("private-id-1").err().unwrap(), stale());
    assert!(service.list("C:/untrusted.exe", Provider::Claude).is_err());
}
#[test]
fn projects_only_safe_metadata_and_opaque_handles_then_confirms_by_readback() {
    let provider = Provider::Codex;
    let mut service = service(vec![
        version(),
        (list(provider), bytes(block(None))),
        (list(provider), bytes(block(None))),
        (
            select(provider, "private-id-2"),
            bytes(block(Some("private-id-2"))),
        ),
        (list(provider), bytes(block(Some("private-id-2")))),
    ]);
    let before = service.list("fixture-runtime", provider).unwrap();
    assert_eq!(
        before.selected_handle,
        Some(before.choices[0].handle.clone())
    );
    assert!(before.choices[0].is_system);
    let encoded = serde_json::to_string(&before).unwrap();
    for private in [
        "private-id",
        "FIXTURE-SECRET",
        "DO-NOT-PROJECT",
        "unrelated-wsl",
        "activeAccountIdsByRuntime",
        "credentials",
        "usage",
    ] {
        assert!(!encoded.contains(private), "{private}");
    }
    assert_eq!(before.choices[1].label, "Work");
    assert_eq!(
        before.choices[2].detail.as_deref(),
        Some("fixture@example.invalid · Team Two")
    );
    let after = service.select(&before.choices[2].handle).unwrap();
    assert_eq!(after.selected_handle, Some(after.choices[2].handle.clone()));
    assert_eq!(
        service.select(&before.choices[1].handle).err().unwrap(),
        stale()
    );
}
#[test]
fn selecting_system_uses_the_literal_and_host_null_is_not_a_wsl_selection() {
    let provider = Provider::Claude;
    let mut host_system = block(Some("private-id-1"));
    host_system["activeAccountIdsByRuntime"]["host"] = Value::Null;
    assert_eq!(
        decode(&bytes(host_system).unwrap(), provider)
            .unwrap()
            .selected,
        None
    );
    let mut service = service(vec![
        version(),
        (list(provider), bytes(block(Some("private-id-1")))),
        (list(provider), bytes(block(Some("private-id-1")))),
        (select(provider, "system"), bytes(block(None))),
        (list(provider), bytes(block(None))),
    ]);
    let listing = service.list("fixture-runtime", provider).unwrap();
    let result = service.select(&listing.choices[0].handle).unwrap();
    assert_eq!(
        result.selected_handle,
        Some(result.choices[0].handle.clone())
    );
}
#[test]
fn data_lists_are_wrapped_but_select_results_are_not_and_providers_stay_independent() {
    for provider in [Provider::Opencode, Provider::Devin] {
        let wrapped = json!({provider.argument():block(None)});
        let mut service = service(vec![
            version(),
            (list(provider), bytes(wrapped.clone())),
            (list(provider), bytes(wrapped)),
            (
                select(provider, "private-id-1"),
                bytes(block(Some("private-id-1"))),
            ),
            (
                list(provider),
                bytes(json!({provider.argument():block(Some("private-id-1"))})),
            ),
        ]);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert_eq!(
            service.select(&listing.choices[1].handle).unwrap().provider,
            provider
        );
    }
}
#[test]
fn antigravity_distinguishes_future_selection_from_current_login_without_system() {
    let mut before = block(Some("private-id-1"));
    before["selectedAccountId"] = "private-id-2".into();
    let mut after = before.clone();
    after["activeAccountId"] = "private-id-2".into();
    let mut service = service(vec![
        version(),
        (list(Provider::Antigravity), bytes(before.clone())),
    ]);
    let listing = service
        .list("fixture-runtime", Provider::Antigravity)
        .unwrap();
    assert_eq!(listing.choices.len(), 2);
    assert!(listing.choices.iter().all(|a| !a.is_system));
    assert!(listing.choices[0].is_current_login);
    assert_eq!(
        listing.selected_handle,
        Some(listing.choices[1].handle.clone())
    );
    before["selectedAccountId"] = Value::Null;
    assert_eq!(
        decode(&bytes(before).unwrap(), Provider::Antigravity)
            .unwrap()
            .selected,
        Some("private-id-1".into())
    );
    assert_eq!(
        decode(&bytes(after).unwrap(), Provider::Antigravity)
            .unwrap()
            .selected,
        Some("private-id-2".into())
    );
}
#[test]
fn refresh_and_failures_invalidate_handles_and_unknown_versions_never_list() {
    let provider = Provider::Claude;
    let mut service = service(vec![
        version(),
        (list(provider), bytes(block(None))),
        version(),
        (list(provider), Err(invalid())),
    ]);
    let old = service.list("fixture-runtime", provider).unwrap();
    assert!(service.list("fixture-runtime", provider).is_err());
    assert_eq!(
        service.select(&old.choices[1].handle).err().unwrap(),
        stale()
    );
    let mut wrong = super::tests::service(vec![(CliOperation::Version, Ok(b"1.4.283\n".to_vec()))]);
    assert!(
        serde_json::to_string(&wrong.list("fixture-runtime", provider).err().unwrap())
            .unwrap()
            .contains("unsupportedVersion")
    );
}
#[test]
fn changed_inventory_identity_or_selection_never_causes_a_switch() {
    let provider = Provider::Codex;
    let mut removed = block(None);
    removed["accounts"] = json!([]);
    let mut identity = block(None);
    identity["accounts"][0]["email"] = "changed@example.invalid".into();
    let mut expired = block(None);
    expired["accounts"][0]["needsSignIn"] = true.into();
    for changed in [removed, identity, expired, block(Some("private-id-2"))] {
        let mut service = service(vec![
            version(),
            (list(provider), bytes(block(None))),
            (list(provider), bytes(changed)),
        ]);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert_eq!(
            service.select(&listing.choices[1].handle).err().unwrap(),
            stale()
        );
        assert_eq!(
            service.select(&listing.choices[1].handle).err().unwrap(),
            stale()
        );
    }
}
#[test]
fn failure_envelopes_malformed_and_duplicate_metadata_are_static_errors() {
    let mut duplicate = block(None);
    duplicate["accounts"][1]["id"] = "private-id-1".into();
    let mut dangling = block(Some("missing"));
    dangling["activeAccountIdsByRuntime"]["host"] = "missing".into();
    let mut missing = block(None);
    missing.as_object_mut().unwrap().remove("activeAccountId");
    let mut bad_label = block(None);
    bad_label["accounts"][0]["email"] = "unsafe\ntext".into();
    let mut option_id = block(None);
    option_id["accounts"][0]["id"] = "--environment".into();
    let mut truncated = block(None);
    truncated["truncated"] = true.into();
    let mut oversized = block(None);
    oversized["accounts"] = json!(vec![json!({"id":"id"}); ROW_LIMIT + 1]);
    for fixture in [
        duplicate, dangling, missing, bad_label, option_id, truncated, oversized,
    ] {
        let e = decode(&bytes(fixture).unwrap(), Provider::Claude)
            .err()
            .unwrap();
        assert_eq!(e, invalid());
        assert!(!serde_json::to_string(&e)
            .unwrap()
            .contains("FIXTURE-SECRET"));
    }
    for raw in [
        b"FIXTURE-SECRET".to_vec(),
        vec![b'x'; 2 * 1024 * 1024 + 1],
        serde_json::to_vec(&json!({"ok":false,"result":block(None)})).unwrap(),
    ] {
        assert_eq!(decode(&raw, Provider::Claude).err().unwrap(), invalid());
    }
}
#[test]
fn successful_exit_is_not_confirmation_and_uncertain_actions_cannot_be_replayed() {
    let provider = Provider::Claude;
    for response in [
        Err(workbench::error("timeout", "Check Orca before retrying.")),
        bytes(block(None)),
    ] {
        let success = response.is_ok();
        let mut steps = vec![
            version(),
            (list(provider), bytes(block(None))),
            (list(provider), bytes(block(None))),
            (select(provider, "private-id-1"), response),
        ];
        if success {
            steps.push((list(provider), bytes(block(None))));
        }
        let mut service = service(steps);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert!(service.select(&listing.choices[1].handle).is_err());
        assert_eq!(
            service.select(&listing.choices[1].handle).err().unwrap(),
            stale()
        );
    }
}
