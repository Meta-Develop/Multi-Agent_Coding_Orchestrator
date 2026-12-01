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
    ],"activeAccountId":selected,"activeAccountIdsByRuntime":{"host":selected,"wsl":{}},"systemAccount":{"email":"DO-NOT-PROJECT"}})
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
        pending_removal: None,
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
    let run = source.split("pub fn run() {").nth(1).unwrap();
    assert!(run.contains("manage_native_states(app)"));
    assert!(run.contains(".invoke_handler(invoke_handler())"));
    assert_eq!(source.matches("tauri::generate_handler![").count(), 1);
    let setup = source
        .split("pub fn manage_native_states")
        .nth(1)
        .unwrap()
        .split("/// Start the desktop application.")
        .next()
        .unwrap();
    for state in [
        "WorkbenchState::default()",
        "OrcaAccountsState::default()",
        "SessionState::default()",
        "ManagedLaunchService::lazy()",
        "build_lazy_managed_login_service()",
    ] {
        assert!(setup.contains(state), "missing managed state: {state}");
    }
    assert!(!setup.contains("account_authority()?"));
    let handler = source
        .split("tauri::generate_handler![")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap();
    let commands: Vec<_> = handler
        .lines()
        .map(|line| line.trim().trim_end_matches(','))
        .filter(|line| !line.is_empty())
        .collect();
    let actual: std::collections::BTreeSet<_> = commands.iter().copied().collect();
    assert_eq!(actual.len(), commands.len(), "duplicate production command");
    // Independently specify the complete IPC surface, including handlers whose
    // native dispatch is exercised by tests/session_ipc.rs in the desktop suite.
    let expected = [
        "orca_accounts_commands::orca_accounts_runtimes",
        "orca_accounts_commands::orca_accounts_list",
        "orca_accounts_commands::orca_accounts_select",
        "orca_accounts_commands::orca_accounts_open_sign_in",
        "orca_accounts_commands::orca_accounts_invalidate",
        "orca_accounts_commands::orca_accounts_review_removal",
        "orca_accounts_commands::orca_accounts_remove",
        "workbench_commands::workbench_runtimes",
        "workbench_commands::workbench_connect",
        "workbench_commands::workbench_projects",
        "workbench_commands::workbench_worktrees",
        "workbench_commands::workbench_enter",
        "workbench_commands::workbench_management",
        "workbench_commands::workbench_daily",
        "workbench_commands::workbench_daily_action",
        "workbench_commands::workbench_inbox",
        "workbench_commands::workbench_inbox_workflow",
        "crate::session_client::session_request",
        "crate::session_routes::session_routes",
        "crate::session_prepared::session_setup",
        "crate::session_prepared::session_wsl_readiness",
        "account_authority_state",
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
    ];
    let expected_set = expected.into_iter().collect();
    assert_eq!(actual, expected_set, "production command surface changed");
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
        None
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

// Synthetic metadata in the two installed 1.4.282 CLI block shapes. These are
// source-shaped fixtures, never exports from a user's account/session store.
fn mixed_runtime_block(provider: Provider) -> Value {
    let runtime_key = match provider {
        Provider::Claude => "managedAuthRuntime",
        Provider::Codex => "managedHomeRuntime",
        _ => panic!("not a mixed-runtime provider"),
    };
    json!({
        "accounts": [
            {"id":"host-a", "displayName":"Host work", runtime_key:"host", "wslDistro":null},
            {"id":"host-b", "displayName":"Host personal", runtime_key:null, "wslDistro":null},
            {"id":"wsl-a", "displayName":"Ubuntu work", runtime_key:"wsl", "wslDistro":"Ubuntu"},
            {"id":"wsl-b", "displayName":"Debian work", runtime_key:"wsl", "wslDistro":"Debian"},
            {"id":"wsl-default", "displayName":"Default work", runtime_key:"wsl", "wslDistro":null}
        ],
        "activeAccountId":"wsl-a",
        "activeAccountIdsByRuntime":{"host":"host-a", "wsl":{"Ubuntu":"wsl-a", "Debian":"wsl-b", "__default__":"wsl-default"}}
    })
}
#[test]
fn installed_claude_and_codex_shapes_preserve_every_host_and_disable_exact_distros() {
    for provider in [Provider::Claude, Provider::Codex] {
        let before = mixed_runtime_block(provider);
        let mut after = before.clone();
        after["activeAccountIdsByRuntime"]["host"] = json!("host-b");
        let mut service = service(vec![
            version(),
            (list(provider), bytes(before.clone())),
            (list(provider), bytes(before)),
            (select(provider, "host-b"), bytes(after.clone())),
            (list(provider), bytes(after)),
        ]);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert_eq!(listing.choices.len(), 6);
        assert_eq!(
            listing.selected_handle,
            Some(listing.choices[1].handle.clone())
        );
        assert!(listing.choices[..3]
            .iter()
            .all(|r| r.unavailable_reason.is_none()));
        assert_eq!(listing.choices[3].scope_label, "WSL · Ubuntu");
        assert_eq!(listing.choices[4].scope_label, "WSL · Debian");
        assert_eq!(listing.choices[5].scope_label, "WSL · default distro");
        assert!(listing.choices[3..]
            .iter()
            .all(|r| r.unavailable_reason.is_some()));
        let projected = serde_json::to_string(&listing).unwrap();
        for native in [
            "host-a",
            "host-b",
            "wsl-a",
            "wsl-b",
            "managedAuthRuntime",
            "managedHomeRuntime",
            "activeAccountIdsByRuntime",
        ] {
            assert!(!projected.contains(native));
        }
        let result = service.select(&listing.choices[2].handle).unwrap();
        assert_eq!(
            result.selected_handle,
            Some(result.choices[2].handle.clone())
        );
    }
}
#[test]
fn disabled_wsl_handles_never_issue_any_selection_command() {
    for provider in [Provider::Claude, Provider::Codex] {
        let mut service = service(vec![
            version(),
            (list(provider), bytes(mixed_runtime_block(provider))),
        ]);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert_eq!(
            service.select(&listing.choices[3].handle).err().unwrap(),
            stale()
        );
    }
}
#[test]
fn same_id_runtime_distro_and_slot_changes_are_stale_before_mutation() {
    for provider in [Provider::Claude, Provider::Codex] {
        let before = mixed_runtime_block(provider);
        let key = if provider == Provider::Claude {
            "managedAuthRuntime"
        } else {
            "managedHomeRuntime"
        };
        let mut moved_host = before.clone();
        moved_host["accounts"][1][key] = json!("wsl");
        moved_host["accounts"][1]["wslDistro"] = json!("Ubuntu");
        let mut moved_distro = before.clone();
        moved_distro["accounts"][2]["wslDistro"] = json!("ubuntu");
        // Keep the changed snapshot internally valid, while preserving exact
        // distro spelling. Even a change outside the requested host is stale.
        moved_distro["activeAccountIdsByRuntime"]["wsl"]
            .as_object_mut()
            .unwrap()
            .remove("Ubuntu");
        moved_distro["activeAccountIdsByRuntime"]["wsl"]["ubuntu"] = json!("wsl-a");
        let mut changed_slot = before.clone();
        changed_slot["activeAccountIdsByRuntime"]["wsl"]["Ubuntu"] = Value::Null;
        for changed in [moved_host, moved_distro, changed_slot] {
            let mut service = service(vec![
                version(),
                (list(provider), bytes(before.clone())),
                (list(provider), bytes(changed)),
            ]);
            let listing = service.list("fixture-runtime", provider).unwrap();
            assert_eq!(
                service.select(&listing.choices[2].handle).err().unwrap(),
                stale()
            );
        }
    }
}
#[test]
fn incompatible_runtime_ownership_and_cross_scope_slots_are_rejected() {
    for provider in [Provider::Claude, Provider::Codex] {
        let before = mixed_runtime_block(provider);
        let key = if provider == Provider::Claude {
            "managedAuthRuntime"
        } else {
            "managedHomeRuntime"
        };
        let mut unknown = before.clone();
        unknown["accounts"][0][key] = json!("remote");
        let mut host_distro = before.clone();
        host_distro["accounts"][0]["wslDistro"] = json!("Ubuntu");
        let mut host_slot = before.clone();
        host_slot["activeAccountIdsByRuntime"]["host"] = json!("wsl-a");
        let mut distro_slot = before.clone();
        distro_slot["activeAccountIdsByRuntime"]["wsl"]["Ubuntu"] = json!("wsl-b");
        let mut duplicate = before.clone();
        duplicate["accounts"][2]["id"] = json!("host-a");
        for invalid_shape in [unknown, host_distro, host_slot, distro_slot, duplicate] {
            assert_eq!(
                decode(&bytes(invalid_shape).unwrap(), provider)
                    .err()
                    .unwrap(),
                invalid()
            );
        }
    }
}
#[test]
fn readback_rejects_an_unrelated_distro_selection_change() {
    let provider = Provider::Codex;
    let before = mixed_runtime_block(provider);
    let mut after = before.clone();
    after["activeAccountIdsByRuntime"]["host"] = json!("host-b");
    after["activeAccountIdsByRuntime"]["wsl"]["Ubuntu"] = Value::Null;
    let mut service = service(vec![
        version(),
        (list(provider), bytes(before.clone())),
        (list(provider), bytes(before)),
        (select(provider, "host-b"), bytes(after.clone())),
        (list(provider), bytes(after)),
    ]);
    let listing = service.list("fixture-runtime", provider).unwrap();
    assert_eq!(
        serde_json::to_value(service.select(&listing.choices[2].handle).err().unwrap()).unwrap()
            ["code"],
        "selectionUnconfirmed"
    );
}
#[test]
fn antigravity_explicit_reapply_requires_saved_and_native_login_readback() {
    let provider = Provider::Antigravity;
    let mut before = block(Some("private-id-2")); // Native B, saved A.
    before["selectedAccountId"] = json!("private-id-1");
    for native_matches in [false, true] {
        let mut after = before.clone();
        if native_matches {
            after["activeAccountId"] = json!("private-id-1");
        }
        let mut service = service(vec![
            version(),
            (list(provider), bytes(before.clone())),
            (list(provider), bytes(before.clone())),
            (select(provider, "private-id-1"), bytes(after.clone())),
            (list(provider), bytes(after)),
        ]);
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert_eq!(
            listing.selected_handle,
            Some(listing.choices[0].handle.clone())
        );
        assert!(!listing.choices[0].is_current_login);
        assert!(listing.choices[1].is_current_login);
        let result = service.select(&listing.choices[0].handle);
        if native_matches {
            let result = result.unwrap();
            assert_eq!(
                result.selected_handle,
                Some(result.choices[0].handle.clone())
            );
            assert!(result.choices[0].is_current_login);
        } else {
            assert_eq!(
                serde_json::to_value(result.err().unwrap()).unwrap()["code"],
                "selectionUnconfirmed"
            );
        }
        assert_eq!(
            service.select(&listing.choices[0].handle).err().unwrap(),
            stale()
        );
    }
}
#[test]
fn antigravity_current_login_drift_requires_refresh_before_reapply() {
    let provider = Provider::Antigravity;
    let mut before = block(Some("private-id-2"));
    before["selectedAccountId"] = json!("private-id-1");
    let mut changed = before.clone();
    changed["activeAccountId"] = Value::Null;
    let mut service = service(vec![
        version(),
        (list(provider), bytes(before)),
        (list(provider), bytes(changed)),
    ]);
    let listing = service.list("fixture-runtime", provider).unwrap();
    assert_eq!(
        service.select(&listing.choices[0].handle).err().unwrap(),
        stale()
    );
}

fn remove(provider: Provider, id: &str) -> CliOperation {
    CliOperation::Accounts(Operation::Remove(provider, id.into()))
}
fn removal_block(provider: Provider, selected: Option<&str>) -> Value {
    let mut value = block(selected);
    value["accounts"][0]["createdAt"] = json!(1);
    value["accounts"][1]["createdAt"] = json!(2);
    // Similar names must never become a label/email selector.
    value["accounts"][1]["displayName"] = json!("Work");
    if provider == Provider::Antigravity {
        value["activeAccountId"] = json!("private-id-2");
        value["selectedAccountId"] = json!(selected);
    }
    value
}
fn removal_bytes(provider: Provider, value: Value) -> Result<Vec<u8>> {
    if matches!(provider, Provider::Opencode | Provider::Devin) {
        bytes(json!({provider.argument():value}))
    } else {
        bytes(value)
    }
}
fn review_steps(provider: Provider, before: &Value) -> Vec<(CliOperation, Result<Vec<u8>>)> {
    vec![
        version(),
        (list(provider), removal_bytes(provider, before.clone())),
        version(),
        (list(provider), removal_bytes(provider, before.clone())),
    ]
}
#[test]
fn removal_uses_exact_native_identity_for_all_providers_and_leaves_empty_selection() {
    for provider in [
        Provider::Claude,
        Provider::Codex,
        Provider::Opencode,
        Provider::Devin,
        Provider::Antigravity,
    ] {
        let mut before = removal_block(provider, Some("private-id-1"));
        before["accounts"][0]["needsSignIn"] = json!(true);
        let mut after = before.clone();
        after["accounts"].as_array_mut().unwrap().remove(0);
        after["activeAccountIdsByRuntime"]["host"] = Value::Null;
        if provider == Provider::Antigravity {
            after["selectedAccountId"] = Value::Null;
        } else {
            after["activeAccountId"] = Value::Null;
        }
        let mut steps = review_steps(provider, &before);
        steps.extend([
            version(),
            (list(provider), removal_bytes(provider, before)),
            (remove(provider, "private-id-1"), bytes(json!({}))),
            (list(provider), removal_bytes(provider, after)),
        ]);
        let mut service = service(steps);
        let listing = service.list("fixture-runtime", provider).unwrap();
        let target = listing.choices.iter().find(|c| !c.is_system).unwrap();
        let review = service.review_removal(&target.handle).unwrap();
        assert_eq!(review.target.label, "Work");
        assert_eq!(review.position, 1);
        assert_eq!(review.runtime_label, "Fixture");
        let projected = serde_json::to_string(&review).unwrap();
        assert!(!projected.contains("private-id"));
        assert!(!projected.contains("FIXTURE-SECRET"));
        let listing = service
            .remove(&review.confirmation_handle, "fixture-runtime", provider)
            .unwrap();
        assert!(listing.selected_handle.is_none());
        assert_eq!(listing.choices.iter().filter(|c| !c.is_system).count(), 1);
        assert_eq!(
            service
                .remove(&review.confirmation_handle, "fixture-runtime", provider)
                .err()
                .unwrap(),
            stale()
        );
        assert_eq!(
            Operation::Remove(provider, "native-fixture-id".into()).args(),
            [
                "account",
                "rm",
                "--agent",
                provider.argument(),
                "--account",
                "native-fixture-id",
                "--json"
            ]
        );
    }
}
#[test]
fn removal_refuses_system_wsl_and_current_agy_even_when_not_selected() {
    let provider = Provider::Claude;
    let before = block(None);
    let mut system = service(vec![version(), (list(provider), bytes(before))]);
    let listing = system.list("fixture-runtime", provider).unwrap();
    assert_eq!(
        system
            .review_removal(&listing.choices[0].handle)
            .err()
            .unwrap(),
        stale()
    );
    for provider in [Provider::Claude, Provider::Codex, Provider::Antigravity] {
        let mut before = removal_block(provider, None);
        if provider == Provider::Antigravity {
            before["activeAccountId"] = json!("private-id-1");
        } else {
            let field = if provider == Provider::Claude {
                "managedAuthRuntime"
            } else {
                "managedHomeRuntime"
            };
            before["accounts"][0][field] = json!("wsl");
            before["accounts"][0]["wslDistro"] = json!("FixtureUbuntu");
        }
        let mut service = service(review_steps(provider, &before));
        let listing = service.list("fixture-runtime", provider).unwrap();
        let target = listing.choices.iter().find(|c| !c.is_system).unwrap();
        assert_eq!(
            service.review_removal(&target.handle).err().unwrap(),
            stale()
        );
    }
}
#[test]
fn removal_rejects_wrong_runtime_provider_unknown_or_reused_token() {
    for mode in 0..4 {
        let provider = Provider::Claude;
        let before = removal_block(provider, None);
        let mut service = service(review_steps(provider, &before));
        let listing = service.list("fixture-runtime", provider).unwrap();
        let review = service.review_removal(&listing.choices[1].handle).unwrap();
        let token = if mode == 0 {
            "private-id-1"
        } else {
            &review.confirmation_handle
        };
        let runtime = if mode == 1 {
            "other-runtime"
        } else {
            "fixture-runtime"
        };
        let p = if mode == 2 { Provider::Codex } else { provider };
        if mode == 3 {
            service.invalidate();
        }
        assert_eq!(service.remove(token, runtime, p).err().unwrap(), stale());
        assert_eq!(
            service
                .remove(&review.confirmation_handle, "fixture-runtime", provider)
                .err()
                .unwrap(),
            stale()
        );
    }
}
#[test]
fn removal_revalidates_reused_identity_scope_label_selection_and_current_login() {
    for provider in [Provider::Claude, Provider::Antigravity] {
        for stage in [0, 1] {
            for change in 0..7 {
                let before = removal_block(provider, None);
                let mut changed = before.clone();
                match change {
                    0 => changed["accounts"][0]["createdAt"] = json!(100),
                    1 => changed["accounts"][0]["subject"] = json!("reused-identity"),
                    2 => changed["accounts"][0]["displayName"] = json!("Work "),
                    3 if provider == Provider::Claude => {
                        changed["accounts"][0]["managedAuthRuntime"] = json!("wsl")
                    }
                    3 => changed["activeAccountId"] = json!("private-id-1"),
                    4 if provider == Provider::Claude => {
                        changed["activeAccountIdsByRuntime"]["host"] = json!("private-id-1")
                    }
                    4 => changed["selectedAccountId"] = json!("private-id-1"),
                    5 => changed["accounts"][0]["organizationUuid"] = json!("different-org"),
                    _ => changed["accounts"][0]["lastAuthenticatedAt"] = json!(999),
                }
                let mut steps = if stage == 0 {
                    vec![
                        version(),
                        (list(provider), removal_bytes(provider, before)),
                        version(),
                        (list(provider), removal_bytes(provider, changed)),
                    ]
                } else {
                    let mut steps = review_steps(provider, &before);
                    steps.extend([
                        version(),
                        (list(provider), removal_bytes(provider, changed)),
                    ]);
                    steps
                };
                let mut service = service(std::mem::take(&mut steps));
                let listing = service.list("fixture-runtime", provider).unwrap();
                let handle = &listing
                    .choices
                    .iter()
                    .find(|c| !c.is_system)
                    .unwrap()
                    .handle;
                if stage == 0 {
                    assert_eq!(service.review_removal(handle).err().unwrap(), stale());
                } else {
                    let review = service.review_removal(handle).unwrap();
                    assert_eq!(
                        service
                            .remove(&review.confirmation_handle, "fixture-runtime", provider)
                            .err()
                            .unwrap(),
                        stale()
                    );
                }
            }
        }
    }
}
#[test]
fn uncertain_removal_never_replays_and_does_not_leak_upstream_errors() {
    for failure in ["timeout", "cliFailed", "invalidResponse", "readback"] {
        let provider = Provider::Devin;
        let before = removal_block(provider, None);
        let mut steps = review_steps(provider, &before);
        steps.extend([
            version(),
            (list(provider), removal_bytes(provider, before.clone())),
        ]);
        if failure == "readback" {
            steps.extend([
                (remove(provider, "private-id-1"), bytes(json!({}))),
                (list(provider), removal_bytes(provider, before)),
            ]);
        } else {
            steps.push((
                remove(provider, "private-id-1"),
                Err(workbench::error(
                    failure,
                    "FIXTURE-SECRET private-id-1 C:/private/fixture",
                )),
            ));
        }
        let mut service = service(steps);
        let listing = service.list("fixture-runtime", provider).unwrap();
        let review = service.review_removal(&listing.choices[1].handle).unwrap();
        let error = service
            .remove(&review.confirmation_handle, "fixture-runtime", provider)
            .err()
            .unwrap();
        assert_eq!(error, removal_uncertain());
        let projected = serde_json::to_string(&error).unwrap();
        assert!(!projected.contains("FIXTURE-SECRET"));
        assert!(!projected.contains("private-id-1"));
        assert_eq!(
            service
                .remove(&review.confirmation_handle, "fixture-runtime", provider)
                .err()
                .unwrap(),
            stale()
        );
    }
}
#[test]
fn refresh_other_provider_and_version_change_invalidate_removal() {
    let provider = Provider::Codex;
    for mode in 0..3 {
        let before = removal_block(provider, None);
        let mut steps = review_steps(provider, &before);
        match mode {
            0 => steps.extend([
                version(),
                (
                    list(Provider::Devin),
                    removal_bytes(Provider::Devin, block(None)),
                ),
            ]),
            1 => steps.push((CliOperation::Version, Ok(b"1.4.283\n".to_vec()))),
            _ => {}
        }
        let mut service = service(steps);
        let listing = service.list("fixture-runtime", provider).unwrap();
        let review = service.review_removal(&listing.choices[1].handle).unwrap();
        if mode == 0 {
            service.list("fixture-runtime", Provider::Devin).unwrap();
        }
        if mode == 2 {
            service.invalidate();
        }
        assert!(service
            .remove(&review.confirmation_handle, "fixture-runtime", provider)
            .is_err());
        assert_eq!(
            service
                .remove(&review.confirmation_handle, "fixture-runtime", provider)
                .err()
                .unwrap(),
            stale()
        );
    }
}

#[test]
fn removal_readback_refuses_target_reuse_or_unrelated_profile_and_login_changes() {
    for mode in 0..4 {
        let provider = if mode == 3 {
            Provider::Antigravity
        } else {
            Provider::Claude
        };
        let before = removal_block(provider, None);
        let mut after = before.clone();
        after["accounts"].as_array_mut().unwrap().remove(0);
        match mode {
            0 => after["accounts"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"private-id-1","displayName":"Reused","createdAt":999})),
            1 => after["accounts"][0]["displayName"] = json!("Unrelated account changed"),
            2 => {
                after["accounts"][0]["managedAuthRuntime"] = json!("wsl");
                after["activeAccountIdsByRuntime"]["wsl"] = json!({"__default__":"private-id-2"});
            }
            _ => {
                after["activeAccountId"] = Value::Null;
                after["currentAccount"] = json!({"email":"other@example.invalid","subject":"other-identity","authMethod":"fixture","identityKnown":true});
            }
        }
        let mut steps = review_steps(provider, &before);
        steps.extend([
            version(),
            (list(provider), removal_bytes(provider, before)),
            (remove(provider, "private-id-1"), bytes(json!({}))),
            (list(provider), removal_bytes(provider, after)),
        ]);
        let mut service = service(steps);
        let listing = service.list("fixture-runtime", provider).unwrap();
        let target = listing.choices.iter().find(|c| !c.is_system).unwrap();
        let review = service.review_removal(&target.handle).unwrap();
        assert_eq!(
            service
                .remove(&review.confirmation_handle, "fixture-runtime", provider)
                .err()
                .unwrap(),
            removal_uncertain()
        );
        assert!(service.retained.is_empty());
    }
}
#[test]
fn unread_or_unidentified_agy_login_cannot_authorize_removal() {
    for current in [json!({"unread":true}), json!({"identityKnown":false})] {
        let provider = Provider::Antigravity;
        let mut before = removal_block(provider, None);
        before["currentAccount"] = current;
        let mut service = service(review_steps(provider, &before));
        let listing = service.list("fixture-runtime", provider).unwrap();
        assert!(service.review_removal(&listing.choices[0].handle).is_err());
    }
}
