#![cfg(feature = "desktop")]

#[cfg(test)]
mod tests {
    use coding_agent_manager_desktop_lib::authority_client::AccountAuthority;
    use coding_agent_manager_desktop_lib::commands::{invoke_handler, manage_native_states};
    use serde_json::{json, Value};
    use tauri::test::{
        get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY,
    };
    use tauri::{Manager, WebviewWindow};

    fn invoke(
        webview: &WebviewWindow<MockRuntime>,
        cmd: &str,
        body: Value,
    ) -> Result<tauri::ipc::InvokeResponseBody, Value> {
        get_ipc_response(
            webview,
            tauri::webview::InvokeRequest {
                cmd: cmd.into(),
                callback: tauri::ipc::CallbackFn(0),
                error: tauri::ipc::CallbackFn(1),
                url: webview.url().unwrap(),
                body: tauri::ipc::InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: INVOKE_KEY.into(),
            },
        )
    }

    #[test]
    fn production_setup_keeps_independent_native_states_without_authority() {
        struct UnrelatedState(&'static str);

        // The production state setup must stay inert: no account discovery,
        // credential files, Orca command, WSL guest, SSH connection or GUI.
        let app = mock_builder()
            .manage(UnrelatedState("already registered"))
            .invoke_handler(invoke_handler())
            .build(mock_context(noop_assets()))
            .unwrap();
        // This mock only builds the app. Run the initializer used by the desktop
        // setup hook explicitly without entering the runtime's event loop.
        manage_native_states(&app);

        assert!(app
            .try_state::<coding_agent_manager_desktop_lib::workbench::WorkbenchState>()
            .is_some());
        assert!(app
            .try_state::<coding_agent_manager_desktop_lib::orca_accounts::OrcaAccountsState>()
            .is_some());
        assert!(app
            .try_state::<coding_agent_manager_desktop_lib::session_routes::SessionState>()
            .is_some());
        assert!(app
            .try_state::<coding_agent_manager_desktop_lib::launch_client::ManagedLaunchService>()
            .is_some());
        assert!(app.try_state::<AccountAuthority>().is_none());
        assert_eq!(
            app.state::<UnrelatedState>().inner().0,
            "already registered"
        );

        // Status for an unknown handle stops at the app-owned launch registry.
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let error = invoke(&webview, "launch_status", json!({"handle":"unknown"})).unwrap_err();
        assert_eq!(
            error,
            json!("configuration for `account-authority` could not be read: desktop launch reference unavailable")
        );
    }

    #[test]
    fn production_handler_reaches_native_validation_and_retains_existing_commands() {
        // No production setup: no credentials, CLI discovery, SSH, or account state.
        let app = mock_builder()
            .invoke_handler(invoke_handler())
            .build(mock_context(noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let call = |cmd: &str, body: Value| invoke(&webview, cmd, body);

        // Missing arguments/state deliberately avoid executing existing handlers.
        // An unregistered command would instead return "Command ... not found".
        for command in [
            "orca_accounts_runtimes",
            "orca_accounts_list",
            "orca_accounts_select",
            "orca_accounts_open_sign_in",
            "orca_accounts_invalidate",
            "orca_accounts_review_removal",
            "orca_accounts_remove",
            "session_routes",
            "session_setup",
            "workbench_runtimes",
            "workbench_connect",
            "workbench_projects",
            "workbench_worktrees",
            "workbench_enter",
            "workbench_daily",
            "workbench_daily_action",
            "workbench_inbox",
            "workbench_inbox_workflow",
            "add_account",
            "activate_account",
            "delete_account",
            "launch_provider",
            "launch_status",
            "launch_cancel",
            "replace_route_rules",
            "login_start",
            "login_status",
            "login_cancel",
            "login_open_authorization",
            "observe_account",
            "selected_account_binding",
        ] {
            let error = call(command, json!({})).unwrap_err();
            assert!(
                !error.to_string().contains("not found"),
                "{command}: {error}"
            );
        }
        app.manage(coding_agent_manager_desktop_lib::workbench::WorkbenchState::default());
        for (command, body) in [
            ("workbench_daily", json!({"worktreeHandle":"expired"})),
            (
                "workbench_daily_action",
                json!({"worktreeHandle":"expired", "action":"createTerminal"}),
            ),
        ] {
            let error = call(command, body).unwrap_err();
            assert_eq!(error["code"], "staleSelection", "{command}: {error}");
        }
        app.manage(coding_agent_manager_desktop_lib::session_routes::SessionState::default());

        let observation = format!("ci-{}", "a".repeat(64));
        let binding = json!({"route":{"kind":"ssh"},"service_id":format!("s-{}", "a".repeat(64))});
        for action in [
            json!({"command":"scan"}),
            json!({"command":"revision","observation_id":observation,"request_id":observation,"binding":binding}),
        ] {
            let error = call(
                "workbench_inbox_workflow",
                json!({"projectHandle":"expired","route":{"handle":"unknown"},"action":action}),
            )
            .unwrap_err();
            assert_eq!(error["code"], "stale_project", "{error}");
        }
        for action in [
            json!({"command":"revision","observation_id":observation,"request_id":observation}),
            json!({"command":"revision","observation_id":observation,"request_id":observation,"binding":null}),
            json!({"command":"revision","observation_id":observation,"request_id":observation,"binding":binding,"run_id":"arbitrary"}),
            json!({"command":"scan","program":"anything"}),
            json!({"command":"exec","args":["anything"]}),
        ] {
            let error = call(
                "workbench_inbox_workflow",
                json!({"projectHandle":"expired","route":{"handle":"unknown"},"action":action}),
            )
            .unwrap_err();
            assert!(error.as_str().unwrap().contains("invalid args"), "{error}");
        }

        // These reach the async native function, then fail BEFORE spawning SSH.
        for request in [
            json!({"command":"start","request_id":"stable","task":" "}),
            json!({"command":"start","request_id":"stable","task":"task",
                "issue":{"owner":"Example","repo":"Project","number":42}}),
            json!({"command":"start","request_id":"stable",
                "issue":{"owner":"Example","repo":"Project","number":0}}),
            json!({"command":"status","run_id":"invalid"}),
            json!({"command":"cancel","run_id":"wb-; arbitrary"}),
        ] {
            let error = call("session_request", json!({"request":request})).unwrap_err();
            assert_eq!(error["code"], "invalid_request", "{error}");
        }
        // New actions use the same production handler and fixed route custody.
        // Valid schema reaches stale_route; no transport can run without state.
        let fixture: Value =
            serde_json::from_str(include_str!("../../src/lib/sessions.fixture.json")).unwrap();
        let id = &fixture["status"]["result"]["run_id"];
        let target = json!({"run_id":id,"native_run_id":id,"attempt":1,"issue_sha256":null,"snapshot_generation":format!("sg-{}", "a".repeat(64))});
        for request in [
            json!({"command":"inbox_scan","project_path":"/repo"}),
            json!({"command":"inbox_revision","project_path":"/repo","observation_id":observation,"request_id":observation}),
            json!({"command":"questions","run_id":id}),
            json!({"command":"preview","run_id":id,"assignment_id":"worker-1"}),
            json!({"command":"correction","run_id":id,"assignment_id":"worker-1","request_id":"correct-1","text":"Goal data","target":target}),
            json!({"command":"retry","run_id":id,"request_id":"retry-1"}),
            json!({"command":"review","run_id":id,"assignment_id":"worker-1","request_id":"review-1"}),
            json!({"command":"apply","run_id":id,"preview_id":fixture["preview"]["result"]["preview_id"],"request_id":"apply-1"}),
            fixture["answer_request"].clone(),
        ] {
            let error = call("session_request", json!({"request":request})).unwrap_err();
            assert_eq!(error["code"], "stale_route", "{error}");
        }
        for request in [
            json!({"command":"preview","run_id":id,"assignment_id":"../arbitrary"}),
            json!({"command":"apply","run_id":id,"preview_id":"unverified","request_id":"x"}),
            json!({"command":"correction","run_id":id,"assignment_id":"worker-1","request_id":"x","text":"x".repeat(4097),"target":target}),
        ] {
            let error = call("session_request", json!({"request":request})).unwrap_err();
            assert_eq!(error["code"], "invalid_request", "{error}");
        }
        // Valid requests from old or unknown callers must not pick a default route.
        for route in [
            Value::Null,
            json!({"handle":"unknown"}),
            json!({"handle":"--exec other"}),
        ] {
            let error = call(
                "session_request",
                json!({"request":{"command":"list"}, "route":route}),
            )
            .unwrap_err();
            assert_eq!(error["code"], "stale_route", "{error}");
            assert_eq!(error["ambiguous"], false);
        }
        let error = call("session_request", json!({"request":{"command":"list"}})).unwrap_err();
        assert_eq!(error["code"], "stale_route");
        // Tauri must deserialize the exact nested request schema, rejecting
        // arbitrary endpoint/command fields and missing request envelopes.
        for body in [
            json!({"command":"list"}),
            json!({"request":{"command":"list"},"route":{"handle":"x","program":"other"}}),
            json!({"request":{"command":"list"},"route":{"handle":"x","distribution":"Guest-Test"}}),
            json!({"request":{"command":"exec","args":["anything"]}}),
            json!({"request":{"command":"inbox_scan","project_path":"/repo","run_id":"arbitrary"}}),
            json!({"request":{"command":"inbox_revision","project_path":"/repo","observation_id":observation,"request_id":observation,"command_text":"anything"}}),
            json!({"request":{"command":"list","host":"elsewhere"}}),
            json!({"request":{"command":"list","version":1}}),
            json!({"request":{"command":"correction","run_id":id,"assignment_id":"worker-1","request_id":"missing-target","text":"Goal data"}}),
            json!({"request":{"command":"start","request_id":"stable",
                "issue":{"owner":"Example","repo":"Project","number":1,"url":"x"}}}),
        ] {
            let error = call("session_request", body).unwrap_err();
            assert!(error.as_str().unwrap().contains("invalid args"), "{error}");
        }

        let error = call("unregistered_probe", json!({})).unwrap_err();
        assert!(error.to_string().contains("not found"));
    }
}
