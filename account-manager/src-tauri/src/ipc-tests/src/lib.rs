#[cfg(test)]
mod tests {
    use coding_agent_manager_desktop_lib::commands::invoke_handler;
    use serde_json::{json, Value};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, INVOKE_KEY};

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
        let call = |cmd: &str, body: Value| {
            get_ipc_response(
                &webview,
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
        };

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
        // Tauri must deserialize the exact nested request schema, rejecting
        // arbitrary endpoint/command fields and missing request envelopes.
        for body in [
            json!({"command":"list"}),
            json!({"request":{"command":"exec","args":["anything"]}}),
            json!({"request":{"command":"list","host":"elsewhere"}}),
            json!({"request":{"command":"list","version":1}}),
            json!({"request":{"command":"start","request_id":"stable",
                "issue":{"owner":"Example","repo":"Project","number":1,"url":"x"}}}),
        ] {
            let error = call("session_request", body).unwrap_err();
            assert!(error.as_str().unwrap().contains("invalid args"), "{error}");
        }

        // Missing arguments/state deliberately avoid executing existing handlers.
        // An unregistered command would instead return "Command ... not found".
        for command in [
            "workbench_runtimes",
            "workbench_connect",
            "workbench_projects",
            "workbench_worktrees",
            "workbench_enter",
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
        let error = call("unregistered_probe", json!({})).unwrap_err();
        assert!(error.to_string().contains("not found"));
    }
}
