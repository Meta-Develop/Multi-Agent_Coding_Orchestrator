use super::*;
use crate::workbench::daily::Kind;
use serde_json::{json as value, Value};

const TREE: &str = "repo-1::C:/code/tree";
const PRIVATE: &str = "FAKE-PRIVATE-PAYLOAD";

fn list(kind: Kind) -> Operation {
    Operation::DailyList(kind, format!("wt2:local:{IDENTITY}"))
}
fn terminal() -> Value {
    value!({"handle":"term_native", "worktreeId":TREE, "worktreePath":"C:/code/tree",
        "executionHostId":"local", "tabId":"native-tab", "leafId":"native-leaf",
        "title":"Development", "paneTitle":"Build", "connected":true, "writable":true,
        "orphaned":false, "incarnationId":"private-incarnation", "preview":PRIVATE, "command":PRIVATE, "ptyId":PRIVATE})
}
fn terminals(rows: Vec<Value>) -> Result<Vec<u8>> {
    json(
        value!({"result":{"terminals":rows, "truncated":false, "totalCount":1,
        "visualLayouts":[{"worktreeId":TREE, "worktreePath":"C:/code/tree", "root":{
            "type":"group", "groupId":"group-1", "tabs":[{"tabId":"native-tab", "title":PRIVATE,
            "panes":{"type":"terminal", "handle":"term_native", "tabId":"native-tab",
            "leafId":"native-leaf", "title":PRIVATE, "connected":true, "active":true}}]}}]}}),
    )
}
fn agents() -> Result<Vec<u8>> {
    json(
        value!({"ok":true,"result":{"agents":[{"orcaSessionId":"native-session", "kind":"chat",
        "agent":"claude", "state":"blocked", "worktreeId":TREE, "workspace":"Example",
        "hostId":"local", "paneKey":"chat:native-chat", "title":PRIVATE,
        "lastAssistantMessage":PRIVATE, "updatedAt":1234}],"truncated":false}}),
    )
}
fn tabs() -> Result<Vec<u8>> {
    json(
        value!({"result":{"tabs":[{"browserPageId":"page_native", "index":0,
        "worktreeId":TREE,"title":"Local preview", "url":PRIVATE, "active":true,"loaded":false,
        "profileId":PRIVATE,"passkeyRequest":{"origin":PRIVATE}}]}}),
    )
}
fn references() -> Result<Vec<u8>> {
    json(value!({"result":{"worktree":{"id":TREE},"references":[{
        "provider":"github", "type":"pull_request", "number":12,"key":"native-reference",
        "url":PRIVATE,"title":PRIVATE}]}}))
}
fn inventory_steps() -> Vec<(Operation, Result<Vec<u8>>)> {
    vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::Status,
            json(
                value!({"result":{"app":{"running":true,"desktopWindowStatus":"available"},
            "runtime":{"reachable":true,"capabilities":["agent-session.structured.v1","terminal.program-status.v1",PRIVATE]}}}),
            ),
        ),
        (list(Kind::Terminal), terminals(vec![terminal()])),
        (list(Kind::Agent), agents()),
        (list(Kind::Browser), tabs()),
        (list(Kind::Reference), references()),
    ]
}
fn connect_tree(service: &mut Service) -> String {
    let connected = service.connect("installed").unwrap();
    service.worktrees(&connected.projects[0].handle).unwrap()[0]
        .handle
        .clone()
}
fn setup(mut extra: Vec<(Operation, Result<Vec<u8>>)>) -> Service {
    let mut steps = vec![(list_op(), trees(vec![tree(IDENTITY, "local")]))];
    steps.append(&mut extra);
    service(steps)
}
fn desktop_steps() -> Vec<(Operation, Result<Vec<u8>>)> {
    vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("available"))),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            activated(TREE),
        ),
        (Operation::Status, status(Some("available"))),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
    ]
}

#[test]
fn daily_projects_real_contract_fields_and_opaque_handles_only() {
    let mut steps = inventory_steps();
    steps.extend(inventory_steps());
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let first = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    assert_eq!(first["terminals"]["rows"][0]["label"], "Build");
    assert_eq!(first["terminals"]["rows"][0]["active"], true);
    assert_eq!(first["terminals"]["tabCount"], 1);
    assert_eq!(first["agents"]["rows"][0]["state"], "blocked");
    assert_eq!(first["agents"]["rows"][0]["label"], "claude · chat");
    assert_eq!(first["tabs"]["rows"][0]["state"], "not loaded");
    assert_eq!(first["structuredChat"], true);
    let output = first.to_string();
    for private in [
        PRIVATE,
        "term_native",
        "native-tab",
        "native-leaf",
        "page_native",
        "native-session",
        "chat:native-chat",
        "native-reference",
    ] {
        assert!(!output.contains(private), "must not project {private}");
    }
    let second = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    assert_eq!(
        first["terminals"]["rows"][0]["handle"], second["terminals"]["rows"][0]["handle"],
        "preserve focus keys during refresh"
    );
}

#[test]
fn partial_and_wrong_owner_lists_are_unavailable_never_empty_success() {
    let mut steps = inventory_steps();
    let mut foreign = terminal();
    foreign["worktreeId"] = value!("another-project");
    steps[2].1 = terminals(vec![foreign]);
    steps[3].1 = json(value!({"result":{"agents":[],"truncated":true}}));
    steps[4].1 = Err(error("cliFailed", PRIVATE));
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let result = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    assert_eq!(result["terminals"]["error"], "invalidResponse");
    assert_eq!(result["agents"]["error"], "invalidResponse");
    assert_eq!(result["tabs"]["error"], "cliFailed");
    assert_eq!(result["references"]["rows"].as_array().unwrap().len(), 1);
    assert!(!result.to_string().contains(PRIVATE));
}

#[test]
fn command_free_terminal_creation_preserves_background_acknowledgment() {
    let mut service = setup(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::DailyCreate(DailyAction::CreateTerminal, format!("wt2:local:{IDENTITY}")),
            json(
                value!({"result":{"terminal":{"handle":"term_created","worktreeId":TREE,"executionHostId":"local","surface":"background","warning":PRIVATE}}}),
            ),
        ),
        (Operation::Status, status(Some("openable"))),
    ]);
    let handle = connect_tree(&mut service);
    let result = service
        .daily_action(&handle, DailyAction::CreateTerminal, None)
        .unwrap();
    assert_eq!(result.outcome, "terminalBackgroundCreated");
    assert_eq!(result.desktop.window, DesktopWindow::Openable);
    let args =
        Operation::DailyCreate(DailyAction::CreateTerminal, "wt2:local:instance".into()).args();
    assert_eq!(
        args,
        [
            "terminal",
            "create",
            "--worktree",
            "identity:wt2:local:instance",
            "--environment",
            "local",
            "--json"
        ]
    );
}

#[test]
fn precise_terminal_return_revalidates_and_honors_navigation_skipped() {
    let mut steps = inventory_steps();
    steps.extend([
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list(Kind::Terminal), terminals(vec![terminal()])),
    ]);
    steps.extend(desktop_steps());
    steps.extend([
        (list(Kind::Terminal),terminals(vec![terminal()])),
        (Operation::TerminalSwitch("term_native".into()),json(value!({"result":{"focus":{"handle":"term_native","worktreeId":TREE,"tabId":"native-tab","navigated":false}}}))),
        (Operation::Status,status(Some("available"))),
    ]);
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    let surface = snapshot["terminals"]["rows"][0]["handle"].as_str().unwrap();
    assert_eq!(
        service
            .daily_action(&handle, DailyAction::ReturnSurface, Some(surface))
            .unwrap()
            .outcome,
        "navigationSkipped"
    );
}

#[test]
fn precise_browser_return_uses_page_id_and_worktree_identity() {
    let mut steps = inventory_steps();
    steps.extend([
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list(Kind::Browser), tabs()),
    ]);
    steps.extend(desktop_steps());
    steps.extend([
        (list(Kind::Browser), tabs()),
        (
            Operation::TabSwitch(format!("wt2:local:{IDENTITY}"), "page_native".into()),
            json(value!({"result":{"switched":0,"browserPageId":"page_native"}})),
        ),
        (Operation::Status, status(Some("available"))),
    ]);
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    let surface = snapshot["tabs"]["rows"][0]["handle"].as_str().unwrap();
    assert_eq!(
        service
            .daily_action(&handle, DailyAction::ReturnSurface, Some(surface))
            .unwrap()
            .outcome,
        "browserRequested"
    );
}

#[test]
fn changed_file_opens_project_counts_without_paths_or_urls() {
    for action in [
        DailyAction::OpenFiles,
        DailyAction::OpenDiff,
        DailyAction::OpenBrowser,
    ] {
        let mut steps = vec![(list_op(), trees(vec![tree(IDENTITY, "local")]))];
        steps.extend(desktop_steps());
        steps.extend([
            (Operation::DailyCreate(action,format!("wt2:local:{IDENTITY}")),
                json(if action == DailyAction::OpenBrowser { value!({"result":{"browserPageId":"new_page","url":PRIVATE}}) }
                    else { value!({"result":{"worktree":format!("identity:wt2:local:{IDENTITY}"), "mode":if action == DailyAction::OpenFiles {"edit"} else {"diff"},
                        "opened":[{"path":PRIVATE,"opened":true}],"skipped":[{"path":PRIVATE,"reason":PRIVATE,"opened":false,"skipped":true}],"totalChanged":2}}) })),
            (Operation::Status,status(Some("available"))),
        ]);
        let mut service = setup(steps);
        let handle = connect_tree(&mut service);
        let result =
            serde_json::to_value(service.daily_action(&handle, action, None).unwrap()).unwrap();
        assert!(!result.to_string().contains(PRIVATE));
        if action != DailyAction::OpenBrowser {
            assert_eq!(result["opened"], 1);
            assert_eq!(result["skipped"], 1);
        }
    }
}

#[test]
fn headless_blocked_and_closed_surfaces_never_claim_a_view() {
    let mut service = setup(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("blocked"))),
    ]);
    let handle = connect_tree(&mut service);
    assert_eq!(
        service
            .daily_action(&handle, DailyAction::OpenBrowser, None)
            .unwrap_err()
            .code,
        "desktopBlocked"
    );

    let mut steps = inventory_steps();
    steps.extend([
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list(Kind::Browser), json(value!({"result":{"tabs":[]}}))),
    ]);
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    assert_eq!(
        service
            .daily_action(
                &handle,
                DailyAction::ReturnSurface,
                snapshot["tabs"]["rows"][0]["handle"].as_str()
            )
            .unwrap_err()
            .code,
        "staleSurface"
    );
}

#[test]
fn sleeping_agent_terminal_cannot_be_woken_by_a_return_control() {
    let mut steps = inventory_steps();
    let mut slept = terminal();
    slept["incarnationId"] = Value::Null;
    slept["ptyId"] = Value::Null;
    // Upstream's sleeping summary really can report connected=true.
    steps[2].1 = terminals(vec![slept]);
    steps.push((list_op(), trees(vec![tree(IDENTITY, "local")])));
    let mut service = setup(steps);
    let handle = connect_tree(&mut service);
    let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
    assert_eq!(snapshot["terminals"]["rows"][0]["canReturn"], false);
    let surface = snapshot["terminals"]["rows"][0]["handle"].as_str();
    assert_eq!(
        service
            .daily_action(&handle, DailyAction::ReturnSurface, surface)
            .unwrap_err()
            .code,
        "staleSurface"
    );
}

#[test]
fn stale_surface_before_or_after_desktop_gate_preserves_worktree_and_other_handles() {
    for kind in [Kind::Terminal, Kind::Browser] {
        for after_gate in [false, true] {
            for replacement in [false, true] {
                let changed = || {
                    if kind == Kind::Terminal {
                        if replacement {
                            let mut row = terminal();
                            row["incarnationId"] = value!("new-incarnation");
                            terminals(vec![row])
                        } else {
                            json(value!({"result":{"terminals":[]}}))
                        }
                    } else if replacement {
                        json(
                            value!({"result":{"tabs":[{"worktreeId":TREE,"browserPageId":"replacement-page","title":"Replacement","active":true}]}}),
                        )
                    } else {
                        json(value!({"result":{"tabs":[]}}))
                    }
                };
                let mut steps = inventory_steps();
                steps.push((list_op(), trees(vec![tree(IDENTITY, "local")])));
                if after_gate {
                    steps.push((
                        list(kind),
                        if kind == Kind::Terminal {
                            terminals(vec![terminal()])
                        } else {
                            tabs()
                        },
                    ));
                    steps.extend(desktop_steps());
                }
                steps.push((list(kind), changed()));
                let mut refreshed = inventory_steps();
                refreshed[if kind == Kind::Terminal { 2 } else { 4 }].1 = changed();
                steps.extend(refreshed);
                let mut service = setup(steps);
                let handle = connect_tree(&mut service);
                let before = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
                let section = if kind == Kind::Terminal {
                    "terminals"
                } else {
                    "tabs"
                };
                let surface = before[section]["rows"][0]["handle"].as_str();
                let failure = service
                    .daily_action(&handle, DailyAction::ReturnSurface, surface)
                    .unwrap_err();
                assert_eq!(failure.code, "staleSurface");
                let after = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
                assert_eq!(
                    before["agents"], after["agents"],
                    "unaffected focus keys survive"
                );
                if replacement {
                    assert_ne!(
                        before[section]["rows"][0]["handle"],
                        after[section]["rows"][0]["handle"]
                    );
                } else {
                    assert!(after[section]["rows"].as_array().unwrap().is_empty());
                }
            }
        }
    }
}

#[test]
fn deleted_or_replaced_worktree_remains_stale_selection_before_or_after_gate() {
    for after_gate in [false, true] {
        for replacement in [false, true] {
            let changed = || {
                trees(if replacement {
                    vec![tree("replacement", "local")]
                } else {
                    vec![]
                })
            };
            let mut steps = inventory_steps();
            if after_gate {
                steps.extend([
                    (list_op(), trees(vec![tree(IDENTITY, "local")])),
                    (list(Kind::Browser), tabs()),
                ]);
                let mut gate = desktop_steps();
                gate.last_mut().unwrap().1 = changed();
                steps.extend(gate);
            } else {
                steps.push((list_op(), changed()));
            }
            let mut service = setup(steps);
            let handle = connect_tree(&mut service);
            let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
            let failure = service
                .daily_action(
                    &handle,
                    DailyAction::ReturnSurface,
                    snapshot["tabs"]["rows"][0]["handle"].as_str(),
                )
                .unwrap_err();
            assert_eq!(failure.code, "staleSelection");
        }
    }
}

#[test]
fn disconnected_terminal_cannot_be_returned_to_even_with_unchanged_binding() {
    for after_gate in [false, true] {
        let mut steps = inventory_steps();
        steps.push((list_op(), trees(vec![tree(IDENTITY, "local")])));
        if after_gate {
            steps.push((list(Kind::Terminal), terminals(vec![terminal()])));
            steps.extend(desktop_steps());
        }
        let mut disconnected = terminal();
        disconnected["connected"] = value!(false);
        steps.push((list(Kind::Terminal), terminals(vec![disconnected])));
        let mut service = setup(steps);
        let handle = connect_tree(&mut service);
        let snapshot = serde_json::to_value(service.daily(&handle).unwrap()).unwrap();
        assert_eq!(
            service
                .daily_action(
                    &handle,
                    DailyAction::ReturnSurface,
                    snapshot["terminals"]["rows"][0]["handle"].as_str()
                )
                .unwrap_err()
                .code,
            "staleSurface"
        );
    }
}

#[test]
fn acknowledged_creation_does_not_hide_cleanup_timeout_from_status_probe() {
    let mut service = setup(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::DailyCreate(DailyAction::CreateTerminal, format!("wt2:local:{IDENTITY}")),
            json(
                value!({"result":{"terminal":{"handle":"term_created","worktreeId":TREE,
                "executionHostId":"local","surface":"background"}}}),
            ),
        ),
        (
            Operation::Status,
            Err(error("timeout", "cleanup could not be verified")),
        ),
    ]);
    let handle = connect_tree(&mut service);
    assert_eq!(
        service
            .daily_action(&handle, DailyAction::CreateTerminal, None)
            .unwrap_err(),
        error("timeout", "cleanup could not be verified")
    );
}
