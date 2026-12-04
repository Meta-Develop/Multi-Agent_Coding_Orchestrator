use super::*;
use std::collections::VecDeque;

const PATH: &str = r"C:\code\project with spaces";
const IDENTITY: &str = "retained-instance";

struct FakeCli {
    steps: VecDeque<(Operation, Result<Vec<u8>>)>,
    catalog: Option<Vec<u8>>,
}
impl Drop for FakeCli {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(
                self.steps.is_empty(),
                "expected all CLI requests to be consumed"
            );
        }
    }
}
impl Cli for FakeCli {
    fn run(&mut self, executable: &Path, operation: Operation) -> Result<Vec<u8>> {
        assert_eq!(executable, Path::new("installed-native-orca.exe"));
        // Fresh catalog checks return the current fixture catalog unless a
        // test explicitly schedules a changed catalog/error.
        if operation == Operation::Projects
            && self
                .steps
                .front()
                .is_none_or(|(op, _)| *op != Operation::Projects)
        {
            return Ok(self.catalog.clone().expect("catalog was listed"));
        }
        let (expected, result) = self.steps.pop_front().expect("no unexpected CLI request");
        assert_eq!(operation, expected);
        if operation == Operation::Projects {
            self.catalog = result.as_ref().ok().cloned();
        }
        result
    }
}
fn json(value: serde_json::Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&value).unwrap())
}
fn status(window: Option<&str>) -> Result<Vec<u8>> {
    json(serde_json::json!({"id":"local-status","ok":true,"result":{
        "target":{"kind":"local"},
        "app":{"running":true,"pid":1234,"desktopWindowStatus":window},
        "runtime":{"state":"ready","reachable":true,"runtimeId":"private-runtime"},
        "graph":{"state":"ready"}
    }}))
}
fn repos() -> Result<Vec<u8>> {
    json(serde_json::json!({"result":{"repos":[{
        "id":"repo-1", "displayName":"Project", "path":PATH,
        "account":{"token":"FAKE-PRIVATE-PAYLOAD"}, "comment":"FAKE-PRIVATE-PAYLOAD"
    },
        {"id":"remote","displayName":"Remote","path":"/remote/project","hostId":"ssh:remote"},
        {"id":"folder","displayName":"Folder","path":"C:/code/folder","kind":"folder"}
    ]},"runtimeToken":"FAKE-PRIVATE-PAYLOAD"}))
}
fn tree(identity: &str, host: &str) -> serde_json::Value {
    serde_json::json!({
        "id":"repo-1::C:/code/tree", "identity": {
            "key": format!("wt2:local:{identity}"), "executionHostId":"local", "instanceId":identity
        }, "repoId":"repo-1",
        "path":"C:/code/tree", "hostId":host, "displayName":"Fix login", "branch":"fix/login",
        "comment":"FAKE-PRIVATE-PAYLOAD", "sessions":[{"token":"FAKE-PRIVATE-PAYLOAD"}]
    })
}
fn trees(rows: Vec<serde_json::Value>) -> Result<Vec<u8>> {
    json(serde_json::json!({"result":{"worktrees":rows}}))
}
fn list_op() -> Operation {
    Operation::Worktrees("repo-1".into())
}
fn service(extra: Vec<(Operation, Result<Vec<u8>>)>) -> Service {
    let mut steps = vec![
        (Operation::Version, Ok(b"1.4.282\r\n".to_vec())),
        (Operation::Projects, repos()),
        (Operation::Status, status(Some("available"))),
    ];
    steps.extend(extra);
    with_steps(steps)
}
fn with_steps(steps: Vec<(Operation, Result<Vec<u8>>)>) -> Service {
    Service {
        cli: Box::new(FakeCli {
            steps: steps.into(),
            catalog: None,
        }),
        runtimes: vec![Runtime {
            choice: RuntimeChoice {
                id: "installed".into(),
                label: "Installed Orca".into(),
            },
            executable: "installed-native-orca.exe".into(),
        }],
        connected: None,
        projects: vec![],
        trees: vec![],
        sequence: 0,
        surfaces: vec![],
    }
}

#[test]
fn connects_lists_and_enters_only_the_retained_local_instance() {
    let mut service = service(vec![
        (
            list_op(),
            trees(vec![tree(IDENTITY, "local"), tree("remote", "ssh:remote")]),
        ),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            json(
                serde_json::json!({"result":{"worktreeId":"repo-1::C:/code/tree","activated":true},"token":"FAKE-PRIVATE-PAYLOAD"}),
            ),
        ),
        (Operation::Status, status(Some("available"))),
    ]);
    let connected = service.connect("installed").unwrap();
    assert_eq!(connected.projects.len(), 1);
    let encoded = serde_json::to_string(&connected).unwrap();
    assert!(!encoded.contains("FAKE-PRIVATE"));
    assert!(!encoded.contains("repo-1"));
    let worktrees = service.worktrees(&connected.projects[0].handle).unwrap();
    assert_eq!(worktrees.len(), 1);
    let encoded = serde_json::to_string(&worktrees).unwrap();
    assert!(!encoded.contains("FAKE-PRIVATE"));
    assert!(!encoded.contains(IDENTITY));
    assert!(!encoded.contains("repoId"));
    service.enter(&worktrees[0].handle).unwrap();
}

#[test]
fn management_is_only_an_explicit_verified_workspace_handoff() {
    for destination in [
        ManagementDestination::Bots,
        ManagementDestination::Automations,
        ManagementDestination::Notifications,
    ] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (Operation::Status, status(Some("available"))),
            (
                Operation::Enter(format!("wt2:local:{IDENTITY}")),
                json(
                    serde_json::json!({"result":{"worktreeId":"repo-1::C:/code/tree","activated":true}}),
                ),
            ),
            (Operation::Status, status(Some("available"))),
        ]);
        let connection = service.connect("installed").unwrap();
        let trees = service.worktrees(&connection.projects[0].handle).unwrap();
        let result = service.management(&trees[0].handle, destination).unwrap();
        let value = serde_json::to_value(result).unwrap();
        assert_eq!(value["activated"], true);
        assert_eq!(value["desktop"]["window"], "available");
        assert_eq!(
            value["destination"],
            serde_json::to_value(destination).unwrap()
        );
        assert_eq!(value.as_object().unwrap().len(), 3);
        // FakeCli accepts only the fixed listed steps. No inventory, pair,
        // schedule, bot lifecycle, connector, account, or send is dispatched.
    }
    for unsupported in [
        "pair",
        "run",
        "enable",
        "create",
        "delete",
        "send",
        "orca://settings/bots",
    ] {
        assert!(
            serde_json::from_value::<ManagementDestination>(serde_json::json!(unsupported))
                .is_err()
        );
    }
}

#[test]
fn management_refuses_recreated_selection_and_blocked_desktop() {
    for recreated in [true, false] {
        let mut extra = vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (
                list_op(),
                trees(vec![tree(
                    if recreated { "new-instance" } else { IDENTITY },
                    "local",
                )]),
            ),
        ];
        if !recreated {
            extra.push((Operation::Status, status(Some("blocked"))));
        }
        let mut service = service(extra);
        let connection = service.connect("installed").unwrap();
        let trees = service.worktrees(&connection.projects[0].handle).unwrap();
        let failure = service
            .management(&trees[0].handle, ManagementDestination::Bots)
            .err()
            .unwrap();
        assert_eq!(
            failure.code,
            if recreated {
                "staleSelection"
            } else {
                "desktopBlocked"
            }
        );
    }
}

#[test]
fn rejects_webview_selectors_and_invalidates_handles_on_refresh() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Projects, repos()),
    ]);
    let connection = service.connect("installed").unwrap();
    let project = &connection.projects[0].handle;
    assert_eq!(service.enter("identity:injected").unwrap_err(), stale());
    assert_eq!(
        service.worktrees("path:C:/injected").err().unwrap(),
        stale()
    );
    let worktrees = service.worktrees(project).unwrap();
    service.projects().unwrap();
    assert_eq!(service.enter(&worktrees[0].handle).unwrap_err(), stale());
    assert_eq!(service.worktrees(project).err().unwrap(), stale());
}

#[test]
fn deleted_or_recreated_instance_never_activates() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            list_op(),
            trees(vec![tree("replacement-instance", "local")]),
        ),
    ]);
    let connected = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connected.projects[0].handle).unwrap();
    assert_eq!(service.enter(&worktrees[0].handle).unwrap_err(), stale());
    assert!(service.trees.is_empty());
}

#[test]
fn commands_have_exact_local_arguments_and_no_shell_interpretation() {
    assert_eq!(
        Operation::Projects.args(),
        ["repo", "list", "--environment", "local", "--json"]
    );
    assert_eq!(
        list_op().args(),
        [
            "worktree",
            "list",
            "--repo",
            "id:repo-1",
            "--environment",
            "local",
            "--json"
        ]
    );
    assert_eq!(
        Operation::Enter(IDENTITY.into()).args(),
        [
            "worktree",
            "activate",
            "--worktree",
            "identity:retained-instance",
            "--environment",
            "local",
            "--json"
        ]
    );
    assert_eq!(Operation::Version.args(), ["--version"]);
}

#[test]
fn identity_key_must_match_the_local_instance_including_encoding() {
    let mut identity = TreeIdentity {
        key: "wt2:local:instance%3A%E6%97%A5%E6%9C%AC".into(),
        execution_host_id: "local".into(),
        instance_id: "instance:日本".into(),
    };
    assert!(local_identity_ok(&identity));
    identity.key = "wt2:local:another-instance".into();
    assert!(!local_identity_ok(&identity));
    identity.key = "wt2:ssh%3Aremote:instance%3A%E6%97%A5%E6%9C%AC".into();
    identity.execution_host_id = "ssh:remote".into();
    assert!(!local_identity_ok(&identity));
}

#[test]
fn version_mismatch_and_unknown_runtime_fail_closed() {
    let mut service = with_steps(vec![(Operation::Version, Ok(b"1.4.283\n".to_vec()))]);
    assert_eq!(
        service.connect("C:/other.exe").err().unwrap().code,
        "invalidRuntime"
    );
    assert_eq!(
        service.connect("installed").err().unwrap().code,
        "unsupportedVersion"
    );
    assert!(service.connected.is_none());
    assert_eq!(service.projects().err().unwrap().code, "disconnected");
}

#[test]
fn malformed_payloads_and_cli_failures_return_only_static_errors() {
    for bytes in [
        b"FAKE-PRIVATE-PAYLOAD".to_vec(),
        b"{\"result\":{\"accounts\":[]}}".to_vec(),
        vec![b'x'; OUTPUT_LIMIT + 1],
    ] {
        let e = decode::<Repos>(&bytes).err().unwrap();
        assert!(!serde_json::to_string(&e).unwrap().contains("FAKE-PRIVATE"));
    }
    let mut service = service(vec![(
        list_op(),
        Err(error("cliFailed", "Orca could not complete the request.")),
    )]);
    let connected = service.connect("installed").unwrap();
    assert!(service.worktrees(&connected.projects[0].handle).is_err());
    assert!(service.trees.is_empty());
}

#[test]
fn unverified_hosts_are_excluded_and_mismatched_or_truncated_rows_fail() {
    let mut mismatch = tree(IDENTITY, "local");
    mismatch["repoId"] = "different-repo".into();
    let mut unknown_host = tree(IDENTITY, "local");
    unknown_host.as_object_mut().unwrap().remove("hostId");
    unknown_host.as_object_mut().unwrap().remove("identity");
    let mut contradictory_host = tree(IDENTITY, "local");
    contradictory_host["identity"]["executionHostId"] = "ssh:remote".into();
    let mut service = service(vec![
        (list_op(), trees(vec![unknown_host])),
        (list_op(), trees(vec![mismatch])),
        (list_op(), trees(vec![contradictory_host])),
        (
            list_op(),
            json(serde_json::json!({"result":{"worktrees":[],"truncated":true}})),
        ),
    ]);
    let connected = service.connect("installed").unwrap();
    let handle = &connected.projects[0].handle;
    assert!(service.worktrees(handle).unwrap().is_empty());
    assert_eq!(service.worktrees(handle).err().unwrap(), invalid());
    assert_eq!(service.worktrees(handle).err().unwrap(), invalid());
    assert_eq!(service.worktrees(handle).err().unwrap(), invalid());
}

#[test]
fn rejects_duplicate_project_paths_and_refuses_failed_connection() {
    let mut service = with_steps(vec![
        (Operation::Version, Ok(b"1.4.282\n".to_vec())),
        (
            Operation::Projects,
            json(serde_json::json!({"result":{"repos":[
                {"id":"a","displayName":"A","path":PATH},
                {"id":"b","displayName":"B","path":PATH.to_uppercase()}
            ]}})),
        ),
    ]);
    assert!(service.connect("installed").is_err());
    assert!(service.connected.is_none());
    assert!(service.trees.is_empty());
}

// Contract fixtures transcribed from the pinned installed 1.4.282 sources:
// execution-host.js:isRepoOnCatalogHost / normalizeHostPart, the Git porcelain
// parser, runtime/status/status.js, and the native graph's worktree activation.
#[test]
fn installed_repo_owner_contract_filters_remote_drive_duplicates_before_deduplication() {
    let mut rows = vec![];
    for (host, connection) in [
        (None, None),
        (Some(" local \t"), Some(" \u{feff}")),
        (Some("\u{feff}local\u{a0}"), None),
        (Some(" \t"), Some("")),
        (Some(""), None),
        (None, Some("\u{2000}")),
    ] {
        let index = rows.len();
        rows.push(
            serde_json::json!({"id":format!("local-{index}"),"displayName":"Local",
            "path":format!("C:/local/{index}"), "executionHostId":host,"connectionId":connection}),
        );
    }
    // These deliberately duplicate a local Windows path. None may poison its
    // listing or be offered for local worktree queries, regardless of order.
    for (host, connection) in [
        (Some("ssh:win"), None),
        (Some("runtime:windows"), None),
        (None, Some("legacy-win")),
        (Some("local"), Some("stale-connection")),
        (Some("unknown-owner"), None),
        (Some("\u{85}"), None),
        (None, Some("\u{85}")),
    ] {
        rows.insert(
            0,
            serde_json::json!({"id":"remote","displayName":"Remote",
            "path":"c:\\LOCAL\\0", "executionHostId":host,"connectionId":connection}),
        );
    }
    let mut service = with_steps(vec![
        (Operation::Version, Ok(b"1.4.282\n".to_vec())),
        (
            Operation::Projects,
            json(serde_json::json!({"result":{"repos":rows}})),
        ),
        (Operation::Status, status(Some("openable"))),
        (Operation::Worktrees("local-0".into()), trees(vec![])),
    ]);
    let connection = service.connect("installed").unwrap();
    assert_eq!(connection.projects.len(), 6);
    assert!(connection.projects.iter().all(|p| p.name == "Local"));
    assert!(service
        .worktrees(&connection.projects[0].handle)
        .unwrap()
        .is_empty());
}

fn detached_tree() -> serde_json::Value {
    let mut detached = tree("detached-instance", "local");
    detached["id"] = "repo-1::C:/code/detached".into();
    detached["path"] = "C:/code/detached".into();
    detached["displayName"] = "Detached".into();
    detached["branch"] = "".into();
    detached
}
fn activated(id: &str) -> Result<Vec<u8>> {
    json(serde_json::json!({"id":"request","ok":true,"result":{
        "repoId":"repo-1","worktreeId":id,"activated":true,"sleepingAgentWake":null
    },"_meta":{"runtimeId":"private-runtime"}}))
}

#[test]
fn detached_head_preserves_every_local_worktree_on_listing_and_revalidation() {
    for selected in 0..2 {
        let rows = vec![tree(IDENTITY, "local"), detached_tree()];
        let chosen = &rows[selected];
        let mut service = service(vec![
            (list_op(), trees(rows.clone())),
            (list_op(), trees(rows.clone())),
            (
                Operation::Enter(chosen["identity"]["key"].as_str().unwrap().into()),
                activated(chosen["id"].as_str().unwrap()),
            ),
            (Operation::Status, status(Some("openable"))),
        ]);
        let connection = service.connect("installed").unwrap();
        let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
        assert_eq!(worktrees.len(), 2);
        assert_eq!(worktrees[0].branch.as_deref(), Some("fix/login"));
        assert_eq!(worktrees[1].branch, None);
        assert_eq!(service.trees[1].1.branch, None);
        let result = service.enter(&worktrees[selected].handle).unwrap();
        assert!(result.activated);
        assert_eq!(result.desktop.window, DesktopWindow::Openable);
        assert_eq!(service.trees.len(), 2);
    }
}

#[test]
fn nonempty_invalid_branch_still_fails_instead_of_silently_losing_rows() {
    let mut bad = detached_tree();
    bad["branch"] = "bad\nbranch".into();
    let mut service = service(vec![(list_op(), trees(vec![tree(IDENTITY, "local"), bad]))]);
    let connection = service.connect("installed").unwrap();
    assert_eq!(
        service
            .worktrees(&connection.projects[0].handle)
            .err()
            .unwrap(),
        invalid()
    );
    assert!(service.trees.is_empty());
}

#[test]
fn installed_status_contract_never_equates_a_running_process_with_a_desktop() {
    for (window, expected) in [
        (Some("available"), DesktopWindow::Available),
        (Some("openable"), DesktopWindow::Openable),
        (Some("blocked"), DesktopWindow::Blocked),
        (Some("initializing"), DesktopWindow::Initializing),
        (None, DesktopWindow::Unknown),
        (Some("future-status"), DesktopWindow::Unknown),
    ] {
        let projected =
            DesktopStatus::from(decode::<NativeStatus>(&status(window).unwrap()).unwrap());
        assert_eq!(projected.window, expected);
        let encoded = serde_json::to_string(&projected).unwrap();
        assert!(!encoded.contains("private-runtime"));
        assert!(!encoded.contains("1234"));
    }
    let inconsistent = serde_json::json!({"result":{"app":{"running":false,"desktopWindowStatus":"available"},"runtime":{"reachable":true}}});
    assert_eq!(
        DesktopStatus::from(decode::<NativeStatus>(&json(inconsistent).unwrap()).unwrap()).window,
        DesktopWindow::Unknown
    );
}

#[test]
fn activation_reports_headless_blocked_unknown_and_desktop_without_opening_automatically() {
    for window in [Some("openable"), Some("blocked"), Some("available"), None] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (
                Operation::Enter(format!("wt2:local:{IDENTITY}")),
                activated("repo-1::C:/code/tree"),
            ),
            (Operation::Status, status(window)),
        ]);
        let connection = service.connect("installed").unwrap();
        let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
        let result = service.enter(&worktrees[0].handle).unwrap();
        assert!(result.activated);
        assert_eq!(
            result.desktop.window == DesktopWindow::Available,
            window == Some("available")
        );
    }
}

#[test]
fn status_failure_after_activation_preserves_success_without_claiming_a_window() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            activated("repo-1::C:/code/tree"),
        ),
        (Operation::Status, Err(invalid())),
    ]);
    let connection = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
    let result = service.enter(&worktrees[0].handle).unwrap();
    assert!(result.activated);
    assert_eq!(result.desktop, DesktopStatus::default());
}

#[test]
fn open_orca_is_explicit_and_verifies_window_then_revalidates_before_handoff() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (Operation::OpenOrca, status(Some("available"))),
        (Operation::Status, status(Some("available"))),
        (
            list_op(),
            trees(vec![tree(IDENTITY, "local"), detached_tree()]),
        ),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            activated("repo-1::C:/code/tree"),
        ),
        (Operation::Status, status(Some("available"))),
    ]);
    let connection = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
    let result = service
        .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
        .unwrap();
    assert!(result.activated);
    assert_eq!(result.desktop.window, DesktopWindow::Available);
    assert_eq!(
        Operation::Status.args(),
        ["status", "--environment", "local", "--json"]
    );
}

#[test]
fn open_orca_refuses_blocked_or_unverified_hosts_and_never_stops_servers() {
    for window in [Some("blocked"), Some("initializing"), None] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (Operation::Status, status(window)),
        ]);
        let connection = service.connect("installed").unwrap();
        let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
        let result = service
            .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
            .unwrap_err();
        assert_eq!(
            result.code,
            if window == Some("blocked") {
                "desktopBlocked"
            } else {
                "desktopUnavailable"
            }
        );
    }
}

#[test]
fn open_orca_requires_both_open_response_and_fresh_status_to_prove_a_window() {
    for (opened, verified) in [("openable", "available"), ("available", "blocked")] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (Operation::Status, status(Some("openable"))),
            (Operation::OpenOrca, status(Some(opened))),
            (Operation::Status, status(Some(verified))),
        ]);
        let connection = service.connect("installed").unwrap();
        let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
        assert_eq!(
            service
                .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
                .unwrap_err()
                .code,
            if verified == "blocked" {
                "desktopBlocked"
            } else {
                "desktopUnavailable"
            }
        );
    }
}

#[test]
fn activation_requires_positive_acknowledgment_and_retained_worktree_id() {
    for result in [
        serde_json::json!({"worktreeId":"repo-1::C:/code/tree","activated":false}),
        serde_json::json!({"worktreeId":"repo-1::C:/code/tree"}),
        serde_json::json!({"worktreeId":"different","activated":true}),
    ] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (
                Operation::Enter(format!("wt2:local:{IDENTITY}")),
                json(serde_json::json!({"result":result})),
            ),
        ]);
        let connection = service.connect("installed").unwrap();
        let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
        assert_eq!(service.enter(&worktrees[0].handle).unwrap_err(), invalid());
    }
}

#[test]
fn desktop_open_does_not_retarget_a_worktree_recreated_during_graph_handoff() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (Operation::OpenOrca, status(Some("available"))),
        (Operation::Status, status(Some("available"))),
        (list_op(), trees(vec![tree("replacement", "local")])),
    ]);
    let connection = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
    assert_eq!(
        service
            .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
            .unwrap_err(),
        stale()
    );
    assert!(service.trees.is_empty());
}

#[test]
fn window_lost_after_open_and_activation_is_reported_as_headless() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (Operation::OpenOrca, status(Some("available"))),
        (Operation::Status, status(Some("available"))),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            activated("repo-1::C:/code/tree"),
        ),
        (Operation::Status, status(Some("openable"))),
    ]);
    let connection = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
    let result = service
        .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
        .unwrap();
    assert!(result.activated);
    assert_eq!(result.desktop.window, DesktopWindow::Openable);
}

#[test]
fn failed_open_is_classified_as_blocked_only_from_fresh_official_status() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (
            Operation::OpenOrca,
            Err(error("cliFailed", "Orca could not complete the request.")),
        ),
        (Operation::Status, status(Some("blocked"))),
    ]);
    let connection = service.connect("installed").unwrap();
    let worktrees = service.worktrees(&connection.projects[0].handle).unwrap();
    assert_eq!(
        service
            .enter_action(&worktrees[0].handle, EnterAction::OpenOrca)
            .unwrap_err()
            .code,
        "desktopBlocked"
    );
}

// Model native repo resolution BEFORE host filtering. A path matching two
// registrations is ambiguous even when Workbench offers only the local one.
struct CatalogCli {
    rows: Vec<serde_json::Value>,
    checks: usize,
    tree_queries: usize,
    activations: usize,
    change_on_check: Option<(usize, Vec<serde_json::Value>)>,
}
impl Cli for CatalogCli {
    fn run(&mut self, _: &Path, operation: Operation) -> Result<Vec<u8>> {
        match operation {
            Operation::Version => Ok(b"1.4.282\n".to_vec()),
            Operation::Status => status(Some("available")),
            Operation::Projects => {
                self.checks += 1;
                if let Some((check, rows)) = &self.change_on_check {
                    if *check == self.checks {
                        self.rows = rows.clone();
                    }
                }
                json(serde_json::json!({"result":{"repos":self.rows}}))
            }
            Operation::Worktrees(_) => {
                self.tree_queries += 1;
                let args = operation.args();
                let selector = &args[3];
                let matches: Vec<_> = self
                    .rows
                    .iter()
                    .filter(|row| {
                        if let Some(id) = selector.strip_prefix("id:") {
                            row["id"] == id
                        } else if let Some(path) = selector.strip_prefix("path:") {
                            canonical_repo_path(row["path"].as_str().unwrap())
                                == canonical_repo_path(path)
                        } else {
                            false
                        }
                    })
                    .collect();
                if matches.len() != 1 {
                    return Err(error("cliFailed", "Ambiguous native repo selector."));
                }
                assert_eq!(selector, "id:repo-1");
                assert_eq!(matches[0]["executionHostId"], "local");
                trees(vec![tree(IDENTITY, "local")])
            }
            Operation::Enter(_) => {
                self.activations += 1;
                assert_eq!(self.checks, 3, "revalidate before listing AND activation");
                assert_eq!(self.tree_queries, 2);
                activated("repo-1::C:/code/tree")
            }
            // This catalog-only fake must also compile with other supported
            // operation families, while refusing every unexpected request.
            unexpected => panic!("unexpected operation in catalog fixture: {unexpected:?}"),
        }
    }
}
fn catalog_rows() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({"id":"remote-repo","path":PATH,"displayName":"Remote","executionHostId":"ssh:win"}),
        serde_json::json!({"id":"repo-1","path":PATH,"displayName":"Local","executionHostId":"local"}),
    ]
}
fn catalog_service(
    rows: Vec<serde_json::Value>,
    change: Option<(usize, Vec<serde_json::Value>)>,
) -> Service {
    let mut service = with_steps(vec![]);
    service.cli = Box::new(CatalogCli {
        rows,
        checks: 0,
        tree_queries: 0,
        activations: 0,
        change_on_check: change,
    });
    service
}
#[test]
fn identical_local_remote_paths_use_official_id_through_listing_and_activation() {
    for reversed in [false, true] {
        let mut rows = catalog_rows();
        if reversed {
            rows.reverse();
        }
        let mut service = catalog_service(rows, None);
        let connected = service.connect("installed").unwrap();
        assert_eq!(connected.projects.len(), 1);
        let project = &connected.projects[0];
        for selector in ["id:repo-1", "repo-1", "path:C:/code/tree", "remote-repo"] {
            assert_eq!(service.worktrees(selector).err().unwrap(), stale());
            assert_eq!(service.enter(selector).err().unwrap(), stale());
        }
        let trees = service.worktrees(&project.handle).unwrap();
        assert!(!serde_json::to_string(&trees).unwrap().contains(IDENTITY));
        service.enter(&trees[0].handle).unwrap();
    }
}
#[test]
fn changed_repo_id_owner_path_or_duplicate_id_prevents_native_reuse() {
    let original = catalog_rows();
    let mut changed = Vec::new();
    changed.push(vec![original[0].clone()]); // local deleted
    let mut new_id = original.clone();
    new_id[1]["id"] = "recreated-same-path".into();
    changed.push(new_id);
    for (key, value) in [
        ("executionHostId", "ssh:moved"),
        ("connectionId", "remote-connection"),
        ("hostId", "ssh:legacy"),
        ("path", "C:/different/project"),
        ("kind", "folder"),
    ] {
        let mut rows = original.clone();
        rows[1][key] = value.into();
        changed.push(rows);
    }
    let mut duplicate = original.clone();
    duplicate[0]["id"] = "repo-1".into();
    changed.push(duplicate);
    for rows in changed {
        for at in [2, 3] {
            let mut service = catalog_service(original.clone(), Some((at, rows.clone())));
            let connected = service.connect("installed").unwrap();
            let handle = &connected.projects[0].handle;
            if at == 2 {
                assert_eq!(service.worktrees(handle).err().unwrap(), stale());
            } else {
                let trees = service.worktrees(handle).unwrap();
                assert_eq!(service.enter(&trees[0].handle).err().unwrap(), stale());
            }
            assert!(service.trees.is_empty());
        }
    }
}
#[test]
fn canonical_stored_drive_path_can_reuse_id_without_retargeting() {
    let original = catalog_rows();
    let mut normalized = original.clone();
    normalized[1]["path"] = "c:/code//PROJECT WITH SPACES/".into();
    let mut service = catalog_service(original, Some((2, normalized)));
    let connected = service.connect("installed").unwrap();
    let trees = service.worktrees(&connected.projects[0].handle).unwrap();
    service.enter(&trees[0].handle).unwrap();
}

#[path = "workbench_daily_tests.rs"]
mod daily_tests;

#[path = "workbench_inbox_tests.rs"]
mod inbox_tests;

#[test]
fn catalog_fixture_rejects_every_unexpected_operation() {
    for operation in [
        Operation::OpenOrca,
        Operation::DailyList(daily::Kind::Terminal, "fixture".into()),
        Operation::DailyCreate(DailyAction::CreateTerminal, "fixture".into()),
        Operation::TerminalSwitch("fixture".into()),
        Operation::TabSwitch("fixture".into(), "page".into()),
    ] {
        let mut cli = CatalogCli {
            rows: catalog_rows(),
            checks: 0,
            tree_queries: 0,
            activations: 0,
            change_on_check: None,
        };
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cli.run(Path::new("fixture"), operation)
        }))
        .expect_err("catalog-only fake must reject unexpected operations");
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.starts_with("unexpected operation in catalog fixture:"));
    }
}

#[test]
fn explicit_operator_launch_can_start_before_connecting_or_listing_projects() {
    let mut service = with_steps(vec![
        (Operation::Version, Ok(b"1.4.282\n".to_vec())),
        (
            Operation::Status,
            json(serde_json::json!({"result": {
                "app": {"running": false}, "runtime": {"reachable": false}
            }})),
        ),
        (Operation::OpenOrca, status(Some("available"))),
        (Operation::Status, status(Some("available"))),
        (Operation::Projects, repos()),
        (Operation::Status, status(Some("available"))),
    ]);
    let connection = service
        .connect_action("installed", EnterAction::OpenOrca)
        .unwrap();
    assert_eq!(connection.desktop.window, DesktopWindow::Available);
    assert_eq!(connection.projects.len(), 1);
    assert!(
        service.trees.is_empty(),
        "startup does not activate an arbitrary worktree"
    );
}

#[test]
fn operator_launch_never_bypasses_version_or_blocked_window_gates() {
    let mut wrong_version = with_steps(vec![(Operation::Version, Ok(b"1.0.0\n".to_vec()))]);
    assert_eq!(
        wrong_version
            .connect_action("installed", EnterAction::OpenOrca)
            .err()
            .unwrap()
            .code,
        "unsupportedVersion"
    );
    let mut blocked = with_steps(vec![
        (Operation::Version, Ok(b"1.4.282\n".to_vec())),
        (Operation::Status, status(Some("blocked"))),
    ]);
    assert_eq!(
        blocked
            .connect_action("installed", EnterAction::OpenOrca)
            .err()
            .unwrap()
            .code,
        "desktopBlocked"
    );
}

#[test]
fn open_cleanup_timeout_is_preserved_without_retry_or_status_reclassification() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (
            Operation::OpenOrca,
            Err(error("timeout", "cleanup could not be verified")),
        ),
    ]);
    let connection = service.connect("installed").unwrap();
    let trees = service.worktrees(&connection.projects[0].handle).unwrap();
    let failure = service
        .enter_action(&trees[0].handle, EnterAction::OpenOrca)
        .unwrap_err();
    assert_eq!(failure, error("timeout", "cleanup could not be verified"));
}

#[test]
fn post_activation_status_never_hides_unverified_cleanup() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            Operation::Enter(format!("wt2:local:{IDENTITY}")),
            activated("repo-1::C:/code/tree"),
        ),
        (
            Operation::Status,
            Err(error("timeout", "cleanup could not be verified")),
        ),
    ]);
    let connection = service.connect("installed").unwrap();
    let trees = service.worktrees(&connection.projects[0].handle).unwrap();
    assert_eq!(
        service.enter(&trees[0].handle).unwrap_err(),
        error("timeout", "cleanup could not be verified")
    );
}

#[test]
fn failed_open_does_not_hide_timeout_from_its_classification_probe() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (Operation::Status, status(Some("openable"))),
        (
            Operation::OpenOrca,
            Err(error("cliFailed", "launch failed")),
        ),
        (
            Operation::Status,
            Err(error("timeout", "cleanup could not be verified")),
        ),
    ]);
    let connection = service.connect("installed").unwrap();
    let trees = service.worktrees(&connection.projects[0].handle).unwrap();
    assert_eq!(
        service
            .enter_action(&trees[0].handle, EnterAction::OpenOrca)
            .unwrap_err(),
        error("timeout", "cleanup could not be verified")
    );
}
