use super::*;
use std::collections::VecDeque;

const PATH: &str = r"C:\code\project with spaces";
const IDENTITY: &str = "retained-instance";

struct FakeCli {
    steps: VecDeque<(Operation, Result<Vec<u8>>)>,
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
        let (expected, result) = self.steps.pop_front().expect("no unexpected CLI request");
        assert_eq!(operation, expected);
        result
    }
}
fn json(value: serde_json::Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&value).unwrap())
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
    Operation::Worktrees(PATH.into())
}
fn service(extra: Vec<(Operation, Result<Vec<u8>>)>) -> Service {
    let mut steps = vec![
        (Operation::Version, Ok(b"1.4.282\r\n".to_vec())),
        (Operation::Projects, repos()),
    ];
    steps.extend(extra);
    with_steps(steps)
}
fn with_steps(steps: Vec<(Operation, Result<Vec<u8>>)>) -> Service {
    Service {
        cli: Box::new(FakeCli {
            steps: steps.into(),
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
                serde_json::json!({"result":{"worktreeId":"repo-1::C:/code/tree"},"token":"FAKE-PRIVATE-PAYLOAD"}),
            ),
        ),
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
            &format!("path:{PATH}"),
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
