use super::*;
use crate::workbench::daily::Kind;
use serde_json::json as value;

fn list(kind: Kind) -> Operation {
    Operation::DailyList(kind, format!("wt2:local:{IDENTITY}"))
}
fn reference(url: &str) -> serde_json::Value {
    value!({"provider":"github","type":"pr","number":12,"url":url,
        "key":"private-key", "title":"private-title", "origins":[{"sessionId":"private-session"}]})
}
fn references(rows: Vec<serde_json::Value>) -> Result<Vec<u8>> {
    json(value!({"result":{"worktree":{"id":"repo-1::C:/code/tree"}, "references":rows}}))
}
#[test]
fn project_inbox_uses_native_scope_and_projects_only_links_and_known_counts() {
    let mut service = service(vec![
        (list_op(), trees(vec![tree(IDENTITY, "local")])),
        (
            list(Kind::Reference),
            references(vec![
                reference("https://github.com/Example/Project/pull/12"),
                value!({"provider":"linear","type":"issue","number":0,"identifier":"DEV-42", "url":"https://linear.app/example/issue/DEV-42", "taskSourceContext":{"token":"PRIVATE"}}),
            ]),
        ),
        (
            list(Kind::Agent),
            json(
                value!({"result":{"agents":[{"hostId":"local","worktreeId":"repo-1::C:/code/tree","paneKey":"private-pane","kind":"chat","state":"blocked","title":"PRIVATE"}]}}),
            ),
        ),
    ]);
    let connection = service.connect("installed").unwrap();
    let result = serde_json::to_value(
        service
            .project_inbox(&connection.projects[0].handle)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(result["links"].as_array().unwrap().len(), 2);
    assert_eq!(result["actors"]["blocked"], 1);
    assert_eq!(result["links"][0]["state"], "linkOnly");
    assert_eq!(
        result["links"][1]["url"],
        "https://linear.app/example/issue/DEV-42"
    );
    let text = result.to_string();
    for secret in [
        "PRIVATE",
        "private-",
        "repo-1",
        IDENTITY,
        "taskSourceContext",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    assert!(service.project_inbox("path:C:/injected").is_err());
}
#[test]
fn malformed_or_foreign_listings_are_unavailable_and_do_not_claim_empty_success() {
    for url in [
        "https://github.com/Example/Project/pull/12?token=PRIVATE",
        "https://github.com/Example/Project/pull/13",
        "https://github.com.evil/Example/Project/pull/12",
        "https://user:pass@github.com/Example/Project/pull/12",
        "javascript:alert(1)",
    ] {
        let mut service = service(vec![
            (list_op(), trees(vec![tree(IDENTITY, "local")])),
            (list(Kind::Reference), references(vec![reference(url)])),
            (
                list(Kind::Agent),
                json(
                    value!({"result":{"agents":[{"worktreeId":"foreign","paneKey":"pane","hostId":"local","kind":"chat","state":"working"}]}}),
                ),
            ),
        ]);
        let connected = service.connect("installed").unwrap();
        let result = serde_json::to_value(
            service
                .project_inbox(&connected.projects[0].handle)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(result["linksUnavailable"], 1);
        assert_eq!(result["actorsUnavailable"], 1);
        assert!(result["links"].as_array().unwrap().is_empty());
    }
}
#[test]
fn stale_project_registration_prevents_reference_and_actor_reads() {
    let mut moved = serde_json::from_slice::<serde_json::Value>(&repos().unwrap()).unwrap();
    moved["result"]["repos"][0]["path"] = value!("C:/other");
    let mut service = service(vec![(Operation::Projects, json(moved))]);
    let connected = service.connect("installed").unwrap();
    assert_eq!(
        service
            .project_inbox(&connected.projects[0].handle)
            .err()
            .unwrap(),
        stale()
    );
}

#[test]
fn ci_transport_scope_comes_from_revalidated_native_project_registration() {
    let mut service = service(vec![(list_op(), trees(vec![tree(IDENTITY, "local")]))]);
    let connected = service.connect("installed").unwrap();
    assert_eq!(
        service
            .inbox_project_path(&connected.projects[0].handle)
            .unwrap(),
        connected.projects[0].path
    );
    assert!(service.inbox_project_path("foreign-workspace").is_err());
}

#[test]
fn changed_registration_cannot_be_used_for_ci_service_transport() {
    let mut moved = serde_json::from_slice::<serde_json::Value>(&repos().unwrap()).unwrap();
    moved["result"]["repos"][0]["path"] = value!("C:/other");
    let mut service = service(vec![(Operation::Projects, json(moved))]);
    let connected = service.connect("installed").unwrap();
    assert!(service
        .inbox_project_path(&connected.projects[0].handle)
        .is_err());
}
