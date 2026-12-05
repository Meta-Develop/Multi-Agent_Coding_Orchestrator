//! Providerless, process-level exercise of the production one-shot authority.
#![cfg(unix)]
use multi_agent_runtime_system::peer_quota::{
    authority::{AuthorityIdentity, PeerQuotaStore},
    AccountQuotaState, SharedQuotaLedger,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn fixture() -> (tempfile::TempDir, PeerQuotaStore) {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 7,
            generation: 1,
        },
        Duration::from_secs(2),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    store
        .provision(
            SharedQuotaLedger::new(
                60,
                2,
                BTreeMap::from([(1, AccountQuotaState::new(25, 0, now))]),
            )
            .unwrap(),
        )
        .unwrap();
    (directory, store)
}

fn spawn(directory: &std::path::Path, host: u64, payload: &Value) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_peer-quota-authority"))
        .arg(directory)
        .arg("7")
        .arg("1")
        .arg(host.to_string())
        .arg("1")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bytes = serde_json::to_vec(payload).unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    input.write_all(&bytes).unwrap();
    drop(input);
    child
}

fn reply(child: Child) -> Value {
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "endpoint failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let size = u32::from_be_bytes(output.stdout[..4].try_into().unwrap()) as usize;
    assert_eq!(output.stdout.len(), size + 4);
    serde_json::from_slice(&output.stdout[4..]).unwrap()
}

#[test]
fn concurrent_authority_processes_share_one_ceiling_and_claim_once_after_restart() {
    let (directory, _store) = fixture();
    let children: Vec<_> = (11..19)
        .map(|host| {
            spawn(
                directory.path(),
                host,
                &json!({
                    "authority":{"authority_id":7,"generation":1},
                    "operation":{"Reserve":{"account_id":1,"units":10}}
                }),
            )
        })
        .collect();
    let replies: Vec<_> = children.into_iter().map(reply).collect();
    let admitted: Vec<_> = replies
        .iter()
        .filter_map(|reply| reply.pointer("/result/Ok/Reserved"))
        .collect();
    assert_eq!(admitted.len(), 2);
    assert_eq!(
        replies
            .iter()
            .filter(|reply| reply
                .pointer("/result/Err")
                .is_some_and(|error| error == "QuotaExhausted"))
            .count(),
        6
    );
    let reservation = admitted[0].clone();
    let host = reservation["host_id"].as_u64().unwrap();
    let claim =
        json!({"authority":{"authority_id":7,"generation":1},"operation":{"Claim":reservation}});
    let forged = reply(spawn(directory.path(), host + 100, &claim));
    assert_eq!(forged["result"]["Err"], "AuthorityMismatch");
    let claimed = reply(spawn(directory.path(), host, &claim));
    assert_eq!(claimed["result"]["Ok"], "Done");
    let replayed = reply(spawn(directory.path(), host, &claim));
    assert_eq!(replayed["result"]["Err"], "AlreadyClaimed");
}

#[test]
fn forced_account_binding_and_closed_schema_refuse_untrusted_fields() {
    let (directory, _store) = fixture();
    let state = directory.path().join("peer-quota-authority.json");
    let before = std::fs::read(&state).unwrap();
    let wrong = reply(spawn(
        directory.path(),
        11,
        &json!({"authority":{"authority_id":7,"generation":1},"operation":{"Reserve":{"account_id":2,"units":10}}}),
    ));
    assert_eq!(wrong["result"]["Err"], "AuthorityMismatch");
    let invalid = spawn(directory.path(), 11, &json!({"authority":{"authority_id":7,"generation":1},"operation":{"Reserve":{"account_id":1,"units":10,"token":"do-not-persist-or-echo"}}})).wait_with_output().unwrap();
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("do-not-persist-or-echo"));
    assert_eq!(std::fs::read(&state).unwrap(), before);
}
