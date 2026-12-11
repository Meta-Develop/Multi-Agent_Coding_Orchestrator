//! Providerless, process-level exercise of the production one-shot authority.
#![cfg(unix)]
use multi_agent_runtime_system::peer_quota::{
    authority::{AuthorityIdentity, PeerQuotaStore},
    AccountQuotaState, PeerAdmissionRequest, PeerUsageReceipt, PeerUsageSettlement,
    SharedQuotaLedger,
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
    store
        .provision(
            SharedQuotaLedger::new(
                60,
                2,
                BTreeMap::from([(1, AccountQuotaState::new(25, 0, now()))]),
            )
            .unwrap(),
        )
        .unwrap();
    (directory, store)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

#[test]
fn bound_attempt_survives_lost_ack_and_reconciles_before_next_reserve() {
    let (directory, store) = fixture();
    let start = |host, operation: Value| {
        spawn(
            directory.path(),
            host,
            &json!({"authority": {"authority_id": 7, "generation": 1}, "operation": operation}),
        )
    };
    let call = |host, operation| reply(start(host, operation))["result"].clone();
    let time = now();
    let request = store.reserve(1, 11, 20, time).unwrap();
    let attempt = [33_u8; 32];
    let claim = json!({"ClaimAttempt": [request, attempt]});
    assert_eq!(call(12, claim.clone())["Err"], "AuthorityMismatch");
    assert_eq!(
        call(
            11,
            json!({"ClaimAttempt": [PeerAdmissionRequest { account_id: 2, ..request }, attempt]})
        )["Err"],
        "AuthorityMismatch"
    );
    let mut first_claim = start(11, claim.clone());
    assert!(first_claim.wait().unwrap().success());
    drop(first_claim); // the dispatch never receives its claim acknowledgement
    assert_eq!(call(11, claim)["Err"], "AlreadyClaimed");
    assert_eq!(
        call(11, json!({"Cancel": request}))["Err"],
        "AlreadyClaimed"
    );
    assert_eq!(
        call(11, json!({"Settle": request})),
        json!({"Ok": {"Settlement": null}})
    );
    assert_eq!(
        store.claimed_attempt(1, 11, attempt).unwrap(),
        Some(request)
    );
    assert_eq!(store.claimed_attempt(1, 12, attempt).unwrap(), None);

    let fresh_hold = store.reserve(1, 11, 5, now()).unwrap();
    assert_eq!(
        call(11, json!({"ClaimAttempt": [fresh_hold, attempt]}))["Err"],
        "AlreadyClaimed"
    );
    assert_eq!(call(11, json!({"Cancel": fresh_hold}))["Ok"], "Done");
    assert_eq!(call(11, json!({"Cancel": fresh_hold}))["Ok"], "Done");
    assert_eq!(
        store.reserve(1, 12, 6, now()),
        Err(multi_agent_runtime_system::peer_quota::PeerQuotaError::QuotaExhausted)
    );

    store
        .record_observed_usage(
            PeerUsageSettlement {
                account_id: request.account_id,
                host_id: request.host_id,
                reservation_id: request.reservation_id,
                actual_units: 4,
            },
            now(),
        )
        .unwrap();
    let result = call(12, json!({"Reserve": {"account_id": 1, "units": 21}}));
    assert!(result["Ok"]["Reserved"].is_object());
    assert_eq!(
        store.claimed_attempt(1, 11, attempt).unwrap(),
        Some(request)
    );
    let settlement = json!({"Settle": request});
    let original = call(11, settlement.clone());
    assert_eq!(original["Ok"]["Settlement"]["combined_used_units"], 4);
    assert_eq!(call(11, settlement), original);
}

#[test]
fn forced_command_settles_trusted_usage_against_one_account_and_replays_original_receipt() {
    let (directory, store) = fixture();
    let call = |host, operation: Value| {
        reply(spawn(
            directory.path(),
            host,
            &json!({"authority": {"authority_id": 7, "generation": 1}, "operation": operation}),
        ))["result"]
            .clone()
    };
    let reserve = |units| json!({"Reserve": {"account_id": 1, "units": units}});
    let a: PeerAdmissionRequest =
        serde_json::from_value(call(11, reserve(10))["Ok"]["Reserved"].clone()).unwrap();
    let b: PeerAdmissionRequest =
        serde_json::from_value(call(12, reserve(10))["Ok"]["Reserved"].clone()).unwrap();
    assert_eq!(call(13, reserve(6))["Err"], "QuotaExhausted");
    let settle_a = json!({"Settle": a});
    assert_eq!(call(11, settle_a.clone())["Err"], "ReservationNotClaimed");
    assert_eq!(call(11, json!({"Claim": a}))["Ok"], "Done");
    assert_eq!(call(12, json!({"Claim": b}))["Ok"], "Done");
    assert_eq!(
        call(11, settle_a.clone()),
        json!({"Ok": {"Settlement": null}})
    );
    assert_eq!(call(13, reserve(6))["Err"], "QuotaExhausted");
    assert_eq!(call(12, settle_a.clone())["Err"], "AuthorityMismatch");
    assert_eq!(
        call(
            12,
            json!({"Settle": PeerAdmissionRequest { host_id: 12, ..a }}),
        )["Err"],
        "ReservationConflict"
    );
    assert_eq!(
        call(
            11,
            json!({"Settle": PeerAdmissionRequest { account_id: 2, ..a }})
        )["Err"],
        "AuthorityMismatch"
    );
    assert_eq!(
        call(
            11,
            json!({"Settle": PeerAdmissionRequest { reserved_units: 1, ..a }})
        )["Err"],
        "ReservationConflict"
    );
    let mut false_usage = serde_json::to_value(a).unwrap();
    false_usage["actual_units"] = json!(0);
    let rejected = spawn(
        directory.path(),
        11,
        &json!({
            "authority": {"authority_id": 7, "generation": 1},
            "operation": {"Settle": false_usage}
        }),
    )
    .wait_with_output()
    .unwrap();
    assert!(!rejected.status.success());
    assert_eq!(call(13, reserve(6))["Err"], "QuotaExhausted");

    let observe = |request: PeerAdmissionRequest, actual_units| {
        let usage = PeerUsageSettlement {
            account_id: request.account_id,
            host_id: request.host_id,
            reservation_id: request.reservation_id,
            actual_units,
        };
        assert_eq!(store.record_observed_usage(usage, now()).unwrap(), request);
    };
    observe(a, 3);
    assert_eq!(call(13, reserve(6))["Err"], "QuotaExhausted");
    let original = call(11, settle_a.clone());
    let receipt: PeerUsageReceipt =
        serde_json::from_value(original["Ok"]["Settlement"].clone()).unwrap();
    assert_eq!(receipt.settlement.actual_units, 3);
    assert_eq!(receipt.combined_used_units, 3);
    assert_eq!(receipt.remaining_reserved_units, 10);

    // Another authority process admits against the margin released by A.
    let c: PeerAdmissionRequest =
        serde_json::from_value(call(13, reserve(7))["Ok"]["Reserved"].clone()).unwrap();
    observe(b, 11);
    assert_eq!(call(13, json!({"Claim": c}))["Err"], "QuotaExhausted");
    let b_result = call(12, json!({"Settle": b}));
    let receipt: PeerUsageReceipt =
        serde_json::from_value(b_result["Ok"]["Settlement"].clone()).unwrap();
    assert_eq!(receipt.combined_used_units, 14);
    assert_eq!(receipt.remaining_reserved_units, 7);
    let state = directory.path().join("peer-quota-authority.json");
    let before_replay = std::fs::read(&state).unwrap();
    assert_eq!(call(11, settle_a), original);
    assert_eq!(std::fs::read(&state).unwrap(), before_replay);
    assert_eq!(call(13, json!({"Cancel": c}))["Ok"], "Done");
    // The account still has margin, but an observed dispatch overrun latches
    // admission for this quota window.
    assert_eq!(call(13, reserve(1))["Err"], "QuotaExhausted");
}
