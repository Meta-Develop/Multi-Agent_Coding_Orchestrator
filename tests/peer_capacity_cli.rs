use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const BIN: &str = env!("CARGO_BIN_EXE_mars");

fn run(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(BIN)
        .current_dir(directory)
        .args(["peer", "capacity", "--json"])
        .args(arguments)
        .output()
        .expect("run capacity CLI")
}

fn healthy_snapshot() -> Value {
    json!({
        "free_cpu_cores":4, "free_memory_bytes":8_000_000_000u64,
        "free_disk_bytes":100_000_000_000u64, "qualified_runtimes":["codex"],
        "qualified_role_categories":["non_delegating_terminal_worker"],
        "sampled_at_unix_secs":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
        "activity_state":"idle", "protected_activity":"clear", "other_work":"clear"
    })
}

fn parse(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("capacity JSON")
}

#[test]
fn captured_healthy_contract_is_evaluated_without_repository_or_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("snapshot.json");
    let bytes = serde_json::to_vec(&healthy_snapshot()).unwrap();
    fs::write(&path, &bytes).unwrap();
    let report = parse(run(directory.path(), &["--snapshot", "snapshot.json"]));
    assert_eq!(report["source"], "snapshot");
    assert_eq!(report["advertisement"]["free_cpu_cores"], 4);
    assert_eq!(
        report["advertisement"]["free_memory_bytes"],
        8_000_000_000u64
    );
    assert_eq!(
        report["advertisement"]["free_disk_bytes"],
        100_000_000_000u64
    );
    assert_eq!(report["mars_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["dispatch"]["decision"], "admissible");
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn protected_busy_missing_uncertain_stale_and_future_snapshots_are_zero() {
    let directory = tempfile::tempdir().unwrap();
    for case in 0..8 {
        let mut snapshot = healthy_snapshot();
        match case {
            0 => snapshot["activity_state"] = json!("protected_session_active"),
            1 => snapshot["protected_activity"] = json!("uncertain"),
            2 => snapshot["other_work"] = json!("active"),
            3 => snapshot
                .as_object_mut()
                .unwrap()
                .remove("protected_activity")
                .map(|_| ())
                .unwrap(),
            4 => snapshot["qualified_runtimes"] = json!([]),
            5 => snapshot["sampled_at_unix_secs"] = json!(1),
            6 => snapshot["sampled_at_unix_secs"] = json!(u64::MAX),
            _ => snapshot["free_memory_bytes"] = Value::Null,
        }
        fs::write(
            directory.path().join("snapshot.json"),
            serde_json::to_vec(&snapshot).unwrap(),
        )
        .unwrap();
        let report = parse(run(directory.path(), &["--snapshot", "snapshot.json"]));
        assert_eq!(report["advertisement"]["free_cpu_cores"], 0, "case {case}");
        assert_eq!(report["advertisement"]["free_memory_bytes"], 0);
        assert_eq!(report["advertisement"]["free_disk_bytes"], 0);
        assert_eq!(report["dispatch"]["decision"], "refused");
    }
}

#[test]
fn local_probe_is_on_demand_and_fails_closed_without_activity_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let report = parse(run(directory.path(), &[]));
    assert_eq!(report["source"], "local");
    assert_eq!(report["advertisement"]["free_cpu_cores"], 0);
    assert_eq!(report["dispatch"]["decision"], "refused");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn bounded_closed_serde_and_remote_route_refusals_never_fall_back() {
    let directory = tempfile::tempdir().unwrap();
    for mut value in [healthy_snapshot(), healthy_snapshot(), healthy_snapshot()] {
        // Exercise oversized lists, numeric overflow and forbidden arbitrary fields.
        let case = fs::read_dir(directory.path()).unwrap().count();
        match case {
            0 => value["qualified_runtimes"] = json!(vec!["codex"; 33]),
            1 => value["free_cpu_cores"] = json!(u64::MAX),
            _ => value["access_token"] = json!("secret-sentinel"),
        }
        let name = format!("snapshot-{case}.json");
        fs::write(
            directory.path().join(&name),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        let output = run(directory.path(), &["--snapshot", &name]);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-sentinel"));
    }
    fs::write(directory.path().join("target.json"), b"{}").unwrap();
    fs::write(
        directory.path().join("oversize.json"),
        vec![b' '; 64 * 1024 + 1],
    )
    .unwrap();
    let output = run(directory.path(), &["--snapshot", "oversize.json"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let output = run(directory.path(), &["--ssh-target", "target.json"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no fallback"));
    let output = run(
        directory.path(),
        &[
            "--registry",
            "absent-registry.json",
            "--ssh-target",
            "target.json",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!directory.path().join("absent-registry.json").exists());

    // A structurally valid explicit route must also refuse an unpaired target,
    // before resolving the deliberately nonexistent SSH program or identity.
    let target = json!({
        "peer_id":"fixture", "host":"fixture.local", "user":"worker", "port":22,
        "expected_generation":1,
        "host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea",
        "ssh_binary":"/nonexistent/ssh", "identity_file":"/nonexistent/identity",
        "remote_mars_path":"/usr/bin/mars", "expected_host_name":"fixture",
        "remote_evidence_file":null, "remote_disk_path":"/"
    });
    fs::write(
        directory.path().join("target.json"),
        serde_json::to_vec(&target).unwrap(),
    )
    .unwrap();
    let output = run(
        directory.path(),
        &[
            "--registry",
            "unpaired/peers.json",
            "--ssh-target",
            "target.json",
        ],
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no fallback"));
    assert!(!directory.path().join("unpaired/peers.json").exists());
}
