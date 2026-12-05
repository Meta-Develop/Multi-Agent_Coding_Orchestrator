use super::*;
use crate::peer_capacity::{
    probe_local_capacity, CapacityReport, LifecycleCapacityProbeConfig, PeerCapacityQueryInput,
};

fn capacity_request(root: &Path) -> CapacityRequest {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let observation = probe_local_capacity(
        Path::new("/"),
        None,
        PeerCapacityQueryInput {
            now_unix_secs: now,
            ttl_secs: 30,
        },
    );
    CapacityRequest {
        target: serde_json::from_value(serde_json::json!({
            "host_id":"capacity-fixture", "endpoint":"fixture.invalid", "user":"runner",
            "port":22, "root":root, "helper":std::env::current_exe().unwrap(),
        }))
        .unwrap(),
        observations: LifecycleCapacityProbeConfig {
            expected_host_name: observation.host_name.unwrap(),
            remote_disk_path: "/".into(),
            remote_evidence_file: None,
        },
        ttl_secs: 30,
    }
}

#[test]
fn capacity_query_without_evidence_is_zero_and_does_not_create_lifecycle_state() -> Result<()> {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = temp.path().canonicalize()?;
    let mut output = Vec::new();
    serve_request(
        &root,
        "capacity-fixture",
        Request::Capacity(capacity_request(&root)),
        &mut output,
    )?;
    let report: CapacityReport = read_frame(
        &mut output.as_slice(),
        crate::peer_capacity::MAX_CAPACITY_BYTES as u64,
    )?;
    assert_eq!(report.advertisement.effective_capacity(), 0);
    assert!(!report.dispatch.is_admissible());
    assert_eq!(
        fs::read_dir(&root)?.count(),
        0,
        "no lockfile, workspace, or state may be created"
    );
    Ok(())
}

#[test]
fn capacity_query_keeps_target_helper_and_path_validation_before_any_mutation() -> Result<()> {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = temp.path().canonicalize()?;
    for case in 0..4 {
        let mut request = capacity_request(&root);
        let host = match case {
            0 => "different-host",
            1 => {
                request.target.helper =
                    serde_json::from_value(serde_json::json!("/missing-helper"))?;
                "capacity-fixture"
            }
            2 => {
                request.observations.remote_evidence_file = Some("/a/../private".into());
                "capacity-fixture"
            }
            _ => {
                request.ttl_secs = 0;
                "capacity-fixture"
            }
        };
        assert!(serve_request(&root, host, Request::Capacity(request), &mut Vec::new()).is_err());
        assert_eq!(fs::read_dir(&root)?.count(), 0);
    }
    Ok(())
}

#[test]
fn capacity_wire_has_no_execution_or_environment_capability() {
    let temp = tempfile::tempdir().unwrap();
    let wire = serde_json::to_value(capacity_request(temp.path())).unwrap();
    for key in [
        "command",
        "environment",
        "runtime",
        "credential",
        "workspace",
    ] {
        let mut bad = wire.clone();
        bad[key] = serde_json::json!("untrusted");
        assert!(serde_json::from_value::<CapacityRequest>(bad).is_err());
    }
}
