use super::*;
use crate::{
    external_agent::executor::SshTargetConfig,
    peer_capacity::{
        ActivityProbeStatus, CapacityReport, CapacitySource, HostActivityState,
        PeerCapacityQueryInput, PeerCapacitySnapshot, RuntimeRoleEvidence,
    },
    runtime_adapter::RuntimeId,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const ROLE: RoleCategory = RoleCategory::NonDelegatingTerminalWorker;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn report(at: u64, activity: HostActivityState) -> CapacityReport {
    let mut report = CapacityReport::from_snapshot(
        PeerCapacitySnapshot {
            free_cpu_cores: Some(2),
            free_memory_bytes: Some(1024),
            free_disk_bytes: Some(1024),
            qualified_runtimes: Some(vec![RuntimeId::Codex]),
            qualified_role_categories: Some(vec![ROLE]),
            sampled_at_unix_secs: Some(at),
            activity_state: activity,
            protected_activity: ActivityProbeStatus::Clear,
            other_work: ActivityProbeStatus::Clear,
        },
        PeerCapacityQueryInput {
            now_unix_secs: at,
            ttl_secs: 30,
        },
    );
    report.source = CapacitySource::PairedSsh;
    report.host_name = Some("capacity-fixture".into());
    report.qualifications.push(RuntimeRoleEvidence {
        runtime: RuntimeId::Codex,
        role_category: ROLE,
        evidence_id: 1,
        proven: true,
        qualified_at_unix_secs: at,
        expires_at_unix_secs: at + 300,
    });
    report.checked_at(at, 30)
}

/// Models the two existing dispatch admission points around staging. The
/// between-stage hook changes the answering host after its first good query.
#[derive(Default)]
struct DispatchSeam {
    launches: AtomicUsize,
    stages: AtomicUsize,
    already_launched: AtomicBool,
    became_busy: AtomicBool,
}

impl HostDispatch for DispatchSeam {
    fn validate_trust(&self) -> Result<()> {
        Ok(())
    }

    fn dispatch(
        &self,
        _: &Path,
        _: SshDispatchIdentity,
        _: &[PathBuf],
        _: &ExternalAgentCommand,
        _: &ProcessCancellation,
        admit_new_launch: &dyn Fn() -> Result<()>,
        before_launch: &dyn Fn(QuotaAttempt) -> Result<()>,
        _: &std::cell::Cell<LaunchCustody>,
    ) -> Result<ExternalAgentRun> {
        if !self.already_launched.load(Ordering::SeqCst) {
            admit_new_launch()?;
            self.stages.fetch_add(1, Ordering::SeqCst);
            self.became_busy.store(true, Ordering::SeqCst);
            admit_new_launch()?;
            before_launch([1; 32])?;
            self.launches.fetch_add(1, Ordering::SeqCst);
        }
        bail!("fixture stopped after admission seam")
    }
}

fn fixture() -> (SupervisedSshHost, Arc<DispatchSeam>) {
    let at = now();
    let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
        "host_id": "capacity-fixture", "endpoint": "fixture.invalid", "user": "runner",
        "port": 22, "root": "/srv/mars", "helper": "/usr/bin/mars",
    }))
    .unwrap();
    let seam = Arc::new(DispatchSeam::default());
    let host = SupervisedSshHost {
        selection: ExecutorSelection::ssh(target),
        dispatch: seam.clone(),
        peer_admission: None,
        peer_assignment: None,
        peer_capacity_probe: None,
    }.with_peer_admission(serde_json::from_value(serde_json::json!({
        "host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea",
        "key_generation":1,"advertised_at":at,"expires_at":at+30,
        "effective_capacity":2,"runtimes":["codex"],"role_categories":[ROLE],
        "qualifications":[{"runtime":"codex","role_category":ROLE,
            "qualified_at":at,"expires_at":at+3600}],
    })).unwrap()).bind_peer_assignment(PeerAssignmentRequest {
        peer_id: "capacity-fixture".into(), runtime: "codex".into(), role_category: ROLE,
        assignment_id: "capacity-assignment".into(), worker_id: None,
    }).unwrap();
    (host, seam)
}

fn dispatch(host: &SupervisedSshHost) -> anyhow::Error {
    let command = ExternalAgentCommand::codex(
        "unused-offline",
        Path::new("."),
        "prompt",
        "events",
        "result",
        Duration::from_secs(1),
    );
    host.dispatch(
        Path::new("."),
        SshDispatchIdentity {
            run_id: "capacity-run".into(),
            assignment_id: "capacity-assignment".into(),
            worker_id: None,
            attempt: NonZeroU32::new(1).unwrap(),
        },
        &[],
        &command,
        &ProcessCancellation::new(),
    )
    .unwrap_err()
}

#[test]
fn fresh_probe_refuses_busy_peer_after_staging_despite_cached_nonzero_capacity() {
    for activity in [
        HostActivityState::BusyOtherWork,
        HostActivityState::ProtectedSessionActive,
    ] {
        let (host, seam) = fixture();
        let answering = seam.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let host = host.with_peer_capacity_probe(move |runtime, role| {
            assert_eq!(runtime, "codex");
            assert_eq!(role, ROLE);
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(report(
                now(),
                if answering.became_busy.load(Ordering::SeqCst) {
                    activity
                } else {
                    HostActivityState::Idle
                },
            ))
        });
        assert!(dispatch(&host)
            .to_string()
            .contains("fresh peer capacity refused"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(seam.stages.load(Ordering::SeqCst), 1);
        assert_eq!(seam.launches.load(Ordering::SeqCst), 0);
        assert_eq!(host.peer_admission.as_ref().unwrap().effective_capacity, 2);
    }
}

#[test]
fn missing_and_failing_probes_refuse_before_staging_without_fallback() {
    let (host, seam) = fixture();
    assert!(dispatch(&host)
        .to_string()
        .contains("no fresh capacity probe"));
    let host = host.with_peer_capacity_probe(|_, _| bail!("offline probe failure"));
    assert!(dispatch(&host)
        .to_string()
        .contains("probe unavailable; no fallback"));
    assert_eq!(seam.stages.load(Ordering::SeqCst), 0);
    assert_eq!(seam.launches.load(Ordering::SeqCst), 0);
}

#[test]
fn fresh_authenticated_exact_pair_allows_new_peer_launch() {
    let (host, seam) = fixture();
    let host = host.with_peer_capacity_probe(|_, _| Ok(report(now(), HostActivityState::Idle)));
    assert!(dispatch(&host).to_string().contains("fixture stopped"));
    assert_eq!(seam.launches.load(Ordering::SeqCst), 1);
}

#[test]
fn peer_capacity_refresh_replaces_expired_startup_snapshot_before_dispatch() {
    let (mut host, seam) = fixture();
    let request = host.peer_assignment.take().unwrap();
    let at = now();
    let admission = host.peer_admission.as_mut().unwrap();
    admission.advertised_at = at - 85;
    admission.expires_at = at - 55;
    admission.runtimes.clear();
    admission.role_categories.clear();
    let refusal = host
        .clone()
        .bind_peer_assignment(request.clone())
        .err()
        .context("binding without a live probe must refuse the expired snapshot")
        .unwrap()
        .to_string();
    assert!(refusal.contains("peer placement refused"), "{refusal}");
    assert!(refusal.contains("NoEligiblePeer"), "{refusal}");
    assert!(refusal.contains("no fallback"), "{refusal}");
    assert_eq!(seam.launches.load(Ordering::SeqCst), 0);

    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let host = host
        .with_peer_capacity_probe(move |_, _| {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(report(now(), HostActivityState::Idle))
        })
        .bind_peer_assignment(request)
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(dispatch(&host).to_string().contains("fixture stopped"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(seam.launches.load(Ordering::SeqCst), 1);
    assert_eq!(host.peer_admission.unwrap().advertised_at, at - 85);
}

#[test]
fn stale_snapshot_zero_and_wrong_exact_pair_refuse_launch() {
    let at = now();
    let mut wrong_pair = report(at, HostActivityState::Idle);
    wrong_pair.qualifications[0].role_category = RoleCategory::DelegatingCoordinator;
    // Both projected sets still contain the requested values, but no exact
    // Codex/terminal pair exists. Independent sets cannot authorize a pair.
    let mut cross_pair = report(at, HostActivityState::Idle);
    cross_pair.qualifications[0].role_category = RoleCategory::ReadOnlyReviewAuditor;
    cross_pair.qualifications.push(RuntimeRoleEvidence {
        runtime: RuntimeId::Grok,
        role_category: ROLE,
        evidence_id: 2,
        proven: true,
        qualified_at_unix_secs: at,
        expires_at_unix_secs: at + 300,
    });
    let mut snapshot = report(at, HostActivityState::Idle);
    snapshot.source = CapacitySource::Snapshot;
    for answer in [
        report(at - 31, HostActivityState::Idle),
        report(at, HostActivityState::ProtectedSessionUncertain),
        wrong_pair,
        cross_pair,
        snapshot,
    ] {
        let (host, seam) = fixture();
        let host = host.with_peer_capacity_probe(move |_, _| Ok(answer.clone()));
        assert!(dispatch(&host)
            .to_string()
            .contains("fresh peer capacity refused"));
        assert_eq!(seam.launches.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn already_launched_reconciliation_never_probes_and_explicit_ssh_keeps_contract() {
    let (host, seam) = fixture();
    seam.already_launched.store(true, Ordering::SeqCst);
    let host = host.with_peer_capacity_probe(|_, _| panic!("reconciliation must not probe"));
    assert!(dispatch(&host).to_string().contains("fixture stopped"));
    assert_eq!(seam.launches.load(Ordering::SeqCst), 0);

    seam.already_launched.store(false, Ordering::SeqCst);
    let mut plain_ssh = host;
    plain_ssh.peer_assignment = None;
    assert!(dispatch(&plain_ssh).to_string().contains("fixture stopped"));
    assert_eq!(seam.launches.load(Ordering::SeqCst), 1);
}

#[test]
fn fresh_capacity_cannot_replace_expired_coordinator_qualification() {
    let (host, seam) = fixture();
    let mut host =
        host.with_peer_capacity_probe(|_, _| panic!("invalid coordinator facts must refuse first"));
    host.peer_admission.as_mut().unwrap().qualifications[0].expires_at = now() - 1;
    assert!(dispatch(&host).to_string().contains("QualificationExpired"));
    assert_eq!(seam.launches.load(Ordering::SeqCst), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn production_operator_hosts_install_real_probe_and_recheck_sealed_trust_before_query() -> Result<()>
{
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = temp.path().canonicalize()?;
    let private = |name: &str, bytes: &[u8], mode| -> Result<PathBuf> {
        let path = root.join(name);
        fs::write(&path, bytes)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        Ok(path)
    };
    let binary = private("ssh", b"#!/bin/sh\nexit 99\n", 0o700)?;
    let identity = private("identity", b"inert offline identity fixture", 0o600)?;
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    let known = private(
        "known",
        format!("fixture.invalid {key}\n").as_bytes(),
        0o600,
    )?;
    let (fixture, _) = fixture();
    let at = now();
    let document = serde_json::json!({
        "version":1, "ssh_binary":binary,
        "targets":[{
            "target":fixture.selection.ssh_target().unwrap(),
            "identity_file":identity, "known_hosts_file":known,
            "limits":crate::executor::ExecutorLimits {
                max_workspace_entries: 10, max_workspace_bytes: 4096, max_file_bytes: 4096,
                max_stdout_bytes: 4096, max_stderr_bytes: 4096,
                max_event_count: 32, max_event_bytes: 4096,
                max_request_bytes: 65536, max_receipt_bytes: 65536,
                connect_timeout_millis: 1000, execution_timeout_millis: 5000,
                cancellation_grace_millis: 100, poll_interval_millis: 10,
            },
            "peer_admission":{
                "host_key":key,"key_generation":1,"advertised_at":at-85,"expires_at":at-55,
                "effective_capacity":0,"runtimes":[],"role_categories":[],
                "qualifications":[{"runtime":"codex","role_category":ROLE,
                    "qualified_at":at,"expires_at":at+3600}],
            },
            "peer_capacity_probe":{
                "expected_host_name":"capacity-fixture","remote_disk_path":"/",
                "remote_evidence_file":null,
            },
        }],
    });
    let path = private("trust.json", &serde_json::to_vec(&document)?, 0o600)?;
    let hosts = super::super::remote_cli::operator_ssh_hosts(&path)?;
    let host = hosts
        .into_iter()
        .next()
        .unwrap()
        .bind_peer_assignment(fixture.peer_assignment.unwrap())?;
    // Source replacement must invalidate the actual pinned lifecycle client
    // before its subprocess path. No executable or network is invoked here.
    fs::write(&path, b"{}")?;
    let error = host
        .admit_new_peer_launch(host.peer_assignment.as_ref().unwrap())
        .unwrap_err();
    let detail = format!("{error:#}");
    assert!(detail.contains("fresh peer capacity probe unavailable"));
    assert!(detail.contains("operator SSH trust changed; reload required"));

    let mut invalid = document;
    invalid["targets"][0]["peer_capacity_probe"]["remote_disk_path"] = serde_json::json!("/a/../b");
    fs::write(&path, serde_json::to_vec(&invalid)?)?;
    assert!(super::super::remote_cli::operator_ssh_hosts(&path).is_err());
    Ok(())
}
