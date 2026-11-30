use super::{control_plane::validate_loopback_bind, *};
use crate::{
    hierarchy_ledger::RoleCategory,
    llm::{
        prompt::{Prompt, PromptSection},
        provider::{LlmRequest, WorkProposal},
        FakeProvider,
    },
    process_runner::ProcessCancellation,
    runtime_adapter::{AdapterId, LaunchContext, RuntimeAdapterConfig},
    supervise::ModelCapabilityClass,
};
use git2::Repository;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
    thread,
    time::Duration,
};

fn repo() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().expect("tempdir");
    Repository::init(temp.path()).expect("init repository");
    let path = temp.path().to_path_buf();
    (temp, path)
}

fn worker_binding(run_id: &str, assignment_id: &str) -> AssignmentBinding {
    AssignmentBinding {
        run_id: run_id.to_string(),
        assignment_id: assignment_id.to_string(),
        role_category: RoleCategory::NonDelegatingTerminalWorker,
        model_capability: Some(ModelCapabilityClass::WeakMechanical),
        parent_agent_id: Some("o1-1".to_string()),
        kind: AssignmentKind::Execution,
    }
}

fn coordinator_binding(run_id: &str, assignment_id: &str) -> AssignmentBinding {
    AssignmentBinding {
        run_id: run_id.to_string(),
        assignment_id: assignment_id.to_string(),
        role_category: RoleCategory::DelegatingCoordinator,
        model_capability: Some(ModelCapabilityClass::GeneralJudgment),
        parent_agent_id: Some("o2-1".to_string()),
        kind: AssignmentKind::Execution,
    }
}

fn operator_inject(
    run_id: &str,
    assignment_id: &str,
    action_id: &str,
    now: u64,
) -> SteeringRequest {
    SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: action_id.to_string(),
        run_id: run_id.to_string(),
        assignment_id: assignment_id.to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::InjectCorrectiveInput {
            expected_process: None,
            message: "stop editing src/cli.rs".to_string(),
        },
        deadline_unix_ms: now + 30_000,
    }
}

#[test]
fn unauthenticated_request_is_refused_and_not_steered() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_inject("run-1", "task-1", "act-1", now);
    let mut signed = plane.sign(&request).expect("sign");
    signed.mac = "0".repeat(64);
    let decision = plane.submit_signed(signed, now).expect("submit");
    assert_eq!(decision.refused(), Some(SteeringRefusal::Unauthenticated));
    assert!(!decision.ack().steered);
}

#[test]
fn ill_typed_request_is_refused() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let mut request = operator_inject("run-1", "task-1", "act-1", now);
    request.version = 99;
    let decision = plane.submit(request, now).expect("submit");
    assert_eq!(decision.refused(), Some(SteeringRefusal::IllTyped));
    assert!(!decision.ack().steered);
}

#[test]
fn weak_model_cannot_steer_a_coordinator() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(coordinator_binding("run-1", "o1-child"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-weak".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "o1-child".to_string(),
        actor: SteeringActor::ParentCoordinator {
            agent_id: "o2-1".to_string(),
            role_category: RoleCategory::DelegatingCoordinator,
            model_capability: ModelCapabilityClass::WeakMechanical,
        },
        action: SteeringAction::Pause,
        deadline_unix_ms: now + 5_000,
    };
    let decision = plane.submit(request, now).expect("submit");
    assert_eq!(
        decision.refused(),
        Some(SteeringRefusal::WeakModelCannotSteerCoordinator)
    );
    assert!(!decision.ack().steered);
}

#[test]
fn merge_gate_cannot_be_steered() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(AssignmentBinding {
            run_id: "run-1".to_string(),
            assignment_id: "merge-1".to_string(),
            role_category: RoleCategory::DelegatingCoordinator,
            model_capability: Some(ModelCapabilityClass::CriticalJudgment),
            parent_agent_id: None,
            kind: AssignmentKind::MergeGate,
        })
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-merge".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "merge-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::HitlDecision {
            tool_call_id: "tool-1".to_string(),
            decision: HitlDecisionKind::Approve,
            replacement: None,
        },
        deadline_unix_ms: now + 5_000,
    };
    let decision = plane.submit(request, now).expect("submit");
    assert_eq!(decision.refused(), Some(SteeringRefusal::MergeBypass));
}

#[test]
fn inject_is_acked_by_fake_session_and_recorded() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_inject("run-1", "task-1", "act-inject", now);
    let decision = plane.submit(request, now).expect("submit");
    assert_eq!(decision.ack().outcome, SteeringOutcome::Delivered);
    assert!(!decision.ack().steered);

    let mut provider = FakeProvider::new("fake", "fake-model");
    provider.push_response("req-1", WorkProposal::summary("ok"));
    let mut session = SteerableFakeSession::new(plane.clone(), "run-1", "task-1", provider);
    let prompt = Prompt {
        sections: vec![PromptSection {
            title: "task".to_string(),
            body: "implement the feature".to_string(),
        }],
        redactions: Default::default(),
    };
    let response = session
        .complete(LlmRequest::new("req-1", "fake-model", prompt), now)
        .expect("complete");
    assert!(
        response
            .transcript
            .turns
            .iter()
            .any(|turn| turn.content.contains("steering_corrective_input")),
        "corrective input must be applied to the in-flight Fake prompt"
    );
    assert_eq!(session.injected().len(), 0);
    let evidence = plane.evidence("run-1").expect("evidence");
    assert!(evidence
        .iter()
        .any(|record| record.event == "ack" && record.steered));
    assert!(
        crate::steering::evidence::checkpoint_namespace_untouched(&path).expect("checkpoint probe")
    );
}

#[test]
fn pause_resume_and_narrow_scope_are_applied() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let pause = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-pause".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::Pause,
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane.submit(pause, now).expect("pause").ack().outcome,
        SteeringOutcome::Delivered
    );
    let mut provider = FakeProvider::new("fake", "fake-model");
    provider.push_response("req-1", WorkProposal::summary("ok"));
    let mut session = SteerableFakeSession::new(plane.clone(), "run-1", "task-1", provider);
    let prompt = Prompt {
        sections: vec![PromptSection {
            title: "task".to_string(),
            body: "work".to_string(),
        }],
        redactions: Default::default(),
    };
    let paused = session
        .complete(LlmRequest::new("req-1", "fake-model", prompt.clone()), now)
        .expect_err("paused");
    assert!(paused.to_string().contains("paused"));

    let resume = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-resume".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::Resume,
        deadline_unix_ms: now + 5_000,
    };
    plane.submit(resume, now).expect("resume");
    let narrow = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-narrow".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::NarrowScope {
            allowed_paths: vec!["src/steering.rs".to_string()],
        },
        deadline_unix_ms: now + 5_000,
    };
    plane.submit(narrow, now).expect("narrow");
    session.apply_inbox(now).expect("apply");
    assert!(!session.paused());
    assert_eq!(
        session.allowed_paths(),
        Some(["src/steering.rs".to_string()].as_slice())
    );
}

#[test]
fn fake_cancel_is_provider_neutral() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let cancellation = ProcessCancellation::new();
    plane
        .register_live_cancellation("run-1", "task-1", cancellation.clone())
        .expect("register cancel handle");
    let now = plane.current_unix_ms().expect("clock");
    let request = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-cancel".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::CancelAssignment {
            reason: "operator abort".to_string(),
        },
        deadline_unix_ms: now + 5_000,
    };
    let decision = plane.submit(request, now).expect("cancel");
    assert!(cancellation.is_cancelled());
    assert_eq!(decision.ack().outcome, SteeringOutcome::Acknowledged);
    assert!(decision.ack().steered);
}

fn operator_cancel(now: u64) -> SteeringRequest {
    let mut request = operator_inject("run-1", "task-1", "act-cancel", now);
    request.action = SteeringAction::CancelAssignment {
        reason: "operator abort".to_string(),
    };
    request
}

#[cfg(unix)]
struct CancellationChild(std::process::Child);

#[cfg(unix)]
impl CancellationChild {
    fn registered(path: &std::path::Path, run_id: &str) -> Self {
        let program = [
            "/run/current-system/sw/bin/sleep",
            "/usr/bin/sleep",
            "/bin/sleep",
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .expect("sleep executable");
        let child = Self(
            std::process::Command::new(program)
                .arg("60")
                .spawn()
                .expect("spawn"),
        );
        let registry = crate::agent_lifecycle::AgentRegistry::open(path).expect("registry");
        registry
            .register(
                &crate::agent_lifecycle::AgentLaunchMetadata::new(path, "worker", run_id, "task-1")
                    .expect("metadata"),
                child.0.id(),
                vec!["sleep".to_string(), "60".to_string()],
            )
            .expect("register child");
        child
    }
}

#[cfg(unix)]
impl Drop for CancellationChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
fn process_request(
    path: &std::path::Path,
    now: u64,
) -> (SteeringRequest, SteeringProcessGeneration) {
    let row = crate::agent_lifecycle::AgentRegistry::open(path)
        .unwrap()
        .inspect()
        .unwrap()
        .into_iter()
        .find(|row| row.process.run_id == "run-1" && row.process.task_id == "task-1")
        .unwrap();
    let generation = SteeringProcessGeneration::from_process(&row.process);
    assert_eq!(
        crate::agent_lifecycle::process_start_time(generation.pid).unwrap(),
        generation.process_start_time
    );
    assert!(generation.launch_timestamp_ms > 0);
    let mut request = operator_inject("run-1", "task-1", "act-process", now);
    request.action = SteeringAction::InjectCorrectiveInput {
        message: "bounded process correction".into(),
        expected_process: Some(generation.clone()),
    };
    (request, generation)
}

#[cfg(target_os = "linux")]
fn stale_process_generation(generation: &SteeringProcessGeneration) -> SteeringProcessGeneration {
    let (incarnation, ticks) = generation.process_start_time.rsplit_once(':').unwrap();
    let mut stale = generation.clone();
    // Flip a tick instead of appending a digit, which can overflow u64 and
    // accidentally test a malformed identity rather than a valid stale one.
    stale.process_start_time = format!("{incarnation}:{}", ticks.parse::<u64>().unwrap() ^ 1);
    assert_ne!(&stale, generation);
    assert!(crate::agent_lifecycle::supported_process_start_time(
        stale.pid,
        &stale.process_start_time,
    ));
    stale
}

#[cfg(target_os = "linux")]
#[test]
fn correction_invalid_generation_transforms_are_denied_without_mailbox_writes() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).unwrap();
    let _fixture_child = CancellationChild::registered(&path, "run-1");
    let now = plane.current_unix_ms().unwrap();
    let (request, generation) = process_request(&path, now);
    let signed = plane.sign(&request).unwrap();
    let registry = crate::agent_lifecycle::AgentRegistry::open(&path).unwrap();
    let before = std::fs::read(registry.registry_path()).unwrap();
    for change in [
        "zero_pid",
        "mismatched_pid",
        "zero_launch_time",
        "nil_boot",
        "legacy",
        "overflow_ticks",
        "noncanonical_ticks",
    ] {
        let mut transformed = signed.clone();
        let SteeringAction::InjectCorrectiveInput {
            expected_process: Some(process),
            ..
        } = &mut transformed.request.action
        else {
            unreachable!();
        };
        let (incarnation, ticks) = generation.process_start_time.rsplit_once(':').unwrap();
        match change {
            "zero_pid" => process.pid = 0,
            "mismatched_pid" => process.pid = generation.pid.checked_add(1).unwrap(),
            "zero_launch_time" => process.launch_timestamp_ms = 0,
            "nil_boot" => {
                process.process_start_time = format!(
                    "linux-v2:{}:00000000-0000-0000-0000-000000000000:{ticks}",
                    generation.pid
                );
            }
            "legacy" => process.process_start_time = "123:456".into(),
            "overflow_ticks" => {
                process.process_start_time = format!("{incarnation}:18446744073709551616");
            }
            "noncanonical_ticks" => process.process_start_time = format!("{incarnation}:0{ticks}"),
            _ => unreachable!(),
        }
        assert!(plane.sign(&transformed.request).is_err(), "{change}");
        assert!(
            plane
                .record_delivered_fixture(&transformed.request, now)
                .is_err(),
            "{change}"
        );
        let decision = plane.submit_signed(transformed, now).unwrap();
        assert_eq!(
            decision.refused(),
            Some(SteeringRefusal::IllTyped),
            "{change}"
        );
        assert!(!decision.ack().steered);
    }
    assert_eq!(std::fs::read(registry.registry_path()).unwrap(), before);
    let reopened = SteeringPlane::open(&path).unwrap();
    assert!(reopened.inbox("run-1", "task-1").unwrap().is_empty());
    assert!(reopened.evidence("run-1").unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn correction_generation_is_signed_and_missing_stale_or_replaced_targets_refuse_before_delivery() {
    for change in ["missing", "stale", "replacement"] {
        let (_temp, path) = repo();
        let plane = SteeringPlane::open(&path).unwrap();
        plane
            .register_assignment(worker_binding("run-1", "task-1"))
            .unwrap();
        let _fixture_child = CancellationChild::registered(&path, "run-1");
        let registry = crate::agent_lifecycle::AgentRegistry::open(&path).unwrap();
        let now = plane.current_unix_ms().unwrap();
        let (mut request, generation) = process_request(&path, now);
        let _other_child = CancellationChild::registered(&path, "run-other");
        let other = registry
            .inspect()
            .unwrap()
            .into_iter()
            .find(|row| row.process.run_id == "run-other")
            .unwrap();
        let other_generation = SteeringProcessGeneration::from_process(&other.process);
        for change in ["identity", "start_time", "launch_time"] {
            let mut signed = plane.sign(&request).unwrap();
            if let SteeringAction::InjectCorrectiveInput {
                expected_process: Some(process),
                ..
            } = &mut signed.request.action
            {
                match change {
                    "identity" => *process = other_generation.clone(),
                    "start_time" => *process = stale_process_generation(&generation),
                    "launch_time" => process.launch_timestamp_ms += 1,
                    _ => unreachable!(),
                }
            }
            assert_eq!(
                plane.submit_signed(signed, now).unwrap().refused(),
                Some(SteeringRefusal::Unauthenticated),
                "{change}"
            );
        }
        if change == "stale" {
            if let SteeringAction::InjectCorrectiveInput {
                expected_process, ..
            } = &mut request.action
            {
                *expected_process = Some(stale_process_generation(&generation));
            }
        } else {
            registry
                .unregister(generation.pid, &generation.process_start_time)
                .unwrap();
        }
        let _replacement =
            (change == "replacement").then(|| CancellationChild::registered(&path, "run-1"));
        let before = std::fs::read(registry.registry_path()).unwrap();
        let decision = plane.submit(request.clone(), now).unwrap();
        assert_eq!(
            decision.refused(),
            Some(SteeringRefusal::ProcessGenerationChanged)
        );
        assert!(!decision.ack().steered);
        assert_eq!(std::fs::read(registry.registry_path()).unwrap(), before);
        let records = plane.evidence("run-1").unwrap();
        assert_eq!(
            records
                .iter()
                .map(|row| row.event.as_str())
                .collect::<Vec<_>>(),
            ["bind", "submit", "refuse"]
        );
        assert_eq!(
            SteeringPlane::open(&path)
                .unwrap()
                .submit(request, now)
                .unwrap()
                .refused(),
            decision.refused()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn correction_final_write_rechecks_generation_and_retains_stale_history() {
    for change in [
        "replacement",
        "missing",
        "stale",
        "invalid",
        "duplicate",
        "transport_missing",
        "transport_replaced",
        "transport_stale",
        "transport_invalid",
    ] {
        let (_temp, path) = repo();
        let plane = SteeringPlane::open(&path).unwrap();
        plane
            .register_assignment(worker_binding("run-1", "task-1"))
            .unwrap();
        let _fixture_child = CancellationChild::registered(&path, "run-1");
        let registry = crate::agent_lifecycle::AgentRegistry::open(&path).unwrap();
        let now = plane.current_unix_ms().unwrap();
        let (request, generation) = process_request(&path, now);
        assert_eq!(
            plane
                .submit_signed(plane.sign(&request).unwrap(), now)
                .unwrap()
                .ack()
                .outcome,
            SteeringOutcome::Delivered
        );
        // Polling the mailbox is not the final delivery authority.
        assert_eq!(
            plane.inbox("run-1", "task-1").unwrap()[0].expected_process,
            Some(generation.clone())
        );
        let mut replacement = None;
        match change {
            "replacement" | "missing" => {
                registry
                    .unregister(generation.pid, &generation.process_start_time)
                    .unwrap();
                if change == "replacement" {
                    replacement = Some(CancellationChild::registered(&path, "run-1"));
                }
            }
            "stale" | "invalid" => {
                let mut state: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(registry.registry_path()).unwrap())
                        .unwrap();
                state["processes"][0]["process_start_time"] = json!(if change == "stale" {
                    stale_process_generation(&generation).process_start_time
                } else {
                    "123:456".into()
                });
                std::fs::write(
                    registry.registry_path(),
                    serde_json::to_vec(&state).unwrap(),
                )
                .unwrap();
            }
            "duplicate" => replacement = Some(CancellationChild::registered(&path, "run-1")),
            _ => {}
        }
        let registry_before = std::fs::read(registry.registry_path()).unwrap();
        let mut transport = generation.clone();
        if change == "transport_replaced" {
            transport.launch_timestamp_ms += 1;
        } else if change == "transport_stale" {
            transport = stale_process_generation(&generation);
        } else if change == "transport_invalid" {
            transport.process_start_time = "123:456".into();
        }
        let mut writes = 0;
        let result = plane
            .with_process_delivery(
                "run-1",
                "task-1",
                "act-process",
                (change != "transport_missing").then_some(&transport),
                || {
                    writes += 1;
                },
            )
            .unwrap();
        assert!(result.is_none(), "{change}");
        assert_eq!(writes, 0, "{change}");
        assert_eq!(
            std::fs::read(registry.registry_path()).unwrap(),
            registry_before
        );
        let records = SteeringPlane::open(&path)
            .unwrap()
            .evidence("run-1")
            .unwrap();
        assert_eq!(
            records
                .iter()
                .map(|row| row.event.as_str())
                .collect::<Vec<_>>(),
            ["bind", "submit", "deliver", "refuse"]
        );
        let ack = plane
            .acknowledge("run-1", "task-1", "act-process", now)
            .unwrap();
        assert_eq!(ack.outcome, SteeringOutcome::Refused);
        assert!(!ack.steered);
        drop(replacement);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn correction_registry_lock_spans_the_transport_write_and_ack_requires_current_generation() {
    use std::sync::mpsc;
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).unwrap();
    let _fixture_child = CancellationChild::registered(&path, "run-1");
    let registry = crate::agent_lifecycle::AgentRegistry::open(&path).unwrap();
    let now = plane.current_unix_ms().unwrap();
    let (request, generation) = process_request(&path, now);
    assert_eq!(
        plane.submit(request, now).unwrap().ack().outcome,
        SteeringOutcome::Delivered
    );
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let mut remover = None;
    let mut writes = 0;
    plane
        .with_process_delivery("run-1", "task-1", "act-process", Some(&generation), || {
            let registry = registry.clone();
            let generation = generation.clone();
            remover = Some(thread::spawn(move || {
                started_tx.send(()).unwrap();
                registry
                    .unregister(generation.pid, &generation.process_start_time)
                    .unwrap();
                done_tx.send(()).unwrap();
            }));
            started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(done_rx.recv_timeout(Duration::from_millis(30)).is_err());
            writes += 1; // actual transport-write fixture, while removal is fenced
        })
        .unwrap()
        .expect("authorized write");
    done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    remover.unwrap().join().unwrap();
    assert_eq!(writes, 1);
    assert_eq!(
        plane.evidence("run-1").unwrap().last().unwrap().outcome,
        SteeringOutcome::Delivered
    );
    assert_eq!(
        plane
            .acknowledge("run-1", "task-1", "act-process", now)
            .unwrap()
            .outcome,
        SteeringOutcome::Refused
    );
}

#[cfg(target_os = "linux")]
#[test]
fn old_mailbox_history_cannot_authorize_native_process_delivery() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).unwrap();
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .unwrap();
    let now = plane.current_unix_ms().unwrap();
    let legacy = operator_inject("run-1", "task-1", "act-legacy", now);
    assert!(serde_json::to_value(&legacy).unwrap()["action"]
        .get("expected_process")
        .is_none());
    assert_eq!(
        plane.submit(legacy, now).unwrap().ack().outcome,
        SteeringOutcome::Delivered
    );
    let _fixture_child = CancellationChild::registered(&path, "run-1");
    let (_, generation) = process_request(&path, now);
    let reopened = SteeringPlane::open(&path).unwrap();
    assert!(reopened
        .with_process_delivery(
            "run-1",
            "task-1",
            "act-legacy",
            Some(&generation),
            || panic!("legacy authority")
        )
        .unwrap()
        .is_none());
    let unbound = operator_inject("run-1", "task-1", "act-unbound", now);
    assert_eq!(
        reopened.submit(unbound, now).unwrap().refused(),
        Some(SteeringRefusal::ProcessGenerationChanged)
    );
    let records = reopened.evidence("run-1").unwrap();
    assert!(records
        .iter()
        .any(|row| row.action_id == "act-legacy" && row.event == "deliver"));
    assert!(records.iter().all(|row| !row.steered));
}

#[cfg(unix)]
#[test]
fn pending_cancel_delivery_resumes_after_restart() {
    use super::plane::CancelFailurePoint;

    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let mut child = CancellationChild::registered(&path, "run-1");
    let mut other_run = CancellationChild::registered(&path, "run-other");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_cancel(now);
    plane.inject_cancel_failure(&request, CancelFailurePoint::BeforeInspection);
    assert!(plane.submit(request.clone(), now).is_err());
    assert!(child.0.try_wait().expect("poll child").is_none());
    drop(plane);

    let reopened = SteeringPlane::open(&path).expect("reopen plane");
    assert_eq!(
        reopened.inbox("run-1", "task-1").expect("inbox")[0].outcome,
        SteeringOutcome::Pending
    );
    let mut changed = request.clone();
    changed.action = SteeringAction::CancelAssignment {
        reason: "different".to_string(),
    };
    assert_eq!(
        reopened.submit(changed, now).expect("duplicate").refused(),
        Some(SteeringRefusal::DuplicateAction)
    );
    reopened.inject_cancel_failure(&request, CancelFailurePoint::BeforeInspection);
    assert!(reopened.submit(request.clone(), now).is_err());
    assert!(child.0.try_wait().expect("poll child").is_none());
    drop(reopened);

    let recovered = SteeringPlane::open(&path).expect("reopen after second failure");
    assert_eq!(
        recovered
            .submit(request.clone(), now)
            .expect("recover")
            .ack()
            .outcome,
        SteeringOutcome::Acknowledged
    );
    assert!(!child.0.wait().expect("stopped child").success());
    assert!(other_run.0.try_wait().expect("other run").is_none());
    let mut replacement = CancellationChild::registered(&path, "run-1");
    assert_eq!(
        recovered
            .submit(request, now)
            .expect("terminal retry")
            .ack()
            .outcome,
        SteeringOutcome::Acknowledged
    );
    assert!(replacement.0.try_wait().expect("replacement").is_none());
    let events = recovered.evidence("run-1").expect("evidence");
    assert_eq!(
        events
            .iter()
            .map(|event| event.event.as_str())
            .collect::<Vec<_>>(),
        ["bind", "submit", "deliver", "ack"]
    );
}

#[cfg(unix)]
#[test]
fn pending_cancel_uncertain_stop_is_idempotent() {
    assert_uncertain_cancel_retry(
        false,
        SteeringOutcome::Delivered,
        &["bind", "submit", "deliver"],
    );
}

#[cfg(unix)]
#[test]
fn pending_cancel_reused_pid_is_lost_without_signalling() {
    assert_uncertain_cancel_retry(
        true,
        SteeringOutcome::LostChild,
        &["bind", "submit", "lost_child"],
    );
}

#[cfg(unix)]
fn assert_uncertain_cancel_retry(
    reused_pid: bool,
    expected: SteeringOutcome,
    expected_events: &[&str],
) {
    use super::plane::CancelFailurePoint;

    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let mut child = CancellationChild::registered(&path, "run-1");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_cancel(now);
    plane.inject_cancel_failure(&request, CancelFailurePoint::AfterDelivery);
    assert!(plane.submit(request.clone(), now).is_err());
    assert!(!child.0.wait().expect("child already stopped").success());
    drop(plane);

    let mut sentinel = CancellationChild::registered(&path, "run-other");
    if reused_pid {
        // Model a reused PID by retaining the live PID with a different
        // recorded start time; the retry must never signal that process.
        let registry = crate::agent_lifecycle::AgentRegistry::open(&path).expect("registry");
        let registry_path = registry.registry_path();
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&registry_path).expect("read registry"))
                .expect("registry JSON");
        let record = &mut state["processes"][0];
        record["run_id"] = json!("run-1");
        let (incarnation, ticks) = record["process_start_time"]
            .as_str()
            .expect("start time")
            .rsplit_once(':')
            .expect("identity ticks");
        record["process_start_time"] = json!(format!(
            "{incarnation}:{}",
            ticks.parse::<u64>().expect("ticks") ^ 1
        ));
        std::fs::write(
            &registry_path,
            serde_json::to_vec(&state).expect("encode registry"),
        )
        .expect("write stale identity");
    }
    let reopened = SteeringPlane::open(&path).expect("reopen plane");
    assert_eq!(
        reopened.inbox("run-1", "task-1").expect("inbox")[0].outcome,
        SteeringOutcome::Pending
    );
    let decision = reopened
        .submit(request.clone(), now)
        .expect("recover uncertain stop");
    assert_eq!(decision.ack().outcome, expected);
    assert!(!decision.ack().steered);
    assert!(sentinel.0.try_wait().expect("sentinel").is_none());
    let mut replacement = CancellationChild::registered(&path, "run-1");
    assert_eq!(
        reopened
            .submit(request, now)
            .expect("duplicate retry")
            .ack()
            .outcome,
        expected
    );
    assert!(replacement.0.try_wait().expect("replacement").is_none());
    let events = reopened.evidence("run-1").expect("evidence");
    assert_eq!(
        events
            .iter()
            .map(|event| event.event.as_str())
            .collect::<Vec<_>>(),
        expected_events
    );
}

#[test]
fn pending_cancel_without_registered_child_recovers_to_mailbox() {
    use super::plane::CancelFailurePoint;

    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_cancel(now);
    plane.inject_cancel_failure(&request, CancelFailurePoint::BeforeInspection);
    assert!(plane.submit(request.clone(), now).is_err());
    drop(plane);

    let reopened = SteeringPlane::open(&path).expect("reopen plane");
    assert_eq!(
        reopened.inbox("run-1", "task-1").expect("pending inbox")[0].outcome,
        SteeringOutcome::Pending
    );
    let decision = reopened.submit(request, now).expect("recover to mailbox");
    assert_eq!(decision.ack().outcome, SteeringOutcome::Delivered);
    assert!(!decision.ack().steered);
    let inbox = reopened.inbox("run-1", "task-1").expect("delivered inbox");
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].outcome, SteeringOutcome::Delivered);
    assert!(matches!(
        inbox[0].action,
        SteeringAction::CancelAssignment { .. }
    ));
    assert_eq!(
        reopened
            .evidence("run-1")
            .expect("evidence")
            .iter()
            .map(|event| event.event.as_str())
            .collect::<Vec<_>>(),
        ["bind", "submit", "deliver"]
    );
}

#[test]
fn pending_cancel_recovery_revalidates_authentication_deadline_and_authority() {
    use super::plane::CancelFailurePoint;

    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_cancel(now);
    plane.inject_cancel_failure(&request, CancelFailurePoint::BeforeInspection);
    assert!(plane.submit(request.clone(), now).is_err());
    drop(plane);

    let reopened = SteeringPlane::open(&path).expect("reopen plane");
    let cancellation = ProcessCancellation::new();
    reopened
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    reopened
        .register_live_cancellation("run-1", "task-1", cancellation.clone())
        .expect("live cancellation");
    let mut signed = reopened.sign(&request).expect("sign");
    signed.mac = "ab".repeat(32);
    assert_eq!(
        reopened
            .submit_signed(signed, now)
            .expect("bad MAC")
            .refused(),
        Some(SteeringRefusal::Unauthenticated)
    );
    assert_eq!(
        reopened
            .submit(request.clone(), request.deadline_unix_ms + 1)
            .expect("expired")
            .refused(),
        Some(SteeringRefusal::DeadlineExpired)
    );
    assert!(!cancellation.is_cancelled());
    assert_eq!(
        reopened.inbox("run-1", "task-1").expect("still pending")[0].outcome,
        SteeringOutcome::Pending
    );

    let mut binding = worker_binding("run-1", "task-1");
    binding.kind = AssignmentKind::ReviewGate;
    reopened
        .register_assignment(binding)
        .expect("review binding");
    reopened
        .register_live_cancellation("run-1", "task-1", cancellation.clone())
        .expect("live cancellation");
    drop(reopened);
    let reopened = SteeringPlane::open(&path).expect("reopen changed authority");
    assert_eq!(
        reopened
            .submit(request, now)
            .expect("authority refusal")
            .refused(),
        Some(SteeringRefusal::MergeBypass)
    );
    assert!(!cancellation.is_cancelled());
    let events = reopened.evidence("run-1").expect("evidence");
    assert_eq!(
        events
            .iter()
            .filter(|event| event.event == "submit")
            .count(),
        1
    );
    assert!(events.iter().all(|event| event.event != "deliver"));
}

#[test]
fn pending_mailbox_and_delivered_cancellation_are_not_redelivered() {
    use super::{
        evidence::{append_event, payload_for_request, with_run_journal},
        plane::CancelFailurePoint,
    };

    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let mailbox = operator_inject("run-1", "task-1", "act-mailbox", now);
    with_run_journal(&path, "run-1", |journal| {
        append_event(
            journal,
            "submit",
            &payload_for_request(
                "submit",
                &mailbox,
                SteeringOutcome::Pending,
                None,
                None,
                now,
            ),
        )
    })
    .expect("persist interrupted mailbox submit");
    assert_eq!(
        plane
            .submit(mailbox, now)
            .expect("mailbox retry")
            .ack()
            .outcome,
        SteeringOutcome::Pending
    );

    let cancellation = ProcessCancellation::new();
    plane
        .register_live_cancellation("run-1", "task-1", cancellation.clone())
        .expect("live cancellation");
    let request = operator_cancel(now);
    plane.inject_cancel_failure(&request, CancelFailurePoint::BeforeAck);
    assert!(plane.submit(request.clone(), now).is_err());
    assert!(cancellation.is_cancelled());
    drop(plane);
    let reopened = SteeringPlane::open(&path).expect("reopen plane");
    reopened
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let replacement = ProcessCancellation::new();
    reopened
        .register_live_cancellation("run-1", "task-1", replacement.clone())
        .expect("replacement");
    let before = reopened.evidence("run-1").expect("evidence");
    assert_eq!(
        reopened
            .submit(request.clone(), now)
            .expect("delivered retry")
            .ack()
            .outcome,
        SteeringOutcome::Delivered
    );
    assert!(!replacement.is_cancelled());
    assert_eq!(reopened.evidence("run-1").expect("evidence"), before);
    reopened
        .acknowledge("run-1", "task-1", &request.action_id, now)
        .expect("acknowledge");
    assert_eq!(
        reopened
            .submit(request, now)
            .expect("acknowledged retry")
            .ack()
            .outcome,
        SteeringOutcome::Acknowledged
    );
    assert!(!replacement.is_cancelled());
}

#[test]
fn cursor_adapter_launch_is_cancelled_through_the_neutral_handle() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "cursor-task"))
        .expect("bind");
    let mut config = RuntimeAdapterConfig::defaults_for(AdapterId::Cursor);
    config.binary = Some(PathBuf::from("cursor-agent"));
    let prompt = path.join("prompt.txt");
    std::fs::write(&prompt, "do not talk to a live cursor binary").expect("prompt");
    let output = path.join("output.txt");
    let spec = config
        .render(&LaunchContext {
            prompt: &prompt,
            model: Some("unused-model"),
            effort: None,
            cwd: &path,
            output: &output,
        })
        .expect("render cursor launch");
    assert_eq!(spec.program, PathBuf::from("cursor-agent"));
    assert!(spec.argv.iter().any(|arg| arg == "--trust"));

    let cancellation = ProcessCancellation::new();
    plane
        .register_live_cancellation("run-1", "cursor-task", cancellation.clone())
        .expect("register");
    let now = plane.current_unix_ms().expect("clock");
    let request = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-cursor-cancel".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "cursor-task".to_string(),
        actor: SteeringActor::ParentCoordinator {
            agent_id: "o1-1".to_string(),
            role_category: RoleCategory::DelegatingCoordinator,
            model_capability: ModelCapabilityClass::GeneralJudgment,
        },
        action: SteeringAction::CancelAssignment {
            reason: "narrowed by parent".to_string(),
        },
        deadline_unix_ms: now + 5_000,
    };
    let decision = plane.submit(request, now).expect("cancel");
    assert!(cancellation.is_cancelled());
    assert_eq!(decision.ack().outcome, SteeringOutcome::Acknowledged);
}

#[test]
fn timeout_does_not_leave_an_unacknowledged_steered_state() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = operator_inject("run-1", "task-1", "act-late", now);
    plane.submit(request, now).expect("submit");
    let reports = plane.sweep("run-1", now + 60_000).expect("sweep");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].outcome, SteeringOutcome::TimedOut);
    assert!(!reports[0].steered);
    let ack = plane
        .acknowledge("run-1", "task-1", "act-late", now + 60_000)
        .expect("late ack");
    assert_eq!(ack.outcome, SteeringOutcome::TimedOut);
    assert!(!ack.steered);
}

#[test]
fn control_plane_http_refuses_bad_mac_and_accepts_signed_submit() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("addr");
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_plane = plane.clone();
    let server = thread::spawn(move || serve_listener(listener, server_plane, server_shutdown));

    let now = plane.current_unix_ms().expect("clock");
    let request = operator_inject("run-1", "task-1", "act-http", now);
    let mut signed = plane.sign(&request).expect("sign");
    signed.mac = "ab".repeat(32);
    let denied = http_post(
        address,
        "/api/steering/submit",
        &serde_json::to_vec(&signed).expect("json"),
    );
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    assert!(denied.contains("unauthenticated"));

    let signed = plane.sign(&request).expect("sign");
    let accepted = http_post(
        address,
        "/api/steering/submit",
        &serde_json::to_vec(&signed).expect("json"),
    );
    assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
    assert!(accepted.contains("delivered"));

    let ill_typed = http_post(
        address,
        "/api/steering/submit",
        serde_json::to_string(&json!({"unknown": true}))
            .expect("json")
            .as_bytes(),
    );
    assert!(ill_typed.starts_with("HTTP/1.1 400"), "{ill_typed}");

    shutdown.store(true, std::sync::atomic::Ordering::Release);
    thread::sleep(Duration::from_millis(50));
    drop(server);
}

#[test]
fn review_gate_cannot_be_steered() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(AssignmentBinding {
            run_id: "run-1".to_string(),
            assignment_id: "review-1".to_string(),
            role_category: RoleCategory::ReadOnlyReviewAuditor,
            model_capability: Some(ModelCapabilityClass::CriticalJudgment),
            parent_agent_id: None,
            kind: AssignmentKind::ReviewGate,
        })
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let request = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-review".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "review-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::HitlDecision {
            tool_call_id: "tool-1".to_string(),
            decision: HitlDecisionKind::Approve,
            replacement: None,
        },
        deadline_unix_ms: now + 5_000,
    };
    let decision = plane.submit(request, now).expect("submit");
    assert_eq!(decision.refused(), Some(SteeringRefusal::MergeBypass));
    assert!(!decision.ack().steered);
}

#[test]
fn unknown_target_and_expired_deadline_fail_closed() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    let now = plane.current_unix_ms().expect("clock");
    let missing = plane
        .submit(
            operator_inject("run-missing", "task-1", "act-missing", now),
            now,
        )
        .expect("missing");
    assert_eq!(missing.refused(), Some(SteeringRefusal::UnknownTarget));
    assert!(!missing.ack().steered);

    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let mut expired = operator_inject("run-1", "task-1", "act-expired", now);
    expired.deadline_unix_ms = now.saturating_sub(1);
    let decision = plane.submit(expired, now).expect("expired");
    assert_eq!(decision.refused(), Some(SteeringRefusal::DeadlineExpired));
    assert!(!decision.ack().steered);
}

#[test]
fn duplicate_action_id_with_a_different_payload_is_refused() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let first = operator_inject("run-1", "task-1", "act-dup", now);
    assert_eq!(
        plane
            .submit(first.clone(), now)
            .expect("first")
            .ack()
            .outcome,
        SteeringOutcome::Delivered
    );
    let mut second = first;
    second.action = SteeringAction::InjectCorrectiveInput {
        expected_process: None,
        message: "a different correction".to_string(),
    };
    let decision = plane.submit(second, now).expect("second");
    assert_eq!(decision.refused(), Some(SteeringRefusal::DuplicateAction));
    assert!(!decision.ack().steered);
}

#[test]
fn parent_authority_and_foreign_child_fail_closed() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let leaf_parent = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-leaf".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::ParentCoordinator {
            agent_id: "o1-1".to_string(),
            role_category: RoleCategory::NonDelegatingTerminalWorker,
            model_capability: ModelCapabilityClass::GeneralJudgment,
        },
        action: SteeringAction::Pause,
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane.submit(leaf_parent, now).expect("leaf").refused(),
        Some(SteeringRefusal::InsufficientAuthority)
    );

    let foreign = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-foreign".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::ParentCoordinator {
            agent_id: "o1-other".to_string(),
            role_category: RoleCategory::DelegatingCoordinator,
            model_capability: ModelCapabilityClass::GeneralJudgment,
        },
        action: SteeringAction::Pause,
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane.submit(foreign, now).expect("foreign").refused(),
        Some(SteeringRefusal::InsufficientAuthority)
    );

    let allowed = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-parent".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::ParentCoordinator {
            agent_id: "o1-1".to_string(),
            role_category: RoleCategory::DelegatingCoordinator,
            model_capability: ModelCapabilityClass::GeneralJudgment,
        },
        action: SteeringAction::Pause,
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane.submit(allowed, now).expect("allowed").ack().outcome,
        SteeringOutcome::Delivered
    );
}

#[test]
fn hitl_edit_requires_replacement_and_survives_reopen() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let now = plane.current_unix_ms().expect("clock");
    let missing_replacement = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-bad-edit".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::HitlDecision {
            tool_call_id: "tool-1".to_string(),
            decision: HitlDecisionKind::Edit,
            replacement: None,
        },
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane
            .submit(missing_replacement, now)
            .expect("ill typed")
            .refused(),
        Some(SteeringRefusal::IllTyped)
    );

    let reject = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-reject".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::HitlDecision {
            tool_call_id: "tool-1".to_string(),
            decision: HitlDecisionKind::Reject,
            replacement: None,
        },
        deadline_unix_ms: now + 5_000,
    };
    assert_eq!(
        plane.submit(reject, now).expect("reject").ack().outcome,
        SteeringOutcome::Delivered
    );

    let reopened = SteeringPlane::open(&path).expect("reopen");
    let inbox = reopened.inbox("run-1", "task-1").expect("inbox");
    assert!(inbox.iter().any(|directive| matches!(
        directive.action,
        SteeringAction::HitlDecision {
            decision: HitlDecisionKind::Reject,
            ..
        }
    )));
    assert!(
        crate::steering::evidence::checkpoint_namespace_untouched(&path).expect("checkpoint probe")
    );

    let mut provider = FakeProvider::new("fake", "fake-model");
    provider.push_response("req-1", WorkProposal::summary("ok"));
    let mut session = SteerableFakeSession::new(reopened.clone(), "run-1", "task-1", provider);
    let prompt = Prompt {
        sections: vec![PromptSection {
            title: "task".to_string(),
            body: "work".to_string(),
        }],
        redactions: Default::default(),
    };
    let paused = session
        .complete(LlmRequest::new("req-1", "fake-model", prompt.clone()), now)
        .expect_err("rejected tool must pause");
    assert!(paused.to_string().contains("paused"));
    assert_eq!(
        session.hitl_decisions(),
        &[("tool-1".to_string(), HitlDecisionKind::Reject)]
    );

    let approve = SteeringRequest {
        version: STEERING_REQUEST_VERSION,
        action_id: "act-approve".to_string(),
        run_id: "run-1".to_string(),
        assignment_id: "task-1".to_string(),
        actor: SteeringActor::Operator {
            agent_id: "operator".to_string(),
        },
        action: SteeringAction::HitlDecision {
            tool_call_id: "tool-1".to_string(),
            decision: HitlDecisionKind::Approve,
            replacement: None,
        },
        deadline_unix_ms: now + 5_000,
    };
    reopened.submit(approve, now).expect("approve");
    session.apply_inbox(now).expect("resume");
    assert!(!session.paused());
}

#[test]
fn loopback_bind_is_required() {
    assert!(validate_loopback_bind("0.0.0.0:0").is_err());
    assert!(validate_loopback_bind("192.0.2.1:7878").is_err());
    let accepted = validate_loopback_bind("127.0.0.1:0").expect("loopback");
    assert!(accepted.ip().is_loopback());
}

#[test]
fn http_ack_and_sweep_fail_closed_without_a_mac() {
    let (_temp, path) = repo();
    let plane = SteeringPlane::open(&path).expect("open plane");
    plane
        .register_assignment(worker_binding("run-1", "task-1"))
        .expect("bind");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("addr");
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_shutdown = Arc::clone(&shutdown);
    let server_plane = plane.clone();
    let server = thread::spawn(move || serve_listener(listener, server_plane, server_shutdown));

    let now = plane.current_unix_ms().expect("clock");
    let request = operator_inject("run-1", "task-1", "act-http-ack", now);
    let signed = plane.sign(&request).expect("sign");
    let accepted = http_post(
        address,
        "/api/steering/submit",
        &serde_json::to_vec(&signed).expect("json"),
    );
    assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");

    let unsigned_ack = http_post(
        address,
        "/api/steering/ack",
        serde_json::to_string(&json!({
            "run_id": "run-1",
            "assignment_id": "task-1",
            "action_id": "act-http-ack"
        }))
        .expect("json")
        .as_bytes(),
    );
    assert!(unsigned_ack.starts_with("HTTP/1.1 400"), "{unsigned_ack}");

    let mut forged = plane
        .sign_ack("run-1", "task-1", "act-http-ack")
        .expect("sign ack");
    forged.mac = "ab".repeat(32);
    let denied = http_post(
        address,
        "/api/steering/ack",
        &serde_json::to_vec(&forged).expect("json"),
    );
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");

    let signed_ack = plane
        .sign_ack("run-1", "task-1", "act-http-ack")
        .expect("sign ack");
    let acked = http_post(
        address,
        "/api/steering/ack",
        &serde_json::to_vec(&signed_ack).expect("json"),
    );
    assert!(acked.starts_with("HTTP/1.1 200"), "{acked}");
    assert!(acked.contains("acknowledged"));

    let unsigned_sweep = http_post(
        address,
        "/api/steering/sweep",
        serde_json::to_string(&json!({"run_id": "run-1"}))
            .expect("json")
            .as_bytes(),
    );
    assert!(
        unsigned_sweep.starts_with("HTTP/1.1 400"),
        "{unsigned_sweep}"
    );

    shutdown.store(true, std::sync::atomic::Ordering::Release);
    thread::sleep(Duration::from_millis(50));
    drop(server);
}

fn http_post(address: std::net::SocketAddr, path: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).expect("write header");
    stream.write_all(body).expect("write body");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    response
}
