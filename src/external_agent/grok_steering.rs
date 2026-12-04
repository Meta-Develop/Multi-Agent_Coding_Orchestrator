//! Grok ACP stdio bridge from authenticated steering mailbox to protocol steering hooks.

use crate::external_agent::ExternalAgentLifecycleIdentity;
use crate::runtime_adapter::grok_acp::{GrokAcpCorrection, GrokAcpSteering};
use crate::steering::{SteeringAction, SteeringOutcome, SteeringPlane, SteeringProcessGeneration};
use anyhow::{Context, Result};
use std::time::{Duration, Instant};

pub(crate) struct GrokAcpSteeringBridge {
    plane: SteeringPlane,
    run_id: String,
    assignment_id: String,
    in_flight_action_id: Option<String>,
    transport_process: Option<SteeringProcessGeneration>,
}

impl GrokAcpSteeringBridge {
    pub(crate) fn from_identity(identity: &ExternalAgentLifecycleIdentity) -> Result<Self> {
        let plane = SteeringPlane::open(&identity.registry_repo).with_context(|| {
            format!(
                "failed to open steering plane for {}",
                identity.registry_repo.display()
            )
        })?;
        Ok(Self {
            plane,
            run_id: identity.run_id.clone(),
            assignment_id: identity.task_id.clone(),
            in_flight_action_id: None,
            transport_process: None,
        })
    }

    pub(crate) fn bind_transport(
        &mut self,
        process: Option<&crate::agent_lifecycle::AgentProcessRecord>,
    ) {
        self.transport_process = process
            .filter(|process| {
                process.run_id == self.run_id
                    && process.task_id == self.assignment_id
                    && process.repo == self.plane.repo()
            })
            .map(SteeringProcessGeneration::from_process);
    }

    pub(crate) fn finalize_after_child_exit(&self) -> Result<()> {
        self.plane.finalize_assignment_execution_pending(
            &self.run_id,
            &self.assignment_id,
            self.transport_process.as_ref(),
        )
    }
}

impl GrokAcpSteering for GrokAcpSteeringBridge {
    fn deliver<T>(
        &mut self,
        action_id: &str,
        write: impl FnOnce() -> Result<T, crate::runtime_adapter::grok_acp::GrokAcpError>,
    ) -> Result<T, crate::runtime_adapter::grok_acp::GrokAcpError> {
        use crate::runtime_adapter::grok_acp::GrokAcpError;
        self.plane
            .with_process_delivery(
                &self.run_id,
                &self.assignment_id,
                action_id,
                self.transport_process.as_ref(),
                write,
            )
            .map_err(|error| GrokAcpError::Transport {
                message: error.to_string(),
            })?
            .ok_or_else(|| GrokAcpError::Transport {
                message: "steering process generation changed".into(),
            })?
    }

    fn next_correction(&mut self) -> Result<Option<GrokAcpCorrection>, String> {
        if self.in_flight_action_id.is_some() {
            return Ok(None);
        }

        let poll_started = Instant::now();
        let now_unix_ms = self
            .plane
            .current_unix_ms()
            .map_err(|error| error.to_string())?;
        self.plane
            .sweep_assignment_deadlines(&self.run_id, &self.assignment_id, now_unix_ms)
            .map_err(|error| error.to_string())?;

        let directives = self
            .plane
            .inbox(&self.run_id, &self.assignment_id)
            .map_err(|error| error.to_string())?;
        let mut ordered = directives;
        ordered.sort_by(|left, right| left.action_id.cmp(&right.action_id));

        for directive in ordered {
            // A predecessor's still-draining transport must not consume or
            // refuse a successor's mailbox entries for the same assignment.
            if let (Some(expected), Some(transport)) = (
                directive.expected_process.as_ref(),
                self.transport_process.as_ref(),
            ) {
                if expected != transport {
                    continue;
                }
            }
            if !matches!(
                directive.outcome,
                SteeringOutcome::Pending | SteeringOutcome::Delivered
            ) {
                continue;
            }
            if now_unix_ms > directive.deadline_unix_ms {
                continue;
            }
            match &directive.action {
                SteeringAction::InjectCorrectiveInput { message, .. } => {
                    if directive.outcome != SteeringOutcome::Delivered {
                        continue;
                    }
                    let remaining_ms = directive.deadline_unix_ms - now_unix_ms;
                    let remaining = Duration::from_millis(remaining_ms);
                    let Some(deadline) = poll_started.checked_add(remaining) else {
                        continue;
                    };
                    if Instant::now() >= deadline {
                        continue;
                    }
                    self.in_flight_action_id = Some(directive.action_id.clone());
                    return Ok(Some(GrokAcpCorrection {
                        action_id: directive.action_id,
                        prompt: message.clone(),
                        deadline,
                    }));
                }
                _ => {
                    self.plane
                        .refuse_runtime_unsupported_live_action(
                            &self.run_id,
                            &self.assignment_id,
                            &directive.action_id,
                            now_unix_ms,
                        )
                        .map_err(|error| error.to_string())?;
                }
            }
        }

        Ok(None)
    }

    fn acknowledge(&mut self, action_id: &str) -> Result<(), String> {
        if self.in_flight_action_id.as_deref() != Some(action_id) {
            return Err(format!(
                "steering acknowledge for unexpected action {action_id}"
            ));
        }
        self.in_flight_action_id = None;
        let now_unix_ms = self
            .plane
            .current_unix_ms()
            .map_err(|error| error.to_string())?;
        let ack = self
            .plane
            .acknowledge(&self.run_id, &self.assignment_id, action_id, now_unix_ms)
            .map_err(|error| error.to_string())?;
        if ack.outcome != SteeringOutcome::Acknowledged || !ack.steered {
            return Err(format!(
                "steering action {action_id} was not durably steered (outcome={ack:?})"
            ));
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::agent_lifecycle::{AgentLaunchMetadata, AgentListFilter, AgentRegistry};
    use crate::external_agent::{
        run_external_agent_nonpublishable_simulation, ExternalAgentCommand, ExternalAgentInvocation,
    };
    use crate::process_runner::WorkspaceAccess;
    use crate::runtime_adapter::{RuntimeAdapterConfig, RuntimeId};
    use crate::steering::{
        SteeringActor, SteeringRefusal, SteeringRequest, STEERING_REQUEST_VERSION,
    };

    use anyhow::{bail, Context, Result};
    use git2::Repository;
    use std::{
        fs,
        path::{Path, PathBuf},
        process::{Child, Command},
        thread,
        time::{Duration, Instant},
    };

    // Only this owned inert subprocess is ever killed; no provider is launched.
    struct GenerationChild(Child);

    impl GenerationChild {
        fn registered(repo: &Path) -> Result<(Self, crate::agent_lifecycle::AgentProcessRecord)> {
            let program = [
                "/run/current-system/sw/bin/sleep",
                "/usr/bin/sleep",
                "/bin/sleep",
            ]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .context("sleep executable")?;
            let child = Self(Command::new(program).arg("300").spawn()?);
            let process = AgentRegistry::open(repo)?.register(
                &AgentLaunchMetadata::new(repo, "worker", "run-generation", "task-generation")?,
                child.0.id(),
                vec![program.into(), "300".into()],
            )?;
            Ok((child, process))
        }
    }

    impl Drop for GenerationChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn predecessor_transport_cannot_consume_or_finalize_successor_mailbox() -> Result<()> {
        let temp = tempfile::tempdir()?;
        init_git_repo(temp.path())?;
        let plane = SteeringPlane::open(temp.path())?;
        let registry = AgentRegistry::open(temp.path())?;
        let (predecessor_child, predecessor_record) = GenerationChild::registered(temp.path())?;
        let predecessor = SteeringProcessGeneration::from_process(&predecessor_record);
        registry.unregister(predecessor.pid, &predecessor.process_start_time)?;
        let (successor_child, successor_record) = GenerationChild::registered(temp.path())?;
        let successor = SteeringProcessGeneration::from_process(&successor_record);
        assert_ne!(predecessor.pid, successor.pid);
        for process in [&predecessor, &successor] {
            assert!(crate::agent_lifecycle::supported_process_start_time(
                process.pid,
                &process.process_start_time,
            ));
            assert!(process.launch_timestamp_ms > 0);
        }
        let now = plane.current_unix_ms()?;
        let request = SteeringRequest {
            version: STEERING_REQUEST_VERSION,
            action_id: "act-successor".into(),
            run_id: "run-generation".into(),
            assignment_id: "task-generation".into(),
            actor: SteeringActor::Operator {
                agent_id: "operator".into(),
            },
            action: SteeringAction::InjectCorrectiveInput {
                message: "successor correction".into(),
                expected_process: Some(successor.clone()),
            },
            deadline_unix_ms: now + 60_000,
        };
        let signed = plane.sign(&request)?;
        for _ in 0..2 {
            let decision = plane.submit_signed(signed.clone(), now)?;
            assert_eq!(decision.ack().outcome, SteeringOutcome::Delivered);
            assert!(!decision.ack().steered);
        }
        let mut duplicate = request.clone();
        if let SteeringAction::InjectCorrectiveInput { message, .. } = &mut duplicate.action {
            message.push_str(" changed");
        }
        assert_eq!(
            plane.submit_signed(plane.sign(&duplicate)?, now)?.refused(),
            Some(SteeringRefusal::DuplicateAction)
        );
        let inbox = SteeringPlane::open(temp.path())?.inbox("run-generation", "task-generation")?;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].expected_process.as_ref(), Some(&successor));
        assert_eq!(inbox[0].action, request.action);
        let before = plane.evidence("run-generation")?;
        let mut bridge = GrokAcpSteeringBridge {
            plane: plane.clone(),
            run_id: "run-generation".into(),
            assignment_id: "task-generation".into(),
            in_flight_action_id: None,
            transport_process: None,
        };
        bridge.bind_transport(Some(&predecessor_record));
        assert!(bridge
            .next_correction()
            .map_err(anyhow::Error::msg)?
            .is_none());
        drop(predecessor_child);
        bridge.finalize_after_child_exit()?;
        let records = plane.evidence("run-generation")?;
        assert_eq!(records, before);
        bridge.bind_transport(Some(&successor_record));
        let correction = bridge
            .next_correction()
            .map_err(anyhow::Error::msg)?
            .context("matching successor correction")?;
        assert_eq!(correction.action_id, "act-successor");
        assert_eq!(correction.prompt, "successor correction");
        assert!(bridge
            .next_correction()
            .map_err(anyhow::Error::msg)?
            .is_none());
        // An authorized write callback is not a provider application receipt.
        let mut writes = 0;
        bridge.deliver(&correction.action_id, || {
            writes += 1;
            Ok(())
        })?;
        assert_eq!(writes, 1);
        assert_eq!(plane.evidence("run-generation")?, before);
        drop(successor_child);
        bridge.finalize_after_child_exit()?;
        bridge.finalize_after_child_exit()?;
        let records = SteeringPlane::open(temp.path())?.evidence("run-generation")?;
        assert_eq!(
            records
                .iter()
                .map(|row| row.event.as_str())
                .collect::<Vec<_>>(),
            ["submit", "deliver", "lost_child"]
        );
        assert_eq!(records.last().unwrap().outcome, SteeringOutcome::LostChild);
        assert!(records.iter().all(|row| !row.steered));
        Ok(())
    }

    const GROK_ACP_STEER_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
    const PERMANENT_CONTROL_ROOTS: &[&str] = &[".maco", ".maco-cache", ".codex"];
    const POLICY_CONTROL_ROOTS: &[&str] = &[".agents"];

    const STEERABLE_GROK_ACP_DRIVER_PY: &str = r#"import json, sys
from pathlib import Path

MODE = sys.argv[1]
SIGNAL = Path(sys.argv[2])
SESSION = "sess-steer"
XAI = "_x.ai/session_notification"

def send(v):
    sys.stdout.write(json.dumps(v, separators=(",", ":")) + "\n")
    sys.stdout.flush()

def recv():
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)
    return json.loads(line)

def usage_payload():
    return {
        "inputTokens": 10,
        "outputTokens": 2,
        "costUsdTicks": 20000000,
    }

def prompt_result(msg, text, stop_reason="end_turn"):
    send({
        "jsonrpc": "2.0",
        "id": msg["id"],
        "result": {
            "stopReason": stop_reason,
            "text": text,
            "usage_is_incomplete": False,
            "cost_is_partial": False,
            "_meta": {"usage": usage_payload()},
        },
    })

msg = recv()
assert msg["method"] == "initialize"
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": 1}})
msg = recv()
assert msg["method"] == "session/new"
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"sessionId": SESSION}})
msg = recv()
assert msg["method"] == "session/set_model"
send({
    "jsonrpc": "2.0",
    "method": XAI,
    "params": {
        "sessionId": SESSION,
        "update": {
            "sessionUpdate": "model_changed",
            "model_id": "grok-resolved-4",
            "reasoning_effort": "high",
        },
    },
})
send({"jsonrpc": "2.0", "id": msg["id"], "result": {"_meta": {"model": "grok-resolved-4"}}})

first_prompt = None
corrective_complete = False
while True:
    msg = recv()
    method = msg.get("method")
    if method == "session/prompt":
        if first_prompt is None:
            first_prompt = msg
            SIGNAL.write_text("started", encoding="utf-8")
            if MODE == "cancel_hold":
                while True:
                    recv()
            continue
        params = msg.get("params") or {}
        blocks = params.get("prompt") or []
        text = ""
        if blocks and isinstance(blocks[0], dict):
            text = blocks[0].get("text") or ""
        if "corrective-steer-token" not in text:
            raise SystemExit("corrective prompt missing expected token")
        prompt_result(msg, "corrected-terminal-text")
        corrective_complete = True
        continue
    if method == "session/cancel":
        if "id" in msg:
            send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        if MODE == "eof_lost":
            sys.exit(0)
        if corrective_complete:
            sys.exit(0)
        if first_prompt is not None:
            prompt_result(first_prompt, "original-drained", "cancelled")
            continue
        continue
    if method == "terminal/create":
        if "id" in msg:
            send({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {"code": -32601, "message": "forbidden"},
            })
"#;

    fn create_mandatory_control_roots(workspace: &Path) -> Result<()> {
        fs::create_dir_all(workspace)?;
        let repository = Repository::init(workspace)?;
        for name in ["maco", "maco-state-migration-v1"] {
            crate::safe_state::SafeRoot::open_or_create(repository.commondir().join(name))?;
        }
        for root in PERMANENT_CONTROL_ROOTS.iter().chain(POLICY_CONTROL_ROOTS) {
            fs::create_dir_all(workspace.join(root))?;
        }
        Ok(())
    }

    fn init_git_repo(path: &Path) -> Result<()> {
        Repository::init(path)?;
        create_mandatory_control_roots(path)?;
        Ok(())
    }

    fn write_steerable_provider(fixture_root: &Path, mode: &str, signal: &Path) -> Result<PathBuf> {
        let driver = fixture_root.join("steer-grok-acp-driver.py");
        fs::write(&driver, STEERABLE_GROK_ACP_DRIVER_PY)?;
        let provider = fixture_root.join(format!("steer-grok-acp-{mode}"));
        let signal = format!("'{}'", signal.to_string_lossy().replace('\'', "'\\''"));
        fs::write(
            &provider,
            format!(
                "#!/bin/sh\nset -eu\nMODE={mode}\nSIGNAL={signal}\ncase \" $* \" in *\" agent \"*) ;; *) exit 3;; esac\ncase \" $* \" in *\" --no-leader \"*) ;; *) exit 3;; esac\ncase \" $* \" in *\" stdio \"*) ;; *) exit 4;; esac\nexec python3 \"$(dirname \"$0\")/steer-grok-acp-driver.py\" \"$MODE\" \"$SIGNAL\"\n"
            ),
        )?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o755))?;
        Ok(provider)
    }

    fn grok_acp_command(
        provider: &Path,
        workspace: &Path,
        incoming: &Path,
        supervisor_repo: &Path,
        run_id: &str,
        task_id: &str,
    ) -> ExternalAgentCommand {
        fs::create_dir_all(incoming).expect("incoming");
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(incoming, fs::Permissions::from_mode(0o700)).expect("incoming mode");
        let mut config = RuntimeAdapterConfig::defaults(RuntimeId::Grok);
        config.grok_interaction_protocol =
            crate::runtime_adapter::GrokInteractionProtocol::AcpStdio;
        config.argument_template =
            crate::runtime_adapter::grok::GROK_ACP_RUNTIME_DESCRIPTOR.immutable_argument_template();
        let mut command = ExternalAgentCommand::codex(
            provider,
            workspace,
            workspace.join("prompt.md"),
            incoming.join("events.jsonl"),
            incoming.join("report.json"),
            GROK_ACP_STEER_OPERATION_TIMEOUT,
        );
        command.invocation = ExternalAgentInvocation::Grok;
        command.workspace_access = WorkspaceAccess::ReadOnly;
        command.runtime_adapter = Some(config);
        command.model = Some("grok-requested-4".to_string());
        command.reasoning_effort = Some("low".to_string());
        command.with_agent_lifecycle(supervisor_repo, "worker", run_id, task_id)
    }

    fn operator_cancel(
        run_id: &str,
        assignment_id: &str,
        action_id: &str,
        now_unix_ms: u64,
        operation_timeout: Duration,
    ) -> SteeringRequest {
        SteeringRequest {
            version: STEERING_REQUEST_VERSION,
            action_id: action_id.to_string(),
            run_id: run_id.to_string(),
            assignment_id: assignment_id.to_string(),
            actor: SteeringActor::Operator {
                agent_id: "operator".to_string(),
            },
            action: SteeringAction::CancelAssignment {
                reason: "operator abort running grok acp child".to_string(),
            },
            deadline_unix_ms: now_unix_ms
                + u64::try_from(operation_timeout.as_millis())
                    .expect("operation timeout fits in unix milliseconds"),
        }
    }

    fn operator_inject(
        plane: &SteeringPlane,
        run_id: &str,
        assignment_id: &str,
        action_id: &str,
        message: &str,
        now_unix_ms: u64,
        operation_timeout: Duration,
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
                expected_process: Some(SteeringProcessGeneration::from_process(
                    &AgentRegistry::open(plane.repo())
                        .expect("registry")
                        .inspect()
                        .expect("inspect")
                        .into_iter()
                        .find(|row| {
                            row.process.run_id == run_id && row.process.task_id == assignment_id
                        })
                        .expect("fixture process")
                        .process,
                )),
                message: message.to_string(),
            },
            deadline_unix_ms: now_unix_ms
                + u64::try_from(operation_timeout.as_millis())
                    .expect("operation timeout fits in unix milliseconds"),
        }
    }

    fn wait_for_signal(signal: &Path, readiness_deadline: Instant) -> Result<()> {
        while !signal.exists() {
            if Instant::now() >= readiness_deadline {
                bail!("timed out waiting for Grok ACP prompt-start signal");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn final_action_outcome(
        plane: &SteeringPlane,
        run_id: &str,
        action_id: &str,
    ) -> Result<(SteeringOutcome, bool)> {
        let evidence = plane.evidence(run_id)?;
        let record = evidence
            .iter()
            .filter(|record| record.action_id == action_id)
            .max_by_key(|record| record.sequence)
            .with_context(|| format!("missing steering evidence for action {action_id}"))?;
        Ok((record.outcome, record.steered))
    }

    #[test]
    fn grok_acp_stdio_steering_applies_corrective_input_and_durable_ack() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let supervisor_repo = temp.path().join("supervisor-repo");
        let fixture_root = temp.path().join("fixture-root");
        let child_workspace = fixture_root.join("child-worktree");
        let incoming = fixture_root.join("incoming");
        init_git_repo(&supervisor_repo)?;
        init_git_repo(&child_workspace)?;
        fs::write(
            child_workspace.join("prompt.md"),
            "original grok acp prompt\n",
        )?;

        let signal = incoming.join("grok-acp-prompt-started");
        let provider = write_steerable_provider(&fixture_root, "steer", &signal)?;
        let command = grok_acp_command(
            &provider,
            &child_workspace,
            &incoming,
            &supervisor_repo,
            "run-steer",
            "task-steer",
        );

        let operator_plane = SteeringPlane::open(&supervisor_repo)?;
        let readiness_deadline = Instant::now() + GROK_ACP_STEER_OPERATION_TIMEOUT;
        let runner = thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));
        let interaction = (|| -> Result<()> {
            wait_for_signal(&signal, readiness_deadline)?;
            let now = operator_plane.current_unix_ms()?;
            let request = operator_inject(
                &operator_plane,
                "run-steer",
                "task-steer",
                "act-steer",
                "corrective-steer-token: tighten scope",
                now,
                GROK_ACP_STEER_OPERATION_TIMEOUT,
            );
            let decision = operator_plane.submit(request, now)?;
            assert_eq!(decision.ack().outcome, SteeringOutcome::Delivered);
            Ok(())
        })();
        let report = runner
            .join()
            .map_err(|_| anyhow::anyhow!("grok acp steering runner panicked"))?;
        interaction?;
        assert!(
            report.simulation_succeeded(),
            "steered grok acp run failed: {report:#?}"
        );
        let parent = report
            .grok_acp_parent_evidence
            .as_ref()
            .context("parent evidence")?;
        assert_eq!(
            parent.final_text.as_deref(),
            Some("corrected-terminal-text")
        );

        let reopened = SteeringPlane::open(&supervisor_repo)?;
        let (outcome, steered) = final_action_outcome(&reopened, "run-steer", "act-steer")?;
        assert_eq!(outcome, SteeringOutcome::Acknowledged);
        assert!(steered);
        Ok(())
    }

    #[test]
    fn grok_acp_stdio_eof_lost_child_leaves_correction_unsteered() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let supervisor_repo = temp.path().join("supervisor-repo");
        let fixture_root = temp.path().join("fixture-root");
        let child_workspace = fixture_root.join("child-worktree");
        let incoming = fixture_root.join("incoming");
        init_git_repo(&supervisor_repo)?;
        init_git_repo(&child_workspace)?;
        fs::write(
            child_workspace.join("prompt.md"),
            "original grok acp prompt\n",
        )?;

        let signal = incoming.join("grok-acp-prompt-started");
        let provider = write_steerable_provider(&fixture_root, "eof_lost", &signal)?;
        let command = grok_acp_command(
            &provider,
            &child_workspace,
            &incoming,
            &supervisor_repo,
            "run-lost",
            "task-lost",
        );

        let operator_plane = SteeringPlane::open(&supervisor_repo)?;
        let readiness_deadline = Instant::now() + GROK_ACP_STEER_OPERATION_TIMEOUT;
        let runner = thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));
        let interaction = (|| -> Result<()> {
            wait_for_signal(&signal, readiness_deadline)?;
            let now = operator_plane.current_unix_ms()?;
            let request = operator_inject(
                &operator_plane,
                "run-lost",
                "task-lost",
                "act-lost",
                "corrective-steer-token: too late",
                now,
                GROK_ACP_STEER_OPERATION_TIMEOUT,
            );
            let decision = operator_plane.submit(request, now)?;
            assert_eq!(decision.ack().outcome, SteeringOutcome::Delivered);
            Ok(())
        })();
        let report = runner
            .join()
            .map_err(|_| anyhow::anyhow!("grok acp lost-child runner panicked"))?;
        interaction?;
        assert!(
            !report.simulation_succeeded(),
            "lost child must not report simulation success: {report:#?}"
        );

        let reopened = SteeringPlane::open(&supervisor_repo)?;
        let (outcome, steered) = final_action_outcome(&reopened, "run-lost", "act-lost")?;
        assert_eq!(outcome, SteeringOutcome::LostChild);
        assert!(!steered);
        Ok(())
    }

    #[test]
    fn grok_acp_stdio_operator_cancel_stops_running_contained_child() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let supervisor_repo = temp.path().join("supervisor-repo");
        let fixture_root = temp.path().join("fixture-root");
        let child_workspace = fixture_root.join("child-worktree");
        let incoming = fixture_root.join("incoming");
        init_git_repo(&supervisor_repo)?;
        init_git_repo(&child_workspace)?;
        fs::write(
            child_workspace.join("prompt.md"),
            "original grok acp prompt\n",
        )?;

        let signal = incoming.join("grok-acp-prompt-started");
        let provider = write_steerable_provider(&fixture_root, "cancel_hold", &signal)?;
        let command = grok_acp_command(
            &provider,
            &child_workspace,
            &incoming,
            &supervisor_repo,
            "run-cancel",
            "task-cancel",
        );

        let operator_plane = SteeringPlane::open(&supervisor_repo)?;
        let readiness_deadline = Instant::now() + GROK_ACP_STEER_OPERATION_TIMEOUT;
        let runner = thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));
        let interaction = (|| -> Result<()> {
            wait_for_signal(&signal, readiness_deadline)?;
            let now = operator_plane.current_unix_ms()?;
            let request = operator_cancel(
                "run-cancel",
                "task-cancel",
                "act-cancel",
                now,
                GROK_ACP_STEER_OPERATION_TIMEOUT,
            );
            let decision = operator_plane.submit(request, now)?;
            assert_eq!(decision.ack().outcome, SteeringOutcome::Acknowledged);
            assert!(decision.ack().steered);
            Ok(())
        })();
        let report = runner
            .join()
            .map_err(|_| anyhow::anyhow!("grok acp cancel runner panicked"))?;
        interaction?;
        assert!(
            !report.simulation_succeeded(),
            "cancelled grok acp child must not complete as success: {report:#?}"
        );

        let registry = AgentRegistry::open(&supervisor_repo)?;
        assert!(
            registry.list(&AgentListFilter::default())?.is_empty(),
            "registry must quiesce after operator cancel"
        );

        let reopened = SteeringPlane::open(&supervisor_repo)?;
        let (outcome, steered) = final_action_outcome(&reopened, "run-cancel", "act-cancel")?;
        assert_eq!(outcome, SteeringOutcome::Acknowledged);
        assert!(steered);
        Ok(())
    }
}
