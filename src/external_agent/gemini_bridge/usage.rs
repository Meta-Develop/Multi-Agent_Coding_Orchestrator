//! Complete response accounting from the source-bound private bridge only.
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UsageBinding {
    // Keep the complete parent-held command, including role/run/attempt,
    // process grant, worktree claims, input paths and delegation posture. A
    // projection of paths/model/account alone permits cross-launch reuse.
    // This is neither serialized nor reconstructed from CLI output.
    launch: Box<ExternalAgentCommand>,
}

impl UsageBinding {
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn bind(command: &ExternalAgentCommand) -> Self {
        Self {
            launch: Box::new(command.clone()),
        }
    }

    fn matches_command(&self, command: &ExternalAgentCommand) -> bool {
        self.launch.as_ref() == command
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InvocationUsage {
    model: String,
    // Preserve every native bucket; cached input is already included in prompt.
    counters: [u64; 6],
}

impl InvocationUsage {
    fn usage(&self) -> Option<Usage> {
        let input_tokens = usize::try_from(self.counters[0].checked_add(self.counters[5])?).ok()?;
        let output_tokens =
            usize::try_from(self.counters[1].checked_add(self.counters[4])?).ok()?;
        let total_tokens = usize::try_from(self.counters[2]).ok()?;
        // UsageMetadata defines total as prompt + tool-use prompt + candidates
        // + thoughts. Cached input is a prompt subset, not another charge.
        if input_tokens.checked_add(output_tokens)? != total_tokens {
            return None;
        }
        Some(Usage {
            input_tokens,
            output_tokens,
            total_tokens,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn complete_invocation(attempts: &BTreeMap<u64, WireEvent>) -> Option<InvocationUsage> {
    let mut invocation: Option<InvocationUsage> = None;
    for attempt in attempts.values() {
        if attempt.request_class != "generation" {
            // Startup and authentication traffic are not generation tokens.
            // An unfinished physical request cannot establish run completeness.
            if attempt.terminal.as_deref() != Some("eof") {
                return None;
            }
            continue;
        }
        if !attempt.released
            || attempt.terminal.as_deref() != Some("eof")
            || attempt.frames == 0
            || !attempt.usage_snapshot_complete
        {
            return None;
        }
        let usage = attempt.usage.as_ref()?;
        usage.validate(None).ok()?;
        let counters: [u64; 6] = usage
            .counters()
            .into_iter()
            .collect::<Option<Vec<_>>>()?
            .try_into()
            .ok()?;
        let model = attempt.observed_model_version.as_ref()?;
        // Refuse inconsistent individual attempts even if their discrepancies
        // could cancel in an aggregate.
        let current = InvocationUsage {
            model: model.clone(),
            counters,
        };
        current.usage()?;
        match &mut invocation {
            Some(total) => {
                if &total.model != model {
                    return None;
                }
                for (total, count) in total.counters.iter_mut().zip(counters) {
                    *total = total.checked_add(count)?;
                }
            }
            None => {
                invocation = Some(current);
            }
        }
    }
    let invocation = invocation?;
    invocation.usage()?;
    Some(invocation)
}

/// Response-field identity can survive absent counters. It must never fall
/// back to a telemetry key or selected model, nor certify complete usage.
#[cfg(any(target_os = "linux", test))]
pub(super) fn observed_response_model(attempts: &BTreeMap<u64, WireEvent>) -> Option<String> {
    let mut model: Option<&str> = None;
    for attempt in attempts
        .values()
        .filter(|a| a.request_class == "generation")
    {
        if !attempt.released || attempt.frames == 0 || attempt.terminal.as_deref() != Some("eof") {
            return None;
        }
        let reported = attempt.observed_model_version.as_deref()?;
        if model.is_some_and(|model| model != reported) {
            return None;
        }
        model = Some(reported);
    }
    model.map(str::to_owned)
}

impl HeldEvidence {
    pub(crate) fn complete_usage(&self) -> Option<Usage> {
        self.usage_binding.as_ref()?;
        self.invocation_usage.as_ref()?.usage()
    }

    pub(crate) fn usage_for_command(&self, command: &ExternalAgentCommand) -> Option<Usage> {
        if !command.uses_gemini_bridge() || !self.usage_binding.as_ref()?.matches_command(command) {
            return None;
        }
        self.complete_usage()
    }

    pub(crate) fn actual_model(&self) -> Option<&str> {
        self.complete_usage()?;
        Some(&self.invocation_usage.as_ref()?.model)
    }

    /// For identity reporting even when response counters are missing. The
    /// caller must retain unknown usage/effort and must not upgrade billing or
    /// runtime qualification based on this observation.
    pub(crate) fn observed_model_for_command(
        &self,
        command: &ExternalAgentCommand,
    ) -> Option<&str> {
        if !command.uses_gemini_bridge() || !self.usage_binding.as_ref()?.matches_command(command) {
            return None;
        }
        self.observed_response_model.as_deref()
    }

    pub(crate) fn identity_matches_launch(&self) -> bool {
        let Some(binding) = &self.usage_binding else {
            return false;
        };
        // 0.41.2 projects response.modelVersion and usageMetadata, but exposes
        // no served thinking/effort field. Request configuration is not proof.
        binding.launch.reasoning_effort.is_none()
            && binding.launch.model.as_deref().is_some()
            && binding.launch.model.as_deref() == self.actual_model()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> ExternalAgentCommand {
        ExternalAgentCommand::codex(
            Descriptor::GEMINI,
            "candidate",
            "prompt",
            "log",
            "result",
            Duration::from_secs(1),
        )
        .with_runtime_adapter(
            RuntimeId::GeminiCli,
            RuntimeAdapterConfig::defaults(RuntimeId::GeminiCli),
        )
        .with_model_selection(Some("gemini-2.5-pro".into()), None)
    }

    fn protocol(command: &ExternalAgentCommand) -> Protocol {
        let mut p = Protocol::new("a".repeat(64), "b".repeat(64), None);
        p.hello = true;
        p.evidence.ready = true;
        p.evidence.usage_binding = Some(UsageBinding::bind(command));
        p.release_authority = ReleaseAuthority::DeterministicTransport;
        p
    }

    fn event(kind: &str, id: u64) -> WireEvent {
        serde_json::from_value(serde_json::json!({
            "kind": kind, "callId": id, "attemptId": id, "mode": "stream", "requestClass": "generation",
            "released": matches!(kind, "observation" | "terminal"),
            "terminal": (kind == "terminal").then_some("eof"), "terminalAck": (kind == "terminal").then_some("pending"),
            "frames": 0, "wireBytes": 0, "usage": null, "usageSnapshotComplete": false,
            "observedModelVersion": null, "usageLowerBound": null, "usageCoverage": "observed_lower_bound_only",
            "identityAuthority": "unverified_response_field", "actualEffort": null, "cost": null,
            "qualified": false, "quiescence": "unproven",
            "envelopeSha256": (kind == "observation").then(|| "c".repeat(64))
        })).unwrap()
    }

    fn observation(id: u64) -> WireEvent {
        let mut e = event("observation", id);
        e.frames = 1;
        e.wire_bytes = 512;
        e.usage = Some(WireUsage {
            prompt_token_count: Some(10),
            candidates_token_count: Some(5),
            total_token_count: Some(17),
            cached_content_token_count: Some(4),
            thoughts_token_count: Some(2),
            tool_use_prompt_token_count: Some(0),
        });
        e.usage_snapshot_complete = true;
        e.usage_lower_bound = Some(17);
        e.observed_model_version = Some("gemini-2.5-pro".into());
        e
    }

    fn receive_message(p: &mut Protocol, reader: &mut impl std::io::Read) -> Result<(), String> {
        let mut buffer = Vec::new();
        loop {
            let result = p.receive_frame(reader, &mut buffer);
            match p.receiver_result(result)? {
                FrameProgress::Message => return Ok(()),
                FrameProgress::Buffered => {}
                FrameProgress::WouldBlock => panic!("offline fixture unexpectedly blocked"),
            }
        }
    }

    fn send(p: &mut Protocol, e: WireEvent) -> Result<()> {
        // Pass the same strict private message decoder as the online receiver.
        // WireEvent is intentionally not serializable. Build the exact bridge
        // whitelist rather than adding a restorable authority format.
        let value = serde_json::json!({
            "kind": e.kind, "callId": e.call_id, "attemptId": e.attempt_id, "mode": e.mode,
            "requestClass": e.request_class, "released": e.released, "terminal": e.terminal,
            "terminalAck": e.terminal_ack, "frames": e.frames, "wireBytes": e.wire_bytes,
            "usage": e.usage.map(|u| serde_json::json!({
                "promptTokenCount": u.prompt_token_count, "candidatesTokenCount": u.candidates_token_count,
                "totalTokenCount": u.total_token_count, "cachedContentTokenCount": u.cached_content_token_count,
                "thoughtsTokenCount": u.thoughts_token_count, "toolUsePromptTokenCount": u.tool_use_prompt_token_count,
            })), "usageSnapshotComplete": e.usage_snapshot_complete, "observedModelVersion": e.observed_model_version,
            "usageLowerBound": e.usage_lower_bound, "usageCoverage": e.usage_coverage,
            "identityAuthority": e.identity_authority, "actualEffort": e.actual_effort, "cost": e.cost,
            "qualified": e.qualified, "quiescence": e.quiescence, "envelopeSha256": e.envelope_sha256,
        });
        let mut bytes = serde_json::to_vec(&serde_json::json!({
            "nonce": "a".repeat(64), "sequence": p.sequence + 1,
            "message": { "type": "event", "event": value },
        }))?;
        bytes.push(b'\n');
        receive_message(p, &mut std::io::Cursor::new(bytes)).map_err(anyhow::Error::msg)
    }

    fn attempt(p: &mut Protocol, id: u64, observation: WireEvent) -> Result<()> {
        send(p, event("admission", id))?;
        send(p, event("release", id))?;
        let mut terminal = observation.clone();
        send(p, observation)?;
        terminal.kind = "terminal".into();
        terminal.terminal = Some("eof".into());
        terminal.terminal_ack = Some("pending".into());
        terminal.envelope_sha256 = None;
        send(p, terminal)
    }

    #[test]
    fn gemini_complete_usage_counts_distinct_attempts_and_invalidates_on_next_admission(
    ) -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        attempt(&mut p, 1, observation(1))?;
        assert_eq!(
            p.evidence.usage_for_command(&command),
            Some(Usage {
                input_tokens: 10,
                output_tokens: 7,
                total_tokens: 17
            })
        );
        assert_eq!(p.evidence.actual_model(), Some("gemini-2.5-pro"));
        assert!(p.evidence.identity_matches_launch());
        attempt(&mut p, 2, observation(2))?;
        assert_eq!(
            p.evidence.usage_for_command(&command).unwrap().total_tokens,
            34
        );
        send(&mut p, event("admission", 3))?;
        assert!(p.evidence.complete_usage().is_none());
        assert_eq!(p.evidence.tokens, Some(34));
        let mut p = protocol(&command);
        let mut e = observation(1);
        e.usage.as_mut().unwrap().tool_use_prompt_token_count = Some(3);
        e.usage.as_mut().unwrap().total_token_count = Some(20);
        e.usage_lower_bound = Some(20);
        attempt(&mut p, 1, e)?;
        assert_eq!(
            p.evidence.usage_for_command(&command),
            Some(Usage {
                input_tokens: 13,
                output_tokens: 7,
                total_tokens: 20,
            })
        );
        Ok(())
    }

    #[test]
    fn gemini_missing_and_partial_usage_never_become_complete_or_zero() -> Result<()> {
        let command = command();
        for missing in 0..7 {
            let mut p = protocol(&command);
            let mut e = observation(1);
            e.usage_snapshot_complete = false;
            if missing == 6 {
                e.usage = None;
                e.usage_lower_bound = None;
            } else {
                let u = e.usage.as_mut().unwrap();
                match missing {
                    0 => u.prompt_token_count = None,
                    1 => u.candidates_token_count = None,
                    2 => {
                        u.total_token_count = None;
                        e.usage_lower_bound = None;
                    }
                    3 => u.cached_content_token_count = None,
                    4 => u.thoughts_token_count = None,
                    5 => u.tool_use_prompt_token_count = None,
                    _ => unreachable!(),
                }
                if missing == 0 {
                    u.cached_content_token_count = None;
                }
            }
            attempt(&mut p, 1, e)?;
            assert!(p.evidence.usage_for_command(&command).is_none());
            assert!(!p.evidence.identity_matches_launch());
            assert_eq!(
                p.evidence.observed_model_for_command(&command),
                Some("gemini-2.5-pro")
            );
            assert_eq!(
                p.evidence.tokens,
                if missing == 2 || missing == 6 {
                    None
                } else {
                    Some(17)
                }
            );
        }
        let mut p = protocol(&command);
        let mut e = observation(1);
        e.usage.as_mut().unwrap().total_token_count = Some(18);
        e.usage_lower_bound = Some(18);
        attempt(&mut p, 1, e)?;
        assert!(p.evidence.complete_usage().is_none());
        assert_eq!(p.evidence.tokens, Some(18));
        Ok(())
    }

    #[test]
    fn gemini_model_fallback_mismatch_and_unobserved_effort_refuse_identity() -> Result<()> {
        for model in [None, Some("gemini-2.5-flash")] {
            let command = command();
            let mut p = protocol(&command);
            let mut e = observation(1);
            e.observed_model_version = model.map(str::to_owned);
            attempt(&mut p, 1, e)?;
            assert!(!p.evidence.identity_matches_launch());
            assert_eq!(p.evidence.actual_model(), model);
        }
        let mut command = command();
        command.reasoning_effort = Some("high".into());
        let mut p = protocol(&command);
        attempt(&mut p, 1, observation(1))?;
        assert!(!p.evidence.identity_matches_launch());
        command.reasoning_effort = None;
        assert!(p.evidence.usage_for_command(&command).is_none());
        Ok(())
    }

    #[test]
    fn gemini_release_cannot_supply_response_usage_or_identity() -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        send(&mut p, event("admission", 1))?;
        let mut forged = observation(1);
        forged.kind = "release".into();
        forged.released = false;
        forged.envelope_sha256 = None;
        assert!(send(&mut p, forged).is_err());
        assert!(p.stopped);
        assert!(!p.evidence.provider_released);
        assert!(p.evidence.tokens.is_none());
        assert!(p.evidence.complete_usage().is_none());
        assert!(p.evidence.observed_model_for_command(&command).is_none());
        Ok(())
    }

    #[test]
    fn gemini_forged_terminal_and_complete_claim_without_counters_are_rejected() -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        send(&mut p, event("admission", 1))?;
        send(&mut p, event("release", 1))?;
        let mut forged = observation(1);
        forged.kind = "terminal".into();
        forged.terminal = Some("eof".into());
        forged.terminal_ack = Some("pending".into());
        assert!(send(&mut p, forged).is_err());
        assert!(p.stopped);
        assert!(p.evidence.complete_usage().is_none());
        let mut p = protocol(&command);
        send(&mut p, event("admission", 1))?;
        send(&mut p, event("release", 1))?;
        let mut forged = observation(1);
        forged.usage.as_mut().unwrap().thoughts_token_count = None;
        assert!(send(&mut p, forged).is_err());
        assert!(p.evidence.complete_usage().is_none());
        Ok(())
    }

    #[test]
    fn gemini_usage_cannot_move_to_another_launch_or_widened_workspace() -> Result<()> {
        let mut command = command();
        // Construct fixture metadata directly: no account discovery or live
        // authority is needed by these pure protocol tests.
        command.agent_lifecycle = Some(ExternalAgentLifecycleIdentity {
            registry_repo: "registry".into(),
            role: "worker".into(),
            run_id: "run".into(),
            task_id: "task".into(),
            parent: Some("manager".into()),
        });
        command.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::AssignmentChild);
        command.assignment_process_launch_attempt = Some(1);
        let mut p = protocol(&command);
        attempt(&mut p, 1, observation(1))?;
        assert!(p.evidence.usage_for_command(&command).is_some());
        type Change = (&'static str, fn(&mut ExternalAgentCommand));
        let changes: &[Change] = &[
            ("program", |c| c.program = "another-gemini".into()),
            ("cwd", |c| c.cwd = "wider-worktree".into()),
            ("prompt", |c| c.prompt = "different-prompt".into()),
            ("output", |c| {
                c.output_last_message = "different-output".into()
            }),
            ("log", |c| c.json_log = "different-log".into()),
            ("input-path", |c| {
                c.read_only_input_files.push("outside-file".into())
            }),
            ("control-exception", |c| {
                c.worktree_control_exceptions.push(".agents".into())
            }),
            ("hidden-root", |c| c.hidden_roots.push("outside".into())),
            ("read-only", |c| {
                c.workspace_access = WorkspaceAccess::ReadOnly
            }),
            ("primary-worktree", |c| {
                c.writable_launch_target = WritableLaunchTarget::PrimaryWorktree
            }),
            ("delegation", |c| {
                c.codex_native_delegation_disabled = !c.codex_native_delegation_disabled
            }),
            ("role", |c| {
                c.agent_lifecycle.as_mut().unwrap().role = "child_orchestrator".into()
            }),
            ("run", |c| {
                c.agent_lifecycle.as_mut().unwrap().run_id = "other-run".into()
            }),
            ("subject", |c| {
                c.agent_lifecycle.as_mut().unwrap().task_id = "other-task".into()
            }),
            ("attempt", |c| c.assignment_process_launch_attempt = Some(2)),
            ("intent", |c| {
                c.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::ParentAuditor)
            }),
            ("adapter", |c| c.runtime_adapter = None),
            ("timeout", |c| c.timeout += Duration::from_secs(1)),
        ];
        for (name, change) in changes {
            let mut other = command.clone();
            change(&mut other);
            assert!(p.evidence.usage_for_command(&other).is_none(), "{name}");
            assert!(
                p.evidence.observed_model_for_command(&other).is_none(),
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn gemini_protocol_failure_invalidates_complete_evidence_but_retains_lower_bound() -> Result<()>
    {
        for bytes in [b"{".to_vec(), b"{}".to_vec(), vec![b' '; 16385]] {
            let command = command();
            let mut p = protocol(&command);
            attempt(&mut p, 1, observation(1))?;
            assert!(p.evidence.usage_for_command(&command).is_some());
            assert!(p.receive(&bytes).is_err());
            assert!(p.stopped);
            assert!(p.evidence.usage_for_command(&command).is_none());
            assert!(p.evidence.observed_model_for_command(&command).is_none());
            assert_eq!(p.evidence.tokens, Some(17));
        }
        Ok(())
    }

    #[test]
    fn gemini_receiver_closure_invalidates_missing_partial_and_complete_usage() -> Result<()> {
        for coverage in ["missing", "partial", "complete"] {
            for (continuation, expected) in [
                (Vec::new(), "Gemini private channel lost"),
                (b"{\"nonce\":".to_vec(), "Gemini private channel lost"),
                (vec![b' '; 16384], "Gemini private channel lost"),
                (vec![b' '; 16385], "Gemini private frame exceeded bound"),
                (b"{}\n".to_vec(), "missing field"),
            ] {
                let command = command();
                let mut p = protocol(&command);
                let mut response = observation(1);
                match coverage {
                    "missing" => {
                        response.usage = None;
                        response.usage_lower_bound = None;
                        response.usage_snapshot_complete = false;
                    }
                    "partial" => {
                        response.usage.as_mut().unwrap().thoughts_token_count = None;
                        response.usage_snapshot_complete = false;
                    }
                    _ => {}
                }
                // Admission, release, response and terminal all traverse the
                // same bounded frame reader used by the live socket receivers.
                attempt(&mut p, 1, response)?;
                let floor = if coverage == "missing" {
                    None
                } else {
                    Some(17)
                };
                assert_eq!(p.evidence.tokens, floor);
                assert_eq!(
                    p.evidence.complete_usage().is_some(),
                    coverage == "complete"
                );
                assert_eq!(
                    p.evidence.observed_model_for_command(&command),
                    Some("gemini-2.5-pro")
                );
                let error = receive_message(&mut p, &mut std::io::Cursor::new(continuation))
                    .expect_err("receiver accepted a broken continuation");
                assert!(error.contains(expected), "{coverage}: {error}");
                assert!(p.stopped);
                assert!(p.evidence.complete_usage().is_none());
                assert!(p.evidence.usage_for_command(&command).is_none());
                assert!(p.evidence.observed_model_for_command(&command).is_none());
                assert_eq!(p.evidence.tokens, floor);
                // A later valid frame cannot restore authority after closure.
                assert!(send(&mut p, event("admission", 2)).is_err());
                assert_eq!(p.evidence.tokens, floor);
            }
        }
        Ok(())
    }

    #[test]
    fn gemini_receiver_io_error_retains_floor_and_invalidates_response_custody() -> Result<()> {
        struct BrokenReader;
        impl std::io::Read for BrokenReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::ConnectionReset.into())
            }
        }
        let command = command();
        let mut p = protocol(&command);
        attempt(&mut p, 1, observation(1))?;
        assert_eq!(
            receive_message(&mut p, &mut BrokenReader).unwrap_err(),
            "Gemini private receive failed"
        );
        assert!(p.stopped);
        assert!(p.evidence.complete_usage().is_none());
        assert!(p.evidence.observed_model_for_command(&command).is_none());
        assert_eq!(p.evidence.tokens, Some(17));
        Ok(())
    }

    #[test]
    fn gemini_framed_completion_refusal_retains_genuine_response_accounting() -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        let mut response = observation(1);
        response.observed_model_version = Some("gemini-2.5-flash".into());
        attempt(&mut p, 1, response)?;
        let mut bytes = serde_json::to_vec(&serde_json::json!({
            "nonce": "a".repeat(64), "sequence": p.sequence + 1,
            "message": {"type": "completed", "resultSha256": "b".repeat(64), "toolMutationObserved": false},
        }))?;
        bytes.push(b'\n');
        assert!(receive_message(&mut p, &mut std::io::Cursor::new(bytes)).is_err());
        assert!(p.stopped);
        assert_eq!(
            p.evidence.usage_for_command(&command).unwrap().total_tokens,
            17
        );
        assert_eq!(
            p.evidence.observed_model_for_command(&command),
            Some("gemini-2.5-flash")
        );
        assert!(!p.evidence.identity_matches_launch());
        assert!(!p.evidence.managed_worker_completed);
        assert_eq!(p.evidence.tokens, Some(17));
        let mut other = command.clone();
        other.prompt = "different-prompt".into();
        assert!(p.evidence.usage_for_command(&other).is_none());
        assert!(p.evidence.observed_model_for_command(&other).is_none());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gemini_socket_truncated_and_oversized_continuations_invalidate_complete_usage() -> Result<()>
    {
        use std::io::Write;
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;

        for continuation in [b"{\"nonce\":".to_vec(), vec![b' '; 16385]] {
            let command = command();
            let mut p = protocol(&command);
            attempt(&mut p, 1, observation(1))?;
            assert!(p.evidence.complete_usage().is_some());
            let (mut sender, mut receiver) = UnixStream::pair()?;
            sender.write_all(&continuation)?;
            sender.shutdown(Shutdown::Write)?;
            let error = receive_message(&mut p, &mut receiver).unwrap_err();
            assert_eq!(
                error,
                if continuation.len() > 16384 {
                    "Gemini private frame exceeded bound"
                } else {
                    "Gemini private channel lost"
                }
            );
            assert!(p.stopped);
            assert!(p.evidence.complete_usage().is_none());
            assert!(p.evidence.observed_model_for_command(&command).is_none());
            assert_eq!(p.evidence.tokens, Some(17));
        }
        Ok(())
    }

    #[test]
    fn gemini_response_model_never_falls_back_across_missing_or_conflicting_attempts() -> Result<()>
    {
        let command = command();
        let mut p = protocol(&command);
        attempt(&mut p, 1, observation(1))?;
        let mut second = observation(2);
        second.observed_model_version = Some("gemini-2.5-flash".into());
        attempt(&mut p, 2, second)?;
        assert_eq!(p.evidence.tokens, Some(34));
        assert!(p.evidence.complete_usage().is_none());
        assert!(p.evidence.observed_model_for_command(&command).is_none());
        assert!(!p.evidence.identity_matches_launch());
        let mut p = protocol(&command);
        let mut response = observation(1);
        response.observed_model_version = None;
        attempt(&mut p, 1, response)?;
        assert!(p.evidence.observed_model_for_command(&command).is_none());
        assert!(p.evidence.actual_model().is_none());
        Ok(())
    }

    #[test]
    fn gemini_explicit_response_zero_is_distinct_from_missing_usage() -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        let mut response = observation(1);
        response.usage = Some(WireUsage {
            prompt_token_count: Some(0),
            candidates_token_count: Some(0),
            total_token_count: Some(0),
            cached_content_token_count: Some(0),
            thoughts_token_count: Some(0),
            tool_use_prompt_token_count: Some(0),
        });
        response.usage_lower_bound = Some(0);
        attempt(&mut p, 1, response)?;
        assert_eq!(
            p.evidence.complete_usage(),
            Some(Usage {
                input_tokens: 0,
                output_tokens: 0,
                total_tokens: 0
            })
        );
        assert_eq!(p.evidence.tokens, Some(0));
        assert!(p.evidence.identity_matches_launch());
        Ok(())
    }

    #[test]
    fn gemini_startup_traffic_cannot_smuggle_ignored_generation_counters() -> Result<()> {
        let command = command();
        let mut p = protocol(&command);
        let mut admission = event("admission", 1);
        admission.request_class = "quota".into();
        send(&mut p, admission)?;
        let mut release = event("release", 1);
        release.released = false;
        release.request_class = "quota".into();
        send(&mut p, release)?;
        let mut response = observation(1);
        response.request_class = "quota".into();
        assert!(send(&mut p, response).is_err());
        assert!(p.stopped);
        assert!(p.evidence.complete_usage().is_none());
        Ok(())
    }
}
