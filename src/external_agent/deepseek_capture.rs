//! Parent-held DeepSeek launch input and native report handoff.
use super::*;
use crate::runtime_adapter::deepseek;

/// Descriptive public launch evidence; only the live parent holds the snapshot.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct LaunchPatch {
    path: PathBuf,
    sha256: String,
    model: String,
    effort: String,
    #[serde(skip)]
    snapshot: crate::process_runner::ReadOnlyInputSnapshot,
    #[serde(skip)]
    command: WorktreeConfinementSnapshot,
}

impl LaunchPatch {
    pub(super) fn snapshot(&self) -> crate::process_runner::ReadOnlyInputSnapshot {
        self.snapshot.clone()
    }

    fn matches(&self, spec: &ExternalAgentCommand) -> Result<()> {
        let model = deepseek::validate_model(spec.model.as_deref())?;
        let effort = deepseek::validate_effort(spec.reasoning_effort.as_deref())?;
        let expected = patch_document(spec, model, effort)?;
        if self.path != deepseek::launch_patch_path(&spec.prompt)
            || self.model != model
            || self.effort != effort
            || self.sha256 != sha256_hex(expected.as_bytes())
            || !self.command.matches_command(spec, true)
        {
            bail!("DeepSeek held launch patch differs from the requested attempt or controls");
        }
        Ok(())
    }
}

fn patch_document(spec: &ExternalAgentCommand, model: &str, effort: &str) -> Result<String> {
    if spec.invocation != ExternalAgentInvocation::DeepSeek {
        bail!("DeepSeek launch patch requires the DeepSeek invocation");
    }
    if spec.workspace_access == WorkspaceAccess::ReadWrite {
        spec.verified_writable_capabilities(RuntimeId::DeepSeek)?;
        deepseek::writable_qualification_patch_document(model, effort)
    } else {
        let config = spec
            .runtime_adapter
            .as_ref()
            .context("DeepSeek read-only launch requires its immutable adapter")?;
        if config.binary_path() != spec.program {
            bail!("DeepSeek read-only executable differs from its selected adapter");
        }
        deepseek::prove_read_only_launch(
            config,
            &LaunchContext {
                prompt: &spec.prompt,
                model: Some(model),
                effort: Some(effort),
                cwd: &spec.cwd,
                output: &spec.output_last_message,
            },
            None,
        )?;
        deepseek::privacy_patch_document(model, effort)
    }
}

pub(super) fn bind_launch(
    spec: &ExternalAgentCommand,
    report: &mut ExternalAgentRun,
) -> Result<()> {
    let model = deepseek::validate_model(spec.model.as_deref())?;
    let effort = deepseek::validate_effort(spec.reasoning_effort.as_deref())?;
    let document = patch_document(spec, model, effort)?;
    let writable = spec.workspace_access == WorkspaceAccess::ReadWrite;
    let path = if writable {
        deepseek::prepare_writable_qualification_patch(&spec.prompt, model, effort)?
    } else {
        deepseek::prepare_launch_patch(&spec.prompt, model, effort)?
    };
    let sha256 = sha256_hex(document.as_bytes());
    // Capture exact expected bytes, then let the process runner materialize and unlink a
    // private read-only backing before target release. Later path mutation cannot change it.
    let snapshot =
        crate::process_runner::ReadOnlyInputSnapshot::capture_launch_patch(&path, &sha256)?;
    report.stdout.run_metadata.deepseek_launch_patch = Some(LaunchPatch {
        path,
        sha256,
        model: model.into(),
        effort: effort.into(),
        snapshot,
        command: WorktreeConfinementSnapshot::from_command(spec, true),
    });
    Ok(())
}

/// Main-session observations from a live parent-held capture. These do not
/// establish invocation-wide accounting, settlement, or production qualification.
#[derive(Debug, Serialize)]
pub(crate) struct DeepSeekWritableQualificationEvidence {
    schema_version: u32,
    usage_scope: &'static str,
    pub(crate) model: String,
    pub(crate) effort: String,
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) total_tokens: u64,
    pub(crate) invocation_wide_usage_qualified: bool,
    journal_sha256: String,
    launch_patch_sha256: String,
}

pub(super) fn capture(spec: &ExternalAgentCommand, stdout: &[u8]) -> Result<Vec<u8>> {
    deepseek::validate_model(spec.model.as_deref())?;
    deepseek::validate_effort(spec.reasoning_effort.as_deref())?;
    let parsed = deepseek::parse_event_stream(stdout, spec.model.as_deref())?;
    if !parsed.completed {
        bail!("DeepSeek stream has no unique completed final answer");
    }
    Ok(parsed
        .final_text
        .context("DeepSeek completed final has no text")?
        .into_bytes())
}

impl ExternalAgentRun {
    /// Complete settlement requires invocation-wide coverage. Main-session
    /// observations may be archived, but cannot release a billed reservation.
    pub(crate) fn deepseek_writable_qualification_usage(
        &self,
        spec: &ExternalAgentCommand,
    ) -> Result<Usage> {
        let evidence = self.deepseek_writable_qualification_evidence(spec)?;
        if !evidence.invocation_wide_usage_qualified {
            bail!("DeepSeek writable settlement requires qualified invocation-wide usage; main-session counters are observations only");
        }
        Ok(Usage {
            input_tokens: usize::try_from(evidence.input_tokens)?,
            output_tokens: usize::try_from(evidence.output_tokens)?,
            total_tokens: usize::try_from(evidence.total_tokens)?,
        })
    }

    pub(crate) fn deepseek_writable_qualification_evidence(
        &self,
        spec: &ExternalAgentCommand,
    ) -> Result<DeepSeekWritableQualificationEvidence> {
        spec.verified_writable_capabilities(RuntimeId::DeepSeek)?;
        if self.cwd != spec.cwd
            || self.exit_code != Some(0)
            || self.timed_out
            || self.error.is_some()
            || !self.publishable
            || !self.stdout.target_launch_attempted
            || !self.scratch_quiescence_verified()
            || self.stdout.raw_capture_truncated()
        {
            bail!("DeepSeek writable qualification requires complete successful confined capture");
        }
        let patch = self
            .stdout
            .run_metadata
            .deepseek_launch_patch
            .as_ref()
            .context("DeepSeek held writable launch patch evidence is unavailable")?;
        patch.matches(spec)?;
        let parsed = deepseek::parse_event_stream(self.stdout_bytes(), spec.model.as_deref())?;
        if !parsed.completed
            || !parsed.usage_complete
            || parsed.model_contradicted
            || parsed.served_model.as_deref() != spec.model.as_deref()
            || parsed
                .cwd
                .as_deref()
                .context("DeepSeek session cwd is unavailable")?
                != spec.cwd
            || parsed.final_text.as_deref().map(str::as_bytes) != self.output_last_message()
        {
            bail!("DeepSeek writable qualification identity, cwd, terminal output or usage is incomplete");
        }
        let declared = &spec.worker_journal_artifacts[0];
        let captures = self.worker_journal_artifacts();
        let capture = captures
            .first()
            .context("DeepSeek held journal capture is unavailable")?;
        let binding = capture
            .command_binding
            .as_ref()
            .context("DeepSeek held journal command binding is unavailable")?;
        if captures.len() != 1
            || capture.worker_id != declared.worker_id
            || capture.path != declared.path
            || binding.journal != declared.path
            || binding.cwd != spec.cwd
            || binding.executable
                != normalized_absolute_path(&env::current_exe()?, "current MACO journal appender")?
            || binding.inode == 0
        {
            bail!("DeepSeek held journal differs from the selected Worker");
        }
        let WorkerJournalArtifactCaptureStatus::Loaded(bytes) = &capture.status else {
            bail!("DeepSeek held journal capture is invalid");
        };
        let entries = crate::supervise::parse_worker_execution_journal(bytes, &capture.path)?;
        let proof = spec
            .worktree_writable_confinement
            .as_ref()
            .context("DeepSeek managed-worktree proof is unavailable")?;
        let WorktreeWritableConfinementAuthority::Direct(admission) = &proof.authority else {
            bail!("DeepSeek journal requires direct managed-worktree authority");
        };
        if entries.is_empty()
            || entries.iter().any(|entry| {
                entry.cwd != spec.cwd
                    || entry.changed_paths.iter().any(|path| {
                        !admission
                            .claims
                            .paths
                            .iter()
                            .any(|claim| path.starts_with(claim))
                    })
            })
        {
            bail!("DeepSeek writable qualification requires nonempty execution journal evidence within its assigned workspace and held path claims");
        }
        Ok(DeepSeekWritableQualificationEvidence {
            schema_version: 1,
            usage_scope: "main_session_only",
            model: parsed
                .served_model
                .context("DeepSeek served model is missing")?,
            effort: patch.effort.clone(),
            input_tokens: parsed
                .input_tokens
                .context("DeepSeek input usage is missing")?,
            output_tokens: parsed
                .output_tokens
                .context("DeepSeek output usage is missing")?,
            total_tokens: parsed
                .total_tokens
                .context("DeepSeek total usage is missing")?,
            invocation_wide_usage_qualified: false,
            journal_sha256: sha256_hex(bytes),
            launch_patch_sha256: patch.sha256.clone(),
        })
    }

    pub(crate) fn deepseek_research_paths(
        &self,
        spec: &ExternalAgentCommand,
    ) -> Result<Vec<PathBuf>> {
        if spec.invocation != ExternalAgentInvocation::DeepSeek
            || spec.workspace_access != WorkspaceAccess::ReadOnly
            || self.cwd != spec.cwd
            || self.exit_code != Some(0)
            || self.timed_out
            || self.error.is_some()
            || !self.publishable
            || !self.stdout.target_launch_attempted
            || !self.scratch_quiescence_verified()
            || self.stdout.raw_capture_truncated()
        {
            bail!("DeepSeek researcher requires complete successful read-only capture");
        }
        self.stdout
            .run_metadata
            .deepseek_launch_patch
            .as_ref()
            .context("DeepSeek held launch patch evidence is unavailable")?
            .matches(spec)?;
        let parsed = deepseek::parse_event_stream(self.stdout_bytes(), spec.model.as_deref())?;
        let cwd = parsed
            .cwd
            .as_deref()
            .context("DeepSeek session cwd is unavailable")?;
        if !parsed.completed
            || parsed.model_contradicted
            || deepseek::normalized_source_path(cwd, &spec.cwd)?
                != deepseek::normalized_source_path(&spec.cwd, &spec.cwd)?
            || parsed.final_text.as_deref().map(str::as_bytes) != self.output_last_message()
        {
            bail!("DeepSeek completed report or workspace differs from its held stream");
        }
        parsed
            .successful_reads
            .iter()
            .map(|path| deepseek::normalized_source_path(path, &spec.cwd))
            .collect()
    }
}
