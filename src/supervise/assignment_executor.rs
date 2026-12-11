use super::*;

impl AssignmentMetadata {
    pub(super) fn executor(
        &self,
        assignment_id: &str,
        worker_id: Option<&str>,
    ) -> ExecutorSelection {
        self.executors
            .get(&(assignment_id.to_string(), worker_id.map(str::to_string)))
            .cloned()
            .unwrap_or_default()
    }

    fn ssh_host(
        &self,
        selection: &ExecutorSelection,
        assignment_id: &str,
        worker_id: Option<&str>,
    ) -> Option<&remote_execution::SupervisedSshHost> {
        self.ssh_hosts
            .iter()
            .filter(|host| host.peer_assignment().is_some())
            .chain(
                self.ssh_hosts
                    .iter()
                    .filter(|host| host.peer_assignment().is_none()),
            )
            .find(|host| {
                host.selection() == selection && host.matches_assignment(assignment_id, worker_id)
            })
    }

    pub(super) fn placed_ssh_runtime(
        &self,
        assignment_id: &str,
        worker_id: Option<&str>,
    ) -> Option<&str> {
        let selection = self.executor(assignment_id, worker_id);
        selection.ssh_target()?;
        self.ssh_host(&selection, assignment_id, worker_id)
            .and_then(|host| host.peer_assignment())
            .map(|request| request.runtime.as_str())
    }
}

pub(super) fn parse_assignment_executor(
    raw: &Value,
    assignment_id: &str,
    worker_id: Option<&str>,
    metadata: &mut AssignmentMetadata,
) -> Result<()> {
    if let Some(placement) = raw.get("placement") {
        if raw.get("executor").is_some() {
            bail!("peer placement cannot also declare an executor");
        }
        let mut request: remote_execution::PeerAssignmentRequest =
            serde_json::from_value(placement.clone()).context("invalid explicit peer placement")?;
        // Use exact declared requirements; never infer admission from a remote
        // result or silently qualify a different runtime/role pair.
        if raw.get("runtime").and_then(Value::as_str) != Some(request.runtime.as_str())
            || raw
                .get("role_category")
                .cloned()
                .map(serde_json::from_value::<RoleCategory>)
                .transpose()?
                != Some(request.role_category)
        {
            bail!("peer placement requires matching explicit assignment runtime and role_category");
        }
        request.assignment_id = assignment_id.into();
        request.worker_id = worker_id.map(str::to_string);
        let hosts = remote_execution::current_hosts();
        let mut eligible = hosts.iter().filter(|host| {
            host.selection()
                .ssh_target()
                .is_some_and(|target| target.host_id.as_str() == request.peer_id)
        });
        let host = eligible
            .next()
            .context("explicit peer has no eligible trusted SSH host; no fallback")?;
        if eligible.next().is_some() {
            bail!("explicit peer target is ambiguous; no fallback");
        }
        let host = host.clone().bind_peer_assignment(request)?;
        metadata.executors.insert(
            (assignment_id.into(), worker_id.map(str::to_string)),
            host.selection().clone(),
        );
        metadata.ssh_hosts.push(host);
        return Ok(());
    }
    let Some(raw_executor) = raw.get("executor") else {
        return Ok(());
    };
    let selection: ExecutorSelection =
        serde_json::from_value(raw_executor.clone()).with_context(|| {
            format!(
                "assignment '{}' executor is invalid",
                worker_id.unwrap_or(assignment_id)
            )
        })?;
    if let Some(target) = selection.ssh_target() {
        crate::executor::SshConfig::validate_target_identity(
            target.host_id.as_str(),
            target.endpoint.as_str(),
            target.user.as_str(),
            target.port.get(),
        )
        .context("invalid supervised SSH target identity")?;
    }
    // Canonicalize explicit Local to omission so existing plan/checkpoint bindings
    // remain stable. A typed remote declaration is retained, never rewritten Local.
    if selection != ExecutorSelection::Local {
        for host in remote_execution::current_hosts() {
            if !metadata.ssh_hosts.iter().any(|existing| existing == &host) {
                metadata.ssh_hosts.push(host);
            }
        }
        metadata.executors.insert(
            (assignment_id.to_string(), worker_id.map(str::to_string)),
            selection,
        );
    }
    Ok(())
}

pub(super) fn serialize_assignment_executor(
    value: &mut Value,
    assignment_id: &str,
    worker_id: Option<&str>,
    metadata: &AssignmentMetadata,
) -> Result<()> {
    let selection = metadata.executor(assignment_id, worker_id);
    if let Some(request) = metadata
        .ssh_hosts
        .iter()
        .filter(|host| host.selection() == &selection)
        .filter_map(|host| host.peer_assignment())
        .find(|request| {
            request.assignment_id == assignment_id && request.worker_id.as_deref() == worker_id
        })
    {
        value
            .as_object_mut()
            .context("normalized assignment is not an object")?
            .insert("placement".into(), serde_json::to_value(request)?);
        return Ok(());
    }
    if selection != ExecutorSelection::Local {
        value
            .as_object_mut()
            .context("normalized assignment is not an object")?
            .insert("executor".into(), serde_json::to_value(selection)?);
    }
    Ok(())
}

pub(super) fn validate_assignment_executors_pre_dispatch(
    metadata: &AssignmentMetadata,
) -> Result<()> {
    for ((assignment_id, worker_id), selection) in &metadata.executors {
        if let Some(target) = selection.ssh_target() {
            if let Some(host) = metadata.ssh_host(selection, assignment_id, worker_id.as_deref()) {
                host.validate_trust()?;
                continue;
            }
            bail!(
                "assignment '{}' SSH target '{}' is unknown or untrusted for supervised execution: \
                 no authenticated target binding or production executor bridge is configured; \
                 refusing before launch without Local fallback",
                worker_id.as_deref().unwrap_or(assignment_id),
                target.host_id.as_str()
            );
        }
    }
    Ok(())
}

/// Use the same coordinator route for direct assignments and nested Workers.
/// The local runner is unreachable for every explicit SSH selection.
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_assignment_external(
    metadata: &AssignmentMetadata,
    repo: &Path,
    run_id: &RunId,
    assignment_id: &str,
    worker_id: Option<&str>,
    attempt: usize,
    assigned_paths: &[PathBuf],
    command: &ExternalAgentCommand,
    cancellation: &ProcessCancellation,
    review: Option<ExternalPreActionReviewRuntime<'_>>,
    local: &CancellableExternalRunner<'_>,
    before_ssh_launch: &dyn Fn(&remote_execution::SshDispatchIdentity) -> Result<()>,
) -> Result<ExternalAgentRun> {
    let selection = metadata.executor(assignment_id, worker_id);
    if selection == ExecutorSelection::Local {
        return Ok(local(command, cancellation, review));
    }
    let host = metadata
        .ssh_host(&selection, assignment_id, worker_id)
        .context("selected SSH target has no trusted supervised dispatch configuration")?;
    if review.is_some() {
        bail!("SSH dispatch cannot substitute for hosted pre-action review authority");
    }
    let identity = remote_execution::SshDispatchIdentity {
        run_id: run_id.as_str().into(),
        assignment_id: assignment_id.into(),
        worker_id: worker_id.map(str::to_string),
        attempt: std::num::NonZeroU32::new(u32::try_from(attempt)?)
            .context("SSH attempt must be nonzero")?,
    };
    host.dispatch_with_launch_admission(
        repo,
        identity.clone(),
        assigned_paths,
        command,
        cancellation,
        &|| before_ssh_launch(&identity),
    )
}
