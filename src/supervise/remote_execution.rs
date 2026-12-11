//! Explicitly configured SSH dispatch with authenticated write-ahead recovery.
//!
//! This embedding API is also used by the Linux operator trust loader and lifecycle client.
//! Plan data cannot install a transport or grant local capture authority.
use super::*;
use crate::{
    artifacts::{
        repository_auth_writer, repository_authenticator_key_only,
        state_auth::{AuthenticationDomain, RepositoryAuthenticator},
    },
    external_agent::executor::{
        AssignmentId, BoundedMillis, CleanupReceipt, CleanupRequest, CollectedResult,
        CollectionAuthority as CollectionBinding, CollectionReceipt, Digest, DurableCollection,
        Effect, ExecutorError, IdempotencyKey, InputManifest, LaunchSpec, LogicalPath, Nonce,
        OutputPolicy, SshTransport, SupervisedAttemptId, SupervisedCheckpoint, SupervisedEvent,
        SupervisedSshAttempt, SupervisedSshExecutor, TerminationPolicy,
    },
    peer_placement::OperatorPeerAdmission,
    peer_quota::authority::QuotaAttempt,
    safe_state::SafeRoot,
    state_journal::{AuthenticatedStateJournal, JournalSpec, MigratedJournalRecord},
};
use std::{borrow::Cow, num::NonZeroU32, time::Instant};

/// A deterministic violation of the frozen candidate's content requirements.
/// Import failures without this marker require reconciliation.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct CandidateContentRejection(pub String);

fn error_is_candidate_content_rejection(error: &anyhow::Error) -> bool {
    error.is::<CandidateContentRejection>()
}

pub(super) fn candidate_assignment_scopes(scopes: &[PathBuf]) -> Result<Vec<LogicalPath>> {
    let mut logical = normalize_paths(scopes.to_vec())?
        .into_iter()
        .map(|path| {
            let path = path.to_str().context("SSH assignment scope is not UTF-8")?;
            #[cfg(windows)]
            let path = path.replace('\\', "/");
            Ok(LogicalPath::new(format!("workspace/{path}"))?)
        })
        .collect::<Result<Vec<_>>>()?;
    logical.sort();
    Ok(logical)
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_candidate_patch(patch: &[u8]) -> Result<git2::Diff<'static>> {
    git2::Diff::from_buffer(patch).map_err(|error| {
        if error.class() == git2::ErrorClass::Patch {
            anyhow::Error::new(error).context(CandidateContentRejection(
                "SSH candidate patch is malformed".into(),
            ))
        } else {
            error.into()
        }
    })
}

/// Stable coordinator identity. Reentry with this tuple resumes the same attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshDispatchIdentity {
    pub run_id: String,
    pub assignment_id: String,
    pub worker_id: Option<String>,
    pub attempt: NonZeroU32,
}

impl SshDispatchIdentity {
    fn journal_id(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(self)?,
        ))
    }

    fn quota_attempt(&self, nonce: &Nonce) -> Result<QuotaAttempt> {
        Ok(crate::artifacts::state_auth::sha256_bytes(
            &serde_json::to_vec(&(self, nonce))?,
        ))
    }
}

/// Bounded inputs from the coordinator's secure readers, using `workspace/` for
/// source paths. The same frozen inputs must remain available during recovery.
pub struct SupervisedSshInputs {
    pub manifest: InputManifest,
    pub launch: LaunchSpec,
    pub outputs: OutputPolicy,
}

/// Trusted coordinator integration, installed by code rather than deserialized.
/// Import must be idempotent for the collection key, including a crash after its
/// effect. Recapture must inspect the imported candidate and held local runtime
/// evidence; it must not deserialize remote bytes into an `ExternalAgentRun`.
/// Returning a run does not bypass the supervisor's normal accounting, native
/// evidence, containment, claim, validation, or acceptance checks.
pub trait SupervisedSshCoordinator: Send + Sync {
    fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs>;
    fn prepare_for_scopes(
        &self,
        command: &ExternalAgentCommand,
        _scopes: &[PathBuf],
    ) -> Result<SupervisedSshInputs> {
        self.prepare(command)
    }
    /// Classify command capabilities without staging inputs or inspecting the repository.
    fn command_uses_canonical_candidate_route(&self, _command: &ExternalAgentCommand) -> bool {
        true
    }
    /// Rebuild the previous canonical stage only for an authenticated resume.
    fn prepare_predecessor_recovery_for_scopes(
        &self,
        _command: &ExternalAgentCommand,
        _scopes: &[PathBuf],
    ) -> Result<Option<SupervisedSshInputs>> {
        Ok(None)
    }
    /// Reconstruct the staging request used by older coordinator versions.
    /// Only used to match the initial intent of an authenticated existing journal.
    fn prepare_legacy_head_recovery_for_scopes(
        &self,
        _command: &ExternalAgentCommand,
        _scopes: &[PathBuf],
    ) -> Result<Option<SupervisedSshInputs>> {
        Ok(None)
    }
    fn import_candidate(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<()>;
    /// Import against the exact immutable coordinator-held staging bytes.
    fn import_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        _manifest: &InputManifest,
    ) -> Result<()> {
        self.import_candidate(command, result)
    }
    /// Import using the candidate directory bound to the authenticated journal.
    /// Use `CandidateContentRejection` only for deterministic content violations.
    fn import_candidate_in_repo(
        &self,
        _candidate_dir: &Path,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.import_candidate_from_inputs(command, result, manifest)
    }
    /// Import below the pinned repository state directory.
    fn import_candidate_in_repo_pinned(
        &self,
        candidate_parent: &SafeRoot,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        let path = candidate_parent.direct_child(CANDIDATE_DIRECTORY)?;
        self.import_candidate_in_repo(&path, command, result, manifest)
    }
    /// Select a legacy publication directory after an interrupted import.
    /// A present legacy entry requires in-place revalidation. An unverified
    /// legacy location cannot establish that the candidate is absent.
    fn legacy_candidate_dir_for_recovery(
        &self,
        _command: &ExternalAgentCommand,
        _result: &CollectedResult,
    ) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    /// Select a pinned log-adjacent parent for an interrupted, unpublished
    /// legacy import when the canonical store cannot be opened.
    fn log_adjacent_candidate_parent_for_recovery(
        &self,
        _command: &ExternalAgentCommand,
        _canonical_candidate_dir: &Path,
    ) -> Result<Option<SafeRoot>> {
        Ok(None)
    }
    /// Recheck an existing candidate against the authenticated collection and
    /// frozen inputs without publishing, replacing, or recreating it. Recovery
    /// cannot use an import operation as proof that a prior publication survives.
    fn revalidate_candidate_from_inputs(
        &self,
        _command: &ExternalAgentCommand,
        _result: &CollectedResult,
        _manifest: &InputManifest,
    ) -> Result<()> {
        bail!("SSH coordinator does not support persisted candidate revalidation")
    }
    /// Revalidate the publication in the supplied directory without falling
    /// back to any other publication directory.
    fn revalidate_candidate_in_repo(
        &self,
        _candidate_dir: &Path,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.revalidate_candidate_from_inputs(command, result, manifest)
    }
    /// Revalidate below the pinned repository state directory.
    fn revalidate_candidate_in_repo_pinned(
        &self,
        candidate_parent: &SafeRoot,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        let path = candidate_parent.direct_child(CANDIDATE_DIRECTORY)?;
        self.revalidate_candidate_in_repo(&path, command, result, manifest)
    }
    fn recapture(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<ExternalAgentRun>;

    /// Candidate-only routes may release a terminal remote workspace after
    /// durable collection and completed import or an explicit import refusal.
    /// Native recapture may still refuse acceptance. This never authorizes
    /// cleanup of uncertain launches. Also opts into safe prelaunch discard.
    fn cleanup_after_candidate_import(&self) -> bool {
        false
    }
}

trait HostDispatch: Send + Sync {
    fn validate_trust(&self) -> Result<()>;
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        repo: &Path,
        identity: SshDispatchIdentity,
        scopes: &[PathBuf],
        command: &ExternalAgentCommand,
        cancellation: &ProcessCancellation,
        admit_new_launch: &dyn Fn() -> Result<()>,
        before_launch: &dyn Fn(QuotaAttempt) -> Result<()>,
        custody: &std::cell::Cell<LaunchCustody>,
    ) -> Result<ExternalAgentRun>;
}

#[derive(Clone)]
pub struct SupervisedSshHost {
    selection: ExecutorSelection,
    dispatch: Arc<dyn HostDispatch>,
    peer_admission: Option<OperatorPeerAdmission>,
    peer_assignment: Option<PeerAssignmentRequest>,
    peer_capacity_probe: Option<Arc<PeerCapacityProbe>>,
}

type PeerCapacityProbe =
    dyn Fn(&str, RoleCategory) -> Result<crate::peer_capacity::CapacityReport> + Send + Sync;

/// Plan selection contains no trust, capacity, key or endpoint claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PeerAssignmentRequest {
    pub peer_id: String,
    pub runtime: String,
    pub role_category: RoleCategory,
    #[serde(skip)]
    pub assignment_id: String,
    #[serde(skip)]
    pub worker_id: Option<String>,
}

impl fmt::Debug for SupervisedSshHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SupervisedSshHost")
            .field(
                "peer_id",
                &self
                    .selection
                    .ssh_target()
                    .map(|target| target.host_id.as_str()),
            )
            .finish_non_exhaustive()
    }
}

impl PartialEq for SupervisedSshHost {
    fn eq(&self, other: &Self) -> bool {
        self.selection == other.selection
            && Arc::ptr_eq(&self.dispatch, &other.dispatch)
            && self.peer_admission == other.peer_admission
            && self.peer_assignment == other.peer_assignment
            && match (&self.peer_capacity_probe, &other.peer_capacity_probe) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}
impl Eq for SupervisedSshHost {}

impl SupervisedSshHost {
    pub fn configure<T: SshTransport + 'static>(
        selection: ExecutorSelection,
        trust: Option<crate::executor::SshConfig>,
        factory: impl FnOnce(
            &crate::executor::SshConfig,
        ) -> crate::external_agent::executor::ExecutorResult<T>,
        coordinator: Arc<dyn SupervisedSshCoordinator>,
    ) -> Result<Self> {
        let executor = SupervisedSshExecutor::configure(&selection, trust, factory)?;
        Ok(Self {
            selection: selection.clone(),
            peer_admission: None,
            peer_assignment: None,
            peer_capacity_probe: None,
            dispatch: Arc::new(ConfiguredHost {
                selection,
                executor,
                coordinator,
            }),
        })
    }

    pub fn selection(&self) -> &ExecutorSelection {
        &self.selection
    }

    pub fn validate_trust(&self) -> Result<()> {
        self.dispatch.validate_trust()
    }

    /// Only embedding/operator code installs admission; plan parsing cannot.
    pub fn with_peer_admission(mut self, admission: OperatorPeerAdmission) -> Self {
        self.peer_admission = Some(admission);
        self
    }

    /// Install an authenticated, read-only, on-demand probe from operator code.
    /// Each invocation must query this exact host rather than return cached data.
    /// Remote evidence supplements, and never replaces, coordinator admission.
    pub fn with_peer_capacity_probe(
        mut self,
        probe: impl Fn(&str, RoleCategory) -> Result<crate::peer_capacity::CapacityReport>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.peer_capacity_probe = Some(Arc::new(probe));
        self
    }

    fn admit_new_peer_launch(&self, request: &PeerAssignmentRequest) -> Result<()> {
        self.validate_peer_request(request, true)?;
        let probe = self
            .peer_capacity_probe
            .as_ref()
            .context("peer has no fresh capacity probe; no fallback")?;
        let runtime: crate::runtime_adapter::RuntimeId =
            serde_json::from_value(serde_json::Value::String(request.runtime.clone()))
                .context("unsupported peer capacity runtime; no fallback")?;
        let report = probe(&request.runtime, request.role_category)
            .context("fresh peer capacity probe unavailable; no fallback")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let max_age = OperatorPeerAdmission::MAX_ADVERTISEMENT_AGE;
        let report = report.checked_at(now, max_age);
        if report.source != crate::peer_capacity::CapacitySource::PairedSsh
            || !report.supports_pair(runtime, request.role_category, now, max_age)
        {
            bail!("fresh peer capacity refused runtime/role or zero/stale evidence; no fallback");
        }
        // The query itself must not extend frozen coordinator qualifications.
        self.validate_peer_request(request, true)
    }

    fn validate_peer_request(
        &self,
        request: &PeerAssignmentRequest,
        require_current_qualification: bool,
    ) -> Result<()> {
        let target = self
            .selection
            .ssh_target()
            .context("peer placement requires SSH")?;
        if target.host_id.as_str() != request.peer_id {
            bail!("peer placement target mismatch; no fallback");
        }
        if request.runtime != "codex" {
            bail!("unsupported peer placement runtime; no fallback");
        }
        let admission = self
            .peer_admission
            .as_ref()
            .context("peer has no coordinator admission; no fallback")?;
        let selection = if require_current_qualification {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            if self.peer_capacity_probe.is_some() {
                admission.select_qualified_pair(
                    &request.peer_id,
                    &request.runtime,
                    request.role_category,
                    now,
                )
            } else {
                admission.select(
                    &request.peer_id,
                    &request.runtime,
                    request.role_category,
                    now,
                )
            }
        } else {
            admission.select_configured_pair(
                &request.peer_id,
                &request.runtime,
                request.role_category,
            )
        };
        selection.map_err(|reason| anyhow!("peer placement refused: {reason:?}; no fallback"))?;
        Ok(())
    }

    pub(super) fn bind_peer_assignment(mut self, request: PeerAssignmentRequest) -> Result<Self> {
        // Without a live capacity probe the operator's static snapshot is the
        // only admission evidence, so binding must enforce its freshness
        // (`admission.select` at the current time). With a live probe, a
        // reloaded plan must still reach dispatch to reconcile submitted work
        // even after the startup snapshot or qualification window for new work
        // has closed, so only the configured pair is checked here.
        let require_fresh_snapshot = self.peer_capacity_probe.is_none();
        self.validate_peer_request(&request, require_fresh_snapshot)?;
        self.peer_assignment = Some(request);
        Ok(self)
    }

    pub(super) fn peer_assignment(&self) -> Option<&PeerAssignmentRequest> {
        self.peer_assignment.as_ref()
    }

    pub(super) fn matches_assignment(&self, assignment: &str, worker: Option<&str>) -> bool {
        self.peer_assignment.as_ref().is_none_or(|request| {
            request.assignment_id == assignment && request.worker_id.as_deref() == worker
        })
    }

    /// May also be called to reconcile the identical interrupted assignment.
    /// It holds the authenticated attempt lock through capture and cleanup.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch(
        &self,
        repo: &Path,
        identity: SshDispatchIdentity,
        scopes: &[PathBuf],
        command: &ExternalAgentCommand,
        cancellation: &ProcessCancellation,
    ) -> Result<ExternalAgentRun> {
        self.dispatch_with_launch_admission(repo, identity, scopes, command, cancellation, &|_| {
            Ok(())
        })
    }

    pub(super) fn dispatch_with_launch_admission(
        &self,
        repo: &Path,
        identity: SshDispatchIdentity,
        scopes: &[PathBuf],
        command: &ExternalAgentCommand,
        cancellation: &ProcessCancellation,
        before_launch: &dyn Fn(QuotaAttempt) -> Result<()>,
    ) -> Result<ExternalAgentRun> {
        let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self.peer_assignment.as_ref().is_some_and(|request| {
                !self.matches_assignment(&identity.assignment_id, identity.worker_id.as_deref())
                    || request.runtime != "codex"
                    || !is_native_codex_command(command)
            }) {
                custody.set(LaunchCustody::Submitted);
                if let Ok(journal_id) = identity.journal_id() {
                    if let Ok(inspected) = inspect_journal_launch_custody(repo, &journal_id) {
                        custody.set(inspected);
                    }
                }
                bail!("peer placement runtime or assignment binding mismatch; no fallback");
            }
            // Staged launch refusal cancels the attempt to discard its staging.
            let attempt_cancellation = command
                .live_cost_cancellation_scope(cancellation)
                .unwrap_or_else(|| cancellation.child_scope());
            self.dispatch.dispatch(
                repo,
                identity,
                scopes,
                command,
                &attempt_cancellation,
                &|| {
                    self.peer_assignment
                        .as_ref()
                        .map_or(Ok(()), |request| self.admit_new_peer_launch(request))
                },
                before_launch,
                &custody,
            )
        }))
        .unwrap_or_else(|_| Err(anyhow!("SSH coordinator panicked")));
        result.map_err(|error| match custody.get() {
            LaunchCustody::NotStarted => error,
            launched => error.context(launched),
        })
    }
}

pub(super) fn is_native_codex_command(command: &ExternalAgentCommand) -> bool {
    command.invocation == crate::external_agent::ExternalAgentInvocation::CodexSupervisor
        && command.runtime_adapter.as_ref().is_none_or(|adapter| {
            let mut native =
                crate::runtime_adapter::RuntimeAdapterConfig::defaults(RuntimeId::Codex);
            native.binary = adapter.binary.as_ref().map(|_| command.program.clone());
            adapter == &native
        })
}

#[cfg(test)]
#[path = "peer_capacity_admission_tests.rs"]
mod peer_capacity_admission_tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LaunchCustody {
    NotStarted,
    Submitted,
    Cleaned,
}

impl LaunchCustody {
    fn from_checkpoint(may_have_launched: bool) -> Self {
        if may_have_launched {
            Self::Submitted
        } else {
            Self::NotStarted
        }
    }
}

impl fmt::Display for LaunchCustody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotStarted => "SSH launch did not start",
            Self::Submitted => "SSH launch may have started; checkpoint reconciliation required",
            Self::Cleaned => "SSH launch finished and remote cleanup was confirmed",
        })
    }
}

impl std::error::Error for LaunchCustody {}

pub(super) fn launch_may_have_started(error: &anyhow::Error) -> bool {
    error.is::<LaunchCustody>()
}

pub(super) fn terminal_cleanup_confirmed(error: &anyhow::Error) -> bool {
    error.downcast_ref::<LaunchCustody>() == Some(&LaunchCustody::Cleaned)
}

pub(super) const CANDIDATE_DIRECTORY: &str = "ssh-candidates";

fn candidate_storage_parent(authenticator: &RepositoryAuthenticator) -> Result<SafeRoot> {
    authenticator.verify()?;
    let mars = authenticator
        .common_root()
        .open_or_create_direct_child_directory_pinned("maco")?;
    authenticator.verify()?;
    Ok(mars)
}

/// Strictly verify the canonical candidate store without recovery fallbacks.
fn verify_canonical_candidate_store(authenticator: &RepositoryAuthenticator) -> Result<()> {
    let candidate_parent = candidate_storage_parent(authenticator)?;
    candidate_parent.verify()?;
    if let Some(candidates) = candidate_directory_if_present(&candidate_parent)? {
        candidates.verify()?;
    }
    Ok(())
}

pub(super) fn candidate_directory_if_present(parent: &SafeRoot) -> Result<Option<SafeRoot>> {
    parent
        .open_direct_child_directory_if_present_pinned(CANDIDATE_DIRECTORY)
        .map_err(|error| {
            #[cfg(unix)]
            if error.downcast_ref::<std::io::Error>().is_some_and(|cause| {
                matches!(cause.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
            }) {
                return error.context(format!(
                    "SSH candidate store is not a real directory: {}",
                    parent.path().join(CANDIDATE_DIRECTORY).display()
                ));
            }
            error
        })
}

fn canonical_candidate_requires_revalidation(parent: &SafeRoot, key: &str) -> bool {
    match candidate_directory_if_present(parent) {
        Ok(None) => false,
        Ok(Some(root)) => root.direct_child_exists(key).unwrap_or(true),
        Err(_) => true,
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) const CLEANED_CANDIDATE_KEY: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[cfg(all(test, target_os = "linux"))]
pub(super) fn assert_retained_candidate(repo: &Path) -> Result<()> {
    let repository = crate::git_repository::open(repo)?;
    let candidate = repository
        .commondir()
        .join("maco/ssh-candidates")
        .join(CLEANED_CANDIDATE_KEY);
    assert_eq!(
        fs::read(candidate.join("workspace/README.md"))?,
        b"SSH review candidate\n"
    );
    let receipt: Value = serde_json::from_slice(&fs::read(candidate.join("candidate.json"))?)?;
    assert_eq!(receipt, json!({"collection_key": CLEANED_CANDIDATE_KEY}));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn finalize_candidate_test_run(
    repo: &Path,
    run_id: &RunId,
    writer: ArtifactRunWriter,
) -> Result<()> {
    let binding = writer.resume_binding()?;
    drop(writer);
    let mut resumed = ArtifactRunWriter::reopen_unfinalized(repo, &binding)?;
    let family = RunArtifactFamily::Supervise;
    let report = family.final_report_relative_path();
    resumed.write_json(
        &report,
        &json!({"status": "failed"}),
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    resumed.finalize(report, false)?;
    ArtifactRunReader::open(repo, family, run_id)?;
    assert_retained_candidate(repo)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn cleaned_failure_host(
    selection: ExecutorSelection,
    fail_scratch_cleanup: bool,
) -> SupervisedSshHost {
    struct CleanedFailure {
        fail_scratch_cleanup: bool,
    }

    impl HostDispatch for CleanedFailure {
        fn validate_trust(&self) -> Result<()> {
            Ok(())
        }

        fn dispatch(
            &self,
            repo: &Path,
            _: SshDispatchIdentity,
            _: &[PathBuf],
            command: &ExternalAgentCommand,
            _: &ProcessCancellation,
            _: &dyn Fn() -> Result<()>,
            _: &dyn Fn(QuotaAttempt) -> Result<()>,
            custody: &std::cell::Cell<LaunchCustody>,
        ) -> Result<ExternalAgentRun> {
            use crate::safe_state::AtomicStateWriter;

            let authenticator = repository_auth_writer(repo)?.into_authenticator()?;
            let mars = candidate_storage_parent(&authenticator)?;
            let candidates =
                mars.open_or_create_direct_child_directory_pinned(CANDIDATE_DIRECTORY)?;
            let candidate = candidates.reserve_direct_child_directory(CLEANED_CANDIDATE_KEY)?;
            let workspace = SafeRoot::open_or_create(candidate.path().join("workspace"))?;
            AtomicStateWriter::write(
                workspace.path().join("README.md"),
                b"SSH review candidate\n",
            )?;
            AtomicStateWriter::write_json(
                candidate.path().join("candidate.json"),
                &json!({"collection_key": CLEANED_CANDIDATE_KEY}),
            )?;
            if self.fail_scratch_cleanup {
                let incoming = &command
                    .worker_journal_artifacts
                    .first()
                    .context("SSH Worker fixture has no incoming journal root")?
                    .incoming_root;
                // Preserve the original directory while making its reserved name
                // point to a different inode. Cleanup must refuse the replacement.
                std::fs::rename(incoming, incoming.with_extension("original"))?;
                std::fs::create_dir(incoming)?;
            }
            custody.set(LaunchCustody::Cleaned);
            bail!("remote candidate bytes cannot create native runtime evidence")
        }
    }

    SupervisedSshHost {
        selection,
        dispatch: Arc::new(CleanedFailure {
            fail_scratch_cleanup,
        }),
        peer_admission: None,
        peer_assignment: None,
        peer_capacity_probe: None,
    }
}

thread_local! {
    static HOSTS: RefCell<Vec<SupervisedSshHost>> = const { RefCell::new(Vec::new()) };
}

/// Scoped embedding configuration; plans capture it before scheduler dispatch.
pub struct SupervisedSshBindGuard {
    previous: Vec<SupervisedSshHost>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for SupervisedSshBindGuard {
    fn drop(&mut self) {
        HOSTS.with(|hosts| *hosts.borrow_mut() = std::mem::take(&mut self.previous));
    }
}

pub fn bind_supervised_ssh_hosts(hosts: Vec<SupervisedSshHost>) -> Result<SupervisedSshBindGuard> {
    let mut seen = BTreeSet::new();
    for host in &hosts {
        host.validate_trust()?;
        let target = host
            .selection
            .ssh_target()
            .context("SSH host needs an SSH selection")?;
        if !seen.insert(target.host_id.clone()) {
            bail!("duplicate trusted SSH host ID");
        }
    }
    Ok(SupervisedSshBindGuard {
        previous: HOSTS.with(|slot| slot.replace(hosts)),
        _thread: std::marker::PhantomData,
    })
}

pub(super) fn current_hosts() -> Vec<SupervisedSshHost> {
    HOSTS.with(|hosts| hosts.borrow().clone())
}

struct ConfiguredHost<T> {
    selection: ExecutorSelection,
    executor: SupervisedSshExecutor<T>,
    coordinator: Arc<dyn SupervisedSshCoordinator>,
}

const COLLECTION_CHUNK_BYTES: usize = 64 * 1024;

enum RemoteJournalSpec {}
impl JournalSpec for RemoteJournalSpec {
    const FORMAT_VERSION: u32 = 1;
    const NAMESPACE: &'static str = "supervised_ssh";
    const ROOT_NAME: &'static str = "supervised-ssh-v1";
    const ROOT_LOCK_NAME: &'static str = ".supervised-ssh.lock";
    const INSTANCE_LOCK_NAME: &'static str = ".resume.lock";
    const HEAD_FILE_NAME: &'static str = ".head.json";
    const RECORD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0supervised-ssh-record\0v1\0");
    const HEAD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0supervised-ssh-head\0v1\0");
    const MAX_RECORDS: usize = 4096;
    const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_PHASE_BYTES: usize = 64;
    const MAX_SUBJECT_BYTES: usize = 256;
    const MAX_INSTANCE_ID_BYTES: usize = 128;
}
type RemoteJournal = AuthenticatedStateJournal<RemoteJournalSpec>;

/// Source-authenticated SSH recovery histories, pinned by the migration intent.
#[derive(Default, Serialize)]
pub(crate) struct SshMigrationHistory {
    instances: BTreeMap<String, Vec<MigratedJournalRecord>>,
}

pub(crate) fn migration_export(
    authenticator: &crate::artifacts::state_auth::RepositoryAuthenticator,
) -> Result<SshMigrationHistory> {
    let root = SafeRoot::open_existing(
        authenticator
            .state_root()
            .direct_child(RemoteJournalSpec::ROOT_NAME)?,
    )?;
    let mut history = SshMigrationHistory::default();
    for name in root.direct_child_names_bounded(4096)? {
        let name = name
            .into_string()
            .map_err(|_| anyhow!("invalid SSH history name"))?;
        if name == RemoteJournalSpec::ROOT_LOCK_NAME {
            continue;
        }
        root.bind_existing_direct_child_directory(&name)?;
        let records = RemoteJournal::migration_export(
            crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_source(
                authenticator.common_dir(),
                authenticator.state_root().path(),
            )?,
            &name,
        )?;
        validate_migration_history(&name, &records)?;
        history.instances.insert(name, records);
    }
    authenticator.verify_epoch()?;
    Ok(history)
}

pub(crate) fn migration_import(
    context: &Arc<crate::repository_state::RepositoryStateContext>,
    history: &SshMigrationHistory,
) -> Result<()> {
    for (instance, records) in &history.instances {
        validate_migration_history(instance, records)?;
        RemoteJournal::migration_import(
            crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_context(
                Arc::clone(context),
            )?,
            instance,
            records,
        )?;
    }
    context.revalidate()
}

fn validate_migration_history(instance: &str, records: &[MigratedJournalRecord]) -> Result<()> {
    replay_ssh_history(
        instance,
        records.iter().map(|record| {
            (
                record.phase.as_str(),
                record.subject.as_deref(),
                &record.payload,
            )
        }),
    )?;
    Ok(())
}

#[derive(Default)]
struct SshJournalReplay {
    checkpoint: Option<SupervisedCheckpoint>,
    confirmed_stage: Option<SupervisedCheckpoint>,
    collection: Option<DurableCollection>,
    terminal_rejection: Option<CollectionReceipt>,
    pending_collection: Option<(Vec<u8>, usize)>,
    collection_binding: Option<CollectionBinding>,
    collection_digest: Option<String>,
    cleanup_receipt_key: Option<IdempotencyKey>,
    cleanup_key_verified: bool,
    imported: bool,
    rejected: bool,
    recaptured: bool,
    cleanup_ready: bool,
    before_cleanup: bool,
    cleaned: bool,
    cancelled: bool,
    last_receipt: String,
    prelaunch_refusal: Option<anyhow::Error>,
    stage_discarded: bool,
    discard_required: bool,
}

impl SshJournalReplay {
    fn launch_custody(&self, intent: &Intent) -> LaunchCustody {
        if self.cleaned {
            return if self.cleanup_key_verified {
                LaunchCustody::Cleaned
            } else {
                LaunchCustody::Submitted
            };
        }
        let checkpoint = self.checkpoint.as_ref().unwrap_or(&intent.checkpoint);
        LaunchCustody::from_checkpoint(checkpoint.may_have_launched())
    }

    fn predecessor_stage_for_discard(&self) -> Option<&SupervisedCheckpoint> {
        let checkpoint = self.checkpoint.as_ref().or(self.confirmed_stage.as_ref())?;
        if checkpoint.has_confirmed_unlaunched_stage() {
            return Some(checkpoint);
        }
        if self.cancelled && self.discard_required && checkpoint.is_cancelled_before_launch() {
            return self.confirmed_stage.as_ref();
        }
        None
    }
}

fn replay_ssh_history<'a>(
    instance: &str,
    mut records: impl Iterator<Item = (&'a str, Option<&'a str>, &'a Value)>,
) -> Result<(Intent, SshJournalReplay)> {
    let (phase, subject, payload) = records
        .next()
        .context("SSH history has no initial intent")?;
    if phase != "intent" || subject.is_some() {
        bail!("SSH history has an invalid initial intent");
    }
    let intent = Intent::deserialize(payload).context("invalid SSH intent")?;
    if instance != intent.identity.journal_id()? {
        bail!("SSH history identity differs from its authenticated instance");
    }
    if let Some(attempt) = intent.quota_attempt {
        if attempt
            != intent
                .identity
                .quota_attempt(&intent.checkpoint.binding.nonce)?
        {
            bail!("SSH history quota claim differs from its authenticated attempt");
        }
    }
    intent.termination.policy()?;
    if intent.checkpoint.binding.run_id.as_str() != intent.identity.run_id
        || intent.checkpoint.binding.assignment_id.as_str()
            != intent
                .identity
                .worker_id
                .as_deref()
                .unwrap_or(&intent.identity.assignment_id)
        || intent.checkpoint.binding.attempt != intent.identity.attempt
    {
        bail!("SSH intent checkpoint differs from its signed dispatch identity");
    }
    crate::external_agent::executor::Digest::new(intent.command_digest.clone())?;
    let target = intent
        .selection
        .ssh_target()
        .context("SSH history has no SSH target")?;
    let mut collecting = false;
    let mut collection_started_seen = false;
    let mut chunks = Vec::new();
    let mut chunk_count = 0_usize;
    let mut collection_workspace = None;
    let mut collection_cleanup_key_stage_verified = false;
    let mut committed_checkpoint = None;
    let mut replay = SshJournalReplay {
        confirmed_stage: intent
            .checkpoint
            .has_confirmed_unlaunched_stage()
            .then(|| intent.checkpoint.clone()),
        ..SshJournalReplay::default()
    };
    let mut lineage = intent.checkpoint.clone();
    let mut observed_checkpoint_cleanup_key = intent.checkpoint.cleanup_key().cloned();
    for (phase, subject, payload) in records {
        if subject.is_some() {
            bail!("SSH history has an unexpected subject");
        }
        if replay.terminal_rejection.is_some()
            && (replay.cleaned
                || !matches!(
                    phase,
                    "before_cleanup" | "cleanup_uncertain" | "cleanup_receipt"
                ))
        {
            bail!("SSH terminal collection rejection permits only exact cleanup reconciliation");
        }
        let mut progress_is_prelaunch_cancellation = false;
        let checkpoint = match phase {
            "before_effect" | "receipt" | "not_started" => {
                let progress = Progress::deserialize(payload)?;
                let confirms_stage_discard = progress
                    .receipt
                    .starts_with("cancelled stage cleanup confirmed: ");
                if confirms_stage_discard
                    && (!progress.cancelled
                        || phase != "receipt"
                        || progress.checkpoint.may_have_launched())
                {
                    bail!("SSH stage discard confirmation lacks cancellation evidence");
                }
                progress_is_prelaunch_cancellation = progress.cancelled
                    && (matches!(
                        progress.receipt.as_str(),
                        "CancelledBeforeLaunch" | "cancelled stage cleanup intent"
                    ) || progress.receipt.starts_with("prelaunch refusal: ")
                        || confirms_stage_discard);
                if committed_checkpoint
                    .as_ref()
                    .is_some_and(|committed| committed != &progress.checkpoint)
                {
                    bail!("SSH progress changes the committed collection checkpoint");
                }
                // Cancellation and lost replies can be recorded during a partial
                // write without dropping the authenticated collection prefix.
                if collecting && replay.checkpoint.as_ref() != Some(&progress.checkpoint) {
                    bail!("SSH progress changes the checkpoint during an active collection");
                }
                replay.cancelled |= progress.cancelled;
                if let Some(reason) = progress.receipt.strip_prefix("prelaunch refusal: ") {
                    replay.prelaunch_refusal = Some(anyhow!(reason.to_owned()));
                }
                replay.stage_discarded |= confirms_stage_discard;
                replay.discard_required |= progress.receipt == "cancelled stage cleanup intent"
                    || (phase == "not_started" && progress.cancelled);
                replay.last_receipt = progress.receipt;
                Some(progress.checkpoint)
            }
            "collection_started" => {
                if replay.cleaned {
                    bail!("SSH collection started after terminal cleanup");
                }
                if replay.collection.is_some() {
                    bail!("SSH collection started after a committed collection");
                }
                if !payload.as_object().is_some_and(serde_json::Map::is_empty) {
                    bail!("SSH collection start is malformed");
                }
                if !replay
                    .checkpoint
                    .as_ref()
                    .is_some_and(SupervisedCheckpoint::may_start_collection)
                {
                    bail!("SSH collection starts before a terminal or collected checkpoint");
                }
                chunks.clear();
                chunk_count = 0;
                collecting = true;
                collection_started_seen = true;
                None
            }
            "collection_chunk" => {
                if !collecting {
                    bail!("SSH collection chunk outside an active collection");
                }
                let chunk = collection_chunk_bytes(payload)?;
                if chunks.len().saturating_add(chunk.len())
                    > RemoteJournalSpec::MAX_TOTAL_BYTES as usize
                {
                    bail!("SSH collection exceeds its journal byte bound");
                }
                chunks.extend_from_slice(&chunk);
                chunk_count += 1;
                None
            }
            "collection_committed" => {
                if !collecting {
                    bail!("SSH collection commit outside an active collection");
                }
                collecting = false;
                let commit = CollectionCommit::deserialize(payload)?;
                let chunks = std::mem::take(&mut chunks);
                if commit.chunks != chunk_count
                    || commit.digest != crate::artifacts::state_auth::sha256_hex(&chunks)
                {
                    bail!("SSH collection differs from its authenticated commit");
                }
                let collection: DurableCollection =
                    serde_json::from_slice(&chunks).context("invalid SSH committed collection")?;
                collection_workspace = Some(
                    commit
                        .checkpoint
                        .collected_workspace()
                        .context("SSH committed collection lacks a collected workspace")?
                        .clone(),
                );
                let stored_key = commit.checkpoint.collected_cleanup_key();
                if let Some(binding) = commit.collection_binding {
                    let Some(stored) = stored_key else {
                        bail!("SSH committed collection with binding lacks a cleanup key");
                    };
                    let stage_verified = if let Some(staged_digest) = &commit.staged_manifest_digest
                    {
                        let derived_key = commit.checkpoint.validate_committed_collection(
                            &target.host_id,
                            staged_digest,
                            &binding,
                            &collection,
                        )?;
                        if *stored != derived_key {
                            bail!("SSH committed collection cleanup key differs from execution");
                        }
                        true
                    } else {
                        // Older commits require trusted replay of the frozen stage.
                        collection.validate_legacy(Some(&binding))?;
                        false
                    };
                    collection_cleanup_key_stage_verified = stage_verified;
                    replay.collection_binding = Some(binding);
                } else if stored_key.is_some() {
                    bail!(
                        "SSH committed collection has a cleanup key without a collection binding"
                    );
                } else if commit.staged_manifest_digest.is_some() {
                    bail!("SSH committed collection has a staged manifest digest without a collection binding");
                } else {
                    collection.validate_legacy(None)?;
                }
                replay.collection = Some(collection);
                replay.collection_digest = Some(commit.digest);
                committed_checkpoint = Some(commit.checkpoint.clone());
                Some(commit.checkpoint)
            }
            "terminal_collection_rejected" => {
                if collection_started_seen || replay.collection_digest.is_some() {
                    bail!("SSH terminal rejection conflicts with candidate collection");
                }
                let receipt = CollectionReceipt::deserialize(payload)?;
                let checkpoint = replay.checkpoint.as_ref().unwrap_or(&intent.checkpoint);
                let key =
                    checkpoint.validate_terminal_collection_rejection(&target.host_id, &receipt)?;
                observed_checkpoint_cleanup_key = Some(key);
                collection_workspace = Some(receipt.identity().workspace_id().clone());
                collection_cleanup_key_stage_verified = true;
                replay.collection_digest = Some(receipt.manifest_digest().as_str().to_owned());
                replay.terminal_rejection = Some(receipt);
                replay.rejected = true;
                replay.cleanup_ready = true;
                None
            }
            "before_import"
            | "candidate_imported"
            | "candidate_rejected"
            | "candidate_recaptured"
            | "candidate_held"
            | "before_cleanup"
            | "cleanup_uncertain"
            | "cleanup_receipt" => {
                if collecting {
                    bail!("SSH history barrier interrupts an active collection");
                }
                let digest = match phase {
                    "cleanup_receipt" => {
                        let receipt = JournalCleanupReceipt::deserialize(payload)?;
                        if Some(&receipt.workspace) != collection_workspace.as_ref() {
                            bail!("SSH cleanup receipt changes its committed workspace");
                        }
                        if replay
                            .cleanup_receipt_key
                            .as_ref()
                            .is_some_and(|recorded| recorded != &receipt.key)
                        {
                            bail!("SSH cleanup receipt changes its recorded cleanup key");
                        }
                        if observed_checkpoint_cleanup_key
                            .as_ref()
                            .is_some_and(|observed| observed != &receipt.key)
                        {
                            bail!("SSH cleanup receipt differs from checkpoint cleanup key");
                        }
                        replay.cleanup_key_verified = collection_cleanup_key_stage_verified;
                        replay.cleanup_receipt_key = Some(receipt.key);
                        receipt.collection_digest
                    }
                    "cleanup_uncertain" => {
                        CleanupUncertain::deserialize(payload)?.collection_digest
                    }
                    _ => CollectionBarrier::deserialize(payload)?.collection_digest,
                };
                if Some(&digest) != replay.collection_digest.as_ref() {
                    bail!("SSH history barrier has no authenticated collection");
                }
                match phase {
                    "before_import" => {}
                    "candidate_imported" => {
                        if replay.rejected && replay.collection_binding.is_some() {
                            bail!("SSH candidate import follows a bound rejection");
                        }
                        replay.imported = true;
                        replay.rejected = false;
                    }
                    "candidate_rejected" => {
                        if replay.imported {
                            bail!("SSH candidate rejection follows a successful import");
                        }
                        replay.rejected = true;
                    }
                    _ if !replay.imported && !replay.rejected => {
                        bail!("SSH history recapture precedes import");
                    }
                    "candidate_recaptured" => {
                        if !replay.imported {
                            bail!("native recapture cannot follow a rejected import");
                        }
                        replay.recaptured = true;
                        replay.cleanup_ready = true;
                    }
                    "candidate_held" => replay.cleanup_ready = true,
                    _ if !replay.cleanup_ready => bail!("SSH history cleanup precedes recapture"),
                    "before_cleanup" => replay.before_cleanup = true,
                    _ if !replay.before_cleanup => {
                        bail!("SSH cleanup outcome precedes its before_cleanup barrier");
                    }
                    "cleanup_receipt" => replay.cleaned = true,
                    _ => {}
                }
                None
            }
            phase => bail!("unknown SSH journal phase: {phase}"),
        };
        if let Some(checkpoint) = checkpoint {
            if !checkpoint.migration_matches_reference(&intent.checkpoint) {
                bail!("SSH history checkpoint changes its signed attempt reference");
            }
            let previous = replay.checkpoint.as_ref().unwrap_or(&intent.checkpoint);
            // Local refusals and proven prelaunch cancellations can undo write-ahead state.
            if checkpoint.regresses_launch_progress_from(previous)
                && !(!collection_started_seen
                    && replay.collection_digest.is_none()
                    && ((phase == "not_started"
                        && checkpoint.allows_not_started_rollback_from(previous))
                        || (matches!(phase, "receipt" | "before_effect" | "not_started")
                            && progress_is_prelaunch_cancellation
                            && checkpoint.allows_prelaunch_cancellation_from(previous))))
            {
                bail!("SSH history regresses launch checkpoint progress");
            }
            if !checkpoint.preserves_execution_lineage_from(&lineage) {
                bail!("SSH history checkpoint changes its execution lineage");
            }
            // Checkpoints without identities cannot erase prior observations.
            if checkpoint.execution_lineage_depth() > lineage.execution_lineage_depth() {
                lineage = checkpoint.clone();
            }
            if checkpoint.has_confirmed_unlaunched_stage() {
                replay.confirmed_stage = Some(checkpoint.clone());
            } else if replay.cancelled
                && checkpoint.is_cancelled_before_launch()
                && replay.confirmed_stage.is_some()
            {
                // The validated cancellation can be durable before its receipt or cleanup intent.
                replay.discard_required = true;
            }
            if let Some(key) = checkpoint.cleanup_key() {
                observed_checkpoint_cleanup_key = Some(key.clone());
            }
            replay.checkpoint = Some(checkpoint);
        }
    }
    replay.pending_collection = collecting.then_some((chunks, chunk_count));
    Ok((intent, replay))
}

fn collection_chunk_bytes(payload: &Value) -> Result<Cow<'_, [u8]>> {
    if let Some(text) = payload.as_str() {
        if text.is_empty() || text.len() > COLLECTION_CHUNK_BYTES {
            bail!("SSH collection text chunk exceeds its bounds");
        }
        Ok(Cow::Borrowed(text.as_bytes()))
    } else {
        // Journals written before compact text chunks encoded each byte twice.
        Ok(Cow::Owned(Vec::<u8>::deserialize(payload)?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionBarrier {
    collection_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupUncertain {
    collection_digest: String,
    #[serde(rename = "receipt")]
    _receipt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalCleanupReceipt {
    collection_digest: String,
    key: IdempotencyKey,
    workspace: crate::external_agent::executor::WorkspaceId,
    #[serde(rename = "receipt")]
    _receipt: String,
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn seed_migration_test_history(repo: &Path) -> Result<PathBuf> {
    let identity = SshDispatchIdentity {
        run_id: "ssh-migration".into(),
        assignment_id: "assignment".into(),
        worker_id: None,
        attempt: NonZeroU32::new(1).context("nonzero attempt")?,
    };
    let instance = crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&identity)?);
    let checkpoint: SupervisedCheckpoint = serde_json::from_value(json!({
        "binding": {"run_id": "ssh-migration", "assignment_id": "assignment", "attempt": 1, "nonce": "migration-nonce"},
        "stage_key": "0".repeat(64), "state": "Prepared",
    }))?;
    let selection = ExecutorSelection::ssh(serde_json::from_value(json!({
        "host_id": "migration-host", "endpoint": "migration.invalid", "user": "runner", "port": 22,
        "helper": "/opt/helper", "root": "/srv/workspaces",
    }))?);
    let mut journal = RemoteJournal::open_or_initialize(
        repository_auth_writer(repo)?.into_authenticator()?,
        &instance,
    )?;
    append_remote(
        &mut journal,
        "intent",
        None,
        &Intent {
            identity,
            selection,
            command_digest: "1".repeat(64),
            scopes: vec![PathBuf::from("src")],
            checkpoint: checkpoint.clone(),
            quota_attempt: None,
            termination: DurableTermination {
                term_grace_ms: 100,
                kill_wait_ms: 100,
            },
        },
    )?;
    let mut checkpoint = serde_json::to_value(checkpoint)?;
    let process = json!({
        "session": {"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)},
        "pid": 123, "pgid": 123, "start": "process-start",
    });
    checkpoint["state"] = json!({"Terminal": process});
    append_remote(
        &mut journal,
        "before_effect",
        None,
        &Progress {
            checkpoint: SupervisedCheckpoint::deserialize(&checkpoint)?,
            receipt: "intent".into(),
            cancelled: false,
        },
    )?;
    checkpoint["state"] = json!({"Collected": process});
    let collection = serde_json::to_vec(&json!({
        "patch": [], "changed_paths": [], "outputs": [],
        "manifest_digest": Digest::for_bytes(b"legacy migration collection"),
    }))?;
    let digest = crate::artifacts::state_auth::sha256_hex(&collection);
    append_remote(&mut journal, "collection_started", None, &json!({}))?;
    append_remote(&mut journal, "collection_chunk", None, &collection)?;
    append_remote(
        &mut journal,
        "collection_committed",
        None,
        &CollectionCommit {
            digest: digest.clone(),
            chunks: 1,
            checkpoint: serde_json::from_value(checkpoint)?,
            collection_binding: None,
            staged_manifest_digest: None,
        },
    )?;
    let barrier = json!({"collection_digest": digest});
    for phase in [
        "before_import",
        "candidate_imported",
        "candidate_recaptured",
        "before_cleanup",
    ] {
        append_remote(&mut journal, phase, None, &barrier)?;
    }
    append_remote(
        &mut journal,
        "cleanup_receipt",
        None,
        &json!({"collection_digest": digest, "key": "4".repeat(64), "workspace": "workspace", "receipt": "removed"}),
    )?;
    Ok(journal
        .root()
        .direct_child(&instance)?
        .join("00000000000000000001.json"))
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn verify_migration_test_history(repo: &Path) -> Result<()> {
    let auth = crate::artifacts::repository_authenticator_key_only(repo)?;
    let root = SafeRoot::open_existing(
        auth.state_root()
            .direct_child(RemoteJournalSpec::ROOT_NAME)?,
    )?;
    let mut count = 0;
    for name in root.direct_child_names_bounded(4096)? {
        if name == RemoteJournalSpec::ROOT_LOCK_NAME {
            continue;
        }
        let name = name
            .into_string()
            .map_err(|_| anyhow!("invalid SSH test instance"))?;
        let journal = RemoteJournal::open_instance_read_only(
            crate::artifacts::repository_authenticator_key_only(repo)?,
            &name,
        )?;
        assert_eq!(journal.records().len(), 10);
        let (intent, replay) = replay_journal(&journal)?;
        assert!(replay.cleaned);
        assert!(replay.collection_binding.is_none());
        assert_eq!(
            replay.cleanup_receipt_key,
            Some(IdempotencyKey::new("4".repeat(64))?)
        );
        assert_eq!(replay.launch_custody(&intent), LaunchCustody::Submitted);
        count += 1;
    }
    assert_eq!(count, 1);
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    identity: SshDispatchIdentity,
    selection: ExecutorSelection,
    command_digest: String,
    scopes: Vec<PathBuf>,
    checkpoint: SupervisedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quota_attempt: Option<QuotaAttempt>,
    termination: DurableTermination,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableTermination {
    term_grace_ms: u64,
    kill_wait_ms: u64,
}

impl DurableTermination {
    fn policy(&self) -> Result<TerminationPolicy> {
        Ok(TerminationPolicy::new(
            BoundedMillis::new(self.term_grace_ms)?,
            BoundedMillis::new(self.kill_wait_ms)?,
        ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    checkpoint: SupervisedCheckpoint,
    receipt: String,
    cancelled: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionCommit {
    digest: String,
    chunks: usize,
    checkpoint: SupervisedCheckpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collection_binding: Option<CollectionBinding>,
    // The input manifest authenticates staging. The collection bytes retain
    // a separate digest over the execution identity and output receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_manifest_digest: Option<Digest>,
}

fn journal_launch_custody(journal: &RemoteJournal) -> Result<LaunchCustody> {
    let (intent, replay) = replay_journal(journal)?;
    Ok(replay.launch_custody(&intent))
}

fn replay_journal(journal: &RemoteJournal) -> Result<(Intent, SshJournalReplay)> {
    replay_ssh_history(
        journal.instance_id(),
        journal.records().iter().map(|record| {
            (
                record.phase.as_str(),
                record.subject.as_deref(),
                &record.payload,
            )
        }),
    )
}

/// Prove the canonical candidate store absent without creating `.git/maco` or
/// enforcing private modes. Symlinks and non-NotFound errors fail closed.
fn canonical_candidate_store_absent(authenticator: &RepositoryAuthenticator) -> Result<bool> {
    authenticator.verify()?;
    let common = authenticator.common_root();
    if !common.direct_child_exists("maco")? {
        authenticator.verify()?;
        return Ok(true);
    }
    let mars = SafeRoot::open_existing(common.path().join("maco"))?;
    let absent = !mars.direct_child_exists(CANDIDATE_DIRECTORY)?;
    mars.verify()?;
    authenticator.verify()?;
    Ok(absent)
}

fn inspect_journal_launch_custody(repo: &Path, journal_id: &str) -> Result<LaunchCustody> {
    let auth = repository_authenticator_key_only(repo)?;
    if RemoteJournal::instance_is_absent(&auth, journal_id)? {
        return Ok(LaunchCustody::NotStarted);
    }

    let journal = RemoteJournal::inspect_published_instance(auth, journal_id)?;
    journal_launch_custody(&journal)
}

fn pre_trust_launch_custody(repo: &Path, journal_id: &str) -> LaunchCustody {
    // Preserve the authenticated journal's custody (including NotStarted);
    // any inspection or replay failure stays fail-closed as Submitted.
    inspect_journal_launch_custody(repo, journal_id).unwrap_or(LaunchCustody::Submitted)
}

impl<T: SshTransport> HostDispatch for ConfiguredHost<T> {
    fn validate_trust(&self) -> Result<()> {
        self.executor.validate_trust()?;
        self.executor.validate_transport_trust()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &self,
        repo: &Path,
        identity: SshDispatchIdentity,
        scopes: &[PathBuf],
        command: &ExternalAgentCommand,
        cancellation: &ProcessCancellation,
        admit_new_launch: &dyn Fn() -> Result<()>,
        before_launch: &dyn Fn(QuotaAttempt) -> Result<()>,
        custody: &std::cell::Cell<LaunchCustody>,
    ) -> Result<ExternalAgentRun> {
        custody.set(LaunchCustody::Submitted);
        let journal_id = identity.journal_id()?;
        #[cfg(test)]
        let now: fn() -> Instant = tests::assignment_deadline_now;
        #[cfg(not(test))]
        let now = Instant::now;
        let Some(deadline) = now().checked_add(command.timeout) else {
            // Refusal precedes trust validation; report the authenticated custody.
            if let Ok(inspected) = inspect_journal_launch_custody(repo, &journal_id) {
                custody.set(inspected);
            }
            return Err(anyhow!(
                "SSH assignment deadline exceeds the monotonic clock range"
            ));
        };
        let deadline_expired = || now() >= deadline;
        if let Err(refusal) = self.validate_trust() {
            // Custody stays Submitted across the trust check; a concurrent peer
            // may submit meanwhile. Inspect only after refusal, fail-closed.
            custody.set(pre_trust_launch_custody(repo, &journal_id));
            return Err(refusal);
        }
        let authenticator = repository_auth_writer(repo)?.into_authenticator()?;
        let mut journal = RemoteJournal::open_or_initialize(authenticator, &journal_id)?;
        let (existing, replay) = if journal.records().is_empty() {
            // The writable open has locked and verified the unpublished instance.
            custody.set(LaunchCustody::NotStarted);
            (None, SshJournalReplay::default())
        } else {
            custody.set(LaunchCustody::Submitted);
            let (intent, replay) = replay_journal(&journal)?;
            if !replay.cleaned {
                custody.set(replay.launch_custody(&intent));
            }
            (Some(intent), replay)
        };
        let expected_scopes = candidate_assignment_scopes(scopes)?;
        let command_digest =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&json!({
                "program": command.program, "cwd": command.cwd, "prompt": command.prompt,
                "output": command.output_last_message, "log": command.json_log,
                "schema": command.output_schema, "model": command.model,
                "provider": command.model_provider, "effort": command.reasoning_effort,
                "invocation": format!("{:?}", command.invocation),
                "access": format!("{:?}", command.workspace_access),
                "timeout_ms": command.timeout.as_millis(),
            }))?);
        let binding = if let Some(intent) = &existing {
            if intent.identity != identity
                || intent.selection != self.selection
                || intent.command_digest != command_digest
                || intent.scopes != scopes
            {
                bail!("SSH resume identity, command, trust selection, or scopes changed");
            }
            intent.checkpoint.binding.clone()
        } else {
            SupervisedAttemptId {
                run_id: crate::external_agent::executor::RunId::new(identity.run_id.clone())?,
                assignment_id: AssignmentId::new(
                    identity
                        .worker_id
                        .as_ref()
                        .unwrap_or(&identity.assignment_id)
                        .clone(),
                )?,
                attempt: identity.attempt,
                nonce: Nonce::new(random_identifier()?)?,
            }
        };
        let termination = existing
            .as_ref()
            .map(|intent| intent.termination.clone())
            .unwrap_or_else(|| {
                let grace = self.executor.cancellation_grace_millis();
                DurableTermination {
                    term_grace_ms: grace,
                    kill_wait_ms: grace,
                }
            });
        let quota_attempt = match &existing {
            Some(intent) => match intent.quota_attempt {
                Some(digest) => digest,
                None => crate::artifacts::state_auth::sha256_bytes(&serde_json::to_vec(&identity)?),
            },
            None => identity.quota_attempt(&binding.nonce)?,
        };
        let prepare_attempt = |inputs: SupervisedSshInputs| -> Result<_> {
            if inputs.outputs.assignment_scopes() != expected_scopes {
                bail!("SSH output policy differs from the coordinator's assignment scopes");
            }
            let frozen_manifest = inputs.manifest.clone();
            let attempt = self.executor.prepare(
                binding.clone(),
                inputs.manifest,
                inputs.launch,
                inputs.outputs,
                cancellation.clone(),
                termination.policy()?,
            )?;
            Ok((attempt, frozen_manifest))
        };
        let mut used_legacy_recovery = false;
        let mut prepared = self
            .coordinator
            .prepare_for_scopes(command, scopes)
            .and_then(prepare_attempt);
        if let Some(intent) = &existing {
            let noncanonical = !self
                .coordinator
                .command_uses_canonical_candidate_route(command);
            let matches_current = prepared
                .as_ref()
                .is_ok_and(|(attempt, _)| attempt.matches_checkpoint_request(&intent.checkpoint));
            if !matches_current {
                if let Some(stage) = replay
                    .predecessor_stage_for_discard()
                    .filter(|_| !noncanonical)
                {
                    if !replay.stage_discarded {
                        let mut progress = Progress {
                            checkpoint: replay.checkpoint.clone().unwrap_or_else(|| stage.clone()),
                            receipt: "cancelled stage cleanup intent".into(),
                            cancelled: true,
                        };
                        append_remote(&mut journal, "before_effect", None, &progress)?;
                        let receipt = self.executor.discard_confirmed_stage(stage)?;
                        progress.receipt =
                            format!("cancelled stage cleanup confirmed: {receipt:?}");
                        append_remote(&mut journal, "receipt", None, &progress)?;
                    }
                    bail!("SSH predecessor stage discarded before launch");
                }
                let recovery = if noncanonical {
                    self.coordinator
                        .prepare_legacy_head_recovery_for_scopes(command, scopes)?
                } else if replay.launch_custody(intent) == LaunchCustody::NotStarted {
                    // A prepared or uncertain predecessor has no confirmed stage to discard.
                    None
                } else {
                    self.coordinator
                        .prepare_predecessor_recovery_for_scopes(command, scopes)?
                };
                if let Some(inputs) = recovery {
                    let recovered = prepare_attempt(inputs)?;
                    if recovered.0.matches_checkpoint_request(&intent.checkpoint) {
                        prepared = Ok(recovered);
                        used_legacy_recovery = noncanonical;
                    }
                }
            }
        }
        let (mut attempt, frozen_manifest) = prepared?;
        if let Some(intent) = &existing {
            // Validate the prepared request even when the last checkpoint is later.
            attempt.restore_checkpoint(&intent.checkpoint, None, used_legacy_recovery)?;
        } else {
            // Local command refusals must precede live peer capacity probes.
            // Existing attempts restore custody before any admission check.
            verify_canonical_candidate_store(journal.authenticator())?;
            if !cancellation.is_cancelled() {
                admit_new_launch()?;
                if deadline_expired() {
                    cancellation.cancel();
                }
            }
            attempt.observe_prelaunch_cancellation();
            attempt.preflight()?;
            if deadline_expired() {
                cancellation.cancel();
                attempt.observe_prelaunch_cancellation();
            }
            append_remote(
                &mut journal,
                "intent",
                None,
                &Intent {
                    identity,
                    selection: self.selection.clone(),
                    command_digest,
                    scopes: scopes.to_vec(),
                    checkpoint: attempt.checkpoint(),
                    quota_attempt: Some(quota_attempt),
                    termination,
                },
            )?;
        }
        // An unbound collection or a used legacy recovery proves a replayed legacy
        // attempt; an explicit current collection binding never recovers legacy
        // (log-adjacent) candidates.
        let legacy_candidate_recovery = replay.collection_binding.is_none()
            && (used_legacy_recovery || replay.collection.is_some());
        let SshJournalReplay {
            checkpoint,
            confirmed_stage: _,
            collection,
            terminal_rejection,
            pending_collection,
            collection_binding,
            mut collection_digest,
            cleanup_receipt_key,
            cleanup_key_verified: _,
            imported,
            rejected,
            recaptured,
            cleanup_ready,
            before_cleanup: _,
            cleaned,
            cancelled,
            mut last_receipt,
            mut prelaunch_refusal,
            stage_discarded,
            discard_required,
        } = replay;
        if cancelled {
            cancellation.cancel();
        }
        let mut checkpoint = checkpoint.unwrap_or_else(|| attempt.checkpoint());
        attempt.restore_checkpoint(
            &checkpoint,
            collection
                .as_ref()
                .map(|bytes| (bytes, collection_binding.as_ref())),
            used_legacy_recovery,
        )?;
        let finish_terminal_rejection =
            |journal: &mut RemoteJournal,
             receipt: &CollectionReceipt,
             attempt: &SupervisedSshAttempt<'_, T>| {
                if cleaned {
                    custody.set(LaunchCustody::Cleaned);
                } else if self.coordinator.cleanup_after_candidate_import() {
                    let barrier = json!({"collection_digest": receipt.manifest_digest()});
                    cleanup_terminal_workspace(journal, &barrier, || {
                        attempt.cleanup_rejected_collection(receipt)
                    })?;
                    custody.set(LaunchCustody::Cleaned);
                }
                bail!("SSH terminal collection rejected a change outside assignment scope");
            };
        if let Some(receipt) = &terminal_rejection {
            return finish_terminal_rejection(&mut journal, receipt, &attempt);
        }
        if cleaned {
            let identity = attempt
                .collected_identity()
                .context("SSH cleanup receipt lacks a restored collected execution")?;
            if cleanup_receipt_key != Some(CleanupRequest::key_for(identity)) {
                bail!("SSH cleanup receipt key differs from the restored execution");
            }
            custody.set(LaunchCustody::Cleaned);
        }
        let mut last_cancelled = cancellation.is_cancelled();
        if used_legacy_recovery && !checkpoint.may_have_launched() {
            cancellation.cancel();
            prelaunch_refusal.get_or_insert_with(|| {
                anyhow!("SSH legacy staging intent may only recover an already-submitted launch")
            });
        }
        let observe_deadline = |unlaunched: bool, refusal: &mut Option<anyhow::Error>| {
            if deadline_expired() {
                cancellation.cancel();
                if unlaunched && refusal.is_none() {
                    *refusal = Some(anyhow!("SSH assignment deadline expired before launch"));
                }
            }
        };
        let result = loop {
            observe_deadline(!checkpoint.may_have_launched(), &mut prelaunch_refusal);
            if !checkpoint.may_have_launched() && !cancellation.is_cancelled() {
                if let Err(refusal) = admit_new_launch() {
                    cancellation.cancel();
                    prelaunch_refusal = Some(refusal);
                }
                observe_deadline(true, &mut prelaunch_refusal);
            }
            if !checkpoint.may_have_launched()
                && !used_legacy_recovery
                && !cancellation.is_cancelled()
            {
                // Recovery fallbacks never authorize a fresh launch: the strict
                // canonical store must verify before dispatch.
                if let Err(refusal) = verify_canonical_candidate_store(journal.authenticator()) {
                    cancellation.cancel();
                    prelaunch_refusal = Some(refusal);
                }
            }
            if let Err(error) = attempt.preflight() {
                if checkpoint.may_have_launched() {
                    return Err(error.into());
                }
                cancellation.cancel();
                prelaunch_refusal = Some(error.into());
            }
            observe_deadline(!checkpoint.may_have_launched(), &mut prelaunch_refusal);
            if !checkpoint.may_have_launched()
                && !used_legacy_recovery
                && !cancellation.is_cancelled()
            {
                // Blocking preflight can outlive the earlier store verification.
                if let Err(refusal) = verify_canonical_candidate_store(journal.authenticator()) {
                    cancellation.cancel();
                    prelaunch_refusal = Some(refusal);
                }
            }
            attempt.observe_prelaunch_cancellation();
            let unlaunched = !checkpoint.may_have_launched();
            let before = if collection.is_some() {
                // Legacy commits may omit a cleanup key that restoration derives.
                // Any later progress must preserve the journaled checkpoint exactly.
                checkpoint.clone()
            } else {
                attempt.write_ahead_checkpoint()
            };
            if before != checkpoint || cancellation.is_cancelled() != last_cancelled {
                let publication = append_remote(
                    &mut journal,
                    "before_effect",
                    None,
                    &Progress {
                        checkpoint: before.clone(),
                        receipt: prelaunch_refusal.as_ref().map_or_else(
                            || "intent".into(),
                            |refusal| format!("prelaunch refusal: {refusal:#}"),
                        ),
                        cancelled: cancellation.is_cancelled(),
                    },
                );
                if let Err(error) = publication {
                    return Err(match prelaunch_refusal.take() {
                        Some(refusal) => refusal.context(format!(
                            "prelaunch cancellation publication failed; preserve identical attempt: {error:#}"
                        )),
                        None => error,
                    });
                }
                checkpoint = before;
                last_cancelled = cancellation.is_cancelled();
            }
            if !cleaned {
                custody.set(LaunchCustody::from_checkpoint(
                    checkpoint.may_have_launched(),
                ));
            }
            let mut final_admission_refused = false;
            let event = match attempt.advance_with_deadline(
                || {
                    // The write-ahead checkpoint can be Submitted while the
                    // in-memory attempt is still waiting to launch.
                    if unlaunched && !used_legacy_recovery && !cancellation.is_cancelled() {
                        if let Err(refusal) =
                            verify_canonical_candidate_store(journal.authenticator())
                        {
                            cancellation.cancel();
                            prelaunch_refusal = Some(refusal);
                        }
                    }
                    deadline_expired()
                },
                || {
                    before_launch(quota_attempt).inspect_err(|_| {
                        final_admission_refused = true;
                    })
                },
            ) {
                Err(ExecutorError::TerminalCollectionRejected(receipt)) => {
                    if collection.is_some() || pending_collection.is_some() {
                        bail!(
                            "SSH terminal rejection conflicts with a retained candidate collection"
                        );
                    }
                    let target = self.selection.ssh_target().context("SSH target missing")?;
                    checkpoint.validate_terminal_collection_rejection(&target.host_id, &receipt)?;
                    append_remote(
                        &mut journal,
                        "terminal_collection_rejected",
                        None,
                        &*receipt,
                    )?;
                    return finish_terminal_rejection(&mut journal, &receipt, &attempt);
                }
                Err(error @ ExecutorError::NotStarted(_)) => {
                    // A trusted local refusal can undo the write-ahead state.
                    let retry = attempt.checkpoint();
                    let may_have_launched = retry.may_have_launched();
                    let cancelled_at_record = cancellation.is_cancelled();
                    let mut progress = Progress {
                        checkpoint: retry,
                        receipt: if let Some(refusal) = &prelaunch_refusal {
                            format!("prelaunch refusal: {refusal:#}")
                        } else if final_admission_refused {
                            format!("prelaunch refusal: {error}")
                        } else {
                            error.to_string()
                        },
                        cancelled: cancelled_at_record,
                    };
                    append_remote(&mut journal, "not_started", None, &progress)?;
                    custody.set(LaunchCustody::from_checkpoint(may_have_launched));
                    if !cancelled_at_record && cancellation.is_cancelled() {
                        // Keep the discard obligation even if its intent cannot be published.
                        progress.cancelled = true;
                        append_remote(&mut journal, "not_started", None, &progress)?;
                    }
                    if !may_have_launched
                        && progress.cancelled
                        && !stage_discarded
                        && attempt.execution_query().is_some()
                    {
                        attempt.observe_prelaunch_cancellation();
                        if let Err(cleanup_error) = discard_cancelled_stage(&attempt, &mut journal)
                        {
                            return Err(anyhow::Error::new(error).context(format!(
                                "cancelled stage cleanup requires identical-attempt reconciliation: {cleanup_error:#}"
                            )));
                        }
                    }
                    return Err(error.into());
                }
                outcome => outcome?,
            };
            if matches!(event, SupervisedEvent::CancelledBeforeLaunch) {
                custody.set(LaunchCustody::NotStarted);
                // After write-ahead submission, a pre-record failure leaves
                // durable custody Submitted. If only head publication fails,
                // recovery authenticates the cancellation tail and advances
                // durable custody to NotStarted.
                // The internal preflight can cross the deadline after submission.
                observe_deadline(true, &mut prelaunch_refusal);
            }
            if let SupervisedEvent::Collected(Effect::Confirmed(result)) = event {
                if collection.is_none() {
                    // Large collections use bounded journal records; only the final
                    // authenticated commit makes any of these bytes importable.
                    let bytes = serde_json::to_vec(&DurableCollection::capture(&result))?;
                    let (remaining, mut chunks) = if let Some((prefix, count)) = &pending_collection
                    {
                        // Recovery can continue only the exact bytes already held by
                        // the coordinator, even if the peer changes its reply.
                        let remaining = bytes.strip_prefix(prefix.as_slice()).context(
                            "SSH collection reply differs from the authenticated partial collection",
                        )?;
                        (remaining, *count)
                    } else {
                        append_remote(&mut journal, "collection_started", None, &json!({}))?;
                        (bytes.as_slice(), 0)
                    };
                    for chunk in remaining.chunks(COLLECTION_CHUNK_BYTES) {
                        // The durable collection contains ASCII paths, media types,
                        // digests and numeric byte arrays. Store that JSON as text.
                        let chunk = std::str::from_utf8(chunk)?;
                        append_remote(&mut journal, "collection_chunk", None, &chunk)?;
                        chunks += 1;
                    }
                    let digest = crate::artifacts::state_auth::sha256_hex(&bytes);
                    append_remote(
                        &mut journal,
                        "collection_committed",
                        None,
                        &CollectionCommit {
                            digest: digest.clone(),
                            chunks,
                            checkpoint: if used_legacy_recovery {
                                attempt.checkpoint().without_collected_cleanup_key()
                            } else {
                                attempt.checkpoint()
                            },
                            collection_binding: (!used_legacy_recovery)
                                .then(|| result.identity().collection_authority().clone()),
                            staged_manifest_digest: (!used_legacy_recovery)
                                .then(|| result.identity().staged_digest().clone()),
                        },
                    )?;
                    collection_digest = Some(digest);
                }
                break result;
            }
            let after = attempt.checkpoint();
            let receipt = if matches!(event, SupervisedEvent::CancelledBeforeLaunch) {
                prelaunch_refusal.as_ref().map_or_else(
                    || format!("{event:?}"),
                    |refusal| format!("prelaunch refusal: {refusal:#}"),
                )
            } else {
                format!("{event:?}")
            };
            if after != checkpoint || receipt != last_receipt {
                append_remote(
                    &mut journal,
                    "receipt",
                    None,
                    &Progress {
                        checkpoint: after.clone(),
                        receipt: receipt.clone(),
                        cancelled: cancellation.is_cancelled(),
                    },
                )?;
                checkpoint = after;
                last_receipt = receipt;
            }
            match event {
                SupervisedEvent::CancelledBeforeLaunch => {
                    if !stage_discarded
                        && (discard_required
                            || prelaunch_refusal.is_some()
                            || self.coordinator.cleanup_after_candidate_import())
                    {
                        if let Err(error) = discard_cancelled_stage(&attempt, &mut journal) {
                            return Err(prelaunch_refusal.unwrap_or_else(|| {
                                anyhow!("SSH assignment cancelled before launch")
                            }).context(format!(
                                "cancelled stage cleanup requires identical-attempt reconciliation: {error:#}"
                            )));
                        }
                    }
                    return Err(prelaunch_refusal
                        .unwrap_or_else(|| anyhow!("SSH assignment cancelled before launch")));
                }
                SupervisedEvent::Staged(Effect::Uncertain(_))
                | SupervisedEvent::Launched(Effect::Uncertain(_))
                | SupervisedEvent::Collected(Effect::Uncertain(_))
                | SupervisedEvent::Terminated(Effect::Uncertain(_))
                | SupervisedEvent::Reconciled(
                    crate::external_agent::executor::ExecutionStatus::NotFound,
                ) => {
                    bail!(
                        "SSH effect is uncertain; resume the identical checkpoint without relaunch"
                    );
                }
                _ => {}
            }
        };
        let barrier = json!({"collection_digest": collection_digest.context("SSH collection has no persistence receipt")?});
        if frozen_manifest.digest() != result.identity().staged_digest() {
            bail!("SSH collection differs from its frozen staging manifest");
        }
        // Check the retained path list against the coordinator's assignment.
        // The candidate importer independently derives the same list from the reconstructed tree.
        if result
            .identity()
            .collection_authority()
            .policy()
            .assignment_scopes()
            != expected_scopes
            || result
                .changed_paths()
                .iter()
                .any(|path| !expected_scopes.iter().any(|scope| path.is_within(scope)))
        {
            bail!("SSH collection does not match the coordinator's assignment scopes");
        }
        // Legacy journals recorded storage errors as rejections. An uncleaned
        // legacy attempt must revalidate or import before it can authorize cleanup.
        let rejection_proven = rejected && (cleaned || collection_binding.is_some());
        if rejection_proven {
            // A durable rejection may precede any candidate publication. Its
            // authority is the authenticated collection, rejection barrier and
            // exact restored stage, not a successful candidate's receipt/tree.
            // Never reimport, promote the rejection or forge native recapture.
            frozen_manifest.revalidate()?;
            if self.coordinator.cleanup_after_candidate_import() {
                if !cleanup_ready {
                    append_remote(&mut journal, "candidate_held", None, &barrier)?;
                }
                if !cleaned {
                    cleanup_terminal_workspace(&mut journal, &barrier, || {
                        attempt.cleanup_collected()
                    })?;
                }
                custody.set(LaunchCustody::Cleaned);
            }
            bail!("SSH candidate import was previously rejected; native acceptance refused");
        }
        let collection_key = result.binding().collection_key().as_str();
        let mut revalidated_candidate = false;
        let legacy_dir = if legacy_candidate_recovery {
            self.coordinator
                .legacy_candidate_dir_for_recovery(command, &result)?
        } else {
            None
        };
        // A legacy candidate with no canonical store is revalidated in place;
        // the owner-owned (possibly 0755) `.git/maco` is neither created nor
        // required to be private on that path.
        let legacy_only = match legacy_dir.as_deref() {
            Some(path) => {
                let canonical_root = journal
                    .authenticator()
                    .common_root()
                    .path()
                    .join("maco")
                    .join(CANDIDATE_DIRECTORY);
                // The exemption applies only outside the canonical store.
                !path.starts_with(&canonical_root)
                    && canonical_candidate_store_absent(journal.authenticator())?
            }
            None => false,
        };
        let candidate_parent = if legacy_only {
            let path = legacy_dir.as_deref().context("legacy candidate vanished")?;
            self.coordinator
                .revalidate_candidate_in_repo(path, command, &result, &frozen_manifest)
                .context("SSH persisted candidate revalidation refused; preserve collection and cleanup state")?;
            revalidated_candidate = true;
            None
        } else {
            let candidate_parent = match candidate_storage_parent(journal.authenticator()) {
                Ok(candidate_parent) => candidate_parent,
                Err(strict_error)
                    if legacy_candidate_recovery
                        && legacy_dir.is_none()
                        && !imported
                        && canonical_candidate_store_absent(journal.authenticator())? =>
                {
                    let canonical_candidate_dir = journal
                        .authenticator()
                        .common_root()
                        .path()
                        .join("maco")
                        .join(CANDIDATE_DIRECTORY);
                    match self
                        .coordinator
                        .log_adjacent_candidate_parent_for_recovery(
                            command,
                            &canonical_candidate_dir,
                        )? {
                        Some(candidate_parent) => candidate_parent,
                        None => return Err(strict_error),
                    }
                }
                Err(error) => return Err(error),
            };
            candidate_parent.verify()?;
            if existing.is_some() {
                let canonical_present =
                    canonical_candidate_requires_revalidation(&candidate_parent, collection_key);
                // A durable import requires a retained candidate. If discovery found
                // neither location, strictly revalidate the canonical location.
                let canonical_dir = candidate_parent.direct_child(CANDIDATE_DIRECTORY)?;
                let same_location = legacy_dir.as_deref() == Some(canonical_dir.as_path());
                let revalidate = || -> Result<bool> {
                    let canonical_required =
                        canonical_present || same_location || (imported && legacy_dir.is_none());
                    if canonical_required {
                        self.coordinator.revalidate_candidate_in_repo_pinned(
                            &candidate_parent,
                            command,
                            &result,
                            &frozen_manifest,
                        )?;
                    }
                    if let Some(path) = legacy_dir.as_deref().filter(|_| !same_location) {
                        self.coordinator.revalidate_candidate_in_repo(
                            path,
                            command,
                            &result,
                            &frozen_manifest,
                        )?;
                    }
                    candidate_parent.verify()?;
                    Ok(canonical_required || legacy_dir.is_some())
                };
                revalidated_candidate = revalidate().context("SSH persisted candidate revalidation refused; preserve collection and cleanup state")?;
            }
            Some(candidate_parent)
        };
        if !imported {
            append_remote(&mut journal, "before_import", None, &barrier)?;
            let import = match (revalidated_candidate, candidate_parent.as_ref()) {
                (true, _) => Ok(()),
                (false, Some(parent)) => self.coordinator.import_candidate_in_repo_pinned(
                    parent,
                    command,
                    &result,
                    &frozen_manifest,
                ),
                (false, None) => Err(anyhow!("SSH candidate store is unavailable")),
            };
            let verify_parent = || candidate_parent.as_ref().map_or(Ok(()), |p| p.verify());
            if let Err(refusal) = import.and_then(|()| verify_parent()) {
                // A publication error can leave the candidate visible or roll it
                // back. Only a proven content rejection and absence permit cleanup.
                if !error_is_candidate_content_rejection(&refusal)
                    || candidate_parent.as_ref().is_none_or(|parent| {
                        parent.verify().is_err()
                            || canonical_candidate_requires_revalidation(parent, collection_key)
                    })
                {
                    return Err(refusal.context(
                        "SSH candidate publication requires reconciliation; preserve collection and cleanup state",
                    ));
                }
                if self.coordinator.cleanup_after_candidate_import() {
                    append_remote(&mut journal, "candidate_rejected", None, &barrier)?;
                    if !cleanup_ready {
                        append_remote(&mut journal, "candidate_held", None, &barrier)?;
                    }
                    if !cleaned {
                        cleanup_terminal_workspace(&mut journal, &barrier, || {
                            attempt.cleanup_collected()
                        })?;
                    }
                    custody.set(LaunchCustody::Cleaned);
                    return Err(refusal.context(
                        "SSH candidate rejected after durable collection; remote workspace removed",
                    ));
                }
                return Err(refusal);
            }
            append_remote(&mut journal, "candidate_imported", None, &barrier)?;
        }
        // Always recapture after restart; serialized run flags are not authority.
        let mut run = match self.coordinator.recapture(command, &result) {
            Ok(run) => run,
            Err(refusal) if self.coordinator.cleanup_after_candidate_import() => {
                // Import is durable and collection proves terminal custody. Keep
                // an explicit candidate-only barrier; never forge native flags.
                if !cleanup_ready {
                    append_remote(&mut journal, "candidate_held", None, &barrier)?;
                }
                if !cleaned {
                    cleanup_terminal_workspace(&mut journal, &barrier, || {
                        attempt.cleanup_collected()
                    })?;
                }
                custody.set(LaunchCustody::Cleaned);
                return Err(refusal.context("SSH candidate imported in isolated local review worktree; remote workspace removed; native acceptance refused"));
            }
            Err(error) => return Err(error),
        };
        let completion = (|| -> Result<()> {
            if run.cwd != command.cwd {
                bail!("SSH local recapture returned a different worktree");
            }
            if !recaptured {
                append_remote(&mut journal, "candidate_recaptured", None, &barrier)?;
            }
            if !cleaned {
                append_remote(&mut journal, "before_cleanup", None, &barrier)?;
                match attempt.cleanup_collected()? {
                    Effect::Confirmed(receipt) if receipt.workspace_removed() => {
                        append_remote(
                            &mut journal,
                            "cleanup_receipt",
                            None,
                            &json!({
                                "collection_digest": barrier["collection_digest"],
                                "key": receipt.key(), "workspace": receipt.workspace_id(),
                                "receipt": format!("{receipt:?}"),
                            }),
                        )?;
                    }
                    effect => {
                        append_remote(
                            &mut journal,
                            "cleanup_uncertain",
                            None,
                            &json!({
                                "collection_digest": barrier["collection_digest"],
                                "receipt": format!("{effect:?}"),
                            }),
                        )?;
                        bail!(
                            "SSH cleanup is uncertain; preserve the imported collection and reconcile its exact key"
                        );
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = completion {
            // Return held observations for the supervisor's exactly-once usage
            // settlement even when a later receipt or cleanup effect fails.
            run.publishable = false;
            run.error = Some(format!(
                "{}SSH completion requires reconciliation: {error:#}",
                run.error
                    .as_ref()
                    .map(|error| format!("{error}; "))
                    .unwrap_or_default(),
            ));
        }
        Ok(run)
    }
}

#[cfg(test)]
#[path = "remote_execution_tests.rs"]
mod tests;

fn discard_cancelled_stage<T: SshTransport>(
    attempt: &SupervisedSshAttempt<'_, T>,
    journal: &mut RemoteJournal,
) -> Result<()> {
    let mut progress = Progress {
        checkpoint: attempt.checkpoint(),
        receipt: "cancelled stage cleanup intent".into(),
        cancelled: true,
    };
    append_remote(journal, "before_effect", None, &progress)?;
    let receipt = attempt.cleanup_cancelled_stage()?;
    progress.receipt = format!("cancelled stage cleanup confirmed: {receipt:?}");
    append_remote(journal, "receipt", None, &progress)
}

fn cleanup_terminal_workspace(
    journal: &mut RemoteJournal,
    barrier: &Value,
    cleanup: impl FnOnce() -> std::result::Result<Effect<CleanupReceipt>, ExecutorError>,
) -> Result<()> {
    append_remote(journal, "before_cleanup", None, barrier)?;
    match cleanup()? {
        Effect::Confirmed(receipt) if receipt.workspace_removed() => {
            append_remote(
                journal,
                "cleanup_receipt",
                None,
                &json!({
                    "collection_digest": barrier["collection_digest"],
                    "key": receipt.key(), "workspace": receipt.workspace_id(),
                    "receipt": format!("{receipt:?}"),
                }),
            )?;
            Ok(())
        }
        effect => {
            append_remote(
                journal,
                "cleanup_uncertain",
                None,
                &json!({
                    "collection_digest": barrier["collection_digest"],
                    "receipt": format!("{effect:?}"),
                }),
            )?;
            bail!("terminal cleanup uncertain; reconcile identical checkpoint")
        }
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_PHASE: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn append_remote<T: Serialize>(
    journal: &mut RemoteJournal,
    phase: &str,
    subject: Option<&str>,
    payload: &T,
) -> Result<()> {
    #[cfg(test)]
    FAIL_PHASE.with(|slot| -> Result<()> {
        let cancelled_receipt = phase == "receipt"
            && serde_json::to_value(payload)?["receipt"] == "CancelledBeforeLaunch";
        let discard_intent = slot.borrow().as_deref() == Some("stage_discard_intent")
            && phase == "before_effect"
            && serde_json::to_value(payload)?["receipt"] == "cancelled stage cleanup intent";
        if slot.borrow().as_deref() == Some(phase)
            || (cancelled_receipt && slot.borrow().as_deref() == Some("cancelled_receipt"))
            || discard_intent
        {
            slot.replace(None);
            bail!("injected SSH checkpoint publication failure: {phase}");
        }
        Ok(())
    })?;
    #[cfg(test)]
    if phase == "not_started" {
        tests::before_not_started_append();
    }
    journal.append(phase, subject, payload)?;
    Ok(())
}
