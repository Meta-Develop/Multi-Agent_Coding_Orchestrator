//! Explicitly configured SSH dispatch with authenticated write-ahead recovery.
//!
//! This embedding API is also used by the Linux operator trust loader and lifecycle client.
//! Plan data cannot install a transport or grant local capture authority.
use super::*;
use crate::{
    artifacts::{repository_auth_writer, state_auth::AuthenticationDomain},
    external_agent::executor::{
        AssignmentId, BoundedMillis, CollectedResult, DurableCollection, Effect, ExecutorError,
        InputManifest, LaunchSpec, Nonce, OutputPolicy, SshTransport, SupervisedAttemptId,
        SupervisedCheckpoint, SupervisedEvent, SupervisedSshExecutor, TerminationPolicy,
    },
    safe_state::SafeRoot,
    state_journal::{AuthenticatedStateJournal, JournalSpec},
};
use std::{num::NonZeroU32, time::Instant};

/// Stable coordinator identity. Reentry with this tuple resumes the same attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshDispatchIdentity {
    pub run_id: String,
    pub assignment_id: String,
    pub worker_id: Option<String>,
    pub attempt: NonZeroU32,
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
        custody: &std::cell::Cell<bool>,
    ) -> Result<ExternalAgentRun>;
}

#[derive(Clone)]
pub struct SupervisedSshHost {
    selection: ExecutorSelection,
    dispatch: Arc<dyn HostDispatch>,
    peer_admission: Option<crate::peer_placement::OperatorPeerAdmission>,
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
    pub fn with_peer_admission(
        mut self,
        admission: crate::peer_placement::OperatorPeerAdmission,
    ) -> Self {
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
        self.validate_peer_request(request)?;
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
        let report = report.checked_at(now, 30);
        if report.source != crate::peer_capacity::CapacitySource::PairedSsh
            || !report.supports_pair(runtime, request.role_category, now, 30)
        {
            bail!("fresh peer capacity refused runtime/role or zero/stale evidence; no fallback");
        }
        // The query itself must not extend frozen coordinator qualifications.
        self.validate_peer_request(request)
    }

    fn validate_peer_request(&self, request: &PeerAssignmentRequest) -> Result<()> {
        let target = self
            .selection
            .ssh_target()
            .context("peer placement requires SSH")?;
        if target.host_id.as_str() != request.peer_id {
            bail!("peer placement target mismatch; no fallback");
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        self.peer_admission
            .as_ref()
            .context("peer has no coordinator admission; no fallback")?
            .select(
                &request.peer_id,
                &request.runtime,
                request.role_category,
                now,
            )
            .map_err(|reason| anyhow!("peer placement refused: {reason:?}; no fallback"))?;
        Ok(())
    }

    pub(super) fn bind_peer_assignment(mut self, request: PeerAssignmentRequest) -> Result<Self> {
        self.validate_peer_request(&request)?;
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
        if let Some(request) = &self.peer_assignment {
            if !self.matches_assignment(&identity.assignment_id, identity.worker_id.as_deref())
                || request.runtime != "codex"
                || command.invocation
                    != crate::external_agent::ExternalAgentInvocation::CodexSupervisor
                || command.runtime_adapter.is_some()
            {
                bail!("peer placement runtime or assignment binding mismatch; no fallback");
            }
        }
        let budget_cancellation = command.live_cost_cancellation_scope(cancellation);
        let cancellation = budget_cancellation.as_ref().unwrap_or(cancellation);
        let custody = std::cell::Cell::new(false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.dispatch.dispatch(
                repo,
                identity,
                scopes,
                command,
                cancellation,
                &|| {
                    self.peer_assignment
                        .as_ref()
                        .map_or(Ok(()), |request| self.admit_new_peer_launch(request))
                },
                &custody,
            )
        }))
        .unwrap_or_else(|_| Err(anyhow!("SSH coordinator panicked")));
        result.map_err(|error| {
            if custody.get() {
                error.context(LaunchedSshCustody)
            } else {
                error
            }
        })
    }
}

#[cfg(test)]
#[path = "peer_capacity_admission_tests.rs"]
mod peer_capacity_admission_tests;

#[derive(Debug)]
struct LaunchedSshCustody;

impl fmt::Display for LaunchedSshCustody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SSH launch may have started; checkpoint reconciliation required")
    }
}

impl std::error::Error for LaunchedSshCustody {}

pub(super) fn launch_may_have_started(error: &anyhow::Error) -> bool {
    error.is::<LaunchedSshCustody>()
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
    instances: BTreeMap<String, Vec<crate::state_journal::MigratedJournalRecord>>,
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

fn validate_migration_history(
    instance: &str,
    records: &[crate::state_journal::MigratedJournalRecord],
) -> Result<()> {
    let first = records
        .first()
        .context("SSH history has no initial intent")?;
    if first.phase != "intent" || first.subject.is_some() {
        bail!("SSH history has an invalid initial intent");
    }
    let intent: Intent = serde_json::from_value(first.payload.clone())?;
    if instance != crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&intent.identity)?)
    {
        bail!("SSH history identity differs from its authenticated instance");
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
    if intent.selection.ssh_target().is_none() {
        bail!("SSH history has no SSH target");
    }
    let mut chunks = Vec::new();
    let mut chunk_count = 0_usize;
    let mut collection_digest = None;
    let mut collection_workspace = None;
    let mut imported = false;
    let mut rejected = false;
    let mut cleanup_ready = false;
    for record in &records[1..] {
        if record.subject.is_some() {
            bail!("SSH history has an unexpected subject");
        }
        let checkpoint = match record.phase.as_str() {
            "before_effect" | "receipt" | "not_started" => {
                Some(serde_json::from_value::<Progress>(record.payload.clone())?.checkpoint)
            }
            "collection_started" => {
                if record.payload != json!({}) {
                    bail!("SSH collection start is malformed");
                }
                chunks.clear();
                chunk_count = 0;
                collection_digest = None;
                collection_workspace = None;
                None
            }
            "collection_chunk" => {
                let chunk: Vec<u8> = serde_json::from_value(record.payload.clone())?;
                if chunks.len().saturating_add(chunk.len())
                    > RemoteJournalSpec::MAX_TOTAL_BYTES as usize
                {
                    bail!("SSH collection exceeds its migration bound");
                }
                chunks.extend_from_slice(&chunk);
                chunk_count += 1;
                None
            }
            "collection_committed" => {
                let commit: CollectionCommit = serde_json::from_value(record.payload.clone())?;
                if commit.chunks != chunk_count
                    || commit.digest != crate::artifacts::state_auth::sha256_hex(&chunks)
                {
                    bail!("SSH collection differs from its authenticated commit");
                }
                let _: DurableCollection = serde_json::from_slice(&chunks)?;
                collection_digest = Some(commit.digest);
                collection_workspace = Some(
                    commit
                        .checkpoint
                        .migration_collected_workspace()
                        .context("SSH committed collection lacks a collected checkpoint")?
                        .clone(),
                );
                Some(commit.checkpoint)
            }
            "before_import"
            | "candidate_imported"
            | "candidate_rejected"
            | "candidate_recaptured"
            | "candidate_held"
            | "before_cleanup"
            | "cleanup_uncertain"
            | "cleanup_receipt" => {
                let digest = match record.phase.as_str() {
                    "cleanup_receipt" => {
                        let receipt: MigratedCleanupReceipt =
                            serde_json::from_value(record.payload.clone())?;
                        if Some(&receipt.workspace) != collection_workspace.as_ref() {
                            bail!("SSH cleanup receipt changes its committed workspace");
                        }
                        receipt.collection_digest
                    }
                    "cleanup_uncertain" => {
                        serde_json::from_value::<MigratedCleanupUncertain>(record.payload.clone())?
                            .collection_digest
                    }
                    _ => {
                        serde_json::from_value::<MigratedCollectionBarrier>(record.payload.clone())?
                            .collection_digest
                    }
                };
                if Some(digest) != collection_digest {
                    bail!("SSH history barrier has no authenticated collection");
                }
                if record.phase == "candidate_imported" {
                    imported = true;
                }
                if record.phase == "candidate_rejected" {
                    rejected = true;
                }
                if !(matches!(
                    record.phase.as_str(),
                    "before_import" | "candidate_imported" | "candidate_rejected"
                ) || imported
                    || rejected)
                {
                    bail!("SSH history recapture precedes import");
                }
                if record.phase == "candidate_recaptured" && !imported {
                    bail!("native recapture cannot follow a rejected import");
                }
                if matches!(
                    record.phase.as_str(),
                    "candidate_recaptured" | "candidate_held"
                ) {
                    cleanup_ready = true;
                }
                if matches!(
                    record.phase.as_str(),
                    "before_cleanup" | "cleanup_uncertain" | "cleanup_receipt"
                ) && !cleanup_ready
                {
                    bail!("SSH history cleanup precedes recapture");
                }
                None
            }
            phase => bail!("unknown SSH migration phase: {phase}"),
        };
        if checkpoint
            .is_some_and(|checkpoint| !checkpoint.migration_matches_reference(&intent.checkpoint))
        {
            bail!("SSH history checkpoint changes its signed attempt reference");
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigratedCollectionBarrier {
    collection_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigratedCleanupUncertain {
    collection_digest: String,
    #[serde(rename = "receipt")]
    _receipt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigratedCleanupReceipt {
    collection_digest: String,
    #[serde(rename = "key")]
    _key: crate::external_agent::executor::IdempotencyKey,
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
            termination: DurableTermination {
                term_grace_ms: 100,
                kill_wait_ms: 100,
            },
        },
    )?;
    append_remote(
        &mut journal,
        "before_effect",
        None,
        &Progress {
            checkpoint,
            receipt: "intent".into(),
            cancelled: false,
        },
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
        assert_eq!(journal.records().len(), 2);
        assert_eq!(journal.records()[0].phase, "intent");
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
}

impl<T: SshTransport> HostDispatch for ConfiguredHost<T> {
    fn validate_trust(&self) -> Result<()> {
        Ok(self.executor.validate_trust()?)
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
        custody: &std::cell::Cell<bool>,
    ) -> Result<ExternalAgentRun> {
        let deadline = Instant::now()
            .checked_add(command.timeout)
            .context("SSH assignment deadline exceeds the monotonic clock range")?;
        self.validate_trust()?;
        let journal_id = crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&identity)?);
        let authenticator = repository_auth_writer(repo)?.into_authenticator()?;
        let mut journal = RemoteJournal::open_or_initialize(authenticator, &journal_id)?;
        // Reentry can already own a submitted launch even if this invocation
        // refuses before another transport operation. Decode only authenticated records.
        for record in journal.records().iter().skip(1) {
            let checkpoint = match record.phase.as_str() {
                "before_effect" | "receipt" | "not_started" => {
                    Some(serde_json::from_value::<Progress>(record.payload.clone())?.checkpoint)
                }
                "collection_committed" => Some(
                    serde_json::from_value::<CollectionCommit>(record.payload.clone())?.checkpoint,
                ),
                _ => None,
            };
            if let Some(checkpoint) = checkpoint {
                custody.set(checkpoint.may_have_launched());
            }
        }
        // Capacity expiry must block a new launch, never discard custody of an
        // already submitted attempt or prevent its cancellation/collection.
        // Restore an existing unlaunched attempt before checking admission so
        // refusal can durably cancel and discard its exact staged request.
        if journal.records().is_empty() && !cancellation.is_cancelled() {
            admit_new_launch()?;
            if Instant::now() >= deadline {
                cancellation.cancel();
            }
        }
        let inputs = self.coordinator.prepare_for_scopes(command, scopes)?;
        let expected_scopes = normalize_paths(scopes.to_vec())?
            .into_iter()
            .map(|path| {
                crate::external_agent::executor::LogicalPath::new(format!(
                    "workspace/{}",
                    path.to_string_lossy().replace('\\', "/")
                ))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if inputs.outputs.assignment_scopes() != expected_scopes {
            bail!("SSH output policy differs from the coordinator's assignment scopes");
        }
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
        let existing = journal
            .records()
            .first()
            .map(|record| {
                if record.phase != "intent" {
                    bail!("SSH checkpoint has no initial intent");
                }
                serde_json::from_value::<Intent>(record.payload.clone())
                    .context("invalid SSH intent")
            })
            .transpose()?;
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
        let frozen_manifest = inputs.manifest.clone();
        let mut attempt = self.executor.prepare(
            binding,
            inputs.manifest,
            inputs.launch,
            inputs.outputs,
            cancellation.clone(),
            termination.policy()?,
        )?;
        if let Some(intent) = &existing {
            // Validate the prepared request even when the last checkpoint is later.
            attempt.restore_checkpoint(&intent.checkpoint, None)?;
        } else {
            attempt.observe_prelaunch_cancellation();
            attempt.preflight()?;
            if Instant::now() >= deadline {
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
                    termination,
                },
            )?;
        }
        let mut checkpoint = attempt.checkpoint();
        let mut chunks = Vec::new();
        let mut chunk_count = 0;
        let mut collection = None;
        let mut collection_digest = None;
        let mut imported = false;
        let mut rejected = false;
        let mut recaptured = false;
        let mut cleanup_ready = false;
        let mut cleaned = false;
        let mut last_receipt = String::new();
        let mut prelaunch_refusal = None;
        let mut stage_discarded = false;
        for record in journal.records().iter().skip(1) {
            match record.phase.as_str() {
                "before_effect" | "receipt" | "not_started" => {
                    let progress: Progress = serde_json::from_value(record.payload.clone())?;
                    checkpoint = progress.checkpoint;
                    if progress.cancelled {
                        cancellation.cancel();
                    }
                    if let Some(reason) = progress.receipt.strip_prefix("prelaunch refusal: ") {
                        prelaunch_refusal = Some(anyhow!(reason.to_owned()));
                    }
                    if progress
                        .receipt
                        .starts_with("cancelled stage cleanup confirmed: ")
                    {
                        stage_discarded = true;
                    }
                    last_receipt = progress.receipt;
                }
                "collection_started" => {
                    chunks.clear();
                    chunk_count = 0;
                }
                "collection_chunk" => {
                    let chunk: Vec<u8> = serde_json::from_value(record.payload.clone())?;
                    chunks.extend_from_slice(&chunk);
                    chunk_count += 1;
                }
                "collection_committed" => {
                    let commit: CollectionCommit = serde_json::from_value(record.payload.clone())?;
                    if commit.chunks != chunk_count
                        || commit.digest != crate::artifacts::state_auth::sha256_hex(&chunks)
                    {
                        bail!("SSH collection checkpoint bytes differ from their receipt");
                    }
                    collection = Some(serde_json::from_slice::<DurableCollection>(&chunks)?);
                    collection_digest = Some(commit.digest);
                    checkpoint = commit.checkpoint;
                }
                "before_import"
                | "candidate_imported"
                | "candidate_rejected"
                | "candidate_recaptured"
                | "candidate_held"
                | "before_cleanup"
                | "cleanup_uncertain"
                | "cleanup_receipt" => {
                    let digest: String =
                        serde_json::from_value(record.payload["collection_digest"].clone())?;
                    if Some(digest) != collection_digest {
                        bail!("SSH import/cleanup has no matching persisted collection");
                    }
                    if record.phase == "candidate_imported" {
                        imported = true;
                    }
                    if record.phase == "candidate_rejected" {
                        rejected = true;
                    }
                    if !(matches!(
                        record.phase.as_str(),
                        "before_import" | "candidate_imported" | "candidate_rejected"
                    ) || imported
                        || rejected)
                    {
                        bail!("SSH cleanup/recapture precedes import");
                    }
                    if record.phase == "candidate_recaptured" && !imported {
                        bail!("native recapture cannot follow a rejected import");
                    }
                    if record.phase == "candidate_recaptured" {
                        recaptured = true;
                        cleanup_ready = true;
                    }
                    if record.phase == "candidate_held" {
                        cleanup_ready = true;
                    }
                    if matches!(
                        record.phase.as_str(),
                        "before_cleanup" | "cleanup_uncertain" | "cleanup_receipt"
                    ) && !cleanup_ready
                    {
                        bail!("SSH cleanup precedes local recapture");
                    }
                    if record.phase == "cleanup_receipt" {
                        cleaned = true;
                    }
                }
                phase => bail!("unknown SSH checkpoint phase '{phase}'"),
            }
        }
        attempt.restore_checkpoint(&checkpoint, collection.as_ref())?;
        let mut last_cancelled = cancellation.is_cancelled();
        let observe_deadline = |unlaunched: bool, refusal: &mut Option<anyhow::Error>| {
            if Instant::now() >= deadline {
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
            if let Err(error) = attempt.preflight() {
                if checkpoint.may_have_launched() {
                    return Err(error.into());
                }
                cancellation.cancel();
                prelaunch_refusal = Some(error.into());
                attempt.observe_prelaunch_cancellation();
            }
            observe_deadline(!checkpoint.may_have_launched(), &mut prelaunch_refusal);
            let before = attempt.write_ahead_checkpoint();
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
            custody.set(checkpoint.may_have_launched());
            let event = match attempt.advance_until(deadline) {
                Err(error @ ExecutorError::NotStarted(_)) => {
                    // A trusted local refusal proves this operation had no effect.
                    // Supersede write-ahead uncertainty with the retryable state.
                    let retry = attempt.checkpoint();
                    append_remote(
                        &mut journal,
                        "not_started",
                        None,
                        &Progress {
                            checkpoint: retry.clone(),
                            receipt: error.to_string(),
                            cancelled: cancellation.is_cancelled(),
                        },
                    )?;
                    custody.set(retry.may_have_launched());
                    return Err(error.into());
                }
                outcome => outcome?,
            };
            if matches!(event, SupervisedEvent::CancelledBeforeLaunch) {
                custody.set(false);
                // The attempt also guards its internal preflight, after the
                // write-ahead submission. Its cancellation proves no launch.
                observe_deadline(true, &mut prelaunch_refusal);
            }
            if let SupervisedEvent::Collected(Effect::Confirmed(result)) = event {
                if collection.is_none() {
                    // Large bundles use bounded journal records; only the final
                    // authenticated commit makes any of these bytes importable.
                    let bytes = serde_json::to_vec(&DurableCollection::capture(&result))?;
                    append_remote(&mut journal, "collection_started", None, &json!({}))?;
                    for chunk in bytes.chunks(64 * 1024) {
                        append_remote(&mut journal, "collection_chunk", None, &chunk)?;
                    }
                    let digest = crate::artifacts::state_auth::sha256_hex(&bytes);
                    append_remote(
                        &mut journal,
                        "collection_committed",
                        None,
                        &CollectionCommit {
                            digest: digest.clone(),
                            chunks: bytes.chunks(64 * 1024).len(),
                            checkpoint: attempt.checkpoint(),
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
                        && (prelaunch_refusal.is_some()
                            || self.coordinator.cleanup_after_candidate_import())
                    {
                        let cleanup = (|| -> Result<()> {
                            let progress = Progress {
                                checkpoint: attempt.checkpoint(),
                                receipt: "cancelled stage cleanup intent".into(),
                                cancelled: true,
                            };
                            append_remote(&mut journal, "before_effect", None, &progress)?;
                            let receipt = attempt.cleanup_cancelled_stage()?;
                            append_remote(
                                &mut journal,
                                "receipt",
                                None,
                                &Progress {
                                    checkpoint: attempt.checkpoint(),
                                    receipt: format!(
                                        "cancelled stage cleanup confirmed: {receipt:?}"
                                    ),
                                    cancelled: true,
                                },
                            )
                        })();
                        if let Err(error) = cleanup {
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
        if cleaned {
            custody.set(false);
        }
        if imported {
            self.coordinator
                .revalidate_candidate_from_inputs(command, &result, &frozen_manifest)
                .context("SSH persisted candidate revalidation refused; preserve collection and cleanup state")?;
        }
        if rejected {
            // A durable rejection may precede any candidate publication. Its
            // authority is the authenticated collection, rejection barrier and
            // exact restored stage, not a successful candidate's receipt/tree.
            // Never reimport, promote the rejection or forge native recapture.
            frozen_manifest.revalidate()?;
            if frozen_manifest.digest() != result.identity().staged_digest() {
                bail!("SSH rejected collection differs from its frozen staging manifest");
            }
            if self.coordinator.cleanup_after_candidate_import() {
                if !cleanup_ready {
                    append_remote(&mut journal, "candidate_held", None, &barrier)?;
                }
                if !cleaned {
                    cleanup_terminal_candidate(&attempt, &mut journal, &barrier)?;
                }
                custody.set(false);
            }
            bail!("SSH candidate import was previously rejected; native acceptance refused");
        }
        if !imported {
            append_remote(&mut journal, "before_import", None, &barrier)?;
            if let Err(refusal) =
                self.coordinator
                    .import_candidate_from_inputs(command, &result, &frozen_manifest)
            {
                if self.coordinator.cleanup_after_candidate_import() {
                    append_remote(&mut journal, "candidate_rejected", None, &barrier)?;
                    if !cleanup_ready {
                        append_remote(&mut journal, "candidate_held", None, &barrier)?;
                    }
                    if !cleaned {
                        cleanup_terminal_candidate(&attempt, &mut journal, &barrier)?;
                    }
                    custody.set(false);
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
                    cleanup_terminal_candidate(&attempt, &mut journal, &barrier)?;
                }
                custody.set(false);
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
                        bail!("SSH cleanup is uncertain; preserve the imported collection and reconcile its exact key");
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

fn cleanup_terminal_candidate<T: SshTransport>(
    attempt: &crate::external_agent::executor::SupervisedSshAttempt<'_, T>,
    journal: &mut RemoteJournal,
    barrier: &Value,
) -> Result<()> {
    append_remote(journal, "before_cleanup", None, barrier)?;
    match attempt.cleanup_collected()? {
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
            bail!("candidate persisted; terminal cleanup uncertain; reconcile identical checkpoint")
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
        if slot.borrow().as_deref() == Some(phase)
            || (cancelled_receipt && slot.borrow().as_deref() == Some("cancelled_receipt"))
        {
            slot.replace(None);
            bail!("injected SSH checkpoint publication failure: {phase}");
        }
        Ok(())
    })?;
    journal.append(phase, subject, payload)?;
    Ok(())
}
