#[cfg(target_os = "linux")]
fn bounded_association_failure(pid: u32) -> WorktreeTargetLiveness {
    bounded_association_failure_with_cause(pid, WorktreeTargetLivenessCause::ReadFailed)
}

#[cfg(target_os = "linux")]
fn bounded_association_failure_with_cause(
    pid: u32,
    cause: WorktreeTargetLivenessCause,
) -> WorktreeTargetLiveness {
    WorktreeTargetLiveness::Unknown(target_liveness_evidence(
        Some(pid),
        WorktreeTargetLivenessSource::ProcessFileDescriptor,
        cause,
    ))
}

#[cfg(target_os = "linux")]
fn normalize_proc_target_path(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::RootDir => {
                normalized.push(Path::new(std::path::MAIN_SEPARATOR_STR));
            }
            std::path::Component::Normal(segment) => normalized.push(segment),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            std::path::Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

#[cfg(not(target_os = "linux"))]
fn worktree_target_liveness(_target: &WorktreeGcTarget) -> WorktreeTargetLiveness {
    WorktreeTargetLiveness::Unknown(target_liveness_evidence(
        None,
        WorktreeTargetLivenessSource::Platform,
        WorktreeTargetLivenessCause::Unsupported,
    ))
}

enum WorktreeTargetRemovalOutcome {
    Removed,
    IdentityChanged,
}

fn remove_worktree_target_dir(
    worktree_path: &Path,
    target: &WorktreeGcTarget,
) -> Result<WorktreeTargetRemovalOutcome> {
    let root = SafeRoot::open_existing(worktree_path)?;
    match remove_direct_child_tree(
        &root,
        "target",
        Some(&target.identity),
        TreeLinkPolicy::UnlinkLinks,
    ) {
        Ok(()) => Ok(WorktreeTargetRemovalOutcome::Removed),
        Err(_error)
            if identity_for_path(&target.path)
                .ok()
                .as_ref()
                .is_none_or(|identity| identity != &target.identity) =>
        {
            Ok(WorktreeTargetRemovalOutcome::IdentityChanged)
        }
        Err(error) => Err(error),
    }
}

fn prune_unregistered_worktree_directories(
    repo: &Repository,
    worktree_root: &Path,
    registered_names: &BTreeSet<String>,
    dry_run: bool,
    machine_global_retention: Option<&MachineGlobalRetentionBinding>,
    report: &mut WorktreeGcReport,
) -> Result<()> {
    if !path_entry_exists(worktree_root)? {
        return Ok(());
    }
    let root = SafeRoot::open_existing(worktree_root)?;
    let git_registered = git_registered_worktree_names(repo, root.path())?;
    let mut orphans = Vec::new();
    for child_name in root.direct_child_names_bounded(MAX_MANAGED_RECORDS)? {
        if is_reserved_worktree_root_child(&child_name) {
            continue;
        }
        let Some(name) = child_name.to_str() else {
            bail!("managed worktree root contains a non-UTF-8 child name");
        };
        if normalize_agent_id(name)? != name {
            bail!("managed worktree root contains a noncanonical child name: {name}");
        }
        if registered_names.contains(name) || git_registered.contains(name) {
            continue;
        }
        let path = root.direct_child(&child_name)?;
        orphans.push((name.to_string(), path));
    }
    if orphans.is_empty() {
        return Ok(());
    }
    if dry_run {
        for (name, path) in orphans {
            report.orphan_removed_count = report
                .orphan_removed_count
                .checked_add(1)
                .context("worktree GC orphan count overflowed")?;
            report.entries.push(WorktreeGcEntry {
                name,
                branch: None,
                path,
                status: WorktreeGcStatus::OrphanWouldPrune,
                reason: WorktreeGcReason::UnregisteredOrphan,
                target_path: None,
                target_liveness: None,
                apparent_worktree_bytes: None,
                apparent_target_bytes: None,
                untracked_paths: Vec::new(),
                gate_denial: None,
                retention_operation_id: None,
            });
        }
        return Ok(());
    }

    let binding = machine_global_retention.context(
        "destructive worktree orphan GC requires an explicit machine-global config/root binding",
    )?;
    let store = MachineGlobalStore::open_config(&binding.config)
        .context("failed to open machine-global binding for worktree orphan GC")?;
    let targets = orphans
        .iter()
        .map(|(_, path)| {
            store
                .coordinate_for_existing_directory(&binding.root_id, path)
                .map(DestructiveTargetInput::Declared)
        })
        .collect::<Result<Vec<_>>>()
        .context("worktree orphan GC target is outside the reviewed machine-global root")?;
    match store.quarantine(&binding.owner, &binding.correction_correlation_id, targets)? {
        GateOutcome::Allowed(operation) => {
            let operation_id = operation.id;
            report.orphan_removed_count = report
                .orphan_removed_count
                .checked_add(orphans.len())
                .context("worktree GC orphan count overflowed")?;
            for (name, path) in orphans {
                report.entries.push(WorktreeGcEntry {
                    name,
                    branch: None,
                    path,
                    status: WorktreeGcStatus::OrphanQuarantined,
                    reason: WorktreeGcReason::UnregisteredOrphan,
                    target_path: None,
                    target_liveness: None,
                    apparent_worktree_bytes: None,
                    apparent_target_bytes: None,
                    untracked_paths: Vec::new(),
                    gate_denial: None,
                    retention_operation_id: Some(operation_id),
                });
            }
        }
        GateOutcome::Denied(denial) => {
            report.protected_count = report
                .protected_count
                .checked_add(orphans.len())
                .context("worktree GC protected count overflowed")?;
            for (name, path) in orphans {
                report.entries.push(WorktreeGcEntry {
                    name,
                    branch: None,
                    path,
                    status: WorktreeGcStatus::Protected,
                    reason: WorktreeGcReason::MachineGlobalGate,
                    target_path: None,
                    target_liveness: None,
                    apparent_worktree_bytes: None,
                    apparent_target_bytes: None,
                    untracked_paths: Vec::new(),
                    gate_denial: Some(denial.clone()),
                    retention_operation_id: None,
                });
            }
        }
    }
    Ok(())
}

fn git_registered_worktree_names(
    repo: &Repository,
    worktree_root: &Path,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let list = repo.worktrees().context("failed to list Git worktrees")?;
    for index in 0..list.len() {
        let Some(name) = list
            .get(index)
            .context("failed to read Git worktree name")?
        else {
            continue;
        };
        let worktree = repo
            .find_worktree(name)
            .with_context(|| format!("failed to inspect Git worktree '{name}'"))?;
        let path = match fs::canonicalize(worktree.path()) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to resolve Git worktree path {}",
                        worktree.path().display()
                    )
                })
            }
        };
        if path.parent() == Some(worktree_root) {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("Git-registered worktree has a non-UTF-8 child name")?;
            if normalize_agent_id(name)? != name {
                bail!("Git-registered worktree has a noncanonical child name: {name}");
            }
            names.insert(name.to_string());
        }
    }
    Ok(names)
}

fn git_registered_worktree_names_for_reconciliation(
    repo: &Repository,
    worktree_root: &Path,
) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let list = repo
        .worktrees()
        .context("failed to list Git worktrees during startup reconciliation")?;
    if list.len() > MAX_MANAGED_RECORDS {
        bail!("startup reconciliation exceeds its bounded Git registration limit");
    }
    for index in 0..list.len() {
        let Some(name) = list
            .get(index)
            .context("failed to read a Git worktree name during startup reconciliation")?
        else {
            continue;
        };
        let worktree = repo.find_worktree(name).with_context(|| {
            format!("failed to inspect Git worktree '{name}' during startup reconciliation")
        })?;
        let path = match fs::canonicalize(worktree.path()) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to resolve Git worktree path {} during startup reconciliation",
                        worktree.path().display()
                    )
                })
            }
        };
        if path.parent() == Some(worktree_root) {
            let name = path
                .file_name()
                .and_then(OsStr::to_str)
                .context("Git-registered worktree has a non-UTF-8 child name")?;
            if normalize_agent_id(name)? != name {
                bail!("Git-registered worktree has a noncanonical child name: {name}");
            }
            names.insert(name.to_string());
        }
    }
    Ok(names)
}

fn unix_now_nanos() -> Result<i64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    i64::try_from(duration.as_nanos()).context("current Unix time exceeds supported range")
}

struct VerifiedManagedWorktree {
    path: PathBuf,
    branch_oid: Oid,
}

fn verified_worktree_record(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
) -> Result<WorktreeRecord> {
    if binding.creation_lock_pending {
        bail!(
            "managed worktree '{}' still has an incomplete creation lock",
            binding.name
        );
    }
    let verified = verify_managed_worktree_binding(repo, repository, binding, false)?;
    let worktree = repo
        .find_worktree(&binding.name)
        .with_context(|| format!("managed worktree '{}' is not registered", binding.name))?;
    worktree
        .validate()
        .with_context(|| format!("managed worktree '{}' failed Git validation", binding.name))?;
    let registered_name = worktree
        .name()
        .context("managed worktree registration name is not valid UTF-8")?;
    if registered_name != Some(binding.name.as_str()) {
        bail!("managed worktree registration name changed");
    }
    let registered_path = fs::canonicalize(worktree.path()).with_context(|| {
        format!(
            "failed to resolve registered path for managed worktree '{}'",
            binding.name
        )
    })?;
    if registered_path != verified.path {
        bail!(
            "managed worktree '{}' Git registration points outside its verified binding",
            binding.name
        );
    }
    Ok(WorktreeRecord {
        name: binding.name.clone(),
        path: verified.path,
        branch: binding.branch.clone(),
    })
}

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};

/// Same-process FIFO admission ahead of `managed_worktrees.lock`.
///
/// Callers in this process take a permit before the kernel lock. Other
/// processes stay ordered only by that kernel lock.
struct ManagedRegistryAdmission {
    state: Mutex<ManagedRegistryAdmissionState>,
    cv: Condvar,
}

struct ManagedRegistryAdmissionState {
    next_ticket: u64,
    active: bool,
    queue: VecDeque<u64>,
}

enum ManagedRegistryAdmissionKind {
    Disarmed,
    Queued(u64),
    Active,
}

/// RAII admission hold. Drop cancels a queued ticket or releases the active
/// permit. The queue mutex must already be unlocked.
struct ManagedRegistryAdmissionPermit {
    queue: Arc<ManagedRegistryAdmission>,
    kind: ManagedRegistryAdmissionKind,
}

type ManagedRegistryAdmissionMap = BTreeMap<(u64, u64), Weak<ManagedRegistryAdmission>>;

fn managed_registry_admission_queues() -> &'static Mutex<ManagedRegistryAdmissionMap> {
    static QUEUES: OnceLock<Mutex<ManagedRegistryAdmissionMap>> = OnceLock::new();
    QUEUES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn managed_registry_admission_queue(
    root: &SafeRoot,
) -> Result<std::sync::Arc<ManagedRegistryAdmission>> {
    let identity = root.identity();
    let key = (identity.device, identity.file);
    let queues = managed_registry_admission_queues();
    let mut map = match queues.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let guard = poisoned.into_inner();
            queues.clear_poison();
            guard
        }
    };
    // Drop dead queues only. An alive queue for this root is never replaced.
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(alive) = map.get(&key).and_then(Weak::upgrade) {
        return Ok(alive);
    }
    let created = Arc::new(ManagedRegistryAdmission {
        state: Mutex::new(ManagedRegistryAdmissionState {
            next_ticket: 0,
            active: false,
            queue: VecDeque::new(),
        }),
        cv: Condvar::new(),
    });
    map.insert(key, Arc::downgrade(&created));
    Ok(created)
}

fn managed_registry_admission_timed_out(path: &Path) -> anyhow::Error {
    anyhow::Error::msg(format!(
        "timed out waiting for managed worktree registry lock {}",
        path.display()
    ))
}

fn managed_registry_admission_poisoned() -> anyhow::Error {
    anyhow::Error::msg("managed worktree registry admission queue is poisoned")
}

fn managed_registry_lock_remaining(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    if now >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(now))
    }
}

fn allocate_admission_ticket(state: &mut ManagedRegistryAdmissionState) -> Result<u64> {
    let ticket = state.next_ticket;
    state.next_ticket = ticket
        .checked_add(1)
        .context("managed worktree registry admission ticket overflowed")?;
    Ok(ticket)
}

impl ManagedRegistryAdmission {
    fn lock_queue(&self) -> Result<MutexGuard<'_, ManagedRegistryAdmissionState>> {
        match self.state.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.state.clear_poison();
                Err(managed_registry_admission_poisoned())
            }
        }
    }

    fn acquire(
        self: &std::sync::Arc<Self>,
        deadline: Instant,
        path: &Path,
    ) -> Result<ManagedRegistryAdmissionPermit> {
        let mut permit = ManagedRegistryAdmissionPermit::disarmed(Arc::clone(self));
        let ticket = {
            let mut state = self.lock_queue()?;
            if Instant::now() >= deadline {
                drop(state);
                return Err(managed_registry_admission_timed_out(path));
            }
            if !state.active && state.queue.is_empty() {
                state.active = true;
                permit.kind = ManagedRegistryAdmissionKind::Active;
                drop(state);
                return Ok(permit);
            }
            let ticket = allocate_admission_ticket(&mut state)?;
            state.queue.push_back(ticket);
            permit.kind = ManagedRegistryAdmissionKind::Queued(ticket);
            drop(state);
            ticket
        };

        loop {
            let mut state = self.lock_queue()?;
            // Expired waiters leave before a late grant. Spurious wakeups and
            // `wait_timeout` both recheck this predicate.
            if Instant::now() >= deadline {
                drop(state);
                return Err(managed_registry_admission_timed_out(path));
            }
            if !state.active && state.queue.front().copied() == Some(ticket) {
                state.queue.pop_front();
                state.active = true;
                permit.kind = ManagedRegistryAdmissionKind::Active;
                drop(state);
                return Ok(permit);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.cv.wait_timeout(state, remaining) {
                Ok((guard, _wakeup)) => drop(guard),
                Err(poisoned) => {
                    drop(poisoned.into_inner());
                    return Err(managed_registry_admission_poisoned());
                }
            }
        }
    }

    fn try_acquire(self: &std::sync::Arc<Self>) -> Result<Option<ManagedRegistryAdmissionPermit>> {
        let mut permit = ManagedRegistryAdmissionPermit::disarmed(Arc::clone(self));
        let mut state = self.lock_queue()?;
        // A queued waiter stays ahead of a nonblocking caller.
        if state.active || !state.queue.is_empty() {
            drop(state);
            return Ok(None);
        }
        state.active = true;
        permit.kind = ManagedRegistryAdmissionKind::Active;
        drop(state);
        Ok(Some(permit))
    }

    #[cfg(test)]
    fn queued_waiters(&self) -> Result<usize> {
        let state = self.lock_queue()?;
        Ok(state.queue.len())
    }
}

impl ManagedRegistryAdmissionPermit {
    fn disarmed(queue: Arc<ManagedRegistryAdmission>) -> Self {
        Self {
            queue,
            kind: ManagedRegistryAdmissionKind::Disarmed,
        }
    }

    fn release(&self, kind: ManagedRegistryAdmissionKind) {
        // A disarmed permit has nothing to undo. Locking here would deadlock if
        // Drop ran while this thread still held the queue mutex.
        if matches!(kind, ManagedRegistryAdmissionKind::Disarmed) {
            return;
        }
        let (mut state, poisoned) = match self.queue.state.lock() {
            Ok(guard) => (guard, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        match kind {
            ManagedRegistryAdmissionKind::Disarmed => {}
            ManagedRegistryAdmissionKind::Active => {
                state.active = false;
            }
            ManagedRegistryAdmissionKind::Queued(ticket) => {
                if let Some(index) = state.queue.iter().position(|queued| *queued == ticket) {
                    state.queue.remove(index);
                }
            }
        }
        self.queue.cv.notify_all();
        if poisoned {
            self.queue.state.clear_poison();
        }
    }
}

impl Drop for ManagedRegistryAdmissionPermit {
    fn drop(&mut self) {
        let kind = std::mem::replace(&mut self.kind, ManagedRegistryAdmissionKind::Disarmed);
        self.release(kind);
    }
}

impl std::fmt::Debug for ManagedRegistryAdmissionPermit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ManagedRegistryAdmissionPermit { .. }")
    }
}

impl ManagedWorktreeRegistryStore {
    fn open(repo: &Repository) -> Result<Self> {
        let repository = managed_repository_binding(repo)?;
        let legacy_state_root = repository.common_dir.join("maco").join("state");
        let (state_root, context) =
            crate::repository_state::open_shared_control(&repository.common_dir, true)
                .with_context(|| {
                    format!(
                        "cannot safely open managed worktree state directory {}; refusing symbolic links and non-directory paths",
                        legacy_state_root.display()
                    )
                })?;
        // This store contains control records only. Child private Git execution
        // retains its separate gate in external_agent.
        if let Some(context) = &context {
            context.revalidate()?;
        }
        Ok(Self {
            repo_path: repo.workdir().unwrap_or_else(|| repo.path()).to_path_buf(),
            state_root,
            repository,
            context,
        })
    }

    fn open_existing(repo: &Repository) -> Result<Option<Self>> {
        let repository = managed_repository_binding(repo)?;
        if crate::repository_state::existing_shared_path(repo)?.is_none() {
            return Ok(None);
        }
        let (state_root, context) = crate::repository_state::open_shared_control_for(repo, false)?;
        Ok(Some(Self {
            repo_path: repo.workdir().unwrap_or_else(|| repo.path()).to_path_buf(),
            state_root,
            repository,
            context,
        }))
    }

    fn lock(&self) -> Result<ManagedWorktreeRegistryLock> {
        self.lock_with_timeout(MANAGED_WORKTREE_REGISTRY_LOCK_TIMEOUT)
    }

    fn lock_with_timeout(&self, timeout: Duration) -> Result<ManagedWorktreeRegistryLock> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("managed worktree registry lock timeout overflowed")?;
        self.state_root.verify()?;
        let lock_path = self.state_root.direct_child("managed_worktrees.lock")?;
        let admission = managed_registry_admission_queue(&self.state_root)?;
        let permit = admission.acquire(deadline, &lock_path)?;
        let Some(remaining) = managed_registry_lock_remaining(deadline) else {
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        };
        let lock = KernelStateLock::acquire_direct_with_timeout(
            &self.state_root,
            "managed_worktrees.lock",
            remaining,
        )?;
        if managed_registry_lock_remaining(deadline).is_none() {
            drop(lock);
            bail!(
                "timed out waiting for managed worktree registry lock {}",
                lock_path.display()
            );
        }
        let root_identity = self.state_root.identity().clone();
        let bound = ManagedWorktreeRegistryLock {
            lock: BoundStateLock::from_lock(&self.state_root, lock)?,
            root_identity,
            _admission: permit,
        };
        self.verify_lock(&bound)?;
        Ok(bound)
    }

    fn lock_existing(&self) -> Result<ManagedWorktreeRegistryLock> {
        self.state_root.verify()?;
        let admission = managed_registry_admission_queue(&self.state_root)?;
        let permit = match admission.try_acquire()? {
            Some(permit) => permit,
            None => bail!("managed worktree registry is active elsewhere"),
        };
        let lock = match KernelStateLock::try_acquire_existing_exclusive_direct(
            &self.state_root,
            "managed_worktrees.lock",
        )? {
            ExistingExclusiveLock::Acquired(lock) => lock,
            ExistingExclusiveLock::Busy => {
                bail!("managed worktree registry is active elsewhere")
            }
            ExistingExclusiveLock::Missing => {
                bail!("authenticated managed worktree state is missing its stable registry lock")
            }
        };
        let root_identity = self.state_root.identity().clone();
        let bound = ManagedWorktreeRegistryLock {
            lock: BoundStateLock::from_lock(&self.state_root, lock)?,
            root_identity,
            _admission: permit,
        };
        self.verify_lock(&bound)?;
        Ok(bound)
    }

    fn load_existing_read_only(&self) -> Result<Option<ManagedWorktreeRegistry>> {
        if let Some(context) = &self.context {
            context.revalidate()?;
        }
        if !self
            .state_root
            .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
        {
            if self
                .state_root
                .direct_child_exists("managed_worktrees.json")?
            {
                bail!("legacy managed worktree state requires explicit migration before read-only inspection");
            }
            if let Some(context) = &self.context {
                context.revalidate()?;
            }
            return Ok(None);
        }
        let lock = self.lock_existing()?;
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        let auth_binding = authenticator.binding().clone();
        let snapshot = AuthenticatedSnapshotStore::<
            ManagedSnapshotSpec,
            AuthenticatedManagedState,
        >::read_existing_current(authenticator, MANAGED_LOGICAL_ID)?;
        self.validate_authenticated_snapshot(&snapshot, &auth_binding)?;
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        crate::state_migration::verify_legacy_retirement_existing::<ManagedSnapshotSpec>(
            &authenticator,
            "managed_worktrees",
            "managed_worktrees.json",
            snapshot.generation,
        )?;
        self.verify_lock(&lock)?;
        Ok(Some(snapshot.value.registry))
    }

    fn try_acquire_shared_worktree_read_lock(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<(KernelStateLock, ManagedProcessLease)> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_shared_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_shared(&lease_name, lock.path())?;
        Ok((lock, process_lease))
    }

    fn try_acquire_exclusive_worktree_write_lock(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<(KernelStateLock, ManagedProcessLease)> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok((lock, process_lease))
    }

    fn try_acquire_worktree_removal_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedWorktreeRemovalLease> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok(ManagedWorktreeRemovalLease {
            name: name.to_string(),
            incarnation_generation: incarnation.generation,
            incarnation_nonce: incarnation.nonce,
            _lock: lock,
            _process_lease: process_lease,
        })
    }

    fn try_acquire_worktree_create_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedWorktreeCreateLease> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        let lock = KernelStateLock::try_acquire_exclusive_direct(&self.state_root, &lease_name)?;
        let process_lease = ManagedProcessLease::acquire_exclusive(&lease_name, lock.path())?;
        Ok(ManagedWorktreeCreateLease {
            name: name.to_string(),
            incarnation_generation: incarnation.generation,
            incarnation_nonce: incarnation.nonce,
            _lock: lock,
            _process_lease: process_lease,
        })
    }

    /// `Busy` means checkout still owns the create lease. `Admitted(None)` means
    /// no lease file exists. `Admitted(Some)` holds a free lease file until
    /// recovery of this operation finishes.
    fn admit_create_recovery(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<CreateRecoveryAdmission> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(CreateRecoveryAdmission::Busy);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Busy => Ok(CreateRecoveryAdmission::Busy),
            ExistingExclusiveLock::Missing => Ok(CreateRecoveryAdmission::Admitted(None)),
            ExistingExclusiveLock::Acquired(kernel_lock) => {
                let process_lease =
                    match ManagedProcessLease::acquire_exclusive(&lease_name, kernel_lock.path()) {
                        Ok(process_lease) => process_lease,
                        Err(error) => {
                            drop(kernel_lock);
                            if ManagedProcessLease::is_active(&lease_name) {
                                return Ok(CreateRecoveryAdmission::Busy);
                            }
                            return Err(error);
                        }
                    };
                Ok(CreateRecoveryAdmission::Admitted(Some(Box::new(
                    ManagedWorktreeCreateLease {
                        name: name.to_string(),
                        incarnation_generation: incarnation.generation,
                        incarnation_nonce: incarnation.nonce,
                        _lock: kernel_lock,
                        _process_lease: process_lease,
                    },
                ))))
            }
        }
    }

    fn worktree_has_active_execution_lease(
        &self,
        registry_lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<bool> {
        let incarnation = self.active_incarnation(registry_lock, name)?;
        let lease_name = managed_worktree_lease_name(name, &incarnation)?;
        if ManagedProcessLease::is_active(&lease_name) {
            return Ok(true);
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &lease_name)?
        {
            ExistingExclusiveLock::Missing => Ok(false),
            ExistingExclusiveLock::Busy => Ok(true),
            ExistingExclusiveLock::Acquired(_lock) => Ok(false),
        }
    }

    fn load(&self, lock: &ManagedWorktreeRegistryLock) -> Result<ManagedWorktreeRegistry> {
        self.verify_lock(lock)?;
        let result = self
            .ensure_authenticated_state(lock)
            .map(|store| store.current().value.registry.clone());
        finish_with_registry_lock_verification(result, self.verify_lock(lock))
    }

    fn save(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        registry: &mut ManagedWorktreeRegistry,
    ) -> Result<()> {
        self.verify_lock(lock)?;
        run_managed_registry_after_precheck_hook();
        let result = (|| -> Result<()> {
            self.verify_lock(lock)?;
            normalize_managed_registry(registry, &self.repository)?;
            let mut store = self.ensure_authenticated_state(lock)?;
            let mut incarnations = store.current().value.incarnations.clone();
            let retired_incarnations = reconcile_managed_incarnations(&mut incarnations, registry)?;
            let mut retired_leases = store.current().value.retired_leases.clone();
            self.queue_retired_leases(&retired_incarnations, &incarnations, &mut retired_leases)?;
            let revision = store
                .current()
                .value
                .snapshot_revision
                .checked_add(1)
                .context("authenticated managed registry revision exhausted")?;
            let value = AuthenticatedManagedState {
                version: 1,
                snapshot_revision: revision,
                repository: store.current().value.repository.clone(),
                registry: registry.clone(),
                incarnations,
                retired_leases,
            };
            self.verify_lock(lock)?;
            if revision % 4_096 == 0 {
                let authenticator = repository_authenticator_key_only(&self.repo_path)?;
                store = store.rollover(authenticator, revision, value)?;
            } else {
                store.commit(revision, value)?;
            }
            store = self.scavenge_retired_leases(store, lock)?;
            self.validate_authenticated_state(&store)?;
            self.finalize_legacy_retirement(&store, lock)?;
            self.verify_lock(lock)
        })();
        finish_with_registry_lock_verification(result, self.verify_lock(lock))
    }

    fn verify_lock(&self, lock: &ManagedWorktreeRegistryLock) -> Result<()> {
        if let Some(context) = &self.context {
            context.revalidate()?;
        }
        if lock.root_identity != *self.state_root.identity() {
            bail!("managed worktree registry lock belongs to a different state root");
        }
        lock.lock.verify(&self.state_root)
    }

    fn empty_registry(&self) -> ManagedWorktreeRegistry {
        ManagedWorktreeRegistry {
            version: MANAGED_WORKTREE_REGISTRY_VERSION,
            checksum: String::new(),
            repository: self.repository.clone(),
            records: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }

    fn ensure_authenticated_state(
        &self,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        if self
            .state_root
            .direct_child_exists(ManagedSnapshotSpec::ROOT_NAME)?
        {
            let authenticator = repository_authenticator_key_only(&self.repo_path)?;
            if AuthenticatedSnapshotStore::<ManagedSnapshotSpec, AuthenticatedManagedState>::initialized(
                &authenticator,
                MANAGED_LOGICAL_ID,
            )? {
                let store = AuthenticatedSnapshotStore::open_instance(
                    authenticator,
                    MANAGED_LOGICAL_ID,
                )?;
                let store = self.scavenge_retired_leases(store, lock)?;
                self.validate_authenticated_state(&store)?;
                self.finalize_legacy_retirement(&store, lock)?;
                self.verify_lock(lock)?;
                return Ok(store);
            }
        }
        let preparation = prepare_legacy_retirement::<ManagedSnapshotSpec>(
            &self.repo_path,
            "managed_worktrees",
            "managed_worktrees.json",
            LEGACY_RETIREMENT_DOMAIN,
            &|| self.verify_lock(lock),
        )?;
        let (adoption, writer) = preparation.into_parts();
        let mut registry = match adoption {
            LegacyAdoption::Missing => self.empty_registry(),
            LegacyAdoption::Present(bytes) => {
                let registry: ManagedWorktreeRegistry = serde_json::from_slice(&bytes)
                    .context("signed legacy managed worktree registry is malformed")?;
                if registry.version != MANAGED_WORKTREE_REGISTRY_VERSION
                    || registry.repository != self.repository
                    || registry.checksum != managed_registry_checksum(&registry)?
                {
                    bail!("signed legacy managed registry failed repository/checksum validation");
                }
                if !registry.operations.is_empty() {
                    bail!("legacy managed registry contains in-flight operations; complete or recover them with the old binary before authenticated adoption");
                }
                registry
            }
        };
        normalize_managed_registry(&mut registry, &self.repository)?;
        let mut incarnations = BTreeMap::new();
        let retired = reconcile_managed_incarnations(&mut incarnations, &registry)?;
        if !retired.is_empty() {
            bail!("new authenticated managed state unexpectedly retired an incarnation");
        }
        let initial = AuthenticatedManagedState {
            version: 1,
            snapshot_revision: 1,
            repository: writer.authenticator().binding().clone(),
            registry,
            incarnations,
            retired_leases: BTreeMap::new(),
        };
        let store = AuthenticatedSnapshotStore::create(
            writer.into_authenticator()?,
            MANAGED_LOGICAL_ID,
            1,
            initial,
        )?;
        self.validate_authenticated_state(&store)?;
        self.finalize_legacy_retirement(&store, lock)?;
        self.verify_lock(lock)?;
        Ok(store)
    }

    fn open_authenticated_state(
        &self,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        let authenticator = repository_authenticator_key_only(&self.repo_path)?;
        let store = AuthenticatedSnapshotStore::open_instance(authenticator, MANAGED_LOGICAL_ID)?;
        let store = self.scavenge_retired_leases(store, lock)?;
        self.validate_authenticated_state(&store)?;
        self.finalize_legacy_retirement(&store, lock)?;
        self.verify_lock(lock)?;
        Ok(store)
    }

    fn validate_authenticated_state(
        &self,
        store: &AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
    ) -> Result<()> {
        let snapshot = store.current();
        self.validate_authenticated_snapshot(snapshot, &store.identity().repository)
    }

    fn validate_authenticated_snapshot(
        &self,
        snapshot: &AuthenticatedSnapshot<AuthenticatedManagedState>,
        repository_binding: &RepositoryAuthBinding,
    ) -> Result<()> {
        if snapshot.value.version != 1
            || snapshot.value.snapshot_revision != snapshot.generation
            || snapshot.value.snapshot_revision != snapshot.token
            || snapshot.value.repository != *repository_binding
        {
            bail!("authenticated managed registry binding or revision is inconsistent");
        }
        if snapshot.value.registry.repository != self.repository
            || snapshot.value.registry.version != MANAGED_WORKTREE_REGISTRY_VERSION
            || snapshot.value.registry.checksum
                != managed_registry_checksum(&snapshot.value.registry)?
        {
            bail!("authenticated managed registry repository/checksum binding is inconsistent");
        }
        validate_registry_bounds(&snapshot.value.registry)?;
        validate_managed_incarnations(&snapshot.value.incarnations, &snapshot.value.registry)?;
        validate_retired_managed_leases(
            &snapshot.value.retired_leases,
            &snapshot.value.incarnations,
        )
    }

    fn finalize_legacy_retirement(
        &self,
        store: &AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<()> {
        finalize_legacy_retirement::<ManagedSnapshotSpec>(
            &self.repo_path,
            "managed_worktrees",
            "managed_worktrees.json",
            LEGACY_RETIREMENT_DOMAIN,
            store.identity(),
            store.current().generation,
            &|| self.verify_lock(lock),
        )
    }

    fn active_incarnation(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        name: &str,
    ) -> Result<ManagedIncarnation> {
        let store = self.open_authenticated_state(lock)?;
        let incarnation = store
            .current()
            .value
            .incarnations
            .get(name)
            .filter(|incarnation| incarnation.active)
            .cloned()
            .with_context(|| {
                format!("managed worktree '{name}' has no active signed incarnation")
            })?;
        Ok(incarnation)
    }

    fn verify_authenticated_registry(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        registry: &ManagedWorktreeRegistry,
    ) -> Result<()> {
        self.verify_lock(lock)?;
        let store = self.open_authenticated_state(lock)?;
        if &store.current().value.registry != registry {
            bail!("managed worktree registry changed since its authenticated destructive precheck");
        }
        self.verify_lock(lock)
    }

    fn verify_removal_lease_current(
        &self,
        lock: &ManagedWorktreeRegistryLock,
        lease: &ManagedWorktreeRemovalLease,
    ) -> Result<()> {
        let incarnation = self.active_incarnation(lock, &lease.name)?;
        if incarnation.generation != lease.incarnation_generation
            || incarnation.nonce != lease.incarnation_nonce
        {
            bail!("managed worktree removal lease belongs to a stale incarnation");
        }
        Ok(())
    }

    fn queue_retired_leases(
        &self,
        retired: &[(String, ManagedIncarnation)],
        active: &BTreeMap<String, ManagedIncarnation>,
        queue: &mut BTreeMap<String, FileIdentity>,
    ) -> Result<()> {
        for (name, incarnation) in retired {
            let lease_name = managed_worktree_lease_name(name, incarnation)?;
            let lease_name = lease_name
                .into_string()
                .map_err(|_| anyhow::anyhow!("managed worktree lease name is not UTF-8"))?;
            if active.iter().any(|(active_name, active_incarnation)| {
                managed_worktree_lease_name(active_name, active_incarnation)
                    .ok()
                    .is_some_and(|candidate| candidate == OsStr::new(&lease_name))
            }) {
                bail!("retired managed lease collides with an active incarnation");
            }
            let path = self.state_root.direct_child(&lease_name)?;
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    let identity = identity_for_path(&path)?;
                    if queue.insert(lease_name, identity).is_some() {
                        bail!("managed worktree retired lease was queued twice");
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("failed to inspect retired lease file"),
            }
        }
        validate_retired_managed_leases(queue, active)
    }

    fn scavenge_retired_leases(
        &self,
        mut store: AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>,
        lock: &ManagedWorktreeRegistryLock,
    ) -> Result<AuthenticatedSnapshotStore<ManagedSnapshotSpec, AuthenticatedManagedState>> {
        self.verify_lock(lock)?;
        let active = store.current().value.incarnations.clone();
        let mut queue = store.current().value.retired_leases.clone();
        validate_retired_managed_leases(&queue, &active)?;
        let mut cleaned = false;
        for (name, expected_identity) in store.current().value.retired_leases.clone() {
            let acquired =
                KernelStateLock::try_acquire_existing_exclusive_direct(&self.state_root, &name)
                    .context("failed to inspect retired managed lease")?;
            match acquired {
                ExistingExclusiveLock::Busy => continue,
                ExistingExclusiveLock::Missing => {
                    queue.remove(&name);
                    cleaned = true;
                }
                ExistingExclusiveLock::Acquired(lease) => {
                    if lease.identity() != &expected_identity {
                        bail!("retired managed lease path has a foreign or rebound identity");
                    }
                    lease.unlink_exact_direct(&self.state_root)?;
                    queue.remove(&name);
                    cleaned = true;
                }
            }
        }
        if !cleaned {
            return Ok(store);
        }
        let revision = store
            .current()
            .value
            .snapshot_revision
            .checked_add(1)
            .context("authenticated managed registry revision exhausted")?;
        let mut value = store.current().value.clone();
        value.snapshot_revision = revision;
        value.retired_leases = queue;
        self.verify_lock(lock)?;
        if revision % 4_096 == 0 {
            let authenticator = repository_authenticator_key_only(&self.repo_path)?;
            store = store.rollover(authenticator, revision, value)?;
        } else {
            store.commit(revision, value)?;
        }
        self.verify_lock(lock)?;
        Ok(store)
    }
}

fn finish_with_registry_lock_verification<T>(
    result: Result<T>,
    verification: Result<()>,
) -> Result<T> {
    match (result, verification) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(lock_error)) => Err(lock_error),
        (Err(error), Err(lock_error)) => Err(error.context(format!(
            "operation also lost its managed registry lock-path binding: {lock_error:#}"
        ))),
    }
}

#[cfg(test)]
thread_local! {
    static MANAGED_REGISTRY_AFTER_PRECHECK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, unix))]
fn set_managed_registry_after_precheck_hook(hook: impl FnOnce() + 'static) {
    MANAGED_REGISTRY_AFTER_PRECHECK_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_managed_registry_after_precheck_hook() {
    let hook = MANAGED_REGISTRY_AFTER_PRECHECK_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_managed_registry_after_precheck_hook() {}

#[cfg(test)]
thread_local! {
    static CREATE_CHECKOUT_GAP_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, unix))]
fn set_create_checkout_gap_hook(hook: impl FnOnce() + 'static) {
    CREATE_CHECKOUT_GAP_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_create_checkout_gap_hook() {
    let hook = CREATE_CHECKOUT_GAP_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn run_create_checkout_gap_hook() {}

#[cfg(test)]
struct CreateCheckoutGapHookGuard;

#[cfg(test)]
impl Drop for CreateCheckoutGapHookGuard {
    fn drop(&mut self) {
        CREATE_CHECKOUT_GAP_HOOK.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

/// Registry lock plus the snapshot loaded under it.
#[must_use = "the registry lock must be held for the following authenticated save"]
struct LockedCreateRegistry {
    lock: ManagedWorktreeRegistryLock,
    registry: ManagedWorktreeRegistry,
}

/// Durable create subject checked around an off-lock cleanliness scan.
///
/// Only this subject is compared. Unrelated registry entries are left in place.
enum CreateCheckpoint {
    Operation {
        expected_operation: Box<ManagedWorktreeOperation>,
        expected_record: Option<ManagedWorktreeBinding>,
    },
    /// `creation_lock_pending` record and no operation for that agent.
    PendingLock {
        expected_binding: ManagedWorktreeBinding,
    },
}

enum CreateRegistryContext<'a> {
    Borrowed {
        lock: &'a ManagedWorktreeRegistryLock,
        registry: &'a mut ManagedWorktreeRegistry,
    },
    Owned {
        state: Option<Box<LockedCreateRegistry>>,
        owner: &'a ManagedWorktreeCreateLease,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CreateCleanlinessGapPhase {
    Operation(ManagedWorktreeOperationPhase),
    PendingCreationLock,
}

#[cfg(test)]
type CreateCleanlinessGapHook = (CreateCleanlinessGapPhase, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    static CREATE_CLEANLINESS_GAP_HOOK: std::cell::RefCell<Option<CreateCleanlinessGapHook>> =
        const { std::cell::RefCell::new(None) };
    static CREATE_CLEANLINESS_GAP_IN_HOOK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
fn set_create_cleanliness_gap_hook(
    phase: CreateCleanlinessGapPhase,
    hook: impl FnOnce() + 'static,
) {
    CREATE_CLEANLINESS_GAP_HOOK.with(|slot| *slot.borrow_mut() = Some((phase, Box::new(hook))));
}

#[cfg(test)]
struct CreateCleanlinessGapHookGuard;

#[cfg(test)]
impl Drop for CreateCleanlinessGapHookGuard {
    fn drop(&mut self) {
        CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.set(false));
    }
}

fn fire_create_cleanliness_gap_hook(phase: CreateCleanlinessGapPhase) {
    #[cfg(test)]
    {
        if CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.get()) {
            return;
        }
        let hook = CREATE_CLEANLINESS_GAP_HOOK.with(|slot| {
            let matched = slot
                .borrow()
                .as_ref()
                .is_some_and(|(hook_phase, _)| *hook_phase == phase);
            if matched {
                slot.borrow_mut().take().map(|(_, hook)| hook)
            } else {
                None
            }
        });
        if let Some(hook) = hook {
            CREATE_CLEANLINESS_GAP_IN_HOOK.with(|flag| flag.set(true));
            let _guard = CreateCleanlinessGapHookGuard;
            hook();
        }
    }
    #[cfg(not(test))]
    {
        let _ = phase;
    }
}

fn create_checkpoint_name(checkpoint: &CreateCheckpoint) -> &str {
    match checkpoint {
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => expected_operation.name.as_str(),
        CreateCheckpoint::PendingLock { expected_binding } => expected_binding.name.as_str(),
    }
}

struct CreateLeaseIdentity {
    name: String,
    generation: u64,
    nonce: String,
}

struct CreateCleanWitness {
    path_identity: FileIdentity,
    metadata: StagedWorktreeMetadata,
}

struct CreateCleanScan {
    phase: CreateCleanlinessGapPhase,
    checkpoint: CreateCheckpoint,
    path: PathBuf,
    branch: String,
    oid: Oid,
}

impl<'a> CreateRegistryContext<'a> {
    fn is_owned(&self) -> bool {
        matches!(self, Self::Owned { .. })
    }

    fn lease_identity(&self) -> Option<CreateLeaseIdentity> {
        match self {
            Self::Owned { owner, .. } => Some(CreateLeaseIdentity {
                name: owner.name.clone(),
                generation: owner.incarnation_generation,
                nonce: owner.incarnation_nonce.clone(),
            }),
            Self::Borrowed { .. } => None,
        }
    }

    fn registry_mut(&mut self) -> Result<&mut ManagedWorktreeRegistry> {
        match self {
            Self::Borrowed { registry, .. } => Ok(*registry),
            Self::Owned { state, .. } => Ok(&mut state
                .as_mut()
                .context("owned create registry lock is empty")?
                .registry),
        }
    }

    fn verify_registry(&self, store: &ManagedWorktreeRegistryStore) -> Result<()> {
        match self {
            Self::Borrowed { lock, registry } => {
                store.verify_authenticated_registry(lock, registry)
            }
            Self::Owned { state, .. } => {
                let state = state
                    .as_ref()
                    .context("owned create registry lock is empty")?;
                store.verify_authenticated_registry(&state.lock, &state.registry)
            }
        }
    }

    fn save_registry(&mut self, store: &ManagedWorktreeRegistryStore) -> Result<()> {
        match self {
            Self::Borrowed { lock, registry } => store.save(lock, registry),
            Self::Owned { state, .. } => {
                let state = state
                    .as_mut()
                    .context("owned create registry lock is empty")?;
                store.save(&state.lock, &mut state.registry)
            }
        }
    }

    fn with_locked_registry<T>(
        &self,
        body: impl FnOnce(&ManagedWorktreeRegistryLock, &ManagedWorktreeRegistry) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Borrowed { lock, registry } => body(lock, registry),
            Self::Owned { state, .. } => {
                let state = state
                    .as_ref()
                    .context("owned create registry lock is empty")?;
                body(&state.lock, &state.registry)
            }
        }
    }

    fn scan_create_cleanliness<'repo>(
        &mut self,
        repo: &'repo Repository,
        store: &ManagedWorktreeRegistryStore,
        scan: CreateCleanScan,
        cleanliness: CreationCleanliness<'_>,
        branch_guard: Option<Transaction<'repo>>,
    ) -> Result<Option<Transaction<'repo>>> {
        require_scan_branch_target(&scan)?;
        self.verify_registry(store)?;
        let Some(lease) = self.lease_identity() else {
            verify_worktree_clean_at(&scan.path, &scan.branch, scan.oid, cleanliness, None)?;
            return Ok(branch_guard);
        };
        self.with_locked_registry(|lock, registry| {
            authenticate_create_checkpoint(registry, &scan.checkpoint)?;
            authenticate_create_lease(
                store,
                lock,
                &lease,
                create_checkpoint_name(&scan.checkpoint),
            )
        })?;
        let witness = capture_create_clean_witness(
            &store.repository,
            create_checkpoint_name(&scan.checkpoint),
            &scan.branch,
            &scan.path,
        )?;
        require_scan_path_identity(&scan.checkpoint, &scan.path, &witness.path_identity)?;
        let LockedCreateRegistry {
            lock,
            registry: stale_registry,
        } = match self {
            Self::Owned { state, .. } => *state
                .take()
                .context("owned create registry lock is empty")?,
            Self::Borrowed { .. } => {
                bail!("borrowed create recovery cannot drop its registry lock")
            }
        };
        drop(stale_registry);
        drop(lock);
        fire_create_cleanliness_gap_hook(scan.phase);
        verify_worktree_clean_at(&scan.path, &scan.branch, scan.oid, cleanliness, None)?;
        drop(branch_guard);
        let lock = store.lock()?;
        let registry = store.load(&lock)?;
        let branch_guard = Some(lock_branch_reference(repo, &scan.branch)?);
        let subject = create_checkpoint_name(&scan.checkpoint).to_string();
        authenticate_create_checkpoint(&registry, &scan.checkpoint)?;
        authenticate_create_lease(store, &lock, &lease, &subject)?;
        let current =
            capture_create_clean_witness(&store.repository, &subject, &scan.branch, &scan.path)?;
        if current.path_identity != witness.path_identity || current.metadata != witness.metadata {
            bail!("worktree '{subject}' changed during off-lock cleanliness");
        }
        require_scan_path_identity(&scan.checkpoint, &scan.path, &current.path_identity)?;
        verify_local_branch_oid(repo, &scan.branch, scan.oid)?;
        match &scan.checkpoint {
            CreateCheckpoint::Operation {
                expected_operation, ..
            } => {
                if verify_create_branch_exact(repo, expected_operation)? != scan.oid {
                    bail!(
                        "create operation '{}' branch ownership changed during off-lock cleanliness",
                        expected_operation.name
                    );
                }
                let root = SafeRoot::open_existing(&expected_operation.root)?;
                if root.identity() != &expected_operation.root_identity
                    || root.direct_child(&expected_operation.name)? != expected_operation.path
                {
                    bail!(
                        "create operation '{}' root/path binding changed during off-lock cleanliness",
                        expected_operation.name
                    );
                }
                if matches!(
                    expected_operation.phase,
                    ManagedWorktreeOperationPhase::CreateStaged
                        | ManagedWorktreeOperationPhase::CreateObserved
                ) {
                    ensure_creation_worktree_locked(repo, &expected_operation.name)?;
                }
                allow_recorded_gitdir_after_final_rename(
                    expected_operation,
                    &store.repository,
                    &scan.path,
                    &scan.branch,
                )?;
            }
            CreateCheckpoint::PendingLock { expected_binding } => {
                let verified = verify_managed_worktree_binding(
                    repo,
                    &store.repository,
                    expected_binding,
                    false,
                )?;
                if verified.path != scan.path || verified.branch_oid != scan.oid {
                    bail!(
                        "pending creation lock '{}' no longer matches its cleanliness target",
                        expected_binding.name
                    );
                }
            }
        }
        if let Self::Owned { state, .. } = self {
            *state = Some(Box::new(LockedCreateRegistry { lock, registry }));
        }
        Ok(branch_guard)
    }
}

fn authenticate_create_checkpoint(
    registry: &ManagedWorktreeRegistry,
    checkpoint: &CreateCheckpoint,
) -> Result<()> {
    match checkpoint {
        CreateCheckpoint::Operation {
            expected_operation,
            expected_record,
        } => {
            if registry.operations.get(&expected_operation.name)
                != Some(expected_operation.as_ref())
            {
                bail!(
                    "create operation '{}' changed around off-lock cleanliness",
                    expected_operation.name
                );
            }
            match expected_record {
                Some(expected) if expected.name == expected_operation.name => {
                    if registry.records.get(&expected_operation.name) != Some(expected) {
                        bail!(
                            "create record '{}' changed around off-lock cleanliness",
                            expected_operation.name
                        );
                    }
                }
                Some(_) => bail!(
                    "create record '{}' does not belong to its operation",
                    expected_operation.name
                ),
                None => {
                    if registry.records.contains_key(&expected_operation.name) {
                        bail!(
                            "create operation '{}' gained a record around off-lock cleanliness",
                            expected_operation.name
                        );
                    }
                }
            }
        }
        CreateCheckpoint::PendingLock { expected_binding } => {
            if !expected_binding.creation_lock_pending {
                bail!(
                    "pending creation lock for '{}' is not pending",
                    expected_binding.name
                );
            }
            if registry.operations.contains_key(&expected_binding.name) {
                bail!(
                    "pending creation lock '{}' has an operation",
                    expected_binding.name
                );
            }
            if registry.records.get(&expected_binding.name) != Some(expected_binding) {
                bail!(
                    "pending creation lock '{}' changed around off-lock cleanliness",
                    expected_binding.name
                );
            }
        }
    }
    Ok(())
}

fn authenticate_create_lease(
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    lease: &CreateLeaseIdentity,
    subject: &str,
) -> Result<()> {
    if lease.name != subject {
        bail!("create lease '{}' does not own '{subject}'", lease.name);
    }
    let incarnation = store.active_incarnation(lock, &lease.name)?;
    if !incarnation.active
        || incarnation.generation != lease.generation
        || incarnation.nonce != lease.nonce
    {
        bail!(
            "create lease for '{}' does not match the authenticated incarnation",
            lease.name
        );
    }
    Ok(())
}

fn capture_create_clean_witness(
    repository: &ManagedRepositoryBinding,
    name: &str,
    branch: &str,
    path: &Path,
) -> Result<CreateCleanWitness> {
    Ok(CreateCleanWitness {
        path_identity: identity_for_path(path)?,
        metadata: capture_staged_worktree_metadata(repository, name, branch, path)?,
    })
}

fn require_scan_branch_target(scan: &CreateCleanScan) -> Result<()> {
    match &scan.checkpoint {
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => {
            if scan.phase != CreateCleanlinessGapPhase::Operation(expected_operation.phase) {
                bail!(
                    "cleanliness phase is not create operation '{}' phase",
                    expected_operation.name
                );
            }
            if expected_operation.branch != scan.branch {
                bail!(
                    "cleanliness branch '{}' is not create operation '{}'",
                    scan.branch,
                    expected_operation.branch
                );
            }
            if expected_create_branch_oid(expected_operation)? != scan.oid {
                bail!(
                    "cleanliness OID {} is not the owned branch OID for '{}'",
                    scan.oid,
                    expected_operation.name
                );
            }
            let bound = expected_operation.path == scan.path
                || expected_operation.staging_path.as_deref() == Some(scan.path.as_path())
                || expected_operation
                    .binding
                    .as_ref()
                    .is_some_and(|binding| binding.path == scan.path);
            if !bound {
                bail!(
                    "cleanliness path {} is not bound to create operation '{}'",
                    scan.path.display(),
                    expected_operation.name
                );
            }
        }
        CreateCheckpoint::PendingLock { expected_binding } => {
            if scan.phase != CreateCleanlinessGapPhase::PendingCreationLock {
                bail!(
                    "cleanliness phase is not the pending creation lock for '{}'",
                    expected_binding.name
                );
            }
            if expected_binding.path != scan.path || expected_binding.branch != scan.branch {
                bail!(
                    "cleanliness target is not the pending worktree for '{}'",
                    expected_binding.name
                );
            }
            let created = Oid::from_str(&expected_binding.created_branch_oid)
                .context("pending creation-lock branch OID is malformed")?;
            if created != scan.oid {
                bail!(
                    "cleanliness OID {} is not the recorded branch OID for '{}'",
                    scan.oid,
                    expected_binding.name
                );
            }
        }
    }
    Ok(())
}

fn require_scan_path_identity(
    checkpoint: &CreateCheckpoint,
    path: &Path,
    identity: &FileIdentity,
) -> Result<()> {
    match checkpoint {
        CreateCheckpoint::PendingLock { expected_binding } => {
            if path != expected_binding.path || identity != &expected_binding.path_identity {
                bail!(
                    "pending worktree '{}' identity changed",
                    expected_binding.name
                );
            }
        }
        CreateCheckpoint::Operation {
            expected_operation, ..
        } => {
            if path == expected_operation.path {
                let staged = expected_operation
                    .staged_path_identity
                    .as_ref()
                    .context("final create path has no staged worktree identity")?;
                if identity != staged {
                    bail!(
                        "final worktree '{}' is not the staged worktree identity",
                        expected_operation.name
                    );
                }
            } else if expected_operation.staging_path.as_deref() == Some(path) {
                if let Some(staged) = expected_operation.staged_path_identity.as_ref() {
                    if identity != staged {
                        bail!(
                            "staged worktree '{}' identity changed",
                            expected_operation.name
                        );
                    }
                }
            } else {
                bail!(
                    "cleanliness path {} is not bound to create operation '{}'",
                    path.display(),
                    expected_operation.name
                );
            }
        }
    }
    Ok(())
}

fn allow_recorded_gitdir_after_final_rename(
    operation: &ManagedWorktreeOperation,
    repository: &ManagedRepositoryBinding,
    path: &Path,
    branch: &str,
) -> Result<()> {
    let Some(recorded) = operation.staged_metadata.as_ref() else {
        return Ok(());
    };
    let on_final_path = path == operation.path.as_path();
    let staging_gone = match operation.staging_path.as_ref() {
        Some(staging) => !path_entry_exists(staging)?,
        None => true,
    };
    if verify_staged_worktree_metadata(
        recorded,
        repository,
        branch,
        path,
        operation.staging_path.as_deref(),
        operation.relative_paths && on_final_path && staging_gone,
    )? {
        return Ok(());
    }
    if on_final_path && staging_gone {
        verify_gitdir_backlinks(
            &path.join(".git"),
            &recorded.metadata_dir,
            &recorded.metadata_dir.join("gitdir"),
            path,
        )?;
        return Ok(());
    }
    bail!(
        "create operation '{}' staged gitdir changed outside the final-path rewrite",
        operation.name
    )
}

fn managed_worktree_lease_name(name: &str, incarnation: &ManagedIncarnation) -> Result<OsString> {
    let normalized = normalize_agent_id(name)?;
    if normalized != name {
        bail!("managed worktree lease name is not canonical");
    }
    validate_managed_incarnation(incarnation)?;
    Ok(OsString::from(format!(
        "managed-worktree-{name}-{}-{}.execution.lock",
        incarnation.generation, incarnation.nonce
    )))
}

fn normalize_managed_registry(
    registry: &mut ManagedWorktreeRegistry,
    repository: &ManagedRepositoryBinding,
) -> Result<()> {
    registry.version = MANAGED_WORKTREE_REGISTRY_VERSION;
    registry.repository = repository.clone();
    validate_registry_bounds(registry)?;
    registry.checksum = managed_registry_checksum(registry)?;
    let bytes = serde_json::to_vec(registry)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANAGED_REGISTRY_BYTES {
        bail!("managed worktree registry exceeds its serialized size limit");
    }
    Ok(())
}

fn reconcile_managed_incarnations(
    incarnations: &mut BTreeMap<String, ManagedIncarnation>,
    registry: &ManagedWorktreeRegistry,
) -> Result<Vec<(String, ManagedIncarnation)>> {
    let active = registry
        .records
        .keys()
        .chain(registry.operations.keys())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let retired_names = incarnations
        .keys()
        .filter(|name| !active.contains(*name))
        .cloned()
        .collect::<Vec<_>>();
    let mut retired = Vec::with_capacity(retired_names.len());
    for name in retired_names {
        let incarnation = incarnations
            .remove(&name)
            .context("managed worktree incarnation disappeared during pruning")?;
        retired.push((name, incarnation));
    }
    for name in active {
        match incarnations.get_mut(&name) {
            Some(incarnation) if incarnation.active => {}
            Some(_) => bail!("active managed incarnation is marked inactive"),
            None => {
                incarnations.insert(
                    name,
                    ManagedIncarnation {
                        generation: 1,
                        nonce: random_identifier()?,
                        active: true,
                    },
                );
            }
        }
    }
    validate_managed_incarnations(incarnations, registry)?;
    Ok(retired)
}

fn validate_managed_incarnation(incarnation: &ManagedIncarnation) -> Result<()> {
    if incarnation.generation == 0
        || incarnation.nonce.len() != 64
        || !incarnation
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("managed worktree incarnation is malformed");
    }
    Ok(())
}

fn validate_managed_incarnations(
    incarnations: &BTreeMap<String, ManagedIncarnation>,
    registry: &ManagedWorktreeRegistry,
) -> Result<()> {
    if incarnations.len() > MAX_MANAGED_RECORDS.saturating_add(MAX_MANAGED_OPERATIONS) {
        bail!("managed worktree incarnation registry exceeds its bound");
    }
    for (name, incarnation) in incarnations {
        if normalize_agent_id(name)? != *name {
            bail!("managed worktree incarnation key is not canonical");
        }
        validate_managed_incarnation(incarnation)?;
        let expected_active =
            registry.records.contains_key(name) || registry.operations.contains_key(name);
        if !incarnation.active || !expected_active {
            bail!("managed worktree incarnation activity does not match the signed registry");
        }
    }
    for name in registry.records.keys().chain(registry.operations.keys()) {
        if !incarnations
            .get(name)
            .is_some_and(|incarnation| incarnation.active)
        {
            bail!("signed managed registry entry has no active incarnation");
        }
    }
    Ok(())
}

fn validate_retired_managed_leases(
    leases: &BTreeMap<String, FileIdentity>,
    active: &BTreeMap<String, ManagedIncarnation>,
) -> Result<()> {
    if leases.len() > MAX_MANAGED_RECORDS.saturating_add(MAX_MANAGED_OPERATIONS) {
        bail!("retired managed lease cleanup queue exceeds its bound");
    }
    let active_names = active
        .iter()
        .map(|(name, incarnation)| managed_worktree_lease_name(name, incarnation))
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    for (name, identity) in leases {
        let parsed = parse_managed_worktree_lease_name(name)?;
        if active_names.contains(OsStr::new(name))
            || identity.device == 0
            || identity.file == 0
            || parsed.0.is_empty()
        {
            bail!("retired managed lease cleanup entry is malformed or active");
        }
    }
    Ok(())
}

fn parse_managed_worktree_lease_name(name: &str) -> Result<(String, ManagedIncarnation)> {
    let body = name
        .strip_prefix("managed-worktree-")
        .and_then(|value| value.strip_suffix(".execution.lock"))
        .context("retired managed lease name is not canonical")?;
    let (prefix, nonce) = body
        .rsplit_once('-')
        .context("retired managed lease nonce is missing")?;
    let (agent_id, generation) = prefix
        .rsplit_once('-')
        .context("retired managed lease generation is missing")?;
    let generation = generation
        .parse::<u64>()
        .context("retired managed lease generation is malformed")?;
    let incarnation = ManagedIncarnation {
        generation,
        nonce: nonce.to_string(),
        active: true,
    };
    if managed_worktree_lease_name(agent_id, &incarnation)?.to_str() != Some(name) {
        bail!("retired managed lease name is not canonical");
    }
    Ok((agent_id.to_string(), incarnation))
}

fn managed_registry_checksum(registry: &ManagedWorktreeRegistry) -> Result<String> {
    let payload = serde_json::to_vec(&(
        registry.version,
        &registry.repository,
        &registry.records,
        &registry.operations,
    ))
    .context("failed to encode managed worktree registry checksum payload")?;
    Ok(stable_checksum(&payload))
}

fn validate_registry_bounds(registry: &ManagedWorktreeRegistry) -> Result<()> {
    if registry.records.len() > MAX_MANAGED_RECORDS {
        bail!(
            "managed worktree registry has {} records, exceeding its limit of {MAX_MANAGED_RECORDS}",
            registry.records.len()
        );
    }
    if registry.operations.len() > MAX_MANAGED_OPERATIONS {
        bail!(
            "managed worktree registry has {} operations, exceeding its limit of {MAX_MANAGED_OPERATIONS}",
            registry.operations.len()
        );
    }
    for (name, binding) in &registry.records {
        if normalize_agent_id(name)? != *name || binding.name != *name {
            bail!("managed worktree registry record key/name is not canonical");
        }
        validate_branch_name(&binding.branch)?;
    }
    for (name, operation) in &registry.operations {
        if normalize_agent_id(name)? != *name || operation.name != *name {
            bail!("managed worktree registry operation key/name is not canonical");
        }
        validate_branch_name(&operation.branch)?;
        if let Some(checksum) = operation.gc_dirtiness_checksum.as_deref() {
            if operation.kind != ManagedWorktreeOperationKind::Remove
                || checksum.len() > 128
                || !checksum.starts_with("maco-v1-")
                || !checksum.bytes().all(|byte| byte.is_ascii_graphic())
                || operation.removal_safety.is_some()
            {
                bail!("managed worktree operation has invalid legacy GC safety state");
            }
        }
        if let Some(safety) = operation.removal_safety.as_ref() {
            if operation.kind != ManagedWorktreeOperationKind::Remove {
                bail!("managed worktree create operation has removal safety state");
            }
            validate_managed_removal_safety(operation, safety)?;
        }
    }
    Ok(())
}

fn validate_managed_removal_safety(
    operation: &ManagedWorktreeOperation,
    safety: &ManagedRemovalSafety,
) -> Result<()> {
    match safety {
        ManagedRemovalSafety::Explicit => Ok(()),
        ManagedRemovalSafety::GarbageCollection { dirtiness, target } => {
            if !operation.force || operation.delete_branch {
                bail!("managed GC removal safety state has incompatible removal flags");
            }
            match dirtiness {
                ManagedGcDirtinessSnapshot::Clean => {}
                ManagedGcDirtinessSnapshot::UntrackedOnly { paths } => {
                    if paths.is_empty() || paths.len() > MAX_GC_ALLOWED_UNTRACKED_PATHS {
                        bail!("managed GC dirtiness snapshot path count is out of bounds");
                    }
                    let mut total_bytes = 0usize;
                    let mut previous = None;
                    for wire in paths {
                        let path = worktree_report_path_from_wire(wire)?;
                        if previous
                            .as_ref()
                            .is_some_and(|prior: &PathBuf| prior >= &path)
                        {
                            bail!("managed GC dirtiness snapshot paths are not canonical");
                        }
                        total_bytes = total_bytes
                            .checked_add(worktree_path_native_bytes(&path))
                            .context("managed GC dirtiness snapshot byte count overflowed")?;
                        if total_bytes > MAX_GC_ALLOWED_UNTRACKED_TOTAL_BYTES {
                            bail!("managed GC dirtiness snapshot exceeds its aggregate byte bound");
                        }
                        previous = Some(path);
                    }
                }
            }
            if let ManagedGcTargetSnapshot::Present { identity } = target {
                if identity.device == 0 || identity.file == 0 {
                    bail!("managed GC target snapshot has an invalid filesystem identity");
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
fn recover_pending_operations(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
) -> Result<()> {
    recover_pending_operations_with_authority(
        repo,
        store,
        lock,
        registry,
        None,
        CreationCleanliness::TestOnly,
    )
}

#[cfg(not(test))]
fn recover_pending_operations(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
) -> Result<()> {
    recover_pending_operations_without_creation_cleanliness(repo, store, lock, registry, None)
}

fn recover_pending_operations_with_creation_cleanliness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    recover_pending_operations_with_authority(repo, store, lock, registry, None, cleanliness)
}

#[cfg(test)]
fn recover_pending_operations_with_held_removal_lease(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
) -> Result<()> {
    recover_pending_operations_with_authority(
        repo,
        store,
        lock,
        registry,
        held_removal_lease,
        CreationCleanliness::TestOnly,
    )
}

#[cfg(not(test))]
fn recover_pending_operations_with_held_removal_lease(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
) -> Result<()> {
    recover_pending_operations_without_creation_cleanliness(
        repo,
        store,
        lock,
        registry,
        held_removal_lease,
    )
}

#[cfg(any(not(test), unix))]
fn recover_pending_operations_without_creation_cleanliness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
) -> Result<()> {
    let names = registry.operations.keys().cloned().collect::<Vec<_>>();
    for name in &names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != *name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        if operation.kind != ManagedWorktreeOperationKind::Create {
            continue;
        }
        // A live checkout lease is not cleanliness authority. Skip that
        // operation and let unrelated removals proceed. Any create whose
        // lease is free still fails closed, with no registry mutation.
        match store.admit_create_recovery(lock, name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(_) => bail!(
                "managed worktree create recovery requires a capability-bound repository cleanliness input"
            ),
        }
    }

    let pending_names = registry
        .records
        .iter()
        .filter(|(_, binding)| binding.creation_lock_pending)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    for name in &pending_names {
        store.verify_authenticated_registry(lock, registry)?;
        let binding = registry
            .records
            .get(name)
            .context("pending creation lock disappeared during admission")?;
        if binding.name != *name || !binding.creation_lock_pending {
            bail!("pending creation lock '{name}' is not an authenticated pending record");
        }
        match store.admit_create_recovery(lock, name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(_) => bail!(
                "managed worktree create recovery requires a capability-bound repository cleanliness input"
            ),
        }
    }

    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(&name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        if operation.kind == ManagedWorktreeOperationKind::Create {
            continue;
        }
        recover_remove_operation_with_lease(
            repo,
            store,
            lock,
            registry,
            operation,
            held_removal_lease,
        )?;
    }
    store.verify_authenticated_registry(lock, registry)
}

fn recover_pending_operations_with_authority(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let names = registry.operations.keys().cloned().collect::<Vec<_>>();
    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        let operation = registry
            .operations
            .get(&name)
            .cloned()
            .context("managed worktree operation disappeared during recovery")?;
        if operation.name != name {
            bail!("managed worktree operation key/name mismatch for '{name}'");
        }
        match operation.kind {
            ManagedWorktreeOperationKind::Create => {
                recover_create_operation(repo, store, lock, registry, operation, cleanliness)?
            }
            ManagedWorktreeOperationKind::Remove => recover_remove_operation_with_lease(
                repo,
                store,
                lock,
                registry,
                operation,
                held_removal_lease,
            )?,
        }
    }
    reconcile_creation_locks(repo, store, lock, registry, cleanliness)
}

fn recover_remove_operation_with_lease(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
) -> Result<()> {
    recover_remove_operation_with_lease_using_target_liveness(
        repo,
        store,
        lock,
        registry,
        operation,
        held_removal_lease,
        &worktree_target_liveness,
    )
}

fn recover_remove_operation_with_lease_using_target_liveness(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    held_removal_lease: Option<&ManagedWorktreeRemovalLease>,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<()> {
    let name = operation.name.clone();
    let _lease = if let Some(lease) =
        held_removal_lease.filter(|lease| lease.name.as_str() == name.as_str())
    {
        store.verify_removal_lease_current(lock, lease)?;
        None
    } else {
        Some(
            store
                .try_acquire_worktree_removal_lease(lock, &name)
                .with_context(|| {
                    format!(
                        "managed worktree '{name}' has an active cooperative execution lease; pending removal remains durable"
                    )
                })?,
        )
    };
    recover_remove_operation(repo, store, lock, registry, operation, target_liveness)
}

fn recover_failed_create(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
    error: anyhow::Error,
) -> Result<WorktreeRecord> {
    recover_pending_operations_with_creation_cleanliness(
        repo, store, lock, registry, cleanliness,
    )
    .with_context(|| {
        format!(
            "worktree creation failed and its durable create operation could not be recovered: {error:#}"
        )
    })?;
    Err(error)
}

fn create_prepared_identity_current(
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &ManagedWorktreeRegistry,
    prepared: &ManagedWorktreeOperation,
    incarnation: &ManagedIncarnation,
) -> Result<bool> {
    let Some(current) = registry.operations.get(&prepared.name) else {
        return Ok(false);
    };
    if current != prepared {
        return Ok(false);
    }
    let current_incarnation = store.active_incarnation(lock, &prepared.name)?;
    Ok(current_incarnation.active
        && current_incarnation.generation == incarnation.generation
        && current_incarnation.nonce == incarnation.nonce)
}

fn recover_create_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    operation: ManagedWorktreeOperation,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    // Checkout holds this lease outside the registry flock. A busy lease means
    // that prepared operation is still owned; leave it untouched.
    // Admitted(None) keeps the legacy locked recovery with no create lease.
    let _create_recovery_lease = match store.admit_create_recovery(lock, &operation.name)? {
        CreateRecoveryAdmission::Busy => return Ok(()),
        CreateRecoveryAdmission::Admitted(lease) => lease,
    };
    let mut ctx = CreateRegistryContext::Borrowed { lock, registry };
    recover_create_operation_in(repo, store, &mut ctx, operation, cleanliness)
}

fn recover_owned_create_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    state: LockedCreateRegistry,
    owner: &ManagedWorktreeCreateLease,
    cleanliness: CreationCleanliness<'_>,
) -> Result<LockedCreateRegistry> {
    let name = owner.name.clone();
    let operation = state
        .registry
        .operations
        .get(&name)
        .cloned()
        .with_context(|| format!("owned create recovery has no operation for '{name}'"))?;
    if operation.name != name || operation.kind != ManagedWorktreeOperationKind::Create {
        bail!("owned create recovery lease '{name}' does not match its operation");
    }
    let incarnation = store.active_incarnation(&state.lock, &name)?;
    if !incarnation.active
        || incarnation.generation != owner.incarnation_generation
        || incarnation.nonce != owner.incarnation_nonce
    {
        bail!("owned create lease for '{name}' does not match the authenticated incarnation");
    }
    if !matches!(
        operation.phase,
        ManagedWorktreeOperationPhase::CreateStaged | ManagedWorktreeOperationPhase::CreateObserved
    ) {
        bail!("owned create recovery requires a staged or observed operation for '{name}'");
    }
    let mut ctx = CreateRegistryContext::Owned {
        state: Some(Box::new(state)),
        owner,
    };
    recover_create_operation_in(repo, store, &mut ctx, operation, cleanliness)?;
    match ctx {
        CreateRegistryContext::Owned { state, .. } => state
            .map(|state| *state)
            .context("owned create recovery lost its registry lock"),
        CreateRegistryContext::Borrowed { .. } => {
            bail!("owned create recovery lost its owned registry")
        }
    }
}

fn recover_create_operation_in(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    ctx: &mut CreateRegistryContext<'_>,
    mut operation: ManagedWorktreeOperation,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    if operation.relative_paths {
        crate::git_repository::verify_host_git_supports_relative_worktrees()?;
    }
    if ctx.is_owned()
        && !matches!(
            operation.phase,
            ManagedWorktreeOperationPhase::CreateStaged
                | ManagedWorktreeOperationPhase::CreateObserved
        )
    {
        bail!(
            "owned create recovery requires a staged or observed operation for '{}'",
            operation.name
        );
    }
    if operation.phase == ManagedWorktreeOperationPhase::CreateIntent {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity
            || root.direct_child(&operation.name)? != operation.path
        {
            bail!(
                "create intent '{}' root/path binding changed; refusing recovery",
                operation.name
            );
        }
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        if path_entry_exists(&metadata_dir)? {
            bail!(
                "create intent '{}' unexpectedly has Git metadata; refusing recovery",
                operation.name
            );
        }
        match (
            operation.branch_preexisting_oid.as_deref(),
            local_branch_oid(repo, &operation.branch)?,
        ) {
            (Some(expected), Some(observed))
                if Oid::from_str(expected)
                    .context("create intent has malformed pre-existing branch OID")?
                    == observed => {}
            (Some(_), _) => bail!(
                "pre-existing branch '{}' changed during create-intent recovery",
                operation.branch
            ),
            (None, None) => {}
            (None, Some(_)) => bail!(
                "create intent '{}' unexpectedly created branch '{}' before reservation was durable",
                operation.name,
                operation.branch
            ),
        }
        if let Some(staging_root_path) = operation.staging_root.as_ref() {
            if staging_root_path.parent() != Some(root.path()) {
                bail!("create intent staging root escaped its managed root");
            }
            if let Some(staging_path) = operation.staging_path.as_ref() {
                if staging_path.parent() != Some(staging_root_path.as_path())
                    || staging_path.file_name() != Some(OsStr::new(&operation.name))
                {
                    bail!("create intent staging path binding is inconsistent");
                }
            }
            if path_entry_exists(staging_root_path)? {
                bail!(
                    "create intent '{}' found an unbound staging directory with no persisted child identity; preserving it for manual recovery",
                    operation.name
                );
            }
        }
        if path_entry_exists(&operation.path)? {
            bail!(
                "create intent '{}' found an unbound target directory with no persisted child identity; preserving it for manual recovery",
                operation.name
            );
        }
        ctx.registry_mut()?.operations.remove(&operation.name);
        ctx.save_registry(store)?;
        return Ok(());
    }

    if !matches!(
        operation.phase,
        ManagedWorktreeOperationPhase::CreatePrepared
            | ManagedWorktreeOperationPhase::CreateStaged
            | ManagedWorktreeOperationPhase::CreateObserved
    ) {
        bail!(
            "create operation '{}' has invalid phase {:?}",
            operation.name,
            operation.phase
        );
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreatePrepared {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!(
                "create operation '{}' root identity changed; refusing recovery",
                operation.name
            );
        }
        if root.direct_child(&operation.name)? != operation.path {
            bail!(
                "create operation '{}' path binding is inconsistent",
                operation.name
            );
        }
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        let metadata_exists = path_entry_exists(&metadata_dir)?;
        let final_path_exists = path_entry_exists(&operation.path)?;
        let prepared_identity = operation.prepared_path_identity.as_ref().with_context(|| {
            format!(
                "create operation '{}' has no prepared directory identity",
                operation.name
            )
        })?;
        let (staging_root, staging_path, staging_root_identity) =
            open_operation_staging_root(&root, &operation)?;
        let staging_path_exists = path_entry_exists(&staging_path)?;

        if !metadata_exists {
            if staging_path_exists {
                bail!(
                    "create operation '{}' left an unbound staging child with no persisted identity; preserving it for manual recovery",
                    operation.name
                );
            }
            if final_path_exists {
                let reserved = root.bind_existing_direct_child_directory(&operation.name)?;
                if reserved.identity() != prepared_identity || !reserved.is_empty()? {
                    bail!(
                        "create operation '{}' left a changed or non-empty unbound path; preserving it for manual recovery",
                        operation.name
                    );
                }
                record_pre_worktree_bypass(
                    &operation.name,
                    "delete_empty_pre_worktree_reservation_recovery",
                    reserved.path(),
                );
                remove_direct_child_tree(
                    &root,
                    &operation.name,
                    Some(prepared_identity),
                    TreeLinkPolicy::UnlinkLinks,
                )?;
            }
            remove_staging_root_if_empty(
                &root,
                &staging_root,
                &staging_root_identity,
                &operation.name,
            )?;
            cleanup_create_branch_if_owned(repo, &operation)?;
            ctx.registry_mut()?.operations.remove(&operation.name);
            ctx.save_registry(store)?;
            return Ok(());
        }
        if !staging_path_exists {
            bail!(
                "create operation '{}' has Git metadata but no staged worktree path; refusing automatic recovery",
                operation.name
            );
        }
        if !final_path_exists
            || root
                .bind_existing_direct_child_directory(&operation.name)?
                .identity()
                != prepared_identity
        {
            bail!(
                "create operation '{}' final reservation identity changed before recovery",
                operation.name
            );
        }
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let _branch_guard = lock_branch_reference(repo, &operation.branch)?;
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        verify_worktree_clean_at(
            &staging_path,
            &operation.branch,
            expected_branch_oid,
            cleanliness,
            Some(staging_root.path()),
        )?;
        let staged = staging_root.bind_existing_managed_direct_child_directory(&operation.name)?;
        let staged_metadata = capture_staged_worktree_metadata(
            &store.repository,
            &operation.name,
            &operation.branch,
            &staging_path,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::CreateStaged;
        operation.staged_path_identity = Some(staged.identity().clone());
        operation.staged_metadata = Some(staged_metadata);
        ctx.registry_mut()?
            .operations
            .insert(operation.name.clone(), operation.clone());
        ctx.save_registry(store)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreateStaged {
        ctx.verify_registry(store)?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!(
                "create-staged root identity changed for '{}'",
                operation.name
            );
        }
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let mut branch_guard = Some(lock_branch_reference(repo, &operation.branch)?);
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        let prepared_identity = operation
            .prepared_path_identity
            .as_ref()
            .context("create-staged operation lacks final reservation identity")?;
        let staged_identity = operation
            .staged_path_identity
            .as_ref()
            .context("create-staged operation lacks staged worktree identity")?;
        let (staging_root, staging_path, _staging_root_identity) =
            open_operation_staging_root(&root, &operation)?;
        let metadata_dir = store
            .repository
            .common_dir
            .join("worktrees")
            .join(&operation.name);
        if !path_entry_exists(&metadata_dir)? {
            bail!(
                "create-staged operation '{}' lost Git metadata",
                operation.name
            );
        }
        let staged_metadata = operation
            .staged_metadata
            .as_ref()
            .context("create-staged operation lacks staged metadata identity")?;
        let worktree_git_file = staging_path.join(".git");
        let metadata_gitdir_file = metadata_dir.join("gitdir");
        let staging_exists = path_entry_exists(&staging_path)?;
        let current_worktree_path = if staging_exists {
            staging_path.as_path()
        } else {
            operation.path.as_path()
        };
        let original_gitdir_identity = verify_staged_worktree_metadata(
            staged_metadata,
            &store.repository,
            &operation.branch,
            current_worktree_path,
            Some(staging_path.as_path()),
            operation.relative_paths && !staging_exists,
        )?;
        if !original_gitdir_identity {
            if staging_exists {
                bail!("staged gitdir metadata changed before the final directory rename");
            }
            verify_gitdir_backlinks(
                &operation.path.join(".git"),
                &metadata_dir,
                &metadata_gitdir_file,
                &operation.path,
            )?;
        }
        if staging_exists {
            let final_reserved = root.bind_existing_direct_child_directory(&operation.name)?;
            if final_reserved.identity() != prepared_identity {
                bail!("final worktree reservation changed before staged rename");
            }
            let staged =
                staging_root.bind_existing_managed_direct_child_directory(&operation.name)?;
            if staged.identity() != staged_identity {
                bail!("staged worktree identity changed before final rename");
            }
            verify_gitdir_backlinks(
                &worktree_git_file,
                &metadata_dir,
                &metadata_gitdir_file,
                &staging_path,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(RelativeLinkPublicationPoint::BeforeFinalRename)?;
            record_pre_worktree_bypass(
                &operation.name,
                "replace_empty_pre_worktree_reservation_with_staged_worktree",
                final_reserved.path(),
            );
            let moved_identity =
                replace_reserved_directory_from(&root, &final_reserved, &staging_root, &staged)?;
            if &moved_identity != staged_identity {
                bail!("staged worktree identity changed during final rename");
            }
            #[cfg(test)]
            interrupt_relative_link_publication(RelativeLinkPublicationPoint::AfterFinalRename)?;
        } else {
            let final_worktree =
                root.bind_existing_managed_direct_child_directory(&operation.name)?;
            if final_worktree.identity() != staged_identity {
                bail!("neither staging nor final path matches the staged worktree identity");
            }
        }

        let metadata_root = SafeRoot::open_existing(&metadata_dir)?;
        if operation.relative_paths {
            let worktree_root = SafeRoot::open_existing(&operation.path)?;
            if worktree_root.path() != operation.path
                || worktree_root.identity() != staged_identity
                || metadata_root.path() != staged_metadata.metadata_dir
                || metadata_root.identity() != &staged_metadata.metadata_dir_identity
            {
                bail!("relative worktree publication directory binding changed");
            }
            verify_relative_worktree_common_dir(&metadata_dir, &store.repository)?;
            let worktree_rel =
                relative_links::compute_relative_git_path(&operation.path, &metadata_dir)?;
            let metadata_rel = relative_links::compute_relative_git_path(
                &metadata_dir,
                &operation.path.join(".git"),
            )?;
            AtomicStateWriter::write_direct(
                &worktree_root,
                ".git",
                &relative_links::format_worktree_git_file(&worktree_rel)?,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(
                RelativeLinkPublicationPoint::AfterWorktreeGitRewrite,
            )?;
            AtomicStateWriter::write_direct(
                &metadata_root,
                "gitdir",
                &relative_links::format_metadata_gitdir_file(&metadata_rel)?,
            )?;
            #[cfg(test)]
            interrupt_relative_link_publication(
                RelativeLinkPublicationPoint::AfterMetadataGitdirRewrite,
            )?;
            verify_exact_relative_link(&operation.path.join(".git"), true, &worktree_rel)?;
            verify_exact_relative_link(&metadata_gitdir_file, false, &metadata_rel)?;
            verify_relative_worktree_common_dir(&metadata_dir, &store.repository)?;
            worktree_root.verify()?;
            metadata_root.verify()?;
        } else {
            let backlink = gitdir_backlink_bytes(&operation.path.join(".git"))?;
            AtomicStateWriter::write_direct(&metadata_root, "gitdir", &backlink)?;
        }
        verify_gitdir_backlinks(
            &operation.path.join(".git"),
            &metadata_dir,
            &metadata_gitdir_file,
            &operation.path,
        )?;
        let staged_name = operation.name.clone();
        let staged_record = ctx.registry_mut()?.records.get(&staged_name).cloned();
        branch_guard = ctx.scan_create_cleanliness(
            repo,
            store,
            CreateCleanScan {
                phase: CreateCleanlinessGapPhase::Operation(operation.phase),
                checkpoint: CreateCheckpoint::Operation {
                    expected_operation: Box::new(operation.clone()),
                    expected_record: staged_record,
                },
                path: operation.path.clone(),
                branch: operation.branch.clone(),
                oid: expected_branch_oid,
            },
            cleanliness,
            branch_guard,
        )?;
        verify_local_branch_oid(repo, &operation.branch, expected_branch_oid)?;
        let base_oid =
            Oid::from_str(&operation.base_oid).context("create operation base OID is malformed")?;
        let mut binding = capture_managed_worktree_binding(
            repo,
            &store.repository,
            &root,
            &operation.name,
            &operation.branch,
            operation.branch_ownership == ManagedBranchOwnership::CreatedByMars,
            base_oid,
            expected_branch_oid,
        )?;
        binding.created_at_unix_nanos = Some(unix_now_nanos()?);
        operation.phase = ManagedWorktreeOperationPhase::CreateObserved;
        operation.binding = Some(binding);
        ctx.registry_mut()?
            .operations
            .insert(operation.name.clone(), operation.clone());
        ctx.save_registry(store)?;
        drop(branch_guard);
    }

    if operation.phase == ManagedWorktreeOperationPhase::CreateObserved {
        ctx.verify_registry(store)?;
        ensure_creation_worktree_locked(repo, &operation.name)?;
        let mut branch_guard = Some(lock_branch_reference(repo, &operation.branch)?);
        let expected_branch_oid = verify_create_branch_exact(repo, &operation)?;
        let observed_name = operation.name.clone();
        let observed_record = ctx.registry_mut()?.records.get(&observed_name).cloned();
        branch_guard = ctx.scan_create_cleanliness(
            repo,
            store,
            CreateCleanScan {
                phase: CreateCleanlinessGapPhase::Operation(operation.phase),
                checkpoint: CreateCheckpoint::Operation {
                    expected_operation: Box::new(operation.clone()),
                    expected_record: observed_record,
                },
                path: operation.path.clone(),
                branch: operation.branch.clone(),
                oid: expected_branch_oid,
            },
            cleanliness,
            branch_guard,
        )?;
        let root = SafeRoot::open_existing(&operation.root)?;
        if root.identity() != &operation.root_identity {
            bail!("create-observed root identity changed before finalization");
        }
        let base_oid =
            Oid::from_str(&operation.base_oid).context("create operation base OID is malformed")?;
        let binding = operation.binding.clone().with_context(|| {
            format!(
                "create operation '{}' reached observed phase without a binding",
                operation.name
            )
        })?;
        let mut observed_binding = capture_managed_worktree_binding(
            repo,
            &store.repository,
            &root,
            &operation.name,
            &operation.branch,
            operation.branch_ownership == ManagedBranchOwnership::CreatedByMars,
            base_oid,
            expected_branch_oid,
        )?;
        observed_binding.created_at_unix_nanos = binding.created_at_unix_nanos;
        if binding != observed_binding {
            bail!(
                "create operation '{}' binding changed before finalization",
                operation.name
            );
        }
        if let (Some(staging_root_path), Some(staging_root_identity)) = (
            operation.staging_root.as_ref(),
            operation.staging_root_identity.as_ref(),
        ) {
            if path_entry_exists(staging_root_path)? {
                let staging_root = SafeRoot::open_existing(staging_root_path)?;
                if staging_root.identity() != staging_root_identity {
                    bail!("create-observed staging root identity changed before cleanup");
                }
                remove_staging_root_if_empty(
                    &root,
                    &staging_root,
                    staging_root_identity,
                    &operation.name,
                )?;
            }
        }
        if let Some(existing) = ctx.registry_mut()?.records.get(&operation.name) {
            if existing != &binding {
                bail!(
                    "create operation '{}' conflicts with a different finalized binding",
                    operation.name
                );
            }
        } else {
            ctx.registry_mut()?
                .records
                .insert(operation.name.clone(), binding);
        }
        let observed_name = operation.name.clone();
        ctx.registry_mut()?.operations.remove(&observed_name);
        ctx.save_registry(store)?;
        drop(branch_guard);
        complete_creation_lock_in(repo, store, ctx, &observed_name, cleanliness)?;
        return Ok(());
    }

    bail!(
        "create operation '{}' did not reach its observed phase",
        operation.name
    )
}

fn open_operation_staging_root(
    root: &SafeRoot,
    operation: &ManagedWorktreeOperation,
) -> Result<(SafeRoot, PathBuf, FileIdentity)> {
    let staging_root_path = operation
        .staging_root
        .as_ref()
        .context("create operation lacks a staging root")?;
    let staging_root_identity = operation
        .staging_root_identity
        .as_ref()
        .context("create operation lacks a staging root identity")?;
    if staging_root_path.parent() != Some(root.path()) {
        bail!("create operation staging root escaped its managed root");
    }
    let staging_root = SafeRoot::open_existing(staging_root_path)?;
    if staging_root.identity() != staging_root_identity {
        bail!("create operation staging root identity changed");
    }
    let staging_path = operation
        .staging_path
        .clone()
        .context("create operation lacks a staging path")?;
    if staging_path.parent() != Some(staging_root.path())
        || staging_path.file_name() != Some(OsStr::new(&operation.name))
    {
        bail!("create operation staging path binding is inconsistent");
    }
    Ok((staging_root, staging_path, staging_root_identity.clone()))
}

fn remove_staging_root_if_empty(
    managed_root: &SafeRoot,
    staging_root: &SafeRoot,
    expected: &FileIdentity,
    actor: &str,
) -> Result<()> {
    if !staging_root.is_empty()? {
        bail!(
            "staging root is not empty after worktree recovery: {}",
            staging_root.path().display()
        );
    }
    let name = staging_root
        .path()
        .file_name()
        .context("staging root has no final component")?;
    record_pre_worktree_bypass(
        actor,
        "delete_empty_pre_worktree_staging_recovery_or_finalize",
        staging_root.path(),
    );
    remove_direct_child_tree(
        managed_root,
        name,
        Some(expected),
        TreeLinkPolicy::UnlinkLinks,
    )
}

fn record_pre_worktree_bypass(actor: &str, operation: &str, path: &Path) {
    tracing::warn!(
        actor,
        operation,
        target = %path.display(),
        process_attribution = "not_process_observable",
        "machine-global cleanup bypass"
    );
}

#[cfg(unix)]
fn gitdir_backlink_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        bail!("Git metadata backlink path contains a newline");
    }
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(not(unix))]
fn gitdir_backlink_bytes(path: &Path) -> Result<Vec<u8>> {
    let _ = path;
    bail!("byte-exact Git metadata backlink writes are unsupported on this platform")
}

fn lock_branch_reference<'repo>(
    repo: &'repo Repository,
    branch: &str,
) -> Result<Transaction<'repo>> {
    validate_branch_name(branch)?;
    let reference_name = format!("refs/heads/{branch}");
    let mut transaction = repo
        .transaction()
        .context("failed to start Git reference transaction")?;
    transaction
        .lock_ref(&reference_name)
        .with_context(|| format!("failed to lock branch '{branch}' during worktree creation"))?;
    Ok(transaction)
}

fn expected_create_branch_oid(operation: &ManagedWorktreeOperation) -> Result<Oid> {
    match operation.branch_ownership {
        ManagedBranchOwnership::Unknown => {
            bail!("create operation branch ownership is unknown; refusing finalization")
        }
        ManagedBranchOwnership::CreatedByMars => {
            let expected = operation
                .owned_branch_oid
                .as_deref()
                .map(Oid::from_str)
                .transpose()
                .context("create operation owned branch OID is malformed")?
                .context("create operation lacks its owned branch OID")?;
            let base = Oid::from_str(&operation.base_oid)
                .context("create operation base OID is malformed")?;
            if expected != base {
                bail!("MARS-created branch did not remain at its requested base OID");
            }
            Ok(expected)
        }
        ManagedBranchOwnership::Preexisting => operation
            .branch_preexisting_oid
            .as_deref()
            .map(Oid::from_str)
            .transpose()
            .context("create operation has malformed pre-existing branch OID")?
            .context("create operation lacks its pre-existing branch OID"),
    }
}

fn verify_local_branch_oid(repo: &Repository, branch: &str, expected: Oid) -> Result<Oid> {
    let current = local_branch_oid(repo, branch)?
        .with_context(|| format!("create operation has no local branch '{branch}'"))?;
    if current != expected {
        bail!(
            "branch '{branch}' changed during worktree creation: expected {expected}, observed {current}"
        );
    }
    Ok(current)
}

fn verify_create_branch_exact(
    repo: &Repository,
    operation: &ManagedWorktreeOperation,
) -> Result<Oid> {
    let expected = expected_create_branch_oid(operation)?;
    verify_local_branch_oid(repo, &operation.branch, expected)
}

fn ensure_creation_worktree_locked(repo: &Repository, name: &str) -> Result<()> {
    let worktree = repo
        .find_worktree(name)
        .with_context(|| format!("failed to find in-progress worktree '{name}'"))?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect creation lock for worktree '{name}'"))?
    {
        WorktreeLockStatus::Locked(_) => Ok(()),
        WorktreeLockStatus::Unlocked => {
            bail!("in-progress worktree '{name}' lost its Git creation lock")
        }
    }
}

fn verify_worktree_clean_at(
    path: &Path,
    branch: &str,
    expected: Oid,
    cleanliness: CreationCleanliness<'_>,
    staging_root: Option<&Path>,
) -> Result<()> {
    let worktree_repo = crate::git_repository::open(path)
        .with_context(|| format!("failed to open created worktree {}", path.display()))?;
    let expected_reference = format!("refs/heads/{branch}");
    let verify_head = || -> Result<()> {
        let head = worktree_repo
            .head()
            .context("failed to inspect created worktree HEAD")?;
        let head_name = head
            .name()
            .context("created worktree HEAD name is not valid UTF-8")?;
        if !head.is_branch() || head_name != expected_reference {
            bail!("created worktree HEAD is not bound to '{expected_reference}'");
        }
        let observed = head
            .target()
            .context("created worktree HEAD has no direct target")?;
        if observed != expected {
            bail!(
                "created worktree HEAD changed during finalization: expected {expected}, observed {observed}"
            );
        }
        Ok(())
    };
    verify_head()?;
    cleanliness
        .require_clean_related_worktree(path, staging_root)
        .context("created worktree is not clean at its persisted branch OID")?;

    let mut index = worktree_repo
        .index()
        .context("failed to open created worktree index")?;
    if index.len() > MAX_WORKTREE_STATUS_ENTRIES {
        bail!(
            "created worktree index has {} entries, exceeding its limit of {MAX_WORKTREE_STATUS_ENTRIES}",
            index.len()
        );
    }
    let index_tree = index
        .write_tree()
        .context("failed to materialize created worktree index tree")?;
    let expected_tree = worktree_repo
        .find_commit(expected)
        .context("failed to find created worktree commit")?
        .tree_id();
    if index_tree != expected_tree {
        bail!("created worktree index does not match its persisted branch OID");
    }

    verify_head()
}

fn complete_creation_lock(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    name: &str,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let mut ctx = CreateRegistryContext::Borrowed { lock, registry };
    complete_creation_lock_in(repo, store, &mut ctx, name, cleanliness)
}

fn complete_creation_lock_in(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    ctx: &mut CreateRegistryContext<'_>,
    name: &str,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    ctx.verify_registry(store)?;
    let binding = ctx
        .registry_mut()?
        .records
        .get(name)
        .cloned()
        .with_context(|| format!("creation lock binding disappeared for '{name}'"))?;
    if !binding.creation_lock_pending {
        return Ok(());
    }
    let branch = binding.branch.clone();
    let verified = verify_managed_worktree_binding(repo, &store.repository, &binding, false)?;
    let expected = Oid::from_str(&binding.created_branch_oid)
        .context("managed creation-lock branch OID is malformed")?;
    let mut branch_guard = Some(lock_branch_reference(repo, &branch)?);
    verify_local_branch_oid(repo, &branch, expected)?;
    branch_guard = ctx.scan_create_cleanliness(
        repo,
        store,
        CreateCleanScan {
            phase: CreateCleanlinessGapPhase::PendingCreationLock,
            checkpoint: CreateCheckpoint::PendingLock {
                expected_binding: binding,
            },
            path: verified.path,
            branch,
            oid: expected,
        },
        cleanliness,
        branch_guard,
    )?;
    let worktree = repo
        .find_worktree(name)
        .with_context(|| format!("failed to find finalized worktree '{name}'"))?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect finalized worktree lock for '{name}'"))?
    {
        WorktreeLockStatus::Locked(_) => worktree
            .unlock()
            .with_context(|| format!("failed to release creation lock for worktree '{name}'"))?,
        WorktreeLockStatus::Unlocked => {}
    }
    ctx.registry_mut()?
        .records
        .get_mut(name)
        .context("creation lock binding disappeared before completion")?
        .creation_lock_pending = false;
    ctx.save_registry(store)?;
    drop(branch_guard);
    Ok(())
}

fn reconcile_creation_locks(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    cleanliness: CreationCleanliness<'_>,
) -> Result<()> {
    let names = registry
        .records
        .iter()
        .filter(|(_, binding)| binding.creation_lock_pending)
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    for name in names {
        store.verify_authenticated_registry(lock, registry)?;
        match store.admit_create_recovery(lock, &name)? {
            CreateRecoveryAdmission::Busy => {}
            CreateRecoveryAdmission::Admitted(lease) => {
                let _lease = lease;
                complete_creation_lock(repo, store, lock, registry, &name, cleanliness)?;
            }
        }
    }
    Ok(())
}

fn ensure_gc_target_snapshot_matches(
    operation_name: &str,
    expected: &ManagedGcTargetSnapshot,
    current: Option<&WorktreeGcTarget>,
) -> Result<()> {
    match (expected, current) {
        (ManagedGcTargetSnapshot::Absent, None) => Ok(()),
        (ManagedGcTargetSnapshot::Present { identity }, Some(target))
            if identity == &target.identity =>
        {
            Ok(())
        }
        (ManagedGcTargetSnapshot::Absent, Some(_)) => bail!(
            "pending GC removal '{}' target changed from absent to present before quarantine",
            operation_name
        ),
        (ManagedGcTargetSnapshot::Present { .. }, None) => bail!(
            "pending GC removal '{}' target changed from present to absent before quarantine",
            operation_name
        ),
        (ManagedGcTargetSnapshot::Present { .. }, Some(_)) => bail!(
            "pending GC removal '{}' target filesystem identity changed before quarantine",
            operation_name
        ),
    }
}

fn recover_remove_operation(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
    registry: &mut ManagedWorktreeRegistry,
    mut operation: ManagedWorktreeOperation,
    target_liveness: &dyn Fn(&WorktreeGcTarget) -> WorktreeTargetLiveness,
) -> Result<()> {
    let binding = operation.binding.clone().with_context(|| {
        format!(
            "remove operation '{}' has no create-time binding",
            operation.name
        )
    })?;
    if operation.removal_safety.is_none() {
        bail!(
            "legacy pending removal '{}' has ambiguous safety state in phase {}; rerun explicit remove --force to reauthorize it",
            operation.name,
            managed_operation_phase_label(operation.phase)
        );
    }
    let expected_branch_oid = operation
        .expected_branch_oid
        .as_deref()
        .map(Oid::from_str)
        .transpose()
        .context("remove operation has malformed expected branch OID")?;
    if operation.delete_branch && !binding.branch_created_by_mars {
        bail!(
            "remove operation '{}' cannot delete a branch that predates MARS",
            operation.name
        );
    }

    if operation.phase == ManagedWorktreeOperationPhase::RemovePrepared {
        store.verify_authenticated_registry(lock, registry)?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let path_exists = path_entry_exists(&binding.path)?;
        let quarantine_exists = path_entry_exists(&worktree_quarantine)?;
        let prepared_quarantine = path_exists
            && quarantine_exists
            && prepared_bound_directory_quarantine(
                &binding.root,
                &binding.path,
                &worktree_quarantine,
                &binding.path_identity,
            )?;
        if path_exists == quarantine_exists && !prepared_quarantine {
            bail!(
                "remove operation '{}' requires exactly one of its worktree source and quarantine to exist",
                operation.name
            );
        }
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        if !metadata_exists || metadata_quarantine_exists {
            bail!(
                "remove operation '{}' metadata state is inconsistent before worktree quarantine",
                operation.name
            );
        }
        verify_recovering_branch(
            repo,
            &binding,
            expected_branch_oid,
            operation.delete_branch,
            true,
        )?;
        if path_exists {
            let verified = verify_managed_worktree_binding(
                repo,
                &store.repository,
                &binding,
                operation.delete_branch,
            )?;
            let current_target = gc_target_if_present(&verified.path)?;
            if let Some(ManagedRemovalSafety::GarbageCollection { target, .. }) =
                operation.removal_safety.as_ref()
            {
                ensure_gc_target_snapshot_matches(
                    &operation.name,
                    target,
                    current_target.as_ref(),
                )?;
            }
            if let Some(target) = current_target.as_ref() {
                match target_liveness(target) {
                    #[cfg(target_os = "linux")]
                    WorktreeTargetLiveness::Clear => {}
                    #[cfg(target_os = "linux")]
                    WorktreeTargetLiveness::Live(evidence) => bail!(
                        "pending removal '{}' refused target liveness state=live before quarantine: {}",
                        operation.name,
                        serde_json::to_string(&evidence)
                            .context("failed to encode target liveness evidence")?
                    ),
                    WorktreeTargetLiveness::Unknown(evidence) => bail!(
                        "pending removal '{}' refused target liveness state=unknown before quarantine: {}",
                        operation.name,
                        serde_json::to_string(&evidence)
                            .context("failed to encode target liveness evidence")?
                    ),
                }
            }
            match operation.removal_safety.as_ref() {
                Some(ManagedRemovalSafety::GarbageCollection { dirtiness, .. }) => {
                    let current = gc_worktree_dirtiness(&verified.path)?;
                    let current_snapshot =
                        managed_gc_dirtiness_snapshot(&current).with_context(|| {
                            format!(
                            "pending GC removal '{}' observed tracked changes before quarantine",
                            operation.name
                        )
                        })?;
                    if &current_snapshot != dirtiness {
                        bail!(
                            "pending GC removal '{}' dirtiness changed before quarantine",
                            operation.name
                        );
                    }
                }
                Some(ManagedRemovalSafety::Explicit) if operation.force => {}
                Some(ManagedRemovalSafety::Explicit) => {
                    ensure_clean_worktree(&verified.path).with_context(|| {
                        format!(
                            "pending explicit removal '{}' requires a clean worktree",
                            operation.name
                        )
                    })?;
                }
                None => bail!(
                    "legacy pending removal '{}' has ambiguous safety state; rerun explicit remove --force to reauthorize it",
                    operation.name
                ),
            }
        }
        ensure_removal_worktree_lock(repo, &binding)?;
        let quarantined = quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            &binding.path_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::WorktreeQuarantined;
        operation.worktree_quarantine_identity = Some(quarantined);
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::WorktreeQuarantined {
        store.verify_authenticated_registry(lock, registry)?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let worktree_quarantine_identity = operation
            .worktree_quarantine_identity
            .as_ref()
            .context("worktree-quarantined operation lacks its quarantine identity")?;
        if worktree_quarantine_identity != &binding.path_identity {
            bail!("worktree quarantine identity differs from its create-time binding");
        }
        quarantine_bound_directory(
            &binding.root,
            &binding.path,
            &worktree_quarantine,
            worktree_quarantine_identity,
        )?;
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_exists = path_entry_exists(&binding.metadata_dir)?;
        let metadata_quarantine_exists = path_entry_exists(&metadata_quarantine)?;
        let metadata_root = store.repository.common_dir.join("worktrees");
        let prepared_quarantine = metadata_exists
            && metadata_quarantine_exists
            && prepared_bound_directory_quarantine(
                &metadata_root,
                &binding.metadata_dir,
                &metadata_quarantine,
                &binding.metadata_dir_identity,
            )?;
        if metadata_exists == metadata_quarantine_exists && !prepared_quarantine {
            bail!(
                "remove operation '{}' requires exactly one of its metadata source and quarantine to exist",
                operation.name
            );
        }
        if metadata_exists {
            verify_metadata_binding_after_worktree_removal(&store.repository, &binding)?;
            ensure_removal_worktree_lock(repo, &binding)?;
        }
        let quarantined = quarantine_bound_directory(
            &metadata_root,
            &binding.metadata_dir,
            &metadata_quarantine,
            &binding.metadata_dir_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataQuarantined;
        operation.metadata_quarantine_identity = Some(quarantined);
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::MetadataQuarantined {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        let worktree_quarantine = operation_worktree_quarantine_path(&operation)?;
        let worktree_quarantine_identity = operation
            .worktree_quarantine_identity
            .as_ref()
            .context("metadata-quarantined operation lacks worktree quarantine identity")?;
        remove_quarantined_bound_directory(
            &binding.root,
            &worktree_quarantine,
            worktree_quarantine_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::WorktreeDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::WorktreeDeleted {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        let metadata_quarantine = operation_metadata_quarantine_path(&operation)?;
        let metadata_quarantine_identity = operation
            .metadata_quarantine_identity
            .as_ref()
            .context("worktree-deleted operation lacks metadata quarantine identity")?;
        remove_quarantined_bound_directory(
            &store.repository.common_dir.join("worktrees"),
            &metadata_quarantine,
            metadata_quarantine_identity,
        )?;
        operation.phase = ManagedWorktreeOperationPhase::MetadataDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase == ManagedWorktreeOperationPhase::MetadataDeleted {
        store.verify_authenticated_registry(lock, registry)?;
        ensure_original_binding_absent(&binding.path, "worktree")?;
        ensure_original_binding_absent(&binding.metadata_dir, "metadata")?;
        if operation.delete_branch {
            compare_and_delete_local_branch(
                repo,
                &binding.branch,
                expected_branch_oid.context("remove operation lacks expected branch OID")?,
                true,
                "managed worktree removal",
            )?;
        }
        operation.phase = ManagedWorktreeOperationPhase::BranchDeleted;
        registry
            .operations
            .insert(operation.name.clone(), operation.clone());
        store.save(lock, registry)?;
    }

    if operation.phase != ManagedWorktreeOperationPhase::BranchDeleted {
        bail!(
            "remove operation '{}' has invalid phase {:?}",
            operation.name,
            operation.phase
        );
    }
    store.verify_authenticated_registry(lock, registry)?;
    registry.records.remove(&operation.name);
    registry.operations.remove(&operation.name);
    store.save(lock, registry)
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

fn deterministic_remove_quarantine_path(
    root: &Path,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> PathBuf {
    remove_quarantine_path_with_prefix(root, ".mars-remove-", kind, name, identity)
}

fn remove_quarantine_path_with_prefix(
    root: &Path,
    prefix: &str,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> PathBuf {
    let payload = format!(
        "{kind}\0{name}\0{:016x}\0{:016x}",
        identity.device, identity.file
    );
    root.join(format!(
        "{prefix}{kind}-{}",
        stable_checksum(payload.as_bytes())
    ))
}

fn verify_remove_quarantine_path(
    observed: &Path,
    root: &Path,
    kind: &str,
    name: &str,
    identity: &FileIdentity,
) -> Result<PathBuf> {
    // The authenticated journal retains the coordinates written before the rename.
    let current = deterministic_remove_quarantine_path(root, kind, name, identity);
    if observed == current {
        return Ok(current);
    }
    let legacy = remove_quarantine_path_with_prefix(root, ".maco-remove-", kind, name, identity);
    if observed == legacy {
        return Ok(legacy);
    }
    bail!("remove operation {kind} quarantine path is not deterministic");
}

fn operation_worktree_quarantine_path(operation: &ManagedWorktreeOperation) -> Result<PathBuf> {
    let binding = operation
        .binding
        .as_ref()
        .context("remove operation lacks its managed binding")?;
    let observed = operation
        .worktree_quarantine_path
        .as_ref()
        .context("remove operation lacks its worktree quarantine path")?;
    verify_remove_quarantine_path(
        observed,
        &binding.root,
        "worktree",
        &binding.name,
        &binding.path_identity,
    )
}

fn operation_metadata_quarantine_path(operation: &ManagedWorktreeOperation) -> Result<PathBuf> {
    let binding = operation
        .binding
        .as_ref()
        .context("remove operation lacks its managed binding")?;
    let metadata_root = binding
        .metadata_dir
        .parent()
        .context("managed metadata binding has no parent")?;
    let observed = operation
        .metadata_quarantine_path
        .as_ref()
        .context("remove operation lacks its metadata quarantine path")?;
    verify_remove_quarantine_path(
        observed,
        metadata_root,
        "metadata",
        &binding.name,
        &binding.metadata_dir_identity,
    )
}

fn quarantine_bound_directory(
    root_path: &Path,
    source_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    let root = SafeRoot::open_existing(root_path)?;
    if source_path.parent() != Some(root.path()) || quarantine_path.parent() != Some(root.path()) {
        bail!("bound source or quarantine is not a direct child of its recorded root");
    }
    let source_name = source_path
        .file_name()
        .context("bound source directory has no final component")?;
    let quarantine_name = quarantine_path
        .file_name()
        .context("bound quarantine directory has no final component")?;
    quarantine_direct_child_directory(&root, source_name, quarantine_name, expected)
}

fn prepared_bound_directory_quarantine(
    root_path: &Path,
    source_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let root = SafeRoot::open_existing(root_path)?;
        if source_path.parent() != Some(root.path())
            || quarantine_path.parent() != Some(root.path())
        {
            bail!("prepared quarantine is outside its bound root");
        }
        crate::safe_state::prepared_directory_quarantine(
            &root,
            source_path
                .file_name()
                .context("quarantine source name missing")?,
            quarantine_path
                .file_name()
                .context("quarantine destination name missing")?,
            expected,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root_path, source_path, quarantine_path, expected);
        Ok(false)
    }
}

fn remove_quarantined_bound_directory(
    root_path: &Path,
    quarantine_path: &Path,
    expected: &FileIdentity,
) -> Result<bool> {
    let root = SafeRoot::open_existing(root_path)?;
    if quarantine_path.parent() != Some(root.path()) {
        bail!("bound quarantine is not a direct child of its recorded root");
    }
    let quarantine_name = quarantine_path
        .file_name()
        .context("bound quarantine directory has no final component")?;
    remove_quarantined_direct_child_tree(
        &root,
        quarantine_name,
        expected,
        TreeLinkPolicy::UnlinkLinks,
    )
}

fn ensure_original_binding_absent(path: &Path, kind: &str) -> Result<()> {
    if path_entry_exists(path)? {
        bail!("{kind} source path reappeared after durable quarantine");
    }
    Ok(())
}

fn ensure_removal_worktree_lock(repo: &Repository, binding: &ManagedWorktreeBinding) -> Result<()> {
    const LEGACY_REMOVAL_LOCK_REASON: &str =
        "MACO removal quarantine; child process must be stopped";
    let is_removal_reason =
        |reason: &str| matches!(reason, REMOVAL_LOCK_REASON | LEGACY_REMOVAL_LOCK_REASON);
    if path_entry_exists(&binding.metadata_dir.join("index.lock"))? {
        bail!(
            "managed worktree '{}' has an active Git index lock; stop the child before removal",
            binding.name
        );
    }
    let worktree = repo.find_worktree(&binding.name).with_context(|| {
        format!(
            "failed to find worktree '{}' before quarantine",
            binding.name
        )
    })?;
    match worktree
        .is_locked()
        .with_context(|| format!("failed to inspect worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Unlocked => worktree
            .lock(Some(REMOVAL_LOCK_REASON))
            .with_context(|| format!("failed to lock worktree '{}' for removal", binding.name))?,
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => {}
        WorktreeLockStatus::Locked(_) => bail!(
            "managed worktree '{}' is locked by another owner; stop it before removal",
            binding.name
        ),
    }
    match worktree
        .is_locked()
        .with_context(|| format!("failed to recheck worktree lock for '{}'", binding.name))?
    {
        WorktreeLockStatus::Locked(Some(reason)) if is_removal_reason(&reason) => Ok(()),
        _ => bail!("managed worktree removal lock was not retained"),
    }
}

fn cleanup_create_branch_if_owned(
    repo: &Repository,
    operation: &ManagedWorktreeOperation,
) -> Result<()> {
    if operation.branch_ownership != ManagedBranchOwnership::CreatedByMars {
        return Ok(());
    }
    let expected = operation
        .owned_branch_oid
        .as_deref()
        .map(Oid::from_str)
        .transpose()
        .context("create operation owned branch OID is malformed")?
        .context("create operation marked branch-owned without an owned OID")?;
    compare_and_delete_local_branch(
        repo,
        &operation.branch,
        expected,
        true,
        "failed worktree creation cleanup",
    )
}

fn compare_and_delete_local_branch(
    repo: &Repository,
    branch: &str,
    expected: Oid,
    missing_ok: bool,
    action: &str,
) -> Result<()> {
    validate_branch_name(branch)?;
    let reference_name = format!("refs/heads/{branch}");
    let mut transaction = repo
        .transaction()
        .with_context(|| format!("failed to start ref transaction for {action}"))?;
    transaction
        .lock_ref(&reference_name)
        .with_context(|| format!("failed to lock branch '{branch}' for {action}"))?;
    match local_branch_oid(repo, branch)? {
        None if missing_ok => return Ok(()),
        None => bail!("branch '{branch}' disappeared before {action}"),
        Some(observed) if observed != expected => bail!(
            "branch '{branch}' changed before {action}; expected {expected}, observed {observed}; preserving it"
        ),
        Some(_) => {}
    }
    transaction
        .remove(&reference_name)
        .with_context(|| format!("failed to stage branch '{branch}' deletion for {action}"))?;
    transaction
        .commit()
        .with_context(|| format!("failed to commit branch '{branch}' deletion for {action}"))
}

fn local_branch_oid(repo: &Repository, branch: &str) -> Result<Option<Oid>> {
    match repo.find_branch(branch, BranchType::Local) {
        Ok(branch) => Ok(branch.get().target()),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("failed to inspect local branch '{branch}'"))
        }
    }
}

fn verify_recovering_branch(
    repo: &Repository,
    binding: &ManagedWorktreeBinding,
    expected_oid: Option<Oid>,
    delete_branch: bool,
    worktree_or_metadata_exists: bool,
) -> Result<()> {
    if !delete_branch {
        return Ok(());
    }
    match local_branch_oid(repo, &binding.branch)? {
        Some(observed) if Some(observed) == expected_oid => Ok(()),
        Some(_) => bail!(
            "managed branch '{}' changed during remove recovery",
            binding.branch
        ),
        None if !worktree_or_metadata_exists => Ok(()),
        None => bail!(
            "managed branch '{}' disappeared before bound directories were removed",
            binding.branch
        ),
    }
}

fn verify_metadata_binding_after_worktree_removal(
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
) -> Result<()> {
    let metadata_root = SafeRoot::open_existing(repository.common_dir.join("worktrees"))?;
    if binding.metadata_dir.parent() != Some(metadata_root.path())
        || identity_for_path(&binding.metadata_dir)? != binding.metadata_dir_identity
    {
        bail!("managed metadata directory changed during remove recovery");
    }
    let gitdir = binding.metadata_dir.join("gitdir");
    let head = binding.metadata_dir.join("HEAD");
    if BoundedRegularReader::identity(&gitdir)? != binding.metadata_gitdir_file_identity
        || BoundedRegularReader::identity(&head)? != binding.metadata_head_file_identity
    {
        bail!("managed metadata file identity changed during remove recovery");
    }
    verify_metadata_branch(&head, &binding.branch)?;
    let backlink = read_git_metadata_path(&gitdir, false)?;
    if backlink.is_relative() {
        // The worktree may already be gone, so validate the exact recorded
        // relative target without following a now-missing destination.
        let expected = relative_links::compute_relative_git_path(
            &binding.metadata_dir,
            &binding.path.join(".git"),
        )?;
        verify_exact_relative_link(&gitdir, false, &expected)?;
    } else if backlink != binding.path.join(".git") {
        bail!("managed metadata gitdir backlink changed during remove recovery");
    }
    Ok(())
}

fn managed_repository_binding(repo: &Repository) -> Result<ManagedRepositoryBinding> {
    let common_dir = fs::canonicalize(repo.commondir()).with_context(|| {
        format!(
            "failed to resolve Git common directory {}",
            repo.commondir().display()
        )
    })?;
    let repository_workdir = repo
        .workdir()
        .context("managed worktrees require a non-bare repository")?;
    let repository_workdir = fs::canonicalize(repository_workdir).with_context(|| {
        format!(
            "failed to resolve repository workdir {}",
            repository_workdir.display()
        )
    })?;
    if common_dir.parent() != Some(repository_workdir.as_path()) || repo.path() != repo.commondir()
    {
        bail!(
            "managed worktree mutation currently requires invocation from the primary worktree with an embedded .git common directory; linked-worktree and --separate-git-dir mutation are refused"
        );
    }
    Ok(ManagedRepositoryBinding {
        common_dir_identity: identity_for_path(&common_dir)?,
        repository_workdir_identity: identity_for_path(&repository_workdir)?,
        common_dir,
        repository_workdir,
    })
}

fn capture_staged_worktree_metadata(
    repository: &ManagedRepositoryBinding,
    name: &str,
    branch: &str,
    staged_path: &Path,
) -> Result<StagedWorktreeMetadata> {
    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_binding = metadata_root.bind_existing_managed_direct_child_directory(name)?;
    let metadata_dir = metadata_binding.path().to_path_buf();
    let worktree_git_file = staged_path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        staged_path,
    )?;
    verify_metadata_branch(&metadata_head_file, branch)?;
    Ok(StagedWorktreeMetadata {
        metadata_dir_identity: metadata_binding.identity().clone(),
        worktree_git_file_identity: BoundedRegularReader::identity(&worktree_git_file)?,
        metadata_gitdir_file_identity: BoundedRegularReader::identity(&metadata_gitdir_file)?,
        metadata_head_file_identity: BoundedRegularReader::identity(&metadata_head_file)?,
        metadata_dir,
    })
}

fn verify_staged_worktree_metadata(
    expected: &StagedWorktreeMetadata,
    repository: &ManagedRepositoryBinding,
    branch: &str,
    current_worktree_path: &Path,
    staging_path: Option<&Path>,
    allow_relative_rewrite: bool,
) -> Result<bool> {
    let metadata_root = SafeRoot::open_existing(repository.common_dir.join("worktrees"))?;
    let name = expected
        .metadata_dir
        .file_name()
        .context("staged metadata directory has no final component")?;
    let metadata_binding = metadata_root.bind_existing_managed_direct_child_directory(name)?;
    if expected.metadata_dir.parent() != Some(metadata_root.path())
        || metadata_binding.path() != expected.metadata_dir
        || metadata_binding.identity() != &expected.metadata_dir_identity
    {
        bail!("staged worktree metadata directory identity changed");
    }
    let worktree_git_file = current_worktree_path.join(".git");
    let metadata_gitdir_file = expected.metadata_dir.join("gitdir");
    let metadata_head_file = expected.metadata_dir.join("HEAD");
    let original_worktree_git =
        BoundedRegularReader::identity(&worktree_git_file)? == expected.worktree_git_file_identity;
    if (!original_worktree_git && !allow_relative_rewrite)
        || BoundedRegularReader::identity(&metadata_head_file)?
            != expected.metadata_head_file_identity
    {
        bail!("staged worktree metadata file identity changed");
    }
    verify_metadata_branch(&metadata_head_file, branch)?;
    let original_metadata_gitdir = BoundedRegularReader::identity(&metadata_gitdir_file)?
        == expected.metadata_gitdir_file_identity;
    if allow_relative_rewrite {
        verify_relative_worktree_common_dir(&expected.metadata_dir, repository)?;
        if original_worktree_git {
            let target = read_git_metadata_path(&worktree_git_file, true)?;
            let resolved = fs::canonicalize(resolve_metadata_path(current_worktree_path, &target))
                .context("failed to resolve pre-rewrite worktree .git link")?;
            if resolved != expected.metadata_dir {
                bail!("worktree .git link content changed before relative rewrite");
            }
        } else {
            let target = relative_links::compute_relative_git_path(
                current_worktree_path,
                &expected.metadata_dir,
            )?;
            verify_exact_relative_link(&worktree_git_file, true, &target)?;
            if fs::canonicalize(current_worktree_path.join(&target))? != expected.metadata_dir {
                bail!("rewritten worktree .git link does not resolve to its recorded metadata");
            }
        }
        if original_metadata_gitdir {
            let target = read_git_metadata_path(&metadata_gitdir_file, false)?;
            let resolved = resolve_metadata_path(&expected.metadata_dir, &target);
            let matches_staging =
                staging_path.is_some_and(|staging| resolved == staging.join(".git"));
            let matches_final =
                fs::canonicalize(&resolved).ok().as_ref() == Some(&worktree_git_file);
            if !matches_staging && !matches_final {
                bail!("metadata gitdir link content changed before relative rewrite");
            }
        } else {
            let target = relative_links::compute_relative_git_path(
                &expected.metadata_dir,
                &worktree_git_file,
            )?;
            verify_exact_relative_link(&metadata_gitdir_file, false, &target)?;
            if fs::canonicalize(expected.metadata_dir.join(&target))? != worktree_git_file {
                bail!("rewritten metadata gitdir link does not resolve to its recorded worktree");
            }
        }
    }
    Ok(original_metadata_gitdir)
}

fn verify_exact_relative_link(path: &Path, worktree_git_file: bool, expected: &str) -> Result<()> {
    let target = read_git_metadata_path(path, worktree_git_file)?;
    let target_text = target.to_str().context("relative Git link is not UTF-8")?;
    if target.is_absolute() || target_text.contains('\\') || target_text != expected {
        bail!("Git link does not match the expected relative POSIX target");
    }
    let bytes = if worktree_git_file {
        relative_links::format_worktree_git_file(expected)?
    } else {
        relative_links::format_metadata_gitdir_file(expected)?
    };
    if BoundedRegularReader::read(path, MAX_WORKTREE_METADATA_BYTES)? != bytes {
        bail!("relative Git link is not in canonical format");
    }
    Ok(())
}

fn verify_relative_worktree_common_dir(
    metadata_dir: &Path,
    repository: &ManagedRepositoryBinding,
) -> Result<()> {
    let target = read_git_metadata_path(&metadata_dir.join("commondir"), false)?;
    let resolved = fs::canonicalize(resolve_metadata_path(metadata_dir, &target))
        .context("failed to resolve relative worktree commondir")?;
    if resolved != repository.common_dir
        || identity_for_path(&resolved)? != repository.common_dir_identity
    {
        bail!("relative worktree commondir does not match the bound repository");
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelativeLinkPublicationPoint {
    BeforeFinalRename,
    AfterFinalRename,
    AfterWorktreeGitRewrite,
    AfterMetadataGitdirRewrite,
}

#[cfg(test)]
thread_local! {
    static RELATIVE_LINK_PUBLICATION_INTERRUPT: std::cell::Cell<Option<RelativeLinkPublicationPoint>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn interrupt_relative_link_publication(point: RelativeLinkPublicationPoint) -> Result<()> {
    RELATIVE_LINK_PUBLICATION_INTERRUPT.with(|pending| {
        if pending.get() == Some(point) {
            pending.set(None);
            bail!("interrupted relative link publication at {point:?}");
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn capture_managed_worktree_binding(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    root: &SafeRoot,
    name: &str,
    branch: &str,
    branch_created_by_mars: bool,
    base_oid: Oid,
    created_branch_oid: Oid,
) -> Result<ManagedWorktreeBinding> {
    root.verify()?;
    let path = fs::canonicalize(root.path().join(name))
        .with_context(|| format!("failed to resolve created worktree path for '{name}'"))?;
    if path.parent() != Some(root.path()) || path.file_name() != Some(OsStr::new(name)) {
        bail!("created worktree path is not a direct child of its managed root");
    }
    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_dir = fs::canonicalize(metadata_parent.join(name))
        .with_context(|| format!("failed to resolve created worktree metadata for '{name}'"))?;
    if metadata_dir.parent() != Some(metadata_root.path())
        || metadata_dir.file_name() != Some(OsStr::new(name))
    {
        bail!("created worktree metadata is not bound beneath the Git common directory");
    }

    let worktree_git_file = path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        &path,
    )?;
    verify_metadata_branch(&metadata_head_file, branch)?;
    let observed_branch = repo
        .find_branch(branch, BranchType::Local)
        .with_context(|| format!("failed to find created branch '{branch}'"))?
        .get()
        .target()
        .with_context(|| format!("created branch '{branch}' has no direct target"))?;
    if observed_branch != created_branch_oid {
        bail!("created branch OID changed while recording worktree binding");
    }

    Ok(ManagedWorktreeBinding {
        name: name.to_string(),
        root: root.path().to_path_buf(),
        root_identity: root.identity().clone(),
        path_identity: identity_for_path(&path)?,
        path,
        metadata_dir_identity: identity_for_path(&metadata_dir)?,
        metadata_dir,
        worktree_git_file_identity: BoundedRegularReader::identity(&worktree_git_file)?,
        metadata_gitdir_file_identity: BoundedRegularReader::identity(&metadata_gitdir_file)?,
        metadata_head_file_identity: BoundedRegularReader::identity(&metadata_head_file)?,
        branch: branch.to_string(),
        branch_created_by_mars,
        base_oid: base_oid.to_string(),
        created_branch_oid: created_branch_oid.to_string(),
        created_at_unix_nanos: None,
        creation_lock_pending: true,
    })
}

fn verify_managed_worktree_binding(
    repo: &Repository,
    repository: &ManagedRepositoryBinding,
    binding: &ManagedWorktreeBinding,
    delete_branch: bool,
) -> Result<VerifiedManagedWorktree> {
    if managed_repository_binding(repo)? != *repository {
        bail!("repository identity changed since the managed worktree registry was opened");
    }
    let normalized_name = normalize_agent_id(&binding.name)?;
    if normalized_name != binding.name {
        bail!("managed worktree name is not canonical");
    }
    let root = SafeRoot::open_existing(&binding.root)?;
    if root.identity() != &binding.root_identity {
        bail!(
            "managed worktree root identity changed for '{}'",
            binding.name
        );
    }
    let path = fs::canonicalize(&binding.path)
        .with_context(|| format!("managed worktree path is missing for '{}'", binding.name))?;
    if path != binding.path
        || path.parent() != Some(root.path())
        || path.file_name() != Some(OsStr::new(&binding.name))
        || identity_for_path(&path)? != binding.path_identity
    {
        bail!(
            "managed worktree path binding changed for '{}'; --force cannot bypass this check",
            binding.name
        );
    }

    let metadata_parent = repository.common_dir.join("worktrees");
    let metadata_root = SafeRoot::open_existing(&metadata_parent)?;
    let metadata_dir = fs::canonicalize(&binding.metadata_dir).with_context(|| {
        format!(
            "managed worktree metadata is missing for '{}'",
            binding.name
        )
    })?;
    if metadata_dir != binding.metadata_dir
        || metadata_dir.parent() != Some(metadata_root.path())
        || metadata_dir.file_name() != Some(OsStr::new(&binding.name))
        || identity_for_path(&metadata_dir)? != binding.metadata_dir_identity
    {
        bail!(
            "managed worktree metadata binding changed for '{}'; --force cannot bypass this check",
            binding.name
        );
    }

    let worktree_git_file = path.join(".git");
    let metadata_gitdir_file = metadata_dir.join("gitdir");
    let metadata_head_file = metadata_dir.join("HEAD");
    if BoundedRegularReader::identity(&worktree_git_file)? != binding.worktree_git_file_identity
        || BoundedRegularReader::identity(&metadata_gitdir_file)?
            != binding.metadata_gitdir_file_identity
        || BoundedRegularReader::identity(&metadata_head_file)?
            != binding.metadata_head_file_identity
    {
        bail!(
            "managed worktree metadata file identity changed for '{}'; refusing removal",
            binding.name
        );
    }
    verify_gitdir_backlinks(
        &worktree_git_file,
        &metadata_dir,
        &metadata_gitdir_file,
        &path,
    )?;
    verify_metadata_branch(&metadata_head_file, &binding.branch)?;

    let branch_oid = repo
        .find_branch(&binding.branch, BranchType::Local)
        .with_context(|| format!("managed branch '{}' is missing", binding.branch))?
        .get()
        .target()
        .with_context(|| format!("managed branch '{}' has no direct target", binding.branch))?;
    let base_oid = Oid::from_str(&binding.base_oid).context("managed base OID is malformed")?;
    let created_oid =
        Oid::from_str(&binding.created_branch_oid).context("managed branch OID is malformed")?;
    if binding.branch_created_by_mars
        && created_oid != base_oid
        && !repo
            .graph_descendant_of(created_oid, base_oid)
            .context("failed to verify create-time branch ancestry")?
    {
        bail!("create-time branch OID is not derived from the recorded base OID");
    }
    if branch_oid != created_oid
        && !repo
            .graph_descendant_of(branch_oid, created_oid)
            .context("failed to verify current managed branch ancestry")?
    {
        bail!(
            "managed branch '{}' was rewritten outside its recorded ancestry; refusing removal",
            binding.branch
        );
    }
    if delete_branch && !binding.branch_created_by_mars {
        bail!(
            "refusing to delete branch '{}' because it predated this managed worktree",
            binding.branch
        );
    }

    Ok(VerifiedManagedWorktree { path, branch_oid })
}

fn verify_gitdir_backlinks(
    worktree_git_file: &Path,
    metadata_dir: &Path,
    metadata_gitdir_file: &Path,
    worktree_path: &Path,
) -> Result<()> {
    let worktree_target = read_git_metadata_path(worktree_git_file, true)?;
    let worktree_target = resolve_metadata_path(worktree_path, &worktree_target);
    let worktree_target = fs::canonicalize(&worktree_target).with_context(|| {
        format!(
            "failed to resolve worktree gitdir backlink {}",
            worktree_target.display()
        )
    })?;
    if worktree_target != metadata_dir {
        bail!("worktree .git file does not point to its recorded metadata directory");
    }

    let metadata_target = read_git_metadata_path(metadata_gitdir_file, false)?;
    let metadata_target = resolve_metadata_path(metadata_dir, &metadata_target);
    let metadata_target = fs::canonicalize(&metadata_target).with_context(|| {
        format!(
            "failed to resolve metadata gitdir backlink {}",
            metadata_target.display()
        )
    })?;
    if metadata_target != worktree_git_file {
        bail!("worktree metadata gitdir does not point back to the recorded .git file");
    }
    Ok(())
}

#[cfg(unix)]
fn read_git_metadata_path(path: &Path, worktree_git_file: bool) -> Result<PathBuf> {
    let mut bytes = BoundedRegularReader::read(path, MAX_WORKTREE_METADATA_BYTES)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if worktree_git_file {
        bytes = bytes
            .strip_prefix(b"gitdir: ")
            .context("worktree .git file has no canonical gitdir prefix")?
            .to_vec();
    }
    if bytes.is_empty() || bytes.iter().any(|byte| matches!(byte, 0 | b'\n' | b'\r')) {
        bail!("Git metadata path is empty or contains an unrepresentable byte");
    }
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

#[cfg(not(unix))]
fn read_git_metadata_path(path: &Path, _worktree_git_file: bool) -> Result<PathBuf> {
    bail!(
        "lossless Git metadata path decoding is unsupported on this platform: {}",
        path.display()
    )
}

fn verify_metadata_branch(head_file: &Path, branch: &str) -> Result<()> {
    let head = BoundedRegularReader::read_utf8(head_file, MAX_WORKTREE_METADATA_BYTES)?;
    let expected = format!("ref: refs/heads/{branch}");
    if head.trim() != expected {
        bail!(
            "managed worktree HEAD binding mismatch: expected '{expected}', observed '{}'",
            head.trim()
        );
    }
    Ok(())
}

fn repository_info(repo: &Repository) -> Result<RepositoryInfo> {
    let path = repo
        .workdir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo.path().to_path_buf());
    repo.find_reference("HEAD")
        .context("failed to inspect repository HEAD backlink")?
        .symbolic_target()
        .context("repository HEAD symbolic target is not valid UTF-8")?;
    let head = match repo.head() {
        Ok(head) => Some(
            head.shorthand()
                .map(ToOwned::to_owned)
                .context("repository HEAD shorthand is not valid UTF-8")?,
        ),
        Err(error) if error.code() == ErrorCode::UnbornBranch => None,
        Err(error) => return Err(error).context("failed to read repository HEAD"),
    };

    Ok(RepositoryInfo {
        path,
        git_dir: repo.path().to_path_buf(),
        head,
    })
}

pub fn normalize_agent_id(agent_id: &str) -> Result<String> {
    let trimmed = agent_id.trim();
    if trimmed.is_empty() {
        bail!("agent id cannot be empty");
    }
    if matches!(trimmed, "." | "..") {
        bail!("agent id cannot be '.' or '..'");
    }
    if trimmed.len() > MAX_AGENT_ID_BYTES {
        bail!("agent id exceeds its {MAX_AGENT_ID_BYTES}-byte limit");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("agent id may only contain ASCII letters, digits, '.', '_' and '-'");
    }

    Ok(trimmed.to_string())
}

fn default_branch_name(name: &str) -> String {
    format!("{DEFAULT_BRANCH_PREFIX}/{name}")
}

fn validate_branch_name(branch_name: &str) -> Result<()> {
    if branch_name.len() > MAX_BRANCH_NAME_BYTES {
        bail!("branch name exceeds its {MAX_BRANCH_NAME_BYTES}-byte limit");
    }
    if !Branch::name_is_valid(branch_name).context("failed to validate branch name")? {
        bail!("branch name is not a valid Git branch: {branch_name}");
    }

    Ok(())
}

fn is_reserved_worktree_root_child(name: impl AsRef<OsStr>) -> bool {
    let name = name.as_ref();
    name.to_string_lossy().starts_with(".mars-")
        || crate::lane_build::is_lane_build_config_directory(name)
}

fn default_worktree_root(repo: &Repository) -> PathBuf {
    let repo_root = repo.workdir().unwrap_or_else(|| repo.path());
    let repo_name = repo_root
        .file_name()
        .and_then(|name| name.to_str())
        .map(sanitize_path_segment)
        .unwrap_or_else(|| "repository".to_string());
    repo_root.join(".mars").join("worktrees").join(repo_name)
}

fn default_worktree_exclude_rule(repo: &Repository) -> Result<String> {
    let root = default_worktree_root(repo);
    let name = root
        .file_name()
        .and_then(OsStr::to_str)
        .context("default root is not UTF-8")?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("default worktree group is not a literal Git ignore path");
    }
    Ok(format!("/.mars/worktrees/{name}/"))
}

fn append_default_worktree_exclude(prior: &[u8], rule: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(prior).context("Git exclude file is not UTF-8")?;
    if prior.contains(&0) || prior.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("Git exclude file exceeds its bounded text contract");
    }
    if text.lines().any(|line| line == rule) {
        return Ok(prior.to_vec());
    }
    let newline: &[u8] = if prior.windows(2).any(|bytes| bytes == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut next = prior.to_vec();
    if !next.is_empty() && !next.ends_with(b"\n") {
        next.extend_from_slice(newline);
    }
    next.extend_from_slice(rule.as_bytes());
    next.extend_from_slice(newline);
    if next.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("default worktree exclusion exceeds the Git text file byte limit");
    }
    Ok(next)
}

// Count the prospective exclude along with the same bounded inputs used by
// status. Do not admit an over-budget write and discover it only afterward.
fn validate_default_exclude_text_budget(
    binding: &RepositoryBindingGuard,
    additional_bytes: usize,
    deadline: Instant,
) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "before default exclude budget recount")?;
    let (inputs, _) = validate_bounded_git_text_inputs_bound(binding, deadline, false)?;
    let mut total = inputs
        .info_exclude
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_sub(MARS_STATUS_EXCLUDES.len()) as u64;
    total = total
        .checked_add(additional_bytes as u64)
        .context("Git text byte count overflowed")?;
    ensure_default_exclude_budget(total, deadline)?;
    let inventory = BoundedTreeWalker::walk_bound_with_options_detailed(
        binding.worktree_binding(),
        BoundedTreeWalkLimits {
            max_depth: 128,
            max_entries: MAX_WORKTREE_STATUS_ENTRIES,
            max_path_bytes: MAX_PERSISTED_PATH_BYTES,
            max_total_path_bytes: MAX_WORKTREE_STATUS_OUTPUT_BYTES.saturating_mul(32),
            max_duration: remaining_worktree_status_time(
                deadline,
                "before default exclude budget",
            )?,
            same_device: true,
        },
        crate::safe_state::BoundedTreeWalkOptions {
            stop_at_nested_repositories: true,
        },
        |entry| {
            if entry.relative_path == Path::new(".git")
                || is_bounded_status_runtime_path(&entry.relative_path)
            {
                return Ok(BoundedTreeWalkAction::Skip);
            }
            if entry.kind == BoundedTreeEntryKind::Directory {
                return Ok(BoundedTreeWalkAction::RecordAndDescend);
            }
            if matches!(
                entry.relative_path.file_name().and_then(OsStr::to_str),
                Some(".gitignore" | ".gitmodules")
            ) {
                if !entry.is_safe_regular_file() {
                    bail!("unsafe Git text input");
                }
                return Ok(BoundedTreeWalkAction::Record);
            }
            Ok(BoundedTreeWalkAction::Skip)
        },
    )?;
    for entry in inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == BoundedTreeEntryKind::RegularFile)
    {
        ensure_worktree_status_deadline(deadline, "during default exclude budget recount")?;
        total += binding
            .worktree_binding()
            .read_relative(&entry.relative_path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
            .len() as u64;
        ensure_default_exclude_budget(total, deadline)?;
    }
    for (common, relative) in [
        (false, "config"),
        (true, "config"),
        (true, "config.worktree"),
    ] {
        ensure_worktree_status_deadline(deadline, "between default exclude config reads")?;
        let bytes = if common {
            binding.read_common_relative_optional(
                Path::new(relative),
                MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
            )?
        } else {
            binding
                .read_git_relative_optional(Path::new(relative), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
        };
        total += bytes.as_ref().map_or(0, Vec::len) as u64;
        ensure_default_exclude_budget(total, deadline)?;
    }
    binding.verify_status_generation()
}

fn ensure_default_exclude_budget(total: u64, deadline: Instant) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "during default exclude budget recount")?;
    if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
        bail!("default worktree exclusion exceeds the Git text aggregate byte limit");
    }
    Ok(())
}

// Use Git's pattern engine without changing the operator's exclude file.
// Test each common-exclude negation against an otherwise ignored exact group,
// then test the prospective file against the actual worktree .gitignore inputs.
fn validate_default_exclude_patterns(
    preview: &SafeRoot,
    workdir: &Path,
    prior: &[u8],
    next: &[u8],
    rule: &str,
    runtime: &SafeRoot,
    deadline: Instant,
) -> Result<()> {
    let info = SafeRoot::open_existing(preview.path().join("info"))?;
    let empty = runtime.reserve_direct_child_directory("empty-worktree")?;
    let negations = default_exclude_negation_probe(prior, rule, deadline)?;
    AtomicStateWriter::write_direct(&info, "exclude", &negations)?;
    require_default_group_ignored(preview.path(), empty.path(), rule, runtime, deadline)
        .context("operator Git exclude negation conflicts with the default worktree group")?;
    AtomicStateWriter::write_direct(&info, "exclude", next)?;
    require_default_group_ignored(preview.path(), workdir, rule, runtime, deadline)
}

fn default_exclude_negation_probe(prior: &[u8], rule: &str, deadline: Instant) -> Result<Vec<u8>> {
    ensure_worktree_status_deadline(deadline, "before default exclude negation probe")?;
    let mut probe = format!("{rule}\n").into_bytes();
    for line in std::str::from_utf8(prior)?.lines() {
        ensure_worktree_status_deadline(deadline, "during default exclude negation probe")?;
        if line.starts_with('!') {
            probe.extend_from_slice(line.as_bytes());
            probe.push(b'\n');
        }
    }
    if probe.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES {
        bail!("Git negation probe exceeds its text bound");
    }
    Ok(probe)
}

#[derive(Default)]
struct DefaultExcludeLocalConfig {
    ignore_case: Option<bool>,
    worktree_config: Option<bool>,
}

// Admit only literal, single-line syntax before any layered config read.
fn parse_default_exclude_local_config(bytes: &[u8]) -> Result<DefaultExcludeLocalConfig> {
    if bytes.len() as u64 > MAX_WORKTREE_GIT_TEXT_FILE_BYTES || bytes.contains(&0) {
        bail!("default exclusion Git config exceeds its bounded text contract");
    }
    let text = std::str::from_utf8(bytes).context("default exclusion Git config is not UTF-8")?;
    let mut config = DefaultExcludeLocalConfig::default();
    let mut section = String::new();
    for raw in text.lines() {
        let mut quoted = false;
        let mut end = raw.len();
        for (offset, ch) in raw.char_indices() {
            match ch {
                '\\' => bail!("Git config escapes and multiline continuations are not admitted for default exclusion"),
                '"' => quoted = !quoted,
                '#' | ';' if !quoted => { end = offset; break; },
                _ => {},
            }
        }
        if quoted {
            bail!("unclosed Git config quote");
        }
        let line = raw[..end].trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let body = line
                .strip_prefix('[')
                .and_then(|line| line.strip_suffix(']'))
                .context("unadmitted Git config section syntax")?
                .trim();
            let name_end = body
                .find(|ch: char| ch.is_ascii_whitespace() || ch == '.')
                .unwrap_or(body.len());
            let name = &body[..name_end];
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                bail!("unadmitted Git config section name");
            }
            section = name.to_ascii_lowercase();
            if matches!(section.as_str(), "include" | "includeif") {
                bail!("Git config include indirection is not admitted for default exclusion");
            }
            let rest = body[name_end..].trim();
            if !rest.is_empty() {
                if matches!(section.as_str(), "core" | "extensions") {
                    bail!("Git core/extensions subsections are not admitted for default exclusion");
                }
                if !(rest.len() >= 2
                    && rest.starts_with('"')
                    && rest.ends_with('"')
                    && !rest[1..rest.len() - 1].contains('"'))
                {
                    bail!("unadmitted Git config subsection syntax");
                }
            }
            continue;
        }
        if section.is_empty() {
            bail!("Git config key has no admitted section");
        }
        let (key, value) = line
            .split_once('=')
            .map_or((line.trim(), None), |(key, value)| {
                (key.trim(), Some(value.trim()))
            });
        if key.is_empty()
            || !key.as_bytes()[0].is_ascii_alphabetic()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("unadmitted Git config key syntax");
        }
        if section == "core" && key.eq_ignore_ascii_case("excludesfile") {
            bail!("Git core.excludesFile indirection is not admitted for default exclusion");
        }
        let slot = if section == "core" && key.eq_ignore_ascii_case("ignorecase") {
            Some(&mut config.ignore_case)
        } else if section == "extensions" && key.eq_ignore_ascii_case("worktreeconfig") {
            Some(&mut config.worktree_config)
        } else {
            None
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                bail!("duplicate Git config policy key");
            }
            let value = value.unwrap_or("true");
            let value = value
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or(value);
            *slot = Some(match value.to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => true,
                "false" | "no" | "off" | "0" => false,
                _ => bail!("Git config policy boolean is not admitted"),
            });
        }
    }
    Ok(config)
}

fn admitted_default_exclude_ignorecase(common: &[u8], worktree: Option<&[u8]>) -> Result<bool> {
    let common = parse_default_exclude_local_config(common)?;
    let worktree = worktree
        .map(parse_default_exclude_local_config)
        .transpose()?;
    if worktree.is_some() && common.worktree_config != Some(true) {
        bail!("Git config.worktree is not admitted without extensions.worktreeConfig");
    }
    Ok(worktree
        .and_then(|config| config.ignore_case)
        .or(common.ignore_case)
        .unwrap_or(false))
}

// libgit2 drops a negation that has no preceding positive pattern in the same
// file. Native Git must decide the effective cross-file ignore precedence.
fn require_default_group_ignored(
    git_dir: &Path,
    workdir: &Path,
    rule: &str,
    runtime: &SafeRoot,
    deadline: Instant,
) -> Result<()> {
    let git = crate::merge::resolve_trusted_executable("git")?;
    let mut environment = BTreeMap::new();
    for (key, value) in [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("LANG", "C"),
        ("LC_ALL", "C"),
    ] {
        environment.insert(key.to_string(), value.to_string());
    }
    let args = default_group_ignore_args(git_dir, workdir, rule);
    runtime.verify()?;
    let output = run_process(
        ProcessSpec::direct(
            "default worktree Git exclusion",
            git,
            args,
            runtime.path(),
            4096,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(
            remaining_worktree_status_time(deadline, "before default exclude Git check")?
                .min(WORKTREE_STATUS_COMMAND_TIMEOUT),
        ))
        .with_active_session_low_load()
        .with_containment(ContainmentPolicy::TrustedBestEffort),
    )?;
    if output.timed_out || output.stdout.is_truncated() || output.stderr.is_truncated() {
        bail!("default worktree Git exclusion exceeded its time/output bound");
    }
    require_bounded_git_process(&output, BoundedGitIsolation::Trusted)?;
    if !output.status.is_some_and(|status| status.success()) {
        bail!(
            "operator Git ignore configuration leaves the default worktree group visible: {}",
            output.stderr.summarize_chars(512).text
        );
    }
    runtime.verify()
}

fn default_group_ignore_args(git_dir: &Path, workdir: &Path, rule: &str) -> [OsString; 11] {
    [
        // Git otherwise prefixes relative paths with the private runtime cwd.
        OsString::from("-C"),
        workdir.as_os_str().to_owned(),
        OsString::from("--git-dir"),
        git_dir.as_os_str().to_owned(),
        OsString::from("--work-tree"),
        workdir.as_os_str().to_owned(),
        OsString::from("check-ignore"),
        OsString::from("--no-index"),
        OsString::from("--quiet"),
        OsString::from("--"),
        OsString::from(rule.trim_start_matches('/')),
    ]
}

#[cfg(test)]
fn reject_default_exclude_negations(
    preview: &Repository,
    prior: &[u8],
    rule: &str,
    deadline: Instant,
) -> Result<()> {
    ensure_worktree_status_deadline(deadline, "before Git pattern evaluation")?;
    let relative = Path::new(
        rule.strip_prefix('/')
            .context("unanchored default exclude")?,
    );
    for line in std::str::from_utf8(prior)?
        .lines()
        .filter(|line| line.starts_with('!'))
    {
        ensure_worktree_status_deadline(deadline, "between Git pattern evaluations")?;
        preview.clear_ignore_rules()?;
        preview.add_ignore_rule(&format!("{rule}\n{line}\n"))?;
        if !preview.status_should_ignore(relative)? {
            bail!("operator Git exclude negation conflicts with the default worktree group");
        }
        ensure_worktree_status_deadline(deadline, "after Git pattern evaluation")?;
    }
    preview.clear_ignore_rules()?;
    Ok(())
}

fn io_root_error_kind(error: &anyhow::Error) -> Option<ErrorKind> {
    error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
}

fn ensure_optional_common_git_info_directory(common: &SafeRoot) -> Result<SafeRoot> {
    common.verify()?;
    match common.bind_existing_managed_direct_child_directory("info") {
        Ok(reserved) => {
            reserved.verify(common)?;
            let info = SafeRoot::open_existing(reserved.path())?;
            if info.identity() != reserved.identity() {
                bail!("common Git info identity changed while binding it");
            }
            common.verify()?;
            Ok(info)
        }
        Err(error) if io_root_error_kind(&error) == Some(ErrorKind::NotFound) => {
            common.verify()?;
            match common.reserve_direct_child_directory("info") {
                Ok(reserved) => {
                    reserved.verify(common)?;
                    let info = SafeRoot::open_existing(reserved.path())?;
                    if info.identity() != reserved.identity() {
                        bail!("common Git info identity changed while creating it");
                    }
                    common.verify()?;
                    Ok(info)
                }
                Err(error) if io_root_error_kind(&error) == Some(ErrorKind::AlreadyExists) => {
                    common.verify()?;
                    let reserved = common.bind_existing_managed_direct_child_directory("info")?;
                    reserved.verify(common)?;
                    let info = SafeRoot::open_existing(reserved.path())?;
                    if info.identity() != reserved.identity() {
                        bail!(
                            "common Git info identity changed while binding a concurrent directory"
                        );
                    }
                    common.verify()?;
                    Ok(info)
                }
                Err(error) => {
                    Err(error).context("failed to initialize optional common Git info directory")
                }
            }
        }
        Err(error) => Err(error).context("failed to bind common Git info directory"),
    }
}

fn ensure_default_worktree_exclude(
    repo: &Repository,
    store: &ManagedWorktreeRegistryStore,
    lock: &ManagedWorktreeRegistryLock,
) -> Result<RegularFileBindingGuard> {
    store.verify_lock(lock)?;
    // Refuse indirection using authenticated, held metadata before libgit2 can
    // open the repository and follow config includes.
    let common = DirectoryBindingGuard::bind(&store.repository.common_dir)?;
    if common.identity() != &store.repository.common_dir_identity
        || common.path().parent() != Some(store.repository.repository_workdir.as_path())
    {
        bail!("default worktree exclusion requires the authenticated primary repository");
    }
    let config = RegularFileBindingGuard::bind(
        common.path().join("config"),
        MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
    )?;
    let worktree_config_path = common.path().join("config.worktree");
    let worktree_config = match fs::symlink_metadata(&worktree_config_path) {
        Ok(_) => Some(RegularFileBindingGuard::bind(
            &worktree_config_path,
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
        )?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("failed to bind Git worktree config"),
    };
    let ignore_case = admitted_default_exclude_ignorecase(
        config.contents(),
        worktree_config
            .as_ref()
            .map(RegularFileBindingGuard::contents),
    )?;
    let verify_config = || -> Result<()> {
        common.verify()?;
        config.verify()?;
        if let Some(config) = &worktree_config {
            config.verify()?;
        } else {
            match fs::symlink_metadata(&worktree_config_path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                _ => bail!("Git worktree config appeared during default exclusion"),
            }
        }
        if common.read_relative(Path::new("config"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
            != config.contents()
            || common
                .read_relative_optional(
                    Path::new("config.worktree"),
                    MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
                )?
                .as_deref()
                != worktree_config
                    .as_ref()
                    .map(RegularFileBindingGuard::contents)
        {
            bail!("Git config changed during default exclusion");
        }
        Ok(())
    };
    verify_config()?;
    let binding = RepositoryBindingGuard::bind(&store.repository.repository_workdir)?;
    verify_config()?;
    if managed_repository_binding(repo)? != store.repository
        || binding.worktree.path() != store.repository.repository_workdir
        || binding.worktree.identity() != &store.repository.repository_workdir_identity
        || binding.common_dir.path() != common.path()
        || binding.common_dir.identity() != common.identity()
        || binding.git_dir.path() != binding.common_dir.path()
    {
        bail!("default worktree exclusion requires the authenticated primary repository");
    }
    let root_bindings = preflight_default_worktree_root(&binding, repo)?;
    let ignore_files = bind_default_ignore_ancestors(&binding)?;
    let ancestor_bytes = ignore_files
        .iter()
        .filter(|(path, _)| path != Path::new(".gitignore"))
        .map(|(_, file)| file.as_ref().map_or(0, |file| file.contents().len()))
        .sum::<usize>();
    common.verify()?;
    binding.common_dir.verify()?;
    let common_root = SafeRoot::open_existing(binding.common_dir.path())?;
    common.verify()?;
    binding.common_dir.verify()?;
    if common_root.identity() != common.identity()
        || common_root.identity() != binding.common_dir.identity()
        || common_root.path() != common.path()
        || common_root.path() != binding.common_dir.path()
    {
        bail!(
            "authenticated common Git directory identity changed while opening a managed SafeRoot"
        );
    }
    let info = ensure_optional_common_git_info_directory(&common_root)?;
    common.verify()?;
    binding.common_dir.verify()?;
    common_root.verify()?;
    let exclude = info.direct_child("exclude")?;
    let old_metadata = match fs::symlink_metadata(&exclude) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("failed to inspect common Git exclude"),
    };
    #[cfg(unix)]
    if old_metadata
        .as_ref()
        .is_some_and(|metadata| metadata.uid() != unsafe { libc::geteuid() })
    {
        bail!("common Git exclude is not owned by the current operator");
    }
    let old = old_metadata
        .as_ref()
        .map(|_| RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES))
        .transpose()?;
    #[cfg(unix)]
    let old_metadata = old
        .as_ref()
        .map(|old| -> Result<fs::Metadata> {
            let metadata = fs::symlink_metadata(&exclude)?;
            old.verify()?;
            #[cfg(unix)]
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o022 != 0
            {
                bail!("common Git exclude ownership or write permissions are unsafe");
            }
            Ok(metadata)
        })
        .transpose()?;
    let prior = binding.read_common_relative_optional(
        Path::new("info/exclude"),
        MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
    )?;
    if prior.as_deref() != old.as_ref().map(RegularFileBindingGuard::contents) {
        bail!("common Git exclude changed while binding it");
    }
    let rule = default_worktree_exclude_rule(repo)?;
    let next = append_default_worktree_exclude(prior.as_deref().unwrap_or_default(), &rule)?;
    let deadline = Instant::now() + WORKTREE_GC_STATUS_TIMEOUT;
    validate_default_exclude_text_budget(
        &binding,
        next.len()
            .saturating_sub(prior.as_ref().map_or(0, Vec::len))
            + ancestor_bytes,
        deadline,
    )?;
    let scratch = store
        .state_root
        .reserve_random_direct_child_directory("mars-exclude-preview")?;
    let result = (|| -> Result<RegularFileBindingGuard> {
        let runtime = SafeRoot::open_existing(scratch.path())?;
        let preview_directory = runtime.reserve_direct_child_directory("git")?;
        let preview = SafeRoot::open_existing(preview_directory.path())?;
        for child in ["objects", "refs", "info"] {
            preview.reserve_direct_child_directory(child)?;
        }
        AtomicStateWriter::write_direct(
            &preview,
            "HEAD",
            b"ref: refs/heads/mars-exclude-preview\n",
        )?;
        AtomicStateWriter::write_direct(
            &preview,
            "config",
            format!(
                "[core]\nrepositoryformatversion = 0\nbare = false\nignorecase = {ignore_case}\n"
            )
            .as_bytes(),
        )?;
        verify_config()?;
        validate_default_exclude_patterns(
            &preview,
            binding.worktree(),
            prior.as_deref().unwrap_or_default(),
            &next,
            &rule,
            &runtime,
            deadline,
        )?;
        let evidence = crate::secure_output::SecureOutputRoot::open_private(scratch.path())?;
        let mut prior_slot = evidence.reserve(OsStr::new("prior-exclude"))?;
        prior_slot.write_bytes_atomic(
            prior.as_deref().unwrap_or_default(),
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize,
        )?;
        let mut next_slot = evidence.reserve(OsStr::new("next-exclude"))?;
        next_slot.write_bytes_atomic(&next, MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?;
        let mut replaced = false;
        let mut installed = None;
        let mut fence = || -> Result<()> {
            store.verify_lock(lock)?;
            verify_config()?;
            binding.verify()?;
            info.verify()?;
            verify_default_worktree_root(&root_bindings, &binding, repo)?;
            verify_default_ignore_ancestors(&binding, &ignore_files)?;
            if !replaced {
                #[cfg(test)]
                run_default_exclude_before_write_hook(&exclude);
                if let Some(old) = &old {
                    old.verify()?;
                } else {
                    info.ensure_direct_child_absent("exclude")?;
                }
                let observed = binding.read_common_relative_optional(
                    Path::new("info/exclude"),
                    MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
                )?;
                if observed != prior
                    || observed.as_deref().unwrap_or_default()
                        != prior_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("operator Git exclude changed before replacement");
                }
                replaced = true;
            } else {
                let new =
                    RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                if new.contents()
                    != next_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("common Git exclude changed after replacement");
                }
                #[cfg(unix)]
                if prior.as_deref() != Some(next.as_slice()) {
                    if let Some(metadata) = &old_metadata {
                        info.bind_owned_direct_child(
                            "exclude",
                            new.identity(),
                            crate::safe_state::DirectChildType::SingleLinkRegularFile,
                        )?
                        .set_permissions_fenced(&info, metadata.permissions().mode() & 0o7777)?;
                    }
                }
                let new =
                    RegularFileBindingGuard::bind(&exclude, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                if new.contents()
                    != next_slot.read_bounded(MAX_WORKTREE_GIT_TEXT_FILE_BYTES as usize)?
                {
                    bail!("common Git exclude changed after replacement");
                }
                validate_default_exclude_text_budget(&binding, ancestor_bytes, deadline)?;
                verify_config()?;
                require_default_group_ignored(
                    binding.common_dir(),
                    binding.worktree(),
                    &rule,
                    &runtime,
                    deadline,
                )?;
                #[cfg(test)]
                run_default_exclude_after_git_hook(binding.worktree());
                store.verify_lock(lock)?;
                verify_config()?;
                info.verify()?;
                verify_default_worktree_root(&root_bindings, &binding, repo)?;
                verify_default_ignore_ancestors(&binding, &ignore_files)?;
                new.verify()?;
                verify_config()?;
                binding.verify()?;
                installed = Some(new);
            }
            Ok(())
        };
        if prior.as_deref() == Some(next.as_slice()) {
            fence()?;
            fence()?;
        } else {
            AtomicStateWriter::write_direct_fenced(&info, "exclude", &next, &mut fence)?;
        }
        installed.context("missing default worktree exclude evidence")
    })();
    scratch.verify(&store.state_root)?;
    if result.is_err() {
        return result.with_context(|| {
            format!(
                "default exclusion refused; inspection evidence retained at {}",
                scratch.path().display()
            )
        });
    }
    remove_direct_child_tree(
        &store.state_root,
        scratch.path().file_name().context("missing preview name")?,
        Some(scratch.identity()),
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )?;
    result
}

// Opening every existing component separately proves ownership and prevents a
// linked or foreign-owned default store from causing an exclude mutation.
fn preflight_default_worktree_root(
    binding: &RepositoryBindingGuard,
    repo: &Repository,
) -> Result<Vec<SafeRoot>> {
    let root = default_worktree_root(repo);
    let relative = root
        .strip_prefix(binding.worktree())
        .context("default worktree root escaped its repository")?;
    let mut path = binding.worktree().to_path_buf();
    let mut held = Vec::new();
    #[cfg(target_os = "linux")]
    let primary_mount = SafeRoot::open_existing(binding.worktree())?.linux_mount_id()?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            bail!("unsafe default root component");
        };
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let root = SafeRoot::open_existing(&path)?;
                if root.identity().device != binding.worktree.identity().device {
                    bail!("default root crosses the repository filesystem");
                }
                #[cfg(target_os = "linux")]
                root.verify_linux_mount_id(primary_mount)?;
                held.push(root);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => break,
            Err(error) => return Err(error).context("failed to preflight default worktree root"),
        }
    }
    binding.verify_status_generation()?;
    Ok(held)
}

fn verify_default_worktree_root(
    held: &[SafeRoot],
    binding: &RepositoryBindingGuard,
    repo: &Repository,
) -> Result<()> {
    for root in held {
        root.verify()?;
    }
    let rebound = preflight_default_worktree_root(binding, repo)?;
    if rebound.len() != held.len()
        || rebound
            .iter()
            .zip(held)
            .any(|(a, b)| a.identity() != b.identity())
    {
        bail!("default worktree root changed before exclude mutation");
    }
    Ok(())
}

type DefaultIgnoreFiles = Vec<(PathBuf, Option<RegularFileBindingGuard>)>;

fn bind_default_ignore_ancestors(binding: &RepositoryBindingGuard) -> Result<DefaultIgnoreFiles> {
    [
        ".gitignore",
        ".mars/.gitignore",
        ".mars/worktrees/.gitignore",
    ]
    .into_iter()
    .map(|relative| {
        let path = binding.worktree().join(relative);
        let file = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let file = RegularFileBindingGuard::bind(path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
                std::str::from_utf8(file.contents()).context("Git ignore file is not UTF-8")?;
                Some(file)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("failed to bind default root ignore input"),
        };
        Ok((PathBuf::from(relative), file))
    })
    .collect()
}

fn verify_default_ignore_ancestors(
    binding: &RepositoryBindingGuard,
    files: &[(PathBuf, Option<RegularFileBindingGuard>)],
) -> Result<()> {
    for (relative, file) in files {
        if let Some(file) = file {
            file.verify()?;
        } else {
            match fs::symlink_metadata(binding.worktree().join(relative)) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                _ => bail!("default root ignore input appeared during exclusion"),
            }
        }
    }
    binding.verify_status_generation()
}

#[cfg(test)]
type DefaultExcludeBeforeWriteHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    static DEFAULT_EXCLUDE_BEFORE_WRITE_HOOK: std::cell::RefCell<Option<DefaultExcludeBeforeWriteHook>> = const { std::cell::RefCell::new(None) };
    static DEFAULT_EXCLUDE_AFTER_GIT_HOOK: std::cell::RefCell<Option<DefaultExcludeBeforeWriteHook>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_default_exclude_before_write_hook(path: &Path) {
    DEFAULT_EXCLUDE_BEFORE_WRITE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

#[cfg(test)]
fn run_default_exclude_after_git_hook(path: &Path) {
    DEFAULT_EXCLUDE_AFTER_GIT_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

// Authenticate the pre-repository-local layout without changing creation defaults.
fn legacy_workspace_worktree_root(repo: &Repository) -> PathBuf {
    let repo_root = repo.workdir().unwrap_or_else(|| repo.path());
    let repo_name = repo_root
        .file_name()
        .and_then(|name| name.to_str())
        .map(sanitize_path_segment)
        .unwrap_or_else(|| "repository".to_string());
    repo_root
        .parent()
        .unwrap_or(repo_root)
        .join(".mars")
        .join("worktrees")
        .join(repo_name)
}

fn resolve_metadata_path(metadata_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        metadata_dir.join(path)
    }
}

fn sanitize_path_segment(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn resolve_base_commit<'repo>(
    repo: &'repo Repository,
    base: Option<&str>,
) -> Result<git2::Commit<'repo>> {
    let object = match base {
        Some(base) => repo
            .revparse_single(base)
            .with_context(|| format!("failed to resolve base revision '{base}'"))?,
        None => repo
            .head()
            .context("repository has no committed HEAD; create an initial commit first")?
            .peel(ObjectType::Commit)
            .context("failed to peel HEAD to a commit")?,
    };

    object
        .peel_to_commit()
        .context("base revision does not resolve to a commit")
}

fn ensure_branch<'repo>(
    repo: &'repo Repository,
    branch_name: &str,
    commit: &git2::Commit<'repo>,
) -> Result<(git2::Branch<'repo>, bool)> {
    match repo.find_branch(branch_name, BranchType::Local) {
        Ok(branch) => Ok((branch, false)),
        Err(error) if error.code() == ErrorCode::NotFound => repo
            .branch(branch_name, commit, false)
            .map(|branch| (branch, true))
            .with_context(|| format!("failed to create local branch '{branch_name}'")),
        Err(error) => Err(error).with_context(|| format!("failed to open branch '{branch_name}'")),
    }
}

fn ensure_branch_for_creation<'repo>(
    repo: &'repo Repository,
    branch_name: &str,
    commit: &git2::Commit<'repo>,
    creation_policy: WorktreeCreationPolicy,
) -> Result<(git2::Branch<'repo>, bool)> {
    match creation_policy {
        WorktreeCreationPolicy::Standard => ensure_branch(repo, branch_name, commit),
        WorktreeCreationPolicy::NeutralFresh { .. } => repo
            .branch(branch_name, commit, false)
            .map(|branch| (branch, true))
            .with_context(|| {
                format!("failed to create fresh neutral worktree branch '{branch_name}'")
            }),
    }
}

fn find_worktree(repo: &Repository, name: &str) -> Result<Option<git2::Worktree>> {
    match repo.find_worktree(name) {
        Ok(worktree) => Ok(Some(worktree)),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to inspect worktree '{name}'")),
    }
}

#[cfg(not(test))]
fn ensure_clean_worktree(_path: &Path) -> Result<()> {
    bail!(
        "effectful worktree cleanliness decisions are unsupported without a capability-bound repository input"
    )
}

#[cfg(test)]
fn ensure_clean_worktree(path: &Path) -> Result<()> {
    if !bounded_worktree_is_clean(
        path,
        MAX_WORKTREE_STATUS_ENTRIES,
        MAX_WORKTREE_STATUS_OUTPUT_BYTES,
        WORKTREE_STATUS_TIMEOUT,
    )? {
        bail!("worktree is dirty; rerun with --force to remove it anyway");
    }
    Ok(())
}

#[derive(Debug)]
enum GitAssociationMarker {
    Directory(DirectoryBindingGuard),
    File(Box<RegularFileBindingGuard>),
}

impl GitAssociationMarker {
    fn bind(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path).with_context(|| {
            format!(
                "failed to inspect Git association marker {}",
                path.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            bail!(
                "Git association marker must not be a symbolic link: {}",
                path.display()
            );
        }
        if metadata.is_dir() {
            return DirectoryBindingGuard::bind(path).map(Self::Directory);
        }
        if metadata.is_file() {
            return RegularFileBindingGuard::bind(path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)
                .map(|binding| Self::File(Box::new(binding)));
        }
        bail!(
            "Git association marker has an unsupported file type: {}",
            path.display()
        )
    }

    fn verify(&self) -> Result<()> {
        match self {
            Self::Directory(binding) => {
                if identity_for_path(binding.path())? != *binding.identity() {
                    bail!("Git directory association marker changed");
                }
                Ok(())
            }
            Self::File(binding) => binding.verify(),
        }
    }
}

/// Binds the complete repository pathname association, including the
/// worktree `.git` marker and an optional linked-worktree `commondir` file.
/// Reopening the repository must resolve to the exact held Git and common
/// directories before any security decision may be accepted.
#[derive(Debug)]
pub(crate) struct RepositoryBindingGuard {
    worktree: DirectoryBindingGuard,
    git_marker: GitAssociationMarker,
    git_dir: DirectoryBindingGuard,
    common_dir: DirectoryBindingGuard,
    objects_dir: DirectoryBindingGuard,
    commondir_marker: Option<RegularFileBindingGuard>,
}

impl RepositoryBindingGuard {
    pub(crate) fn bind(path: &Path) -> Result<Self> {
        let worktree =
            DirectoryBindingGuard::bind(path).context("failed to bind repository worktree")?;
        let git_marker = GitAssociationMarker::bind(&worktree.path().join(".git"))?;
        let repository = crate::git_repository::open(worktree.path()).with_context(|| {
            format!(
                "failed to open bound repository {}",
                worktree.path().display()
            )
        })?;
        let repository_worktree = repository
            .workdir()
            .context("repository binding requires a non-bare worktree")?;
        if identity_for_path(repository_worktree)? != *worktree.identity() {
            bail!("Git repository worktree does not match the bound worktree directory");
        }
        let git_dir = DirectoryBindingGuard::bind(repository.path())?;
        let common_dir = DirectoryBindingGuard::bind(repository.commondir())?;
        let objects_dir = DirectoryBindingGuard::bind(repository.commondir().join("objects"))?;
        let commondir_path = git_dir.path().join("commondir");
        let commondir_marker = match fs::symlink_metadata(&commondir_path) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => Some(
                RegularFileBindingGuard::bind(&commondir_path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?,
            ),
            Ok(_) => bail!(
                "Git commondir association marker has an unsupported file type: {}",
                commondir_path.display()
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect Git commondir marker {}",
                        commondir_path.display()
                    )
                })
            }
        };
        let binding = Self {
            worktree,
            git_marker,
            git_dir,
            common_dir,
            objects_dir,
            commondir_marker,
        };
        binding.verify()?;
        Ok(binding)
    }

    pub(crate) fn worktree(&self) -> &Path {
        self.worktree.path()
    }

    pub(crate) fn worktree_binding(&self) -> &DirectoryBindingGuard {
        &self.worktree
    }

    pub(crate) fn git_dir(&self) -> &Path {
        self.git_dir.path()
    }

    pub(crate) fn common_dir(&self) -> &Path {
        self.common_dir.path()
    }

    pub(crate) fn read_git_relative(&self, relative: &Path, max_bytes: u64) -> Result<Vec<u8>> {
        self.git_dir.read_relative(relative, max_bytes)
    }

    pub(crate) fn read_git_relative_optional(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.git_dir.read_relative_optional(relative, max_bytes)
    }

    pub(crate) fn read_common_relative_optional(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.common_dir.read_relative_optional(relative, max_bytes)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.worktree
            .verify()
            .context("repository worktree changed")?;
        self.git_marker
            .verify()
            .context("repository .git association changed")?;
        if identity_for_path(self.git_dir.path())? != *self.git_dir.identity()
            || identity_for_path(self.common_dir.path())? != *self.common_dir.identity()
            || identity_for_path(self.objects_dir.path())? != *self.objects_dir.identity()
        {
            bail!("repository Git directory association changed");
        }
        let commondir_path = self.git_dir.path().join("commondir");
        match &self.commondir_marker {
            Some(binding) => binding
                .verify()
                .context("repository commondir association changed")?,
            None => match fs::symlink_metadata(&commondir_path) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Ok(_) => bail!("repository commondir association appeared during operation"),
                Err(error) => return Err(error).context("failed to recheck repository commondir"),
            },
        }
        let reopened = crate::git_repository::open(self.worktree.path())
            .context("failed to reopen bound repository association")?;
        let reopened_worktree = reopened
            .workdir()
            .context("reopened repository is unexpectedly bare")?;
        if identity_for_path(reopened_worktree)? != *self.worktree.identity()
            || identity_for_path(reopened.path())? != *self.git_dir.identity()
            || identity_for_path(reopened.commondir())? != *self.common_dir.identity()
            || identity_for_path(reopened.commondir().join("objects"))?
                != *self.objects_dir.identity()
        {
            bail!("repository pathname association resolved to different filesystem objects");
        }
        self.git_marker
            .verify()
            .context("repository .git association changed after reopen")?;
        if let Some(binding) = &self.commondir_marker {
            binding
                .verify()
                .context("repository commondir association changed after reopen")?;
        }
        Ok(())
    }

    pub(crate) fn verify_status_generation(&self) -> Result<()> {
        self.worktree.verify()?;
        self.git_dir.verify()?;
        self.common_dir.verify()?;
        self.objects_dir.verify()?;
        self.git_marker.verify()?;
        if let Some(binding) = &self.commondir_marker {
            binding.verify()?;
        }
        Ok(())
    }
}

#[allow(dead_code)]
impl RepositoryCleanlinessCapability {
    fn capture(manager: &WorktreeManager) -> Result<Self> {
        let repository_handle = manager.open_repository()?;
        let repository = managed_repository_binding(&repository_handle)?;
        let capability = Self { repository };
        capability.require_clean_for_manager(manager)?;
        Ok(capability)
    }

    fn require_clean_for_manager(&self, manager: &WorktreeManager) -> Result<()> {
        let repository_handle = manager.open_repository()?;
        let repository = managed_repository_binding(&repository_handle)?;
        self.require_clean_for_repository(&repository)
    }

    fn require_clean_for_repository(&self, repository: &ManagedRepositoryBinding) -> Result<()> {
        if repository != &self.repository {
            bail!("repository cleanliness capability belongs to a different managed repository");
        }
        let binding = RepositoryBindingGuard::bind(&repository.repository_workdir)
            .context("failed to rebind managed repository cleanliness capability")?;
        self.verify_primary_association(repository, &binding)?;
        require_bound_repository_clean(&binding, "primary repository", None)?;
        self.verify_primary_association(repository, &binding)
    }

    fn require_clean_related_worktree(
        &self,
        path: &Path,
        staging_root: Option<&Path>,
    ) -> Result<()> {
        let primary = RepositoryBindingGuard::bind(&self.repository.repository_workdir)
            .context("failed to rebind managed repository cleanliness capability")?;
        self.verify_primary_association(&self.repository, &primary)?;
        let worktree = RepositoryBindingGuard::bind(path)
            .context("failed to bind created managed worktree cleanliness")?;
        if worktree.common_dir.path() != self.repository.common_dir
            || worktree.common_dir.identity() != &self.repository.common_dir_identity
        {
            bail!(
                "created managed worktree does not belong to the repository cleanliness capability"
            );
        }
        require_bound_repository_clean(&worktree, "created managed worktree", staging_root)?;
        primary.verify()?;
        self.verify_primary_association(&self.repository, &primary)
    }

    fn verify_primary_association(
        &self,
        repository: &ManagedRepositoryBinding,
        binding: &RepositoryBindingGuard,
    ) -> Result<()> {
        binding.verify()?;
        if binding.worktree.path() != repository.repository_workdir
            || binding.worktree.identity() != &repository.repository_workdir_identity
            || binding.git_dir.path() != repository.common_dir
            || binding.git_dir.identity() != &repository.common_dir_identity
            || binding.common_dir.path() != repository.common_dir
            || binding.common_dir.identity() != &repository.common_dir_identity
        {
            bail!("repository cleanliness capability binding no longer matches its repository");
        }
        Ok(())
    }
}

impl CreationCleanliness<'_> {
    fn require_clean_for_repository(&self, repository: &ManagedRepositoryBinding) -> Result<()> {
        match self {
            Self::Bound(cleanliness) => cleanliness.require_clean_for_repository(repository),
            Self::NonpublishableSimulation => Ok(()),
            #[cfg(test)]
            Self::TestOnly => Ok(()),
        }
    }

    fn require_clean_related_worktree(
        &self,
        path: &Path,
        staging_root: Option<&Path>,
    ) -> Result<()> {
        match self {
            Self::Bound(cleanliness) => {
                cleanliness.require_clean_related_worktree(path, staging_root)
            }
            Self::NonpublishableSimulation => Ok(()),
            #[cfg(test)]
            Self::TestOnly => Ok(()),
        }
    }
}

fn require_bound_repository_clean(
    binding: &RepositoryBindingGuard,
    label: &str,
    staging_root: Option<&Path>,
) -> Result<()> {
    let (dirty, _, _) = bounded_repository_status_paths_bound_for_checkout(
        binding,
        MAX_WORKTREE_STATUS_ENTRIES,
        MAX_WORKTREE_STATUS_OUTPUT_BYTES,
        WORKTREE_GC_STATUS_TIMEOUT,
        staging_root,
    )?;
    if !dirty.is_empty() {
        bail!("{label} is dirty; managed worktree creation requires clean repository state");
    }
    binding.verify()
}

#[cfg(test)]
fn bounded_worktree_is_clean(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<bool> {
    Ok(
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
            .status
            .is_empty(),
    )
}

/// Returns a fail-closed, output-bounded Git porcelain status snapshot.  Git
/// runs as a killable trusted subprocess instead of in an in-process libgit2
/// call whose wall-clock work cannot be interrupted. Inventory and repository
/// map scans use process-group ownership so they function without a delegated
/// user-systemd session. Live GC dirtiness prefers verified containment and
/// falls back to the same trusted path when a delegated user manager is
/// absent, so Fake completion-hook reaping can finish on GitHub runners.
pub(crate) fn bounded_repository_status_paths(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    let binding = RepositoryBindingGuard::bind(path)?;
    bounded_repository_status_paths_bound(&binding, max_entries, max_output_bytes, timeout)
}

fn bounded_repository_gc_status_paths(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    bounded_repository_gc_status_paths_with_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Verified,
    )
}

fn bounded_repository_gc_status_paths_trusted(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    bounded_repository_gc_status_paths_with_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Trusted,
    )
}

fn bounded_repository_gc_status_paths_with_isolation(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    isolation: BoundedGitIsolation,
) -> Result<BoundedStatusPathRecords> {
    let binding = RepositoryBindingGuard::bind(path)?;
    binding.verify()?;
    let records = match isolation {
        BoundedGitIsolation::Verified => {
            bounded_worktree_records_with_ignored(path, max_entries, max_output_bytes, timeout)?
        }
        BoundedGitIsolation::Trusted => bounded_worktree_records_with_ignored_trusted(
            path,
            max_entries,
            max_output_bytes,
            timeout,
        )?,
    };
    let mut merged = parse_porcelain_v1_z(&records.status, max_entries)?
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let ignored = parse_nul_paths(&records.ignored, max_entries)?;
    for path in ignored {
        if is_bounded_status_runtime_path(&path) {
            continue;
        }
        merged.entry(path).or_insert([b'?', b'?']);
        if merged.len() > max_entries {
            bail!("bounded GC status exceeded its combined parsed entry limit");
        }
    }
    binding.verify()?;
    Ok(merged.into_iter().collect())
}

type BoundedStatusPathRecords = Vec<(PathBuf, [u8; 2])>;

pub(crate) fn bounded_repository_status_paths_bound(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedStatusPathRecords> {
    let (paths, _, _) = bounded_repository_status_paths_bound_with_process_wait(
        binding,
        max_entries,
        max_output_bytes,
        timeout,
    )?;
    Ok(paths)
}

pub(crate) fn bounded_repository_status_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    bounded_repository_status_paths_bound_for_checkout(
        binding,
        max_entries,
        max_output_bytes,
        timeout,
        None,
    )
}

fn bounded_repository_status_paths_bound_for_checkout(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    staging_root: Option<&Path>,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    binding.verify()?;
    let records = bounded_worktree_records(
        binding.worktree(),
        max_entries,
        max_output_bytes,
        timeout,
        staging_root,
    )?;
    binding.verify()?;
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

pub(crate) fn bounded_repository_map_status_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    supervisor: bool,
) -> Result<(BoundedStatusPathRecords, Duration, Duration)> {
    binding.verify()?;
    let path = binding.worktree();
    let records = if supervisor && bounded_status_external_context(path)?.is_some() {
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
    } else {
        bounded_worktree_records_trusted(path, max_entries, max_output_bytes, timeout)?
    };
    binding.verify()?;
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

/// Trusted bounded Git status whose metadata validation walk records
/// permission-denied directories instead of failing. The fourth tuple element
/// lists those worktree-relative directory paths, deduplicated and sorted.
pub(crate) fn bounded_repository_status_paths_bound_with_process_wait_trusted_allowing_unreadable(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(BoundedStatusPathRecords, Duration, Duration, Vec<PathBuf>)> {
    binding.verify()?;
    let records = bounded_worktree_records_trusted_allowing_unreadable(
        binding.worktree(),
        max_entries,
        max_output_bytes,
        timeout,
    )?;
    binding.verify()?;
    let mut unreadable_directories = records.unreadable_directories;
    unreadable_directories.sort();
    unreadable_directories.dedup();
    Ok((
        parse_porcelain_v1_z(&records.status, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
        unreadable_directories,
    ))
}

pub(crate) fn bounded_repository_visible_paths_bound_with_process_wait(
    binding: &RepositoryBindingGuard,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<(Vec<PathBuf>, Duration, Duration)> {
    binding.verify()?;
    let path = binding.worktree();
    let records = if bounded_status_external_context(path)?.is_some() {
        bounded_worktree_records(path, max_entries, max_output_bytes, timeout, None)?
    } else {
        bounded_worktree_records_trusted(path, max_entries, max_output_bytes, timeout)?
    };
    binding.verify()?;
    Ok((
        parse_nul_paths(&records.visible, max_entries)?,
        records.process_queue_wait,
        records.cleanup_elapsed,
    ))
}

struct BoundedWorktreeRecords {
    visible: Vec<u8>,
    status: Vec<u8>,
    ignored: Vec<u8>,
    process_queue_wait: Duration,
    cleanup_elapsed: Duration,
    /// Worktree-relative paths of directories the Git text prevalidation walk
    /// could not open or list because of a permission error. Only the
    /// allow-unreadable status mode populates this; it stays empty otherwise.
    unreadable_directories: Vec<PathBuf>,
}
