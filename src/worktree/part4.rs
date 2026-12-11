fn bounded_worktree_records(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    staging_root: Option<&Path>,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_mode(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        false,
        BoundedGitIsolation::Verified,
        false,
        staging_root,
    )
}

fn bounded_worktree_records_trusted(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_mode(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        false,
        BoundedGitIsolation::Trusted,
        false,
        None,
    )
}

/// Trusted bounded status whose Git text prevalidation walk records
/// permission-denied directories instead of failing; their paths are returned
/// in `BoundedWorktreeRecords::unreadable_directories`.
fn bounded_worktree_records_trusted_allowing_unreadable(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_mode(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        false,
        BoundedGitIsolation::Trusted,
        true,
        None,
    )
}

fn bounded_worktree_records_with_ignored(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_with_ignored_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Verified,
    )
}

fn bounded_worktree_records_with_ignored_trusted(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_with_ignored_isolation(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        BoundedGitIsolation::Trusted,
    )
}

fn bounded_worktree_records_with_ignored_isolation(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    isolation: BoundedGitIsolation,
) -> Result<BoundedWorktreeRecords> {
    bounded_worktree_records_mode(
        path,
        max_entries,
        max_output_bytes,
        timeout,
        true,
        isolation,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_worktree_records_mode(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    collect_ignored: bool,
    isolation: BoundedGitIsolation,
    allow_unreadable_directories: bool,
    staging_root: Option<&Path>,
) -> Result<BoundedWorktreeRecords> {
    let (_process_lock, deadline, process_queue_wait) =
        enter_bounded_status_process_scope(path, timeout)?;
    let mut timings = crate::process_runner::PhaseTimings::new(
        deadline - timeout,
        Some(deadline),
        timeout,
        process_queue_wait,
        "runtime_root_setup",
    );
    let result = (|| {
        ensure_worktree_status_deadline(deadline, "before bounded-status runtime-root setup")?;
        let state_root = bounded_status_runtime_root(path, staging_root)?;
        ensure_worktree_status_deadline(deadline, "after bounded-status runtime-root setup")?;
        let mut records = bounded_worktree_status_in_runtime_until_timed(
            path,
            max_entries,
            max_output_bytes,
            &state_root,
            |_| Ok(()),
            deadline,
            collect_ignored,
            isolation,
            allow_unreadable_directories,
            &mut timings,
        )?;
        records.process_queue_wait = process_queue_wait;
        Ok(records)
    })();
    diagnose_bounded_status_result(result, &timings)
}

fn diagnose_bounded_status_result<T>(
    result: Result<T>,
    timings: &crate::process_runner::PhaseTimings,
) -> Result<T> {
    let summary = timings.snapshot(worktree_status_now());
    tracing::debug!(timings = %summary, completed = result.is_ok(), "bounded-status main operation finished");
    result.map_err(|error| {
        append_bounded_status_diagnostics(error, format!("bounded-status main timing: {summary}"))
    })
}

fn append_bounded_status_diagnostics(
    error: anyhow::Error,
    diagnostics: impl std::fmt::Display,
) -> anyhow::Error {
    // Keep the original Display classification and anyhow's typed cause chain.
    // Do not expand the source chain here: inner errors can contain sensitive data.
    // Callers must also summarize secondary failures without their private paths.
    let message = format!("{error}; {diagnostics}");
    error.context(message)
}

/// Copy only known classification labels, never the secondary error's dynamic
/// text or source chain. Unknown errors still receive the redacted category.
fn redacted_bounded_status_secondary(error: &anyhow::Error, category: &str) -> String {
    const CLASSIFICATIONS: &[&str] = &[
        "failed to remove bounded-status private runtime",
        "private directory scavenging exceeded its total time budget",
        "private directory scavenging limits must be non-zero",
        "private directory scavenging deadline overflowed",
        "worktree status exhausted its total time budget",
        "worktree status total time budget overflowed",
        "unexpected entry in private residue root requires manual inspection",
        "private residue root is missing its held stable lock file",
        "private residue root contains duplicate directory identities",
        "private residue tree exceeded its bounded safety contract",
        "private residue lock is unsafe or changed",
        "private residue entry is not an owner-private directory",
        "private residue directory identity changed while binding",
        "private residue directory changed before bounded audit",
        "private residue quarantine does not encode a canonical source name",
        "private residue quarantine identity is malformed or changed",
        "private residue entry changed owner or filesystem",
        "private residue directory has unsafe mode",
        "private residue directory identity changed",
        "private residue file is not owner-private and single-link",
        "private residue symlink has an unsafe link count",
        "private residue contains a special file",
        "held directory binding changed",
        "directory pathname binding disappeared",
        "directory pathname binding changed",
        "held regular-file binding changed",
        "regular-file pathname binding disappeared",
        "regular-file pathname binding changed",
        "Git directory association marker changed",
        "kernel state lock was presented with a different root inode",
        "kernel state lock descriptor identity changed unexpectedly",
        "kernel state lock path does not name its opened descriptor",
        "kernel state lock path was rebound while its original inode remained locked",
        "kernel state lock is not an owner-private single-link regular file",
        "safe root path is no longer reachable",
        "safe root identity changed",
        "safe root path was replaced",
        "safe root mount binding changed",
        "safe root mount id changed",
    ];
    let mut labels = Vec::new();
    for cause in error.chain() {
        let message = cause.to_string();
        for &label in CLASSIFICATIONS {
            if (message == label
                || message.strip_prefix(label).is_some_and(|suffix| {
                    suffix.starts_with(": ")
                        || suffix.starts_with(" at ")
                        || (label == "worktree status exhausted its total time budget"
                            && [" before ", " after ", " during "]
                                .iter()
                                .any(|&phase| suffix.starts_with(phase)))
                }))
                && !labels.contains(&label)
            {
                labels.push(label);
            }
        }
    }
    if labels.is_empty() {
        format!("<redacted:{category}-error>")
    } else {
        format!("{}: <redacted:{category}-error>", labels.join(": "))
    }
}

#[derive(Default)]
struct BoundedStatusProcessLocks {
    active: std::sync::Mutex<BTreeSet<PathBuf>>,
    ready: std::sync::Condvar,
}

struct BoundedStatusProcessGuard {
    worktree: PathBuf,
}

impl Drop for BoundedStatusProcessGuard {
    fn drop(&mut self) {
        let locks = BOUNDED_STATUS_PROCESS_LOCK.get_or_init(BoundedStatusProcessLocks::default);
        let mut active = locks
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        active.remove(&self.worktree);
        locks.ready.notify_all();
    }
}

fn enter_bounded_status_process_scope(
    path: &Path,
    timeout: Duration,
) -> Result<(BoundedStatusProcessGuard, Instant, Duration)> {
    validate_worktree_status_timeout(timeout)?;
    let queued_at = Instant::now();
    let process_lock = lock_bounded_status_process(path)?;
    let process_queue_wait = queued_at.elapsed();
    let deadline = worktree_status_deadline(timeout)?;
    Ok((process_lock, deadline, process_queue_wait))
}

fn lock_bounded_status_process(path: &Path) -> Result<BoundedStatusProcessGuard> {
    // This key only schedules callers; RepositoryBindingGuard still establishes
    // the no-follow security binding before any repository state is consumed.
    let worktree = fs::canonicalize(path).context("failed to resolve bounded-status worktree")?;
    let locks = BOUNDED_STATUS_PROCESS_LOCK.get_or_init(BoundedStatusProcessLocks::default);
    let mut active = locks
        .active
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    while active.contains(&worktree) {
        active = locks
            .ready
            .wait(active)
            .unwrap_or_else(|error| error.into_inner());
    }
    active.insert(worktree.clone());
    Ok(BoundedStatusProcessGuard { worktree })
}

#[cfg(all(test, target_os = "linux"))]
fn bounded_worktree_is_clean_in_runtime<F>(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    state_root: &SafeRoot,
    after_index_snapshot: F,
) -> Result<bool>
where
    F: FnOnce(&SafeRoot) -> Result<()>,
{
    let (_process_lock, deadline, _) = enter_bounded_status_process_scope(path, timeout)?;
    bounded_worktree_status_in_runtime_until(
        path,
        max_entries,
        max_output_bytes,
        state_root,
        after_index_snapshot,
        deadline,
        false,
        BoundedGitIsolation::Verified,
    )
    .map(|records| records.status.is_empty())
}

#[cfg(all(test, target_os = "linux"))]
fn bounded_worktree_is_clean_in_runtime_unlocked<F>(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    timeout: Duration,
    state_root: &SafeRoot,
    after_index_snapshot: F,
) -> Result<bool>
where
    F: FnOnce(&SafeRoot) -> Result<()>,
{
    let deadline = worktree_status_deadline(timeout)?;
    bounded_worktree_status_in_runtime_until(
        path,
        max_entries,
        max_output_bytes,
        state_root,
        after_index_snapshot,
        deadline,
        false,
        BoundedGitIsolation::Verified,
    )
    .map(|records| records.status.is_empty())
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn bounded_worktree_status_in_runtime_until<F>(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    state_root: &SafeRoot,
    after_index_snapshot: F,
    deadline: Instant,
    collect_ignored: bool,
    isolation: BoundedGitIsolation,
) -> Result<BoundedWorktreeRecords>
where
    F: FnOnce(&SafeRoot) -> Result<()>,
{
    let now = worktree_status_now();
    let mut timings = crate::process_runner::PhaseTimings::new(
        now,
        Some(deadline),
        deadline.saturating_duration_since(now),
        Duration::ZERO,
        "repository_binding",
    );
    let result = bounded_worktree_status_in_runtime_until_timed(
        path,
        max_entries,
        max_output_bytes,
        state_root,
        after_index_snapshot,
        deadline,
        collect_ignored,
        isolation,
        false,
        &mut timings,
    );
    diagnose_bounded_status_result(result, &timings)
}

#[allow(clippy::too_many_arguments)]
fn bounded_worktree_status_in_runtime_until_timed<F>(
    path: &Path,
    max_entries: usize,
    max_output_bytes: usize,
    state_root: &SafeRoot,
    after_index_snapshot: F,
    deadline: Instant,
    collect_ignored: bool,
    isolation: BoundedGitIsolation,
    allow_unreadable_directories: bool,
    timings: &mut crate::process_runner::PhaseTimings,
) -> Result<BoundedWorktreeRecords>
where
    F: FnOnce(&SafeRoot) -> Result<()>,
{
    timings.enter("repository_binding", worktree_status_now());
    let repository_binding = RepositoryBindingGuard::bind(path)
        .context("failed to bind bounded-status repository association")?;
    let external_context = bounded_status_external_context(path)?;
    if external_context.is_some() && isolation != BoundedGitIsolation::Verified {
        bail!("external bounded status requires verified containment");
    }
    if let Some(context) = &external_context {
        let expected = external_bounded_status_runtime_root(context)?;
        if expected.path() != state_root.path() || expected.identity() != state_root.identity() {
            bail!("bounded-status runtime does not match its external worktree binding");
        }
    }
    let worktree_binding = repository_binding.worktree_binding();
    timings.enter("kernel_runtime_lock", worktree_status_now());
    let lock_timeout =
        remaining_worktree_status_time(deadline, "before bounded-status runtime lock acquisition")?
            .min(WORKTREE_STATUS_LOCK_TIMEOUT);
    let status_lock = KernelStateLock::acquire_direct_with_timeout(
        state_root,
        WORKTREE_STATUS_RUNTIME_LOCK,
        lock_timeout,
    )
    .context("failed to acquire bounded-status runtime lock")?;
    ensure_worktree_status_deadline(deadline, "after bounded-status runtime lock acquisition")?;
    status_lock.verify_direct_binding(state_root)?;
    timings.enter("startup_scavenging", worktree_status_now());
    scavenge_bounded_status_runtimes_until(state_root, WORKTREE_STATUS_SCAVENGE_LIMITS, deadline)
        .context("failed to scavenge bounded-status crash residue")?;
    status_lock.verify_direct_binding(state_root)?;
    ensure_worktree_status_deadline(deadline, "after bounded-status startup cleanup")?;
    timings.enter("metadata_validation", worktree_status_now());
    let git_dir_binding = DirectoryBindingGuard::bind(repository_binding.git_dir())
        .context("failed to bind bounded-status Git directory")?;
    let common_dir_binding = DirectoryBindingGuard::bind(repository_binding.common_dir())
        .context("failed to bind bounded-status Git common directory")?;
    verify_repository_status_bindings(worktree_binding, &git_dir_binding, &common_dir_binding)?;
    let (git_text_inputs, unreadable_directories) = validate_bounded_git_text_inputs_bound(
        &repository_binding,
        deadline,
        allow_unreadable_directories,
    )?;
    ensure_worktree_status_deadline(deadline, "after opening bounded-status repository")?;
    timings.enter("head_capture", worktree_status_now());
    let raw_head = repository_binding
        .read_git_relative(Path::new("HEAD"), MAX_WORKTREE_HEAD_BYTES)
        .context("failed to capture bounded-status HEAD")?;
    validate_bounded_head(&raw_head)?;
    let head = resolve_bounded_head(&repository_binding, &raw_head)?;
    ensure_worktree_status_deadline(deadline, "after capturing bounded-status HEAD")?;
    timings.enter("index_capture_validation", worktree_status_now());
    let index = repository_binding
        .read_git_relative_optional(Path::new("index"), MAX_WORKTREE_INDEX_BYTES)
        .context("failed to capture bounded-status index")?;
    if let Some(index) = &index {
        validate_bounded_index_bytes(index)?;
    }
    ensure_worktree_status_deadline(deadline, "after capturing bounded-status index")?;
    timings.enter("objects_binding", worktree_status_now());
    let common_objects = SafeRoot::open_existing(repository_binding.common_dir().join("objects"))?;
    ensure_worktree_status_deadline(deadline, "after binding bounded-status objects")?;
    timings.enter("runtime_reservation", worktree_status_now());
    let runtime = state_root.reserve_random_direct_child_directory(WORKTREE_STATUS_RUNTIME_SEED)?;
    let result = (|| -> Result<BoundedWorktreeRecords> {
        ensure_worktree_status_deadline(deadline, "after reserving bounded-status runtime")?;
        timings.enter("runtime_open", worktree_status_now());
        let runtime_root = SafeRoot::open_existing(runtime.path())?;
        ensure_worktree_status_deadline(deadline, "after opening bounded-status runtime")?;
        timings.enter("home_setup", worktree_status_now());
        runtime_root.reserve_direct_child_directory("home")?;
        ensure_worktree_status_deadline(deadline, "after bounded-status HOME setup")?;
        timings.enter("tmp_setup", worktree_status_now());
        runtime_root.reserve_direct_child_directory("tmp")?;
        ensure_worktree_status_deadline(deadline, "after bounded-status TMP setup")?;
        timings.enter("git_root_setup", worktree_status_now());
        let git_dir = runtime_root.reserve_direct_child_directory("git")?;
        let git_root = SafeRoot::open_existing(git_dir.path())?;
        git_root.reserve_direct_child_directory("refs")?;
        let info_dir = git_root.reserve_direct_child_directory("info")?;
        if let Some(exclude) = &git_text_inputs.info_exclude {
            let info_root = SafeRoot::open_existing(info_dir.path())?;
            AtomicStateWriter::write_direct(&info_root, "exclude", exclude)?;
        }
        ensure_worktree_status_deadline(deadline, "after bounded-status Git root setup")?;
        #[cfg(test)]
        worktree_status_test_checkpoint("before_index_staging");
        timings.enter("index_staging", worktree_status_now());
        if let Some(index) = &index {
            AtomicStateWriter::write_direct(&git_root, "index", index)?;
        }
        ensure_worktree_status_deadline(deadline, "after bounded-status index staging")?;
        #[cfg(test)]
        worktree_status_test_checkpoint("before_callback");
        timings.enter("callback", worktree_status_now());
        after_index_snapshot(&runtime_root)?;
        ensure_worktree_status_deadline(deadline, "after bounded-status setup callback")?;
        #[cfg(test)]
        worktree_status_test_checkpoint("before_head_staging");
        timings.enter("head_staging", worktree_status_now());
        AtomicStateWriter::write_direct(&git_root, "HEAD", &head)?;
        #[cfg(test)]
        worktree_status_test_checkpoint("after_head_staging");
        ensure_worktree_status_deadline(deadline, "after bounded-status HEAD staging")?;
        timings.enter("object_link", worktree_status_now());
        #[cfg(target_os = "linux")]
        let same_filesystem = existing_paths_share_device(git_root.path(), common_objects.path());
        #[cfg(not(target_os = "linux"))]
        let same_filesystem = false;
        if external_context.is_none() && same_filesystem {
            create_validated_object_link(&git_root, common_objects.path())?;
        } else {
            create_bounded_status_object_alternate(&git_root, common_objects.path())?;
        }
        ensure_worktree_status_deadline(deadline, "after bounded-status object-link setup")?;
        timings.enter("worktree_link", worktree_status_now());
        let worktree_alias = if external_context.is_some() {
            repository_binding.worktree().to_path_buf()
        } else {
            create_bounded_status_worktree_link(&runtime_root, path)?
        };
        let external_visibility = external_context
            .as_ref()
            .map(|context| {
                BoundedStatusExternalVisibility::bind(
                    context,
                    state_root,
                    &runtime_root,
                    repository_binding.worktree(),
                    &common_objects,
                )
            })
            .transpose()?;
        ensure_worktree_status_deadline(deadline, "after bounded-status worktree-link setup")?;
        let git_context = BoundedGitContext {
            worktree: &worktree_alias,
            worktree_target: repository_binding.worktree(),
            runtime_root: &runtime_root,
            git_dir: git_dir.path(),
            objects_target: common_objects.path(),
            core_filemode: git_text_inputs.core_filemode,
            isolation,
            repository_binding: &repository_binding,
            external_visibility: external_visibility.as_ref(),
        };
        timings.enter("git_index_listing", worktree_status_now());
        let visible = run_bounded_git_records(
            &git_context,
            [
                "--no-optional-locks",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            max_entries,
            max_output_bytes,
            deadline,
            "bounded managed-worktree index listing",
        )?;
        ensure_worktree_status_deadline(deadline, "after bounded managed-worktree index listing")?;
        timings.enter("git_index_flag_validation", worktree_status_now());
        let index_flags = run_bounded_git_records(
            &git_context,
            [
                "--no-optional-locks",
                "ls-files",
                "--stage",
                "-v",
                "-z",
                "--sparse",
            ],
            max_entries,
            max_output_bytes,
            deadline,
            "bounded managed-worktree index flag validation",
        )?;
        validate_bounded_git_index_records(&index_flags, max_entries)?;
        timings.enter("git_fsmonitor_validation", worktree_status_now());
        let fsmonitor_flags = run_bounded_git_records(
            &git_context,
            [
                "--no-optional-locks",
                "ls-files",
                "--stage",
                "-f",
                "-z",
                "--sparse",
            ],
            max_entries,
            max_output_bytes,
            deadline,
            "bounded managed-worktree fsmonitor flag validation",
        )?;
        validate_bounded_git_index_records(&fsmonitor_flags, max_entries)?;
        timings.enter("git_status", worktree_status_now());
        let bytes = run_bounded_git_records(
            &git_context,
            [
                "--no-optional-locks",
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--no-renames",
                "--ignore-submodules=all",
            ],
            max_entries,
            max_output_bytes,
            deadline,
            "bounded managed-worktree status",
        )?;
        ensure_worktree_status_deadline(deadline, "after bounded managed-worktree status")?;
        let status_entries = bytes.iter().filter(|byte| **byte == 0).count();
        let remaining_entries = max_entries
            .checked_sub(status_entries)
            .context("bounded worktree status exceeded its combined entry limit")?;
        let remaining_output_bytes = max_output_bytes
            .checked_sub(bytes.len())
            .context("bounded worktree status exceeded its combined output limit")?;
        let ignored = if collect_ignored {
            timings.enter("git_ignored_listing", worktree_status_now());
            let ignored = run_bounded_git_records(
                &git_context,
                [
                    "--no-optional-locks",
                    "ls-files",
                    "-z",
                    "--others",
                    "--ignored",
                    "--exclude-standard",
                    "--exclude=!.mars",
                    "--exclude=!.mars/**",
                    "--exclude=!.mars-cache",
                    "--exclude=!.mars-cache/**",
                    "--exclude=!/.maco",
                    "--exclude=!/.maco/**",
                    "--exclude=!/.maco-cache",
                    "--exclude=!/.maco-cache/**",
                    "--exclude=!target",
                    "--exclude=!target/**",
                    "--exclude=!.agent/temp",
                    "--exclude=!.agent/temp/**",
                    "--exclude=!.agent/storage",
                    "--exclude=!.agent/storage/**",
                    "--exclude=!.agents/live",
                    "--exclude=!.agents/live/**",
                    "--exclude=!.agents/temp",
                    "--exclude=!.agents/temp/**",
                    "--exclude=!.agents/storage",
                    "--exclude=!.agents/storage/**",
                ],
                remaining_entries,
                remaining_output_bytes,
                deadline,
                "bounded managed-worktree ignored listing",
            )?;
            ensure_worktree_status_deadline(deadline, "after bounded ignored listing")?;
            ignored
        } else {
            Vec::new()
        };
        timings.enter("repository_verification", worktree_status_now());
        verify_repository_status_bindings(worktree_binding, &git_dir_binding, &common_dir_binding)?;
        ensure_worktree_status_deadline(deadline, "after bounded-status repository verification")?;
        Ok(BoundedWorktreeRecords {
            visible,
            status: bytes,
            ignored,
            process_queue_wait: Duration::ZERO,
            cleanup_elapsed: Duration::ZERO,
            unreadable_directories,
        })
    })();
    // Cleanup has a separate budget; it must not become part of the failing main phase.
    timings.freeze(worktree_status_now());
    let finished = finish_bounded_status_runtime(result, state_root, &status_lock).map(
        |(mut records, cleanup_elapsed)| {
            records.cleanup_elapsed = cleanup_elapsed;
            records
        },
    );
    let verification_started = worktree_status_now();
    let finished = finish_with_status_lock_verification(
        finished,
        status_lock.verify_direct_binding(state_root),
    );
    let lock_elapsed = worktree_status_now().saturating_duration_since(verification_started);
    let repository_started = worktree_status_now();
    let finished = finish_with_repository_binding_verification(
        finished,
        repository_binding.verify_status_generation(),
    );
    let finished = finish_with_repository_binding_verification(
        finished,
        external_context
            .as_ref()
            .map_or(Ok(()), |context| context.revalidate()),
    );
    let repository_elapsed = worktree_status_now().saturating_duration_since(repository_started);
    tracing::debug!(
        lock_verification_ms = lock_elapsed.as_millis(),
        repository_verification_ms = repository_elapsed.as_millis(),
        "bounded-status final verification finished"
    );
    finished.map_err(|error| {
        append_bounded_status_diagnostics(
            error,
            format!(
                "bounded-status final verification: lock_elapsed_ms={} repository_elapsed_ms={}",
                lock_elapsed.as_millis(),
                repository_elapsed.as_millis()
            ),
        )
    })
}

/// Final cleanup has its own finite budget. A main-operation timeout must not
/// prevent removal of the private index and runtime it already created. The
/// runtime lock stays held until cleanup and the final binding checks finish.
fn finish_bounded_status_runtime<T>(
    result: Result<T>,
    state_root: &SafeRoot,
    status_lock: &KernelStateLock,
) -> Result<(T, Duration)> {
    let cleanup_started = worktree_status_now();
    let cleanup = (|| -> Result<usize> {
        let deadline = worktree_status_deadline(WORKTREE_STATUS_SCAVENGE_LIMITS.max_duration)?;
        status_lock.verify_direct_binding(state_root)?;
        let removed = scavenge_bounded_status_runtimes_until(
            state_root,
            WORKTREE_STATUS_SCAVENGE_LIMITS,
            deadline,
        )
        .context("failed to remove bounded-status private runtime")?;
        status_lock.verify_direct_binding(state_root)?;
        ensure_worktree_status_deadline(deadline, "after bounded-status runtime cleanup")?;
        Ok(removed)
    })();
    let cleanup_elapsed = worktree_status_now().saturating_duration_since(cleanup_started);
    tracing::debug!(
        elapsed_ms = cleanup_elapsed.as_millis(),
        completed = cleanup.is_ok(),
        "bounded-status private runtime cleanup finished"
    );
    let cleanup_completed = cleanup.is_ok();
    let finished = match (result, cleanup) {
        (Ok(value), Ok(_)) => Ok((value, cleanup_elapsed)),
        (Err(error), Ok(_)) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
        (Err(error), Err(cleanup_error)) => Err(append_bounded_status_diagnostics(
            error,
            format!(
                "bounded-status runtime cleanup also failed: {}",
                redacted_bounded_status_secondary(&cleanup_error, "cleanup")
            ),
        )),
    };
    finished.map_err(|error| {
        append_bounded_status_diagnostics(
            error,
            format!(
                "bounded-status cleanup: elapsed_ms={} completed={cleanup_completed}",
                cleanup_elapsed.as_millis()
            ),
        )
    })
}

fn validate_bounded_head(bytes: &[u8]) -> Result<()> {
    let value = std::str::from_utf8(bytes)
        .context("bounded-status HEAD is not UTF-8")?
        .trim();
    if value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(());
    }
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("bounded-status supports only SHA-1 repositories");
    }
    let Some(reference) = value.strip_prefix("ref: ") else {
        bail!("bounded-status HEAD is neither an object id nor symbolic reference");
    };
    if !reference.starts_with("refs/heads/")
        || reference.ends_with(['/', '.'])
        || reference.contains("..")
        || reference.contains("@{")
        || reference.contains("//")
        || reference.bytes().any(|byte| {
            byte.is_ascii_control()
                || byte == b' '
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
    {
        bail!("bounded-status HEAD contains an unsafe symbolic reference");
    }
    Ok(())
}

fn verify_repository_status_bindings(
    worktree: &DirectoryBindingGuard,
    git_dir: &DirectoryBindingGuard,
    common_dir: &DirectoryBindingGuard,
) -> Result<()> {
    worktree
        .verify()
        .context("bounded-status worktree changed")?;
    git_dir
        .verify()
        .context("bounded-status Git directory changed")?;
    common_dir
        .verify()
        .context("bounded-status Git common directory changed")
}

fn finish_with_repository_binding_verification<T>(
    result: Result<T>,
    verification: Result<()>,
) -> Result<T> {
    match (result, verification) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(binding_error)) => Err(binding_error),
        (Err(error), Err(binding_error)) => Err(append_bounded_status_diagnostics(
            error,
            format!(
                "operation also lost its repository pathname binding: {}",
                redacted_bounded_status_secondary(&binding_error, "binding")
            ),
        )),
    }
}

fn resolve_bounded_head(repository: &RepositoryBindingGuard, head: &[u8]) -> Result<Vec<u8>> {
    let value = std::str::from_utf8(head)
        .context("bounded-status HEAD is not UTF-8")?
        .trim();
    if value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(format!("{}\n", value.to_ascii_lowercase()).into_bytes());
    }
    let reference = value
        .strip_prefix("ref: ")
        .context("bounded-status HEAD has no supported target")?;
    let reference_path = Path::new(reference);
    if repository.git_dir() != repository.common_dir()
        && repository
            .read_git_relative_optional(reference_path, MAX_WORKTREE_HEAD_BYTES)?
            .is_some()
    {
        bail!("bounded-status rejects a linked-worktree shadow branch reference");
    }
    let loose =
        repository.read_common_relative_optional(reference_path, MAX_WORKTREE_HEAD_BYTES)?;
    if let Some(loose) = loose {
        let oid = parse_bounded_loose_reference(&loose)?;
        return Ok(format!("{oid}\n").into_bytes());
    }
    if let Some(packed) = repository
        .read_common_relative_optional(Path::new("packed-refs"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
    {
        if let Some(oid) = parse_bounded_packed_reference(&packed, reference)? {
            return Ok(format!("{oid}\n").into_bytes());
        }
    }
    // A symbolic target absent from both loose and packed refs is the exact
    // unborn-branch representation. Preserve it only after bounded lookup.
    Ok(format!("ref: {reference}\n").into_bytes())
}

fn parse_bounded_loose_reference(bytes: &[u8]) -> Result<String> {
    let value = std::str::from_utf8(bytes)
        .context("bounded-status loose reference is not UTF-8")?
        .trim();
    if value.starts_with("ref: ") {
        bail!("bounded-status rejects symbolic loose-reference chains");
    }
    if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("bounded-status loose reference is not a SHA-1 object id");
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_bounded_packed_reference(bytes: &[u8], reference: &str) -> Result<Option<String>> {
    let contents = std::str::from_utf8(bytes).context("bounded-status packed-refs is not UTF-8")?;
    let mut found = None;
    for line in contents.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut fields = line.split(' ');
        let oid = fields
            .next()
            .context("packed-refs entry omitted object id")?;
        let name = fields
            .next()
            .context("packed-refs entry omitted reference name")?;
        if fields.next().is_some()
            || oid.len() != 40
            || !oid.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !name.starts_with("refs/")
        {
            bail!("bounded-status packed-refs contains a malformed entry");
        }
        if name == reference && found.replace(oid.to_ascii_lowercase()).is_some() {
            bail!("bounded-status packed-refs contains a duplicate reference");
        }
    }
    Ok(found)
}

fn validate_bounded_index_bytes(bytes: &[u8]) -> Result<()> {
    const HEADER_BYTES: usize = 12;
    const ENTRY_FIXED_BYTES: usize = 62;
    const CHECKSUM_BYTES: usize = 20;
    const CE_EXTENDED: u16 = 0x4000;
    const CE_VALID: u16 = 0x8000;
    const SPARSE_DIRECTORY_MODE: u32 = 0o040000;

    if bytes.len() < HEADER_BYTES.saturating_add(CHECKSUM_BYTES) || &bytes[..4] != b"DIRC" {
        bail!("bounded-status SHA-1 index has an invalid header");
    }
    let payload_end = bytes.len() - CHECKSUM_BYTES;
    let expected_checksum = sha1_digest(&bytes[..payload_end])?;
    let checksum_mismatch = expected_checksum
        .iter()
        .zip(&bytes[payload_end..])
        .fold(0_u8, |difference, (expected, observed)| {
            difference | (expected ^ observed)
        });
    if checksum_mismatch != 0 {
        bail!("bounded-status index checksum is invalid");
    }
    let version = bounded_index_u32(bytes, 4)?;
    if !matches!(version, 2 | 3) {
        bail!("bounded-status index version {version} is unsupported");
    }
    let entry_count = usize::try_from(bounded_index_u32(bytes, 8)?)
        .context("bounded-status index entry count overflowed")?;
    if entry_count > MAX_WORKTREE_STATUS_ENTRIES {
        bail!("bounded-status index exceeds its entry limit");
    }
    let mut cursor = HEADER_BYTES;
    for _ in 0..entry_count {
        let fixed_end = cursor
            .checked_add(ENTRY_FIXED_BYTES)
            .context("bounded-status index entry offset overflowed")?;
        if fixed_end > payload_end {
            bail!("bounded-status index entry is truncated");
        }
        let mode = bounded_index_u32(bytes, cursor + 24)?;
        if mode == SPARSE_DIRECTORY_MODE {
            bail!("bounded-status rejects sparse-directory index entries");
        }
        let flags = bounded_index_u16(bytes, cursor + 60)?;
        if flags & CE_VALID != 0 {
            bail!("bounded-status rejects assume-unchanged index entries");
        }
        if flags & CE_EXTENDED != 0 {
            bail!("bounded-status rejects extended index flags");
        }
        let path_end = bytes[fixed_end..payload_end]
            .iter()
            .position(|byte| *byte == 0)
            .map(|offset| fixed_end + offset)
            .context("bounded-status index entry path is not terminated")?;
        let path_len = path_end.saturating_sub(fixed_end);
        let encoded_len = usize::from(flags & 0x0fff);
        if path_len == 0 || (encoded_len < 0x0fff && encoded_len != path_len) {
            bail!("bounded-status index entry path length is invalid");
        }
        let unpadded = path_end
            .checked_add(1)
            .and_then(|end| end.checked_sub(cursor))
            .context("bounded-status index entry length overflowed")?;
        let padded = unpadded
            .checked_add((8 - (unpadded % 8)) % 8)
            .context("bounded-status index padding overflowed")?;
        cursor = cursor
            .checked_add(padded)
            .context("bounded-status index cursor overflowed")?;
        if cursor > payload_end {
            bail!("bounded-status index entry padding is truncated");
        }
    }
    let mut saw_tree = false;
    let mut saw_resolve_undo = false;
    while cursor < payload_end {
        let header_end = cursor
            .checked_add(8)
            .context("bounded-status index extension offset overflowed")?;
        if header_end > payload_end {
            bail!("bounded-status index extension header is truncated");
        }
        let signature = &bytes[cursor..cursor + 4];
        let length = usize::try_from(bounded_index_u32(bytes, cursor + 4)?)
            .context("bounded-status index extension length overflowed")?;
        let extension_end = header_end
            .checked_add(length)
            .context("bounded-status index extension length overflowed")?;
        if extension_end > payload_end {
            bail!("bounded-status index extension payload is truncated");
        }
        if !signature[0].is_ascii_uppercase() {
            bail!("bounded-status rejects required or stateful index extensions");
        }
        let already_seen = match signature {
            b"TREE" => &mut saw_tree,
            b"REUC" => &mut saw_resolve_undo,
            _ => bail!("bounded-status rejects unsupported or stateful optional index extensions"),
        };
        if *already_seen {
            bail!("bounded-status rejects duplicate index extensions");
        }
        *already_seen = true;

        // TREE and REUC are optional derived caches, not sources of stage-0
        // tracked state. The checksum-bound index is copied byte-for-byte into
        // the private runtime, where ordinary Git commands derive status from
        // the entries above. In particular, REUC only retains removed conflict
        // stages for an explicit future `checkout -m`; bounded status neither
        // consumes nor trusts that payload. A malformed payload therefore
        // makes private Git fail closed without changing the captured index.
        cursor = extension_end;
    }
    Ok(())
}

fn sha1_digest(bytes: &[u8]) -> Result<[u8; 20]> {
    let byte_length = u64::try_from(bytes.len()).context("SHA-1 input length overflowed")?;
    let bit_length = byte_length
        .checked_mul(8)
        .context("SHA-1 bit length overflowed")?;
    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut chunks = bytes.chunks_exact(64);
    for chunk in &mut chunks {
        let mut block = [0_u8; 64];
        block.copy_from_slice(chunk);
        sha1_compress(&mut state, &block);
    }
    let remainder = chunks.remainder();
    let tail_blocks = if remainder.len() < 56 { 1 } else { 2 };
    let tail_len = tail_blocks * 64;
    let mut tail = [0_u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    tail[tail_len - 8..tail_len].copy_from_slice(&bit_length.to_be_bytes());
    for block in tail[..tail_len].chunks_exact(64) {
        let mut block_array = [0_u8; 64];
        block_array.copy_from_slice(block);
        sha1_compress(&mut state, &block_array);
    }
    let mut digest = [0_u8; 20];
    for (word, output) in state.iter().zip(digest.chunks_exact_mut(4)) {
        output.copy_from_slice(&word.to_be_bytes());
    }
    Ok(digest)
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut words = [0_u32; 80];
    for (index, bytes) in block.chunks_exact(4).enumerate() {
        words[index] = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for index in 16..80 {
        words[index] =
            (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                .rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (index, word) in words.iter().enumerate() {
        let (function, constant) = match index {
            0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(function)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = next;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn bounded_index_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .context("bounded-status index integer offset overflowed")?;
    let raw: [u8; 4] = bytes
        .get(offset..end)
        .context("bounded-status index integer is truncated")?
        .try_into()
        .context("bounded-status index integer has the wrong width")?;
    Ok(u32::from_be_bytes(raw))
}

fn bounded_index_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .context("bounded-status index integer offset overflowed")?;
    let raw: [u8; 2] = bytes
        .get(offset..end)
        .context("bounded-status index integer is truncated")?
        .try_into()
        .context("bounded-status index integer has the wrong width")?;
    Ok(u16::from_be_bytes(raw))
}

fn validate_bounded_git_index_records(bytes: &[u8], max_entries: usize) -> Result<()> {
    let mut entries = 0usize;
    for record in bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        entries = entries.saturating_add(1);
        if entries > max_entries {
            bail!("bounded-status index validation exceeded its entry limit");
        }
        let separator = record
            .iter()
            .position(|byte| *byte == b'\t')
            .context("bounded-status index validation omitted a path separator")?;
        let header = &record[..separator];
        if header.len() < 3 || header[1] != b' ' {
            bail!("bounded-status index validation returned a malformed header");
        }
        let tag = header[0];
        let header = std::str::from_utf8(&header[2..])
            .context("bounded-status index validation header is not ASCII")?;
        let mode = header
            .split_ascii_whitespace()
            .next()
            .context("bounded-status index validation omitted an entry mode")?;
        if mode == "040000" {
            bail!("bounded-status rejects sparse-directory index entries");
        }
        if tag == b'S' || tag.is_ascii_lowercase() {
            bail!("bounded-status rejects hidden index-entry state");
        }
    }
    Ok(())
}

struct BoundedGitTextInputs {
    info_exclude: Option<Vec<u8>>,
    core_filemode: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BoundedLocalGitConfig {
    pub(crate) core_filemode: bool,
    pub(crate) core_hooks_path_present: bool,
}

pub(crate) fn parse_bounded_local_git_config(
    bytes: Option<&[u8]>,
) -> Result<BoundedLocalGitConfig> {
    let Some(bytes) = bytes else {
        return Ok(BoundedLocalGitConfig {
            core_filemode: true,
            core_hooks_path_present: false,
        });
    };
    if bytes.contains(&0) {
        bail!("repository-local Git config contains a NUL byte");
    }

    let mut in_core = false;
    let mut core_filemode = None;
    let mut core_hooks_path_present = false;
    for raw_line in bytes.split(|byte| *byte == b'\n') {
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let line = raw_line.trim_ascii();
        if line.is_empty() || matches!(line.first(), Some(b'#' | b';')) {
            continue;
        }
        if line.first() == Some(&b'[') {
            let close = line
                .iter()
                .position(|byte| *byte == b']')
                .context("repository-local Git config contains a malformed section")?;
            let trailing = line[close.saturating_add(1)..].trim_ascii();
            if !trailing.is_empty() && !matches!(trailing.first(), Some(b'#' | b';')) {
                bail!("repository-local Git config contains a malformed section suffix");
            }
            in_core = line[1..close].trim_ascii().eq_ignore_ascii_case(b"core");
            continue;
        }
        if !in_core {
            continue;
        }

        let key_end = line
            .iter()
            .position(|byte| byte.is_ascii_whitespace() || *byte == b'=')
            .unwrap_or(line.len());
        let key = &line[..key_end];
        if !key.eq_ignore_ascii_case(b"filemode") && !key.eq_ignore_ascii_case(b"hookspath") {
            continue;
        }
        let rest = line[key_end..].trim_ascii();
        let value = rest
            .strip_prefix(b"=")
            .context("repository-local Git config policy entry must use an explicit value")?
            .trim_ascii();
        if key.eq_ignore_ascii_case(b"hookspath") {
            core_hooks_path_present = true;
            continue;
        }
        if core_filemode.is_some() {
            bail!("repository-local core.filemode must appear at most once");
        }
        core_filemode = Some(match value {
            b"true" => true,
            b"false" => false,
            _ => bail!("repository-local core.filemode must be exactly true or false"),
        });
    }

    Ok(BoundedLocalGitConfig {
        core_filemode: core_filemode.unwrap_or(true),
        core_hooks_path_present,
    })
}

const MARS_STATUS_EXCLUDES: &[u8] = b"\n.mars/\n.mars-cache/\n/.maco/\n/.maco-cache/\n.agent/temp/\n.agent/storage/\n.agents/live/\n.agents/temp/\n.agents/storage/\ntarget/\n.worktrees/\n.worktrees-quarantine-*/\n";

fn is_bounded_status_runtime_path(path: &Path) -> bool {
    path.starts_with(".mars")
        || path.starts_with(".mars-cache")
        || path.starts_with(".maco")
        || path.starts_with(".maco-cache")
        || path.starts_with("target")
        || path.starts_with(".agent/temp")
        || path.starts_with(".agent/storage")
        || path.starts_with(".agents/live")
        || path.starts_with(".agents/temp")
        || path.starts_with(".agents/storage")
        || crate::repo_map::is_ignored_worktree_store_path(path)
}

#[cfg(test)]
#[test]
fn bounded_status_excludes_only_retained_runtime_root_components() {
    for path in [".maco", ".maco/state", ".maco-cache", ".maco-cache/blob"] {
        assert!(is_bounded_status_runtime_path(Path::new(path)), "{path}");
    }
    for path in [".maco-cache-docs/blob", "src/.maco/state", ".maco.rs"] {
        assert!(!is_bounded_status_runtime_path(Path::new(path)), "{path}");
    }
}

fn append_nested_repository_excludes(excludes: &mut Vec<u8>, boundaries: &[PathBuf]) -> Result<()> {
    for boundary in boundaries {
        excludes.push(b'/');
        let mut first = true;
        for component in boundary.components() {
            let std::path::Component::Normal(component) = component else {
                bail!("nested repository boundary is not a safe relative path");
            };
            if !first {
                excludes.push(b'/');
            }
            first = false;
            #[cfg(unix)]
            let bytes = component.as_bytes();
            #[cfg(not(unix))]
            let bytes = component
                .to_str()
                .context("nested repository boundary is not valid UTF-8")?
                .as_bytes();
            for byte in bytes {
                match byte {
                    b'\n' | b'\r' => {
                        bail!("nested repository boundary contains a line-breaking path byte")
                    }
                    b'\\' | b'!' | b'#' | b'*' | b'?' | b'[' | b']' => {
                        excludes.push(b'\\');
                        excludes.push(*byte);
                    }
                    _ => excludes.push(*byte),
                }
            }
        }
        if first {
            bail!("nested repository boundary is empty");
        }
        excludes.extend_from_slice(b"/\n");
    }
    Ok(())
}

#[cfg(test)]
fn validate_bounded_git_text_inputs(
    worktree: &Path,
    git_dir: &Path,
    common_dir: &Path,
    deadline: Instant,
) -> Result<BoundedGitTextInputs> {
    let binding = RepositoryBindingGuard::bind(worktree)?;
    if binding.git_dir() != git_dir || binding.common_dir() != common_dir {
        bail!("bounded-status repository metadata paths changed before prevalidation");
    }
    validate_bounded_git_text_inputs_bound(&binding, deadline, false).map(|(inputs, _)| inputs)
}

fn validate_bounded_git_text_inputs_bound(
    repository: &RepositoryBindingGuard,
    deadline: Instant,
    allow_unreadable_directories: bool,
) -> Result<(BoundedGitTextInputs, Vec<PathBuf>)> {
    let git_dir = repository.git_dir();
    let common_dir = repository.common_dir();
    if repository
        .read_common_relative_optional(
            Path::new("objects/info/alternates"),
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
        )?
        .is_some_and(|bytes| !bytes.is_empty())
    {
        bail!("bounded-status rejects Git object alternates");
    }
    let mut prevalidation_action =
        |entry: &crate::safe_state::BoundedTreeEntry| -> Result<BoundedTreeWalkAction> {
            if entry.relative_path == Path::new(".git") {
                return Ok(BoundedTreeWalkAction::Skip);
            }
            // Treat managed-worktree stores and other runtime roots as walk
            // boundaries so the walker never descends those trees.
            if is_bounded_status_runtime_path(&entry.relative_path) {
                return Ok(BoundedTreeWalkAction::Skip);
            }
            if entry.kind == BoundedTreeEntryKind::Directory {
                return Ok(BoundedTreeWalkAction::RecordAndDescend);
            }
            let file_name = entry.relative_path.file_name();
            let is_gitignore = file_name == Some(OsStr::new(".gitignore"));
            let is_gitmodules = file_name == Some(OsStr::new(".gitmodules"));
            if is_gitignore || is_gitmodules {
                if !entry.is_safe_regular_file() {
                    if is_gitignore {
                        bail!("Git ignore input is not a safe single-link regular file");
                    }
                    bail!("Git submodule metadata is not a safe single-link regular file");
                }
                return Ok(BoundedTreeWalkAction::Record);
            }
            Ok(BoundedTreeWalkAction::Skip)
        };
    let prevalidation_limits = BoundedTreeWalkLimits {
        max_depth: 128,
        max_entries: MAX_WORKTREE_STATUS_ENTRIES,
        max_path_bytes: MAX_PERSISTED_PATH_BYTES,
        max_total_path_bytes: MAX_WORKTREE_STATUS_OUTPUT_BYTES.saturating_mul(32),
        max_duration: remaining_worktree_status_time(deadline, "before Git ignore prevalidation")?,
        same_device: true,
    };
    let prevalidation_options = crate::safe_state::BoundedTreeWalkOptions {
        stop_at_nested_repositories: true,
    };
    let inventory = if allow_unreadable_directories {
        BoundedTreeWalker::walk_bound_with_options_detailed_allowing_unreadable(
            repository.worktree_binding(),
            prevalidation_limits,
            prevalidation_options,
            &mut prevalidation_action,
        )?
    } else {
        BoundedTreeWalker::walk_bound_with_options_detailed(
            repository.worktree_binding(),
            prevalidation_limits,
            prevalidation_options,
            &mut prevalidation_action,
        )?
    };
    if inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == BoundedTreeEntryKind::RegularFile)
        .count()
        > MAX_WORKTREE_GIT_TEXT_FILES
    {
        bail!("repository exceeds its Git ignore file count limit");
    }
    let mut total = 0_u64;
    for entry in inventory
        .entries
        .iter()
        .filter(|entry| entry.kind == BoundedTreeEntryKind::RegularFile)
    {
        let bytes = repository
            .worktree_binding()
            .read_relative(&entry.relative_path, MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
        total = total
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .context("Git ignore aggregate byte count overflowed")?;
        if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
            bail!("repository exceeds its Git ignore aggregate byte limit");
        }
        ensure_worktree_status_deadline(deadline, "during Git ignore prevalidation")?;
    }
    if common_dir != git_dir
        && repository
            .read_git_relative_optional(
                Path::new("info/exclude"),
                MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
            )?
            .is_some()
    {
        bail!("bounded-status rejects a linked-worktree shadow info/exclude");
    }
    let info_exclude = repository
        .read_common_relative_optional(Path::new("info/exclude"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?
        .map(|bytes| String::from_utf8(bytes).context("Git exclude file is not UTF-8"))
        .transpose()?
        .map(String::into_bytes);
    for bytes in info_exclude.iter() {
        total = total
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .context("Git metadata aggregate byte count overflowed")?;
    }
    let common_config = repository
        .read_common_relative_optional(Path::new("config"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?;
    let local_config = parse_bounded_local_git_config(common_config.as_deref())?;
    for bytes in [
        repository
            .read_git_relative_optional(Path::new("config"), MAX_WORKTREE_GIT_TEXT_FILE_BYTES)?,
        common_config,
        repository.read_common_relative_optional(
            Path::new("config.worktree"),
            MAX_WORKTREE_GIT_TEXT_FILE_BYTES,
        )?,
    ]
    .into_iter()
    .flatten()
    {
        total = total
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .context("Git metadata aggregate byte count overflowed")?;
        if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
            bail!("repository exceeds its Git metadata aggregate byte limit");
        }
    }
    if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
        bail!("repository exceeds its Git metadata aggregate byte limit");
    }
    ensure_worktree_status_deadline(deadline, "after Git metadata prevalidation")?;
    let mut effective_exclude = info_exclude.unwrap_or_default();
    effective_exclude.extend_from_slice(MARS_STATUS_EXCLUDES);
    let generated_exclude_start = effective_exclude.len();
    append_nested_repository_excludes(
        &mut effective_exclude,
        &inventory.nested_repository_boundaries,
    )?;
    total = total
        .checked_add(
            u64::try_from(
                effective_exclude
                    .len()
                    .saturating_sub(generated_exclude_start),
            )
            .unwrap_or(u64::MAX),
        )
        .context("Git metadata aggregate byte count overflowed")?;
    if total > MAX_WORKTREE_GIT_TEXT_TOTAL_BYTES {
        bail!("repository exceeds its Git metadata aggregate byte limit");
    }
    Ok((
        BoundedGitTextInputs {
            info_exclude: Some(effective_exclude),
            core_filemode: local_config.core_filemode,
        },
        inventory.unreadable_directories,
    ))
}

fn path_from_git_bytes(raw: &[u8]) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        Ok(PathBuf::from(OsString::from_vec(raw.to_vec())))
    }
    #[cfg(not(unix))]
    {
        let text = std::str::from_utf8(raw).context("Git path is not valid UTF-8")?;
        Ok(PathBuf::from(text))
    }
}

fn parse_porcelain_v1_z(bytes: &[u8], max_entries: usize) -> Result<Vec<(PathBuf, [u8; 2])>> {
    let mut records = Vec::new();
    for raw in bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        if raw.len() < 4 || raw[2] != b' ' {
            bail!("bounded worktree status returned a malformed porcelain record");
        }
        let status = [raw[0], raw[1]];
        if !status
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            bail!("bounded worktree status returned malformed status bytes");
        }
        let path = path_from_git_bytes(&raw[3..])?;
        if path.as_os_str().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            bail!("bounded worktree status returned an unsafe repository path");
        }
        records.push((path, status));
        if records.len() > max_entries {
            bail!("bounded worktree status exceeded its parsed entry limit");
        }
    }
    Ok(records)
}

fn parse_nul_paths(bytes: &[u8], max_entries: usize) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for raw in bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        let path = path_from_git_bytes(raw)?;
        if path.as_os_str().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            bail!("bounded Git inventory returned an unsafe repository path");
        }
        paths.push(path);
        if paths.len() > max_entries {
            bail!("bounded Git inventory exceeded its parsed entry limit");
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn finish_with_status_lock_verification<T>(
    result: Result<T>,
    verification: Result<()>,
) -> Result<T> {
    match (result, verification) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(lock_error)) => Err(lock_error),
        (Err(error), Err(lock_error)) => Err(append_bounded_status_diagnostics(
            error,
            format!(
                "operation also lost its bounded-status lock-path binding: {}",
                redacted_bounded_status_secondary(&lock_error, "lock")
            ),
        )),
    }
}

#[cfg(all(test, target_os = "linux"))]
fn scavenge_bounded_status_runtimes(
    state_root: &SafeRoot,
    limits: PrivateDirectoryScavengeLimits,
) -> Result<usize> {
    scavenge_private_random_directories(
        state_root,
        WORKTREE_STATUS_RUNTIME_LOCK,
        WORKTREE_STATUS_RUNTIME_SEED,
        limits,
    )
}

fn scavenge_bounded_status_runtimes_until(
    state_root: &SafeRoot,
    mut limits: PrivateDirectoryScavengeLimits,
    deadline: Instant,
) -> Result<usize> {
    limits.max_duration = limits.max_duration.min(remaining_worktree_status_time(
        deadline,
        "before bounded-status runtime scavenging",
    )?);
    scavenge_private_random_directories_until(
        state_root,
        WORKTREE_STATUS_RUNTIME_LOCK,
        WORKTREE_STATUS_RUNTIME_SEED,
        limits,
        deadline,
    )
}

fn validate_worktree_status_timeout(timeout: Duration) -> Result<()> {
    if timeout.is_zero() {
        bail!("worktree status total time budget must be non-zero");
    }
    Ok(())
}

fn worktree_status_deadline(timeout: Duration) -> Result<Instant> {
    validate_worktree_status_timeout(timeout)?;
    worktree_status_now()
        .checked_add(timeout)
        .context("worktree status total time budget overflowed")
}

fn worktree_status_now() -> Instant {
    #[cfg(test)]
    if let Some(now) = WORKTREE_STATUS_TEST_CLOCK.with(|clock| clock.get()) {
        return now;
    }
    Instant::now()
}

#[cfg(test)]
type WorktreeStatusTestHook = Box<dyn FnMut(&'static str)>;

#[cfg(test)]
fn worktree_status_test_checkpoint(phase: &'static str) {
    WORKTREE_STATUS_TEST_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(phase);
        }
    });
}

#[cfg(test)]
thread_local! {
    static WORKTREE_STATUS_TEST_HOOK: std::cell::RefCell<Option<WorktreeStatusTestHook>> = const { std::cell::RefCell::new(None) };
    static WORKTREE_STATUS_TEST_CLOCK: std::cell::Cell<Option<Instant>> = const {
        std::cell::Cell::new(None)
    };
}

fn remaining_worktree_status_time(deadline: Instant, phase: &str) -> Result<Duration> {
    deadline
        .checked_duration_since(worktree_status_now())
        .filter(|remaining| !remaining.is_zero())
        .with_context(|| format!("worktree status exhausted its total time budget {phase}"))
}

fn ensure_worktree_status_deadline(deadline: Instant, phase: &str) -> Result<()> {
    remaining_worktree_status_time(deadline, phase).map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundedGitIsolation {
    /// Killable systemd / Job-Object backend with verified-empty evidence.
    Verified,
    /// Trusted git under Unix process-group ownership. Does not require a
    /// delegated user-systemd session and never claims verified containment.
    Trusted,
}

struct BoundedGitContext<'a> {
    worktree: &'a Path,
    worktree_target: &'a Path,
    runtime_root: &'a SafeRoot,
    git_dir: &'a Path,
    objects_target: &'a Path,
    core_filemode: bool,
    isolation: BoundedGitIsolation,
    repository_binding: &'a RepositoryBindingGuard,
    external_visibility: Option<&'a BoundedStatusExternalVisibility<'a>>,
}

/// Cross-filesystem status uses independent directory capabilities rather than
/// a symlink crossing out of the writable runtime. Each projected root retains
/// its own device/inode and mount identity; descendant NO_XDEV checks remain
/// unchanged in the repository readers and process confinement backend.
struct BoundedStatusExternalVisibility<'a> {
    context: &'a crate::repository_state::RepositoryStateContext,
    confinement: crate::repository_state::ConfinementStateBinding,
    roots: Vec<(SafeRoot, u64)>,
}

impl<'a> BoundedStatusExternalVisibility<'a> {
    fn bind(
        context: &'a crate::repository_state::RepositoryStateContext,
        state_root: &SafeRoot,
        runtime_root: &SafeRoot,
        worktree: &Path,
        objects: &SafeRoot,
    ) -> Result<Self> {
        let expected = external_bounded_status_runtime_root(context)?;
        if expected.path() != state_root.path() || expected.identity() != state_root.identity() {
            bail!("bounded-status runtime does not match its external worktree binding");
        }
        let repository = crate::git_repository::open(worktree)?;
        let confinement = crate::repository_state::ConfinementStateBinding::bind(&repository)?;
        let worktree = SafeRoot::open_existing(worktree)?;
        let crate::repository_state::RepositoryStateContext::External {
            common_binding,
            worktree_binding,
            ..
        } = context
        else {
            bail!("cross-filesystem status requires an external repository binding");
        };
        if worktree.identity() != worktree_binding.identity()
            || crate::artifacts::state_auth::filesystem_path_bytes(worktree.path()).as_slice()
                != worktree_binding.canonical_path_bytes()
            || identity_for_path(repository.commondir())? != *common_binding.identity()
            || fs::canonicalize(repository.commondir())?.as_path() != context.common_dir()
            || objects.path() != fs::canonicalize(repository.commondir().join("objects"))?.as_path()
        {
            bail!("bounded-status visibility belongs to a different repository or worktree");
        }
        let roots = [
            state_root.clone(),
            runtime_root.clone(),
            worktree,
            objects.clone(),
        ]
        .into_iter()
        .map(|root| {
            let mount = root.linux_mount_id()?;
            Ok((root, mount))
        })
        .collect::<Result<Vec<_>>>()?;
        if runtime_root.path().parent() != Some(state_root.path())
            || roots[0].1 != roots[1].1
            || state_root.identity().device != runtime_root.identity().device
        {
            bail!("bounded-status runtime is outside its bound private runtime mount");
        }
        // A mask nested in the worktree remains a required inaccessible mount.
        // Neither runtime storage nor the exact objects projection may overlap
        // private control state in either direction.
        for hidden in confinement.hidden_roots() {
            for projected in [state_root.path(), runtime_root.path(), objects.path()] {
                if hidden.starts_with(projected) || projected.starts_with(hidden) {
                    bail!("bounded-status private projection overlaps a control-state mask");
                }
            }
            if roots[2].0.path().starts_with(hidden) {
                bail!("bounded-status worktree is hidden by a control-state mask");
            }
        }
        let binding = Self {
            context,
            confinement,
            roots,
        };
        binding.verify()?;
        Ok(binding)
    }

    fn verify(&self) -> Result<()> {
        self.context.revalidate()?;
        self.confinement.verify()?;
        for (root, mount) in &self.roots {
            root.verify_linux_mount_id(*mount)?;
        }
        Ok(())
    }

    fn confine(&self, mut profile: StrictOfflineWorkspaceProfile) -> StrictOfflineWorkspaceProfile {
        for hidden in self.confinement.hidden_roots() {
            profile = profile.with_hidden_root(hidden);
        }
        profile
    }
}

fn bounded_status_external_context(
    worktree: &Path,
) -> Result<Option<crate::repository_state::RepositoryStateContext>> {
    let repository = crate::git_repository::open(worktree)?;
    let selection = crate::repository_state::control_selection(repository.commondir())?;
    let external = selection
        .as_ref()
        .is_some_and(|selection| selection.root().is_some());
    let context = crate::repository_state::RepositoryStateContext::open_existing(
        &repository,
        selection.as_ref(),
    )?;
    if external {
        let context = context.context("external bounded-status repository binding is absent")?;
        context.revalidate()?;
        Ok(Some(context))
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn external_bounded_status_runtime_root(
    context: &crate::repository_state::RepositoryStateContext,
) -> Result<SafeRoot> {
    context.revalidate()?;
    let namespace = context.worktree_status_coordinate()?;
    let parent = SafeRoot::open_existing(crate::process_runner::trusted_linux_runtime_root()?)?;
    let mount = parent.linux_mount_id()?;
    let name = format!(
        "mars-worktree-status-external-{}",
        crate::artifacts::state_auth::sha256_hex(namespace.as_os_str().as_bytes())
    );
    let root = SafeRoot::open_or_create(parent.direct_child(&name)?)?;
    if root.identity().device != parent.identity().device
        || parent.direct_child_linux_mount_id(&name)? != Some(mount)
    {
        bail!("external bounded-status runtime crosses its private runtime mount");
    }
    root.verify_linux_mount_id(mount)?;
    parent.verify_linux_mount_id(mount)?;
    context.revalidate()?;
    Ok(root)
}

#[cfg(not(target_os = "linux"))]
fn external_bounded_status_runtime_root(
    _context: &crate::repository_state::RepositoryStateContext,
) -> Result<SafeRoot> {
    bail!("external bounded-status runtime requires verified Linux mount identities")
}

#[cfg(target_os = "linux")]
const BOUNDED_STATUS_RUNTIME_ROOT_ENV: &str = "MARS_BOUNDED_STATUS_RUNTIME_ROOT";

#[cfg(target_os = "linux")]
struct BoundedStatusRuntimeRootConfig {
    explicit_root: Option<PathBuf>,
    tmpdir: Option<PathBuf>,
    prefer_shared_tmp: bool,
}

#[cfg(target_os = "linux")]
impl BoundedStatusRuntimeRootConfig {
    fn from_env() -> Self {
        Self {
            explicit_root: std::env::var_os(BOUNDED_STATUS_RUNTIME_ROOT_ENV).map(PathBuf::from),
            tmpdir: std::env::var_os("TMPDIR").map(PathBuf::from),
            // Tests keep a per-worktree root so they do not share /tmp with one another.
            prefer_shared_tmp: !cfg!(test),
        }
    }

    fn candidate_paths(
        &self,
        worktree: &Path,
        staging_root: Option<&Path>,
    ) -> Result<Vec<PathBuf>> {
        if let Some(path) = &self.explicit_root {
            return Ok(vec![require_configured_bounded_status_runtime_root(
                path,
                BOUNDED_STATUS_RUNTIME_ROOT_ENV,
            )?]);
        }
        let worktree = fs::canonicalize(worktree)
            .context("failed to resolve bounded-status runtime worktree")?;
        let worktree = worktree.as_path();
        let mut candidates = Vec::new();
        if self.prefer_shared_tmp {
            if let Some(tmpdir) = &self.tmpdir {
                if !tmpdir.as_os_str().is_empty() {
                    push_unique_path(
                        &mut candidates,
                        tmpdir.join(shared_bounded_status_runtime_root_name(worktree)),
                    );
                }
            }
            if existing_paths_share_device(Path::new("/tmp"), worktree) {
                push_unique_path(
                    &mut candidates,
                    PathBuf::from(format!(
                        "/tmp/{}",
                        shared_bounded_status_runtime_root_name(worktree)
                    )),
                );
            }
        }
        push_unique_path(
            &mut candidates,
            worktree_local_bounded_status_runtime_root(worktree, staging_root)?,
        );
        Ok(candidates)
    }
}

#[cfg(target_os = "linux")]
fn bounded_status_runtime_user_id() -> u32 {
    // SAFETY: geteuid is a pure credential query with no memory side effects.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
fn shared_bounded_status_runtime_root_name(worktree: &Path) -> String {
    // Use a direct sibling, not a child of the legacy per-user root: the
    // scavenger permits only the stable lock and random runtime directories.
    // SafeRoot::open_or_create enforces no-follow, current-owner 0700 even
    // beneath sticky /tmp; the checksum is a namespace, not a security proof.
    let binding = stable_checksum(worktree.as_os_str().as_bytes());
    format!(
        "mars-worktree-status-{}-{binding}",
        bounded_status_runtime_user_id()
    )
}

#[cfg(target_os = "linux")]
fn push_unique_path(paths: &mut Vec<PathBuf>, path: PathBuf) {
    if !paths.iter().any(|existing| existing == &path) {
        paths.push(path);
    }
}

#[cfg(target_os = "linux")]
fn require_configured_bounded_status_runtime_root(path: &Path, source: &str) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!(
            "{source} is set but empty; bounded-status runtime root must be a directory on the same filesystem as the worktree"
        );
    }
    Ok(path.to_path_buf())
}

#[cfg(target_os = "linux")]
fn existing_path_device(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .map(|metadata| crate::safe_state::device_id_to_u64(metadata.dev()))
}

#[cfg(target_os = "linux")]
fn existing_paths_share_device(left: &Path, right: &Path) -> bool {
    match (existing_path_device(left), existing_path_device(right)) {
        (Some(left_device), Some(right_device)) => left_device == right_device,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn worktree_local_bounded_status_runtime_root(
    worktree: &Path,
    staging_root: Option<&Path>,
) -> Result<PathBuf> {
    let repository = crate::git_repository::open(worktree).with_context(|| {
        format!(
            "failed to open bounded-status repository {} while placing a same-filesystem runtime root",
            worktree.display()
        )
    })?;
    let common = repository.commondir();
    // Use the published location to keep the stage empty after the checkout
    // moves and to reuse the local status cache across publication.
    let published_path;
    let location = if let Some(staging_root) = staging_root {
        if worktree.parent() != Some(staging_root) {
            bail!("bounded-status worktree is not inside its staging root");
        }
        published_path = staging_root
            .parent()
            .context("bounded-status staging root has no parent")?
            .join(
                worktree
                    .file_name()
                    .context("staged worktree has no name")?,
            );
        published_path.as_path()
    } else {
        worktree
    };
    // A linked worktree can live on a separate mount from its Git metadata.
    // Keep the status runtime beside that worktree so its private worktree
    // alias still resolves within the same filesystem.
    let anchor = if existing_paths_share_device(worktree, common) {
        bounded_status_runtime_anchor(location, common)?
    } else {
        location
            .ancestors()
            .skip(1)
            .find(|ancestor| ancestor.to_str().is_some() && existing_paths_share_device(worktree, ancestor))
            .context("off-volume worktree has no UTF-8 same-filesystem ancestor for its private status alias")?
    };
    let binding = stable_checksum(location.as_os_str().as_bytes());
    let directory_name = if cfg!(test) {
        format!(".mars-test-worktree-status-{binding}")
    } else {
        format!(
            ".mars-worktree-status-{}-{binding}",
            bounded_status_runtime_user_id()
        )
    };
    Ok(anchor.join(directory_name))
}

#[cfg(any(target_os = "linux", test))]
fn bounded_status_runtime_anchor<'a>(worktree: &'a Path, common_dir: &Path) -> Result<&'a Path> {
    let common_ancestor = worktree
        .ancestors()
        .find(|ancestor| common_dir.starts_with(ancestor))
        .context(
            "worktree and Git common directory have no common ancestor for bounded-status runtime root",
        )?;
    let embedded_primary = common_dir.file_name() == Some(OsStr::new(".git"))
        && common_dir.parent() == Some(common_ancestor);
    let outside_worktree = if common_ancestor == worktree || embedded_primary {
        common_ancestor
            .parent()
            .context("worktree common ancestor has no parent for bounded-status runtime root")?
    } else {
        common_ancestor
    };
    outside_worktree
        .ancestors()
        .find(|ancestor| ancestor.to_str().is_some())
        .context("worktree has no UTF-8 ancestor for its private status alias")
}

#[cfg(target_os = "linux")]
fn ensure_bounded_status_runtime_root_on_worktree_filesystem(
    worktree: &Path,
    root: &SafeRoot,
) -> Result<()> {
    let Some(worktree_device) = existing_path_device(worktree) else {
        bail!(
            "failed to inspect worktree {} while validating bounded-status runtime root {}",
            worktree.display(),
            root.path().display()
        );
    };
    if worktree_device == root.identity().device {
        return Ok(());
    }
    bail!(
        "bounded-status runtime root {} is on a different filesystem from worktree {} \
         (runtime-root device {}, worktree device {}). \
         Containment requires the staged worktree symlink to stay on one filesystem. \
         Set {BOUNDED_STATUS_RUNTIME_ROOT_ENV} to a directory on the worktree filesystem, \
         or set TMPDIR to a directory on that filesystem.",
        root.path().display(),
        worktree.display(),
        root.identity().device,
        worktree_device
    );
}

#[cfg(target_os = "linux")]
fn open_usable_bounded_status_runtime_root(worktree: &Path, path: &Path) -> Result<SafeRoot> {
    let root = SafeRoot::open_or_create(path).with_context(|| {
        format!(
            "bounded-status runtime root {} is unusable; set {BOUNDED_STATUS_RUNTIME_ROOT_ENV} \
             to a writable directory on the same filesystem as {}",
            path.display(),
            worktree.display()
        )
    })?;
    ensure_bounded_status_runtime_root_on_worktree_filesystem(worktree, &root).with_context(
        || {
            format!(
                "bounded-status runtime root {} cannot be used for worktree {}",
                root.path().display(),
                worktree.display()
            )
        },
    )?;
    Ok(root)
}

#[cfg(target_os = "linux")]
fn open_bounded_status_runtime_root(
    worktree: &Path,
    config: &BoundedStatusRuntimeRootConfig,
    staging_root: Option<&Path>,
) -> Result<SafeRoot> {
    if let Some(context) = bounded_status_external_context(worktree)? {
        if config.explicit_root.is_some() {
            bail!("external bounded-status runtime cannot be overridden by {BOUNDED_STATUS_RUNTIME_ROOT_ENV}");
        }
        return external_bounded_status_runtime_root(&context);
    }
    let candidates = config.candidate_paths(worktree, staging_root)?;
    let explicit = config.explicit_root.is_some();
    let mut last_error: Option<anyhow::Error> = None;
    for path in &candidates {
        match open_usable_bounded_status_runtime_root(worktree, path) {
            Ok(root) => return Ok(root),
            Err(error) if explicit => {
                return Err(error.context(format!(
                    "{BOUNDED_STATUS_RUNTIME_ROOT_ENV}={path} is unusable",
                    path = path.display()
                )));
            }
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(error).context(format!(
            "no usable bounded-status runtime root for worktree {}; set {BOUNDED_STATUS_RUNTIME_ROOT_ENV} \
             to a writable directory on the worktree filesystem",
            worktree.display()
        )),
        None => bail!(
            "no bounded-status runtime root candidate for worktree {}; set {BOUNDED_STATUS_RUNTIME_ROOT_ENV}",
            worktree.display()
        ),
    }
}

#[cfg(target_os = "linux")]
fn bounded_status_runtime_root(worktree: &Path, staging_root: Option<&Path>) -> Result<SafeRoot> {
    open_bounded_status_runtime_root(
        worktree,
        &BoundedStatusRuntimeRootConfig::from_env(),
        staging_root,
    )
}

#[cfg(not(target_os = "linux"))]
fn bounded_status_runtime_root(_worktree: &Path, _staging_root: Option<&Path>) -> Result<SafeRoot> {
    bail!("bounded worktree status requires the verified Linux containment boundary")
}

#[cfg(unix)]
fn create_bounded_status_worktree_link(runtime: &SafeRoot, worktree: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::symlink;

    runtime.ensure_direct_child_absent("worktree")?;
    let alias = runtime.direct_child("worktree")?;
    symlink(worktree, &alias).with_context(|| {
        format!(
            "failed to bind private status context to worktree {}",
            worktree.display()
        )
    })?;
    Ok(alias)
}

#[cfg(not(unix))]
fn create_bounded_status_worktree_link(_runtime: &SafeRoot, worktree: &Path) -> Result<PathBuf> {
    bail!(
        "lossless private Git worktree binding is unsupported on this platform: {}",
        worktree.display()
    )
}

#[cfg(unix)]
fn create_validated_object_link(git_root: &SafeRoot, object_directory: &Path) -> Result<()> {
    use std::os::unix::fs::symlink;

    git_root.ensure_direct_child_absent("objects")?;
    symlink(object_directory, git_root.path().join("objects")).with_context(|| {
        format!(
            "failed to link private Git context to validated objects {}",
            object_directory.display()
        )
    })?;
    Ok(())
}

#[cfg(not(unix))]
fn create_validated_object_link(_git_root: &SafeRoot, object_directory: &Path) -> Result<()> {
    bail!(
        "lossless private Git object binding is unsupported on this platform: {}",
        object_directory.display()
    )
}

fn create_bounded_status_object_alternate(
    git_root: &SafeRoot,
    object_directory: &Path,
) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("bounded-status cross-filesystem object projection requires Linux");
    }
    if !object_directory.is_absolute() {
        bail!("bounded-status object projection requires an absolute path");
    }
    let objects = git_root.reserve_direct_child_directory("objects")?;
    let objects_root = SafeRoot::open_existing(objects.path())?;
    let info = objects_root.reserve_direct_child_directory("info")?;
    let info_root = SafeRoot::open_existing(info.path())?;
    // Git's C-quoted alternates syntax preserves every native path byte,
    // including non-UTF-8 and newline bytes, without environment coercion.
    // This is the sole generated alternate; repository-supplied alternates
    // remain forbidden by the earlier bound metadata validation.
    let mut alternate = vec![b'"'];
    for byte in crate::artifacts::state_auth::filesystem_path_bytes(object_directory) {
        alternate.extend_from_slice(&[
            b'\\',
            b'0' + (byte >> 6),
            b'0' + ((byte >> 3) & 7),
            b'0' + (byte & 7),
        ]);
    }
    alternate.extend_from_slice(b"\"\n");
    AtomicStateWriter::write_direct(&info_root, "alternates", &alternate)
}

fn run_bounded_git_records<const N: usize>(
    context: &BoundedGitContext<'_>,
    args: [&str; N],
    max_entries: usize,
    max_output_bytes: usize,
    deadline: Instant,
    label: &str,
) -> Result<Vec<u8>> {
    let git = crate::merge::resolve_trusted_executable("git")
        .context("failed to resolve trusted Git for bounded worktree status")?;
    context.runtime_root.verify()?;
    context.repository_binding.verify_status_generation()?;
    if let Some(visibility) = context.external_visibility {
        visibility.verify()?;
    }
    let mut environment = BTreeMap::new();
    environment.insert("GIT_ATTR_NOSYSTEM".to_string(), "1".to_string());
    environment.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());
    environment.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    environment.insert("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string());
    environment.insert("GIT_PAGER".to_string(), "cat".to_string());
    environment.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    environment.insert("HOME".to_string(), "home".to_string());
    environment.insert("LANG".to_string(), "C".to_string());
    environment.insert("LC_ALL".to_string(), "C".to_string());
    environment.insert("PAGER".to_string(), "cat".to_string());
    environment.insert("TEMP".to_string(), "tmp".to_string());
    environment.insert("TMP".to_string(), "tmp".to_string());
    environment.insert("TMPDIR".to_string(), "tmp".to_string());
    environment.insert("XDG_CACHE_HOME".to_string(), "home/cache".to_string());
    environment.insert("XDG_CONFIG_HOME".to_string(), "home/config".to_string());
    let mut command_args = Vec::with_capacity(args.len().saturating_add(20));
    for config in [
        "core.fsmonitor=false",
        "core.untrackedCache=false",
        "core.splitIndex=false",
        "index.sparse=false",
        "submodule.recurse=false",
        "fetch.recurseSubmodules=false",
        "status.submoduleSummary=false",
        "extensions.objectFormat=sha1",
    ] {
        command_args.push(std::ffi::OsString::from("-c"));
        command_args.push(std::ffi::OsString::from(config));
    }
    command_args.push(std::ffi::OsString::from("-c"));
    command_args.push(std::ffi::OsString::from(format!(
        "core.filemode={}",
        if context.core_filemode {
            "true"
        } else {
            "false"
        }
    )));
    command_args.push(std::ffi::OsString::from("--git-dir"));
    command_args.push(context.git_dir.as_os_str().to_os_string());
    command_args.push(std::ffi::OsString::from("--work-tree"));
    command_args.push(context.worktree.as_os_str().to_os_string());
    command_args.extend(args.into_iter().map(std::ffi::OsString::from));
    let mut side_effects = StrictOfflineWorkspaceProfile::read_write(context.runtime_root.path())
        .with_visible_read_only_root(context.worktree_target);
    if !context.objects_target.starts_with(context.worktree_target) {
        side_effects = side_effects.with_visible_read_only_root(context.objects_target);
    }
    if let Some(visibility) = context.external_visibility {
        side_effects = visibility.confine(side_effects);
    }
    // Spec preparation spends the caller's original budget, never a renewed duration.
    let remaining = remaining_worktree_status_time(deadline, "before bounded Git command")?
        .min(WORKTREE_STATUS_COMMAND_TIMEOUT);
    let spec = ProcessSpec::direct(
        label,
        git,
        command_args,
        context.runtime_root.path(),
        max_output_bytes,
    )
    .with_environment(EnvironmentMode::ClearAndSet(environment))
    .with_stdin(StdinMode::Null)
    .with_timeout(Some(remaining))
    .with_absolute_deadline(deadline);
    let spec = match context.isolation {
        BoundedGitIsolation::Verified => spec
            .with_containment(ContainmentPolicy::Required)
            .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
                side_effects,
            )),
        BoundedGitIsolation::Trusted => spec
            .with_active_session_low_load()
            .with_containment(ContainmentPolicy::TrustedBestEffort),
    };
    ensure_worktree_status_deadline(deadline, "before bounded Git launch")?;
    context.repository_binding.verify_status_generation()?;
    if let Some(visibility) = context.external_visibility {
        visibility.verify()?;
    }
    let started = Instant::now();
    let output = run_process(spec);
    context.runtime_root.verify()?;
    context.repository_binding.verify_status_generation()?;
    if let Some(visibility) = context.external_visibility {
        visibility.verify()?;
    }
    tracing::debug!(
        label,
        elapsed_ms = started.elapsed().as_millis(),
        budget_ms = remaining.as_millis(),
        completed = output.is_ok(),
        "bounded-status Git command finished"
    );
    let output = output.context("bounded worktree status command failed")?;
    if output.timed_out {
        bail!(
            "worktree status exceeded its {} millisecond time budget",
            remaining.as_millis()
        );
    }
    if output.stdout.is_truncated() || output.stderr.is_truncated() {
        bail!("worktree status exceeded its {max_output_bytes}-byte output budget");
    }
    require_bounded_git_process(&output, context.isolation)?;
    let status = output
        .status
        .context("worktree status command returned no exit status")?;
    if !status.success() {
        let stderr = output.stderr.summarize_chars(512);
        bail!("worktree status command failed: {}", stderr.text);
    }
    #[cfg(test)]
    worktree_status_test_checkpoint("after_bounded_git_validation");
    ensure_worktree_status_deadline(deadline, "after bounded Git command validation")?;
    let bytes = output.stdout.as_bytes();
    if !bytes.is_empty() && !bytes.ends_with(&[0]) {
        bail!("worktree status returned a malformed non-NUL-terminated record");
    }
    let entries = bytes.iter().filter(|byte| **byte == 0).count();
    if entries > max_entries {
        bail!("worktree status reported {entries} entries, exceeding its limit of {max_entries}");
    }
    let records = bytes.to_vec();
    ensure_worktree_status_deadline(deadline, "after bounded Git records validation")?;
    Ok(records)
}

#[cfg(test)]
fn require_verified_worktree_status_process(output: &ProcessOutput) -> Result<()> {
    require_bounded_git_process(output, BoundedGitIsolation::Verified)
}

fn require_bounded_git_process(
    output: &ProcessOutput,
    isolation: BoundedGitIsolation,
) -> Result<()> {
    if output.process_error.is_some() || output.stdin_error.is_some() {
        bail!("worktree status process cleanup was not verified");
    }
    match isolation {
        BoundedGitIsolation::Verified => {
            if !output.safety_evidence_verified() {
                bail!("worktree status process safety evidence was not verified");
            }
        }
        BoundedGitIsolation::Trusted => match output.process_tree {
            crate::process_runner::ProcessTreeEvidence::TrustedBestEffort(_) => {}
            other => {
                bail!(
                    "trusted worktree status did not use best-effort process ownership: {other:?}"
                );
            }
        },
    }
    Ok(())
}
