fn preflight_tee(
    label: &str,
    stream: &'static str,
    path: &Path,
    reject_existing: bool,
) -> Result<TeePreflight, ProcessRunError> {
    let mut create_options = OpenOptions::new();
    create_options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create_options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        create_options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let create_result = create_options.open(path);
    let (file, created) = match create_result {
        Ok(file) => (file, true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if reject_existing {
                return Err(ProcessRunError::OpenTee {
                    label: label.to_string(),
                    stream,
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "required confinement refuses an existing tee target",
                    ),
                });
            }
            let mut existing_options = OpenOptions::new();
            existing_options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                existing_options
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
                existing_options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            let file = existing_options
                .open(path)
                .map_err(|source| ProcessRunError::OpenTee {
                    label: label.to_string(),
                    stream,
                    path: path.to_path_buf(),
                    source,
                })?;
            (file, false)
        }
        Err(source) => {
            return Err(ProcessRunError::OpenTee {
                label: label.to_string(),
                stream,
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let mut created_guard = created.then(|| CreatedTeeGuard {
        file: &file,
        path,
        armed: true,
    });

    #[cfg(unix)]
    if created {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| ProcessRunError::OpenTee {
                label: label.to_string(),
                stream,
                path: path.to_path_buf(),
                source,
            })?;
    }
    #[cfg(test)]
    if created && env::var_os("MARS_TEST_FAIL_NEW_TEE_PREFLIGHT").is_some() {
        return Err(ProcessRunError::OpenTee {
            label: label.to_string(),
            stream,
            path: path.to_path_buf(),
            source: std::io::Error::other("synthetic new tee preflight failure"),
        });
    }
    let identity_matches =
        tee_path_matches_file(path, &file).map_err(|source| ProcessRunError::OpenTee {
            label: label.to_string(),
            stream,
            path: path.to_path_buf(),
            source,
        })?;
    if !identity_matches {
        return Err(ProcessRunError::OpenTee {
            label: label.to_string(),
            stream,
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "tee target must be a regular file and may not be a symlink",
            ),
        });
    }
    if let Some(guard) = created_guard.as_mut() {
        guard.disarm();
    }
    drop(created_guard);

    Ok(TeePreflight {
        file,
        path: path.to_path_buf(),
        created,
    })
}

fn rollback_created_tee(tee: Option<TeePreflight>) {
    let Some(tee) = tee else {
        return;
    };
    let created = tee.created;
    let path = tee.path.clone();
    let matches = created && tee_path_matches_file(&path, &tee.file).unwrap_or(false);
    drop(tee);
    if matches {
        let _ = fs::remove_file(path);
    }
}

#[cfg(unix)]
fn tee_path_matches_file(path: &Path, file: &File) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let path_metadata = fs::symlink_metadata(path)?;
    let file_metadata = file.metadata()?;
    Ok(path_metadata.file_type().is_file()
        && file_metadata.file_type().is_file()
        && path_metadata.dev() == file_metadata.dev()
        && path_metadata.ino() == file_metadata.ino())
}

#[cfg(target_os = "windows")]
fn tee_path_matches_file(path: &Path, file: &File) -> std::io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let path_file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let path_identity = windows_file_identity(&path_file)?;
    let file_identity = windows_file_identity(file)?;
    Ok(path_identity.2 & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && file_identity.2 & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && path_identity.0 == file_identity.0
        && path_identity.1 == file_identity.1)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn tee_path_matches_file(path: &Path, file: &File) -> std::io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.file_type().is_file() && file.metadata()?.file_type().is_file())
}

#[cfg(unix)]
fn tee_files_are_same(left: &TeePreflight, right: &TeePreflight) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let left = left.file.metadata()?;
    let right = right.file.metadata()?;
    Ok(left.dev() == right.dev() && left.ino() == right.ino())
}

#[cfg(target_os = "windows")]
fn tee_files_are_same(left: &TeePreflight, right: &TeePreflight) -> std::io::Result<bool> {
    let left = windows_file_identity(&left.file)?;
    let right = windows_file_identity(&right.file)?;
    Ok(left.0 == right.0 && left.1 == right.1)
}

#[cfg(target_os = "windows")]
fn windows_file_identity(file: &File) -> std::io::Result<(u32, u64, u32)> {
    use std::{mem::MaybeUninit, os::windows::io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut information = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `information` points to writable storage and the borrowed file handle remains valid
    // for the duration of this call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), information.as_mut_ptr()) }
        == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a successful call initialized the complete structure.
    let information = unsafe { information.assume_init() };
    let index =
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow);
    Ok((
        information.dwVolumeSerialNumber,
        index,
        information.dwFileAttributes,
    ))
}

#[cfg(not(any(unix, target_os = "windows")))]
fn tee_files_are_same(left: &TeePreflight, right: &TeePreflight) -> std::io::Result<bool> {
    Ok(left.path.canonicalize()? == right.path.canonicalize()?)
}

struct TeeBackup {
    file: Option<File>,
    path: PathBuf,
}

impl TeeBackup {
    fn create(source_file: &File, source_path: &Path) -> std::io::Result<Self> {
        let mut source = source_file.try_clone()?;
        source.seek(SeekFrom::Start(0))?;
        for _ in 0..32 {
            let id = NEXT_TEE_BACKUP_ID.fetch_add(1, Ordering::Relaxed);
            let directory = source_path.parent().unwrap_or_else(|| Path::new("."));
            let path = directory.join(format!(".mars-tee-backup-{}-{id}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            }
            match options.open(&path) {
                Ok(mut file) => {
                    let prepared = std::io::copy(&mut source, &mut file)
                        .and_then(|_| file.sync_all())
                        .and_then(|_| source.seek(SeekFrom::Start(0)))
                        .and_then(|_| file.seek(SeekFrom::Start(0)))
                        .map(|_| ());
                    if let Err(error) = prepared {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return Err(error);
                    }
                    return Ok(Self {
                        file: Some(file),
                        path,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate a unique tee rollback file",
        ))
    }

    fn restore(&self, destination: &mut File) -> std::io::Result<()> {
        #[cfg(test)]
        if env::var_os("MARS_TEST_FAIL_TEE_RESTORE").is_some() {
            return Err(std::io::Error::other(
                "synthetic tee backup restore failure",
            ));
        }
        let mut source = self
            .file
            .as_ref()
            .ok_or_else(|| std::io::Error::other("tee rollback file was already closed"))?
            .try_clone()?;
        source.seek(SeekFrom::Start(0))?;
        destination.set_len(0)?;
        destination.seek(SeekFrom::Start(0))?;
        std::io::copy(&mut source, destination)?;
        destination.sync_all()?;
        destination.seek(SeekFrom::Start(0)).map(|_| ())
    }
}

impl Drop for TeeBackup {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

struct TeeWriter {
    sink: TeeSink,
    #[cfg(unix)]
    helper: TeeHelper,
    path: PathBuf,
}

impl TeeWriter {
    fn start(file: File, path: PathBuf, max_bytes: usize) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            let (helper, input) = TeeHelper::start(file, &path)?;
            Ok(Self {
                sink: TeeSink {
                    input,
                    remaining: max_bytes,
                    limit_reported: false,
                },
                helper,
                path,
            })
        }

        #[cfg(not(unix))]
        {
            Ok(Self {
                sink: TeeSink {
                    file,
                    remaining: max_bytes,
                    limit_reported: false,
                },
                path,
            })
        }
    }

    fn split(self) -> (TeeSink, Option<TeeHelperHandle>, PathBuf) {
        #[cfg(unix)]
        {
            let helper = TeeHelperHandle(self.helper);
            (self.sink, Some(helper), self.path)
        }

        #[cfg(not(unix))]
        {
            (self.sink, None, self.path)
        }
    }
}

struct TeeSink {
    #[cfg(unix)]
    input: ChildStdin,
    #[cfg(not(unix))]
    file: File,
    remaining: usize,
    limit_reported: bool,
}

impl TeeSink {
    /// Returns `true` once when bytes were discarded because the configured tee cap was reached.
    fn write_all_cancellable(
        &mut self,
        bytes: &[u8],
        _cancel: &AtomicBool,
    ) -> std::io::Result<bool> {
        let accepted = bytes.len().min(self.remaining);
        let bytes_to_write = &bytes[..accepted];
        self.remaining -= accepted;
        let exceeded = accepted < bytes.len() && !self.limit_reported;
        if exceeded {
            self.limit_reported = true;
        }
        #[cfg(unix)]
        {
            let mut written = 0;
            while written < bytes_to_write.len() {
                if _cancel.load(Ordering::Acquire) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "tee write cancelled",
                    ));
                }
                match self.input.write(&bytes_to_write[written..]) {
                    Ok(0) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "tee helper input returned a zero-length write",
                        ));
                    }
                    Ok(count) => written += count,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(IO_CANCEL_POLL_INTERVAL);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            Ok(exceeded)
        }

        #[cfg(not(unix))]
        {
            self.file.write_all(bytes_to_write).map(|()| exceeded)
        }
    }
}

struct TeeHelperHandle(#[cfg(unix)] TeeHelper, #[cfg(not(unix))] ());

impl TeeHelperHandle {
    fn finish(self, label: &str, stream: &str) -> Option<String> {
        #[cfg(unix)]
        {
            self.0.finish(label, stream)
        }
        #[cfg(not(unix))]
        {
            let _ = (self, label, stream);
            None
        }
    }
}

#[cfg(unix)]
struct TeeHelper {
    child: Child,
    path: PathBuf,
    reaped: bool,
}

#[cfg(unix)]
impl TeeHelper {
    fn start(file: File, path: &Path) -> std::io::Result<(Self, ChildStdin)> {
        use std::os::unix::process::CommandExt;

        let cat = find_trusted_unix_executable(
            "cat",
            &["/bin/cat", "/usr/bin/cat", "/run/current-system/sw/bin/cat"],
        )
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "tee capture requires a root-owned, non-writable cat helper",
            )
        })?;
        let mut command = Command::new(cat);
        command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::from(file))
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = command.spawn()?;
        let input = match child.stdin.take() {
            Some(input) => input,
            None => {
                let cleanup = rollback_tee_helper_start(&mut child, path);
                return Err(std::io::Error::other(format!(
                    "failed to open tee helper stdin{cleanup}"
                )));
            }
        };
        if let Err(error) = configure_cancellable_io(&input) {
            drop(input);
            let cleanup = rollback_tee_helper_start(&mut child, path);
            return Err(std::io::Error::new(
                error.kind(),
                format!("failed to configure tee helper stdin: {error}{cleanup}"),
            ));
        }
        Ok((
            Self {
                child,
                path: path.to_path_buf(),
                reaped: false,
            },
            input,
        ))
    }

    fn finish(mut self, label: &str, stream: &str) -> Option<String> {
        let deadline = Instant::now() + EXIT_AND_DRAIN_GRACE;
        let mut error = None;
        let status = match wait_for_exit_until(&mut self.child, deadline) {
            Ok(Some(status)) => Some(status),
            Ok(None) => {
                error = Some(format!(
                    "{label} {stream} tee helper for {} did not finish within {} ms",
                    self.path.display(),
                    EXIT_AND_DRAIN_GRACE.as_millis()
                ));
                error = append_error(
                    error,
                    terminate_unix_process_group(&mut self.child, false, label),
                );
                match wait_for_exit_until(&mut self.child, Instant::now() + EXIT_AND_DRAIN_GRACE) {
                    Ok(Some(status)) => Some(status),
                    Ok(None) => fail_closed_stuck_owner(&format!(
                        "{label} {stream} tee helper for {}",
                        self.path.display()
                    )),
                    Err(wait_error) => {
                        error = append_error(
                            error,
                            Some(format!("failed to reap tee helper: {wait_error}")),
                        );
                        match self.child.try_wait() {
                            Ok(Some(status)) => Some(status),
                            _ => fail_closed_stuck_owner(&format!(
                                "{label} {stream} tee helper for {}",
                                self.path.display()
                            )),
                        }
                    }
                }
            }
            Err(wait_error) => {
                error = Some(format!("failed to wait for tee helper: {wait_error}"));
                let _ = terminate_unix_process_group(&mut self.child, false, label);
                match wait_for_exit_until(&mut self.child, Instant::now() + EXIT_AND_DRAIN_GRACE) {
                    Ok(Some(status)) => Some(status),
                    _ => fail_closed_stuck_owner(&format!(
                        "{label} {stream} tee helper for {}",
                        self.path.display()
                    )),
                }
            }
        };
        self.reaped = true;
        if status.is_some_and(|status| !status.success()) {
            error = append_error(
                error,
                Some(format!(
                    "{label} {stream} tee helper for {} exited unsuccessfully",
                    self.path.display()
                )),
            );
        }
        error
    }
}

#[cfg(unix)]
fn rollback_tee_helper_start(child: &mut Child, path: &Path) -> String {
    let error = terminate_unix_process_group(child, false, "tee helper startup rollback");
    match wait_for_exit_until(child, Instant::now() + EXIT_AND_DRAIN_GRACE) {
        Ok(Some(_)) => error
            .map(|error| format!("; cleanup diagnostic: {error}"))
            .unwrap_or_default(),
        Ok(None) => fail_closed_stuck_owner(&format!(
            "tee helper for {} during startup rollback",
            path.display()
        )),
        Err(wait_error) => match child.try_wait() {
            Ok(Some(_)) => format!("; cleanup wait diagnostic: {wait_error}"),
            _ => fail_closed_stuck_owner(&format!(
                "tee helper for {} during startup rollback",
                path.display()
            )),
        },
    }
}

#[cfg(unix)]
impl Drop for TeeHelper {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = terminate_unix_process_group(&mut self.child, false, "tee helper drop");
            if !matches!(
                wait_for_exit_until(&mut self.child, Instant::now() + EXIT_AND_DRAIN_GRACE),
                Ok(Some(_))
            ) {
                fail_closed_stuck_owner(&format!(
                    "tee helper for {} during drop",
                    self.path.display()
                ));
            }
        }
        self.reaped = true;
    }
}

fn fail_closed_stuck_owner(label: &str) -> ! {
    // Write directly so a process abort cannot discard libtest's captured fatal diagnostic.
    let _ = writeln!(
        std::io::stderr().lock(),
        "fatal: {label} remained live past its bounded cleanup deadline; aborting rather than detaching owned execution"
    );
    std::process::abort()
}

fn stamp_agent_lifecycle_environment(
    environment: &mut EnvironmentMode,
    metadata: &AgentLaunchMetadata,
) {
    if matches!(environment, EnvironmentMode::Inherit) {
        *environment = EnvironmentMode::InheritAndSet(BTreeMap::new());
    }
    let values = match environment {
        EnvironmentMode::InheritAndSet(values) | EnvironmentMode::ClearAndSet(values) => values,
        EnvironmentMode::Inherit => return,
    };
    values.insert(MARS_RUN_ID_ENV.to_string(), metadata.run_id().to_string());
    values.insert(MARS_TASK_ID_ENV.to_string(), metadata.task_id().to_string());
}

fn configure_environment(command: &mut Command, environment: &EnvironmentMode) {
    match environment {
        EnvironmentMode::Inherit => {}
        EnvironmentMode::InheritAndSet(values) => {
            command.envs(values);
        }
        EnvironmentMode::ClearAndSet(values) => {
            command.env_clear().envs(values);
        }
    }
}

fn configure_stdin(command: &mut Command, stdin: &StdinMode) {
    match stdin {
        StdinMode::Inherit => {
            command.stdin(Stdio::inherit());
        }
        StdinMode::Null => {
            command.stdin(Stdio::null());
        }
        StdinMode::Bytes(_) | StdinMode::Interactive => {
            command.stdin(Stdio::piped());
        }
    }
}

#[cfg(target_os = "windows")]
const WINDOWS_PROCESS_CREATION_FLAGS: u32 = 0x0000_0200 | 0x0000_0004 | 0x0800_0000;

include!("containment_platform.rs");

struct PreparedProcessTree {
    backend: PreparedContainmentBackend,
    side_effects: SideEffectConfinementEvidence,
}

enum PreparedContainmentBackend {
    #[cfg(target_os = "linux")]
    Systemd(Box<SystemdUnit>),
    #[cfg(target_os = "windows")]
    WindowsJob,
    #[cfg(unix)]
    UnixProcessGroup,
    #[cfg(not(any(unix, target_os = "windows")))]
    DirectChild,
}

impl PreparedProcessTree {
    fn prepare_native_entry(
        &mut self,
        spec: &ProcessSpec,
        deadline: Option<Instant>,
        cancellation: &ProcessCancellation,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let PreparedContainmentBackend::Systemd(unit) = &mut self.backend {
            if matches!(spec.stdin, StdinMode::Null) {
                if let Some(pinned) = &spec.pinned_direct {
                    let mut checkpoint = || {
                        if cancellation.is_cancelled() {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "sealed native preparation was cancelled",
                            ));
                        }
                        if deadline.is_some_and(|value| Instant::now() >= value) {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "sealed native preparation exceeded the operation deadline",
                            ));
                        }
                        Ok(())
                    };
                    unit.prepared_native_entry = pinned
                        .executable
                        .prepare_native_entry(&mut checkpoint)?
                        .map(Arc::new);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (spec, deadline, cancellation);
        Ok(())
    }

    fn configure_stdin(&self, command: &mut Command, stdin: &StdinMode) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let PreparedContainmentBackend::Systemd(unit) = &self.backend {
            if let Some(entry) = &unit.prepared_native_entry {
                if !matches!(stdin, StdinMode::Null) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "sealed native entry requires the original null stdin",
                    ));
                }
                command.stdin(Stdio::from(entry.relay_file()?));
                return Ok(());
            }
        }
        configure_stdin(command, stdin);
        Ok(())
    }

    fn prepare(
        policy: ContainmentPolicy,
        side_effect_profile: &SideEffectConfinementProfile,
        label: &str,
        command: &str,
        _operation_deadline: Option<Instant>,
        cancellation: &ProcessCancellation,
        timings: &mut PhaseTimings,
    ) -> Result<Self, ProcessRunError> {
        #[cfg(not(target_os = "linux"))]
        let _ = &timings;
        let unavailable = |source| ProcessRunError::ContainmentUnavailable {
            label: label.to_string(),
            command: command.to_string(),
            source,
        };
        if policy == ContainmentPolicy::TrustedBestEffort
            && !matches!(
                side_effect_profile,
                SideEffectConfinementProfile::TrustedCompatibility
            )
        {
            return Err(unavailable(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TrustedBestEffort process ownership cannot claim a strict side-effect profile",
            )));
        }
        let side_effects = if matches!(
            side_effect_profile,
            SideEffectConfinementProfile::TrustedCompatibility
        ) {
            SideEffectConfinementEvidence::TrustedBestEffort(
                SideEffectConfinementProfileKind::TrustedCompatibility,
            )
        } else {
            SideEffectConfinementEvidence::Unverified(side_effect_profile.kind())
        };
        ensure_not_cancelled(cancellation, label, command, "containment slot acquisition")?;
        match policy {
            ContainmentPolicy::Required => {
                let backend = select_required_containment_backend(
                    RequiredContainmentPlatform::current(),
                    label,
                    command,
                )?;
                match backend {
                    ReviewedRequiredContainmentBackend::LinuxSystemdCgroupV2 => {
                        #[cfg(target_os = "linux")]
                        {
                            match SystemdUnit::prepare(_operation_deadline, cancellation, timings) {
                                Ok(unit) => Ok(Self {
                                    backend: PreparedContainmentBackend::Systemd(Box::new(unit)),
                                    side_effects,
                                }),
                                Err(_source) if cancellation.is_cancelled() => {
                                    Err(ProcessRunError::Cancelled {
                                        label: label.to_string(),
                                        command: command.to_string(),
                                        phase: "containment slot acquisition",
                                        evidence: None,
                                    })
                                }
                                Err(source)
                                    if _operation_deadline
                                        .is_some_and(|deadline| Instant::now() >= deadline) =>
                                {
                                    Err(setup_timeout_error(
                                        label,
                                        command,
                                        "strict containment slot acquisition",
                                        format!("{source}; {}", timings.snapshot(Instant::now())),
                                    ))
                                }
                                Err(source) => Err(containment_setup_error(
                                    label.to_string(),
                                    command.to_string(),
                                    with_phase_diagnostics(
                                        source,
                                        timings.snapshot(Instant::now()),
                                    ),
                                )),
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            Err(unavailable(
                                RequiredContainmentRefusal::ReviewedBackendPlatformMismatch
                                    .into_io_error(),
                            ))
                        }
                    }
                }
            }
            ContainmentPolicy::TrustedBestEffort => {
                #[cfg(unix)]
                {
                    Ok(Self {
                        backend: PreparedContainmentBackend::UnixProcessGroup,
                        side_effects,
                    })
                }
                #[cfg(target_os = "windows")]
                {
                    Ok(Self {
                        backend: PreparedContainmentBackend::WindowsJob,
                        side_effects,
                    })
                }
                #[cfg(not(any(unix, target_os = "windows")))]
                {
                    Ok(Self {
                        backend: PreparedContainmentBackend::DirectChild,
                        side_effects,
                    })
                }
            }
        }
    }

    fn build_command_with_active_session(&mut self, _spec: &ProcessSpec) -> io::Result<Command> {
        #[cfg(target_os = "linux")]
        if let PreparedContainmentBackend::Systemd(unit) = &mut self.backend {
            // The runner excludes paused time. The independent orphan fuse remains active.
            return unit.build_command_with_runtime_timeout(_spec, None);
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "active-session gating requires verified Linux systemd cgroup v2 containment",
        ))
    }

    fn build_command(&mut self, spec: &ProcessSpec) -> io::Result<Command> {
        match &mut self.backend {
            #[cfg(target_os = "linux")]
            PreparedContainmentBackend::Systemd(unit) => unit.build_command(spec),
            #[cfg(target_os = "windows")]
            PreparedContainmentBackend::WindowsJob => {
                if spec.private_runtime_home
                    || spec.private_runtime_codex_home
                    || spec.private_runtime_grok_home
                    || spec.private_runtime_cursor_home
                    || spec.staged_codex_home.is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "private runtime HOME requires the strict Linux systemd backend",
                    ));
                }
                use std::os::windows::process::CommandExt;
                let mut command = spec.command.build();
                command.creation_flags(WINDOWS_PROCESS_CREATION_FLAGS);
                command.current_dir(&spec.current_dir);
                configure_environment(&mut command, &spec.environment);
                Ok(command)
            }
            #[cfg(unix)]
            PreparedContainmentBackend::UnixProcessGroup => {
                if spec.private_runtime_home
                    || spec.private_runtime_codex_home
                    || spec.private_runtime_grok_home
                    || spec.private_runtime_cursor_home
                    || spec.staged_codex_home.is_some()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "private runtime HOME requires the strict Linux systemd backend",
                    ));
                }
                use std::os::unix::process::CommandExt;
                let mut command = spec.command.build();
                command.process_group(0);
                command.current_dir(&spec.current_dir);
                configure_environment(&mut command, &spec.environment);
                Ok(command)
            }
            #[cfg(not(any(unix, target_os = "windows")))]
            PreparedContainmentBackend::DirectChild => {
                if spec.private_runtime_home
                    || spec.private_runtime_codex_home
                    || spec.private_runtime_grok_home
                    || spec.private_runtime_cursor_home
                    || spec.staged_codex_home.is_some()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "private runtime HOME requires the strict Linux systemd backend",
                    ));
                }
                let mut command = spec.command.build();
                command.current_dir(&spec.current_dir);
                configure_environment(&mut command, &spec.environment);
                Ok(command)
            }
        }
    }

    fn attach(
        self,
        child: &mut Child,
        label: &str,
        command: &str,
        _operation_deadline: Option<Instant>,
        _cancellation: &ProcessCancellation,
        timings: &mut PhaseTimings,
    ) -> Result<AttachedProcessTree, ProcessRunError> {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = (child, label, command);
        #[cfg(not(target_os = "linux"))]
        let _ = &timings;
        match self.backend {
            #[cfg(target_os = "linux")]
            PreparedContainmentBackend::Systemd(mut unit) => {
                unit.launcher_spawned = true;
                if let Err(source) =
                    unit.confirm_attached_timed(child, _operation_deadline, _cancellation, timings)
                {
                    // Only the wrapper's fixed phase/gate diagnostics are safe to expose.
                    // Its underlying source may contain launcher output or FIFO paths.
                    let cancellation_diagnostics = source
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<PhaseDiagnosticSource>())
                        .map(|source| source.diagnostics.clone())
                        .unwrap_or_else(|| timings.snapshot(Instant::now()));
                    let rollback_started = Instant::now();
                    if let Err(error) = unit.rollback_startup(label) {
                        fail_closed_stuck_owner(&format!(
                            "{label} systemd containment startup rollback: {error}"
                        ));
                    }
                    let rollback_elapsed = rollback_started.elapsed();
                    tracing::debug!(
                        elapsed_ms = rollback_elapsed.as_millis(),
                        "systemd attachment rollback verified empty"
                    );
                    let rollback_diagnostics = format!(
                        "attachment rollback: elapsed_ms={} completed=true",
                        rollback_elapsed.as_millis()
                    );
                    let source = with_phase_diagnostics(source, rollback_diagnostics.clone());
                    return if _cancellation.is_cancelled() {
                        Err(ProcessRunError::Cancelled {
                            label: label.to_string(),
                            command: command.to_string(),
                            phase: "strict containment attachment gate",
                            evidence: Some(Box::new(ProcessFailureEvidence {
                                stdout: CapturedBytes::default(),
                                stderr: CapturedBytes::default(),
                                process_tree: ProcessTreeEvidence::VerifiedEmpty(
                                    ContainmentBackend::SystemdUserService,
                                ),
                                side_effects: self.side_effects,
                                process_error: Some(format!(
                                    "process was cancelled by its run supervisor; {cancellation_diagnostics}; {rollback_diagnostics}"
                                )),
                                stdin_error: None,
                            })),
                        })
                    } else if environment_failure_from_source(&source).is_some() {
                        Err(process_ownership_error(
                            label.to_string(),
                            command.to_string(),
                            source,
                        ))
                    } else if _operation_deadline.is_some_and(|deadline| Instant::now() >= deadline)
                    {
                        let cleanup = TreeCleanup {
                            error: None,
                            // A missing cgroup is ambiguous while an unobserved launcher
                            // could still be starting its unit.
                            process_tree: if unit.observed_owned || unit.launcher_completed {
                                ProcessTreeEvidence::VerifiedEmpty(
                                    ContainmentBackend::SystemdUserService,
                                )
                            } else {
                                ProcessTreeEvidence::Unverified(
                                    ContainmentBackend::SystemdUserService,
                                )
                            },
                            side_effects: unit.side_effect_evidence(),
                            read_only: None,
                        };
                        Err(setup_timeout_error(
                            label,
                            command,
                            "strict containment start gate",
                            source.to_string(),
                        )
                        .with_setup_timeout_rollback(child, cleanup))
                    } else {
                        Err(process_ownership_error(
                            label.to_string(),
                            command.to_string(),
                            source,
                        ))
                    };
                }
                let side_effects = unit.side_effect_evidence();
                Ok(AttachedProcessTree {
                    active_session_worker: None,
                    backend: ProcessTreeBackend::Systemd(unit),
                    side_effects,
                })
            }
            #[cfg(target_os = "windows")]
            PreparedContainmentBackend::WindowsJob => {
                let job = WindowsJob::create_and_assign(child).map_err(|source| {
                    ProcessRunError::ProcessOwnership {
                        label: label.to_string(),
                        command: command.to_string(),
                        source,
                    }
                })?;
                Ok(AttachedProcessTree {
                    active_session_worker: None,
                    backend: ProcessTreeBackend::WindowsJob(job),
                    side_effects: self.side_effects,
                })
            }
            #[cfg(unix)]
            PreparedContainmentBackend::UnixProcessGroup => Ok(AttachedProcessTree {
                active_session_worker: None,
                backend: ProcessTreeBackend::UnixProcessGroup,
                side_effects: self.side_effects,
            }),
            #[cfg(not(any(unix, target_os = "windows")))]
            PreparedContainmentBackend::DirectChild => Ok(AttachedProcessTree {
                active_session_worker: None,
                backend: ProcessTreeBackend::DirectChild,
                side_effects: self.side_effects,
            }),
        }
    }
}

struct AttachedProcessTree {
    active_session_worker: Option<Arc<ActiveSessionWorker>>,
    backend: ProcessTreeBackend,
    side_effects: SideEffectConfinementEvidence,
}

impl AttachedProcessTree {
    #[cfg(target_os = "linux")]
    fn bind_active_session_tree(
        &mut self,
        child: &mut Child,
        deadline: Option<Instant>,
        cancellation: &ProcessCancellation,
    ) -> io::Result<()> {
        let ProcessTreeBackend::Systemd(unit) = &mut self.backend else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let pid = unit.target_pid(child, deadline, cancellation)?;
        let tree = Arc::new(OwnedTree::capture(
            &unit.cgroup_path,
            Path::new(&unit.cgroup_membership),
            pid,
        )?);
        // Keep pinned rollback available even if the independent guardian cannot arm.
        unit.active_session_tree = Some(tree.clone());
        tree.arm_owner_death(&unit.shell)
    }

    #[cfg(target_os = "linux")]
    fn start_gate_context(&self) -> Option<ContainedProcessStartGate<'_>> {
        match &self.backend {
            ProcessTreeBackend::Systemd(unit) => Some(ContainedProcessStartGate {
                runtime_directory: &unit.runtime_dir,
                cgroup_path: &unit.cgroup_path,
            }),
            _ => None,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn start_gate_context(&self) -> Option<ContainedProcessStartGate<'_>> {
        None
    }

    fn agent_lifecycle_pid(
        &mut self,
        child: &mut Child,
        _operation_deadline: Option<Instant>,
        cancellation: &ProcessCancellation,
    ) -> std::io::Result<u32> {
        if cancellation.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "agent lifecycle PID capture was cancelled",
            ));
        }
        match &mut self.backend {
            #[cfg(target_os = "linux")]
            ProcessTreeBackend::Systemd(unit) => {
                unit.target_pid(child, _operation_deadline, cancellation)
            }
            #[cfg(unix)]
            ProcessTreeBackend::UnixProcessGroup => Ok(child.id()),
            #[cfg(target_os = "windows")]
            ProcessTreeBackend::WindowsJob(_) => Ok(child.id()),
            #[cfg(not(any(unix, target_os = "windows")))]
            ProcessTreeBackend::DirectChild => Ok(child.id()),
        }
    }

    fn cleanup(&mut self, child: &mut Child, label: &str, context: &str) -> TreeCleanup {
        let mut cleanup = cleanup_process_tree_backend(
            &mut self.backend,
            self.side_effects,
            child,
            false,
            label,
            context,
        );
        finish_active_session_cleanup(&mut self.active_session_worker, child, &mut cleanup);
        cleanup
    }

    #[allow(clippy::too_many_arguments)]
    fn release(
        mut self,
        child: &mut Child,
        label: &str,
        command: &str,
        deadlines: &mut ProcessDeadlines,
        cancellation: &ProcessCancellation,
        _active_session: Option<&ActiveSessionAdmission>,
        _validate_release: Option<&mut ProcessReleaseValidation<'_>>,
    ) -> Result<ProcessTree, ProcessRunError> {
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = deadlines;
        if cancellation.is_cancelled() {
            let cleanup = self.cleanup(child, label, "containment start-gate cancellation");
            return Err(ProcessRunError::Cancelled {
                label: label.to_string(),
                command: command.to_string(),
                phase: "containment start gate",
                evidence: Some(Box::new(ProcessFailureEvidence {
                    stdout: CapturedBytes::default(),
                    stderr: CapturedBytes::default(),
                    process_tree: cleanup.process_tree,
                    side_effects: cleanup.side_effects,
                    process_error: append_error(
                        Some(format!("{label} was cancelled by its run supervisor")),
                        cleanup.error,
                    ),
                    stdin_error: None,
                })),
            });
        }
        match &mut self.backend {
            #[cfg(target_os = "linux")]
            ProcessTreeBackend::Systemd(unit) => {
                let mut validation_failure = None;
                let has_release_validator = _validate_release.is_some();
                let mut validate_release = _validate_release;
                let mut check_authority = || {
                    if let Some(validate) = validate_release.as_mut() {
                        let result =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(validate))
                                .unwrap_or_else(|_| {
                                    Err("pre-start authority validation panicked; details redacted"
                                        .to_string())
                                });
                        if let Err(error) = result {
                            validation_failure = Some(error);
                            return Err(io::Error::other("pre-start authority validation failed"));
                        }
                    }
                    Ok(())
                };
                let released =
                    match unit.prepare_start_gate_release(child, deadlines.setup(), cancellation) {
                        Ok(mut gate) => {
                            match (_active_session, self.active_session_worker.as_deref()) {
                                (Some(ActiveSessionAdmission::Supervised(_)), None) => {
                                    Ok(Err(io::Error::other(
                                        "active-session worker was not registered before release",
                                    )))
                                }
                                (Some(admission), worker) => admission.release(
                                    worker,
                                    deadlines,
                                    cancellation,
                                    label,
                                    command,
                                    || unit.revalidate_native_start_entry(),
                                    has_release_validator.then_some(&mut check_authority),
                                    |deadlines, clear_until| {
                                        unit.signal_start_gate(
                                            &mut gate,
                                            deadlines,
                                            cancellation,
                                            Some(clear_until),
                                        )
                                    },
                                ),
                                _ => Ok(check_authority().and_then(|()| {
                                    unit.signal_start_gate(&mut gate, deadlines, cancellation, None)
                                        .map(|_| ())
                                })),
                            }
                        }
                        Err(source) => Ok(Err(source)),
                    };
                if !matches!(&released, Ok(Ok(()))) {
                    let deadline_expired = deadlines.setup_expired();
                    if let Err(error) = unit.rollback_startup(label) {
                        fail_closed_stuck_owner(&format!(
                            "{label} systemd containment start-gate rollback: {error}"
                        ));
                    }
                    let mut cleanup = TreeCleanup {
                        error: None,
                        process_tree: ProcessTreeEvidence::VerifiedEmpty(
                            ContainmentBackend::SystemdUserService,
                        ),
                        side_effects: self.side_effects,
                        read_only: None,
                    };
                    finish_active_session_cleanup(
                        &mut self.active_session_worker,
                        child,
                        &mut cleanup,
                    );
                    if let Some(error) = validation_failure {
                        return Err(ProcessRunError::IoSetup {
                            label: label.to_string(),
                            command: command.to_string(),
                            source: pre_release_rollback_source(
                                child,
                                label,
                                "pre-start owner callback rollback",
                                error,
                                cleanup,
                            ),
                        });
                    }
                    let cancelled = cancellation.is_cancelled()
                        || matches!(&released, Err(error) if error.is_cancelled());
                    let source = match released {
                        Err(error @ ProcessRunError::SetupTimeout { .. }) if !cancelled => {
                            return Err(error.with_setup_timeout_rollback(child, cleanup));
                        }
                        Err(error) if !cancelled => {
                            return Err(append_process_run_error_cleanup(error, cleanup.error));
                        }
                        Err(_) => io::ErrorKind::Interrupted.into(),
                        Ok(Err(source)) => source,
                        Ok(Ok(())) => unreachable!(),
                    };
                    return if cancelled {
                        Err(ProcessRunError::Cancelled {
                            label: label.to_string(),
                            command: command.to_string(),
                            phase: "strict containment start gate",
                            evidence: Some(Box::new(ProcessFailureEvidence {
                                stdout: CapturedBytes::default(),
                                stderr: CapturedBytes::default(),
                                process_tree: cleanup.process_tree,
                                side_effects: self.side_effects,
                                process_error: append_error(
                                    Some(format!("{label} was cancelled by its run supervisor")),
                                    cleanup.error,
                                ),
                                stdin_error: None,
                            })),
                        })
                    } else if environment_failure_from_source(&source).is_some() {
                        Err(append_process_run_error_cleanup(
                            process_ownership_error(label.to_string(), command.to_string(), source),
                            cleanup.error,
                        ))
                    } else if deadline_expired || deadlines.setup_expired() {
                        Err(setup_timeout_error(
                            label,
                            command,
                            "strict containment start gate",
                            source.to_string(),
                        )
                        .with_setup_timeout_rollback(child, cleanup))
                    } else {
                        Err(append_process_run_error_cleanup(
                            process_ownership_error(label.to_string(), command.to_string(), source),
                            cleanup.error,
                        ))
                    };
                }
            }
            #[cfg(target_os = "windows")]
            ProcessTreeBackend::WindowsJob(job) => {
                if deadlines.setup_expired() {
                    let cleanup = job.cleanup(label, "startup timeout rollback", self.side_effects);
                    if cleanup.error.is_some() || !cleanup.process_tree.is_verified_empty() {
                        fail_closed_stuck_owner(&format!(
                            "{label} Windows Job Object startup-timeout rollback: {}",
                            cleanup.error.unwrap_or_else(|| {
                                "job did not report verified-empty containment".to_string()
                            })
                        ));
                    }
                    return Err(setup_timeout_error(
                        label,
                        command,
                        "Windows Job Object attachment",
                        "the total operation deadline expired before the suspended child was resumed",
                    )
                    .with_setup_timeout_rollback(child, cleanup));
                }
                if let Err(source) = resume_suspended_child(child) {
                    let cleanup = job.cleanup(label, "startup rollback", self.side_effects);
                    if cleanup.error.is_some() || !cleanup.process_tree.is_verified_empty() {
                        fail_closed_stuck_owner(&format!(
                            "{label} Windows Job Object resume rollback: {}",
                            cleanup.error.unwrap_or_else(|| {
                                "job did not report verified-empty containment".to_string()
                            })
                        ));
                    }
                    return Err(ProcessRunError::ProcessOwnership {
                        label: label.to_string(),
                        command: command.to_string(),
                        source,
                    });
                }
            }
            #[cfg(unix)]
            ProcessTreeBackend::UnixProcessGroup => {}
            #[cfg(not(any(unix, target_os = "windows")))]
            ProcessTreeBackend::DirectChild => {}
        }
        Ok(ProcessTree {
            active_session_monitor: None,
            backend: self.backend,
            side_effects: self.side_effects,
            active_session_worker: self.active_session_worker,
        })
    }
}

struct ProcessTree {
    // The monitor joins before backend drop or explicit cleanup can touch the tree.
    active_session_monitor: Option<ActiveSessionMonitor>,
    backend: ProcessTreeBackend,
    side_effects: SideEffectConfinementEvidence,
    active_session_worker: Option<Arc<ActiveSessionWorker>>,
}

enum ProcessTreeBackend {
    #[cfg(target_os = "linux")]
    Systemd(Box<SystemdUnit>),
    #[cfg(target_os = "windows")]
    WindowsJob(WindowsJob),
    #[cfg(unix)]
    UnixProcessGroup,
    #[cfg(not(any(unix, target_os = "windows")))]
    DirectChild,
}

struct TreeCleanup {
    error: Option<String>,
    process_tree: ProcessTreeEvidence,
    side_effects: SideEffectConfinementEvidence,
    #[cfg(target_os = "linux")]
    read_only: Option<Box<VerifiedReadOnlyFilesystem>>,
}

impl ProcessTree {
    #[cfg(target_os = "linux")]
    fn start_active_session_monitor(
        &mut self,
        admission: ActiveSessionAdmission,
        cancellation: &ProcessCancellation,
        fixed_deadline: FixedProcessDeadline,
    ) -> io::Result<()> {
        let ProcessTreeBackend::Systemd(unit) = &self.backend else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let tree = unit.active_session_tree.clone().ok_or_else(|| {
            io::Error::other("active-session control is missing its verified cgroup binding")
        })?;
        self.active_session_monitor = Some(ActiveSessionMonitor::start(
            admission,
            tree,
            cancellation,
            self.active_session_worker.clone(),
            fixed_deadline,
        )?);
        Ok(())
    }

    fn cleanup(
        &mut self,
        child: &mut Child,
        child_already_exited: bool,
        label: &str,
        context: &str,
    ) -> TreeCleanup {
        let monitor = self.active_session_monitor.take();
        if let Some(monitor) = &monitor {
            monitor.request_stop();
            #[cfg(target_os = "linux")]
            if let ProcessTreeBackend::Systemd(unit) = &self.backend {
                if let Some(tree) = &unit.active_session_tree {
                    // Terminate before joining a monitor that may still be collecting its hook.
                    // Backend cleanup retries termination as needed and proves the tree empty.
                    let _ = tree.kill();
                }
            }
        }
        drop(monitor);
        let mut cleanup = cleanup_process_tree_backend(
            &mut self.backend,
            self.side_effects,
            child,
            child_already_exited,
            label,
            context,
        );
        finish_active_session_cleanup(&mut self.active_session_worker, child, &mut cleanup);
        cleanup
    }
}

fn retire_active_session_worker(worker: Arc<ActiveSessionWorker>) -> io::Result<()> {
    Arc::try_unwrap(worker)
        .map_err(|_| io::Error::other("active-session monitor still owns its worker token"))?
        .finish()
}

fn finish_active_session_cleanup(
    token: &mut Option<Arc<ActiveSessionWorker>>,
    child: &mut Child,
    cleanup: &mut TreeCleanup,
) {
    let Some(worker) = token.take() else {
        return;
    };
    let deadline = Instant::now() + EXIT_AND_DRAIN_GRACE;
    let verified = (|| {
        if wait_for_exit_until(child, deadline)?.is_none() {
            return Err(io::Error::other(
                "active-session worker launcher did not exit",
            ));
        }
        if !cleanup.process_tree.is_verified_empty() {
            return Err(io::Error::other(
                "active-session containment is not verified empty",
            ));
        }
        Ok(())
    })();
    // A released token dropped after failed proof permanently closes the shared latch.
    if let Err(error) = verified.and_then(|()| retire_active_session_worker(worker)) {
        cleanup.error = append_error(cleanup.error.take(), Some(error.to_string()));
        let backend = match cleanup.process_tree {
            ProcessTreeEvidence::VerifiedEmpty(backend)
            | ProcessTreeEvidence::TrustedBestEffort(backend)
            | ProcessTreeEvidence::Unverified(backend) => backend,
        };
        cleanup.process_tree = ProcessTreeEvidence::Unverified(backend);
    }
}

fn cleanup_process_tree_backend(
    backend: &mut ProcessTreeBackend,
    side_effects: SideEffectConfinementEvidence,
    _child: &mut Child,
    _child_already_exited: bool,
    label: &str,
    _context: &str,
) -> TreeCleanup {
    match backend {
        #[cfg(target_os = "linux")]
        ProcessTreeBackend::Systemd(unit) => {
            let mut cleanup = unit.cleanup(_child, label, _context);
            cleanup.side_effects = side_effects;
            cleanup
        }
        #[cfg(target_os = "windows")]
        ProcessTreeBackend::WindowsJob(job) => job.cleanup(label, _context, side_effects),
        #[cfg(unix)]
        ProcessTreeBackend::UnixProcessGroup => TreeCleanup {
            #[cfg(target_os = "linux")]
            read_only: None,
            error: terminate_unix_process_group(_child, _child_already_exited, label),
            process_tree: ProcessTreeEvidence::TrustedBestEffort(
                ContainmentBackend::UnixProcessGroup,
            ),
            side_effects,
        },
        #[cfg(not(any(unix, target_os = "windows")))]
        ProcessTreeBackend::DirectChild => TreeCleanup {
            error: if _child_already_exited {
                None
            } else {
                _child
                    .kill()
                    .err()
                    .map(|error| format!("{label} {_context} direct process kill failed: {error}"))
            },
            process_tree: ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::DirectChild),
            side_effects,
        },
    }
}

#[cfg(target_os = "linux")]
struct ResolvedSystemdSandbox {
    git_metadata_projections: Vec<git_metadata_projection::GitMetadataProjection>,
    writable_private_git_projections: Vec<WritablePrivateGitProjection>,
    public_system_aliases: Vec<public_system_paths::VerifiedUsrMergeAlias>,
    read_only_input_snapshots: Vec<input_snapshot::MountedInputSnapshot>,
    kind: SideEffectConfinementProfileKind,
    workspace_root: PathBuf,
    current_dir: PathBuf,
    workspace_access: WorkspaceAccess,
    visible_read_only_roots: Vec<PathBuf>,
    visible_read_only_files: Vec<PathBuf>,
    visible_read_write_roots: Vec<PathBuf>,
    visible_read_write_files: Vec<PathBuf>,
    external_codex_writable_file_capabilities: Vec<ExternalCodexWritableFileCapability>,
    external_managed_read_only_file_capabilities: Vec<ExternalManagedReadOnlyFileCapability>,
    gemini_online_read_only_file_bindings: Vec<GeminiOnlineReadOnlyFileBinding>,
    writable_artifact_roots: Vec<PathBuf>,
    hidden_roots: Vec<PathBuf>,
    isolated_host_view: bool,
    resource_limits: ProcessResourceLimits,
    path_identities: Vec<SandboxPathIdentity>,
    mount_checks: Vec<SandboxMountCheck>,
}

/// Credential-free resolved facts, shared by clones of the opaque evidence.
#[cfg(target_os = "linux")]
#[derive(Clone, PartialEq, Eq)]
struct AppliedReadOnlyFilesystem {
    kind: SideEffectConfinementProfileKind,
    access: WorkspaceAccess,
    current_dir: PathBuf,
    workspace_root: PathBuf,
    runtime_root: PathBuf,
    pinned_descriptor_digest: Option<String>,
    path_classes: Vec<(u8, PathBuf)>,
    mounts: Vec<(PathBuf, u64, u64, u8, bool)>,
}

#[cfg(target_os = "linux")]
struct PreparedReadOnlyFilesystem {
    prepared: Box<ProcessSpec>,
    facts: Arc<AppliedReadOnlyFilesystem>,
}

#[cfg(target_os = "linux")]
struct VerifiedReadOnlyFilesystem {
    prepared: Box<ProcessSpec>,
    evidence: ReadOnlyFilesystemEvidence,
}

#[cfg(target_os = "linux")]
fn prepared_read_only_filesystem(
    spec: &ProcessSpec,
    sandbox: &ResolvedSystemdSandbox,
    runtime_root: &Path,
    pinned_descriptor_digest: Option<String>,
) -> Option<Box<PreparedReadOnlyFilesystem>> {
    if sandbox.workspace_access != WorkspaceAccess::ReadOnly {
        return None;
    }
    let mut path_classes = Vec::new();
    for (class, paths) in [
        (0, &sandbox.visible_read_only_roots),
        (1, &sandbox.visible_read_only_files),
        (2, &sandbox.visible_read_write_roots),
        (3, &sandbox.visible_read_write_files),
        (4, &sandbox.writable_artifact_roots),
        (5, &sandbox.hidden_roots),
    ] {
        path_classes.extend(paths.iter().cloned().map(|path| (class, path)));
    }
    for projection in &sandbox.writable_private_git_projections {
        path_classes.push((6, projection.source().to_path_buf()));
        path_classes.push((7, projection.target().to_path_buf()));
    }
    let mounts = sandbox
        .mount_checks
        .iter()
        .map(|check| {
            let access = match check.access {
                SandboxMountAccess::ReadOnly => 0,
                SandboxMountAccess::ReadWrite => 1,
                SandboxMountAccess::PrivateRuntime => 2,
                SandboxMountAccess::Inaccessible => 3,
                SandboxMountAccess::IsolatedRoot => 4,
            };
            (
                check.path.clone(),
                check.device,
                check.inode,
                access,
                check.optional,
            )
        })
        .collect();
    Some(Box::new(PreparedReadOnlyFilesystem {
        prepared: Box::new(spec.clone()),
        facts: Arc::new(AppliedReadOnlyFilesystem {
            kind: sandbox.kind,
            access: sandbox.workspace_access,
            current_dir: sandbox.current_dir.clone(),
            workspace_root: sandbox.workspace_root.clone(),
            runtime_root: runtime_root.to_path_buf(),
            pinned_descriptor_digest,
            path_classes,
            mounts,
        }),
    }))
}

#[cfg(target_os = "linux")]
fn take_fresh_read_only_filesystem(
    pending: &mut Option<Box<VerifiedReadOnlyFilesystem>>,
    already_cleaned: bool,
    observed_owned: bool,
    cleanup_succeeded: bool,
) -> Option<Box<VerifiedReadOnlyFilesystem>> {
    let evidence = pending.take();
    if !already_cleaned && observed_owned && cleanup_succeeded {
        evidence
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct EnvironmentFailureSource {
    failure: EnvironmentFailure,
    target_process_started: bool,
}

#[cfg(target_os = "linux")]
impl fmt::Display for EnvironmentFailureSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.failure, formatter)
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for EnvironmentFailureSource {}

#[cfg(target_os = "linux")]
fn environment_failure_io(
    failure: EnvironmentFailure,
    target_process_started: bool,
) -> std::io::Error {
    std::io::Error::other(EnvironmentFailureSource {
        failure,
        target_process_started,
    })
}

#[cfg(target_os = "linux")]
struct SandboxPathIdentity {
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SandboxMountAccess {
    ReadOnly,
    ReadWrite,
    PrivateRuntime,
    Inaccessible,
    IsolatedRoot,
}

#[cfg(target_os = "linux")]
struct SandboxMountCheck {
    path: PathBuf,
    device: u64,
    inode: u64,
    access: SandboxMountAccess,
    optional: bool,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SandboxMountInfo {
    mount_id: u64,
    device_major: u64,
    device_minor: u64,
    root: PathBuf,
    mount_point: PathBuf,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SandboxMountRegion {
    visible_path: PathBuf,
    device_major: u64,
    device_minor: u64,
    backing_path: PathBuf,
    access: SandboxMountAccess,
}

#[cfg(target_os = "linux")]
impl ResolvedSystemdSandbox {
    fn read_only_root_source(&self, target: &Path) -> PathBuf {
        self.git_metadata_projections
            .iter()
            .find(|projection| projection.target == target)
            .map(git_metadata_projection::GitMetadataProjection::source)
            .unwrap_or_else(|| target.to_path_buf())
    }

    fn read_only_file_source(&self, target: &Path) -> PathBuf {
        self.read_only_input_snapshots
            .iter()
            .find(|pin| pin.path == target)
            .map(input_snapshot::MountedInputSnapshot::source)
            .unwrap_or_else(|| target.to_path_buf())
    }

    fn exact_writable_file_parents(&self) -> BTreeSet<PathBuf> {
        external_codex_writable_file_parents(&self.external_codex_writable_file_capabilities)
    }

    fn explicitly_binds_program(&self, program: &Path) -> bool {
        std::iter::once(&self.workspace_root)
            .chain(self.host_read_only_roots())
            .chain(self.visible_read_write_roots.iter())
            .chain(self.writable_artifact_roots.iter())
            .any(|root| program.starts_with(root))
            || self
                .visible_read_only_files
                .iter()
                .chain(self.visible_read_write_files.iter())
                .any(|file| program == file)
    }

    fn projected_external_managed_file_target(
        &self,
        source: &Path,
        runtime_dir: &Path,
    ) -> Option<PathBuf> {
        self.external_managed_read_only_file_capabilities
            .iter()
            .find(|capability| capability.path == source)
            .and_then(|capability| capability.private_home_target(runtime_dir))
    }

    fn hidden_root_is_optional(&self, root: &Path) -> bool {
        self.mount_checks.iter().any(|check| {
            check.path == root && check.access == SandboxMountAccess::Inaccessible && check.optional
        })
    }

    fn validate_program_visibility(&self, program: &Path) -> std::io::Result<()> {
        if let Some(hidden_root) = self
            .hidden_roots
            .iter()
            .find(|root| program.starts_with(root))
        {
            return Err(environment_failure_io(
                EnvironmentFailure::sandbox_unavailable(format!(
                    "the sandbox cannot start program {} because sandbox.hidden_roots makes that root inaccessible inside the transient unit: {}; place the executable outside the hidden root before retrying",
                    program.display(),
                    hidden_root.display(),
                )),
                false,
            ));
        }
        let Some((private_root, protection)) = [
            (Path::new("/tmp"), "PrivateTmp=yes"),
            (Path::new("/var/tmp"), "PrivateTmp=yes"),
            (Path::new("/home"), "ProtectHome=tmpfs"),
            (Path::new("/root"), "ProtectHome=tmpfs"),
            (Path::new("/run/user"), "ProtectHome=tmpfs"),
        ]
        .into_iter()
        .find(|(root, _)| program.starts_with(root)) else {
            return Ok(());
        };
        if self.explicitly_binds_program(program) {
            return Ok(());
        }
        Err(environment_failure_io(
            EnvironmentFailure::sandbox_unavailable(format!(
                "the sandbox cannot start program {} because {protection} replaces that root inside the transient unit: {}; place the executable outside the hidden root or bind it explicitly before retrying",
                program.display(),
                private_root.display(),
            )),
            false,
        ))
    }

    fn add_isolated_runtime_file(&mut self, file: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if !self.isolated_host_view {
            return Ok(());
        }
        validate_systemd_path_syntax(file, "isolated runtime helper")?;
        let canonical = fs::canonicalize(file)?;
        if !canonical.starts_with("/nix/store") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "isolated reviewer runtime helper is outside /nix/store",
            ));
        }
        let metadata = fs::metadata(file)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o111 == 0
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "isolated reviewer runtime helper is not a trusted executable",
            ));
        }
        if self
            .hidden_roots
            .iter()
            .any(|hidden| file.starts_with(hidden) || hidden.starts_with(file))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "isolated reviewer runtime helper overlaps an inaccessible root",
            ));
        }
        if self.visible_read_only_files.contains(&file.to_path_buf()) {
            return Ok(());
        }
        self.visible_read_only_files.push(file.to_path_buf());
        self.visible_read_only_files.sort();
        self.path_identities
            .push(capture_sandbox_path_identity(&canonical)?);
        self.mount_checks.push(SandboxMountCheck {
            path: file.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            access: SandboxMountAccess::ReadOnly,
            optional: false,
        });
        if self.visible_read_only_files.len() > MAX_SANDBOX_PATHS_PER_CLASS
            || self.mount_checks.len() > MAX_SANDBOX_MOUNT_CHECKS
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "isolated reviewer runtime helper vector exceeds its safety bound",
            ));
        }
        Ok(())
    }

    /// A staged Codex home is only usable when the unit already binds its parent root
    /// read-write; otherwise the sandbox would silently hide the parent's evidence directory.
    fn validate_staged_codex_home(&self, home: &Path) -> std::io::Result<()> {
        let canonical = canonical_sandbox_directory(home, "staged Codex home")?;
        if self
            .hidden_roots
            .iter()
            .any(|hidden| canonical.starts_with(hidden) || hidden.starts_with(&canonical))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "staged Codex home overlaps an inaccessible sandbox root",
            ));
        }
        let inside_writable_root = self
            .writable_artifact_roots
            .iter()
            .chain(self.visible_read_write_roots.iter())
            .any(|root| canonical.starts_with(root) && canonical != *root);
        if !inside_writable_root {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "staged Codex home {} is not below a read-write root bound into the unit",
                    canonical.display()
                ),
            ));
        }
        Ok(())
    }

    fn add_private_runtime_root(&mut self, root: &Path) -> std::io::Result<()> {
        validate_systemd_path_syntax(root, "private unit runtime root")?;
        if !root.is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private unit runtime root must be absolute",
            ));
        }
        if self
            .hidden_roots
            .iter()
            .any(|hidden| root.starts_with(hidden) || hidden.starts_with(root))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "private unit runtime root overlaps an inaccessible sandbox root",
            ));
        }
        if self
            .writable_private_git_projections
            .iter()
            .any(|projection| {
                writable_git_projection::overlaps(root, projection.source())
                    || writable_git_projection::overlaps(root, projection.target())
            })
        {
            return Err(io::Error::other(
                "unit runtime overlaps a private Git projection",
            ));
        }
        for capability in &self.external_managed_read_only_file_capabilities {
            let Some(target) = capability.private_home_target(root) else {
                continue;
            };
            validate_systemd_path_syntax(&target, "private managed-provider credential target")?;
            let mount_check = self
                .mount_checks
                .iter_mut()
                .find(|check| {
                    check.path == capability.path && check.access == SandboxMountAccess::ReadOnly
                })
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "private managed-provider capability lacks its identity-bound mount check",
                    )
                })?;
            mount_check.path = target;
        }
        self.mount_checks.push(SandboxMountCheck {
            path: root.to_path_buf(),
            device: 0,
            inode: 0,
            access: SandboxMountAccess::PrivateRuntime,
            optional: false,
        });
        if self.mount_checks.len() > MAX_SANDBOX_MOUNT_CHECKS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "sandbox mount-check vector exceeds its safety bound",
            ));
        }
        Ok(())
    }

    fn verify_path_identities(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        for projection in &self.git_metadata_projections {
            projection.verify()?;
        }
        for projection in &self.writable_private_git_projections {
            projection.verify()?;
        }
        for snapshot in &self.read_only_input_snapshots {
            snapshot.verify()?;
        }
        for capability in &self.external_codex_writable_file_capabilities {
            capability.verify_path()?;
        }
        for capability in &self.external_managed_read_only_file_capabilities {
            capability.verify_path()?;
        }
        for binding in &self.gemini_online_read_only_file_bindings {
            binding.verify_source()?;
        }
        for alias in &self.public_system_aliases {
            alias.verify()?;
        }
        for identity in &self.path_identities {
            let metadata = fs::symlink_metadata(&identity.path)?;
            if metadata.file_type().is_symlink()
                || metadata.dev() != identity.device
                || metadata.ino() != identity.inode
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sandbox path identity changed before target release: {}",
                        identity.path.display()
                    ),
                ));
            }
        }
        self.verify_no_special_entries()?;
        Ok(())
    }

    fn verify_no_special_entries(&self) -> std::io::Result<()> {
        self.verify_mount_alias_conflicts()?;
        let mut roots = vec![(
            self.workspace_root.clone(),
            self.workspace_access == WorkspaceAccess::ReadWrite,
        )];
        roots.extend(
            self.visible_read_write_roots
                .iter()
                .cloned()
                .map(|root| (root, true)),
        );
        roots.extend(
            self.writable_artifact_roots
                .iter()
                .cloned()
                .map(|root| (root, true)),
        );
        roots.extend(
            self.writable_private_git_projections
                .iter()
                .map(|projection| (projection.source().to_path_buf(), true)),
        );
        roots.sort_by(|left, right| left.0.cmp(&right.0));
        roots.dedup_by(|left, right| {
            if left.0 == right.0 {
                left.1 |= right.1;
                true
            } else {
                false
            }
        });
        let mut minimal_roots: Vec<(PathBuf, bool)> = Vec::new();
        for (root, writable) in roots {
            if let Some((_, ancestor_writable)) = minimal_roots
                .iter()
                .find(|(ancestor, _)| root.starts_with(ancestor))
            {
                if *ancestor_writable || !writable {
                    continue;
                }
            }
            minimal_roots.push((root, writable));
        }
        let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
        let mut writable_links: BTreeMap<(u64, u64), (u64, u64, PathBuf)> = BTreeMap::new();
        for (root, writable) in minimal_roots {
            scan_sandbox_tree(&root, writable, &mut remaining, &mut writable_links)?;
        }
        for (_, (expected, observed, path)) in writable_links {
            if observed < expected {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "writable sandbox file has a hard-link alias outside the writable roots: {} ({observed}/{expected} links observed)",
                        path.display()
                    ),
                ));
            }
        }
        self.verify_narrow_writable_hardlink_scope()?;
        self.verify_protected_read_only_hardlink_scope()
    }

    fn verify_narrow_writable_hardlink_scope(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        for file in &self.visible_read_write_files {
            let metadata = fs::symlink_metadata(file)?;
            if metadata.nlink() != 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "writable sandbox exception file must not have hard-link aliases: {}",
                        file.display()
                    ),
                ));
            }
        }

        let mut roots = self.visible_read_write_roots.clone();
        roots.extend(
            self.writable_private_git_projections
                .iter()
                .map(|projection| projection.source().to_path_buf()),
        );
        roots.sort();
        roots.dedup();
        let mut minimal_roots: Vec<PathBuf> = Vec::new();
        for root in roots {
            if !minimal_roots
                .iter()
                .any(|ancestor| root.starts_with(ancestor))
            {
                minimal_roots.push(root);
            }
        }
        let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
        for root in minimal_roots {
            let mut writable_links = BTreeMap::new();
            scan_sandbox_tree(&root, true, &mut remaining, &mut writable_links)?;
            for (_, (expected, observed, path)) in writable_links {
                if observed < expected {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "writable sandbox exception has a hard-link alias outside its exact root: {} ({observed}/{expected} links observed)",
                            path.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn host_read_only_roots(&self) -> impl Iterator<Item = &PathBuf> {
        // Synthetic carriers describe private mount scaffolding, not authority
        // to inspect their host trees. Genuine ancestors/descendants remain in
        // this iterator and retain their own host-backed access checks.
        self.visible_read_only_roots.iter().filter(move |root| {
            !self
                .git_metadata_projections
                .iter()
                .any(|projection| projection.synthetic_only && projection.target == **root)
        })
    }

    fn effective_host_path_access(&self, path: &Path) -> io::Result<Option<SandboxMountAccess>> {
        for projection in &self.writable_private_git_projections {
            if path.starts_with(projection.source()) {
                return Ok(Some(
                    if projection
                        .fixed_bindings()
                        .any(|(source, _)| source == path)
                    {
                        SandboxMountAccess::ReadOnly
                    } else {
                        SandboxMountAccess::ReadWrite
                    },
                ));
            }
        }
        self.effective_path_access_for_roots(path, self.host_read_only_roots())
    }

    #[cfg(test)]
    fn effective_path_access(&self, path: &Path) -> std::io::Result<Option<SandboxMountAccess>> {
        // Namespace layout assertions include private carriers. Host authority
        // checks must instead use effective_host_path_access.
        for projection in &self.writable_private_git_projections {
            if path.starts_with(projection.target()) {
                return Ok(Some(
                    if projection
                        .fixed_bindings()
                        .any(|(_, target)| target == path)
                    {
                        SandboxMountAccess::ReadOnly
                    } else {
                        SandboxMountAccess::ReadWrite
                    },
                ));
            }
        }
        self.effective_path_access_for_roots(path, self.visible_read_only_roots.iter())
    }

    fn effective_path_access_for_roots<'a>(
        &self,
        path: &Path,
        read_only_roots: impl Iterator<Item = &'a PathBuf>,
    ) -> std::io::Result<Option<SandboxMountAccess>> {
        let mut selected: Option<(usize, SandboxMountAccess)> = None;
        let mut consider = |boundary: &Path,
                            exact: bool,
                            access: SandboxMountAccess,
                            override_equal: bool|
         -> std::io::Result<()> {
            if (exact && path != boundary) || (!exact && !path.starts_with(boundary)) {
                return Ok(());
            }
            let specificity = boundary.components().count();
            match selected {
                Some((existing_specificity, existing_access))
                    if existing_specificity == specificity
                        && existing_access != access
                        && !override_equal =>
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "sandbox path has conflicting effective access: {}",
                            path.display()
                        ),
                    ));
                }
                Some((existing_specificity, _)) if existing_specificity > specificity => {}
                _ => selected = Some((specificity, access)),
            }
            Ok(())
        };

        consider(
            &self.workspace_root,
            false,
            match self.workspace_access {
                WorkspaceAccess::ReadOnly => SandboxMountAccess::ReadOnly,
                WorkspaceAccess::ReadWrite => SandboxMountAccess::ReadWrite,
            },
            false,
        )?;
        for root in read_only_roots {
            consider(root, false, SandboxMountAccess::ReadOnly, false)?;
        }
        for file in &self.visible_read_only_files {
            consider(file, true, SandboxMountAccess::ReadOnly, false)?;
        }
        for root in self
            .visible_read_write_roots
            .iter()
            .chain(&self.writable_artifact_roots)
        {
            consider(root, false, SandboxMountAccess::ReadWrite, false)?;
        }
        // A held exact-file capability is narrower than any writable ancestor. Its parent is a
        // deliberate read-only carve-out, including when it is the writable workspace or
        // artifact root itself, and the exact file below restores write access.
        for parent in self.exact_writable_file_parents() {
            consider(&parent, false, SandboxMountAccess::ReadOnly, true)?;
        }
        for file in &self.visible_read_write_files {
            consider(file, true, SandboxMountAccess::ReadWrite, false)?;
        }
        Ok(selected.map(|(_, access)| access))
    }

    fn verify_protected_read_only_hardlink_scope(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let mut protected_roots = self.host_read_only_roots().cloned().collect::<Vec<_>>();
        protected_roots.extend(self.exact_writable_file_parents());
        protected_roots.extend(
            self.writable_private_git_projections
                .iter()
                .flat_map(|projection| projection.fixed_bindings().map(|(source, _)| source)),
        );
        if self.workspace_access == WorkspaceAccess::ReadOnly {
            protected_roots.push(self.workspace_root.clone());
        }
        minimize_sandbox_roots(&mut protected_roots);

        let mut writable_roots = self.visible_read_write_roots.clone();
        writable_roots.extend(self.writable_artifact_roots.iter().cloned());
        writable_roots.extend(
            self.writable_private_git_projections
                .iter()
                .map(|projection| projection.source().to_path_buf()),
        );
        if self.workspace_access == WorkspaceAccess::ReadWrite {
            writable_roots.push(self.workspace_root.clone());
        }
        minimize_sandbox_roots(&mut writable_roots);
        if writable_roots.is_empty() && self.visible_read_write_files.is_empty() {
            return Ok(());
        }

        // Inventory writable files first. A hard-link alias is impossible unless some
        // writable regular file already has nlink>1, so skip walking (possibly huge)
        // disjoint read-only trees such as a whole repository mounted only for Git.
        let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
        let mut writable_multilink_inodes: BTreeMap<(u64, u64), PathBuf> = BTreeMap::new();
        for root in &writable_roots {
            scan_sandbox_regular_files(root, true, &mut remaining, |path, metadata| {
                if self.effective_host_path_access(path)? == Some(SandboxMountAccess::ReadWrite)
                    && metadata.nlink() > 1
                {
                    writable_multilink_inodes
                        .entry((metadata.dev(), metadata.ino()))
                        .or_insert_with(|| path.to_path_buf());
                }
                Ok(())
            })?;
        }
        for file in &self.visible_read_write_files {
            let metadata = fs::symlink_metadata(file)?;
            if self.effective_host_path_access(file)? == Some(SandboxMountAccess::ReadWrite)
                && metadata.nlink() > 1
            {
                writable_multilink_inodes
                    .entry((metadata.dev(), metadata.ino()))
                    .or_insert(file.clone());
            }
        }
        if writable_multilink_inodes.is_empty() {
            return Ok(());
        }

        let reject_protected_alias =
            |path: &Path, metadata: &fs::Metadata| -> std::io::Result<()> {
                if self.effective_host_path_access(path)? != Some(SandboxMountAccess::ReadOnly) {
                    return Ok(());
                }
                if writable_multilink_inodes.contains_key(&(metadata.dev(), metadata.ino())) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "protected read-only sandbox file has a writable hard-link alias: {}",
                            path.display()
                        ),
                    ));
                }
                Ok(())
            };
        for root in protected_roots {
            scan_sandbox_regular_files(&root, false, &mut remaining, |path, metadata| {
                reject_protected_alias(path, metadata)
            })?;
        }
        for file in &self.visible_read_only_files {
            let metadata = fs::symlink_metadata(file)?;
            reject_protected_alias(file, &metadata)?;
        }
        Ok(())
    }

    fn verify_mount_alias_conflicts(&self) -> std::io::Result<()> {
        let mountinfo = read_sandbox_mountinfo()?;
        verify_sandbox_mount_alias_conflicts(self, &mountinfo)
    }
}

#[cfg(target_os = "linux")]
fn minimize_sandbox_roots(roots: &mut Vec<PathBuf>) {
    roots.sort();
    roots.dedup();
    let mut minimal: Vec<PathBuf> = Vec::new();
    for root in roots.drain(..) {
        if !minimal.iter().any(|ancestor| root.starts_with(ancestor)) {
            minimal.push(root);
        }
    }
    *roots = minimal;
}

/// `lstat` one entry of a sandbox tree scan.
///
/// Returns `Ok(None)` for a child entry that disappeared between `read_dir` and `lstat`,
/// such as the temporary file of an atomic rename performed by a concurrent MARS
/// process (`.registry.json.<nonce>.tmp`). An entry that no longer exists cannot be
/// mounted into or inherited by the sandbox, so refusing the launch for it would only
/// turn unrelated concurrent activity into a spurious containment failure. The scan
/// root itself must exist; every other error stays fail-closed.
#[cfg(target_os = "linux")]
fn inspect_sandbox_entry(path: &Path, root: &Path) -> std::io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && path != root => Ok(None),
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            format!(
                "failed to inspect sandbox entry {}: {error}",
                path.display()
            ),
        )),
    }
}

/// `read_dir` one directory of a sandbox tree scan, with the same vanished-entry rule as
/// [`inspect_sandbox_entry`]: a child directory removed after it was listed yields
/// `Ok(None)`; the scan root and every other error stay fail-closed.
#[cfg(target_os = "linux")]
fn enumerate_sandbox_directory(path: &Path, root: &Path) -> std::io::Result<Option<fs::ReadDir>> {
    match fs::read_dir(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && path != root => Ok(None),
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            format!(
                "failed to enumerate sandbox directory {}: {error}",
                path.display()
            ),
        )),
    }
}

#[cfg(target_os = "linux")]
fn scan_sandbox_regular_files(
    root: &Path,
    reject_special_entries: bool,
    remaining: &mut usize,
    mut visit: impl FnMut(&Path, &fs::Metadata) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let root_device = fs::symlink_metadata(root)?.dev();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        if *remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "sandbox protected-file scan exceeded the fail-closed {MAX_SANDBOX_ENTRY_SCAN} entry limit"
                ),
            ));
        }
        *remaining -= 1;
        let Some(metadata) = inspect_sandbox_entry(&path, root)? else {
            continue;
        };
        if metadata.dev() != root_device {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox tree crosses a filesystem or mount boundary: {}",
                    path.display()
                ),
            ));
        }
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let Some(entries) = enumerate_sandbox_directory(&path, root)? else {
                continue;
            };
            for entry in entries {
                pending.push(entry?.path());
            }
        } else if file_type.is_file() {
            visit(&path, &metadata)?;
        } else if reject_special_entries {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox contains a socket, FIFO, or device node: {}",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn scan_sandbox_tree(
    root: &Path,
    writable: bool,
    remaining: &mut usize,
    writable_links: &mut BTreeMap<(u64, u64), (u64, u64, PathBuf)>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let root_device = fs::symlink_metadata(root)?.dev();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        if *remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "sandbox tree scan exceeded the fail-closed {MAX_SANDBOX_ENTRY_SCAN} entry limit"
                ),
            ));
        }
        *remaining -= 1;
        let Some(metadata) = inspect_sandbox_entry(&path, root)? else {
            continue;
        };
        let file_type = metadata.file_type();
        if metadata.dev() != root_device {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox tree crosses a filesystem or mount boundary: {}",
                    path.display()
                ),
            ));
        }
        if file_type.is_symlink() {
            let target = match fs::metadata(&path) {
                Ok(target) => target,
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::NotFound {
                        let link = fs::read_link(&path)?;
                        // A missing sibling named by one normal component is inert.
                        if matches!(
                            link.components().next(),
                            Some(std::path::Component::Normal(name)) if link.as_os_str() == name
                        ) {
                            continue;
                        }
                    }
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!(
                            "sandbox symlink must resolve to a regular file or directory {}: {error}",
                            path.display()
                        ),
                    ));
                }
            };
            if !target.is_file() && !target.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sandbox symlink resolves to a special file: {}",
                        path.display()
                    ),
                ));
            }
            if target.dev() != root_device {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sandbox symlink crosses a filesystem boundary: {}",
                        path.display()
                    ),
                ));
            }
            continue;
        }
        if file_type.is_dir() {
            let Some(entries) = enumerate_sandbox_directory(&path, root)? else {
                continue;
            };
            for entry in entries {
                pending.push(entry?.path());
            }
            continue;
        }
        if !file_type.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox contains a socket, FIFO, or device node: {}",
                    path.display()
                ),
            ));
        }
        if writable && metadata.nlink() > 1 {
            let entry = writable_links
                .entry((metadata.dev(), metadata.ino()))
                .or_insert_with(|| (metadata.nlink(), 0, path.clone()));
            entry.0 = entry.0.max(metadata.nlink());
            entry.1 = entry.1.saturating_add(1);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_sandbox_mountinfo() -> std::io::Result<Vec<SandboxMountInfo>> {
    let file = File::open("/proc/self/mountinfo")?;
    let mut bytes = Vec::new();
    file.take((MAX_SANDBOX_MOUNTINFO_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SANDBOX_MOUNTINFO_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("mountinfo exceeds the fail-closed {MAX_SANDBOX_MOUNTINFO_BYTES} byte limit"),
        ));
    }
    parse_sandbox_mountinfo(&bytes)
}

#[cfg(target_os = "linux")]
fn parse_sandbox_mountinfo(bytes: &[u8]) -> std::io::Result<Vec<SandboxMountInfo>> {
    let mut entries = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_SANDBOX_MOUNTINFO_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "mountinfo line exceeds the fail-closed {MAX_SANDBOX_MOUNTINFO_LINE_BYTES} byte limit"
                ),
            ));
        }
        if entries.len() >= MAX_SANDBOX_MOUNTINFO_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "mountinfo exceeds the fail-closed {MAX_SANDBOX_MOUNTINFO_ENTRIES} entry limit"
                ),
            ));
        }
        let fields = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .collect::<Vec<_>>();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "mountinfo entry omitted the filesystem separator",
                )
            })?;
        if separator < 6 || separator + 3 >= fields.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mountinfo entry has an invalid field count",
            ));
        }
        let mount_id = parse_mountinfo_u64(fields[0], "mount id")?;
        let _parent_mount_id = parse_mountinfo_u64(fields[1], "parent mount id")?;
        let device = std::str::from_utf8(fields[2]).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mountinfo device identity is not ASCII",
            )
        })?;
        let (device_major, device_minor) = device.split_once(':').ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mountinfo device identity omitted ':'",
            )
        })?;
        let device_major = device_major.parse::<u64>().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid mountinfo device major: {error}"),
            )
        })?;
        let device_minor = device_minor.parse::<u64>().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid mountinfo device minor: {error}"),
            )
        })?;
        let root = decode_mountinfo_path(fields[3], "mount root")?;
        let mount_point = decode_mountinfo_path(fields[4], "mount point")?;
        entries.push(SandboxMountInfo {
            mount_id,
            device_major,
            device_minor,
            root,
            mount_point,
        });
    }
    let mut mount_ids = BTreeSet::new();
    if entries
        .iter()
        .any(|entry| !mount_ids.insert(entry.mount_id))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mountinfo contains duplicate mount ids",
        ));
    }
    if entries.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mountinfo contained no entries",
        ));
    }
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn parse_mountinfo_u64(field: &[u8], label: &str) -> std::io::Result<u64> {
    let text = std::str::from_utf8(field).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("mountinfo {label} is not ASCII"),
        )
    })?;
    text.parse::<u64>().map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid mountinfo {label}: {error}"),
        )
    })
}

#[cfg(target_os = "linux")]
fn decode_mountinfo_path(field: &[u8], label: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let mut decoded = Vec::with_capacity(field.len());
    let mut index = 0;
    while index < field.len() {
        if field[index] != b'\\' {
            decoded.push(field[index]);
            index += 1;
            continue;
        }
        if index + 3 >= field.len()
            || !field[index + 1..=index + 3]
                .iter()
                .all(|byte| matches!(*byte, b'0'..=b'7'))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("mountinfo {label} contains an invalid escape"),
            ));
        }
        let value = (field[index + 1] - b'0') * 64
            + (field[index + 2] - b'0') * 8
            + (field[index + 3] - b'0');
        if !matches!(value, b' ' | b'\t' | b'\n' | b'\\') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("mountinfo {label} contains an unsupported escape"),
            ));
        }
        decoded.push(value);
        index += 4;
    }
    let path = PathBuf::from(OsString::from_vec(decoded));
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("mountinfo {label} is not a normalized absolute path"),
        ));
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn sandbox_mount_backing_region(
    path: &Path,
    mountinfo: &[SandboxMountInfo],
) -> std::io::Result<(u64, u64, PathBuf)> {
    let max_specificity = mountinfo
        .iter()
        .filter(|entry| path.starts_with(&entry.mount_point))
        .map(|entry| entry.mount_point.components().count())
        .max()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "mountinfo did not contain an authoritative mount for sandbox path {}",
                    path.display()
                ),
            )
        })?;
    let mut identities = mountinfo
        .iter()
        .filter(|entry| {
            entry.mount_point.components().count() == max_specificity
                && path.starts_with(&entry.mount_point)
        })
        .map(|entry| {
            let relative = path.strip_prefix(&entry.mount_point).map_err(|error| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("failed to derive mount-relative sandbox path: {error}"),
                )
            })?;
            Ok((
                entry.device_major,
                entry.device_minor,
                entry.root.join(relative),
                entry.mount_id,
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    identities.sort();
    identities.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1 && left.2 == right.2);
    if identities.len() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "mountinfo contains ambiguous authoritative mounts for sandbox path {}",
                path.display()
            ),
        ));
    }
    let (major, minor, backing, _) = identities.remove(0);
    Ok((major, minor, backing))
}

#[cfg(target_os = "linux")]
fn verify_sandbox_mount_alias_conflicts(
    sandbox: &ResolvedSystemdSandbox,
    mountinfo: &[SandboxMountInfo],
) -> std::io::Result<()> {
    let mut boundary_paths = BTreeSet::from([sandbox.workspace_root.clone()]);
    // Projected scaffolding exposes only private placeholders. Its host-side
    // mount topology is irrelevant; actual capabilities below it still count.
    boundary_paths.extend(sandbox.host_read_only_roots().cloned());
    boundary_paths.extend(sandbox.visible_read_only_files.iter().cloned());
    boundary_paths.extend(
        sandbox
            .visible_read_write_roots
            .iter()
            .chain(&sandbox.visible_read_write_files)
            .chain(&sandbox.writable_artifact_roots)
            .cloned(),
    );
    boundary_paths.extend(sandbox.exact_writable_file_parents());
    for projection in &sandbox.writable_private_git_projections {
        boundary_paths.insert(projection.source().to_path_buf());
        boundary_paths.extend(projection.fixed_bindings().map(|(source, _)| source));
    }
    for entry in mountinfo {
        if sandbox
            .effective_host_path_access(&entry.mount_point)?
            .is_some()
        {
            boundary_paths.insert(entry.mount_point.clone());
        }
    }
    if boundary_paths.len() > MAX_SANDBOX_MOUNT_CHECKS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "sandbox mount-region vector exceeds its safety bound",
        ));
    }
    let boundaries = boundary_paths
        .into_iter()
        .map(|path| {
            let access = sandbox
                .effective_host_path_access(&path)?
                .ok_or_else(|| std::io::Error::other("sandbox mount access disappeared"))?;
            Ok((path, access))
        })
        .collect::<std::io::Result<Vec<_>>>()?;

    let mut regions = boundaries
        .into_iter()
        .map(|(visible_path, access)| {
            let (device_major, device_minor, backing_path) =
                sandbox_mount_backing_region(&visible_path, mountinfo)?;
            // Physical sources participate in alias checks, but hierarchy is
            // evaluated at the actual child destination (including fixed files).
            let visible_path = sandbox
                .writable_private_git_projections
                .iter()
                .find_map(|projection| {
                    visible_path
                        .strip_prefix(projection.source())
                        .ok()
                        .map(|relative| projection.target().join(relative))
                })
                .unwrap_or(visible_path);
            Ok(SandboxMountRegion {
                visible_path,
                device_major,
                device_minor,
                backing_path,
                access,
            })
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    regions.sort_by(|left, right| {
        left.visible_path
            .cmp(&right.visible_path)
            .then(left.access.cmp(&right.access))
            .then(left.device_major.cmp(&right.device_major))
            .then(left.device_minor.cmp(&right.device_minor))
            .then(left.backing_path.cmp(&right.backing_path))
    });
    regions.dedup();

    for (index, left) in regions.iter().enumerate() {
        for right in regions.iter().skip(index + 1) {
            if left.access == right.access {
                continue;
            }
            if sandbox_mount_regions_conflict(left, right) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sandbox read-only and writable paths have a mount identity conflict: {} and {}",
                        left.visible_path.display(),
                        right.visible_path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sandbox_mount_regions_conflict(left: &SandboxMountRegion, right: &SandboxMountRegion) -> bool {
    if left.visible_path == right.visible_path {
        return true;
    }
    if let Ok(relative) = left.visible_path.strip_prefix(&right.visible_path) {
        return left.device_major != right.device_major
            || left.device_minor != right.device_minor
            || left.backing_path != right.backing_path.join(relative);
    }
    if let Ok(relative) = right.visible_path.strip_prefix(&left.visible_path) {
        return left.device_major != right.device_major
            || left.device_minor != right.device_minor
            || right.backing_path != left.backing_path.join(relative);
    }
    left.device_major == right.device_major
        && left.device_minor == right.device_minor
        && (left.backing_path.starts_with(&right.backing_path)
            || right.backing_path.starts_with(&left.backing_path))
}

#[cfg(target_os = "linux")]
fn normalized_absolute_program_invocation(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if normalized != Path::new("/") {
                    normalized.pop();
                }
            }
            std::path::Component::Normal(component) => normalized.push(component),
            std::path::Component::Prefix(_) => {}
        }
    }
    normalized
}

#[cfg(target_os = "linux")]
fn resolved_direct_program_paths(
    spec: &ProcessSpec,
    current_dir: &Path,
) -> std::io::Result<Vec<PathBuf>> {
    let ProcessCommand::Direct { program, .. } = &spec.command else {
        return Ok(Vec::new());
    };
    let candidate = if program.is_absolute() {
        program.clone()
    } else if program.components().count() > 1 {
        current_dir.join(program)
    } else {
        // The guardian's eventual exec applies the target environment's PATH semantics. Avoid a
        // partial local reimplementation here; status 226 remains typed defense in depth for a
        // bare name whose selected executable cannot be established before launch.
        return Ok(Vec::new());
    };
    let invocation = normalized_absolute_program_invocation(&candidate);
    let mut paths = vec![invocation];
    match fs::canonicalize(&candidate) {
        Ok(canonical) if !paths.contains(&canonical) => paths.push(canonical),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to resolve sandbox program path {}: {error}",
                    candidate.display()
                ),
            ));
        }
    }
    Ok(paths)
}

#[cfg(target_os = "linux")]
fn resolve_systemd_sandbox(spec: &ProcessSpec) -> std::io::Result<Option<ResolvedSystemdSandbox>> {
    let Some(config) = spec.side_effects.workspace_config() else {
        return Ok(None);
    };
    let workspace_root = canonical_sandbox_directory(&config.workspace_root, "workspace root")?;
    if workspace_root == Path::new("/") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "strict workspace confinement refuses '/' as the workspace root",
        ));
    }
    let current_dir = canonical_sandbox_directory(&spec.current_dir, "working directory")?;
    if !current_dir.starts_with(&workspace_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "working directory {} resolves outside strict workspace root {}",
                current_dir.display(),
                workspace_root.display()
            ),
        ));
    }

    let mut visible_read_only_roots = config
        .visible_read_only_roots
        .iter()
        .map(|root| canonical_sandbox_directory(root, "visible read-only root"))
        .collect::<std::io::Result<Vec<_>>>()?;
    visible_read_only_roots.sort();
    visible_read_only_roots.dedup();
    if visible_read_only_roots
        .iter()
        .any(|root| root == Path::new("/"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "strict workspace confinement refuses '/' as a visible read-only root",
        ));
    }
    let mut visible_read_only_files = config
        .visible_read_only_files
        .iter()
        .map(|file| canonical_sandbox_file(file, "visible read-only file"))
        .collect::<std::io::Result<Vec<_>>>()?;
    visible_read_only_files.sort();
    visible_read_only_files.dedup();
    let mut external_managed_read_only_file_capabilities = Vec::new();
    let mut managed_capability_paths = BTreeSet::new();
    for capability in &config.external_managed_read_only_file_capabilities {
        let canonical_path = canonical_sandbox_file(
            &capability.path,
            "managed-provider read-only file capability",
        )?;
        if !visible_read_only_files.contains(&canonical_path)
            || !managed_capability_paths.insert(canonical_path.clone())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "managed-provider read-only file capability is duplicate or lacks an exact read-only file",
            ));
        }
        let resolved_capability = capability.with_resolved_path(canonical_path);
        resolved_capability.verify_path()?;
        external_managed_read_only_file_capabilities.push(resolved_capability);
    }
    let gemini_online_read_only_file_bindings =
        config.gemini_online_read_only_file_bindings.clone();
    if (spec.side_effects.kind() == SideEffectConfinementProfileKind::GeminiOnlineBridge)
        != (gemini_online_read_only_file_bindings.len() == 1)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Gemini online confinement requires its exact resolver projection",
        ));
    }
    for binding in &gemini_online_read_only_file_bindings {
        validate_systemd_path_syntax(&binding.source, "Gemini online resolver source")?;
        validate_systemd_path_syntax(&binding.target, "Gemini online resolver target")?;
        binding.verify_source()?;
    }
    let mut writable_artifact_roots = config
        .writable_artifact_roots
        .iter()
        .map(|root| canonical_sandbox_directory(root, "writable artifact root"))
        .collect::<std::io::Result<Vec<_>>>()?;
    writable_artifact_roots.sort();
    writable_artifact_roots.dedup();
    if writable_artifact_roots
        .iter()
        .any(|root| root == Path::new("/"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "strict workspace confinement refuses '/' as a writable artifact root",
        ));
    }
    let mut visible_read_write_roots = config
        .visible_read_write_roots
        .iter()
        .map(|root| canonical_sandbox_directory(root, "visible read-write root"))
        .collect::<std::io::Result<Vec<_>>>()?;
    visible_read_write_roots.sort();
    visible_read_write_roots.dedup();
    if visible_read_write_roots
        .iter()
        .any(|root| root == Path::new("/"))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "strict workspace confinement refuses '/' as a visible read-write root",
        ));
    }
    let mut visible_read_write_files = config
        .visible_read_write_files
        .iter()
        .map(|file| canonical_sandbox_file(file, "visible read-write file"))
        .collect::<std::io::Result<Vec<_>>>()?;
    visible_read_write_files.sort();
    visible_read_write_files.dedup();
    let mut external_codex_writable_file_capabilities = Vec::new();
    let mut capability_paths = BTreeSet::new();
    for capability in &config.external_codex_writable_file_capabilities {
        let canonical_path =
            canonical_sandbox_file(&capability.path, "ExternalCodex writable file capability")?;
        if !visible_read_write_files.contains(&canonical_path)
            || !capability_paths.insert(canonical_path.clone())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ExternalCodex writable file capability is duplicate or lacks an exact writable file",
            ));
        }
        let resolved_capability = capability.with_resolved_path(canonical_path);
        resolved_capability.verify_path()?;
        external_codex_writable_file_capabilities.push(resolved_capability);
    }
    let exact_writable_file_parents =
        external_codex_writable_file_parents(&external_codex_writable_file_capabilities);

    let allow_hidden_regular_files = matches!(
        spec.side_effects.kind(),
        SideEffectConfinementProfileKind::GeminiOfflineBridge
            | SideEffectConfinementProfileKind::GeminiOnlineBridge
    );
    let hidden_roots = config
        .hidden_roots
        .iter()
        .map(|root| resolve_hidden_root(root, "hidden root", allow_hidden_regular_files))
        .collect::<std::io::Result<Vec<_>>>()?;
    // A projected source reappears at a different child path. Preserve the
    // original masks for collision checks: minimizing an ancestor mask must
    // not silently discard a protected descendant inside that source.
    let requested_hidden_roots = hidden_roots
        .iter()
        .map(|(root, _)| root.clone())
        .collect::<Vec<_>>();
    let mut unique_hidden_roots = BTreeMap::<PathBuf, bool>::new();
    for (root, optional) in hidden_roots {
        unique_hidden_roots
            .entry(root)
            .and_modify(|existing| *existing &= optional)
            .or_insert(optional);
    }
    let mut minimal_hidden_roots: Vec<(PathBuf, bool)> = Vec::new();
    for (root, optional) in unique_hidden_roots {
        if minimal_hidden_roots
            .iter()
            .any(|(ancestor, _)| root.starts_with(ancestor))
        {
            continue;
        }
        minimal_hidden_roots.push((root, optional));
    }
    let mut optional_hidden_roots = minimal_hidden_roots
        .iter()
        .filter(|(_, optional)| *optional)
        .map(|(root, _)| root.clone())
        .collect::<BTreeSet<_>>();
    let hidden_roots = minimal_hidden_roots
        .into_iter()
        .map(|(root, _)| root)
        .collect::<Vec<_>>();
    if hidden_roots.iter().any(|root| root == Path::new("/")) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "strict workspace confinement refuses '/' as a hidden root",
        ));
    }
    if hidden_roots
        .iter()
        .any(|root| workspace_root.starts_with(root) || current_dir.starts_with(root))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a durable hidden root would hide the workspace or current directory",
        ));
    }
    let git_metadata_projections = git_metadata_projection::prepare(
        &workspace_root,
        &hidden_roots,
        &mut visible_read_only_roots,
        &mut visible_read_only_files,
        &mut visible_read_write_roots,
        &mut visible_read_write_files,
        writable_artifact_roots.iter().cloned().chain(
            (config.workspace_access == WorkspaceAccess::ReadWrite).then(|| workspace_root.clone()),
        ),
    )?;
    let writable_private_git_projections = config.writable_private_git_projections.clone();
    let mut ordinary_projection_boundaries = std::iter::once(workspace_root.clone())
        .chain(visible_read_only_roots.iter().cloned())
        .chain(visible_read_only_files.iter().cloned())
        .chain(visible_read_write_roots.iter().cloned())
        .chain(visible_read_write_files.iter().cloned())
        .chain(writable_artifact_roots.iter().cloned())
        .collect::<Vec<_>>();
    ordinary_projection_boundaries.extend(
        config
            .public_system_aliases
            .iter()
            .flat_map(|alias| [alias.source.clone(), alias.target.clone()]),
    );
    ordinary_projection_boundaries.extend(
        gemini_online_read_only_file_bindings
            .iter()
            .flat_map(|binding| [binding.source.clone(), binding.target.clone()]),
    );
    writable_git_projection::validate_boundaries(
        &writable_private_git_projections,
        &requested_hidden_roots,
        &ordinary_projection_boundaries,
    )?;
    // The private carrier omits these children even if they exist on the host.
    // Their absence is durable because the carrier itself is identity-checked
    // and mounted read-only; an optional host bind would not provide that proof.
    optional_hidden_roots.extend(
        hidden_roots
            .iter()
            .filter(|path| {
                git_metadata_projections
                    .iter()
                    .any(|projection| path.starts_with(&projection.target))
            })
            .cloned(),
    );
    for capability in &external_managed_read_only_file_capabilities {
        if capability.is_private_home_projection()
            && !hidden_roots
                .iter()
                .any(|hidden| capability.path.starts_with(hidden))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "managed-provider private home projection requires its ambient source directory to be inaccessible",
            ));
        }
    }
    let is_synthetic_projection_target = |path: &Path| {
        git_metadata_projections
            .iter()
            .any(|projection| projection.synthetic_only && projection.target == path)
    };
    if config.isolated_host_view {
        let nix_store = canonical_sandbox_directory(Path::new("/nix/store"), "Nix store root")?;
        if !visible_read_only_roots.contains(&nix_store)
            || is_synthetic_projection_target(&nix_store)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "isolated host view requires an explicit read-only /nix/store binding",
            ));
        }
        for hidden in &hidden_roots {
            for visible in std::iter::once(&workspace_root)
                .chain(std::iter::once(&current_dir))
                .chain(visible_read_only_roots.iter())
                .chain(visible_read_only_files.iter())
                .chain(visible_read_write_roots.iter())
                .chain(visible_read_write_files.iter())
                .chain(writable_artifact_roots.iter())
            {
                let gemini_candidate_descendant_mask = matches!(
                    spec.side_effects.kind(),
                    SideEffectConfinementProfileKind::GeminiOfflineBridge
                        | SideEffectConfinementProfileKind::GeminiOnlineBridge
                ) && hidden != visible
                    && hidden.starts_with(&workspace_root)
                    && hidden.starts_with(visible)
                    && (visible == &workspace_root || visible == &current_dir);
                let synthetic_carrier_mask = is_synthetic_projection_target(visible)
                    && hidden != visible
                    && hidden.starts_with(visible);
                if visible.starts_with(hidden)
                    || (hidden.starts_with(visible)
                        && !gemini_candidate_descendant_mask
                        && !synthetic_carrier_mask)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "isolated host view refuses overlapping visible and inaccessible roots",
                    ));
                }
            }
        }
    }
    for binding in &gemini_online_read_only_file_bindings {
        if hidden_roots.iter().any(|hidden| {
            binding.source.starts_with(hidden)
                || hidden.starts_with(&binding.source)
                || binding.target.starts_with(hidden)
                || hidden.starts_with(&binding.target)
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Gemini online resolver projection overlaps an inaccessible root",
            ));
        }
    }
    let public_system_aliases = config.public_system_aliases.clone();
    for alias in &public_system_aliases {
        alias.verify()?;
        if spec.side_effects.kind() != SideEffectConfinementProfileKind::StrictOfflineWorkspace
            || !config.isolated_host_view
            || !visible_read_only_roots.contains(&alias.source)
            || is_synthetic_projection_target(&alias.source)
            || hidden_roots
                .iter()
                .any(|p| alias.target.starts_with(p) || p.starts_with(&alias.target))
            || std::iter::once(&workspace_root)
                .chain(visible_read_write_roots.iter())
                .chain(visible_read_write_files.iter())
                .chain(writable_artifact_roots.iter())
                .any(|p| {
                    alias.target.starts_with(p)
                        || p.starts_with(&alias.target)
                        || alias.source.starts_with(p)
                        || p.starts_with(&alias.source)
                })
        {
            return Err(std::io::Error::other(
                "public system alias conflicts with sandbox boundaries",
            ));
        }
    }
    let mut identity_paths = vec![workspace_root.clone(), current_dir.clone()];
    identity_paths.extend(visible_read_only_roots.iter().cloned());
    identity_paths.extend(visible_read_only_files.iter().cloned());
    identity_paths.extend(visible_read_write_roots.iter().cloned());
    identity_paths.extend(visible_read_write_files.iter().cloned());
    identity_paths.extend(exact_writable_file_parents.iter().cloned());
    identity_paths.extend(writable_artifact_roots.iter().cloned());
    identity_paths.extend(
        hidden_roots
            .iter()
            .filter(|root| !optional_hidden_roots.contains(*root))
            .cloned(),
    );
    identity_paths.sort();
    identity_paths.dedup();
    let path_identities = identity_paths
        .iter()
        .map(|path| capture_sandbox_path_identity(path))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut mount_checks = build_sandbox_mount_checks(SandboxMountPaths {
        workspace_root: &workspace_root,
        workspace_access: config.workspace_access,
        visible_read_only_roots: &visible_read_only_roots,
        visible_read_only_files: &visible_read_only_files,
        visible_read_write_roots: &visible_read_write_roots,
        visible_read_write_files: &visible_read_write_files,
        exact_writable_file_parents: &exact_writable_file_parents,
        writable_artifact_roots: &writable_artifact_roots,
        hidden_roots: &hidden_roots,
        optional_hidden_roots: &optional_hidden_roots,
        isolated_host_view: config.isolated_host_view,
    })?;
    for projection in &git_metadata_projections {
        let identity = capture_sandbox_path_identity(&projection.source())?;
        let check = mount_checks
            .iter_mut()
            .find(|check| {
                check.path == projection.target && check.access == SandboxMountAccess::ReadOnly
            })
            .ok_or_else(|| io::Error::other("Git metadata projection has no mount check"))?;
        (check.device, check.inode) = (identity.device, identity.inode);
    }
    for projection in &writable_private_git_projections {
        mount_checks.extend(projection.mount_checks()?);
    }
    for alias in &public_system_aliases {
        let identity = capture_sandbox_path_identity(&alias.source)?;
        mount_checks.push(SandboxMountCheck {
            path: alias.target.clone(),
            device: identity.device,
            inode: identity.inode,
            access: SandboxMountAccess::ReadOnly,
            optional: false,
        });
    }
    for binding in &gemini_online_read_only_file_bindings {
        mount_checks.push(SandboxMountCheck {
            path: binding.target.clone(),
            device: binding.identity.device,
            inode: binding.identity.inode,
            access: SandboxMountAccess::ReadOnly,
            optional: false,
        });
    }
    if mount_checks.len() > MAX_SANDBOX_MOUNT_CHECKS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox mount-check vector exceeds its safety bound",
        ));
    }

    let launch_patches = spec
        .read_only_input_snapshots
        .iter()
        .filter(|input| input.is_launch_patch())
        .count();
    if launch_patches > 1 || spec.read_only_input_snapshots.len() - launch_patches > 8 {
        return Err(std::io::Error::other(
            "source input snapshot bound exceeded",
        ));
    }
    let read_only_input_snapshots = spec
        .read_only_input_snapshots
        .iter()
        .map(ReadOnlyInputSnapshot::materialize)
        .collect::<io::Result<Vec<_>>>()?;
    let mut snapshot_paths = BTreeSet::new();
    for snapshot in &read_only_input_snapshots {
        if config.workspace_access != WorkspaceAccess::ReadOnly
            || !visible_read_only_files.contains(&snapshot.path)
            || (!snapshot.launch_patch && !snapshot.path.starts_with(&workspace_root))
            || visible_read_write_files.contains(&snapshot.path)
            || visible_read_write_roots
                .iter()
                .any(|root| snapshot.path.starts_with(root))
            || !snapshot_paths.insert(&snapshot.path)
        {
            return Err(std::io::Error::other(
                "source snapshot lacks an exact read-only workspace capability",
            ));
        }
        snapshot.verify()?;
        let check = mount_checks
            .iter_mut()
            .find(|check| {
                check.path == snapshot.path && check.access == SandboxMountAccess::ReadOnly
            })
            .ok_or_else(|| std::io::Error::other("source snapshot has no verified mount check"))?;
        (check.device, check.inode) = snapshot.identity()?;
    }
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections,
        writable_private_git_projections,
        public_system_aliases,
        read_only_input_snapshots,
        kind: spec.side_effects.kind(),
        workspace_root,
        current_dir,
        workspace_access: config.workspace_access,
        visible_read_only_roots,
        visible_read_only_files,
        visible_read_write_roots,
        visible_read_write_files,
        external_codex_writable_file_capabilities,
        external_managed_read_only_file_capabilities,
        gemini_online_read_only_file_bindings,
        writable_artifact_roots,
        hidden_roots,
        isolated_host_view: config.isolated_host_view,
        resource_limits: config.resource_limits,
        path_identities,
        mount_checks,
    };
    for program in resolved_direct_program_paths(spec, &sandbox.current_dir)? {
        sandbox.validate_program_visibility(&program)?;
    }
    sandbox.verify_no_special_entries()?;
    Ok(Some(sandbox))
}

#[cfg(target_os = "linux")]
fn external_codex_writable_file_parents(
    capabilities: &[ExternalCodexWritableFileCapability],
) -> BTreeSet<PathBuf> {
    capabilities
        .iter()
        .filter_map(|capability| capability.path.parent().map(Path::to_path_buf))
        .collect()
}

#[cfg(target_os = "linux")]
fn canonical_sandbox_directory(path: &Path, label: &str) -> std::io::Result<PathBuf> {
    validate_systemd_path_syntax(path, label)?;
    reject_symlink_ancestors(path, label)?;
    let canonical = fs::canonicalize(path).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("failed to canonicalize {label} {}: {error}", path.display()),
        )
    })?;
    if !canonical.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} {} is not a directory", canonical.display()),
        ));
    }
    validate_systemd_path_syntax(&canonical, label)?;
    Ok(canonical)
}

#[cfg(target_os = "linux")]
fn resolve_hidden_root(
    path: &Path,
    label: &str,
    allow_regular_file: bool,
) -> std::io::Result<(PathBuf, bool)> {
    match canonical_hidden_root(path, label, allow_regular_file) {
        Ok(canonical) => {
            let optional = hidden_root_mask_is_optional(&canonical, true);
            Ok((canonical, optional))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let normalized = normalized_hidden_root_path(path, label)?;
            reject_symlink_ancestors_until_missing(&normalized, label)?;
            match fs::symlink_metadata(&normalized) {
                Ok(_) => {
                    canonical_hidden_root(&normalized, label, allow_regular_file).map(|canonical| {
                        let optional = hidden_root_mask_is_optional(&canonical, true);
                        (canonical, optional)
                    })
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let optional = hidden_root_mask_is_optional(&normalized, false);
                    Ok((normalized, optional))
                }
                Err(error) => Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to inspect {label} {}: {error}",
                        normalized.display()
                    ),
                )),
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn hidden_root_mask_is_optional(root: &Path, host_path_exists: bool) -> bool {
    // systemd mounts ProtectHome=tmpfs and PrivateTmp=yes before applying
    // InaccessiblePaths=. A required child path would fail namespace setup when
    // its host path has already disappeared behind one of those private mounts.
    // If a visible ancestor binding makes it present again, systemd must still
    // mask it and the guardian verifies that mask before releasing the child.
    !host_path_exists
        || [
            Path::new("/home"),
            Path::new("/root"),
            Path::new("/run/user"),
            Path::new("/tmp"),
            Path::new("/var/tmp"),
        ]
        .into_iter()
        .any(|protected_home| root.starts_with(protected_home))
}

#[cfg(target_os = "linux")]
fn canonical_hidden_root(
    path: &Path,
    label: &str,
    allow_regular_file: bool,
) -> std::io::Result<PathBuf> {
    if allow_regular_file {
        return match canonical_sandbox_directory(path, label) {
            Ok(canonical) => Ok(canonical),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                canonical_sandbox_file(path, label)
            }
            Err(error) => Err(error),
        };
    }
    validate_systemd_hidden_root_syntax(path, label)?;
    reject_symlink_ancestors(path, label)?;
    let canonical = fs::canonicalize(path).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("failed to canonicalize {label} {}: {error}", path.display()),
        )
    })?;
    if !canonical.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} {} is not a directory", canonical.display()),
        ));
    }
    validate_systemd_hidden_root_syntax(&canonical, label)?;
    Ok(canonical)
}

#[cfg(target_os = "linux")]
fn normalized_hidden_root_path(path: &Path, label: &str) -> std::io::Result<PathBuf> {
    validate_systemd_hidden_root_syntax(path, label)?;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                normalized.push(component.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{label} may not contain '..': {}", path.display()),
                ));
            }
            std::path::Component::Normal(component) => normalized.push(component),
        }
    }
    validate_systemd_hidden_root_syntax(&normalized, label)?;
    Ok(normalized)
}

#[cfg(target_os = "linux")]
fn reject_symlink_ancestors_until_missing(path: &Path, label: &str) -> std::io::Result<()> {
    let mut current = PathBuf::new();
    let mut ancestor_missing = false;
    for component in path.components() {
        current.push(component.as_os_str());
        if ancestor_missing || !matches!(component, std::path::Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "{label} may not traverse a symlink ancestor: {}",
                        current.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor_missing = true;
            }
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!(
                        "failed to inspect {label} ancestor {}: {error}",
                        current.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn canonical_sandbox_file(path: &Path, label: &str) -> std::io::Result<PathBuf> {
    validate_systemd_path_syntax(path, label)?;
    reject_symlink_ancestors(path, label)?;
    let canonical = fs::canonicalize(path).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("failed to canonicalize {label} {}: {error}", path.display()),
        )
    })?;
    if !canonical.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{label} {} is not a regular file", canonical.display()),
        ));
    }
    validate_systemd_path_syntax(&canonical, label)?;
    Ok(canonical)
}

#[cfg(target_os = "linux")]
fn validate_systemd_path_syntax(path: &Path, label: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    if path.as_os_str().as_bytes().iter().any(|byte| {
        byte.is_ascii_whitespace() || byte.is_ascii_control() || matches!(*byte, b':' | b'\\')
    }) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{label} contains whitespace or systemd path-list syntax that cannot be verified exactly: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_systemd_hidden_root_syntax(path: &Path, label: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    if path
        .as_os_str()
        .as_bytes()
        .iter()
        .any(|byte| byte.is_ascii_control() || matches!(*byte, b':' | b'\\'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{label} contains control or systemd path-list syntax that cannot be verified exactly: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reject_symlink_ancestors(path: &Path, label: &str) -> std::io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(_) => current.push(component.as_os_str()),
            std::path::Component::RootDir => current.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{label} may not contain '..': {}", path.display()),
                ));
            }
            std::path::Component::Normal(component) => {
                current.push(component);
                let metadata = fs::symlink_metadata(&current).map_err(|error| {
                    std::io::Error::new(
                        error.kind(),
                        format!(
                            "failed to inspect {label} ancestor {}: {error}",
                            current.display()
                        ),
                    )
                })?;
                if metadata.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "{label} may not traverse a symlink ancestor: {}",
                            current.display()
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn capture_sandbox_path_identity(path: &Path) -> std::io::Result<SandboxPathIdentity> {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("sandbox path may not be a symlink: {}", path.display()),
        ));
    }
    Ok(SandboxPathIdentity {
        path: path.to_path_buf(),
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(target_os = "linux")]
struct SandboxMountPaths<'a> {
    workspace_root: &'a Path,
    workspace_access: WorkspaceAccess,
    visible_read_only_roots: &'a [PathBuf],
    visible_read_only_files: &'a [PathBuf],
    visible_read_write_roots: &'a [PathBuf],
    visible_read_write_files: &'a [PathBuf],
    exact_writable_file_parents: &'a BTreeSet<PathBuf>,
    writable_artifact_roots: &'a [PathBuf],
    hidden_roots: &'a [PathBuf],
    optional_hidden_roots: &'a BTreeSet<PathBuf>,
    isolated_host_view: bool,
}

#[cfg(target_os = "linux")]
fn build_sandbox_mount_checks(
    paths: SandboxMountPaths<'_>,
) -> std::io::Result<Vec<SandboxMountCheck>> {
    use std::os::unix::fs::MetadataExt;

    let mut requested = BTreeMap::new();
    // ProtectSystem=strict is the foundation that keeps same-filesystem symlink targets outside
    // explicitly writable binds read-only. Verify the unit's actual root mount rather than
    // trusting only the configured property.
    requested.insert(
        PathBuf::from("/"),
        if paths.isolated_host_view {
            SandboxMountAccess::IsolatedRoot
        } else {
            SandboxMountAccess::ReadOnly
        },
    );
    let workspace_mount_access = match paths.workspace_access {
        WorkspaceAccess::ReadOnly => SandboxMountAccess::ReadOnly,
        WorkspaceAccess::ReadWrite => SandboxMountAccess::ReadWrite,
    };
    requested.insert(paths.workspace_root.to_path_buf(), workspace_mount_access);
    for path in paths
        .visible_read_only_roots
        .iter()
        .chain(paths.visible_read_only_files)
    {
        if requested
            .insert(path.clone(), SandboxMountAccess::ReadOnly)
            .is_some_and(|existing| existing != SandboxMountAccess::ReadOnly)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "sandbox path was requested both read-only and read-write: {}",
                    path.display()
                ),
            ));
        }
    }
    for path in paths
        .visible_read_write_roots
        .iter()
        .chain(paths.visible_read_write_files)
        .chain(paths.writable_artifact_roots)
    {
        if requested
            .insert(path.clone(), SandboxMountAccess::ReadWrite)
            .is_some_and(|existing| existing != SandboxMountAccess::ReadWrite)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "sandbox path was requested both read-only and read-write: {}",
                    path.display()
                ),
            ));
        }
    }
    for parent in paths.exact_writable_file_parents {
        // The exact-file parent intentionally overrides a writable ancestor at the same path.
        // The exact file remains the more-specific writable mount.
        requested.insert(parent.clone(), SandboxMountAccess::ReadOnly);
    }
    let mut checks = requested
        .into_iter()
        .map(|(path, access)| {
            let (device, inode) = if access == SandboxMountAccess::IsolatedRoot {
                (0, 0)
            } else {
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("sandbox mount check path is a symlink: {}", path.display()),
                    ));
                }
                (metadata.dev(), metadata.ino())
            };
            Ok(SandboxMountCheck {
                path,
                device,
                inode,
                access,
                optional: false,
            })
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut inaccessible = known_sensitive_socket_paths()
        .into_iter()
        .map(|path| (path, true))
        .collect::<BTreeMap<_, _>>();
    for path in paths.hidden_roots {
        inaccessible.insert(path.clone(), paths.optional_hidden_roots.contains(path));
    }
    for (path, optional) in inaccessible {
        checks.push(SandboxMountCheck {
            path,
            device: 0,
            inode: 0,
            access: SandboxMountAccess::Inaccessible,
            optional,
        });
    }
    Ok(checks)
}

#[cfg(target_os = "linux")]
const CURSOR_PROVIDERLESS_OFFLINE_UDS_DENIED_SOCKET_SYSCALLS: &[&str] = &[
    "accept",
    "accept4",
    "bind",
    "getpeername",
    "getsockname",
    "listen",
    "recvfrom",
    "recvmmsg",
    "recvmsg",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "setsockopt",
    "shutdown",
    "socketcall",
    "socketpair",
];

#[cfg(target_os = "linux")]
fn apply_systemd_sandbox_properties(
    command: &mut Command,
    sandbox: &ResolvedSystemdSandbox,
    runtime_dir: &Path,
) {
    // systemd 255 removes duplicate root mounts by mode priority: ProtectSystem=strict's
    // read-only host bind wins over TemporaryFileSystem=/:ro. The isolated view must
    // instead start with the empty read-only tmpfs, then mount only its declared paths.
    // Both its effective properties and the actual tmpfs root are verified before release.
    command.arg(
        if sandbox.isolated_host_view
            && matches!(
                sandbox.kind,
                SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
                    | SideEffectConfinementProfileKind::StrictOfflineWorkspace
            )
        {
            "--property=ProtectSystem=no"
        } else {
            "--property=ProtectSystem=strict"
        },
    );
    command.args([
        "--property=ProtectHome=tmpfs",
        "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=",
        "--property=RestrictSUIDSGID=yes",
        "--property=LockPersonality=yes",
        "--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes",
        "--property=PrivateUsers=yes",
        "--property=PrivateIPC=yes",
        "--property=ProtectKernelTunables=yes",
        "--property=ProtectKernelModules=yes",
        "--property=ProtectKernelLogs=yes",
        "--property=ProtectClock=yes",
        "--property=ProtectControlGroups=yes",
        "--property=ProtectProc=invisible",
        "--property=ProcSubset=pid",
        "--property=SystemCallArchitectures=native",
        "--property=SystemCallErrorNumber=EPERM",
        "--property=RestrictRealtime=yes",
        "--property=KeyringMode=private",
        "--property=UMask=0077",
        "--property=MemorySwapMax=0",
        "--property=LimitCORE=0",
        "--property=OOMPolicy=kill",
    ]);
    command.arg(
        if matches!(
            sandbox.kind,
            SideEffectConfinementProfileKind::ExternalCodex
                | SideEffectConfinementProfileKind::ExternalGrok
        ) {
            // Codex's native Linux sandbox and Grok's denied-path protection use inner bubblewrap
            // namespaces. The outer unit still verifies all other fixed properties and exact mounts.
            "--property=RestrictNamespaces=no"
        } else {
            "--property=RestrictNamespaces=yes"
        },
    );
    if sandbox.isolated_host_view && !is_gemini_bridge_kind(sandbox.kind) {
        command.arg("--property=TemporaryFileSystem=/:ro");
    }
    if sandbox.kind == SideEffectConfinementProfileKind::StrictOfflineWorkspace {
        command.args([
            "--property=PrivateNetwork=yes",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget socket socketpair socketcall",
        ]);
    } else if sandbox.kind == SideEffectConfinementProfileKind::ExternalClaude {
        command.args([
            "--property=PrivateNetwork=yes",
            // The contained relay helper owns one child-loopback listener and reaches only the
            // parent-owned Unix socket. No host interface exists in this namespace.
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget",
        ]);
    } else if sandbox.kind == SideEffectConfinementProfileKind::GeminiOfflineBridge {
        command.args([
            "--property=PrivateNetwork=yes",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget socketpair socketcall",
        ]);
    } else if sandbox.kind == SideEffectConfinementProfileKind::GeminiOnlineBridge {
        command.args([
            "--property=PrivateNetwork=no",
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget socketpair socketcall",
        ]);
    } else if sandbox.kind == SideEffectConfinementProfileKind::CursorProviderlessOfflineUds {
        command.args([
            "--property=PrivateNetwork=yes",
            "--property=RestrictAddressFamilies=AF_UNIX",
        ]);
        command.arg(format!(
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget {}",
            CURSOR_PROVIDERLESS_OFFLINE_UDS_DENIED_SOCKET_SYSCALLS.join(" ")
        ));
    } else if matches!(
        sandbox.kind,
        SideEffectConfinementProfileKind::ExternalCodex
            | SideEffectConfinementProfileKind::ExternalGrok
    ) {
        command.arg("--property=PrivateNetwork=no");
        command.arg(
            if sandbox.kind == SideEffectConfinementProfileKind::ExternalCodex {
                // Codex initializes local Unix streams before its inner bubblewrap sandbox uses
                // AF_NETLINK to construct the network namespace and configure loopback. Known
                // same-user sockets remain masked by the exact path policy below.
                "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
            } else {
                "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"
            },
        );
        // Both runtimes need bubblewrap to construct the inner mount tree, including Grok's
        // denied-path protection. Keep the rest of their networked deny lists intact.
        command.arg(
            "--property=SystemCallFilter=~@clock @debug @module @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget",
        );
    } else if sandbox.kind == SideEffectConfinementProfileKind::ExternalCursor {
        command.args([
            "--property=PrivateNetwork=no",
            // Managed Cursor uses local Unix streams during initialization and retains the
            // namespace and mount restrictions.
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget",
        ]);
    } else {
        command.args([
            "--property=PrivateNetwork=no",
            "--property=RestrictAddressFamilies=AF_INET AF_INET6",
            "--property=SystemCallFilter=~@clock @debug @module @mount @obsolete @raw-io @reboot @swap bpf fanotify_init fanotify_mark ipc mq_getsetattr mq_notify mq_open mq_timedreceive mq_timedreceive_time64 mq_timedsend mq_timedsend_time64 mq_unlink msgctl msgget msgrcv msgsnd open_by_handle_at process_madvise process_vm_readv process_vm_writev quotactl quotactl_fd semctl semget semop semtimedop semtimedop_time64 shmat shmctl shmdt shmget",
        ]);
    }

    let limits = sandbox.resource_limits;
    command
        .arg(format!("--property=MemoryMax={}", limits.memory_max_bytes))
        .arg(format!("--property=TasksMax={}", limits.tasks_max))
        .arg(format!("--property=CPUQuota={}%", limits.cpu_quota_percent))
        .arg(format!("--property=LimitNOFILE={}", limits.open_files_max))
        .arg(format!(
            "--property=LimitFSIZE={}",
            limits.file_size_max_bytes
        ));

    for root in &sandbox.hidden_roots {
        command.arg(if is_gemini_bridge_kind(sandbox.kind) {
            systemd_rooted_path_property(
                "InaccessiblePaths=",
                root,
                sandbox.hidden_root_is_optional(root),
            )
        } else {
            systemd_path_property(
                "InaccessiblePaths=",
                root,
                sandbox.hidden_root_is_optional(root),
            )
        });
    }
    for path in known_sensitive_socket_paths() {
        command.arg(if is_gemini_bridge_kind(sandbox.kind) {
            systemd_rooted_path_property("InaccessiblePaths=", &path, true)
        } else {
            systemd_path_property("InaccessiblePaths=", &path, true)
        });
    }

    for alias in &sandbox.public_system_aliases {
        command
            .arg(systemd_path_binding_property(
                "BindReadOnlyPaths=",
                &alias.source,
                &alias.target,
            ))
            .arg(systemd_path_property(
                "ReadOnlyPaths=",
                &alias.target,
                false,
            ));
    }
    for root in &sandbox.visible_read_only_roots {
        let source = sandbox.read_only_root_source(root);
        let binding = if source == *root {
            systemd_path_property("BindReadOnlyPaths=", root, false)
        } else {
            systemd_path_binding_property("BindReadOnlyPaths=", &source, root)
        };
        command
            .arg(binding)
            .arg(systemd_path_property("ReadOnlyPaths=", root, false));
    }
    for binding in &sandbox.gemini_online_read_only_file_bindings {
        command
            .arg(systemd_path_binding_property(
                "BindReadOnlyPaths=",
                &binding.source,
                &binding.target,
            ))
            .arg(systemd_path_property(
                "ReadOnlyPaths=",
                &binding.target,
                false,
            ));
    }
    for file in &sandbox.visible_read_only_files {
        if let Some(target) = sandbox.projected_external_managed_file_target(file, runtime_dir) {
            command
                .arg(systemd_path_binding_property(
                    "BindReadOnlyPaths=",
                    file,
                    &target,
                ))
                .arg(systemd_path_property("ReadOnlyPaths=", &target, false));
            continue;
        }
        let source = sandbox.read_only_file_source(file);
        let binding = if source == *file {
            systemd_path_property("BindReadOnlyPaths=", file, false)
        } else {
            systemd_path_binding_property("BindReadOnlyPaths=", &source, file)
        };
        command
            .arg(binding)
            .arg(systemd_path_property("ReadOnlyPaths=", file, false));
    }
    for root in &sandbox.visible_read_write_roots {
        command
            .arg(systemd_path_property("BindPaths=", root, false))
            .arg(systemd_path_property("ReadWritePaths=", root, false));
    }
    for file in &sandbox.visible_read_write_files {
        command
            .arg(systemd_path_property("BindPaths=", file, false))
            .arg(systemd_path_property("ReadWritePaths=", file, false));
    }
    for parent in sandbox.exact_writable_file_parents() {
        command.arg(systemd_path_property("ReadOnlyPaths=", &parent, false));
    }

    match sandbox.workspace_access {
        WorkspaceAccess::ReadOnly => {
            command
                .arg(systemd_path_property(
                    "BindReadOnlyPaths=",
                    &sandbox.workspace_root,
                    false,
                ))
                .arg(systemd_path_property(
                    "ReadOnlyPaths=",
                    &sandbox.workspace_root,
                    false,
                ));
        }
        WorkspaceAccess::ReadWrite => {
            command
                .arg(systemd_path_property(
                    "BindPaths=",
                    &sandbox.workspace_root,
                    false,
                ))
                .arg(systemd_path_property(
                    "ReadWritePaths=",
                    &sandbox.workspace_root,
                    false,
                ));
        }
    }
    for projection in &sandbox.writable_private_git_projections {
        command
            .arg(systemd_path_binding_property(
                "BindPaths=",
                projection.source(),
                projection.target(),
            ))
            .arg(systemd_path_property(
                "ReadWritePaths=",
                projection.target(),
                false,
            ));
        for (source, target) in projection.fixed_bindings() {
            command
                .arg(systemd_path_binding_property(
                    "BindReadOnlyPaths=",
                    &source,
                    &target,
                ))
                .arg(systemd_path_property("ReadOnlyPaths=", &target, false));
        }
    }
    for root in &sandbox.writable_artifact_roots {
        command
            .arg(systemd_path_property("BindPaths=", root, false))
            .arg(systemd_path_property("ReadWritePaths=", root, false));
    }
}

#[cfg(target_os = "linux")]
fn verify_systemd_sandbox_properties(
    sandbox: &ResolvedSystemdSandbox,
    properties: &BTreeMap<String, String>,
    runtime_dir: &Path,
    isolated_root: Option<&Path>,
) -> std::io::Result<()> {
    for (name, expected) in [
        ("ProtectHome", "tmpfs"),
        ("NoNewPrivileges", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("PrivateUsers", "yes"),
        ("PrivateIPC", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("SystemCallArchitectures", "native"),
        ("RestrictRealtime", "yes"),
        ("KeyringMode", "private"),
        ("UMask", "0077"),
        ("MemorySwapMax", "0"),
        ("LimitCORE", "0"),
        ("OOMPolicy", "kill"),
    ] {
        require_effective_property(properties, name, |value| value == expected, expected)?;
    }
    for name in ["CapabilityBoundingSet", "AmbientCapabilities"] {
        require_effective_property(
            properties,
            name,
            |value| value.is_empty(),
            "no capabilities",
        )?;
    }
    verify_system_call_error_number(property_value(properties, "SystemCallErrorNumber")?)?;
    require_effective_property(
        properties,
        "SystemCallFilter",
        |value| !value.trim().is_empty(),
        "a non-empty syscall filter",
    )?;
    verify_effective_system_call_filter(
        sandbox.kind,
        property_value(properties, "SystemCallFilter")?,
    )?;
    verify_effective_namespace_restriction(
        sandbox.kind,
        property_value(properties, "RestrictNamespaces")?,
    )?;

    verify_systemd_network_properties(sandbox.kind, properties)?;
    verify_isolated_host_view_property(sandbox, properties)?;
    verify_gemini_isolated_root_properties(sandbox, properties, isolated_root)?;

    let limits = sandbox.resource_limits;
    for (name, expected) in [
        ("MemoryMax", limits.memory_max_bytes.to_string()),
        ("TasksMax", limits.tasks_max.to_string()),
        ("LimitNOFILE", limits.open_files_max.to_string()),
        ("LimitFSIZE", limits.file_size_max_bytes.to_string()),
    ] {
        require_effective_property(properties, name, |value| value == expected, &expected)?;
    }
    if sandbox.kind == SideEffectConfinementProfileKind::TrustedFixedNetwork {
        let expected_quota_micros = u64::from(limits.cpu_quota_percent) * 10_000;
        require_effective_property(
            properties,
            "CPUQuotaPerSecUSec",
            |value| parse_systemd_duration_micros(value) == Some(expected_quota_micros),
            &format!("exactly {expected_quota_micros} microseconds per second"),
        )?;
    } else {
        require_effective_property(
            properties,
            "CPUQuotaPerSecUSec",
            |value| !value.is_empty() && value != "infinity",
            "a finite quota",
        )?;
    }

    let inaccessible = property_value(properties, "InaccessiblePaths")?;
    for root in &sandbox.hidden_roots {
        require_inaccessible_property_path(sandbox, inaccessible, root)?;
    }
    // Mask known same-user IPC endpoints and the Nix daemon. The complete runtime root cannot be
    // masked because it contains systemd's unit-lifetime guardian directory; AF_UNIX/socket
    // restrictions are independently verified for target isolation.
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    for path in [
        PathBuf::from(format!("/run/user/{uid}/bus")),
        PathBuf::from(format!("/run/user/{uid}/systemd")),
        PathBuf::from("/nix/var/nix/daemon-socket"),
    ] {
        require_inaccessible_property_path(sandbox, inaccessible, &path)?;
    }
    require_property_path(
        "BindPaths",
        property_value(properties, "BindPaths")?,
        runtime_dir,
    )?;
    require_property_path(
        "ReadWritePaths",
        property_value(properties, "ReadWritePaths")?,
        runtime_dir,
    )?;

    match sandbox.workspace_access {
        WorkspaceAccess::ReadOnly => {
            require_property_path(
                "BindReadOnlyPaths",
                property_value(properties, "BindReadOnlyPaths")?,
                &sandbox.workspace_root,
            )?;
            require_property_path(
                "ReadOnlyPaths",
                property_value(properties, "ReadOnlyPaths")?,
                &sandbox.workspace_root,
            )?;
        }
        WorkspaceAccess::ReadWrite => {
            require_property_path(
                "BindPaths",
                property_value(properties, "BindPaths")?,
                &sandbox.workspace_root,
            )?;
            require_property_path(
                "ReadWritePaths",
                property_value(properties, "ReadWritePaths")?,
                &sandbox.workspace_root,
            )?;
        }
    }
    for alias in &sandbox.public_system_aliases {
        require_property_path_binding(
            "BindReadOnlyPaths",
            property_value(properties, "BindReadOnlyPaths")?,
            &alias.source,
            &alias.target,
        )?;
        require_property_path(
            "ReadOnlyPaths",
            property_value(properties, "ReadOnlyPaths")?,
            &alias.target,
        )?;
    }
    for root in &sandbox.visible_read_only_roots {
        require_property_path_binding(
            "BindReadOnlyPaths",
            property_value(properties, "BindReadOnlyPaths")?,
            &sandbox.read_only_root_source(root),
            root,
        )?;
    }
    for binding in &sandbox.gemini_online_read_only_file_bindings {
        require_property_path_binding(
            "BindReadOnlyPaths",
            property_value(properties, "BindReadOnlyPaths")?,
            &binding.source,
            &binding.target,
        )?;
        require_property_path(
            "ReadOnlyPaths",
            property_value(properties, "ReadOnlyPaths")?,
            &binding.target,
        )?;
    }
    for file in &sandbox.visible_read_only_files {
        let target = sandbox
            .projected_external_managed_file_target(file, runtime_dir)
            .unwrap_or_else(|| file.clone());
        require_property_path(
            "BindReadOnlyPaths",
            property_value(properties, "BindReadOnlyPaths")?,
            &sandbox.read_only_file_source(file),
        )?;
        require_property_path(
            "ReadOnlyPaths",
            property_value(properties, "ReadOnlyPaths")?,
            &target,
        )?;
    }
    for root in &sandbox.visible_read_write_roots {
        require_property_path("BindPaths", property_value(properties, "BindPaths")?, root)?;
        require_property_path(
            "ReadWritePaths",
            property_value(properties, "ReadWritePaths")?,
            root,
        )?;
    }
    for file in &sandbox.visible_read_write_files {
        require_property_path("BindPaths", property_value(properties, "BindPaths")?, file)?;
        require_property_path(
            "ReadWritePaths",
            property_value(properties, "ReadWritePaths")?,
            file,
        )?;
    }
    for parent in sandbox.exact_writable_file_parents() {
        require_property_path(
            "ReadOnlyPaths",
            property_value(properties, "ReadOnlyPaths")?,
            &parent,
        )?;
    }
    for projection in &sandbox.writable_private_git_projections {
        require_property_path_binding(
            "BindPaths",
            property_value(properties, "BindPaths")?,
            projection.source(),
            projection.target(),
        )?;
        require_property_path(
            "ReadWritePaths",
            property_value(properties, "ReadWritePaths")?,
            projection.target(),
        )?;
        for (source, target) in projection.fixed_bindings() {
            require_property_path_binding(
                "BindReadOnlyPaths",
                property_value(properties, "BindReadOnlyPaths")?,
                &source,
                &target,
            )?;
            require_property_path(
                "ReadOnlyPaths",
                property_value(properties, "ReadOnlyPaths")?,
                &target,
            )?;
        }
    }
    for root in &sandbox.writable_artifact_roots {
        require_property_path("BindPaths", property_value(properties, "BindPaths")?, root)?;
        require_property_path(
            "ReadWritePaths",
            property_value(properties, "ReadWritePaths")?,
            root,
        )?;
    }
    verify_exact_systemd_path_properties(sandbox, properties, runtime_dir)
}

#[cfg(target_os = "linux")]
fn verify_exact_systemd_path_properties(
    sandbox: &ResolvedSystemdSandbox,
    properties: &BTreeMap<String, String>,
    runtime_dir: &Path,
) -> std::io::Result<()> {
    if !matches!(
        sandbox.kind,
        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
            | SideEffectConfinementProfileKind::TrustedFixedNetwork
            | SideEffectConfinementProfileKind::ExternalCodex
            | SideEffectConfinementProfileKind::ExternalClaude
            | SideEffectConfinementProfileKind::ExternalGrok
            | SideEffectConfinementProfileKind::ExternalCursor
    ) && !sandbox.isolated_host_view
        && sandbox.writable_private_git_projections.is_empty()
    {
        return Ok(());
    }

    let mut inaccessible = sandbox
        .hidden_roots
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    inaccessible.extend(known_sensitive_socket_paths());
    let inaccessible_value = property_value(properties, "InaccessiblePaths")?;
    if is_gemini_bridge_kind(sandbox.kind) {
        verify_exact_rooted_property_paths("InaccessiblePaths", inaccessible_value, &inaccessible)?;
    } else {
        verify_exact_property_paths("InaccessiblePaths", inaccessible_value, &inaccessible)?;
    }

    let mut read_only = sandbox
        .visible_read_only_roots
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    read_only.extend(sandbox.visible_read_only_files.iter().map(|file| {
        sandbox
            .projected_external_managed_file_target(file, runtime_dir)
            .unwrap_or_else(|| file.clone())
    }));
    read_only.extend(
        sandbox
            .gemini_online_read_only_file_bindings
            .iter()
            .map(|binding| binding.target.clone()),
    );
    read_only.extend(
        sandbox
            .public_system_aliases
            .iter()
            .map(|a| a.target.clone()),
    );
    read_only.extend(sandbox.exact_writable_file_parents());
    let mut read_only_bindings = sandbox
        .visible_read_only_roots
        .iter()
        .map(|path| (sandbox.read_only_root_source(path), path.clone()))
        .collect::<BTreeSet<_>>();
    read_only_bindings.extend(sandbox.visible_read_only_files.iter().map(|file| {
        (
            sandbox.read_only_file_source(file),
            sandbox
                .projected_external_managed_file_target(file, runtime_dir)
                .unwrap_or_else(|| file.clone()),
        )
    }));
    read_only_bindings.extend(
        sandbox
            .gemini_online_read_only_file_bindings
            .iter()
            .map(|binding| (binding.source.clone(), binding.target.clone())),
    );
    read_only_bindings.extend(
        sandbox
            .public_system_aliases
            .iter()
            .map(|a| (a.source.clone(), a.target.clone())),
    );
    let mut read_write = sandbox
        .visible_read_write_roots
        .iter()
        .chain(&sandbox.visible_read_write_files)
        .chain(&sandbox.writable_artifact_roots)
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut read_write_bindings = sandbox
        .visible_read_write_roots
        .iter()
        .chain(&sandbox.visible_read_write_files)
        .chain(&sandbox.writable_artifact_roots)
        .map(|path| (path.clone(), path.clone()))
        .collect::<BTreeSet<_>>();
    match sandbox.workspace_access {
        WorkspaceAccess::ReadOnly => {
            read_only.insert(sandbox.workspace_root.clone());
            read_only_bindings.insert((
                sandbox.workspace_root.clone(),
                sandbox.workspace_root.clone(),
            ));
        }
        WorkspaceAccess::ReadWrite => {
            read_write.insert(sandbox.workspace_root.clone());
            read_write_bindings.insert((
                sandbox.workspace_root.clone(),
                sandbox.workspace_root.clone(),
            ));
        }
    }
    for projection in &sandbox.writable_private_git_projections {
        read_write.insert(projection.target().to_path_buf());
        read_write_bindings.insert((
            projection.source().to_path_buf(),
            projection.target().to_path_buf(),
        ));
        for (source, target) in projection.fixed_bindings() {
            read_only.insert(target.clone());
            read_only_bindings.insert((source, target));
        }
    }
    read_write.insert(runtime_dir.to_path_buf());
    read_write_bindings.insert((runtime_dir.to_path_buf(), runtime_dir.to_path_buf()));
    verify_exact_property_bindings(
        "BindReadOnlyPaths",
        property_value(properties, "BindReadOnlyPaths")?,
        &read_only_bindings,
    )?;
    verify_exact_property_paths(
        "ReadOnlyPaths",
        property_value(properties, "ReadOnlyPaths")?,
        &read_only,
    )?;
    verify_exact_property_bindings(
        "BindPaths",
        property_value(properties, "BindPaths")?,
        &read_write_bindings,
    )?;
    verify_exact_property_paths(
        "ReadWritePaths",
        property_value(properties, "ReadWritePaths")?,
        &read_write,
    )
}

#[cfg(target_os = "linux")]
fn is_exact_isolated_host_view_property(value: &str) -> bool {
    let mut entries = value.split_whitespace();
    entries.next() == Some("/:ro") && entries.next().is_none()
}

#[cfg(target_os = "linux")]
fn verify_isolated_host_view_property(
    sandbox: &ResolvedSystemdSandbox,
    properties: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    require_effective_property(
        properties,
        "ProtectSystem",
        |value| {
            value
                == if sandbox.isolated_host_view
                    && matches!(
                        sandbox.kind,
                        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
                            | SideEffectConfinementProfileKind::StrictOfflineWorkspace
                    )
                {
                    "no"
                } else {
                    "strict"
                }
        },
        "the root protection mode required by the declared sandbox",
    )?;
    let value = property_value(properties, "TemporaryFileSystem")?;
    if !sandbox.isolated_host_view || is_gemini_bridge_kind(sandbox.kind) {
        return if value.trim().is_empty() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "effective TemporaryFileSystem unexpectedly changed the ordinary sandbox root",
            ))
        };
    }
    if is_exact_isolated_host_view_property(value) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "effective TemporaryFileSystem did not exactly match the isolated read-only root",
        ))
    }
}

#[cfg(target_os = "linux")]
fn apply_gemini_isolated_root_properties(
    command: &mut Command,
    sandbox: &ResolvedSystemdSandbox,
    isolated_root: &Path,
) -> std::io::Result<()> {
    if !is_gemini_bridge_kind(sandbox.kind)
        || !sandbox.isolated_host_view
        || !isolated_root.is_absolute()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Gemini private root properties require the isolated Gemini profile and an absolute root",
        ));
    }
    validate_systemd_path_syntax(isolated_root, "Gemini private isolated root")?;
    command
        .arg(systemd_path_property(
            "RootDirectory=",
            isolated_root,
            false,
        ))
        .arg("--property=MountAPIVFS=yes");
    Ok(())
}

#[cfg(target_os = "linux")]
fn bind_gemini_isolated_root_identity(
    sandbox: &mut ResolvedSystemdSandbox,
    isolated_root: &Path,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    if !is_gemini_bridge_kind(sandbox.kind) || !sandbox.isolated_host_view {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "only an isolated Gemini profile can bind a private root identity",
        ));
    }
    let metadata = fs::symlink_metadata(isolated_root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Gemini private isolated root identity is not a directory",
        ));
    }
    let root_check = sandbox
        .mount_checks
        .iter_mut()
        .find(|check| {
            check.path == Path::new("/") && check.access == SandboxMountAccess::IsolatedRoot
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Gemini private isolated root mount check is missing",
            )
        })?;
    root_check.device = metadata.dev();
    root_check.inode = metadata.ino();
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_gemini_isolated_root_properties(
    sandbox: &ResolvedSystemdSandbox,
    properties: &BTreeMap<String, String>,
    isolated_root: Option<&Path>,
) -> std::io::Result<()> {
    if !is_gemini_bridge_kind(sandbox.kind) {
        return Ok(());
    }
    if !sandbox.isolated_host_view {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Gemini bridge lost its isolated-host-view requirement",
        ));
    }
    let isolated_root = isolated_root.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Gemini bridge has no retained private root",
        )
    })?;
    require_effective_property(
        properties,
        "RootDirectory",
        |value| Path::new(value) == isolated_root,
        &isolated_root.display().to_string(),
    )?;
    require_effective_property(properties, "MountAPIVFS", |value| value == "yes", "yes")
}

#[cfg(target_os = "linux")]
fn verify_systemd_network_properties(
    kind: SideEffectConfinementProfileKind,
    properties: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    let address_families = property_value(properties, "RestrictAddressFamilies")?;
    let actual_families = address_families.split_whitespace().collect::<BTreeSet<_>>();
    let expected_families = match kind {
        SideEffectConfinementProfileKind::StrictOfflineWorkspace
        | SideEffectConfinementProfileKind::GeminiOfflineBridge
        | SideEffectConfinementProfileKind::CursorProviderlessOfflineUds => {
            BTreeSet::from(["AF_UNIX"])
        }
        SideEffectConfinementProfileKind::GeminiOnlineBridge => {
            BTreeSet::from(["AF_UNIX", "AF_INET", "AF_INET6"])
        }
        SideEffectConfinementProfileKind::ExternalCodex => {
            BTreeSet::from(["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"])
        }
        SideEffectConfinementProfileKind::ExternalClaude => BTreeSet::from(["AF_UNIX", "AF_INET"]),
        SideEffectConfinementProfileKind::ExternalGrok
        | SideEffectConfinementProfileKind::ExternalCursor => {
            BTreeSet::from(["AF_UNIX", "AF_INET", "AF_INET6"])
        }
        SideEffectConfinementProfileKind::TrustedFixedNetwork
        | SideEffectConfinementProfileKind::TrustedCompatibility => {
            BTreeSet::from(["AF_INET", "AF_INET6"])
        }
    };
    if actual_families != expected_families {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "effective RestrictAddressFamilies does not match {:?}: {address_families:?}",
                kind
            ),
        ));
    }
    if matches!(
        kind,
        SideEffectConfinementProfileKind::StrictOfflineWorkspace
            | SideEffectConfinementProfileKind::ExternalClaude
            | SideEffectConfinementProfileKind::GeminiOfflineBridge
            | SideEffectConfinementProfileKind::CursorProviderlessOfflineUds
    ) {
        require_effective_property(properties, "PrivateNetwork", |value| value == "yes", "yes")?;
    } else {
        require_effective_property(properties, "PrivateNetwork", |value| value == "no", "no")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_sandbox_mount_report(path: &Path, checks: &[SandboxMountCheck]) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != effective_uid
        || metadata.permissions().mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("unsafe sandbox mount report {}", path.display()),
        ));
    }
    let bytes = read_bounded_regular_file_nofollow(path, 64 * 1024)?;
    let report = std::str::from_utf8(&bytes).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("sandbox mount report is not UTF-8: {error}"),
        )
    })?;
    let lines = report.lines().collect::<Vec<_>>();
    if lines.len() != checks.len() + 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "sandbox mount report has {} entries; expected {}",
                lines.len(),
                checks.len() + 1
            ),
        ));
    }
    let security = lines[0].split_whitespace().collect::<Vec<_>>();
    if security.len() != 7
        || security[0] != "security"
        || security[1..=4]
            .iter()
            .any(|value| *value != "0000000000000000")
        || security[5] != "1"
        || security[6] != "2"
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("unit security state was not capability-free, no-new-privileges, and seccomp-filtered: {:?}", lines[0]),
        ));
    }
    for (line, check) in lines[1..].iter().copied().zip(checks) {
        if check.access == SandboxMountAccess::Inaccessible {
            let accepted =
                line == "inaccessible" || (check.optional && line == "inaccessible-missing");
            if !accepted {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sandbox path remained visible inside unit mount namespace: {}",
                        check.path.display()
                    ),
                ));
            }
            continue;
        }
        if check.access == SandboxMountAccess::IsolatedRoot {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() != 6
                || fields[0] != "isolated-root"
                || fields[2] != "tmpfs"
                || !fields[3].split(',').any(|option| option == "ro")
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "sandbox root was not an isolated read-only tmpfs",
                ));
            }
            let observed_device = fields[4].parse::<u64>().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sandbox root report had an invalid device",
                )
            })?;
            let observed_inode = fields[5].parse::<u64>().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "sandbox root report had an invalid inode",
                )
            })?;
            if (check.device != 0 || check.inode != 0)
                && (observed_device != check.device || observed_inode != check.inode)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "sandbox root did not retain the private root identity",
                ));
            }
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 4 || fields[0] != "mounted" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("malformed sandbox mount report line: {line:?}"),
            ));
        }
        let device = fields[1].parse::<u64>().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid mount report device: {error}"),
            )
        })?;
        let inode = fields[2].parse::<u64>().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid mount report inode: {error}"),
            )
        })?;
        let (expected_device, expected_inode) =
            if check.access == SandboxMountAccess::PrivateRuntime {
                let runtime = fs::symlink_metadata(&check.path)?;
                if runtime.file_type().is_symlink()
                    || !runtime.is_dir()
                    || runtime.uid() != effective_uid
                    || runtime.permissions().mode() & 0o777 != 0o700
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "private unit runtime mount identity or mode was unsafe",
                    ));
                }
                (runtime.dev(), runtime.ino())
            } else {
                (check.device, check.inode)
            };
        if device != expected_device || inode != expected_inode {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "systemd bound the wrong inode for {}: expected {}:{}, observed {device}:{inode}",
                    check.path.display(),
                    expected_device,
                    expected_inode
                ),
            ));
        }
        let options = fields[3].split(',').collect::<Vec<_>>();
        let expected = match check.access {
            SandboxMountAccess::ReadOnly => "ro",
            SandboxMountAccess::ReadWrite => "rw",
            SandboxMountAccess::PrivateRuntime => "rw",
            SandboxMountAccess::Inaccessible => continue,
            SandboxMountAccess::IsolatedRoot => continue,
        };
        let opposite = if expected == "ro" { "rw" } else { "ro" };
        if !options.contains(&expected) || options.contains(&opposite) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox mount access for {} was not {expected}: {:?}",
                    check.path.display(),
                    fields[3]
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn property_value<'a>(
    properties: &'a BTreeMap<String, String>,
    name: &str,
) -> std::io::Result<&'a str> {
    properties.get(name).map(String::as_str).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("systemd show omitted effective property {name}"),
        )
    })
}

#[cfg(target_os = "linux")]
fn require_effective_property(
    properties: &BTreeMap<String, String>,
    name: &str,
    predicate: impl FnOnce(&str) -> bool,
    expected: &str,
) -> std::io::Result<()> {
    let value = property_value(properties, name)?;
    if predicate(value) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("effective {name}={value:?}; required {expected}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn parse_systemd_duration_micros(value: &str) -> Option<u64> {
    for (suffix, multiplier) in [
        ("us", 1u64),
        ("ms", 1_000u64),
        ("s", 1_000_000u64),
        ("min", 60_000_000u64),
    ] {
        if let Some(number) = value.strip_suffix(suffix) {
            return number
                .parse::<u64>()
                .ok()
                .and_then(|number| number.checked_mul(multiplier));
        }
    }
    value.parse::<u64>().ok()
}

#[cfg(target_os = "linux")]
fn require_property_path(name: &str, value: &str, path: &Path) -> std::io::Result<()> {
    let path = path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name} path is not valid UTF-8: {}", path.display()),
        )
    })?;
    let matches = parse_systemd_string_array_property(name, value)?
        .iter()
        .any(|entry| {
            let entry = entry.strip_prefix('-').unwrap_or(entry);
            let source = entry.split(':').next().unwrap_or(entry);
            source == path
        });
    if matches {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("effective {name} omitted required path {path}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn rooted_property_path(entry: &str) -> Option<&str> {
    let entry = entry.strip_prefix('-').unwrap_or(entry);
    let entry = entry.strip_prefix('+')?;
    Some(entry.split(':').next().unwrap_or(entry))
}

#[cfg(target_os = "linux")]
fn require_inaccessible_property_path(
    sandbox: &ResolvedSystemdSandbox,
    value: &str,
    path: &Path,
) -> std::io::Result<()> {
    if !is_gemini_bridge_kind(sandbox.kind) {
        return require_property_path("InaccessiblePaths", value, path);
    }
    let path = path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "InaccessiblePaths path is not valid UTF-8: {}",
                path.display()
            ),
        )
    })?;
    if value
        .split_whitespace()
        .filter_map(rooted_property_path)
        .any(|entry| entry == path)
    {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("effective rooted InaccessiblePaths omitted required path {path}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn require_property_path_binding(
    name: &str,
    value: &str,
    source: &Path,
    target: &Path,
) -> std::io::Result<()> {
    if parse_property_bindings(value).contains(&(source.to_path_buf(), target.to_path_buf())) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "effective {name} omitted required binding {}:{}",
                source.display(),
                target.display()
            ),
        ))
    }
}

#[cfg(target_os = "linux")]
fn parse_property_bindings(value: &str) -> BTreeSet<(PathBuf, PathBuf)> {
    value
        .split_whitespace()
        .filter_map(|entry| {
            let entry = entry.strip_prefix('-').unwrap_or(entry);
            let mut parts = entry.split(':');
            let source = parts.next()?;
            let destination = parts
                .next()
                .filter(|value| !value.is_empty())
                .unwrap_or(source);
            Some((PathBuf::from(source), PathBuf::from(destination)))
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn verify_exact_property_bindings(
    name: &str,
    value: &str,
    expected: &BTreeSet<(PathBuf, PathBuf)>,
) -> std::io::Result<()> {
    let actual = parse_property_bindings(value);
    if &actual == expected {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "effective {name} binding set differed from the exact requested set: expected {expected:?}, observed {actual:?}"
            ),
        ))
    }
}

#[cfg(target_os = "linux")]
fn verify_exact_property_paths(
    name: &str,
    value: &str,
    expected: &BTreeSet<PathBuf>,
) -> std::io::Result<()> {
    let actual = parse_systemd_string_array_property(name, value)?
        .into_iter()
        .map(|entry| {
            let entry = entry.strip_prefix('-').unwrap_or(&entry);
            PathBuf::from(entry.split(':').next().unwrap_or(entry))
        })
        .collect::<BTreeSet<_>>();
    if &actual == expected {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "effective {name} path set differed from the exact requested set: expected {expected:?}, observed {actual:?}"
            ),
        ))
    }
}

#[cfg(target_os = "linux")]
fn parse_systemd_string_array_property(name: &str, value: &str) -> std::io::Result<Vec<String>> {
    // systemctl v255 prints D-Bus `as` values with shell_maybe_quote(), one item at a time.
    // Mount bindings use a different raw tuple printer and intentionally stay on the strict
    // whitespace-free parse_property_bindings() path above.
    fn invalid(name: &str, message: &str) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("effective {name} used malformed systemctl string-array quoting: {message}"),
        )
    }

    let bytes = value.as_bytes();
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        if offset == bytes.len() {
            break;
        }

        let mut entry = Vec::new();
        if bytes[offset] == b'"' {
            offset += 1;
            let mut closed = false;
            while offset < bytes.len() {
                match bytes[offset] {
                    b'"' => {
                        offset += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        offset += 1;
                        let escaped = *bytes
                            .get(offset)
                            .ok_or_else(|| invalid(name, "trailing escape"))?;
                        if !matches!(escaped, b'\\' | b'"' | b'$' | b'`') {
                            return Err(invalid(name, "unsupported escape"));
                        }
                        entry.push(escaped);
                        offset += 1;
                    }
                    byte if byte.is_ascii_control() => {
                        return Err(invalid(name, "control byte in quoted item"));
                    }
                    byte => {
                        entry.push(byte);
                        offset += 1;
                    }
                }
            }
            if !closed {
                return Err(invalid(name, "unterminated quoted item"));
            }
            if offset < bytes.len() && !bytes[offset].is_ascii_whitespace() {
                return Err(invalid(name, "quoted item followed by non-whitespace"));
            }
        } else {
            while offset < bytes.len() && !bytes[offset].is_ascii_whitespace() {
                match bytes[offset] {
                    b'"' | b'\'' | b'\\' => {
                        return Err(invalid(name, "unexpected quote or escape in unquoted item"));
                    }
                    byte if byte.is_ascii_control() => {
                        return Err(invalid(name, "control byte in unquoted item"));
                    }
                    byte => {
                        entry.push(byte);
                        offset += 1;
                    }
                }
            }
        }
        let entry =
            String::from_utf8(entry).map_err(|_| invalid(name, "item was not valid UTF-8"))?;
        if entry.is_empty() {
            return Err(invalid(name, "empty path item"));
        }
        entries.push(entry);
    }
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn verify_exact_rooted_property_paths(
    name: &str,
    value: &str,
    expected: &BTreeSet<PathBuf>,
) -> std::io::Result<()> {
    let actual = value
        .split_whitespace()
        .map(|entry| rooted_property_path(entry).map(PathBuf::from))
        .collect::<Option<BTreeSet<_>>>();
    if actual.as_ref() == Some(expected) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "effective {name} rooted path set differed from the exact requested set: expected {expected:?}, observed {actual:?}"
            ),
        ))
    }
}

#[cfg(target_os = "linux")]
fn verify_system_call_error_number(value: &str) -> std::io::Result<()> {
    if value == "EPERM" || value == libc::EPERM.to_string() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("effective SystemCallErrorNumber={value:?}; required EPERM"),
        ))
    }
}

#[cfg(target_os = "linux")]
const REQUIRED_DENIED_SYSCALLS: &[&str] = &[
    "bpf",
    "fanotify_init",
    "fanotify_mark",
    "ipc",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedreceive_time64",
    "mq_timedsend",
    "mq_timedsend_time64",
    "mq_unlink",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "open_by_handle_at",
    "process_madvise",
    "process_vm_readv",
    "process_vm_writev",
    "quotactl",
    "quotactl_fd",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "semtimedop_time64",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
];

#[cfg(target_os = "linux")]
fn required_denied_group_representatives() -> [(&'static str, &'static [&'static str]); 8] {
    let raw_io_representatives: &[&str] = if cfg!(any(target_arch = "x86", target_arch = "x86_64"))
    {
        &["ioperm", "iopl"]
    } else if cfg!(target_arch = "s390x") {
        &[
            "s390_pci_mmio_read",
            "s390_pci_mmio_write",
            "s390_runtime_instr",
        ]
    } else {
        // Linux exposes no architecture-common raw-I/O syscall outside the families above. A
        // systemd version that expands this group on another architecture therefore fails closed;
        // versions retaining the requested group token remain supported.
        &[]
    };
    [
        (
            "@clock",
            &["adjtimex", "clock_adjtime", "clock_settime", "settimeofday"],
        ),
        (
            "@debug",
            &[
                "perf_event_open",
                "ptrace",
                "process_vm_readv",
                "process_vm_writev",
            ],
        ),
        ("@module", &["delete_module", "finit_module", "init_module"]),
        (
            "@mount",
            &[
                "fsconfig",
                "fsmount",
                "fsopen",
                "fspick",
                "mount",
                "mount_setattr",
                "move_mount",
                "pivot_root",
                "umount2",
            ],
        ),
        ("@obsolete", &["_sysctl", "sysfs"]),
        ("@raw-io", raw_io_representatives),
        ("@reboot", &["kexec_load", "reboot"]),
        ("@swap", &["swapon", "swapoff"]),
    ]
}
