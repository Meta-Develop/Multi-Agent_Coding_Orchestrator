//! Persists ChatGPT tokens that a staged Codex home rotated back to the
//! canonical source `auth.json` (#1021). Every Codex supervisor invocation
//! receives a private copy of the source auth file in a parent-owned staged
//! `CODEX_HOME`, and a token refresh rewrites only that copy before the
//! staged home is deleted, which would leave the source with a stale refresh
//! token. The write-back here copies rotated tokens back to the source once
//! the last invocation using that source in this process has finished.
//! ChatGPT launches also hold a cross-process lease. A due launch holds it
//! exclusively until its staged rotation can be settled.

use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Context, Result};

use super::{ensure_trusted_codex_auth_file_metadata, ValidatedCodexAuth, MAX_PROMPT_BYTES};
use crate::process_runner::ProcessCancellation;

/// Outcome of copying rotated staged Codex auth bytes back to the source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CodexAuthWriteBack {
    /// The launch bytes carry no ChatGPT account, so no write-back applies.
    NotApplicable,
    /// The staged bytes equal the bytes that were staged at launch.
    Unchanged,
    /// The source changed since launch, so it was left untouched.
    SourceChanged,
    /// The rotated bytes were persisted to the source.
    Persisted,
}

/// Reads the staged `auth.json` of a staged Codex home, bounded and without
/// following symlinks. Returns `Ok(None)` when the file does not exist.
pub(super) fn capture_staged_codex_auth(staged_home: &Path) -> Result<Option<Vec<u8>>> {
    let path = staged_home.join("auth.json");
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(anyhow!("staged codex auth file is not a regular file"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).context("staged codex auth file inspection failed");
        }
    }
    read_bounded_no_follow(&path)
        .map(Some)
        .context("staged codex auth file read failed")
}

/// Reads a regular file with `O_NOFOLLOW | O_CLOEXEC`, refusing reads beyond
/// `MAX_PROMPT_BYTES`.
fn read_bounded_no_follow(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let metadata = fs::symlink_metadata(path).context("codex auth file inspection failed")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(anyhow!("codex auth file is not a regular file"));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let mut file = options.open(path).context("codex auth file open failed")?;
    if !file
        .metadata()
        .context("codex auth file metadata check failed")?
        .is_file()
    {
        return Err(anyhow!("codex auth file is not a regular file"));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_PROMPT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .context("codex auth file read failed")?;
    if bytes.len() > MAX_PROMPT_BYTES {
        return Err(anyhow!("codex auth file exceeds the bounded size"));
    }
    Ok(bytes)
}

/// Returns the ChatGPT account id of auth bytes, or `None` when the bytes are
/// not a JSON object with a `tokens` object whose `refresh_token` and
/// `account_id` are both non-empty strings.
fn chatgpt_account(bytes: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let tokens = value.get("tokens")?.as_object()?;
    let account = tokens.get("account_id")?.as_str()?;
    let refresh = tokens.get("refresh_token")?.as_str()?;
    if account.is_empty() || refresh.is_empty() {
        return None;
    }
    Some(account.to_string())
}

/// A ChatGPT access token that expires within this margin is refreshed before a
/// launch while no other launch of its source runs (#1039).
pub(super) const CODEX_AUTH_PROACTIVE_REFRESH_MARGIN: Duration =
    Duration::from_secs(3 * 24 * 60 * 60);
const CODEX_AUTH_LEASE_FILE: &str = ".auth.json.mars-lease";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum CodexAuthAdmissionInterruption {
    #[error("cancelled while waiting for codex auth launch admission")]
    Cancelled,
    #[error("timed out waiting for codex auth launch admission")]
    TimedOut,
}

fn check_auth_admission(
    deadline: Instant,
    cancellation: &ProcessCancellation,
) -> Result<(), CodexAuthAdmissionInterruption> {
    if cancellation.is_cancelled() {
        return Err(CodexAuthAdmissionInterruption::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(CodexAuthAdmissionInterruption::TimedOut);
    }
    Ok(())
}

/// Decodes unpadded base64url (RFC 4648 section 5); `None` on any other byte.
fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut decoded = Vec::with_capacity(text.len() * 3 / 4);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            decoded.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Some(decoded)
}

/// Expiry of the ChatGPT access token in auth bytes: the `exp` claim (seconds
/// since the Unix epoch) of the unverified JWT payload of `tokens.access_token`
/// (#1039). `None` when the bytes carry no such claim.
pub(super) fn access_token_expiry(bytes: &[u8]) -> Option<SystemTime> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    let token = value.get("tokens")?.get("access_token")?.as_str()?;
    let payload = token.split('.').nth(1)?;
    let decoded = decode_base64url(payload)?;
    let claims = serde_json::from_slice::<serde_json::Value>(&decoded).ok()?;
    let exp = claims.get("exp")?.as_u64()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(exp))
}

/// Whether auth bytes carry a ChatGPT account whose access token expires within
/// `margin` of `now` (#1039). Bytes without a readable expiry are never due.
pub(super) fn codex_auth_refresh_due(bytes: &[u8], now: SystemTime, margin: Duration) -> bool {
    if chatgpt_account(bytes).is_none() {
        return false;
    }
    match (access_token_expiry(bytes), now.checked_add(margin)) {
        (Some(expiry), Some(limit)) => expiry <= limit,
        _ => false,
    }
}

/// Returns the `auth_mode` JSON value of auth bytes, or `None` when the bytes
/// are not a JSON object or carry no `auth_mode` key.
fn auth_mode(bytes: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()?
        .get("auth_mode")
        .cloned()
}

/// Opens a directory read-only with `O_DIRECTORY | O_CLOEXEC` and takes an
/// exclusive `flock` on it. The lock ends when the returned handle is dropped.
fn lock_source_directory(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .context("codex auth source directory open failed")?;
    // SAFETY: flock operates on a live file descriptor owned by this handle.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("codex auth source directory lock failed");
    }
    Ok(directory)
}

/// Writes `staged` to a newly created temporary file and renames it onto the
/// source, removing only that temporary file if a later step fails.
fn write_temp_and_rename(temp: &Path, source: &Path, staged: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(temp)
        .context("codex auth write-back temporary file creation failed")?;
    let write_result = (|| {
        file.write_all(staged)
            .and_then(|()| file.sync_all())
            .context("codex auth write-back temporary file write failed")?;
        fs::rename(temp, source).context("codex auth write-back rename failed")?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(temp);
    }
    write_result
}

/// Copies rotated staged Codex auth bytes back to the source auth file under an
/// exclusive lock on the source's parent directory.
pub(super) fn write_back_rotated_codex_auth(
    source: &Path,
    launch: &[u8],
    staged: &[u8],
) -> Result<CodexAuthWriteBack> {
    if staged == launch {
        return Ok(CodexAuthWriteBack::Unchanged);
    }
    let Some(launch_account) = chatgpt_account(launch) else {
        return Ok(CodexAuthWriteBack::NotApplicable);
    };
    if chatgpt_account(staged).as_deref() != Some(launch_account.as_str()) {
        return Err(anyhow!("staged codex auth account check failed"));
    }
    if auth_mode(staged) != auth_mode(launch) {
        return Err(anyhow!("staged codex auth mode check failed"));
    }
    let parent = source
        .parent()
        .ok_or_else(|| anyhow!("codex auth source has no parent directory"))?;
    let directory = lock_source_directory(parent)?;
    let current = read_bounded_no_follow(source).context("codex auth source read failed")?;
    if current != launch {
        return Ok(CodexAuthWriteBack::SourceChanged);
    }
    let temp = parent.join(format!(".auth.json.mars-writeback-{}", std::process::id()));
    write_temp_and_rename(&temp, source, staged)?;
    directory
        .sync_all()
        .context("codex auth source directory sync failed")?;
    Ok(CodexAuthWriteBack::Persisted)
}

/// Per-source lease state of the process-global registry.
#[derive(Default)]
struct CodexAuthLeaseEntry {
    /// Number of entered and not yet left leases for that source.
    active: usize,
    /// Pending `(launch bytes, staged bytes)` pair of a finished lease.
    pending: Option<(Vec<u8>, Vec<u8>)>,
}

/// Process-global registry of active Codex auth leases per source path.
static CODEX_AUTH_LEASES: Mutex<BTreeMap<PathBuf, CodexAuthLeaseEntry>> =
    Mutex::new(BTreeMap::new());

/// Locks the lease registry, recovering a poisoned lock.
fn lock_codex_auth_leases() -> MutexGuard<'static, BTreeMap<PathBuf, CodexAuthLeaseEntry>> {
    CODEX_AUTH_LEASES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Logs the outcome of a rotated Codex auth write-back.
fn log_write_back(outcome: Result<CodexAuthWriteBack>) {
    match outcome {
        Ok(CodexAuthWriteBack::Persisted) => tracing::info!(
            actor = "mars-external-agent",
            operation = "persist_rotated_codex_auth",
            "persisted rotated codex auth"
        ),
        Ok(CodexAuthWriteBack::SourceChanged) => tracing::warn!(
            actor = "mars-external-agent",
            operation = "persist_rotated_codex_auth",
            "codex auth source changed since launch"
        ),
        Ok(CodexAuthWriteBack::Unchanged) | Ok(CodexAuthWriteBack::NotApplicable) => {}
        Err(error) => tracing::warn!(
            actor = "mars-external-agent",
            operation = "persist_rotated_codex_auth",
            error = %format!("{error:#}"),
            "persisting rotated codex auth failed"
        ),
    }
}

/// A lease that delays the write-back of rotated Codex auth bytes until the
/// last invocation using the same source in this process has finished.
pub(super) struct CodexAuthLease {
    source: PathBuf,
    launch: Vec<u8>,
    staged_home: Option<PathBuf>,
    finished: bool,
    /// Admission stays locked through teardown and the final write-back.
    _source_lock: Option<fs::File>,
}

impl CodexAuthLease {
    /// Enters a lease for `source`, which was staged from `launch` bytes.
    #[cfg(test)]
    pub(super) fn enter(source: &Path, launch: &[u8], staged_home: Option<&Path>) -> Self {
        Self::register(source, launch.to_vec(), staged_home, None)
    }

    /// Admits one launch and reports whether it owns the proactive refresh.
    /// Revalidates an updated source before the caller stages it, retaining the
    /// launch's existing CAM authority and its account and auth mode.
    pub(super) fn enter_claiming_refresh(
        auth: &mut ValidatedCodexAuth,
        staged_home: Option<&Path>,
        deadline: Instant,
        cancellation: &ProcessCancellation,
    ) -> Result<(Self, bool)> {
        check_auth_admission(deadline, cancellation)?;
        let (mut lease, refresh) = Self::admit(
            &auth.path,
            &auth.bytes,
            staged_home.is_some(),
            deadline,
            cancellation,
        )?;
        if lease.launch != auth.bytes {
            let parent = auth
                .path
                .parent()
                .context("codex auth source has no parent directory")?;
            let mut current = ValidatedCodexAuth::load_from_home(parent)?
                .context("codex auth source disappeared after admission")?;
            if current.path != auth.path || current.bytes != lease.launch {
                return Err(anyhow!("codex auth source changed during admission"));
            }
            current.managed_authority = auth.managed_authority.take();
            *auth = current;
        }
        auth.verify_source_unchanged()?;
        check_auth_admission(deadline, cancellation)?;
        lease.staged_home = staged_home.map(Path::to_path_buf);
        Ok((lease, refresh))
    }

    fn admit(
        source: &Path,
        launch: &[u8],
        staged: bool,
        deadline: Instant,
        cancellation: &ProcessCancellation,
    ) -> Result<(Self, bool)> {
        let Some(account) = chatgpt_account(launch) else {
            return Ok((Self::register(source, launch.to_vec(), None, None), false));
        };
        let (lock, current, refresh) = lock_chatgpt_source(source, staged, deadline, cancellation)?;
        if chatgpt_account(&current).as_deref() != Some(account.as_str())
            || auth_mode(&current) != auth_mode(launch)
        {
            return Err(anyhow!(
                "codex auth source account or mode changed during admission"
            ));
        }
        Ok((Self::register(source, current, None, Some(lock)), refresh))
    }

    fn register(
        source: &Path,
        launch: Vec<u8>,
        staged_home: Option<&Path>,
        source_lock: Option<fs::File>,
    ) -> Self {
        let mut leases = lock_codex_auth_leases();
        let entry = leases.entry(source.to_path_buf()).or_default();
        entry.active = entry.active.saturating_add(1);
        Self {
            source: source.to_path_buf(),
            launch,
            staged_home: staged_home.map(Path::to_path_buf),
            finished: false,
            _source_lock: source_lock,
        }
    }

    /// Leaves the lease with the captured staged auth bytes.
    pub(super) fn finish(mut self, staged: Result<Option<Vec<u8>>>) {
        self.finished = true;
        self.leave(staged);
    }

    /// Leaves the lease, storing a pending pair or writing back when this was
    /// the last lease of the source. Never panics.
    fn leave(&mut self, staged: Result<Option<Vec<u8>>>) {
        let mut leases = lock_codex_auth_leases();
        match staged {
            Ok(Some(staged)) if staged != self.launch => {
                let entry = leases.entry(self.source.clone()).or_default();
                entry.pending = Some((self.launch.clone(), staged));
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(
                actor = "mars-external-agent",
                operation = "persist_rotated_codex_auth",
                error = %format!("{error:#}"),
                "capture of staged codex auth failed"
            ),
        }
        let entry = leases.entry(self.source.clone()).or_default();
        entry.active = entry.active.saturating_sub(1);
        if entry.active == 0 {
            if let Some((launch, staged)) = leases.remove(&self.source).and_then(|e| e.pending) {
                log_write_back(write_back_rotated_codex_auth(
                    &self.source,
                    &launch,
                    &staged,
                ));
            }
        }
    }
}

impl Drop for CodexAuthLease {
    /// Leaves an unfinished lease exactly as `finish` would, capturing its
    /// staged home when one was given, so rotated tokens are not lost.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let staged = match &self.staged_home {
            Some(home) => capture_staged_codex_auth(home),
            None => Ok(None),
        };
        self.leave(staged);
    }
}

/// A stable file coordinates launch leases across processes. The source inode
/// changes on rotation, and the directory uses a separate lock for write-back.
fn lock_chatgpt_source(
    source: &Path,
    staged: bool,
    deadline: Instant,
    cancellation: &ProcessCancellation,
) -> Result<(fs::File, Vec<u8>, bool)> {
    use std::os::unix::fs::OpenOptionsExt;

    let parent = source
        .parent()
        .context("codex auth source has no parent directory")?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(parent.join(CODEX_AUTH_LEASE_FILE))
        .context("codex auth launch lock open failed")?;
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    ensure_trusted_codex_auth_file_metadata(&lock.metadata()?, uid)
        .context("codex auth launch lock metadata check failed")?;
    let due = |bytes: &[u8]| {
        staged
            && codex_auth_refresh_due(
                bytes,
                SystemTime::now(),
                CODEX_AUTH_PROACTIVE_REFRESH_MARGIN,
            )
    };
    loop {
        check_auth_admission(deadline, cancellation)?;
        if set_launch_lock(&lock, libc::LOCK_SH | libc::LOCK_NB)? {
            let bytes = read_bounded_no_follow(source)?;
            if !due(&bytes) {
                return Ok((lock, bytes, false));
            }
            // Never upgrade a held shared lock. Drop it and, if exclusive
            // admission succeeds, reread after any intervening rotation.
            set_launch_lock(&lock, libc::LOCK_UN)?;
            if set_launch_lock(&lock, libc::LOCK_EX | libc::LOCK_NB)? {
                let bytes = read_bounded_no_follow(source)?;
                if due(&bytes) {
                    return Ok((lock, bytes, true));
                }
                set_launch_lock(&lock, libc::LOCK_UN)?;
                continue;
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

fn set_launch_lock(lock: &fs::File, operation: libc::c_int) -> Result<bool> {
    use std::os::unix::io::AsRawFd;

    loop {
        // SAFETY: flock operates on a live descriptor owned by this handle.
        if unsafe { libc::flock(lock.as_raw_fd(), operation) } == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(error).context("codex auth launch lock failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    use super::super::codex_app_server::{
        run_app_server_turn, AppServerApprovalPolicy, AppServerLimits, AppServerTurn,
        ContainedJsonLineTransport, TurnTerminalStatus,
    };
    use crate::process_runner::{
        run_process, run_process_interactive, ContainmentBackend, ContainmentPolicy,
        EnvironmentMode, ProcessOutput, ProcessSpec, ProcessTreeEvidence, StdinMode,
    };

    fn auth_bytes(account: &str, refresh: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "account_id": account,
                "refresh_token": refresh,
                "access_token": format!("access-{refresh}"),
                "id_token": "id",
            },
            "last_refresh": "2026-11-01T00:00:00Z",
        }))
        .unwrap()
    }

    fn source_with_auth(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        write_fixture_auth(&path, bytes).unwrap();
        (dir, path)
    }

    fn write_fixture_auth(path: &Path, bytes: &[u8]) -> Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes)?;
        Ok(())
    }

    fn read_source(path: &Path) -> Vec<u8> {
        fs::read(path).unwrap()
    }

    #[test]
    fn rotated_tokens_replace_an_unchanged_source() {
        let launch = auth_bytes("acct-1", "old");
        let staged = auth_bytes("acct-1", "new");
        let (dir, source) = source_with_auth(&launch);
        let outcome = write_back_rotated_codex_auth(&source, &launch, &staged).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::Persisted);
        assert_eq!(read_source(&source), staged);
        let mode = fs::metadata(&source).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let mut entries: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, vec!["auth.json".to_string()]);
    }

    #[test]
    fn a_source_changed_since_launch_is_left_untouched() {
        let launch = auth_bytes("acct-1", "old");
        let other = auth_bytes("acct-1", "other");
        let (_dir, source) = source_with_auth(&other);
        let outcome =
            write_back_rotated_codex_auth(&source, &launch, &auth_bytes("acct-1", "new")).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::SourceChanged);
        assert_eq!(read_source(&source), other);
    }

    #[test]
    fn identical_or_api_key_auth_is_not_written() {
        let launch = auth_bytes("acct-1", "old");
        let (_dir, source) = source_with_auth(&launch);
        let outcome = write_back_rotated_codex_auth(&source, &launch, &launch).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::Unchanged);
        assert_eq!(read_source(&source), launch);
        let api_launch =
            serde_json::to_vec(&serde_json::json!({"OPENAI_API_KEY": "sk-test"})).unwrap();
        let api_staged =
            serde_json::to_vec(&serde_json::json!({"OPENAI_API_KEY": "sk-other"})).unwrap();
        let outcome = write_back_rotated_codex_auth(&source, &api_launch, &api_staged).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::NotApplicable);
        assert_eq!(read_source(&source), launch);
    }

    #[test]
    fn foreign_or_tokenless_staged_auth_is_refused() {
        let launch = auth_bytes("acct-1", "old");
        let (_dir, source) = source_with_auth(&launch);
        assert!(
            write_back_rotated_codex_auth(&source, &launch, &auth_bytes("acct-2", "new")).is_err()
        );
        let tokenless = serde_json::to_vec(&serde_json::json!({"auth_mode": "chatgpt"})).unwrap();
        assert!(write_back_rotated_codex_auth(&source, &launch, &tokenless).is_err());
        assert!(write_back_rotated_codex_auth(&source, &launch, b"not json").is_err());
        assert_eq!(read_source(&source), launch);
    }

    #[test]
    fn capture_reads_only_a_regular_staged_auth_file() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(capture_staged_codex_auth(home.path()).unwrap(), None);
        let bytes = auth_bytes("acct-1", "new");
        fs::write(home.path().join("auth.json"), &bytes).unwrap();
        assert_eq!(capture_staged_codex_auth(home.path()).unwrap(), Some(bytes));
        let target = tempfile::tempdir().unwrap();
        let target_file = target.path().join("auth.json");
        fs::write(&target_file, b"{}").unwrap();
        fs::remove_file(home.path().join("auth.json")).unwrap();
        std::os::unix::fs::symlink(&target_file, home.path().join("auth.json")).unwrap();
        assert!(capture_staged_codex_auth(home.path()).is_err());
    }

    fn jwt_auth_bytes(account: &str, payload: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "account_id": account,
                "refresh_token": "old",
                "access_token": format!("e30.{payload}.sig"),
                "id_token": "id",
            },
            "last_refresh": "2026-11-01T00:00:00Z",
        }))
        .unwrap()
    }

    fn epoch_plus(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn access_token_expiry_reads_the_jwt_exp_claim() {
        // {"exp":1700000000}, {"exp": 1700000000} (a partial last group) and {"exp":"soon"}.
        let exact = jwt_auth_bytes("acct-1", "eyJleHAiOjE3MDAwMDAwMDB9");
        let partial = jwt_auth_bytes("acct-1", "eyJleHAiOiAxNzAwMDAwMDAwfQ");
        let text = jwt_auth_bytes("acct-1", "eyJleHAiOiJzb29uIn0");
        assert_eq!(access_token_expiry(&exact), Some(epoch_plus(1_700_000_000)));
        assert_eq!(
            access_token_expiry(&partial),
            Some(epoch_plus(1_700_000_000))
        );
        assert_eq!(access_token_expiry(&text), None);
        assert_eq!(access_token_expiry(&jwt_auth_bytes("acct-1", "e30+")), None);
        assert_eq!(access_token_expiry(&auth_bytes("acct-1", "old")), None);
        assert_eq!(access_token_expiry(b"not json"), None);
    }

    #[test]
    fn a_refresh_is_due_only_within_the_margin() {
        let bytes = jwt_auth_bytes("acct-1", "eyJleHAiOjE3MDAwMDAwMDB9");
        let margin = CODEX_AUTH_PROACTIVE_REFRESH_MARGIN;
        let day = 24 * 60 * 60;
        assert!(codex_auth_refresh_due(
            &bytes,
            epoch_plus(1_700_000_000 - 2 * day),
            margin
        ));
        assert!(codex_auth_refresh_due(
            &bytes,
            epoch_plus(1_700_000_000 - 3 * day),
            margin
        ));
        assert!(!codex_auth_refresh_due(
            &bytes,
            epoch_plus(1_700_000_000 - 4 * day),
            margin
        ));
        assert!(codex_auth_refresh_due(
            &bytes,
            epoch_plus(1_700_000_000 + day),
            margin
        ));
        let api = serde_json::to_vec(&serde_json::json!({"OPENAI_API_KEY": "sk-test"})).unwrap();
        assert!(!codex_auth_refresh_due(
            &api,
            epoch_plus(1_700_000_000),
            margin
        ));
        let unreadable = auth_bytes("acct-1", "old");
        assert!(!codex_auth_refresh_due(
            &unreadable,
            epoch_plus(1_700_000_000),
            margin
        ));
    }

    #[test]
    fn a_due_refresh_waits_for_existing_source_users() {
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9"); // {"exp":1}
        let (_dir, source) = source_with_auth(&launch);
        let cancellation = ProcessCancellation::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (existing, claim) =
            CodexAuthLease::admit(&source, &launch, false, deadline, &cancellation).unwrap();
        assert!(!claim);
        let error = CodexAuthLease::admit(
            &source,
            &launch,
            true,
            Instant::now() + Duration::from_millis(50),
            &cancellation,
        )
        .err()
        .expect("active source user excludes refresh");
        assert!(error.to_string().contains("timed out"));
        assert_eq!(
            error.downcast_ref::<CodexAuthAdmissionInterruption>(),
            Some(&CodexAuthAdmissionInterruption::TimedOut)
        );
        let cancelled = ProcessCancellation::new();
        cancelled.cancel();
        let error = CodexAuthLease::admit(&source, &launch, true, deadline, &cancelled)
            .err()
            .expect("cancelled source user must not enter");
        assert_eq!(
            error.downcast_ref::<CodexAuthAdmissionInterruption>(),
            Some(&CodexAuthAdmissionInterruption::Cancelled)
        );
        existing.finish(Ok(None));
        let (refresh, claim) =
            CodexAuthLease::admit(&source, &launch, true, deadline, &cancellation).unwrap();
        assert!(claim);
        refresh.finish(Ok(None));
    }

    #[test]
    fn a_symlink_cannot_supply_the_cross_process_lease() {
        let launch = auth_bytes("acct-1", "old");
        let (dir, source) = source_with_auth(&launch);
        std::os::unix::fs::symlink(&source, dir.path().join(CODEX_AUTH_LEASE_FILE)).unwrap();
        assert!(CodexAuthLease::admit(
            &source,
            &launch,
            true,
            Instant::now() + Duration::from_secs(5),
            &ProcessCancellation::new(),
        )
        .is_err());
        assert_eq!(read_source(&source), launch);
    }

    #[test]
    fn a_changed_source_cannot_substitute_a_different_chatgpt_account() {
        let launch = auth_bytes("acct-1", "old");
        let changed = auth_bytes("acct-2", "new");
        let (_dir, source) = source_with_auth(&changed);
        assert!(CodexAuthLease::admit(
            &source,
            &launch,
            true,
            Instant::now() + Duration::from_secs(5),
            &ProcessCancellation::new(),
        )
        .is_err());
        assert_eq!(read_source(&source), changed);
    }

    const REFRESH_CALLERS: usize = 4;
    const REFRESH_ROOT_ENV: &str = "MARS_TEST_CODEX_REFRESH_ROOT";
    const REFRESH_CALLER_ENV: &str = "MARS_TEST_CODEX_REFRESH_CALLER";
    const REFRESH_CHILD_TEST: &str =
        "external_agent::codex_auth_writeback::tests::refresh_process_worker";
    const REFRESH_TEST_TIMEOUT: Duration = Duration::from_secs(40);

    // The executable uses only local synthetic auth files and shell builtins.
    const MOCK_CODEX: &str = r#"#!/bin/sh
set -eu
[ "$#" = 1 ] && [ "$1" = app-server ] || exit 10
request() {
    IFS= read -r message || exit 11
    case "$message" in *\"method\":\""$1"\"*) ;; *) exit 12 ;; esac
}
request initialize
printf '%s\n' '{"id":1,"result":{}}'
request initialized
IFS= read -r message || exit 13
id=2
case "$message" in
    *'"method":"account/read"'*)
        case "$message" in *'"refreshToken":true'*) ;; *) exit 14 ;; esac
        IFS= read -r auth < "$CODEX_HOME/auth.json" || [ -n "$auth" ]
        case "$auth" in *'"refresh_token":"old"'*) ;; *) exit 15 ;; esac
        if (set -C; : > "$MOCK_ROOT/rotation") 2>/dev/null; then
            IFS= read -r rotated < "$MOCK_ROOT/rotated.json"
            printf '%s\n' "$rotated" > "$CODEX_HOME/auth.json"
            printf '%s\n' '{"id":2,"result":{"account":null,"requiresOpenaiAuth":false}}'
        else
            : > "$MOCK_ROOT/reuse"
            printf '%s\n' '{"id":2,"error":{"code":-32603,"message":"refresh_token_reused"}}'
        fi
        id=3
        IFS= read -r message || exit 16
        ;;
esac
case "$message" in *'"method":"thread/start"'*) ;; *) exit 17 ;; esac
IFS= read -r auth < "$CODEX_HOME/auth.json" || [ -n "$auth" ]
case "$auth" in *'"refresh_token":"rotated"'*) ;; *) exit 18 ;; esac
printf '{"id":%s,"result":{"thread":{"id":"thread-1"},"model":"mock","approvalPolicy":"never","approvalsReviewer":"user","activePermissionProfile":{"id":"mars_external_codex"},"cwd":"/workspace"}}\n' "$id"
request turn/start
printf '{"id":%s,"result":{"turn":{"id":"turn-1","status":"inProgress"}}}\n' "$((id + 1))"
printf '%s\n' '{"method":"turn/started","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"inProgress"}}}'
printf '%s\n' '{"method":"turn/completed","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"completed"}}}'
if IFS= read -r message; then exit 19; fi
"#;

    fn assert_contained_fixture_success(output: &ProcessOutput) {
        assert!(
            output.status.is_some_and(|status| status.success())
                && !output.timed_out
                && output.process_error.is_none()
                && output.stdin_error.is_none(),
            "fixture failed: status={:?}, stdout={}, stderr={}",
            output.status,
            String::from_utf8_lossy(output.stdout.as_bytes()),
            String::from_utf8_lossy(output.stderr.as_bytes()),
        );
        assert!(matches!(
            output.process_tree,
            ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
        ));
    }

    #[test]
    fn four_processes_share_one_forced_codex_auth_rotation() -> Result<()> {
        let expired = jwt_auth_bytes("acct-1", "eyJleHAiOjF9"); // {"exp":1}
        let (root, source) = source_with_auth(&expired);
        let root = root.path();
        let mut rotated: serde_json::Value = serde_json::from_slice(&jwt_auth_bytes(
            "acct-1",
            "eyJleHAiOjQxMDI0NDQ4MDB9", // {"exp":4102444800}
        ))?;
        rotated["tokens"]["refresh_token"] = serde_json::json!("rotated");
        let mut rotated = serde_json::to_vec(&rotated)?;
        rotated.push(b'\n');
        write_fixture_auth(&root.join("rotated.json"), &rotated)?;
        let mock = root.join("codex");
        fs::write(&mock, MOCK_CODEX)?;
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700))?;

        let test_binary = std::env::current_exe()?;
        std::thread::scope(|scope| -> Result<()> {
            let callers = (0..REFRESH_CALLERS)
                .map(|index| {
                    let test_binary = &test_binary;
                    scope.spawn(move || {
                        run_process(
                            ProcessSpec::direct(
                                "Codex refresh fixture caller",
                                test_binary,
                                [
                                    "--exact",
                                    REFRESH_CHILD_TEST,
                                    "--nocapture",
                                    "--test-threads=1",
                                ],
                                root,
                                8192,
                            )
                            .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::from([
                                (
                                    REFRESH_ROOT_ENV.to_string(),
                                    root.to_string_lossy().into_owned(),
                                ),
                                (REFRESH_CALLER_ENV.to_string(), index.to_string()),
                            ])))
                            .with_containment(ContainmentPolicy::TrustedBestEffort)
                            .with_stdin(StdinMode::Null)
                            .with_timeout(Some(REFRESH_TEST_TIMEOUT)),
                        )
                    })
                })
                .collect::<Vec<_>>();
            for caller in callers {
                assert_contained_fixture_success(&caller.join().expect("caller thread")?);
            }
            Ok(())
        })?;

        let mut pids = std::collections::BTreeSet::new();
        for index in 0..REFRESH_CALLERS {
            let pid = fs::read_to_string(root.join(format!("ready-{index}")))?.parse::<u32>()?;
            assert!(pids.insert(pid));
            assert!(root.join(format!("completed-{index}")).is_file());
        }
        assert!(root.join("rotation").is_file());
        assert!(!root.join("reuse").exists());
        assert_eq!(read_source(&source), rotated);
        Ok(())
    }

    #[test]
    fn refresh_process_worker() -> Result<()> {
        let Some(root) = std::env::var_os(REFRESH_ROOT_ENV).map(PathBuf::from) else {
            return Ok(());
        };
        let index = std::env::var(REFRESH_CALLER_ENV)?.parse::<usize>()?;
        assert!(index < REFRESH_CALLERS);
        let source = root.join("auth.json");
        let launch = read_bounded_no_follow(&source)?;
        assert_eq!(launch, jwt_auth_bytes("acct-1", "eyJleHAiOjF9"));
        fs::write(
            root.join(format!("ready-{index}")),
            std::process::id().to_string(),
        )?;
        let deadline = Instant::now() + REFRESH_TEST_TIMEOUT;
        while !(0..REFRESH_CALLERS).all(|index| root.join(format!("ready-{index}")).is_file()) {
            assert!(
                Instant::now() < deadline,
                "fixture callers did not reach the barrier"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let staged_home = tempfile::tempdir_in(&root)?;
        let cancellation = ProcessCancellation::new();
        let (lease, refresh_account) =
            CodexAuthLease::admit(&source, &launch, true, deadline, &cancellation)?;
        write_fixture_auth(&staged_home.path().join("auth.json"), &lease.launch)?;
        let turn = AppServerTurn {
            cwd: "/workspace".to_string(),
            permission_profile: "mars_external_codex".to_string(),
            approval_policy: AppServerApprovalPolicy::Never,
            prompt: "synthetic refresh fixture".to_string(),
            model: None,
            minimum_effort: None,
            output_schema: None,
            refresh_account,
        };
        let spec = ProcessSpec::direct(
            "mock Codex app-server",
            root.join("codex"),
            ["app-server"],
            &root,
            8192,
        )
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::from([
            (
                "CODEX_HOME".to_string(),
                staged_home.path().to_string_lossy().into_owned(),
            ),
            ("MOCK_ROOT".to_string(), root.to_string_lossy().into_owned()),
        ])))
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_timeout(Some(deadline.saturating_duration_since(Instant::now())));
        let result = run_process_interactive(spec, &cancellation, |session| {
            run_app_server_turn(
                &mut ContainedJsonLineTransport::new(session),
                &turn,
                AppServerLimits::default(),
                &mut |_| panic!("synthetic Codex requested approval"),
                || cancellation.is_cancelled(),
            )
            .map_err(|error| error.to_string())
        })?;
        assert_eq!(
            result.interaction.expect("mock protocol result").status,
            TurnTerminalStatus::Completed
        );
        assert_contained_fixture_success(&result.process);
        lease.finish(capture_staged_codex_auth(staged_home.path()));
        fs::write(root.join(format!("completed-{index}")), b"completed")?;
        Ok(())
    }

    #[test]
    fn the_last_lease_of_a_source_writes_back() {
        let launch = auth_bytes("acct-1", "old");
        let rotated = auth_bytes("acct-1", "new");
        let (_dir, source) = source_with_auth(&launch);
        let first = CodexAuthLease::enter(&source, &launch, None);
        let second = CodexAuthLease::enter(&source, &launch, None);
        first.finish(Ok(Some(rotated.clone())));
        assert_eq!(read_source(&source), launch);
        second.finish(Ok(None));
        assert_eq!(read_source(&source), rotated);
    }

    #[test]
    fn a_dropped_lease_releases_a_pending_write_back() {
        let launch = auth_bytes("acct-1", "old");
        let rotated = auth_bytes("acct-1", "new");
        let (_dir, source) = source_with_auth(&launch);
        let first = CodexAuthLease::enter(&source, &launch, None);
        let second = CodexAuthLease::enter(&source, &launch, None);
        first.finish(Ok(Some(rotated.clone())));
        drop(second);
        assert_eq!(read_source(&source), rotated);
    }

    #[test]
    fn a_dropped_lease_captures_its_staged_home() {
        let launch = auth_bytes("acct-1", "old");
        let rotated = auth_bytes("acct-1", "new");
        let (_dir, source) = source_with_auth(&launch);
        let staged_home = tempfile::tempdir().unwrap();
        fs::write(staged_home.path().join("auth.json"), &rotated).unwrap();
        let lease = CodexAuthLease::enter(&source, &launch, Some(staged_home.path()));
        drop(lease);
        assert_eq!(read_source(&source), rotated);
    }
}
