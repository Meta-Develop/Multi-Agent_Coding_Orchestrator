//! Persists ChatGPT tokens that a staged Codex home rotated back to the
//! canonical source `auth.json` (#1021). The cross-process lease protects the
//! initial source read and holds exclusive custody through refresh-capable
//! launches and their write-back (#1039).

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Context, Result};

use super::{
    ensure_trusted_codex_auth_file_metadata, ensure_trusted_codex_auth_home,
    CodexAuthValidationFailureCause, ValidatedCodexAuth, MAX_PROMPT_BYTES,
};
use crate::{artifacts::state_auth::sha256_hex, process_runner::ProcessCancellation};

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
/// turn under exclusive custody of the rotating credential (#1039).
pub(super) const CODEX_AUTH_PROACTIVE_REFRESH_MARGIN: Duration =
    Duration::from_secs(3 * 24 * 60 * 60);
const CODEX_AUTH_LEASE_FILE: &str = ".auth.json.mars-lease";
const MAX_PENDING_REFRESH_BYTES: u64 = 256;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PendingRefresh {
    version: u8,
    refresh_token_sha256: String,
    armed_at_unix_seconds: u64,
}

impl PendingRefresh {
    fn verify_replacement(&self, bytes: &[u8]) -> Option<()> {
        #[derive(serde::Deserialize)]
        struct Credential {
            auth_mode: String,
            tokens: Tokens,
        }
        #[derive(serde::Deserialize)]
        struct Tokens {
            account_id: String,
            refresh_token: String,
            access_token: String,
        }
        #[derive(serde::Deserialize)]
        struct Header {
            alg: String,
        }
        #[derive(serde::Deserialize)]
        struct Claims {
            iat: u64,
            exp: u64,
        }

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_secs();
        if self.version != 1
            || self.armed_at_unix_seconds == 0
            || self.armed_at_unix_seconds >= now
            || self.refresh_token_sha256.len() != 64
            || !self
                .refresh_token_sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let Credential { auth_mode, tokens } = serde_json::from_slice(bytes).ok()?;
        if auth_mode != "chatgpt"
            || tokens.account_id.trim().is_empty()
            || tokens.refresh_token.trim().is_empty()
            || sha256_hex(tokens.refresh_token.as_bytes()) == self.refresh_token_sha256
        {
            return None;
        }
        // The trusted credential source supplies the JWT. Its unverified dates
        // rule out stale copies and do not establish account authority.
        let mut parts = tokens.access_token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        let header: Header = serde_json::from_slice(&decode_base64url(header)?).ok()?;
        if header.alg.trim().is_empty()
            || header.alg.eq_ignore_ascii_case("none")
            || decode_base64url(signature)?.is_empty()
        {
            return None;
        }
        let claims: Claims = serde_json::from_slice(&decode_base64url(payload)?).ok()?;
        (claims.iat > self.armed_at_unix_seconds && claims.iat <= now && now < claims.exp)
            .then_some(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum CodexAuthAdmissionInterruption {
    #[error("cancelled while waiting for codex auth launch admission")]
    Cancelled,
    #[error("timed out waiting for codex auth launch admission")]
    TimedOut,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum CodexAuthLeaseFailure {
    #[error("a previous Codex launch left credential refresh unsettled")]
    Unsettled,
    #[error("Codex refresh requires a private staged home with verified write-back custody")]
    MissingCustody,
    #[error("this Codex launch path cannot proactively refresh the due credential")]
    RefreshUnsupported,
    #[error("the Codex access token expires by the launch deadline")]
    AccessTokenExpiresBeforeDeadline,
    #[error("refreshable Codex auth has no verified ChatGPT account identity")]
    MissingAccount,
    #[error("Codex auth could not be prepared for access-only staging")]
    AccessOnlyStaging,
}

pub(super) fn has_refresh_token(bytes: &[u8]) -> bool {
    refresh_token(bytes).is_some_and(|token| !token.is_empty())
}

/// The audited Codex versions deserialize this field as a required String.
/// Keep the rest of the record, including API keys and account metadata.
pub(super) fn access_only_codex_auth(bytes: &[u8]) -> Result<Vec<u8>> {
    use serde_json::Value;

    #[derive(serde::Deserialize)]
    struct AuthFields {
        #[serde(rename = "tokens")]
        _tokens: Option<TokenFields>,
    }

    #[derive(serde::Deserialize)]
    struct TokenFields {
        #[serde(rename = "refresh_token")]
        _refresh_token: Option<serde::de::IgnoredAny>,
    }

    // Typed field deserialization rejects duplicate token fields before Value
    // can collapse them and obscure which credential must be excluded.
    serde_json::from_slice::<AuthFields>(bytes)
        .map_err(|_| CodexAuthLeaseFailure::AccessOnlyStaging)?;
    let mut auth: Value =
        serde_json::from_slice(bytes).map_err(|_| CodexAuthLeaseFailure::AccessOnlyStaging)?;
    let refresh = match auth
        .get_mut("tokens")
        .and_then(|tokens| tokens.get_mut("refresh_token"))
    {
        Some(Value::String(token)) => std::mem::take(token),
        Some(_) => return Err(CodexAuthLeaseFailure::AccessOnlyStaging.into()),
        None => String::new(),
    };
    let staged =
        serde_json::to_string(&auth).map_err(|_| CodexAuthLeaseFailure::AccessOnlyStaging)?;
    if staged.len() > MAX_PROMPT_BYTES {
        return Err(CodexAuthLeaseFailure::AccessOnlyStaging.into());
    }
    if !refresh.is_empty() {
        // The same serializer escapes every JSON string in the handoff. Refuse an
        // extra copy of the rotating credential anywhere in the staged record.
        let escaped = serde_json::to_string(&refresh)
            .map_err(|_| CodexAuthLeaseFailure::AccessOnlyStaging)?;
        if staged.contains(&escaped[1..escaped.len() - 1]) {
            return Err(CodexAuthLeaseFailure::AccessOnlyStaging.into());
        }
    }
    Ok(staged.into_bytes())
}

pub(super) fn access_only_codex_auth_for_deadline(
    bytes: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if !access_token_valid_through(bytes, SystemTime::now(), remaining) {
        return Err(CodexAuthLeaseFailure::AccessTokenExpiresBeforeDeadline.into());
    }
    access_only_codex_auth(bytes)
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
    (count < 6 && bits == 0).then_some(decoded)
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

/// Opens the source directory without following a replacement symlink.
fn open_source_directory(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .context("codex auth source directory open failed")
}

fn lock_source_directory(path: &Path) -> Result<fs::File> {
    use std::os::unix::io::AsRawFd;
    let directory = open_source_directory(path)?;
    // SAFETY: flock operates on a live file descriptor owned by this handle.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("codex auth source directory lock failed");
    }
    Ok(directory)
}

/// Writes `staged` to a newly created temporary file and renames it onto the
/// source, removing only that temporary file if a later step fails.
fn write_temp_and_rename(
    temp: &Path,
    source: &Path,
    staged: &[u8],
    verify_source: impl FnOnce() -> Result<()>,
) -> Result<()> {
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
        verify_source()?;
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
fn write_back_rotated_codex_auth(
    source: &Path,
    launch: &[u8],
    staged: &[u8],
    verify_source: impl FnOnce() -> Result<()>,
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
    write_temp_and_rename(&temp, source, staged, || {
        verify_source()?;
        if read_bounded_no_follow(source)? != launch {
            return Err(anyhow!(
                "codex auth source changed before write-back rename"
            ));
        }
        Ok(())
    })?;
    directory
        .sync_all()
        .context("codex auth source directory sync failed")?;
    Ok(CodexAuthWriteBack::Persisted)
}

/// Holds the stable sidecar before any authoritative source open. The sidecar
/// inode survives auth.json replacement, and a nonempty file fences unsettled
/// refreshes across process exits and restarts.
pub(super) struct LockedCodexAuthSource {
    home: PathBuf,
    lock: fs::File,
}

impl LockedCodexAuthSource {
    pub(super) fn enter(
        home: &Path,
        deadline: Instant,
        cancellation: &ProcessCancellation,
    ) -> Result<Option<Self>> {
        use std::os::unix::fs::OpenOptionsExt;

        check_auth_admission(deadline, cancellation)?;
        if !home.is_absolute() {
            return Err(CodexAuthValidationFailureCause::HomeNotAbsolute.into());
        }
        let home = match fs::canonicalize(home) {
            Ok(home) => home,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error)
                    .context(CodexAuthValidationFailureCause::HomeCanonicalizationFailed);
            }
        };
        ensure_trusted_codex_auth_home(&home)?;
        let path = home.join(CODEX_AUTH_LEASE_FILE);
        if !path_exists_without_following_links(&path)?
            && !path_exists_without_following_links(&home.join("auth.json"))?
        {
            return Ok(None);
        }
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .context("codex auth launch lock open failed")?;
        loop {
            check_auth_admission(deadline, cancellation)?;
            if set_launch_lock(&lock, libc::LOCK_EX | libc::LOCK_NB)? {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(Duration::from_millis(25)));
        }
        let source = Self { home, lock };
        source.verify_lock()?;
        Ok(Some(source))
    }

    fn verify_lock(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        ensure_trusted_codex_auth_home(&self.home)?;
        let current = self.home.join(CODEX_AUTH_LEASE_FILE).symlink_metadata()?;
        let held = self.lock.metadata()?;
        // SAFETY: geteuid has no preconditions and does not access Rust memory.
        let uid = unsafe { libc::geteuid() };
        ensure_trusted_codex_auth_file_metadata(&held, uid)
            .context("codex auth launch lock metadata check failed")?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(anyhow!("codex auth launch lock identity changed"));
        }
        Ok(())
    }

    pub(super) fn verify_auth(&self, auth: &ValidatedCodexAuth) -> Result<()> {
        if auth.path.parent() != Some(self.home.as_path()) {
            return Err(anyhow!("codex auth source changed during launch admission"));
        }
        self.verify_lock()?;
        auth.verify_source_unchanged()
    }

    pub(super) fn require_settled(&self) -> Result<()> {
        self.verify_lock()?;
        if self.lock.metadata()?.len() != 0 {
            return Err(CodexAuthLeaseFailure::Unsettled.into());
        }
        Ok(())
    }

    pub(super) fn recover_pending_refresh(&self, auth: &ValidatedCodexAuth) -> Result<()> {
        let length = self.lock.metadata()?.len();
        if length == 0 {
            return Ok(());
        }
        if length > MAX_PENDING_REFRESH_BYTES {
            return Err(CodexAuthLeaseFailure::Unsettled.into());
        }
        let mut record = vec![0; length as usize];
        self.lock.read_exact_at(&mut record, 0)?;
        serde_json::from_slice::<PendingRefresh>(&record)
            .ok()
            .and_then(|record| record.verify_replacement(&auth.bytes))
            .context(CodexAuthLeaseFailure::Unsettled)?;

        // Revalidate the current local or selected CAM authority and its exact
        // source bytes while still holding exclusive custody.
        if read_bounded_no_follow(&auth.path)? != auth.bytes {
            return Err(CodexAuthLeaseFailure::Unsettled.into());
        }
        self.verify_auth(auth)?;
        open_source_directory(&self.home)?
            .sync_all()
            .context("codex auth replacement directory sync failed")?;
        self.clear_pending_refresh()
    }

    fn clear_pending_refresh(&self) -> Result<()> {
        self.lock
            .set_len(0)
            .and_then(|()| self.lock.sync_all())
            .context("codex auth refresh fence could not be cleared")
    }
}

/// Holds exclusive custody until a verified access-only handoff or refresh settlement.
pub(super) struct CodexAuthLease {
    source: LockedCodexAuthSource,
    pub(super) refresh_account: bool,
}

impl CodexAuthLease {
    pub(super) fn bind(
        source: Option<LockedCodexAuthSource>,
        auth: &ValidatedCodexAuth,
        staged_home: Option<&Path>,
        proactive_refresh_supported: bool,
        deadline: Instant,
        cancellation: &ProcessCancellation,
    ) -> Result<Option<Self>> {
        let source = source.context("codex auth source appeared without a launch lock")?;
        source.verify_auth(auth)?;
        check_auth_admission(deadline, cancellation)?;
        source.recover_pending_refresh(auth)?;
        if !has_refresh_token(&auth.bytes) {
            return Ok(None);
        }
        if chatgpt_account(&auth.bytes).is_none() {
            return Err(CodexAuthLeaseFailure::MissingAccount.into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let refresh_account = codex_auth_refresh_due(
            &auth.bytes,
            SystemTime::now(),
            CODEX_AUTH_PROACTIVE_REFRESH_MARGIN.max(remaining),
        );
        if staged_home.is_none() {
            return Err(CodexAuthLeaseFailure::MissingCustody.into());
        }
        let mut lease = Self {
            source,
            refresh_account,
        };
        if refresh_account && !proactive_refresh_supported {
            lease.defer_refresh(auth, deadline)?;
        }
        Ok(Some(lease))
    }

    pub(super) fn defer_refresh(
        &mut self,
        auth: &ValidatedCodexAuth,
        deadline: Instant,
    ) -> Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !access_token_valid_through(&auth.bytes, SystemTime::now(), remaining) {
            return Err(CodexAuthLeaseFailure::RefreshUnsupported.into());
        }
        self.refresh_account = false;
        Ok(())
    }

    /// Release access-only custody once the caller accepts the verified payload.
    /// On the refresh path, arm the fence before handing off the original bytes.
    pub(super) fn prepare_target<T>(
        self,
        auth: &ValidatedCodexAuth,
        deadline: Instant,
        handoff: impl FnOnce(Vec<u8>) -> Result<T>,
    ) -> Result<(T, Option<Self>)> {
        if self.refresh_account {
            self.arm(auth)?;
            return Ok((handoff(auth.bytes.clone())?, Some(self)));
        }
        let bytes = access_only_codex_auth_for_deadline(&auth.bytes, deadline)?;
        self.source.verify_auth(auth)?;
        self.source.require_settled()?;
        let staged = handoff(bytes)?;
        drop(self);
        Ok((staged, None))
    }

    /// Persist the fence before the target can consume a refresh token. Drop
    /// releases only the lock. It never repairs credentials or clears the fence.
    fn arm(&self, auth: &ValidatedCodexAuth) -> Result<()> {
        self.source.verify_auth(auth)?;
        self.source.require_settled()?;
        let token = refresh_token(&auth.bytes)
            .filter(|token| !token.is_empty())
            .context(CodexAuthLeaseFailure::MissingAccount)?;
        let record = serde_json::to_vec(&PendingRefresh {
            version: 1,
            refresh_token_sha256: sha256_hex(token.as_bytes()),
            armed_at_unix_seconds: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs(),
        })?;
        self.source
            .lock
            .write_all_at(&record, 0)
            .and_then(|()| self.source.lock.sync_all())
            .context("codex auth refresh fence could not be persisted")?;
        open_source_directory(&self.source.home)?
            .sync_all()
            .context("codex auth refresh fence directory sync failed")
    }

    pub(super) fn finish(
        self,
        auth: &ValidatedCodexAuth,
        staged: Result<Option<Vec<u8>>>,
        target_may_have_run: bool,
    ) -> Result<()> {
        self.source.verify_auth(auth)?;
        if target_may_have_run {
            let staged = staged?
                .context("codex staged auth capture or containment could not be verified")?;
            // A refresh-capable target may have consumed the source token.
            // Require evidence of rotation regardless of the turn's outcome.
            if refresh_token(&staged) == refresh_token(&auth.bytes) {
                return Err(CodexAuthLeaseFailure::Unsettled.into());
            }
            match write_back_rotated_codex_auth(&auth.path, &auth.bytes, &staged, || {
                self.source.verify_auth(auth)
            })? {
                CodexAuthWriteBack::Unchanged => {}
                CodexAuthWriteBack::Persisted => tracing::info!(
                    actor = "mars-external-agent",
                    operation = "persist_rotated_codex_auth",
                    "persisted rotated codex auth"
                ),
                CodexAuthWriteBack::SourceChanged | CodexAuthWriteBack::NotApplicable => {
                    return Err(CodexAuthLeaseFailure::Unsettled.into());
                }
            }
        }
        self.source.clear_pending_refresh()
    }
}

fn access_token_valid_through(bytes: &[u8], now: SystemTime, remaining: Duration) -> bool {
    access_token_expiry(bytes)
        .is_none_or(|expiry| now.checked_add(remaining).is_some_and(|end| end < expiry))
}

fn refresh_token(bytes: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    Some(
        value
            .get("tokens")?
            .get("refresh_token")?
            .as_str()?
            .to_string(),
    )
}

fn path_exists_without_following_links(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("codex auth source path inspection failed"),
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

    use std::{
        collections::BTreeMap,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    use super::super::codex_app_server::{
        run_app_server_turn, AppServerApprovalPolicy, AppServerLimits, AppServerTurn,
        ContainedJsonLineTransport, TurnTerminalStatus,
    };
    use super::super::{
        admit_codex_launch_auth, codex_runtime_model_catalog_auth,
        process_run_error_definitely_before_process_start, set_injected_codex_auth_home_for_test,
        ExternalAgentCommand,
    };
    use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
    use crate::process_runner::{
        run_process, run_process_interactive, ContainmentBackend, ContainmentPolicy,
        EnvironmentMode, ProcessFailureEvidence, ProcessOutput, ProcessRunError, ProcessSpec,
        ProcessTreeEvidence, SideEffectConfinementEvidence, SideEffectConfinementProfileKind,
        StdinMode,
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

    fn trusted_source_fixture(bytes: &[u8]) -> Result<(tempfile::TempDir, PathBuf)> {
        let home = std::env::var_os("HOME").context("test runner HOME is required")?;
        let home = fs::canonicalize(home)?;
        ensure_trusted_codex_auth_home(&home)?;
        let dir = tempfile::Builder::new()
            .prefix("mars-auth-refresh-")
            .tempdir_in(home)?;
        let source = dir.path().join("auth.json");
        write_fixture_auth(&source, bytes)?;
        Ok((dir, source))
    }

    fn admit_fixture(
        home: &Path,
        staged_home: Option<&Path>,
        deadline: Instant,
        cancellation: &ProcessCancellation,
    ) -> Result<(Option<ValidatedCodexAuth>, Option<CodexAuthLease>)> {
        let spec = ExternalAgentCommand::codex_read_only_consultant(
            home.join("codex"),
            home,
            home.join("prompt"),
            home.join("log"),
            home.join("output"),
            REFRESH_TEST_TIMEOUT,
        );
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let previous = set_injected_codex_auth_home_for_test(Some(home.to_path_buf()));
        let result =
            admit_codex_launch_auth(&spec, staged_home, true, deadline, cancellation, &mut None);
        set_injected_codex_auth_home_for_test(previous);
        result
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
        let outcome = write_back_rotated_codex_auth(&source, &launch, &staged, || Ok(())).unwrap();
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
        let outcome = write_back_rotated_codex_auth(
            &source,
            &launch,
            &auth_bytes("acct-1", "new"),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::SourceChanged);
        assert_eq!(read_source(&source), other);
    }

    #[test]
    fn identical_or_api_key_auth_is_not_written() {
        let launch = auth_bytes("acct-1", "old");
        let (_dir, source) = source_with_auth(&launch);
        let outcome = write_back_rotated_codex_auth(&source, &launch, &launch, || Ok(())).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::Unchanged);
        assert_eq!(read_source(&source), launch);
        let api_launch =
            serde_json::to_vec(&serde_json::json!({"OPENAI_API_KEY": "sk-test"})).unwrap();
        let api_staged =
            serde_json::to_vec(&serde_json::json!({"OPENAI_API_KEY": "sk-other"})).unwrap();
        let outcome =
            write_back_rotated_codex_auth(&source, &api_launch, &api_staged, || Ok(())).unwrap();
        assert_eq!(outcome, CodexAuthWriteBack::NotApplicable);
        assert_eq!(read_source(&source), launch);
    }

    #[test]
    fn foreign_or_tokenless_staged_auth_is_refused() {
        let launch = auth_bytes("acct-1", "old");
        let (_dir, source) = source_with_auth(&launch);
        assert!(write_back_rotated_codex_auth(
            &source,
            &launch,
            &auth_bytes("acct-2", "new"),
            || Ok(())
        )
        .is_err());
        let tokenless = serde_json::to_vec(&serde_json::json!({"auth_mode": "chatgpt"})).unwrap();
        assert!(write_back_rotated_codex_auth(&source, &launch, &tokenless, || Ok(())).is_err());
        assert!(write_back_rotated_codex_auth(&source, &launch, b"not json", || Ok(())).is_err());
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
    fn production_admission_waits_before_opening_the_source() -> Result<()> {
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let cancellation = ProcessCancellation::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let existing = LockedCodexAuthSource::enter(dir.path(), deadline, &cancellation)?
            .context("fixture source lock missing")?;

        // While a publisher holds the lock, an incomplete source must never
        // be opened or validated by the waiting production admission path.
        fs::rename(&source, dir.path().join("old.json"))?;
        let error = admit_fixture(
            dir.path(),
            Some(dir.path()),
            Instant::now() + Duration::from_millis(50),
            &cancellation,
        )
        .err()
        .context("active source user must exclude admission")?;
        assert_eq!(
            error.downcast_ref::<CodexAuthAdmissionInterruption>(),
            Some(&CodexAuthAdmissionInterruption::TimedOut)
        );
        let cancelled = ProcessCancellation::new();
        cancelled.cancel();
        let error = admit_fixture(dir.path(), Some(dir.path()), deadline, &cancelled)
            .err()
            .context("cancelled source user must not enter")?;
        assert_eq!(
            error.downcast_ref::<CodexAuthAdmissionInterruption>(),
            Some(&CodexAuthAdmissionInterruption::Cancelled)
        );

        let rotated = jwt_auth_bytes("acct-1", "eyJleHAiOjQxMDI0NDQ4MDB9");
        write_fixture_auth(&source, &rotated)?;
        drop(existing);
        let (auth, lease) = admit_fixture(dir.path(), Some(dir.path()), deadline, &cancellation)?;
        assert_eq!(auth.context("fixture auth missing")?.bytes, rotated);
        assert!(!lease.context("fixture lease missing")?.refresh_account);
        Ok(())
    }

    #[test]
    fn a_symlink_cannot_supply_the_cross_process_lease() -> Result<()> {
        let launch = auth_bytes("acct-1", "old");
        let (dir, source) = trusted_source_fixture(&launch)?;
        std::os::unix::fs::symlink(&source, dir.path().join(CODEX_AUTH_LEASE_FILE))?;
        assert!(admit_fixture(
            dir.path(),
            Some(dir.path()),
            Instant::now() + Duration::from_secs(5),
            &ProcessCancellation::new(),
        )
        .is_err());
        assert_eq!(read_source(&source), launch);
        Ok(())
    }

    #[test]
    fn due_auth_without_staged_custody_is_refused() -> Result<()> {
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let error = admit_fixture(
            dir.path(),
            None,
            Instant::now() + Duration::from_secs(5),
            &ProcessCancellation::new(),
        )
        .err()
        .context("a refresh-capable launch needs private write-back custody")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::MissingCustody)
        ));
        assert_eq!(read_source(&source), launch);
        Ok(())
    }

    #[test]
    fn expired_auth_on_a_channel_without_proactive_refresh_is_refused() -> Result<()> {
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let staged_home = tempfile::tempdir_in(dir.path())?;
        let cancellation = ProcessCancellation::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let locked = LockedCodexAuthSource::enter(dir.path(), deadline, &cancellation)?;
        let auth =
            ValidatedCodexAuth::load_from_home(dir.path())?.context("fixture auth missing")?;
        let error = CodexAuthLease::bind(
            locked,
            &auth,
            Some(staged_home.path()),
            false,
            deadline,
            &cancellation,
        )
        .err()
        .context("a channel without proactive refresh must refuse an expired credential")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::RefreshUnsupported)
        ));
        assert!(!staged_home.path().join("auth.json").exists());
        assert_eq!(read_source(&source), launch);
        Ok(())
    }

    #[test]
    fn access_only_fallback_requires_validity_beyond_the_launch_deadline() {
        let due = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let now = SystemTime::UNIX_EPOCH;
        assert!(codex_auth_refresh_due(
            &due,
            now,
            CODEX_AUTH_PROACTIVE_REFRESH_MARGIN
        ));
        assert!(access_token_valid_through(
            &due,
            now,
            Duration::from_millis(999)
        ));
        assert!(!access_token_valid_through(
            &due,
            now,
            Duration::from_secs(1)
        ));
    }

    #[test]
    fn access_only_handoff_rejects_known_expiry_even_without_a_refresh_token() -> Result<()> {
        let mut auth: serde_json::Value =
            serde_json::from_slice(&jwt_auth_bytes("acct-1", "eyJleHAiOjF9"))?;
        auth["tokens"]["refresh_token"] = serde_json::json!("");
        let error = access_only_codex_auth_for_deadline(
            &serde_json::to_vec(&auth)?,
            Instant::now() + Duration::from_secs(5),
        )
        .expect_err("known expired access token must be refused before staging");
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::AccessTokenExpiresBeforeDeadline)
        ));
        Ok(())
    }

    #[test]
    fn access_only_staging_preserves_api_keys_and_auth_metadata() -> Result<()> {
        let api = br#"{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-api-key","tokens":null}"#;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&access_only_codex_auth(api)?)?,
            serde_json::from_slice::<serde_json::Value>(api)?
        );
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjQxMDI0NDQ4MDB9");
        let mut expected: serde_json::Value = serde_json::from_slice(&launch)?;
        expected["tokens"]["refresh_token"] = serde_json::json!("");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&access_only_codex_auth(&launch)?)?,
            expected
        );
        Ok(())
    }

    #[test]
    fn failed_access_only_handoff_exposes_no_credential_and_leaves_no_fence() -> Result<()> {
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let secret = "synthetic-rotating-credential\"with-escape";
        let mut auth: serde_json::Value =
            serde_json::from_slice(&jwt_auth_bytes("acct-1", "eyJleHAiOjQxMDI0NDQ4MDB9"))?;
        auth["tokens"]["refresh_token"] = serde_json::json!(secret);
        auth["copied_credential"] = serde_json::json!(secret);
        let launch = serde_json::to_vec(&auth)?;
        let (dir, source) = trusted_source_fixture(&launch)?;
        let staged_home = tempfile::tempdir_in(dir.path())?;
        let cancellation = ProcessCancellation::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (auth, lease) = admit_fixture(
            dir.path(),
            Some(staged_home.path()),
            deadline,
            &cancellation,
        )?;
        let auth = auth.context("fixture auth missing")?;
        let lease = lease.context("fixture lease missing")?;
        assert!(!lease.refresh_account);
        assert!(!format!("{auth:?}").contains("synthetic-rotating-credential"));
        let error = lease
            .prepare_target(&auth, deadline, |bytes| {
                write_fixture_auth(&staged_home.path().join("auth.json"), &bytes)
            })
            .err()
            .context("a second copy of the credential must refuse staging")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::AccessOnlyStaging)
        ));
        assert!(!format!("{error:#}").contains("synthetic-rotating-credential"));
        assert!(!staged_home.path().join("auth.json").exists());
        assert_eq!(read_source(&source), launch);
        assert_eq!(
            fs::metadata(dir.path().join(CODEX_AUTH_LEASE_FILE))?.len(),
            0
        );

        let duplicates = br#"{"tokens":{"refresh_token":"synthetic-shadowed","refresh_token":""}}"#;
        assert!(access_only_codex_auth(duplicates).is_err());
        Ok(())
    }

    #[test]
    fn the_disposable_model_catalog_home_gets_no_refresh_token() -> Result<()> {
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let previous = set_injected_codex_auth_home_for_test(Some(dir.path().to_path_buf()));
        let catalog_auth = codex_runtime_model_catalog_auth(false, Duration::from_secs(5));
        set_injected_codex_auth_home_for_test(previous);
        assert!(catalog_auth?.is_none());
        assert_eq!(read_source(&source), launch);
        Ok(())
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
IFS= read -r auth < "$CODEX_HOME/auth.json" || [ -n "$auth" ]
case "$auth" in
    *'"refresh_token":"old"'*) expected_refresh=true ;;
    *'"refresh_token":""'*)
        expected_refresh=false
        case "$auth" in *'"old"'*|*'"rotated"'*) exit 20 ;; esac
        : > "$MOCK_ROOT/live-$MOCK_INDEX"
        ;;
    *) exit 21 ;;
esac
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
        [ "$expected_refresh" = true ] || exit 22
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
case "$expected_refresh:$auth" in
    true:*'"refresh_token":"rotated"'*|false:*'"refresh_token":""'*) ;;
    *) exit 18 ;;
esac
printf '{"id":%s,"result":{"thread":{"id":"thread-1"},"model":"mock","approvalPolicy":"never","approvalsReviewer":"user","activePermissionProfile":{"id":"mars_external_codex"},"cwd":"/workspace"}}\n' "$id"
request turn/start
printf '{"id":%s,"result":{"turn":{"id":"turn-1","status":"inProgress"}}}\n' "$((id + 1))"
printf '%s\n' '{"method":"turn/started","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"inProgress"}}}'
printf '%s\n' '{"method":"turn/completed","params":{"threadId":"thread-1","turn":{"id":"turn-1","status":"completed"}}}'
if [ "$expected_refresh" = false ]; then
    printf '%s\n' '{"tokens":{"refresh_token":"synthetic-child-only"}}' > "$CODEX_HOME/auth.json"
fi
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
    fn same_source_rotates_once_and_fresh_targets_overlap() -> Result<()> {
        let expired = jwt_auth_bytes("acct-1", "eyJleHAiOjF9"); // {"exp":1}
        let (root, source) = trusted_source_fixture(&expired)?;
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
        assert_eq!(live_access_only_targets(root), REFRESH_CALLERS - 1);
        assert_eq!(read_source(&source), rotated);
        Ok(())
    }

    fn live_access_only_targets(root: &Path) -> usize {
        (0..REFRESH_CALLERS)
            .filter(|index| root.join(format!("live-{index}")).is_file())
            .count()
    }

    #[test]
    fn refresh_process_worker() -> Result<()> {
        let Some(root) = std::env::var_os(REFRESH_ROOT_ENV).map(PathBuf::from) else {
            return Ok(());
        };
        let index = std::env::var(REFRESH_CALLER_ENV)?.parse::<usize>()?;
        assert!(index < REFRESH_CALLERS);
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
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let (auth, lease) =
            admit_fixture(&root, Some(staged_home.path()), deadline, &cancellation)?;
        let auth = auth.context("fixture auth missing")?;
        let lease = lease.context("fixture lease missing")?;
        let refresh_account = lease.refresh_account;
        let ((), lease) = lease.prepare_target(&auth, deadline, |bytes| {
            write_fixture_auth(&staged_home.path().join("auth.json"), &bytes)
        })?;
        assert_eq!(lease.is_some(), refresh_account);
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
            ("MOCK_INDEX".to_string(), index.to_string()),
        ])))
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_timeout(Some(deadline.saturating_duration_since(Instant::now())));
        let result = run_process_interactive(spec, &cancellation, |session| {
            if !refresh_account {
                // A fresh mock signals only after checking its own staged bytes.
                // Every fresh target must reach this point before any can turn.
                while live_access_only_targets(&root) < REFRESH_CALLERS - 1 {
                    if Instant::now() >= deadline || cancellation.is_cancelled() {
                        return Err("access-only fixture targets did not overlap".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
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
        if let Some(lease) = lease {
            lease.finish(&auth, capture_staged_codex_auth(staged_home.path()), true)?;
        }
        fs::write(root.join(format!("completed-{index}")), b"completed")?;
        Ok(())
    }

    #[test]
    fn refresh_fence_clears_only_for_proven_pre_release_refusals() -> Result<()> {
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let backend = ContainmentBackend::SystemdUserService;
        let profile = SideEffectConfinementProfileKind::ExternalCodex;
        let verified = ProcessFailureEvidence {
            stdout: Default::default(),
            stderr: Default::default(),
            process_tree: ProcessTreeEvidence::VerifiedEmpty(backend),
            side_effects: SideEffectConfinementEvidence::Verified(profile),
            process_error: None,
            stdin_error: None,
        };
        let pre_spawn_timeout = run_process(
            ProcessSpec::direct(
                "expired fixture budget",
                std::env::current_exe()?,
                [] as [&str; 0],
                ".",
                128,
            )
            .with_active_session_low_load()
            .with_timeout(Some(Duration::ZERO)),
        )
        .expect_err("the fixture budget must expire before spawn");
        assert!(matches!(
            &pre_spawn_timeout,
            ProcessRunError::SetupTimeout {
                phase: "preflight",
                ..
            }
        ));
        for (error, clears_fence) in [
            (
                ProcessRunError::pre_release_io_setup_for_test(verified.clone()),
                true,
            ),
            (
                ProcessRunError::pre_release_io_setup_for_test(ProcessFailureEvidence {
                    process_tree: ProcessTreeEvidence::Unverified(backend),
                    ..verified.clone()
                }),
                false,
            ),
            (
                ProcessRunError::pre_release_io_setup_for_test(ProcessFailureEvidence {
                    side_effects: SideEffectConfinementEvidence::Unverified(profile),
                    ..verified.clone()
                }),
                false,
            ),
            (
                ProcessRunError::pre_release_io_setup_for_test(ProcessFailureEvidence {
                    process_error: Some("fixture cleanup failure".to_string()),
                    ..verified.clone()
                }),
                false,
            ),
            (
                ProcessRunError::IoSetup {
                    label: "fixture target".to_string(),
                    command: "fixture".to_string(),
                    source: std::io::Error::other("fixture pre-release refusal"),
                },
                false,
            ),
            (pre_spawn_timeout, true),
            (
                ProcessRunError::pre_release_setup_timeout_for_test(verified.clone()),
                true,
            ),
            (
                ProcessRunError::pre_release_setup_timeout_for_test(ProcessFailureEvidence {
                    side_effects: SideEffectConfinementEvidence::Unverified(profile),
                    ..verified.clone()
                }),
                true,
            ),
            (
                ProcessRunError::pre_release_setup_timeout_for_test(ProcessFailureEvidence {
                    process_tree: ProcessTreeEvidence::Unverified(backend),
                    ..verified.clone()
                }),
                false,
            ),
            (
                ProcessRunError::pre_release_setup_timeout_for_test(ProcessFailureEvidence {
                    process_error: Some("fixture launcher cleanup failure".to_string()),
                    ..verified
                }),
                false,
            ),
            (
                ProcessRunError::SetupTimeout {
                    label: "fixture target".to_string(),
                    command: "fixture".to_string(),
                    phase: "agent lifecycle PID capture",
                    source: std::io::ErrorKind::TimedOut.into(),
                },
                false,
            ),
        ] {
            let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
            let (dir, source) = trusted_source_fixture(&launch)?;
            let staged = tempfile::tempdir_in(dir.path())?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let cancellation = ProcessCancellation::new();
            let (auth, lease) =
                admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation)?;
            let auth = auth.context("fixture auth missing")?;
            let lease = lease.context("fixture lease missing")?;
            let (staged_auth, lease) = lease.prepare_target(&auth, deadline, Ok)?;
            let lease = lease.context("fixture must arm the refresh fence")?;
            let target_may_have_run = !process_run_error_definitely_before_process_start(&error);
            let settlement = lease.finish(&auth, Ok(Some(staged_auth)), target_may_have_run);
            assert_eq!(settlement.is_ok(), clears_fence, "{error}");
            assert_eq!(read_source(&source), launch);

            let next = admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation);
            if clears_fence {
                assert!(next?.1.is_some());
            } else {
                let error = next.err().context("the source must remain fenced")?;
                assert!(matches!(
                    error.downcast_ref::<CodexAuthLeaseFailure>(),
                    Some(CodexAuthLeaseFailure::Unsettled)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn failed_write_back_fences_the_source_and_preserves_existing_files() -> Result<()> {
        let _socket = CamAuthoritySocketTestGuard::install(None);
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let cancellation = ProcessCancellation::new();
        let staged = tempfile::tempdir_in(dir.path())?;
        let (auth, lease) =
            admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation)?;
        let auth = auth.context("fixture auth missing")?;
        let lease = lease.context("fixture lease missing")?;
        let occupied = dir
            .path()
            .join(format!(".auth.json.mars-writeback-{}", std::process::id()));
        write_fixture_auth(&occupied, b"existing fixture data")?;
        lease.arm(&auth)?;
        let rotated = auth_bytes("acct-1", "rotated");
        assert!(lease.finish(&auth, Ok(Some(rotated)), true).is_err());
        let error = admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation)
            .err()
            .context("a subsequent caller must be fenced after uncertain write-back")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::Unsettled)
        ));
        assert_eq!(read_source(&source), launch);
        assert_eq!(read_source(&occupied), b"existing fixture data");
        Ok(())
    }

    #[test]
    fn pending_refresh_requires_a_different_credential_issued_after_the_fence() -> Result<()> {
        const STALE_CLAIMS: &str = "eyJpYXQiOjE3Mjk5OTk5OTksImV4cCI6NDEwMjQ0NDgwMH0";
        const FRESH_CLAIMS: &str = "eyJpYXQiOjE3MzAwMDAwMDEsImV4cCI6NDEwMjQ0NDgwMH0";
        let old_token = "synthetic-previous-refresh-credential";
        let make_credential = |refresh: &str, payload: &str| -> Result<Vec<u8>> {
            let mut credential: serde_json::Value =
                serde_json::from_slice(&jwt_auth_bytes("acct-1", payload))?;
            credential["tokens"]["refresh_token"] = serde_json::json!(refresh);
            credential["tokens"]["access_token"] =
                serde_json::json!(format!("eyJhbGciOiJSUzI1NiJ9.{payload}.c2ln"));
            Ok(serde_json::to_vec(&credential)?)
        };
        let launch = make_credential(old_token, STALE_CLAIMS)?;
        let (dir, source) = trusted_source_fixture(&launch)?;
        let staged = tempfile::tempdir_in(dir.path())?;
        let cancellation = ProcessCancellation::new();
        let admit = || {
            admit_fixture(
                dir.path(),
                Some(staged.path()),
                Instant::now() + Duration::from_secs(5),
                &cancellation,
            )
        };
        let (auth, lease) = admit()?;
        let lease = lease.context("fixture lease missing")?;
        lease.arm(&auth.context("fixture auth missing")?)?;
        drop(lease);

        let sidecar = dir.path().join(CODEX_AUTH_LEASE_FILE);
        let record = fs::read(&sidecar)?;
        assert!(!record
            .windows(old_token.len())
            .any(|window| window == old_token.as_bytes()));
        let mut pending: PendingRefresh = serde_json::from_slice(&record)?;
        assert_eq!(
            pending.refresh_token_sha256,
            sha256_hex(old_token.as_bytes())
        );
        // Fix the issuance boundary so the fixture needs no wall-clock delay.
        pending.armed_at_unix_seconds = 1_730_000_000;
        let record = serde_json::to_vec(&pending)?;
        let fresh = make_credential("synthetic-new-refresh-credential", FRESH_CLAIMS)?;
        for (evidence, credential) in [
            (record.as_slice(), make_credential(old_token, FRESH_CLAIMS)?),
            (
                record.as_slice(),
                make_credential("stale-token", STALE_CLAIMS)?,
            ),
            (
                record.as_slice(),
                make_credential("malformed-claims", "bm90LWpzb24")?,
            ),
            (record.as_slice(), auth_bytes("acct-1", "")),
            (b"pending\n", fresh.clone()),
            (&record[..record.len() - 1], fresh.clone()),
        ] {
            fs::write(&sidecar, evidence)?;
            fs::write(&source, credential)?;
            let error = admit().err().context("fixture fence must remain intact")?;
            assert!(matches!(
                error.downcast_ref::<CodexAuthLeaseFailure>(),
                Some(CodexAuthLeaseFailure::Unsettled)
            ));
            assert_eq!(fs::read(&sidecar)?, evidence);
        }

        fs::write(&sidecar, &record)?;
        fs::write(&source, &fresh)?;
        // A replacement seen under local authority cannot clear the fence if
        // the current policy requires a selected CAM account.
        let socket = CamAuthoritySocketTestGuard::install(None);
        let deadline = Instant::now() + Duration::from_secs(5);
        let locked = LockedCodexAuthSource::enter(dir.path(), deadline, &cancellation)?;
        let candidate = ValidatedCodexAuth::load_from_home(dir.path())?
            .context("replacement fixture auth missing")?;
        socket.set(Some(std::ffi::OsStr::new(
            "/nonexistent/mars-auth-test/socket",
        )));
        let error = CodexAuthLease::bind(
            locked,
            &candidate,
            Some(staged.path()),
            true,
            deadline,
            &cancellation,
        )
        .err()
        .context("a replacement under stale authority must be refused")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthValidationFailureCause>(),
            Some(CodexAuthValidationFailureCause::ManagedSelectionNotCarried)
        ));
        assert_eq!(fs::read(&sidecar)?, record);
        drop(socket);

        let (auth, lease) = admit()?;
        assert!(lease.is_some());
        assert_eq!(
            auth.context("reauthorized fixture auth missing")?.bytes,
            fresh
        );
        assert_eq!(fs::metadata(&sidecar)?.len(), 0);
        drop(lease);

        // Normal supervisor preflight reaches the catalog before any target
        // can run launch admission. Catalog recovery must keep auth private.
        fs::write(&sidecar, &record)?;
        let previous = set_injected_codex_auth_home_for_test(Some(dir.path().to_path_buf()));
        let catalog_auth = codex_runtime_model_catalog_auth(false, Duration::from_secs(1));
        set_injected_codex_auth_home_for_test(previous);
        assert!(catalog_auth?.is_none());
        assert_eq!(fs::metadata(&sidecar)?.len(), 0);
        Ok(())
    }

    #[test]
    fn scope_verification_failure_never_writes_back_and_keeps_the_fence() -> Result<()> {
        let socket = CamAuthoritySocketTestGuard::install(None);
        let launch = jwt_auth_bytes("acct-1", "eyJleHAiOjF9");
        let (dir, source) = trusted_source_fixture(&launch)?;
        let staged = tempfile::tempdir_in(dir.path())?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let cancellation = ProcessCancellation::new();
        let (auth, lease) =
            admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation)?;
        let auth = auth.context("fixture auth missing")?;
        let lease = lease.context("fixture lease missing")?;
        lease.arm(&auth)?;
        socket.set(Some(std::ffi::OsStr::new(
            "/nonexistent/mars-auth-test/socket",
        )));
        assert!(lease
            .finish(&auth, Ok(Some(auth_bytes("acct-1", "rotated"))), true)
            .is_err());
        assert_eq!(read_source(&source), launch);
        let error = admit_fixture(dir.path(), Some(staged.path()), deadline, &cancellation)
            .err()
            .context("the source must remain fenced after authorization changed")?;
        assert!(matches!(
            error.downcast_ref::<CodexAuthLeaseFailure>(),
            Some(CodexAuthLeaseFailure::Unsettled)
        ));
        Ok(())
    }
}
