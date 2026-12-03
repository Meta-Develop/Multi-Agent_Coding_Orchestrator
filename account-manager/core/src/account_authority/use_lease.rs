//! Cross-process shared leases for active use of a frozen selection binding.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use fs2::FileExt;

use crate::error::{Error, Result};
use crate::fsx;
use crate::model::StoredAccountMetadata;

use super::binding::SelectedAccountBinding;
use super::document::metadata_write_error;
use super::incarnation::validate_account_incarnation;
use super::lock::{is_lock_contention, open_file_identity_matches_path, open_regular_lock_file};

/// RAII shared lease on the exact account incarnation named by a selection binding.
pub struct SelectedUseLease {
    file: fs::File,
}

/// Shared cross-process guard for an in-flight pending-account login on one exact
/// incarnation. Uses the same on-disk lease machinery as [`SelectedUseLease`].
pub struct PendingLoginLease {
    _lease: SelectedUseLease,
}

/// Identity frozen when a pending login lease is acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLoginBinding {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
}

impl PendingLoginLease {
    pub(crate) fn acquire_while_registry_files_held(
        metadata_path: &Path,
        binding: &PendingLoginBinding,
    ) -> Result<Self> {
        let selected = SelectedAccountBinding {
            provider_id: binding.provider_id.clone(),
            account_id: binding.account_id.clone(),
            account_incarnation: binding.account_incarnation.clone(),
            selection_revision: 0,
        };
        SelectedUseLease::acquire_while_registry_held(metadata_path, &selected)
            .map(|lease| Self { _lease: lease })
    }
}

impl SelectedUseLease {
    /// Acquire a shared lease after the caller already holds the registry lock.
    pub(crate) fn acquire_while_registry_held(
        metadata_path: &Path,
        binding: &SelectedAccountBinding,
    ) -> Result<Self> {
        Self::acquire(metadata_path, binding, false)
    }

    pub(crate) fn acquire_exclusive_while_registry_held(
        metadata_path: &Path,
        binding: &SelectedAccountBinding,
    ) -> Result<Self> {
        Self::acquire(metadata_path, binding, true)
    }

    fn acquire(
        metadata_path: &Path,
        binding: &SelectedAccountBinding,
        exclusive: bool,
    ) -> Result<Self> {
        let path = use_lock_path(metadata_path, binding)?;
        if let Some(parent) = path.parent() {
            fsx::create_dir_all_private(parent)?;
        }
        let file = open_or_create_use_lock_file(&path)?;
        let result = if exclusive {
            FileExt::try_lock_exclusive(&file)
        } else {
            FileExt::lock_shared(&file)
        };
        result.map_err(|source| {
            if is_lock_contention(&source) {
                Error::AccountAuthorityBusy {
                    reason: format!(
                        "account `{}` is already mutating under an exclusive authority lock",
                        binding.account_id
                    ),
                }
            } else {
                fsx::io_at(&path, source)
            }
        })?;
        if !open_file_identity_matches_path(&file, &path, "account use lease")? {
            return Err(metadata_write_error(
                &binding.provider_id,
                "account use lease was replaced during acquisition",
            ));
        }
        Ok(Self { file })
    }
}

impl Drop for SelectedUseLease {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn open_or_create_use_lock_file(path: &Path) -> Result<fs::File> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => Ok(file),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            open_regular_lock_file(path, "account use lease")
        }
        Err(source) => Err(fsx::io_at(path, source)),
    }
}

pub(crate) fn use_lock_path(
    metadata_path: &Path,
    binding: &SelectedAccountBinding,
) -> Result<PathBuf> {
    validate_account_incarnation(&binding.account_incarnation)?;
    if !account_id_is_safe_in_use_lease(&binding.provider_id)
        || !account_id_is_safe_in_use_lease(&binding.account_id)
    {
        return Err(metadata_write_error(
            &binding.provider_id,
            "use lock components are not path-safe",
        ));
    }
    let base = metadata_path
        .parent()
        .map(|parent| parent.join("stored-account-use-locks"))
        .unwrap_or_else(|| PathBuf::from("stored-account-use-locks"));
    let file_name = format!(
        "{}__{}__{}.lock",
        binding.provider_id, binding.account_id, binding.account_incarnation
    );
    if file_name.contains('/') || file_name.contains('\\') {
        return Err(metadata_write_error(
            &binding.provider_id,
            "use lock file name is not path-safe",
        ));
    }
    Ok(base.join(file_name))
}

pub(crate) fn use_lock_dir(metadata_path: &Path) -> PathBuf {
    metadata_path
        .parent()
        .map(|parent| parent.join("stored-account-use-locks"))
        .unwrap_or_else(|| PathBuf::from("stored-account-use-locks"))
}

/// Validate lease state without preventing changes to future selection.
pub(crate) fn validate_provider_use_leases(metadata_path: &Path, provider_id: &str) -> Result<()> {
    check_provider_use_leases(metadata_path, provider_id, None)
}

/// Refuse material mutations only for the exact leased account incarnation.
/// The caller must hold the registry lock through the metadata mutation.
pub(crate) fn refuse_account_authority_mutations(
    metadata_path: &Path,
    account: &StoredAccountMetadata,
) -> Result<()> {
    check_provider_use_leases(
        metadata_path,
        &account.provider_id,
        Some((&account.id, &account.account_incarnation)),
    )
}

fn check_provider_use_leases(
    metadata_path: &Path,
    provider_id: &str,
    mutation_target: Option<(&str, &str)>,
) -> Result<()> {
    if !account_id_is_safe_in_use_lease(provider_id) {
        return Err(metadata_write_error(
            provider_id,
            "provider id is not path-safe",
        ));
    }
    let directory = use_lock_dir(metadata_path);
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(metadata_write_error(
                provider_id,
                "account use lock directory is unsafe",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fsx::io_at(&directory, error)),
    }
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) => return Err(fsx::io_at(&directory, error)),
    };
    let prefix = format!("{provider_id}__");
    for entry in entries {
        let entry = entry.map_err(|error| fsx::io_at(&directory, error))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(prefix.as_str()) || !name.ends_with(".lock") {
            continue;
        }
        let identity = use_lock_identity(&name, provider_id).ok_or_else(|| {
            metadata_write_error(provider_id, "account use lock file name is malformed")
        })?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| fsx::io_at(&path, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(metadata_write_error(
                provider_id,
                "account use lock path is not a regular non-symlink file",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| fsx::io_at(&path, error))?;
        let probe = FileExt::try_lock_exclusive(&file);
        if !open_file_identity_matches_path(&file, &path, "account use lease")? {
            return Err(metadata_write_error(
                provider_id,
                "account use lease was replaced during probe",
            ));
        }
        match probe {
            Ok(()) => {
                let _ = FileExt::unlock(&file);
            }
            Err(error) if is_lock_contention(&error) => {
                if mutation_target == Some(identity) {
                    return Err(Error::AccountAuthorityBusy {
                        reason: format!("account `{}` has an active account-use lease", identity.0),
                    });
                }
            }
            Err(error) => return Err(fsx::io_at(&path, error)),
        }
    }
    Ok(())
}

fn use_lock_identity<'a>(name: &'a str, provider_id: &str) -> Option<(&'a str, &'a str)> {
    let stem = name.strip_suffix(".lock").unwrap_or(name);
    let mut parts = stem.splitn(3, "__");
    let file_provider = parts.next()?;
    let account_id = parts.next()?;
    let incarnation = parts.next()?;
    (file_provider == provider_id
        && account_id_is_safe_in_use_lease(account_id)
        && validate_account_incarnation(incarnation).is_ok())
    .then_some((account_id, incarnation))
}

pub(crate) fn account_id_is_safe_in_use_lease(account_id: &str) -> bool {
    !account_id.is_empty()
        && account_id.len() <= 128
        && !account_id.contains("..")
        && !account_id.contains('/')
        && !account_id.contains('\\')
        && account_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_authority::binding::SelectedAccountBinding;

    #[test]
    fn use_lock_path_rejects_noncanonical_incarnation() {
        let binding = SelectedAccountBinding {
            provider_id: "gemini-cli".to_string(),
            account_id: "work".to_string(),
            account_incarnation: "../escape".to_string(),
            selection_revision: 1,
        };
        assert!(use_lock_path(Path::new("/tmp/stored-accounts.json"), &binding).is_err());
    }
}
