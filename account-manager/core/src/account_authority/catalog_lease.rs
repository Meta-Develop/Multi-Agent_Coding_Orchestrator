//! Cross-process exclusion between supervised runs and operator catalog refresh.

use std::{fs, path::Path};

use fs2::FileExt;

use crate::{
    error::{Error, Result},
    fsx,
};

use super::lock::{is_lock_contention, open_file_identity_matches_path, open_regular_lock_file};

/// Held for the whole supervise run, including gaps between child processes.
pub struct ModelCatalogLease {
    files: Vec<fs::File>,
}

impl ModelCatalogLease {
    pub fn for_supervise(data_dir: &Path) -> Result<Self> {
        Self::acquire(data_dir, false)
    }

    #[cfg(unix)]
    pub fn for_refresh(data_dir: &Path) -> Result<Self> {
        Self::acquire(data_dir, true)
    }

    fn acquire(data_dir: &Path, exclusive: bool) -> Result<Self> {
        // Kernel user identity, never HOME, XDG_DATA_HOME, or TMPDIR, names
        // the rendezvous shared by all repositories and account directories.
        #[cfg(not(test))]
        let global_dir = global_directory()?;
        // Unit fixtures are isolated; integration tests exercise the real
        // rendezvous across processes with different account environments.
        #[cfg(test)]
        let global_dir = data_dir.to_path_buf();
        let mut directories = vec![global_dir];
        if directories[0].as_path() != data_dir {
            directories.push(data_dir.to_path_buf());
        }
        let mut files = Vec::new();
        for directory in directories {
            files.push(Self::acquire_file(&directory, exclusive)?);
        }
        Ok(Self { files })
    }

    fn acquire_file(data_dir: &Path, exclusive: bool) -> Result<fs::File> {
        crate::providers::codex_cli::device_setup::validate_data_path(data_dir)?;
        fsx::create_dir_all_private(data_dir)?;
        crate::providers::codex_cli::device_setup::validate_data_path(data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(data_dir)?;
            // SAFETY: geteuid has no preconditions.
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(Error::AccountAuthorityBusy {
                    reason: "catalog lease directory must be private and owned by this user".into(),
                });
            }
        }
        let path = data_dir.join("codex-model-catalog.lock");
        let file = open_regular_lock_file(&path, "model catalog lease")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = file.metadata()?;
            // SAFETY: geteuid has no preconditions.
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() != 1
                || metadata.mode() & 0o7777 != 0o600
            {
                return Err(Error::AccountAuthorityBusy {
                    reason: "catalog lease file has unsafe ownership, links, or permissions".into(),
                });
            }
        }
        let result = if exclusive {
            FileExt::try_lock_exclusive(&file)
        } else {
            FileExt::try_lock_shared(&file)
        };
        result.map_err(|error| {
            if is_lock_contention(&error) {
                Error::AccountAuthorityBusy {
                    reason: "catalog refresh and live supervise runs are mutually exclusive".into(),
                }
            } else {
                fsx::io_at(&path, error)
            }
        })?;
        if !open_file_identity_matches_path(&file, &path, "model catalog lease")? {
            return Err(Error::AccountAuthorityBusy {
                reason: "model catalog lease changed during acquisition".into(),
            });
        }
        Ok(file)
    }
}

#[cfg(not(test))]
fn global_directory() -> Result<std::path::PathBuf> {
    #[cfg(unix)]
    {
        // macOS exposes /tmp through a symlink; use its canonical OS location.
        #[cfg(target_os = "macos")]
        let base = Path::new("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let base = Path::new("/tmp");
        // SAFETY: geteuid has no preconditions and ignores environment variables.
        let uid = unsafe { libc::geteuid() };
        Ok(base.join(format!("mars-codex-catalog-{uid}")))
    }
    #[cfg(not(unix))]
    {
        Err(Error::AccountAuthorityBusy {
            reason: "per-user catalog coordination is unsupported on this platform".into(),
        })
    }
}

impl Drop for ModelCatalogLease {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = FileExt::unlock(file);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn permissive_umask_creates_reusable_private_lock() {
        const CHILD_ENV: &str = "CAM_CATALOG_LEASE_UMASK_TEST_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "account_authority::catalog_lease::tests::permissive_umask_creates_reusable_private_lock",
                    "--nocapture",
                ])
                .env(CHILD_ENV, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "child failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("umask regression completed"));
            return;
        }

        // SAFETY: only this isolated test child changes its process-wide umask.
        unsafe { libc::umask(0o002) };
        let root = tempfile::tempdir().unwrap();
        let data = root.path().canonicalize().unwrap();
        let path = data.join("codex-model-catalog.lock");
        assert!(!path.exists());
        let lease = ModelCatalogLease::for_supervise(&data).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        drop(lease);
        drop(ModelCatalogLease::for_refresh(&data).unwrap());
        drop(ModelCatalogLease::for_supervise(&data).unwrap());
        assert_eq!(fs::read_dir(&data).unwrap().count(), 1);
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        println!("umask regression completed");
    }

    #[test]
    fn existing_nonprivate_lease_is_refused_without_changing_permissions() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().canonicalize().unwrap();
        let path = data.join("codex-model-catalog.lock");
        fs::write(&path, b"").unwrap();
        for mode in [0o640, 0o644, 0o664, 0o604, 0o660, 0o1600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ModelCatalogLease::for_supervise(&data).is_err());
            assert!(ModelCatalogLease::for_refresh(&data).is_err());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ModelCatalogLease::for_refresh(&data).is_ok());
    }

    #[test]
    fn runs_share_but_refresh_excludes_runs_and_other_refreshes() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().canonicalize().unwrap();
        let first = ModelCatalogLease::for_supervise(&data).unwrap();
        let second = ModelCatalogLease::for_supervise(&data).unwrap();
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        drop(first);
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        drop(second);
        let refresh = ModelCatalogLease::for_refresh(&data).unwrap();
        assert!(ModelCatalogLease::for_supervise(&data).is_err());
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        drop(refresh);
        assert!(ModelCatalogLease::for_supervise(&data).is_ok());
    }

    #[test]
    fn symlink_lease_is_refused_without_touching_target() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, root.path().join("codex-model-catalog.lock")).unwrap();
        assert!(ModelCatalogLease::for_refresh(root.path()).is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }
}
