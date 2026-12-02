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
        validate_lease_directory(data_dir, true)?;
        fsx::create_dir_all_private(data_dir)?;
        validate_lease_directory(data_dir, false)?;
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

fn validate_lease_directory(path: &Path, allow_missing: bool) -> Result<()> {
    use std::path::Component;

    if !path.is_absolute()
        || path
            .to_str()
            .is_none_or(|path| path.chars().any(char::is_control))
        || path.components().any(|part| {
            !matches!(
                part,
                Component::Prefix(_) | Component::RootDir | Component::Normal(_)
            )
        })
    {
        return Err(Error::AccountAuthorityBusy {
            reason: "catalog lease path must be an absolute, plain directory path".into(),
        });
    }

    // Inspect from the root, never through an unchecked symlink. Missing
    // components are created privately and the entire path is checked again.
    let ancestors: Vec<_> = path.ancestors().collect();
    for ancestor in ancestors.into_iter().rev() {
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if allow_missing && error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(fsx::io_at(ancestor, error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::AccountAuthorityBusy {
                reason: "catalog lease path has a symlink or non-directory component".into(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            if ancestor == path {
                // The leaf is stricter than its ancestors, including system temp.
                // SAFETY: geteuid has no preconditions.
                if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                    return Err(Error::AccountAuthorityBusy {
                        reason: "catalog lease directory must be private and owned by this user"
                            .into(),
                    });
                }
            } else {
                // Shared policy permits only this user or root, with a writable
                // exception solely for root-owned sticky directories like /tmp.
                super::reject_owner_and_mode(ancestor, &metadata).map_err(|_| {
                    Error::AccountAuthorityBusy {
                        reason: "catalog lease path has an untrusted owner or writable ancestor"
                            .into(),
                    }
                })?;
            }
        }
    }
    Ok(())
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

        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().canonicalize().unwrap().join("lease");
        let path = data.join("codex-model-catalog.lock");
        // SAFETY: only this isolated test child changes its process-wide umask.
        unsafe { libc::umask(0o002) };
        assert!(!path.exists());
        let lease = ModelCatalogLease::for_supervise(&data).unwrap();
        assert_eq!(
            fs::metadata(&data).unwrap().permissions().mode() & 0o7777,
            0o700
        );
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
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().canonicalize().unwrap().join("lease");
        fsx::create_dir_all_private(&data).unwrap();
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
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().canonicalize().unwrap().join("lease");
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
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().canonicalize().unwrap().join("lease");
        fsx::create_dir_all_private(&data).unwrap();
        let target = root.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, data.join("codex-model-catalog.lock")).unwrap();
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }

    #[test]
    fn nonprivate_leaf_is_refused_without_changing_permissions() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().canonicalize().unwrap().join("lease");
        fsx::create_dir_all_private(&data).unwrap();
        for mode in [0o755, 0o770, 0o777, 0o1777] {
            fs::set_permissions(&data, fs::Permissions::from_mode(mode)).unwrap();
            assert!(ModelCatalogLease::for_supervise(&data).is_err());
            assert!(ModelCatalogLease::for_refresh(&data).is_err());
            assert_eq!(
                fs::symlink_metadata(&data).unwrap().permissions().mode() & 0o7777,
                mode
            );
            assert!(!data.join("codex-model-catalog.lock").exists());
        }
    }

    #[test]
    fn symlink_directory_components_are_refused_without_creating_a_lease() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let target = root_path.join("target");
        fsx::create_dir_all_private(&target).unwrap();
        let link = root_path.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for path in [&link, &link.join("lease")] {
            assert!(ModelCatalogLease::for_refresh(path).is_err());
        }
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
    }

    #[test]
    fn nondirectory_and_writable_ancestors_are_refused() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ancestor = root.path().canonicalize().unwrap().join("ancestor");
        fs::write(&ancestor, b"unchanged").unwrap();
        let data = ancestor.join("lease");
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        assert_eq!(fs::read(&ancestor).unwrap(), b"unchanged");
        fs::remove_file(&ancestor).unwrap();
        fs::create_dir(&ancestor).unwrap();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ModelCatalogLease::for_refresh(&data).is_err());
        assert!(!data.exists());
        assert_eq!(
            fs::metadata(ancestor).unwrap().permissions().mode() & 0o7777,
            0o777
        );
    }
}
