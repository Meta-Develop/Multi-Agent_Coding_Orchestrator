//! Compatibility fence for supervisors launched before catalog leases existed.

use std::{fs, io::Read, path::Path};

use crate::error::{Error, Result};

fn busy() -> Error {
    Error::AccountAuthorityBusy {
        reason: "catalog refresh refuses a live or uncertain supervise run".into(),
    }
}

/// Inspect the existing lifecycle registry without creating or pruning it.
/// Call while holding the catalog lease, before touching the account or cache.
pub(crate) fn refuse_legacy_supervise(repo: &Path) -> Result<()> {
    // A standalone invocation may be outside the legacy run's repository.
    // Inspect same-user canonical supervisor commands as well as the local
    // registry; neither HOME nor an explicit account directory scopes this fence.
    #[cfg(not(test))]
    refuse_live_supervise_processes(Path::new("/proc"))?;
    refuse_legacy_registry(repo)
}

fn refuse_legacy_registry(repo: &Path) -> Result<()> {
    let repo = repo.canonicalize()?;
    let root = repo
        .ancestors()
        .find(|path| path.join(".git").exists())
        .unwrap_or(&repo);
    for path in [".mars/agents/registry.json", ".maco/agents/registry.json"] {
        refuse_registry_file(&root.join(path))?;
    }
    Ok(())
}

fn refuse_registry_file(path: &Path) -> Result<()> {
    let bytes = match read_existing(path, 8 * 1024 * 1024)? {
        Some(bytes) => bytes,
        None => return Ok(()),
    };
    let state: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| busy())?;
    if state.get("version").and_then(|value| value.as_u64()) != Some(1) {
        return Err(busy());
    }
    let records = state
        .get("processes")
        .and_then(|value| value.as_array())
        .ok_or_else(busy)?;
    if records.len() > 4096 {
        return Err(busy());
    }
    for record in records {
        let role = record
            .get("role")
            .and_then(|value| value.as_str())
            .ok_or_else(busy)?;
        if !matches!(role, "supervise" | "autopilot") {
            continue;
        }
        let pid = record
            .get("pid")
            .and_then(|value| value.as_u64())
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid != 0)
            .ok_or_else(busy)?;
        let expected = record
            .get("process_start_time")
            .and_then(|value| value.as_str())
            .ok_or_else(busy)?;
        if !record_is_stale(pid, expected)? {
            return Err(busy());
        }
    }
    Ok(())
}

fn is_direct_run(args: &[&[u8]]) -> bool {
    // Match the top-level command slot after CliArgs' optional global state dir.
    match args {
        [b"run", ..] => true,
        [b"--state-dir", value, b"run", ..] => {
            !value.is_empty() && (!value.starts_with(b"-") || *value == b"-")
        }
        [option, b"run", ..] => option
            .strip_prefix(b"--state-dir=")
            .is_some_and(|value| !value.is_empty()),
        _ => false,
    }
}

fn refuse_live_supervise_processes(proc_root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    for entry in fs::read_dir(proc_root).map_err(|_| busy())? {
        let entry = entry.map_err(|_| busy())?;
        if entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }
        let metadata = match fs::metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(busy()),
        };
        if metadata.uid() != uid {
            continue;
        }
        let file = match fs::File::open(entry.path().join("cmdline")) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(busy()),
        };
        const MAX_COMMAND_BYTES: u64 = 256 * 1024;
        let mut bytes = Vec::new();
        file.take(MAX_COMMAND_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| busy())?;
        if bytes.len() as u64 > MAX_COMMAND_BYTES {
            return Err(busy());
        }
        let args: Vec<_> = bytes
            .strip_suffix(b"\0")
            .unwrap_or(&bytes)
            .split(|byte| *byte == 0)
            .collect();
        let Some(program) = args.first().and_then(|arg| std::str::from_utf8(arg).ok()) else {
            continue;
        };
        let name = Path::new(program)
            .file_name()
            .and_then(|name| name.to_str());
        if !matches!(name, Some("mars" | "maco" | "multi-agent-runtime-system")) {
            continue;
        }
        if is_direct_run(&args[1..])
            || args
                .windows(2)
                .any(|args| matches!(args[0], b"supervise" | b"autopilot") && args[1] == b"run")
        {
            return Err(busy());
        }
        // Normal intake can enter supervise without spelling `supervise run`.
        // Inspect its repository's canonical lifecycle state as well.
        let cwd = match fs::read_link(entry.path().join("cwd")) {
            Ok(cwd) => cwd,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(busy()),
        };
        let configured_repo = args
            .windows(2)
            .find(|args| args[0] == b"--repo")
            .map(|args| args[1])
            .or_else(|| args.iter().find_map(|arg| arg.strip_prefix(b"--repo=")));
        let repo = match configured_repo {
            Some(bytes) => cwd.join(std::str::from_utf8(bytes).map_err(|_| busy())?),
            None => cwd,
        };
        refuse_legacy_registry(&repo)?;
    }
    Ok(())
}

fn read_existing(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::OpenOptionsExt;

    // Reject unsafe ancestry before opening the existing, bounded document.
    if let Some(parent) = path.parent() {
        crate::providers::codex_cli::device_setup::validate_data_path(parent)?;
    }
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(busy()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() > limit
        || !super::lock::open_file_identity_matches_path(&file, path, "lifecycle snapshot")?
    {
        return Err(busy());
    }
    super::socket_path::reject_owner_and_mode(path, &metadata).map_err(|_| busy())?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(busy());
    }
    Ok(Some(bytes))
}

fn record_is_stale(pid: u32, expected: &str) -> Result<bool> {
    let prefix = format!("linux-v2:{pid}:");
    let (boot, ticks) = expected
        .strip_prefix(&prefix)
        .and_then(|suffix| suffix.split_once(':'))
        .ok_or_else(busy)?;
    let canonical_boot = boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        });
    if !canonical_boot
        || !ticks
            .parse::<u64>()
            .is_ok_and(|value| value.to_string() == ticks)
    {
        return Err(busy());
    }
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(_) => return Err(busy()),
    };
    let fields: Vec<_> = stat
        .rsplit_once(") ")
        .ok_or_else(busy)?
        .1
        .split_whitespace()
        .collect();
    if matches!(fields.first().copied(), Some("Z" | "X")) {
        return Ok(true);
    }
    let observed_ticks = fields.get(19).ok_or_else(busy)?;
    let observed_boot =
        fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| busy())?;
    Ok(boot != observed_boot.trim() || ticks != *observed_ticks)
}

#[cfg(test)]
pub(crate) fn seed_live_registry(repo: &Path) -> std::path::PathBuf {
    let pid = std::process::id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let ticks = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap();
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let path = repo.join(".mars/agents/registry.json");
    crate::fsx::create_dir_all_private(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "version": 1, "processes": [{ "role": "supervise", "pid": pid,
                "process_start_time": format!("linux-v2:{pid}:{}:{ticks}", boot.trim()) }]
        }))
        .unwrap(),
    )
    .unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_registry_refuses_live_and_uncertain_without_pruning() {
        let root = tempfile::tempdir().unwrap();
        assert!(refuse_legacy_supervise(root.path()).is_ok());
        let path = seed_live_registry(root.path());
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            refuse_legacy_supervise(root.path()),
            Err(Error::AccountAuthorityBusy { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        let retained = root.path().join(".maco");
        fs::rename(root.path().join(".mars"), &retained).unwrap();
        let retained_path = retained.join("agents/registry.json");
        assert!(matches!(
            refuse_legacy_supervise(root.path()),
            Err(Error::AccountAuthorityBusy { .. })
        ));
        let empty_registry = br#"{"version":1,"processes":[]}"#;
        crate::fsx::create_dir_all_private(path.parent().unwrap()).unwrap();
        fs::write(&path, empty_registry).unwrap();
        assert!(matches!(
            refuse_legacy_supervise(root.path()),
            Err(Error::AccountAuthorityBusy { .. })
        ));
        assert_eq!(fs::read(&retained_path).unwrap(), before);
        assert_eq!(fs::read(&path).unwrap().as_slice(), empty_registry);
        fs::write(&retained_path, b"malformed").unwrap();
        assert!(matches!(
            refuse_legacy_supervise(root.path()),
            Err(Error::AccountAuthorityBusy { .. })
        ));
        assert_eq!(fs::read(&retained_path).unwrap().as_slice(), b"malformed");
        assert!(record_is_stale(std::process::id(), "unsupported-incarnation").is_err());
    }

    #[test]
    fn canonical_supervisor_is_fenced_from_other_repositories() {
        let root = tempfile::tempdir().unwrap();
        let process = root.path().join("123");
        fs::create_dir(&process).unwrap();
        let cmdline = process.join("cmdline");
        for command in [
            b"/usr/bin/mars\0run\0plan.json\0".as_slice(),
            b"/usr/bin/mars\0--state-dir\0run\0run\0--from-goal\0goal.txt\0".as_slice(),
            b"/usr/bin/mars\0--state-dir=/state\0run\0plan.json\0".as_slice(),
            b"/usr/bin/mars\0supervise\0run\0--repo\0/other\0".as_slice(),
            b"/usr/bin/mars\0autopilot\0run\0".as_slice(),
            b"/usr/bin/maco\0supervise\0run\0".as_slice(),
            b"/usr/bin/maco\0autopilot\0run\0".as_slice(),
            b"/usr/bin/multi-agent-runtime-system\0supervise\0run\0".as_slice(),
        ] {
            fs::write(&cmdline, command).unwrap();
            assert!(
                matches!(
                    refuse_live_supervise_processes(root.path()),
                    Err(Error::AccountAuthorityBusy { .. })
                ),
                "{command:?}"
            );
        }
        for command in [
            b"/usr/bin/mars\0refresh-codex-models\0--account-id\0run\0".as_slice(),
            b"/usr/bin/mars\0inbox\0run\0".as_slice(),
            b"/usr/bin/mars\0--\0run\0plan.json\0".as_slice(),
            b"/usr/bin/mars\0--state-dir=/state\0--\0run\0".as_slice(),
            b"/usr/bin/mars\0--state-dir\0--\0run\0".as_slice(),
            b"/usr/bin/mars\0--state-dir\0run\0doctor\0".as_slice(),
            b"/usr/bin/mars\0--state-dir\0\0run\0".as_slice(),
            b"/usr/bin/mars\0--state-dir=\0run\0".as_slice(),
            b"/usr/bin/other\0run\0plan.json\0".as_slice(),
        ] {
            fs::write(&cmdline, command).unwrap();
            assert!(
                refuse_live_supervise_processes(root.path()).is_ok(),
                "{command:?}"
            );
        }
        let repo = root.path().join("other-repo");
        fs::create_dir(&repo).unwrap();
        std::os::unix::fs::symlink(&repo, process.join("cwd")).unwrap();
        let maco_intake = b"/usr/bin/maco\0--repo=.\0bounded instruction\0";
        fs::write(&cmdline, maco_intake).unwrap();
        assert!(refuse_live_supervise_processes(root.path()).is_ok());
        seed_live_registry(&repo);
        fs::write(&cmdline, b"/usr/bin/mars\0bounded instruction\0").unwrap();
        assert!(refuse_live_supervise_processes(root.path()).is_err());
        fs::rename(repo.join(".mars"), repo.join(".maco")).unwrap();
        fs::write(&cmdline, maco_intake).unwrap();
        assert!(matches!(
            refuse_live_supervise_processes(root.path()),
            Err(Error::AccountAuthorityBusy { .. })
        ));
        fs::remove_file(&cmdline).unwrap();
        assert!(refuse_live_supervise_processes(root.path()).is_ok());
    }
}
