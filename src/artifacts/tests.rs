use super::*;
#[cfg(unix)]
use crate::worktree::WorktreeCreateOptions;
use crate::worktree::WorktreeManager;
use git2::{Oid, Signature};
use tempfile::TempDir;

#[cfg(target_os = "linux")]
fn artifact_quarantine_snapshot(root: &SafeRoot) -> Result<Vec<u8>> {
    fn visit(path: &Path, entries: &mut BTreeMap<PathBuf, Value>) -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let metadata = fs::symlink_metadata(path)?;
        let contents = if metadata.is_file() {
            fs::read(path)?
        } else {
            Vec::new()
        };
        entries.insert(
            path.to_path_buf(),
            serde_json::json!({
                "device": metadata.dev(), "inode": metadata.ino(),
                "mode": metadata.mode(), "owner": metadata.uid(), "group": metadata.gid(),
                "links": metadata.nlink(), "length": metadata.len(),
                "modified": [metadata.mtime(), metadata.mtime_nsec()],
                "changed": [metadata.ctime(), metadata.ctime_nsec()], "contents": contents,
            }),
        );
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                visit(&entry?.path(), entries)?;
            }
        }
        Ok(())
    }

    let mut entries = BTreeMap::new();
    visit(root.path(), &mut entries)?;
    serde_json::to_vec(&entries).context("serialize quarantine snapshot")
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_recovers_preparation_proofs_at_the_same_coordinate() -> Result<()> {
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "partial sentinel",
        "after sentinel sync",
    ] {
        let (_temp, repo) = committed_repo();
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("legacy-preparation-retry")?;
        let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let repository = discover_artifact_repository(&repo)?;
        assert!(control_family_root(&repository, family.into(), false)?.is_none());
        let root = open_existing_run_root(&repository, family)?;
        let source = root.bind_existing_direct_child_directory(run_id.as_str())?;
        let coordinate = retention_item_quarantine_name(run_id.as_str(), source.identity())?;
        assert_eq!(
            coordinate,
            retention_item_quarantine_name(run_id.as_str(), source.identity())?
        );
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::interrupt_quarantine_container_preparation(phase);
        assert!(prune_runs(&repo, family, 0, false).is_err(), "{phase}");
        let quarantine = open_or_create_quarantine(&root)?;
        let before = quarantine.direct_child_names_bounded(8)?;
        let has_container = matches!(
            phase,
            "after mkdir" | "partial sentinel" | "after sentinel sync"
        );
        assert_eq!(
            quarantine.direct_child_exists(&coordinate)?,
            has_container,
            "{phase}"
        );
        assert_eq!(before.len(), 1 + usize::from(has_container));
        assert!(root.direct_child_exists(run_id.as_str())?);
        // Partial authorizations may fail closed during inventory, but scans
        // must never repair or delete them without the family lock.
        let _ = scan_registered_finalization_markers(&repository, None);
        assert_eq!(quarantine.direct_child_names_bounded(8)?, before);
        assert_eq!(
            prune_runs(&repo, family, 0, false)?.deleted_count,
            1,
            "{phase}"
        );
        assert!(!root.direct_child_exists(run_id.as_str())?);
        assert!(quarantine.is_empty()?, "{phase}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_recovers_terminal_preparation_proofs() -> Result<()> {
    for phase in [
        "after proof creation",
        "partial proof",
        "after authorization",
        "after mkdir",
        "after sentinel creation",
        "partial sentinel",
        "after sentinel sync",
    ] {
        let (_temp, repo) = committed_repo();
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("legacy-terminal-preparation")?;
        let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let repository = discover_artifact_repository(&repo)?;
        assert!(control_family_root(&repository, family.into(), false)?.is_none());
        let root = open_existing_run_root(&repository, family)?;
        let source = root.bind_existing_direct_child_directory(run_id.as_str())?;
        let coordinate = retention_item_quarantine_name(run_id.as_str(), source.identity())?;
        let terminal = crate::safe_state::quarantined_direct_child_cleanup_name(
            &coordinate,
            source.identity(),
        )?;
        let quarantine = open_or_create_quarantine(&root)?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::quarantine_directory_between(
            &root,
            OsStr::new(run_id.as_str()),
            &quarantine,
            &coordinate,
            source.identity(),
        )?;
        crate::safe_state::interrupt_quarantine_container_preparation(phase);
        let error = crate::safe_state::remove_quarantined_direct_child_tree(
            &quarantine,
            &coordinate,
            source.identity(),
            TreeLinkPolicy::RejectLinksAndSpecialFiles,
        )
        .expect_err("interrupt terminal wrapper preparation");
        assert!(format!("{error:#}").contains(phase));
        assert!(!root.direct_child_exists(run_id.as_str())?);
        assert!(quarantine.direct_child_exists(&coordinate)?);
        assert_eq!(
            quarantine.direct_child_exists(&terminal)?,
            matches!(
                phase,
                "after mkdir"
                    | "after sentinel creation"
                    | "partial sentinel"
                    | "after sentinel sync"
            )
        );
        let before = artifact_quarantine_snapshot(&quarantine)?;
        // Inventory may refuse a partial authorization, but cannot repair it.
        let _ = scan_registered_finalization_markers(&repository, None);
        let _ = prune_runs(&repo, family, 0, true);
        assert_eq!(
            artifact_quarantine_snapshot(&quarantine)?,
            before,
            "{phase}"
        );
        assert_eq!(
            prune_runs(&repo, family, 0, false)?.deleted_count,
            0,
            "{phase}"
        );
        assert!(quarantine.is_empty()?, "{phase}");
        prune_runs(&repo, family, 0, false)?;
        assert!(quarantine.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_recovers_sentinel_bound_terminal_deletion() -> Result<()> {
    for phase in [
        "before move",
        "after move",
        "preceding container removed",
        "terminal missing",
        "terminal replaced",
    ] {
        let (_temp, repo) = committed_repo();
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("legacy-terminal-sentinel")?;
        finalize_private_test_run(&repo, family, &run_id, "consult");
        let repository = discover_artifact_repository(&repo)?;
        assert!(control_family_root(&repository, family.into(), false)?.is_none());
        let root = open_existing_run_root(&repository, family)?;
        let source = root.bind_existing_direct_child_directory(run_id.as_str())?;
        let coordinate = retention_item_quarantine_name(run_id.as_str(), source.identity())?;
        let terminal = crate::safe_state::quarantined_direct_child_cleanup_name(
            &coordinate,
            source.identity(),
        )?;
        let quarantine = open_or_create_quarantine(&root)?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        {
            let root_lock = BoundArtifactLock::acquire(&root, ROOT_LOCK_FILE)?;
            crate::safe_state::quarantine_directory_between(
                &root,
                OsStr::new(run_id.as_str()),
                &quarantine,
                &coordinate,
                source.identity(),
            )?;
            // Interrupt after the terminal sentinel is durable and its
            // preparation proof is gone, before Stage 1's payload moves.
            crate::safe_state::interrupt_after_quarantine_container_prepare();
            let error = crate::safe_state::remove_quarantined_direct_child_tree(
                &quarantine,
                &coordinate,
                source.identity(),
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )
            .expect_err("interrupt terminal preparation after proof removal");
            assert!(format!("{error:#}").contains("after durable quarantine container preparation"));
            root_lock.verify(&root)?;
        }
        assert_eq!(quarantine.direct_child_names_bounded(4)?.len(), 2);
        let preceding_path = quarantine.path().join(&coordinate);
        let terminal_path = quarantine.path().join(&terminal);
        // Retain the original inode even when modeling its replacement below.
        let _terminal_binding = SafeRoot::open_existing(&terminal_path)?;
        assert!(preceding_path.join("payload").is_dir());
        assert!(!terminal_path.join("payload").exists());
        if matches!(phase, "after move" | "preceding container removed") {
            // Model the next crash window without creating either proof.
            fs::rename(
                preceding_path.join("payload"),
                terminal_path.join("payload"),
            )?;
            if phase == "preceding container removed" {
                fs::remove_file(preceding_path.join(".mars-quarantine-container-v1"))?;
                fs::remove_dir(&preceding_path)?;
            }
        }
        let unverified = matches!(phase, "terminal missing" | "terminal replaced");
        if unverified {
            let sentinel_name = ".mars-quarantine-container-v1";
            let sentinel = fs::read(terminal_path.join(sentinel_name))?;
            fs::remove_file(terminal_path.join(sentinel_name))?;
            fs::remove_dir(&terminal_path)?;
            if phase == "terminal replaced" {
                let replacement = quarantine.reserve_direct_child_directory(&terminal)?;
                let replacement = SafeRoot::open_existing(replacement.path())?;
                crate::safe_state::AtomicStateWriter::write_direct(
                    &replacement,
                    sentinel_name,
                    &sentinel,
                )?;
            }
        }
        let before = artifact_quarantine_snapshot(&quarantine)?;
        assert!(ensure_quarantine_empty(&quarantine).is_err());
        let inspection = scan_registered_finalization_markers(&repository, None);
        let dry_run = prune_runs(&repo, family, 0, true);
        if phase == "terminal replaced" {
            assert!(inspection.is_err());
            assert!(dry_run.is_err());
        } else {
            assert_eq!(inspection?, 1);
            dry_run?;
        }
        assert_eq!(
            artifact_quarantine_snapshot(&quarantine)?,
            before,
            "{phase}"
        );
        let retry = prune_runs(&repo, family, 0, false);
        if unverified {
            if phase == "terminal replaced" {
                assert!(retry.is_err());
            } else {
                assert_eq!(retry?.deleted_count, 0);
            }
            assert!(ensure_quarantine_empty(&quarantine).is_err());
            assert!(preceding_path.join("payload").is_dir());
            assert_eq!(
                artifact_quarantine_snapshot(&quarantine)?,
                before,
                "{phase}"
            );
            continue;
        }
        assert_eq!(retry?.deleted_count, 0, "{phase}");
        assert!(quarantine.is_empty()?, "{phase}");
        assert!(!root.direct_child_exists(run_id.as_str())?);
        prune_runs(&repo, family, 0, false)?;
        assert!(quarantine.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_recovers_cleanup_proofs_even_without_an_inventory_item() -> Result<()> {
    for phase in [
        "sentinel unlinked",
        "first wrapper removed",
        "cleanup wrapper removed",
    ] {
        let (_temp, repo) = committed_repo();
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("legacy-cleanup-retry")?;
        let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let repository = discover_artifact_repository(&repo)?;
        assert!(control_family_root(&repository, family.into(), false)?.is_none());
        let root = open_existing_run_root(&repository, family)?;
        let source = root.bind_existing_direct_child_directory(run_id.as_str())?;
        let coordinate = retention_item_quarantine_name(run_id.as_str(), source.identity())?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        let after_rmdir = phase != "sentinel unlinked";
        crate::safe_state::interrupt_quarantine_container_cleanup(after_rmdir);
        assert!(prune_runs(&repo, family, 0, false).is_err());
        assert!(!root.direct_child_exists(run_id.as_str())?);
        let quarantine = open_or_create_quarantine(&root)?;
        if phase == "cleanup wrapper removed" {
            crate::safe_state::interrupt_quarantine_container_cleanup(true);
            assert!(crate::safe_state::remove_quarantined_direct_child_tree(
                &quarantine,
                &coordinate,
                source.identity(),
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )
            .is_err());
        }
        assert_eq!(quarantine.direct_child_exists(&coordinate)?, !after_rmdir);
        let before = quarantine.direct_child_names_bounded(8)?;
        assert_eq!(before.len(), if after_rmdir { 2 } else { 3 });
        let snapshot = artifact_quarantine_snapshot(&quarantine)?;
        if phase == "cleanup wrapper removed" {
            ensure_quarantine_empty(&quarantine)?;
        } else {
            assert!(ensure_quarantine_empty(&quarantine).is_err());
        }
        let marker_count = scan_registered_finalization_markers(&repository, None)?;
        assert_eq!(
            marker_count,
            usize::from(phase != "cleanup wrapper removed")
        );
        prune_runs(&repo, family, 0, true)?;
        assert_eq!(quarantine.direct_child_names_bounded(8)?, before);
        assert_eq!(artifact_quarantine_snapshot(&quarantine)?, snapshot);
        assert_eq!(prune_runs(&repo, family, 0, false)?.deleted_count, 0);
        assert!(quarantine.is_empty()?);
        prune_runs(&repo, family, 0, false)?;
        assert!(quarantine.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_retention_preparation_recovery_rejects_source_replacement() -> Result<()> {
    for phase in ["partial proof", "after authorization"] {
        let (_temp, repo) = committed_repo();
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("legacy-replaced-source")?;
        let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let repository = discover_artifact_repository(&repo)?;
        let root = open_existing_run_root(&repository, family)?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::interrupt_quarantine_container_preparation(phase);
        assert!(prune_runs(&repo, family, 0, false).is_err());
        let quarantine = open_or_create_quarantine(&root)?;
        let before = quarantine.direct_child_names_bounded(8)?;
        let proof_bytes = fs::read(quarantine.path().join(&before[0]))?;
        fs::rename(
            root.path().join(run_id.as_str()),
            root.path().join("retained-source"),
        )?;
        root.reserve_direct_child_directory(run_id.as_str())?;
        assert!(prune_runs(&repo, family, 0, false).is_err());
        assert_eq!(quarantine.direct_child_names_bounded(8)?, before);
        assert_eq!(fs::read(quarantine.path().join(&before[0]))?, proof_bytes);
        assert!(root.direct_child_exists(run_id.as_str())?);
        assert!(root.direct_child_exists("retained-source")?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retention_uses_exclusive_slots_when_noreplace_is_unsupported() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let run_id = RunId::new("slot-retention")?;
    let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
    writer.write_bytes(
        family.final_report_relative_path(),
        b"{}",
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    writer.finalize(family.final_report_relative_path(), false)?;
    let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
    assert_eq!(prune_runs(&repo, family, 0, false)?.deleted_count, 1);
    assert!(!run_dir(&repo, family, &run_id).exists());
    assert!(
        fs::read_dir(run_root(&repo, family).join(QUARANTINE_DIRECTORY))?
            .next()
            .is_none()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn quarantined_container_markers_still_block_replacement_key_epochs() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let run_id = RunId::new("slot-key-scope")?;
    let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "consult")?;
    writer.write_bytes(
        family.final_report_relative_path(),
        b"{}",
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    writer.finalize(family.final_report_relative_path(), false)?;
    let repository = discover_artifact_repository(&repo)?;
    let root = open_existing_run_root(&repository, family)?;
    let run = root.bind_existing_direct_child_directory(run_id.as_str())?;
    let quarantine = open_or_create_quarantine(&root)?;
    let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
    rename_bound_directory(
        &root,
        OsStr::new(run_id.as_str()),
        run.identity(),
        &quarantine,
        OsStr::new("quarantined-run"),
    )?;
    assert_eq!(scan_registered_finalization_markers(&repository, None)?, 1);
    let auth = repository_authenticator_key_only(&repo)?;
    fs::remove_file(
        auth.state_root()
            .path()
            .join(authentication_key_file_name()),
    )?;
    assert!(repository_auth_writer(&repo).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_markers_keep_optional_binding_fields_out_of_canonical_json() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let mut writer =
        ArtifactRunWriter::reserve(&repo, family, RunId::new("legacy-schema")?, "consult")?;
    writer.write_bytes(
        family.final_report_relative_path(),
        b"{}",
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    let binding = serde_json::to_value(writer.resume_binding()?)?;
    assert!(binding.get("control_placement").is_none());
    assert!(binding["files"][0].get("identity").is_none());
    let marker = writer.finalize(family.final_report_relative_path(), false)?;
    let json = serde_json::to_value(&marker)?;
    assert!(json.get("control_placement").is_none());
    assert!(json["files"][0].get("identity").is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn authentication_reopen_refuses_replaced_repository_binding_before_key_access() -> Result<()> {
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    git2::Repository::init(&first)?;
    git2::Repository::init(&second)?;
    let binding = discover_artifact_repository(&first)?;
    fs::rename(first.join(".git"), first.join("retained-git"))?;
    fs::rename(second.join(".git"), first.join(".git"))?;
    assert!(repository_authenticator_key_only_for(&binding).is_err());
    assert!(open_artifact_auth_writer(&binding).is_err());
    assert!(!first.join(".git/maco").exists());
    assert!(!first.join("retained-git/maco").exists());
    Ok(())
}

#[test]
fn sha256_matches_standard_vector() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn authenticated_file_read_refuses_its_own_poisoned_append_without_requiring_run_quiescence() {
    let (_temp, repo) = committed_repo();
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        RunId::new("authenticated-read-poison").unwrap(),
        "supervise",
    )
    .unwrap();
    let transcript = Path::new("logs/child-c.jsonl");
    let sibling = Path::new("logs/child-a.jsonl");
    for path in [transcript, sibling] {
        writer
            .write_bytes(
                path,
                b"completed\n",
                ArtifactFileDisposition::PrivateEvidence,
            )
            .unwrap();
    }
    // Even if disk bytes happen to match the old manifest, an unrecovered
    // append must not be treated as durable, authenticated evidence.
    writer.poisoned_appends.insert(transcript.to_path_buf());
    let error = writer.read_authenticated(transcript, 1024).unwrap_err();
    assert!(error.to_string().contains("poisoned"));
    assert!(writer.resume_binding().is_err());

    writer.poisoned_appends.remove(transcript);
    writer.poisoned_appends.insert(sibling.to_path_buf());
    assert_eq!(
        writer.read_authenticated(transcript, 1024).unwrap(),
        b"completed\n"
    );
    assert!(writer.resume_binding().is_err());
    let run = writer.run_dir().to_path_buf();
    let error = writer.finalize(transcript, false).unwrap_err();
    assert!(error.to_string().contains("poisoned append"));
    assert!(!run.join(FINALIZATION_MARKER).exists());
}

#[cfg(unix)]
#[test]
fn authenticated_file_read_preserves_private_path_and_writer_lock_custody() {
    use std::os::unix::fs::symlink;

    let (_temp, repo) = committed_repo();
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        RunId::new("authenticated-read-custody").unwrap(),
        "supervise",
    )
    .unwrap();
    let relative = Path::new("logs/child-c.jsonl");
    writer
        .write_bytes(
            relative,
            b"completed\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .unwrap();
    let path = writer.run_dir().join(relative);
    let parent = path.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(writer
        .read_authenticated(relative, 1024)
        .unwrap_err()
        .to_string()
        .contains("owner-private"));
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(writer
        .read_authenticated(relative, 1024)
        .unwrap_err()
        .to_string()
        .contains("owner-private"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let saved = parent.join("saved.jsonl");
    fs::rename(&path, &saved).unwrap();
    symlink(&saved, &path).unwrap();
    assert!(writer.read_authenticated(relative, 1024).is_err());
    fs::remove_file(&path).unwrap();
    fs::rename(saved, &path).unwrap();
    assert_eq!(
        writer.read_authenticated(relative, 1024).unwrap(),
        b"completed\n"
    );

    let lock_path = writer.run_dir().join(RUN_LOCK_FILE);
    fs::rename(&lock_path, writer.run_dir().join("saved.lock")).unwrap();
    fs::write(lock_path, b"replacement").unwrap();
    assert!(writer.read_authenticated(relative, 1024).is_err());
}

#[test]
fn supervisor_invocation_scratch_names_require_the_full_canonical_grammar() {
    let valid = [
        "incoming",
        "capture",
        "incoming-assignment-0001-attempt-01",
        "capture-assignment-12345-attempt-123",
        "incoming-assignment-0000-auditor",
        "capture-assignment-12345-auditor",
    ];
    for name in valid {
        assert!(
            is_supervisor_invocation_scratch_name(Path::new(name)),
            "canonical invocation scratch was rejected: {name}"
        );
    }

    let invalid = [
        "foreign-incoming",
        "incoming-extra",
        "capture-assignment-0001",
        "incoming-assignment-1-attempt-01",
        "incoming-assignment-0001-attempt-1",
        "incoming-assignment-00x1-attempt-01",
        "incoming-assignment-0001-attempt-01-extra",
        "capture-assignment-0001-auditor-extra",
    ];
    for name in invalid {
        assert!(
            !is_supervisor_invocation_scratch_name(Path::new(name)),
            "near-match invocation scratch was accepted: {name}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_supervisor_cleanup_preserves_foreign_leak_and_finalization_cause() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("supervisor-owned-and-foreign-scratch").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id,
        "mars-supervise",
    )
    .expect("reserve supervise writer");
    writer
        .write_json(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &serde_json::json!({"status":"failed"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write final report");
    let incoming = writer
        .create_supervisor_invocation_scratch_dir("incoming-assignment-0001-attempt-01")
        .expect("reserve incoming invocation scratch");
    let capture = writer
        .create_supervisor_invocation_scratch_dir("capture-assignment-0001-attempt-01")
        .expect("reserve capture invocation scratch");
    let foreign = writer
        .create_scratch_dir("incoming-assignment-0002-attempt-01")
        .expect("reserve canonical-named foreign scratch fixture");
    fs::write(foreign.path().join("sentinel"), b"preserve\n")
        .expect("write foreign scratch sentinel");
    let run = writer.run_dir().to_path_buf();

    assert_eq!(
        writer
            .discard_supervisor_invocation_scratches_after_quiescence(
                ArtifactScratchQuiescence::Verified,
            )
            .expect("discard verified-quiescent invocation scratches"),
        2
    );
    assert!(!incoming.path().exists());
    assert!(!capture.path().exists());
    assert_eq!(
        fs::read(foreign.path().join("sentinel")).expect("read preserved foreign sentinel"),
        b"preserve\n"
    );
    let resume_error = writer
        .resume_binding()
        .expect_err("canonical-named foreign scratch must block resume");
    assert_eq!(
        resume_error.to_string(),
        "artifact run is not at a resumable manifest boundary"
    );

    let error = writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect_err("foreign scratch must keep finalization fail closed");
    assert_eq!(
        error.to_string(),
        "artifact run has 1 outstanding scratch directory; discard every scratch tree before finalization"
    );
    assert!(!run.join(FINALIZATION_MARKER).exists());
}

#[cfg(target_os = "linux")]
#[test]
fn live_scratch_blocks_marker_and_discarded_scratch_finalizes_marker_last() {
    use std::os::unix::fs::symlink;

    let (temp, repo) = committed_repo();
    let blocked_run_id = RunId::new("scratch-live-blocked").expect("run id");
    let mut blocked = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        blocked_run_id.clone(),
        "autopilot",
    )
    .expect("reserve blocked writer");
    blocked
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write blocked report");
    let blocked_scratch = blocked
        .create_scratch_dir("incoming")
        .expect("reserve live scratch");
    fs::write(blocked_scratch.path().join("pending"), b"pending\n")
        .expect("write pending child output");
    let blocked_error = blocked
        .finalize("final-report.json", false)
        .expect_err("live scratch must block finalization");
    assert!(blocked_error.to_string().contains("outstanding scratch"));
    assert!(
        !run_dir(&repo, RunArtifactFamily::Autopilot, &blocked_run_id)
            .join(FINALIZATION_MARKER)
            .exists()
    );

    let run_id = RunId::new("scratch-discarded").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        run_id.clone(),
        "autopilot",
    )
    .expect("reserve writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write report");
    let scratch = writer
        .create_scratch_dir("incoming")
        .expect("reserve scratch");
    assert_eq!(mode(scratch.path()), 0o700);
    assert_eq!(
        identity_for_path(scratch.path()).expect("scratch identity"),
        *scratch.identity()
    );

    let sentinel = temp.path().join("external-sentinel");
    fs::write(&sentinel, b"keep\n").expect("write external sentinel");
    symlink(&sentinel, scratch.path().join("sentinel-link")).expect("scratch symlink");
    fs::hard_link(&sentinel, scratch.path().join("sentinel-hardlink")).expect("scratch hardlink");
    let fifo =
        CString::new(scratch.path().join("child-fifo").as_os_str().as_bytes()).expect("FIFO path");
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    let run = writer.run_dir().to_path_buf();
    writer
        .discard_scratch(&scratch)
        .expect("discard hostile child tree without following links");
    assert!(!scratch.path().exists());
    assert_eq!(fs::read(&sentinel).expect("read sentinel"), b"keep\n");
    assert!(!run.join(FINALIZATION_MARKER).exists());
    let finalization = writer
        .finalize("final-report.json", false)
        .expect("finalize after scratch discard");
    assert!(run.join(FINALIZATION_MARKER).exists());
    assert_eq!(finalization.files.len(), 1);
    assert_eq!(finalization.files[0].path, Path::new("final-report.json"));
    ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .expect("final marker authenticates the exact post-discard manifest");
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_names_manifest_overlap_and_count_are_bounded() {
    use std::os::unix::ffi::OsStringExt;

    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("scratch-validation").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Inbox, run_id, "inbox")
        .expect("reserve writer");
    let invalid = [
        PathBuf::new(),
        PathBuf::from("."),
        PathBuf::from("./incoming"),
        PathBuf::from("incoming/"),
        PathBuf::from("../incoming"),
        PathBuf::from("nested/incoming"),
        PathBuf::from("/absolute"),
        PathBuf::from(".artifact.lock"),
        PathBuf::from("contains space"),
        PathBuf::from("contains/slash"),
        PathBuf::from("x".repeat(MAX_ARTIFACT_SCRATCH_NAME_BYTES + 1)),
        PathBuf::from(std::ffi::OsString::from_vec(vec![0xff])),
    ];
    for name in invalid {
        assert!(
            writer.create_scratch_dir(&name).is_err(),
            "invalid scratch name was accepted: {}",
            name.display()
        );
    }
    assert!(writer.outstanding_scratches.is_empty());

    writer
        .write_bytes(
            "manifested/first.txt",
            b"first\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write nested manifested artifact");
    assert!(writer.create_scratch_dir("manifested").is_err());
    writer
        .write_bytes(
            "exact-name",
            b"manifested\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write exact manifested artifact");
    assert!(writer.create_scratch_dir("exact-name").is_err());

    let scratch = writer
        .create_scratch_dir("incoming")
        .expect("create valid scratch");
    assert!(writer
        .write_bytes(
            "incoming",
            b"overlap\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .is_err());
    assert!(writer
        .write_bytes(
            "incoming/nested.txt",
            b"overlap\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .is_err());
    writer.discard_scratch(&scratch).expect("discard scratch");

    let mut scratches = Vec::new();
    for index in 0..MAX_ARTIFACT_SCRATCH_DIRECTORIES {
        scratches.push(
            writer
                .create_scratch_dir(format!("scratch-{index}"))
                .expect("scratch within limit"),
        );
    }
    let limit_error = writer
        .create_scratch_dir("one-too-many")
        .expect_err("scratch count must be bounded");
    assert!(limit_error.to_string().contains("scratch-directory limit"));
    for scratch in &scratches {
        writer
            .discard_scratch(scratch)
            .expect("discard bounded scratch");
    }
    assert!(writer.outstanding_scratches.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_capability_is_run_bound_and_rebinding_fails_closed() {
    let (_temp, repo) = committed_repo();
    let run_a = RunId::new("scratch-capability-a").expect("run id");
    let run_b = RunId::new("scratch-capability-b").expect("run id");
    let mut writer_a =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Consult, run_a, "consult")
            .expect("reserve writer A");
    let mut writer_b =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Consult, run_b, "consult")
            .expect("reserve writer B");
    let scratch = writer_a
        .create_scratch_dir("incoming")
        .expect("reserve scratch A");

    let cross_error = writer_b
        .discard_scratch(&scratch)
        .expect_err("writer B must reject writer A capability");
    assert!(cross_error
        .to_string()
        .contains("different run reservation"));
    assert!(scratch.path().exists());

    let moved = writer_a.run_dir().join("moved-original");
    fs::rename(scratch.path(), &moved).expect("move original scratch inode");
    fs::create_dir(scratch.path()).expect("create substitute scratch");
    fs::write(scratch.path().join("substitute-sentinel"), b"keep\n")
        .expect("write substitute sentinel");
    let rebind_error = writer_a
        .discard_scratch(&scratch)
        .expect_err("rebound scratch name must fail closed");
    assert!(
        rebind_error.to_string().contains("no longer identifies")
            || rebind_error.to_string().contains("identity")
    );
    assert!(scratch.path().join("substitute-sentinel").exists());
    assert!(moved.exists());
    assert_eq!(writer_a.outstanding_scratches.len(), 1);

    fs::remove_dir_all(scratch.path()).expect("remove substitute");
    fs::rename(&moved, scratch.path()).expect("restore original binding");
    writer_a
        .discard_scratch(&scratch)
        .expect("discard restored original scratch");
    assert!(writer_a.outstanding_scratches.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_cleanup_depth_budget_failure_remains_tracked_and_resumes() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("scratch-depth-budget").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, run_id, "supervise")
            .expect("reserve writer");
    writer
        .write_json(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write final report");
    let scratch = writer
        .create_scratch_dir("incoming")
        .expect("reserve scratch");
    let mut nested = scratch.path().to_path_buf();
    for _ in 0..130 {
        nested.push("d");
        fs::create_dir(&nested).expect("create bounded-depth fixture");
    }

    let error = writer
        .discard_scratch(&scratch)
        .expect_err("over-depth tree must fail closed");
    assert!(format!("{error:#}").contains("maximum depth"));
    assert_eq!(writer.outstanding_scratches.len(), 1);
    assert!(!scratch.path().exists(), "source is durably quarantined");
    assert!(!writer.run_dir().join(FINALIZATION_MARKER).exists());

    let quarantine = quarantined_scratch_path(writer.run_dir(), scratch.identity())
        .expect("identity-bound scratch quarantine");
    fs::remove_dir_all(quarantine.join("d")).expect("shorten hostile tree for retry");
    writer
        .discard_scratch(&scratch)
        .expect("resume identity-bound quarantine cleanup");
    assert!(writer.outstanding_scratches.is_empty());
    writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect("finalize after resumed cleanup");
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_cleanup_refuses_mounted_descendant_when_mount_is_available() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("scratch-mount-boundary").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Consult, run_id, "consult")
            .expect("reserve writer");
    let scratch = writer
        .create_scratch_dir("incoming")
        .expect("reserve scratch");
    let mount_point = scratch.path().join("mounted-proc");
    fs::create_dir(&mount_point).expect("mount point");
    let source = CString::new("/proc").expect("mount source");
    let target = CString::new(mount_point.as_os_str().as_bytes()).expect("mount target");
    let mounted = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if mounted != 0 {
        writer
            .discard_scratch(&scratch)
            .expect("discard fixture when mount privilege is unavailable");
        return;
    }

    let mut guard = ScratchMountGuard {
        run: writer.run_dir().to_path_buf(),
        scratch_identity: scratch.identity().clone(),
        mount_name: "mounted-proc".to_string(),
        active: true,
    };
    let error = writer
        .discard_scratch(&scratch)
        .expect_err("mounted descendant must fail closed");
    assert!(format!("{error:#}").contains("filesystem boundary"));
    assert_eq!(writer.outstanding_scratches.len(), 1);
    guard.unmount().expect("detach test bind mount");
    writer
        .discard_scratch(&scratch)
        .expect("resume cleanup after mounted descendant is detached");
}

#[test]
fn scratch_cleanup_unsupported_platform_fallback_is_fail_closed() {
    let error = unsupported_artifact_scratch_cleanup()
        .expect_err("unsupported platforms must never use recursive path deletion");
    assert!(error.to_string().contains("unsupported on this platform"));
    assert!(error.to_string().contains("refusing recursive deletion"));
}

#[cfg(unix)]
#[test]
fn json_line_appends_remain_manifested_and_finalize() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("append-json-lines").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "supervise",
    )
    .expect("reserve writer");
    let path = Path::new("events/orchestration.jsonl");

    let first = writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"spawn","node":"worker-1"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("append first event");
    let second = writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"accept","node":"worker-1"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("append second event");
    let expected = concat!(
        "{\"kind\":\"spawn\",\"node\":\"worker-1\"}\n",
        "{\"kind\":\"accept\",\"node\":\"worker-1\"}\n"
    )
    .as_bytes();
    assert_eq!(
        fs::read(writer.run_dir().join(path)).expect("read journal"),
        expected
    );
    assert_eq!(
        first.bytes,
        u64::try_from(
            expected
                .iter()
                .position(|byte| *byte == b'\n')
                .expect("first line")
                + 1
        )
        .expect("first line length")
    );
    assert_eq!(
        second.bytes,
        u64::try_from(expected.len()).expect("journal length")
    );
    assert_eq!(second.sha256, sha256_hex(expected));
    assert_eq!(writer.total_bytes, second.bytes);
    assert_eq!(writer.files.get(path), Some(&second));

    writer
        .write_json(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &serde_json::json!({"status":"succeeded"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write final report");
    let finalization = writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect("finalize appended journal");
    let finalized_record = finalization
        .files
        .iter()
        .find(|record| record.path == path)
        .expect("journal record");
    assert_eq!(finalized_record, &second);

    let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
        .expect("open finalized run");
    let journal = reader.read(path).expect("read finalized journal");
    let records = journal
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).expect("valid JSONL record"))
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["kind"], "spawn");
    assert_eq!(records[1]["kind"], "accept");
}

#[cfg(unix)]
#[test]
fn write_bytes_rejects_disposition_change_without_mutation() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("write-disposition").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, run_id, "supervise")
            .expect("reserve writer");
    let path = Path::new("notes/private.txt");
    let first = writer
        .write_bytes(
            path,
            b"private evidence\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write private evidence");
    let before = fs::read(writer.run_dir().join(path)).expect("read before mismatch");

    let error = writer
        .write_bytes(
            path,
            b"now publishable\n",
            ArtifactFileDisposition::Publishable,
        )
        .expect_err("disposition change must fail");
    assert!(error.to_string().contains("cannot change file disposition"));
    assert_eq!(
        fs::read(writer.run_dir().join(path)).expect("read after mismatch"),
        before
    );
    assert_eq!(writer.files.get(path), Some(&first));
    assert_eq!(writer.total_bytes, first.bytes);

    let rewritten = writer
        .write_bytes(
            path,
            b"still private\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("same-disposition overwrite");
    assert_eq!(
        rewritten.disposition,
        ArtifactFileDisposition::PrivateEvidence
    );
    assert_eq!(
        fs::read(writer.run_dir().join(path)).expect("read same-disposition overwrite"),
        b"still private\n"
    );
}

#[cfg(unix)]
#[test]
fn json_line_append_rejects_disposition_change_without_mutation() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("append-disposition").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, run_id, "supervise")
            .expect("reserve writer");
    let path = Path::new("events/orchestration.jsonl");
    let first = writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"spawn"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("append first event");
    let before = fs::read(writer.run_dir().join(path)).expect("read before mismatch");

    let error = writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"accept"}),
            ArtifactFileDisposition::Publishable,
        )
        .expect_err("disposition change must fail");
    assert!(error.to_string().contains("cannot change file disposition"));
    assert_eq!(
        fs::read(writer.run_dir().join(path)).expect("read after mismatch"),
        before
    );
    assert_eq!(writer.files.get(path), Some(&first));
    assert_eq!(writer.total_bytes, first.bytes);
}

#[cfg(unix)]
#[test]
fn partial_json_line_append_is_completed_before_later_append_and_finalize() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("append-recovery").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "supervise",
    )
    .expect("reserve writer");
    let path = Path::new("events/orchestration.jsonl");
    set_artifact_append_fault(ArtifactAppendFaultPoint::PartialWrite);
    let error = writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"spawn","node":"worker-1"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect_err("injected partial write failure");
    assert!(error
        .to_string()
        .contains("injected partial artifact append"));
    writer
        .append_json_line(
            path,
            &serde_json::json!({"kind":"accept","node":"worker-1"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("append after recovered partial write");
    let journal = fs::read(writer.run_dir().join(path)).expect("read recovered journal");
    assert_eq!(
        journal,
        concat!(
            "{\"kind\":\"spawn\",\"node\":\"worker-1\"}\n",
            "{\"kind\":\"accept\",\"node\":\"worker-1\"}\n"
        )
        .as_bytes()
    );
    for line in journal
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        serde_json::from_slice::<Value>(line).expect("recovered JSONL line is complete");
    }
    let record = writer.files.get(path).expect("reconciled record");
    assert_eq!(record.bytes, u64::try_from(journal.len()).expect("length"));
    assert_eq!(record.sha256, sha256_hex(&journal));
    assert_eq!(writer.total_bytes, record.bytes);

    writer
        .write_json(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &serde_json::json!({"status":"succeeded"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write final report");
    writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect("finalize after recovered append failure");
    ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
        .expect("open finalized recovered run");
}

#[cfg(unix)]
#[test]
fn authenticated_resume_binding_reopens_only_the_exact_unfinalized_manifest() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("artifact-resume-exact").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "supervise",
    )
    .expect("reserve writer");
    writer
        .write_bytes(
            "evidence/completed.txt",
            b"completed once\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write completed evidence");
    let binding = writer.resume_binding().expect("capture resume binding");
    drop(writer);

    let mut tampered = binding.clone();
    tampered.files[0].sha256 = "0".repeat(64);
    let error = match ArtifactRunWriter::reopen_unfinalized(&repo, &tampered) {
        Ok(_) => panic!("tampered manifest binding must fail closed"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("digest/length"));

    let mut resumed = ArtifactRunWriter::reopen_unfinalized(&repo, &binding)
        .expect("reopen exact authenticated binding");
    assert_eq!(
        fs::read(resumed.run_dir().join("evidence/completed.txt"))
            .expect("read completed evidence"),
        b"completed once\n"
    );
    resumed
        .write_json(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &serde_json::json!({"status":"succeeded"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write resumed final report");
    resumed
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect("finalize resumed writer");
    ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
        .expect("open finalized resumed run");
}

#[cfg(unix)]
#[test]
fn authenticated_resume_recovers_only_checkpoint_planned_extra_file() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("artifact-resume-recovery").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "supervise",
    )
    .expect("reserve writer");
    writer
        .write_bytes(
            "evidence/completed.txt",
            b"completed once\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write completed evidence");
    let binding = writer.resume_binding().expect("capture resume binding");
    let report_path = RunArtifactFamily::Supervise.final_report_relative_path();
    let planned_report = b"{\n  \"status\": \"succeeded\"\n}\n";
    writer
        .write_bytes(
            &report_path,
            planned_report,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("simulate report write after planned checkpoint");
    drop(writer);

    let wrong = ArtifactRecoveryFile {
        relative: &report_path,
        contents: b"different\n",
        disposition: ArtifactFileDisposition::PrivateEvidence,
    };
    let error = match ArtifactRunWriter::reopen_unfinalized_with_recovery(&repo, &binding, &[wrong])
    {
        Ok(_) => panic!("mismatched planned bytes must fail closed"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("do not match"));

    let recovery = ArtifactRecoveryFile {
        relative: &report_path,
        contents: planned_report,
        disposition: ArtifactFileDisposition::PrivateEvidence,
    };
    let resumed = ArtifactRunWriter::reopen_unfinalized_with_recovery(&repo, &binding, &[recovery])
        .expect("recover exact checkpoint-planned report");
    resumed
        .finalize(&report_path, false)
        .expect("finalize recovered report");
    let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
        .expect("open recovered finalized run");
    assert_eq!(
        reader.read(&report_path).expect("read recovered report"),
        planned_report
    );
}

#[cfg(unix)]
#[test]
fn failed_append_recovery_syncs_file_and_new_parent_before_finalization() {
    for (index, fault) in [
        ArtifactAppendFaultPoint::AfterWriteBeforeFileSync,
        ArtifactAppendFaultPoint::AfterFileSyncBeforeParentSync,
    ]
    .into_iter()
    .enumerate()
    {
        let (_temp, repo) = committed_repo();
        let run_id = RunId::new(format!("append-sync-recovery-{index}")).expect("run id");
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "supervise",
        )
        .expect("reserve writer");
        let path = Path::new("events/orchestration.jsonl");
        set_artifact_append_fault(fault);
        let error = writer
            .append_json_line(
                path,
                &serde_json::json!({"kind":"spawn","node":"worker-1"}),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .expect_err("injected durability-boundary failure");
        assert!(error
            .to_string()
            .contains("injected artifact append failure"));
        assert!(writer.poisoned_appends.is_empty());
        let journal = fs::read(writer.run_dir().join(path)).expect("read recovered journal");
        serde_json::from_slice::<Value>(journal.strip_suffix(b"\n").expect("newline"))
            .expect("recovered journal line");

        writer
            .write_json(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                &serde_json::json!({"status":"succeeded"}),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .expect("write final report");
        writer
            .finalize(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                false,
            )
            .expect("finalize after durability recovery");
        ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
            .expect("open finalized recovered run");
    }
}

#[cfg(unix)]
#[test]
fn writer_finalizes_private_artifacts_and_public_evidence_cannot_forge_mac() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("secure-run").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        run_id.clone(),
        "autopilot",
    )
    .expect("reserve writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status": "succeeded", "success": true}),
            ArtifactFileDisposition::Publishable,
        )
        .expect("write report");
    writer
        .write_bytes(
            "details/evidence.txt",
            b"verified\n",
            ArtifactFileDisposition::Publishable,
        )
        .expect("write evidence");
    let finalization = writer
        .finalize("final-report.json", true)
        .expect("finalize");
    assert!(finalization.publishable);

    let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .expect("strict reader");
    assert_eq!(
        reader.read("details/evidence.txt").expect("read"),
        b"verified\n"
    );
    let summary = latest_run(&repo, RunArtifactFamily::Autopilot)
        .expect("latest")
        .run
        .expect("run");
    assert!(summary.finalized);
    assert!(summary.publishable);
    assert!(summary.provenance_valid);
    assert!(summary.artifact_digests_verified);
    assert_eq!(summary.final_report_status, "succeeded");
    assert_eq!(summary.final_report_success, Some(true));
    assert!(summary.final_report_readable);
    assert!(!summary.final_report_corrupt);

    let run = run_dir(&repo, RunArtifactFamily::Autopilot, &run_id);
    assert_eq!(mode(&run), 0o700);
    assert_eq!(mode(&run.join("final-report.json")), 0o600);
    assert_eq!(mode(&run.join(FINALIZATION_MARKER)), 0o600);
    let repository = discover_artifact_repository(&repo).expect("repository");
    let key_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_file_name());
    let key_lock_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_lock_name());
    assert_eq!(mode(&key_path), 0o600);
    assert_eq!(mode(&key_lock_path), 0o600);

    let marker_path = run.join(FINALIZATION_MARKER);
    let original_marker = fs::read(&marker_path).expect("marker");
    let mut forged: ArtifactFinalization =
        serde_json::from_slice(&original_marker).expect("marker JSON");
    forged.provenance.producer = "legacy-writer".to_string();
    forged.checksum = finalization_checksum(&forged).expect("public checksum");
    forged.hmac_sha256 = "00".repeat(32);
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&forged).expect("forged marker"),
    )
    .expect("write public-evidence forgery");
    let marker_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("forged MAC");
    assert!(marker_error
        .to_string()
        .contains("HMAC verification failed"));

    let mut uppercase: ArtifactFinalization =
        serde_json::from_slice(&original_marker).expect("marker JSON");
    uppercase.hmac_sha256.replace_range(..1, "A");
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&uppercase).expect("uppercase marker"),
    )
    .expect("write uppercase MAC");
    let uppercase_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("uppercase MAC");
    assert!(uppercase_error.to_string().contains("HMAC is malformed"));

    let mut oversized: ArtifactFinalization =
        serde_json::from_slice(&original_marker).expect("marker JSON");
    oversized.hmac_sha256 = "0".repeat(65);
    fs::write(
        &marker_path,
        serde_json::to_vec_pretty(&oversized).expect("oversized marker"),
    )
    .expect("write oversized MAC");
    let oversized_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("oversized MAC");
    assert!(oversized_error.to_string().contains("HMAC is malformed"));
    fs::write(&marker_path, original_marker).expect("restore marker");

    let original_key = fs::read(&key_path).expect("MAC key");
    let moved_key = key_path.with_file_name("artifact-key.original");
    fs::rename(&key_path, &moved_key).expect("move MAC key");
    let missing_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("missing key");
    assert!(missing_error.to_string().contains("MAC key is missing"));
    assert!(
        !key_path.exists(),
        "reader must never recreate a missing key"
    );
    let rekey_error = open_artifact_auth_writer(&repository)
        .err()
        .expect("rekey refusal");
    assert!(rekey_error
        .to_string()
        .contains("existing final marker is present"));
    fs::rename(&moved_key, &key_path).expect("restore MAC key");
    ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id).expect("restored key");

    fs::write(&key_path, vec![0xa5; authentication_key_length()]).expect("corrupt bound key");
    let corrupt_key_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("corrupt key");
    assert!(corrupt_key_error.to_string().contains("key binding"));
    fs::write(&key_path, &original_key).expect("restore bound key contents");
    ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .expect("restored key contents");

    let moved_key = key_path.with_file_name("artifact-key.bound-original");
    fs::rename(&key_path, &moved_key).expect("move bound key");
    write_private(&key_path, &original_key);
    let rebound_key_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("rebound key");
    assert!(rebound_key_error.to_string().contains("key binding"));
    fs::remove_file(&key_path).expect("remove replacement key");
    fs::rename(&moved_key, &key_path).expect("restore bound key");

    let lock_path = run.join(RUN_LOCK_FILE);
    let original_lock_path = run.join("artifact-writer-lock.original");
    fs::rename(&lock_path, &original_lock_path).expect("move bound writer lock");
    fs::write(&lock_path, b"").expect("replacement lock");
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
        .expect("replacement lock mode");
    let evidence_error = ArtifactRunReader::open(&repo, RunArtifactFamily::Autopilot, &run_id)
        .err()
        .expect("writer evidence");
    assert!(evidence_error.to_string().contains("lock identity"));
}

#[cfg(unix)]
#[test]
fn existing_marker_refuses_replaced_key_for_new_finalization() {
    let (_temp, repo) = committed_repo();
    let first_run = RunId::new("key-anchor-run").expect("run id");
    finalize_private_test_run(&repo, RunArtifactFamily::Autopilot, &first_run, "autopilot");
    let repository = discover_artifact_repository(&repo).expect("repository");
    let key_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_file_name());
    let original_key = key_path.with_file_name("artifact-key.pre-replacement");
    fs::rename(&key_path, &original_key).expect("move original key");
    write_private(&key_path, &vec![0xa5; authentication_key_length()]);

    let second_run = RunId::new("replacement-key-run").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        second_run.clone(),
        "autopilot",
    )
    .expect("reserve second writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write second report");
    let error = writer
        .finalize("final-report.json", false)
        .expect_err("replacement key must not establish a new signing epoch");
    assert!(error
        .to_string()
        .contains("does not match existing marker binding"));
    assert!(!run_dir(&repo, RunArtifactFamily::Autopilot, &second_run)
        .join(FINALIZATION_MARKER)
        .exists());
}

#[cfg(unix)]
#[test]
fn missing_common_key_scans_main_and_every_registered_linked_worktree() {
    let (temp, repo) = committed_repo();
    let linked = WorktreeManager::new(&repo)
        .create_for_test(WorktreeCreateOptions {
            agent_id: "artifact-linked".to_string(),
            branch: None,
            base: None,
            worktree_root: Some(temp.path().join("worktrees")),
        })
        .expect("create linked worktree");
    let first_run = RunId::new("main-key-anchor").expect("run id");
    finalize_private_test_run(&repo, RunArtifactFamily::Inbox, &first_run, "inbox");
    let repository = discover_artifact_repository(&repo).expect("repository");
    let key_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_file_name());
    let original_key = key_path.with_file_name("artifact-key.missing-linked-test");
    fs::rename(&key_path, &original_key).expect("remove shared key");

    let linked_run = RunId::new("linked-rekey-attempt").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&linked.path, RunArtifactFamily::Inbox, linked_run, "inbox")
            .expect("reserve linked writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write linked report");
    let error = writer
        .finalize("final-report.json", false)
        .expect_err("marker in main worktree must prevent linked-worktree rekey");
    assert!(error
        .to_string()
        .contains("existing final marker is present"));
    assert!(!key_path.exists(), "refused rekey must not create a key");
}

#[cfg(unix)]
#[test]
fn stale_registered_worktree_refuses_first_key_creation() {
    let (temp, repo) = committed_repo();
    let linked = WorktreeManager::new(&repo)
        .create_for_test(WorktreeCreateOptions {
            agent_id: "artifact-stale".to_string(),
            branch: None,
            base: None,
            worktree_root: Some(temp.path().join("worktrees")),
        })
        .expect("create linked worktree");
    fs::remove_dir_all(&linked.path).expect("make registration stale");
    let repository = discover_artifact_repository(&repo).expect("repository");
    let key_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_file_name());
    let original_key = fs::read(&key_path).expect("managed worktree registry created auth key");

    let error = open_artifact_auth_writer(&repository)
        .err()
        .expect("stale worktree registration must fail closed");
    assert!(error.to_string().contains("stale or invalid"));
    assert_eq!(
        fs::read(&key_path).expect("auth key remains present"),
        original_key
    );
}

#[test]
fn first_key_marker_scan_has_a_global_entry_budget() {
    let (_temp, repo) = committed_repo();
    let repository = discover_artifact_repository(&repo).expect("repository");
    let root =
        open_or_create_run_root(&repository, RunArtifactFamily::Consult).expect("artifact root");
    for index in 0..=MAX_RUN_ROOT_ENTRIES.saturating_mul(8) {
        fs::create_dir(root.path().join(format!("scan-budget-{index}")))
            .expect("marker-scan entry");
    }
    let key_path = repository
        .common_dir
        .join("maco/state")
        .join(authentication_key_file_name());

    let error = open_artifact_auth_writer(&repository)
        .err()
        .expect("marker scan budget must fail closed");
    assert!(error.to_string().contains("global entry budget"));
    assert!(!key_path.exists());
}

#[test]
fn retention_count_age_and_size_limits_report_exact_dry_run_bytes() {
    let (_temp, repo) = committed_repo();
    for (run_id, transcript) in [
        ("retention-a", b"aaa\n".as_slice()),
        ("retention-b", b"bbbbbb\n".as_slice()),
        ("retention-c", b"ccccccccc\n".as_slice()),
    ] {
        finalize_test_run_with_log(
            &repo,
            RunArtifactFamily::Consult,
            &RunId::new(run_id).expect("run id"),
            transcript,
        );
    }
    let repository = discover_artifact_repository(&repo).expect("repository");
    let root = open_existing_run_root(&repository, RunArtifactFamily::Consult).expect("root");
    let mut items = retention_items(&repository, &root, ArtifactRetentionFamily::Consult)
        .expect("retention inventory");
    items.sort_by(retention_item_order);
    let scanned_bytes = items.iter().map(|item| item.bytes).sum::<u64>();
    let compressible_log_bytes = items
        .iter()
        .map(|item| item.compressible_log_bytes)
        .sum::<u64>();
    let newest_bytes = items[0].bytes;
    let newest_log = fs::read(items[0].absolute_path.join("events.jsonl"))
        .expect("newest transcript before prune");
    let policy = ArtifactRetentionPolicy {
        max_count: 2,
        max_age: None,
        max_total_bytes: Some(newest_bytes),
        unfinalized_grace: Some(Duration::from_secs(60)),
        reclaim_unverifiable: false,
        external_writers_stopped: false,
    };

    let dry = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Consult,
        ArtifactRetentionFamily::Consult,
        &policy,
        true,
        SystemTime::now(),
    )
    .expect("dry-run retention");
    assert_eq!(dry.scanned_bytes, scanned_bytes);
    assert_eq!(dry.retained_bytes, scanned_bytes);
    assert_eq!(dry.reclaimed_bytes, 0);
    assert_eq!(
        dry.compression_strategy,
        ArtifactCompressionStrategy::NoneRequiresWriterMigration
    );
    assert_eq!(dry.compressible_log_bytes, compressible_log_bytes);
    assert_eq!(dry.compressed_bytes, 0);
    assert_eq!(dry.entries[0].action, RunArtifactPruneAction::Keep);
    assert!(dry.entries[1]
        .selected_by
        .contains(&ArtifactRetentionLimit::MaxTotalBytes));
    assert!(dry.entries[2]
        .selected_by
        .contains(&ArtifactRetentionLimit::MaxCount));
    let would_reclaim = dry
        .entries
        .iter()
        .filter(|entry| entry.action == RunArtifactPruneAction::WouldDelete)
        .map(|entry| entry.bytes)
        .sum::<u64>();
    assert_eq!(dry.would_reclaim_bytes, would_reclaim);
    assert_eq!(dry.projected_retained_bytes, scanned_bytes - would_reclaim);
    for item in &items {
        assert!(item.absolute_path.exists(), "dry-run removed an artifact");
    }
    assert_eq!(
        fs::read(items[0].absolute_path.join("events.jsonl")).expect("newest transcript"),
        newest_log,
        "the explicit no-compression policy must not rewrite retained logs"
    );

    let applied = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Consult,
        ArtifactRetentionFamily::Consult,
        &policy,
        false,
        SystemTime::now(),
    )
    .expect("apply retention");
    assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
    assert_eq!(applied.retained_bytes, dry.projected_retained_bytes);
    assert_eq!(applied.projected_retained_bytes, applied.retained_bytes);
    assert_eq!(applied.deleted_count, 2);
    assert_eq!(
        fs::read(items[0].absolute_path.join("events.jsonl")).expect("retained transcript"),
        newest_log,
        "apply must not rewrite retained logs"
    );
}

#[test]
fn max_age_reclaims_a_finalized_run_inside_the_count_limit() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("age-limited").expect("run id");
    finalize_private_test_run(&repo, RunArtifactFamily::Inbox, &run_id, "inbox");
    let policy = ArtifactRetentionPolicy {
        max_count: 10,
        max_age: Some(Duration::from_secs(24 * 60 * 60)),
        max_total_bytes: None,
        unfinalized_grace: Some(Duration::from_secs(7 * 24 * 60 * 60)),
        reclaim_unverifiable: false,
        external_writers_stopped: false,
    };
    let report = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        true,
        SystemTime::now() + Duration::from_secs(2 * 24 * 60 * 60),
    )
    .expect("age dry-run");
    assert_eq!(
        report.entries[0].action,
        RunArtifactPruneAction::WouldDelete
    );
    assert_eq!(
        report.entries[0].selected_by,
        vec![ArtifactRetentionLimit::MaxAge]
    );
    assert!(run_dir(&repo, RunArtifactFamily::Inbox, &run_id).exists());
}

#[test]
fn expired_unfinalized_runs_are_reclaimed_but_fresh_and_active_runs_are_pinned() {
    let (_temp, repo) = committed_repo();
    let active_id = RunId::new("active-unfinalized").expect("run id");
    let mut active = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        active_id.clone(),
        "autopilot",
    )
    .expect("active writer");
    active
        .write_bytes(
            "events.jsonl",
            b"active\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("active transcript");
    let policy = ArtifactRetentionPolicy {
        max_count: 10,
        max_age: None,
        max_total_bytes: None,
        unfinalized_grace: Some(Duration::from_secs(7 * 24 * 60 * 60)),
        reclaim_unverifiable: false,
        external_writers_stopped: false,
    };

    let fresh = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Autopilot,
        ArtifactRetentionFamily::Autopilot,
        &policy,
        false,
        SystemTime::now(),
    )
    .expect("fresh refusal");
    assert_eq!(fresh.deleted_count, 0);
    assert_eq!(fresh.entries[0].action, RunArtifactPruneAction::Keep);

    let active_report = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Autopilot,
        ArtifactRetentionFamily::Autopilot,
        &policy,
        false,
        SystemTime::now() + Duration::from_secs(8 * 24 * 60 * 60),
    )
    .expect("active refusal");
    assert_eq!(active_report.deleted_count, 0);
    assert!(active_report.entries[0]
        .selected_by
        .contains(&ArtifactRetentionLimit::UnfinalizedGrace));
    assert!(active_report.entries[0]
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("writer lock is held")));
    drop(active);

    let expired = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Autopilot,
        ArtifactRetentionFamily::Autopilot,
        &policy,
        false,
        SystemTime::now() + Duration::from_secs(8 * 24 * 60 * 60),
    )
    .expect("expired reclamation");
    assert_eq!(expired.deleted_count, 1);
    assert_eq!(expired.reclaimed_bytes, active_report.scanned_bytes);
    assert!(!run_dir(&repo, RunArtifactFamily::Autopilot, &active_id).exists());
}

#[test]
fn program_logs_are_covered_and_dry_run_bytes_match_apply() {
    let (_temp, repo) = committed_repo();
    let mars = repo.join(".mars");
    let old = mars.join("program-a");
    let newest = mars.join("program-z");
    fs::create_dir_all(old.join("logs")).expect("old program logs");
    fs::write(old.join("logs/old.jsonl"), b"old-log\n").expect("old log");
    fs::create_dir_all(newest.join("logs")).expect("new program logs");
    fs::write(newest.join("logs/new.jsonl"), b"new-log-longer\n").expect("new log");
    fs::write(mars.join("unrelated-sentinel"), b"keep\n").expect("sentinel");
    let policy = ArtifactRetentionPolicy {
        max_count: usize::MAX,
        max_age: None,
        max_total_bytes: None,
        unfinalized_grace: Some(Duration::from_secs(7 * 24 * 60 * 60)),
        reclaim_unverifiable: false,
        external_writers_stopped: true,
    };

    let dry = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Program,
        ArtifactRetentionFamily::Program,
        &policy,
        true,
        SystemTime::now() + Duration::from_secs(8 * 24 * 60 * 60),
    )
    .expect("program dry-run");
    assert_eq!(dry.family, ArtifactRetentionFamily::Program);
    assert_eq!(dry.run_root, PathBuf::from(".mars"));
    assert_eq!(
        dry.scanned_bytes,
        b"old-log\n".len() as u64 + b"new-log-longer\n".len() as u64
    );
    assert_eq!(dry.compressible_log_bytes, dry.scanned_bytes);
    assert_eq!(dry.would_reclaim_bytes, dry.scanned_bytes);
    assert!(dry.entries.iter().all(|entry| entry
        .selected_by
        .contains(&ArtifactRetentionLimit::UnfinalizedGrace)));
    assert!(old.exists());
    assert!(newest.exists());
    assert!(
        !mars.join(RETENTION_LOCK_FILE).exists(),
        "dry-run must not create coordination metadata"
    );
    assert!(
        !mars.join(RETENTION_QUARANTINE_DIRECTORY).exists(),
        "dry-run must not create a quarantine"
    );

    let applied = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Program,
        ArtifactRetentionFamily::Program,
        &policy,
        false,
        SystemTime::now() + Duration::from_secs(8 * 24 * 60 * 60),
    )
    .expect("program apply");
    assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
    assert!(!old.exists());
    assert!(!newest.exists());
    assert_eq!(
        fs::read(mars.join("unrelated-sentinel")).expect("sentinel"),
        b"keep\n"
    );
}

#[test]
fn noncooperating_artifacts_require_writer_stop_acknowledgement() {
    let (_temp, repo) = committed_repo();
    let program = repo.join(".mars/program-live");
    fs::create_dir_all(program.join("logs")).expect("program logs");
    fs::write(program.join("logs/events.jsonl"), b"events\n").expect("program log");
    let mut policy = ArtifactRetentionPolicy {
        max_count: 0,
        max_age: None,
        max_total_bytes: None,
        unfinalized_grace: Some(Duration::ZERO),
        reclaim_unverifiable: false,
        external_writers_stopped: false,
    };

    for dry_run in [true, false] {
        let refused = prune_artifacts_at(
            &repo,
            ArtifactRetentionFamily::Program,
            ArtifactRetentionFamily::Program,
            &policy,
            dry_run,
            SystemTime::now(),
        )
        .expect("external refusal");
        assert_eq!(
            refused.entries[0].action,
            RunArtifactPruneAction::RefuseUnfinalized
        );
        assert!(refused.entries[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("writers are stopped")));
        assert_eq!(refused.would_reclaim_bytes, 0);
        assert_eq!(refused.reclaimed_bytes, 0);
        assert!(program.exists());
    }

    policy.external_writers_stopped = true;
    let dry = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Program,
        ArtifactRetentionFamily::Program,
        &policy,
        true,
        SystemTime::now(),
    )
    .expect("acknowledged dry-run");
    assert_eq!(dry.entries[0].action, RunArtifactPruneAction::WouldDelete);
    let applied = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Program,
        ArtifactRetentionFamily::Program,
        &policy,
        false,
        SystemTime::now(),
    )
    .expect("acknowledged apply");
    assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
    assert!(!program.exists());

    let legacy_id = RunId::new("legacy-no-lock").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &legacy_id)
        .expect("legacy run directory");
    let legacy = run_dir(&repo, RunArtifactFamily::Inbox, &legacy_id);
    fs::write(legacy.join("events.jsonl"), b"legacy\n").expect("legacy log");
    policy.external_writers_stopped = false;
    let refused = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        false,
        SystemTime::now(),
    )
    .expect("legacy refusal");
    assert!(refused.entries[0]
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("no cooperative writer lock")));
    assert!(legacy.exists());

    policy.external_writers_stopped = true;
    let applied = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        false,
        SystemTime::now(),
    )
    .expect("legacy acknowledged apply");
    assert_eq!(applied.deleted_count, 1);
    assert!(!legacy.exists());
}

#[test]
fn unverifiable_finalization_requires_explicit_reclaim_opt_in() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("corrupt-finalization").expect("run id");
    finalize_private_test_run(&repo, RunArtifactFamily::Inbox, &run_id, "inbox");
    let run = run_dir(&repo, RunArtifactFamily::Inbox, &run_id);
    fs::write(run.join(FINALIZATION_MARKER), b"not-json\n").expect("corrupt marker");
    let now = SystemTime::now() + Duration::from_secs(8 * 24 * 60 * 60);
    let mut policy = ArtifactRetentionPolicy {
        max_count: usize::MAX,
        max_age: None,
        max_total_bytes: None,
        unfinalized_grace: Some(Duration::from_secs(7 * 24 * 60 * 60)),
        reclaim_unverifiable: false,
        external_writers_stopped: false,
    };

    let refused = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        true,
        now,
    )
    .expect("unverifiable refusal");
    assert_eq!(
        refused.entries[0].action,
        RunArtifactPruneAction::RefuseUnfinalized
    );
    assert!(refused.entries[0]
        .selected_by
        .contains(&ArtifactRetentionLimit::UnfinalizedGrace));
    assert!(run.exists());

    policy.reclaim_unverifiable = true;
    let dry = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        true,
        now,
    )
    .expect("unverifiable opted-in dry-run");
    assert_eq!(dry.entries[0].action, RunArtifactPruneAction::WouldDelete);
    let applied = prune_artifacts_at(
        &repo,
        ArtifactRetentionFamily::Inbox,
        ArtifactRetentionFamily::Inbox,
        &policy,
        false,
        now,
    )
    .expect("unverifiable opted-in apply");
    assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
    assert!(!run.exists());
}

#[test]
fn legacy_direct_writer_is_visible_but_never_finalized_or_publishable() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("legacy-run").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &run_id).expect("reserve");
    fs::write(
        final_report_path(&repo, RunArtifactFamily::Inbox, &run_id),
        b"{\"status\":\"succeeded\",\"success\":true}\n",
    )
    .expect("legacy report");

    let summary = latest_run(&repo, RunArtifactFamily::Inbox)
        .expect("latest")
        .run
        .expect("run");
    assert_active_unfinalized_summary(&summary, true);
    assert!(!summary.finalized);
    assert!(!summary.publishable);
    assert!(!summary.provenance_valid);
    assert!(!summary.artifact_digests_verified);
    assert!(ArtifactRunReader::open(&repo, RunArtifactFamily::Inbox, &run_id).is_err());
    let prune =
        prune_runs(&repo, RunArtifactFamily::Inbox, 0, false).expect("legacy prune refusal report");
    assert_eq!(prune.deleted_count, 0);
    assert_eq!(prune.refused_unfinalized_count, 1);
    assert_eq!(
        prune.entries[0].action,
        RunArtifactPruneAction::RefuseUnfinalized
    );
    assert!(run_dir(&repo, RunArtifactFamily::Inbox, &run_id).exists());
}

#[test]
fn marker_missing_report_bytes_are_never_parsed_or_exposed() {
    let (_temp, repo) = committed_repo();
    let secret = "marker-missing-secret-value";
    let absolute = repo.display().to_string();
    let fixtures = [
        (
            "valid-unfinalized",
            format!("{{\"status\":\"{secret}\",\"success\":true,\"path\":{absolute:?}}}\n"),
        ),
        (
            "malformed-unfinalized",
            format!("{{not-json:{secret}:{absolute}\n"),
        ),
        ("secret-unfinalized", format!("{secret}\n{absolute}\n")),
    ];

    for (run_id, contents) in fixtures {
        let run_id = RunId::new(run_id).expect("run id");
        ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &run_id).expect("reserve");
        fs::write(
            final_report_path(&repo, RunArtifactFamily::Inbox, &run_id),
            contents,
        )
        .expect("unfinalized report fixture");
    }

    let list = list_runs(&repo, RunArtifactFamily::Inbox).expect("list unfinalized runs");
    assert_eq!(list.runs.len(), 3);
    for summary in &list.runs {
        assert_active_unfinalized_summary(summary, true);
    }
    let serialized = serde_json::to_string(&list).expect("serialize public listing");
    assert!(!serialized.contains(secret));
    assert!(!serialized.contains(&absolute));
    assert!(!serialized.contains("not-json"));
}

#[test]
fn metadata_only_listing_never_creates_a_missing_report_parent() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("missing-consult-parent").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Consult, &run_id).expect("reserve");
    let trusted = run_dir(&repo, RunArtifactFamily::Consult, &run_id).join("trusted");
    assert!(!trusted.exists());

    let summary = latest_run(&repo, RunArtifactFamily::Consult)
        .expect("metadata-only latest")
        .run
        .expect("run");
    assert_active_unfinalized_summary(&summary, false);
    assert!(
        !trusted.exists(),
        "metadata-only listing must not create a missing report parent"
    );
}

#[cfg(unix)]
#[test]
fn marker_missing_symlink_and_special_reports_are_metadata_only() {
    use std::os::unix::fs::symlink;

    let (temp, repo) = committed_repo();
    let secret = "external-final-report-secret";
    let external = temp.path().join("external-final-report.json");
    write_private(&external, secret.as_bytes());

    let symlink_id = RunId::new("unfinalized-symlink-report").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &symlink_id).expect("reserve");
    symlink(
        &external,
        final_report_path(&repo, RunArtifactFamily::Inbox, &symlink_id),
    )
    .expect("symlink report");

    let fifo_id = RunId::new("unfinalized-fifo-report").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &fifo_id).expect("reserve");
    let fifo_path = final_report_path(&repo, RunArtifactFamily::Inbox, &fifo_id);
    let fifo = CString::new(fifo_path.as_os_str().as_bytes()).expect("FIFO path");
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

    let directory_id = RunId::new("unfinalized-directory-report").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &directory_id).expect("reserve");
    fs::create_dir(final_report_path(
        &repo,
        RunArtifactFamily::Inbox,
        &directory_id,
    ))
    .expect("directory report");

    let list = list_runs(&repo, RunArtifactFamily::Inbox).expect("metadata-only listing");
    assert_eq!(list.runs.len(), 3);
    for summary in &list.runs {
        assert_active_unfinalized_summary(summary, true);
    }
    let serialized = serde_json::to_string(&list).expect("serialize public listing");
    assert!(!serialized.contains(secret));
    assert!(!serialized.contains(&external.display().to_string()));
    assert!(!serialized.contains(&repo.display().to_string()));
}

#[cfg(unix)]
#[test]
fn present_but_invalid_marker_never_falls_back_to_report_parsing() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("invalid-marker-valid-report").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &run_id).expect("reserve");
    let secret = "invalid-marker-secret-value";
    let absolute = repo.display().to_string();
    write_private(
            &final_report_path(&repo, RunArtifactFamily::Inbox, &run_id),
            format!(
                "{{\"status\":\"succeeded\",\"success\":true,\"secret\":\"{secret}\",\"path\":{absolute:?}}}\n"
            )
            .as_bytes(),
        );
    write_private(
        &run_dir(&repo, RunArtifactFamily::Inbox, &run_id).join(FINALIZATION_MARKER),
        format!("{{invalid-marker:{secret}:{absolute}\n").as_bytes(),
    );

    let summary = latest_run(&repo, RunArtifactFamily::Inbox)
        .expect("latest")
        .run
        .expect("run");
    assert!(summary.final_report_exists);
    assert_eq!(summary.final_report_status, "unverifiable_finalization");
    assert_eq!(summary.final_report_success, None);
    assert!(!summary.final_report_readable);
    assert!(summary.final_report_corrupt);
    assert_eq!(summary.final_report_error, None);
    assert!(!summary.finalized);
    assert!(!summary.publishable);
    assert!(!summary.provenance_valid);
    assert!(!summary.artifact_digests_verified);
    assert_eq!(
        summary.finalization_error.as_deref(),
        Some("artifact finalization marker is present but verification failed")
    );
    let serialized = serde_json::to_string(&summary).expect("serialize public summary");
    assert!(!serialized.contains(secret));
    assert!(!serialized.contains(&absolute));
}

#[test]
fn oversized_report_and_run_root_entry_budget_fail_boundedly() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("large-run").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Consult, &run_id).expect("reserve");
    let report = final_report_path(&repo, RunArtifactFamily::Consult, &run_id);
    let report_parent = report.parent().expect("consult report parent");
    fs::create_dir_all(report_parent).expect("consult report directory");
    #[cfg(unix)]
    fs::set_permissions(report_parent, fs::Permissions::from_mode(0o700))
        .expect("private consult report directory");
    fs::write(
        report,
        vec![b'x'; usize::try_from(MAX_ARTIFACT_FILE_BYTES).expect("limit") + 1],
    )
    .expect("oversized report");
    let summary = latest_run(&repo, RunArtifactFamily::Consult)
        .expect("latest")
        .run
        .expect("run");
    assert_active_unfinalized_summary(&summary, true);

    let root = run_root(&repo, RunArtifactFamily::Consult);
    for index in 0..MAX_RUN_ROOT_ENTRIES {
        fs::create_dir(root.join(format!("extra-{index}"))).expect("extra run");
    }
    assert!(list_runs(&repo, RunArtifactFamily::Consult)
        .expect_err("entry budget")
        .to_string()
        .contains("entry budget"));
}

#[cfg(unix)]
#[test]
fn prune_refuses_finalized_runs_tampered_with_symlink_hardlink_and_fifo() {
    use std::os::unix::fs::symlink;

    for kind in ["symlink", "hardlink", "fifo"] {
        let (temp, repo) = committed_repo();
        let run_id = RunId::new(format!("unsafe-{kind}")).expect("run id");
        let mut writer =
            ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Inbox, run_id.clone(), "inbox")
                .expect("writer");
        writer
            .write_json(
                "final-report.json",
                &serde_json::json!({"status":"done"}),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .expect("report");
        writer
            .finalize("final-report.json", false)
            .expect("finalize");
        let run = run_dir(&repo, RunArtifactFamily::Inbox, &run_id);
        let external = temp.path().join(format!("external-{kind}"));
        fs::write(&external, b"keep\n").expect("external");
        match kind {
            "symlink" => symlink(&external, run.join("unsafe-entry")).expect("symlink"),
            "hardlink" => fs::hard_link(&external, run.join("unsafe-entry")).expect("hardlink"),
            "fifo" => {
                let path = CString::new(run.join("unsafe-entry").as_os_str().as_bytes())
                    .expect("FIFO path");
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            }
            _ => unreachable!(),
        }
        let report =
            prune_runs(&repo, RunArtifactFamily::Inbox, 0, false).expect("tampered run refusal");
        assert_eq!(report.deleted_count, 0);
        assert_eq!(report.refused_unfinalized_count, 1);
        assert_eq!(
            report.entries[0].action,
            RunArtifactPruneAction::RefuseUnfinalized
        );
        assert!(external.exists());
        assert!(run.exists(), "tampered run must never be deleted");
    }
}

#[cfg(unix)]
#[test]
fn prune_rejects_device_nodes_when_platform_allows_creating_one() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("unsafe-device").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Inbox, run_id.clone(), "inbox")
            .expect("writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("report");
    writer
        .finalize("final-report.json", false)
        .expect("finalize");
    let device = run_dir(&repo, RunArtifactFamily::Inbox, &run_id).join("device");
    let path = CString::new(device.as_os_str().as_bytes()).expect("device path");
    let result = unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3)) };
    if result != 0 {
        return;
    }
    let report =
        prune_runs(&repo, RunArtifactFamily::Inbox, 0, false).expect("device refusal report");
    assert_eq!(report.deleted_count, 0);
    assert_eq!(report.refused_unfinalized_count, 1);
    assert!(device.exists());
}

#[cfg(unix)]
#[test]
fn identity_bound_quarantine_refuses_aba_substitution() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("aba-run").expect("run id");
    ensure_run_dir_available(&repo, RunArtifactFamily::Inbox, &run_id).expect("reserve");
    let repository = discover_artifact_repository(&repo).expect("repository");
    let root = open_existing_run_root(&repository, RunArtifactFamily::Inbox).expect("root");
    let original = root
        .bind_existing_managed_direct_child_directory(run_id.as_str())
        .expect("binding");
    let original_identity = original.identity().clone();
    fs::rename(original.path(), root.path().join("moved-original")).expect("move original");
    fs::create_dir(root.path().join(run_id.as_str())).expect("substitute");
    let quarantine = open_or_create_quarantine(&root).expect("quarantine");
    let error = rename_bound_directory(
        &root,
        run_id.as_str().as_ref(),
        &original_identity,
        &quarantine,
        "quarantine-aba".as_ref(),
    )
    .expect_err("ABA substitution must fail");
    assert!(error.to_string().contains("identity changed"));
    assert!(root.path().join(run_id.as_str()).exists());
    assert!(root.path().join("moved-original").exists());
}

#[cfg(unix)]
#[test]
fn rebound_artifact_root_run_and_key_locks_fail_closed() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("rebound-run-lock").expect("run id");
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Autopilot, run_id, "autopilot")
            .expect("writer");
    let run_lock_path = writer.run_lock.lock.path().to_path_buf();
    let old_run_lock = run_lock_path.with_file_name("artifact.lock.original");
    fs::rename(&run_lock_path, &old_run_lock).expect("move run lock");
    write_private(&run_lock_path, b"");
    let replacement_run_lock =
        BoundArtifactLock::acquire(&writer.run, RUN_LOCK_FILE).expect("replacement run lock");
    let run_error = writer
        .write_bytes(
            "final-report.json",
            b"{}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect_err("rebound run lock must fail");
    assert!(
        run_error.to_string().contains("lock path was rebound")
            || run_error
                .to_string()
                .contains("does not name its opened descriptor")
    );
    assert!(!writer.run.path().join("final-report.json").exists());
    drop(replacement_run_lock);

    let repository = discover_artifact_repository(&repo).expect("repository");
    let key_writer = open_artifact_auth_writer(&repository).expect("key writer");
    let key_lock_path = key_writer.lock_path().to_path_buf();
    let old_key_lock = key_lock_path.with_file_name("artifact-key.lock.original");
    fs::rename(&key_lock_path, &old_key_lock).expect("move key lock");
    write_private(&key_lock_path, b"");
    let replacement_key_lock = BoundStateLock::acquire(
        key_writer.authenticator().state_root(),
        authentication_key_lock_name(),
    )
    .expect("replacement key lock");
    let key_error = key_writer.verify().expect_err("rebound key lock must fail");
    assert!(
        key_error.to_string().contains("lock path was rebound")
            || key_error
                .to_string()
                .contains("does not name its opened descriptor")
    );
    drop(replacement_key_lock);

    let root =
        open_or_create_run_root(&repository, RunArtifactFamily::Consult).expect("consult root");
    let root_lock = BoundArtifactLock::acquire(&root, ROOT_LOCK_FILE).expect("root lock");
    let root_lock_path = root_lock.lock.path().to_path_buf();
    let old_root_lock = root_lock_path.with_file_name("runs.lock.original");
    fs::rename(&root_lock_path, &old_root_lock).expect("move root lock");
    write_private(&root_lock_path, b"");
    let replacement_root_lock =
        BoundArtifactLock::acquire(&root, ROOT_LOCK_FILE).expect("replacement root lock");
    let root_error = root_lock
        .verify(&root)
        .expect_err("rebound root lock must fail");
    assert!(
        root_error.to_string().contains("lock path was rebound")
            || root_error
                .to_string()
                .contains("does not name its opened descriptor")
    );
    drop(replacement_root_lock);
}

#[test]
fn finalized_prune_waits_for_active_artifact_writer_lock() {
    use std::{sync::mpsc, thread, time::Duration};

    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("active-lock-run").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        run_id.clone(),
        "autopilot",
    )
    .expect("writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("report");
    writer
        .finalize("final-report.json", false)
        .expect("finalize");
    let repository = discover_artifact_repository(&repo).expect("repository");
    let root = open_existing_run_root(&repository, RunArtifactFamily::Autopilot).expect("run root");
    let run = root
        .bind_existing_direct_child_directory(run_id.as_str())
        .expect("run binding");
    let run = SafeRoot::open_existing(run.path()).expect("run");
    let held = BoundArtifactLock::acquire(&run, RUN_LOCK_FILE).expect("held run lock");

    let (sender, receiver) = mpsc::channel();
    let prune_repo = repo.clone();
    let worker = thread::spawn(move || {
        let result = prune_runs(&prune_repo, RunArtifactFamily::Autopilot, 0, false);
        sender.send(result).expect("send prune result");
    });
    thread::sleep(Duration::from_millis(100));
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    drop(held);
    let report = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("prune completion")
        .expect("prune report");
    assert_eq!(report.deleted_count, 1);
    worker.join().expect("prune worker");
}

#[test]
fn normal_prune_removes_run_and_leaves_empty_quarantine() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("prune-run").expect("run id");
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Autopilot,
        run_id.clone(),
        "autopilot",
    )
    .expect("writer");
    writer
        .write_json(
            "final-report.json",
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("report");
    writer
        .finalize("final-report.json", false)
        .expect("finalize");
    let report = prune_runs(&repo, RunArtifactFamily::Autopilot, 0, false).expect("prune");
    assert_eq!(report.deleted_count, 1);
    assert_eq!(report.refused_unfinalized_count, 0);
    assert!(!run_dir(&repo, RunArtifactFamily::Autopilot, &run_id).exists());
    let quarantine = run_root(&repo, RunArtifactFamily::Autopilot).join(QUARANTINE_DIRECTORY);
    assert_eq!(fs::read_dir(quarantine).expect("quarantine").count(), 0);
}

#[cfg(unix)]
#[test]
fn prune_refuses_run_lock_replacement_immediately_after_flock() {
    let (_temp, repo) = committed_repo();
    let run_id = RunId::new("prune-after-flock-rebind").expect("run id");
    finalize_private_test_run(&repo, RunArtifactFamily::Autopilot, &run_id, "autopilot");
    crate::safe_state::set_kernel_lock_after_flock_hook(|path| {
        if path.file_name() != Some(OsStr::new(RUN_LOCK_FILE)) {
            return false;
        }
        let original = path.with_file_name("artifact.lock.after-flock-original");
        fs::rename(path, &original).expect("move acquired writer lock");
        write_private(path, b"");
        true
    });

    let error = prune_runs(&repo, RunArtifactFamily::Autopilot, 0, false)
        .expect_err("post-flock lock replacement must abort prune");
    assert!(
        error
            .to_string()
            .contains("does not name its opened descriptor")
            || error.to_string().contains("was rebound"),
        "unexpected error: {error:#}"
    );
    assert!(run_dir(&repo, RunArtifactFamily::Autopilot, &run_id).exists());
}

#[cfg(target_os = "linux")]
fn quarantined_scratch_path(run: &Path, expected: &FileIdentity) -> Option<PathBuf> {
    let entries = fs::read_dir(run).ok()?;
    for entry in entries {
        let entry = entry.ok()?;
        let metadata = fs::symlink_metadata(entry.path()).ok()?;
        if metadata.file_type().is_dir()
            && identity_for_path(entry.path()).ok().as_ref() == Some(expected)
        {
            return Some(entry.path());
        }
    }
    None
}

#[cfg(target_os = "linux")]
struct ScratchMountGuard {
    run: PathBuf,
    scratch_identity: FileIdentity,
    mount_name: String,
    active: bool,
}

#[cfg(target_os = "linux")]
impl ScratchMountGuard {
    fn unmount(&mut self) -> Result<()> {
        let scratch = quarantined_scratch_path(&self.run, &self.scratch_identity)
            .context("mounted scratch directory is no longer identity-bound in its run")?;
        let mount_point = scratch.join(&self.mount_name);
        let target = CString::new(mount_point.as_os_str().as_bytes())
            .context("mounted scratch path contains a NUL byte")?;
        if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to detach scratch boundary test mount");
        }
        self.active = false;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for ScratchMountGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let Some(scratch) = quarantined_scratch_path(&self.run, &self.scratch_identity) else {
            return;
        };
        let mount_point = scratch.join(&self.mount_name);
        let Ok(target) = CString::new(mount_point.as_os_str().as_bytes()) else {
            return;
        };
        unsafe {
            libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
}

fn finalize_private_test_run(
    repo: &Path,
    family: RunArtifactFamily,
    run_id: &RunId,
    producer: &str,
) {
    let mut writer = ArtifactRunWriter::reserve(repo, family, run_id.clone(), producer)
        .expect("reserve test writer");
    writer
        .write_json(
            family.final_report_relative_path(),
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write test report");
    writer
        .finalize(family.final_report_relative_path(), false)
        .expect("finalize test run");
}

fn finalize_test_run_with_log(
    repo: &Path,
    family: RunArtifactFamily,
    run_id: &RunId,
    transcript: &[u8],
) {
    let mut writer = ArtifactRunWriter::reserve(repo, family, run_id.clone(), family.label())
        .expect("reserve logged test writer");
    writer
        .write_bytes(
            "events.jsonl",
            transcript,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write test transcript");
    writer
        .write_json(
            family.final_report_relative_path(),
            &serde_json::json!({"status":"done"}),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write test report");
    writer
        .finalize(family.final_report_relative_path(), false)
        .expect("finalize logged test run");
}

fn committed_repo() -> (TempDir, PathBuf) {
    let temp = TempDir::new().expect("tempdir");
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
    let repo = crate::git_repository::open(&repo_path).expect("open repo");
    let workdir = repo.workdir().expect("workdir");
    fs::write(workdir.join("README.md"), "# Test\n").expect("README");
    let mut index = repo.index().expect("index");
    index.add_path(Path::new("README.md")).expect("add");
    index.write().expect("index write");
    let tree_id = index.write_tree().expect("tree id");
    let tree = repo.find_tree(tree_id).expect("tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    let oid: Oid = repo
        .commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit");
    assert!(!oid.is_zero());
    drop(tree);
    drop(repo);
    (temp, repo_path)
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &[u8]) {
    fs::write(path, contents).expect("private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private mode");
}

fn assert_active_unfinalized_summary(summary: &RunArtifactSummary, report_exists: bool) {
    assert_eq!(summary.final_report_exists, report_exists);
    assert_eq!(summary.final_report_status, "active");
    assert_eq!(summary.final_report_success, None);
    assert!(!summary.final_report_readable);
    assert!(!summary.final_report_corrupt);
    assert_eq!(summary.final_report_error, None);
    assert!(!summary.finalized);
    assert!(!summary.publishable);
    assert!(!summary.provenance_valid);
    assert!(!summary.artifact_digests_verified);
    assert_eq!(
        summary.finalization_error.as_deref(),
        Some("artifact run is active or unfinalized; finalization marker is missing")
    );
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(target_os = "linux")]
#[test]
fn marker_discovery_shares_one_byte_budget_across_markers_without_a_key() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let mut lengths = Vec::new();
    for id in ["byte-budget-first", "byte-budget-second"] {
        let mut writer = ArtifactRunWriter::reserve(&repo, family, RunId::new(id)?, "consult")?;
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(family.final_report_relative_path(), false)?;
        lengths.push(
            fs::metadata(run_dir(&repo, family, &RunId::new(id)?).join(FINALIZATION_MARKER))?.len(),
        );
    }
    let repository = discover_artifact_repository(&repo)?;
    assert_eq!(scan_registered_finalization_markers(&repository, None)?, 2);
    let mut marker_bytes =
        MAX_MARKER_SCAN_TOTAL_BYTES - lengths.into_iter().max().context("marker lengths")?;
    let error = registered_finalization_markers(&repository, &mut marker_bytes)
        .expect_err("second discovery read must exhaust the shared budget");
    assert!(error.to_string().contains("aggregate budget"));
    assert!(marker_bytes > MAX_MARKER_SCAN_TOTAL_BYTES);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_artifact_scans_recognize_empty_container_cleanup_and_orphan_proofs() -> Result<()> {
    for after_rmdir in [false, true] {
        let (_temp, repo) = committed_repo();
        let repository = discover_artifact_repository(&repo)?;
        let root = open_or_create_run_root(&repository, RunArtifactFamily::Consult)?;
        let quarantine = open_or_create_quarantine(&root)?;
        let child = quarantine.reserve_direct_child_directory("source")?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::quarantine_direct_child_directory(
            &quarantine,
            "source",
            "quarantined-run",
            child.identity(),
        )?;
        // Arm the crash only once removal reaches the terminal tree: the
        // first wrapper and its cleanup proof have already been removed.
        let terminal_cleanup = crate::safe_state::set_scavenge_deadline_hook(move |phase| {
            if phase == "before opening quarantined tree" {
                crate::safe_state::interrupt_quarantine_container_cleanup(after_rmdir);
            }
            false
        });
        assert!(crate::safe_state::remove_quarantined_direct_child_tree(
            &quarantine,
            "quarantined-run",
            child.identity(),
            TreeLinkPolicy::UnlinkLinks,
        )
        .is_err());
        drop(terminal_cleanup);
        // After terminal rmdir there is exactly one orphan proof, with no
        // remaining payload or preceding-wrapper cleanup authorization.
        assert_eq!(
            quarantine.direct_child_names_bounded(4)?.len(),
            if after_rmdir { 1 } else { 2 }
        );
        let before = artifact_quarantine_snapshot(&quarantine)?;
        ensure_quarantine_empty(&quarantine)?;
        assert_eq!(scan_registered_finalization_markers(&repository, None)?, 0);
        assert_eq!(artifact_quarantine_snapshot(&quarantine)?, before);
        crate::safe_state::remove_quarantined_direct_child_tree(
            &quarantine,
            "quarantined-run",
            child.identity(),
            TreeLinkPolicy::UnlinkLinks,
        )?;
        assert!(quarantine.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_artifact_scans_recognize_interrupted_container_preparation() -> Result<()> {
    for phase in [
        "after authorization",
        "after mkdir",
        "after sentinel creation",
        "partial sentinel",
        "after sentinel sync",
    ] {
        let (_temp, repo) = committed_repo();
        let repository = discover_artifact_repository(&repo)?;
        let root = open_or_create_run_root(&repository, RunArtifactFamily::Consult)?;
        let quarantine = open_or_create_quarantine(&root)?;
        let source = root.reserve_direct_child_directory("source")?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        crate::safe_state::interrupt_quarantine_container_preparation(phase);
        assert!(crate::safe_state::quarantine_directory_between(
            &root,
            OsStr::new("source"),
            &quarantine,
            OsStr::new("quarantined-run"),
            source.identity()
        )
        .is_err());
        let before = quarantine.direct_child_names_bounded(16)?;
        ensure_quarantine_empty(&quarantine)?;
        assert_eq!(scan_registered_finalization_markers(&repository, None)?, 0);
        assert_eq!(quarantine.direct_child_names_bounded(16)?, before);
        crate::safe_state::quarantine_directory_between(
            &root,
            OsStr::new("source"),
            &quarantine,
            OsStr::new("quarantined-run"),
            source.identity(),
        )?;
        crate::safe_state::remove_quarantined_direct_child_tree(
            &quarantine,
            "quarantined-run",
            source.identity(),
            TreeLinkPolicy::UnlinkLinks,
        )?;
        assert!(quarantine.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn normal_collect_reads_retained_local_finalization_and_rejects_competing_coordinates() -> Result<()>
{
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let run_id = RunId::new("retained-collect")?;
    finalize_private_test_run(&repo, family, &run_id, "consult");
    let repository = discover_artifact_repository(&repo)?;
    let key = repository_authenticator_key_only_for(&repository)?;
    let current = open_existing_run_root(&repository, family)?;
    let retained = move_to_retained_payload_root(&repo, family, &current)?;
    let run = open_marker_scan_run(&retained, OsStr::new(run_id.as_str()))?;
    let marker = write_base_finalization_marker(&run, false, &key)?;

    assert!(finalization_marker_present(&repo, family, &run_id)?);
    let reader = ArtifactRunReader::open(&repo, family, &run_id)?;
    assert_eq!(reader.finalization(), &marker);
    let report = family.final_report_relative_path();
    assert_eq!(reader.read(&report)?, fs::read(run.path().join(&report))?);
    let summary = latest_run(&repo, family)?.run.context("retained run")?;
    assert!(summary.finalized);
    assert_eq!(
        repository.worktree.join(summary.final_report_path),
        run.path().join(&report)
    );
    assert!(!current.path().exists());

    let current = SafeRoot::open_or_create(current.path())?;
    let competitor = current.reserve_direct_child_directory(run_id.as_str())?;
    assert!(finalization_marker_present(&repo, family, &run_id).is_err());
    assert!(ArtifactRunReader::open(&repo, family, &run_id).is_err());
    assert!(list_runs(&repo, family).is_err());
    fs::remove_dir(competitor.path())?;

    let displaced = retained.path().with_file_name("runs-displaced");
    fs::rename(retained.path(), &displaced)?;
    std::os::unix::fs::symlink(&displaced, retained.path())?;
    assert!(ArtifactRunReader::open(&repo, family, &run_id).is_err());
    fs::remove_file(retained.path())?;
    fs::rename(&displaced, retained.path())?;

    let mut forged = marker;
    forged.provenance.producer = "forged".to_string();
    forged.checksum = finalization_checksum(&forged)?;
    write_private(
        &run.path().join(RETAINED_FINALIZATION_MARKER),
        &serde_json::to_vec(&forged)?,
    );
    assert!(ArtifactRunReader::open(&repo, family, &run_id).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn status_and_collect_read_authenticated_retained_autopilot_and_inbox_runs() -> Result<()> {
    let run_id = RunId::new("retained-status-and-collect")?;
    for family in [RunArtifactFamily::Autopilot, RunArtifactFamily::Inbox] {
        // The refusal checks below leave state that blocks later finalization in this repository.
        let (_temp, repo) = committed_repo();
        finalize_private_test_run(&repo, family, &run_id, family.label());
        let repository = discover_artifact_repository(&repo)?;
        let key = repository_authenticator_key_only_for(&repository)?;
        let current = open_existing_run_root(&repository, family)?;
        let retained = move_to_retained_payload_root(&repo, family, &current)?;
        let run = open_marker_scan_run(&retained, OsStr::new(run_id.as_str()))?;
        write_base_finalization_marker(&run, false, &key)?;
        let (status_path, status, collect) = match family {
            RunArtifactFamily::Autopilot => {
                let status = crate::autopilot::autopilot_status(&repo, run_id.clone())?;
                (
                    status.run_dir,
                    status.final_report,
                    crate::autopilot::collect_autopilot_run(&repo, run_id.clone()),
                )
            }
            RunArtifactFamily::Inbox => {
                let status = crate::inbox::inbox_status(&repo, run_id.clone())?;
                (
                    status.run_dir,
                    status.final_report,
                    crate::inbox::collect_inbox_run(&repo, run_id.clone()),
                )
            }
            _ => unreachable!(),
        };
        let report = serde_json::json!({"status": "done"});
        assert_eq!(status_path, run.path().strip_prefix(&repo)?);
        assert_eq!(status, Some(report.clone()));
        assert_eq!(collect?, report);
        assert!(!current.path().exists());

        // A second marker name in a single run cannot win by precedence.
        fs::copy(
            run.path().join(RETAINED_FINALIZATION_MARKER),
            run.path().join(FINALIZATION_MARKER),
        )?;
        let status_run = ArtifactStatusRun::resolve(&repo, family, &run_id)?.context("run")?;
        let error = status_run
            .open_finalized()
            .err()
            .context("ambiguous marker accepted")?;
        assert!(format!("{error:#}").contains("ambiguous finalization marker names"));

        SafeRoot::open_or_create(current.path())?
            .reserve_direct_child_directory(run_id.as_str())?;
        let error = ArtifactStatusRun::resolve(&repo, family, &run_id)
            .err()
            .context("competing coordinates accepted")?;
        assert!(format!("{error:#}").contains("competing payload coordinates"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn nonauthenticated_retention_combines_roots_and_preserves_deletion_guards() -> Result<()> {
    for family in [
        ArtifactRetentionFamily::O2Autopilot,
        ArtifactRetentionFamily::InboxWorkspace,
        ArtifactRetentionFamily::Program,
    ] {
        let (_temp, repo) = committed_repo();
        let repository = discover_artifact_repository(&repo)?;
        let current_root = repo.join(family.run_root());
        let retained_root = retained_artifact_payload_root(&repository, family)?;
        let current = current_root.join("program-current");
        let retained = retained_root.join("program-retained");
        let unsafe_retained = retained_root.join("program-unsafe");
        for (run, log) in [
            (&current, b"current\n".as_slice()),
            (&retained, b"retained\n".as_slice()),
            (&unsafe_retained, b"unsafe\n".as_slice()),
        ] {
            fs::create_dir_all(run)?;
            fs::write(run.join("events.jsonl"), log)?;
        }
        let sentinel = repo.join("outside");
        fs::write(&sentinel, b"keep")?;
        std::os::unix::fs::symlink(&sentinel, unsafe_retained.join("link"))?;
        if family == ArtifactRetentionFamily::Program {
            fs::write(retained_root.join("unrelated-sentinel"), b"keep")?;
        }

        let now = SystemTime::now();
        let mut policy = ArtifactRetentionPolicy {
            max_count: 0,
            max_age: None,
            max_total_bytes: None,
            unfinalized_grace: Some(Duration::from_secs(60)),
            reclaim_unverifiable: false,
            external_writers_stopped: false,
        };
        let prune = |policy: &ArtifactRetentionPolicy, dry_run, now| {
            prune_artifacts_at(&repo, family, family, policy, dry_run, now)
        };
        let stopped_refusal = prune(&policy, true, now)?;
        assert_eq!(stopped_refusal.refused_unfinalized_count, 3);
        assert!(stopped_refusal.entries.iter().all(|entry| entry
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("writers are stopped"))));

        policy.external_writers_stopped = true;
        let grace_refusal = prune(&policy, true, now)?;
        assert_eq!(grace_refusal.refused_unfinalized_count, 3);
        assert_eq!(grace_refusal.would_reclaim_bytes, 0);

        // Check the shared count limit before grace expiry can select additional runs.
        policy.max_count = 1;
        let count_report = prune(&policy, true, now)?;
        assert_eq!(count_report.delete_candidate_count, 2);
        assert_eq!(count_report.refused_unfinalized_count, 2);

        policy.max_count = 0;
        let expired = now + Duration::from_secs(120);
        let dry = prune(&policy, true, expired)?;
        assert_eq!(dry.scanned_bytes, 24);
        assert_eq!(dry.would_reclaim_bytes, 17);
        assert_eq!(dry.refused_unfinalized_count, 1);
        for run in [&current, &retained] {
            assert!(dry.entries.iter().any(|entry| {
                entry.action == RunArtifactPruneAction::WouldDelete
                    && repo.join(&entry.run_dir) == *run
            }));
            assert!(run.exists());
        }
        for root in [&current_root, &retained_root] {
            assert!(!root.join(ROOT_LOCK_FILE).exists());
            assert!(!root.join(RETENTION_LOCK_FILE).exists());
            assert!(!root.join(RETENTION_QUARANTINE_DIRECTORY).exists());
        }

        let applied = prune(&policy, false, expired)?;
        assert_eq!(applied.deleted_count, 2);
        assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
        assert_eq!(applied.refused_unfinalized_count, 1);
        assert!(!current.exists());
        assert!(!retained.exists());
        assert!(unsafe_retained.join("link").is_symlink());
        assert_eq!(fs::read(&sentinel)?, b"keep");
        if family == ArtifactRetentionFamily::Program {
            assert_eq!(fs::read(retained_root.join("unrelated-sentinel"))?, b"keep");
        }

        let same_id_in_current = current_root.join("program-unsafe");
        fs::create_dir(&same_id_in_current)?;
        for dry_run in [true, false] {
            let error = prune(&policy, dry_run, expired)
                .err()
                .context("competing retention coordinates accepted")?;
            assert!(format!("{error:#}").contains("competing payload coordinates"));
            assert!(same_id_in_current.is_dir());
            assert!(unsafe_retained.join("link").is_symlink());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retained_local_resume_reopens_only_the_bound_run_and_keeps_its_identity() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Supervise;
    let run_id = RunId::new("retained-resume")?;
    let mut writer = ArtifactRunWriter::reserve(&repo, family, run_id.clone(), "supervise")?;
    writer.write_bytes(
        "checkpoint-evidence.txt",
        b"retained",
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    let mut binding = writer.resume_binding()?;
    let suffix = binding
        .writer_evidence
        .reservation_id
        .strip_prefix("mars-reservation-v1-")
        .context("current reservation id")?;
    binding.writer_evidence.reservation_id = format!("maco-reservation-v1-{suffix}");
    drop(writer);
    let repository = discover_artifact_repository(&repo)?;
    let current = open_existing_run_root(&repository, family)?;
    let retained = move_to_retained_payload_root(&repo, family, &current)?;

    let current = SafeRoot::open_or_create(current.path())?;
    let competitor = current.reserve_direct_child_directory(run_id.as_str())?;
    assert!(ArtifactRunWriter::reopen_unfinalized(&repo, &binding).is_err());
    assert!(!competitor.path().join(RUN_LOCK_FILE).exists());
    fs::remove_dir(competitor.path())?;

    let mut wrong_root = binding.clone();
    wrong_root.writer_evidence.run_root_identity = current.identity().clone();
    assert!(ArtifactRunWriter::reopen_unfinalized(&repo, &wrong_root).is_err());

    let mut reopened = ArtifactRunWriter::reopen_unfinalized(&repo, &binding)?;
    assert_eq!(reopened.run_dir(), retained.path().join(run_id.as_str()));
    assert_eq!(reopened.resume_binding()?, binding);
    let report = family.final_report_relative_path();
    reopened.write_bytes(&report, b"{}", ArtifactFileDisposition::PrivateEvidence)?;
    let finalized = reopened.finalize(&report, false)?;
    assert_eq!(finalized.writer_evidence, binding.writer_evidence);
    assert_eq!(
        ArtifactRunReader::open(&repo, family, &run_id)?.read(&report)?,
        b"{}".to_vec()
    );
    assert!(!current.direct_child_exists(run_id.as_str())?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retention_prunes_both_roots_and_preserves_active_or_unverifiable_retained_runs() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let retained_id = RunId::new("retained-finalized")?;
    let current_id = RunId::new("current-finalized")?;
    let tampered_id = RunId::new("retained-tampered")?;
    let active_id = RunId::new("retained-active")?;
    finalize_private_test_run(&repo, family, &retained_id, "consult");
    finalize_private_test_run(&repo, family, &tampered_id, "consult");
    let writer = ArtifactRunWriter::reserve(&repo, family, active_id.clone(), "consult")?;
    let binding = writer.resume_binding()?;
    drop(writer);
    let repository = discover_artifact_repository(&repo)?;
    let key = repository_authenticator_key_only_for(&repository)?;
    let current = open_existing_run_root(&repository, family)?;
    let retained = move_to_retained_payload_root(&repo, family, &current)?;
    let retained_run = open_marker_scan_run(&retained, OsStr::new(retained_id.as_str()))?;
    write_base_finalization_marker(&retained_run, false, &key)?;
    finalize_private_test_run(&repo, family, &current_id, "consult");
    let current = open_existing_run_root(&repository, family)?;
    let tampered = open_marker_scan_run(&retained, OsStr::new(tampered_id.as_str()))?;
    write_private(
        &tampered.path().join(family.final_report_relative_path()),
        b"tampered",
    );
    let active = ArtifactRunWriter::reopen_unfinalized(&repo, &binding)?;

    let policy = ArtifactRetentionPolicy {
        unfinalized_grace: Some(Duration::ZERO),
        ..ArtifactRetentionPolicy::count_only(0)
    };
    let competitor = current.reserve_direct_child_directory(retained_id.as_str())?;
    assert!(prune_runs_with_policy(&repo, family, &policy, true).is_err());
    assert!(prune_runs_with_policy(&repo, family, &policy, false).is_err());
    assert!(current.direct_child_exists(current_id.as_str())?);
    assert!(retained.direct_child_exists(retained_id.as_str())?);
    fs::remove_dir(competitor.path())?;

    let keep_one = prune_runs(&repo, family, 1, true)?;
    assert_eq!(keep_one.entries.len(), 4);
    assert_eq!(keep_one.delete_candidate_count, 3);

    let dry = prune_runs_with_policy(&repo, family, &policy, true)?;
    assert_eq!(dry.refused_unfinalized_count, 2);
    assert_eq!(
        dry.entries
            .iter()
            .filter(|entry| entry.action == RunArtifactPruneAction::WouldDelete)
            .count(),
        2
    );
    assert!(!retained.direct_child_exists(QUARANTINE_DIRECTORY)?);
    let applied = prune_runs_with_policy(&repo, family, &policy, false)?;
    assert_eq!(applied.deleted_count, 2);
    assert_eq!(applied.refused_unfinalized_count, 2);
    assert_eq!(applied.reclaimed_bytes, dry.would_reclaim_bytes);
    assert!(!current.direct_child_exists(current_id.as_str())?);
    assert!(!retained.direct_child_exists(retained_id.as_str())?);
    assert!(retained.direct_child_exists(tampered_id.as_str())?);
    assert_eq!(active.resume_binding()?, binding);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn retained_local_marker_blocks_rekey_and_preserves_authenticated_evidence() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let family = RunArtifactFamily::Consult;
    let run_id = RunId::new("retained-marker")?;
    finalize_private_test_run(&repo, family, &run_id, "consult");
    let repository = discover_artifact_repository(&repo)?;
    let key = repository_authenticator_key_only_for(&repository)?;
    let current_root = open_existing_run_root(&repository, family)?;
    let retained_root = move_to_retained_payload_root(&repo, family, &current_root)?;
    let run = open_marker_scan_run(&retained_root, OsStr::new(run_id.as_str()))?;
    let marker = write_base_finalization_marker(&run, false, &key)?;
    assert!(check_run_dir_available(&repo, family, &run_id).is_err());
    assert_eq!(
        scan_registered_finalization_markers(&repository, Some(&key))?,
        1
    );

    let mut forged = marker.clone();
    forged.provenance.producer = "forged".to_string();
    forged.checksum = finalization_checksum(&forged)?;
    write_private(
        &run.path().join(RETAINED_FINALIZATION_MARKER),
        &serde_json::to_vec(&forged)?,
    );
    assert!(scan_registered_finalization_markers(&repository, Some(&key)).is_err());
    write_private(
        &run.path().join(RETAINED_FINALIZATION_MARKER),
        &serde_json::to_vec(&marker)?,
    );
    write_private(&run.path().join(FINALIZATION_MARKER), b"{}");
    let duplicate = scan_registered_finalization_markers(&repository, None)
        .expect_err("both marker names must be rejected");
    assert!(duplicate
        .to_string()
        .contains("ambiguous finalization marker"));
    fs::remove_file(run.path().join(FINALIZATION_MARKER))?;
    assert_eq!(scan_registered_finalization_markers(&repository, None)?, 1);

    let quarantine = open_or_create_named_quarantine(&retained_root, QUARANTINE_DIRECTORY)?;
    let coordinate = base_retention_coordinate(run_id.as_str(), run.identity())?;
    rename_bound_directory(
        &retained_root,
        OsStr::new(run_id.as_str()),
        run.identity(),
        &quarantine,
        OsStr::new(&coordinate),
    )?;
    assert_eq!(
        scan_registered_finalization_markers(&repository, Some(&key))?,
        1
    );

    let state = repository.common_dir.join("maco/state");
    assert!(!state.join(crate::state_journal::JOURNAL_ROOT_NAME).exists());
    let key_path = state.join(authentication_key_file_name());
    fs::rename(&key_path, state.join("key.fixture-backup"))?;
    let error = open_artifact_auth_writer(&repository)
        .err()
        .context("retained marker must block replacement of a missing key")?;
    assert!(error
        .to_string()
        .contains("existing final marker is present"));
    assert!(!key_path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
fn move_to_retained_payload_root(
    repo: &Path,
    family: RunArtifactFamily,
    current_root: &SafeRoot,
) -> Result<SafeRoot> {
    let retained = repo
        .join(".maco")
        .join(family.run_root().strip_prefix(".mars")?);
    SafeRoot::open_or_create(retained.parent().context("retained family directory")?)?;
    fs::rename(current_root.path(), &retained)?;
    let retained_root = SafeRoot::open_existing(retained)?;
    assert_eq!(retained_root.identity(), current_root.identity());
    Ok(retained_root)
}

#[cfg(target_os = "linux")]
fn write_base_finalization_marker(
    root: &SafeRoot,
    private: bool,
    key: &RepositoryAuthenticator,
) -> Result<ArtifactFinalization> {
    let (mut marker, _, _) = read_finalization_marker(root, private)?;
    let suffix = marker
        .writer_evidence
        .reservation_id
        .strip_prefix("mars-reservation-v1-")
        .context("current reservation id")?;
    marker.writer_evidence.reservation_id = format!("maco-reservation-v1-{suffix}");
    marker.checksum = finalization_checksum(&marker)?;
    marker.hmac_sha256 = finalization_hmac(key, &marker)?;
    let path = root.path().join(RETAINED_FINALIZATION_MARKER);
    fs::rename(root.path().join(FINALIZATION_MARKER), &path)?;
    write_private(&path, &serde_json::to_vec(&marker)?);
    Ok(marker)
}

#[cfg(target_os = "linux")]
fn base_retention_coordinate(run_id: &str, payload: &FileIdentity) -> Result<String> {
    let binding = serde_json::to_vec(&("artifact-retention-quarantine-v1", run_id, payload))?;
    Ok(format!(".maco-retention-{}", sha256_hex(&binding)))
}

#[cfg(target_os = "linux")]
fn with_external_artifact_test_repository(test: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    use crate::machine_global::{
        with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
    };
    use crate::repository_state::eligible_control_tempdir;

    let Some(temp) = eligible_control_tempdir() else {
        return Ok(());
    };
    let base = fs::canonicalize(temp.path())?;
    let repo = base.join("repo");
    Repository::init(&repo)?;
    let control = SafeRoot::open_or_create(base.join("control"))?;
    let config = base.join("machine-global.json");
    write_private(
        &config,
        &serde_json::to_vec(&MachineGlobalConfig {
            version: 1,
            state_root: base.join("machine-state"),
            repository_state_root: Some(control.path().to_path_buf()),
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    );
    let selection =
        RepositoryStateSelection::load(&config)?.with_test_registry(base.join("registrations"));
    with_test_repository_state_selection(selection, || test(&repo))
}

#[cfg(target_os = "linux")]
#[test]
fn inbox_status_and_collect_respect_retained_private_marker_authority() -> Result<()> {
    with_external_artifact_test_repository(|repo| {
        let family = RunArtifactFamily::Inbox;
        let run_id = RunId::new("retained-private-status")?;
        finalize_private_test_run(repo, family, &run_id, family.label());
        let repository = discover_artifact_repository(repo)?;
        let key = repository_authenticator_key_only_for(&repository)?;
        let control = open_artifact_control(&repository, family, run_id.as_str(), false)?
            .context("private artifact control")?;
        let current = open_existing_run_root(&repository, family)?;
        let retained = move_to_retained_payload_root(repo, family, &current)?;
        write_base_finalization_marker(&control.run, true, &key)?;
        let payload = retained.path().join(run_id.as_str());
        assert!(!payload.join(RETAINED_FINALIZATION_MARKER).exists());
        assert_eq!(
            crate::inbox::inbox_status(repo, run_id.clone())?.final_report,
            Some(serde_json::json!({"status": "done"}))
        );
        assert_eq!(
            crate::inbox::collect_inbox_run(repo, run_id.clone())?,
            serde_json::json!({"status": "done"})
        );

        // An authentic private marker moved into the payload is never authority.
        fs::rename(
            control.run.path().join(RETAINED_FINALIZATION_MARKER),
            payload.join(RETAINED_FINALIZATION_MARKER),
        )?;
        assert!(crate::inbox::inbox_status(repo, run_id.clone()).is_err());
        assert!(crate::inbox::collect_inbox_run(repo, run_id).is_err());
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn external_retention_recovers_base_intent_from_retained_payload_root() -> Result<()> {
    with_external_artifact_test_repository(|repo| {
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("retained-external")?;
        finalize_private_test_run(repo, family, &run_id, "consult");
        let repository = discover_artifact_repository(repo)?;
        let key = repository_authenticator_key_only_for(&repository)?;
        let control = open_artifact_control(&repository, family, run_id.as_str(), false)?
            .context("private artifact control")?;
        let current_root = open_existing_run_root(&repository, family)?;
        let retained_root = move_to_retained_payload_root(repo, family, &current_root)?;
        let marker = write_base_finalization_marker(&control.run, true, &key)?;
        assert_eq!(scan_registered_finalization_markers(&repository, None)?, 1);
        assert_eq!(
            scan_registered_finalization_markers(&repository, Some(&key))?,
            1
        );

        let payload = retained_root.bind_existing_direct_child_directory(run_id.as_str())?;
        let mut intent = ArtifactRetentionIntent {
            run_id: run_id.as_str().to_string(),
            payload_root: retained_root.identity().clone(),
            payload: payload.identity().clone(),
            control_runs: control.runs.identity().clone(),
            control_run: control.run.identity().clone(),
            quarantine: base_retention_coordinate(run_id.as_str(), payload.identity())?,
        };
        assert_eq!(intent.payload, marker.writer_evidence.run_identity);
        let canonical = intent.quarantine.clone();
        intent.quarantine = format!("{canonical}0");
        AtomicStateWriter::write_direct(
            &control.root,
            RETENTION_INTENT,
            &serde_json::to_vec(&intent)?,
        )?;
        assert!(scan_registered_finalization_markers(&repository, Some(&key)).is_err());
        assert!(prune_runs(repo, family, 0, false).is_err());
        assert!(retained_root.direct_child_exists(run_id.as_str())?);
        assert!(control.runs.direct_child_exists(run_id.as_str())?);

        intent.quarantine = canonical;
        intent.payload_root = control.root.identity().clone();
        AtomicStateWriter::write_direct(
            &control.root,
            RETENTION_INTENT,
            &serde_json::to_vec(&intent)?,
        )?;
        assert!(scan_registered_finalization_markers(&repository, Some(&key)).is_err());
        assert!(prune_runs(repo, family, 0, false).is_err());
        assert!(retained_root.direct_child_exists(run_id.as_str())?);

        intent.payload_root = retained_root.identity().clone();
        AtomicStateWriter::write_direct(
            &control.root,
            RETENTION_INTENT,
            &serde_json::to_vec(&intent)?,
        )?;
        let quarantine = open_or_create_named_quarantine(&retained_root, QUARANTINE_DIRECTORY)?;
        rename_bound_directory(
            &retained_root,
            OsStr::new(run_id.as_str()),
            &intent.payload,
            &quarantine,
            OsStr::new(&intent.quarantine),
        )?;
        assert_eq!(
            scan_registered_finalization_markers(&repository, Some(&key))?,
            1
        );
        prune_runs(repo, family, 0, false)?;
        assert!(read_retention_intent(&control.root)?.is_none());
        assert!(!control.runs.direct_child_exists(run_id.as_str())?);
        assert!(quarantine.is_empty()?);
        assert!(!current_root.path().exists());
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn external_retention_replay_preserves_private_invocation_reservations() -> Result<()> {
    with_external_artifact_test_repository(|repo| {
        let family = RunArtifactFamily::Supervise;
        let run_id = RunId::new("retention-pending-invocation")?;
        let mut writer =
            ArtifactRunWriter::reserve(repo, family, run_id.clone(), "mars-supervise")?;
        let runtime = SafeRoot::open_or_create(repo.with_file_name("invocations"))?;
        writer.bind_supervisor_invocation_runtime(runtime)?;
        let scratch = writer.create_supervisor_invocation_scratch_dir("incoming")?;
        let repository = discover_artifact_repository(repo)?;
        let control = open_artifact_control(&repository, family, run_id.as_str(), false)?
            .context("private artifact control")?;
        let payload_root = open_existing_run_root(&repository, family)?;
        let payload = payload_root.bind_existing_direct_child_directory(run_id.as_str())?;
        let intent = ArtifactRetentionIntent {
            run_id: run_id.as_str().to_string(),
            payload_root: payload_root.identity().clone(),
            payload: payload.identity().clone(),
            control_runs: control.runs.identity().clone(),
            control_run: control.run.identity().clone(),
            quarantine: retention_item_quarantine_name(run_id.as_str(), payload.identity())?
                .into_string()
                .expect("UTF-8 retention quarantine name"),
        };
        drop(writer);
        AtomicStateWriter::write_direct(
            &control.root,
            RETENTION_INTENT,
            &serde_json::to_vec(&intent)?,
        )?;
        let cleanup = crate::safe_state::quarantined_direct_child_cleanup_name(
            run_id.as_str(),
            &intent.control_run,
        )?;
        let recovering = control.runs.path().join(cleanup);
        for control_path in [control.run.path(), recovering.as_path()] {
            if control_path == recovering.as_path() {
                fs::rename(control.run.path(), &recovering)?;
            }
            let error = prune_runs(repo, family, 0, false)
                .err()
                .context("prune replay must refuse an unresolved invocation")?;
            assert!(format!("{error:#}").contains(
                "retention recovery refuses unresolved private supervisor invocation scratch"
            ));
            assert!(payload.path().is_dir());
            assert!(control_path
                .join(invocation_recovery_name(Path::new("incoming")))
                .is_dir());
            assert!(scratch.path().is_dir());
            assert!(read_retention_intent(&control.root)?.is_some());
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn external_retention_replay_accepts_a_prepared_empty_control_quarantine() -> Result<()> {
    with_external_artifact_test_repository(|repo| {
        let family = RunArtifactFamily::Supervise;
        let run_id = RunId::new("retention-prepared-control")?;
        drop(ArtifactRunWriter::reserve(
            repo,
            family,
            run_id.clone(),
            "mars-supervise",
        )?);
        let repository = discover_artifact_repository(repo)?;
        let control = open_artifact_control(&repository, family, run_id.as_str(), false)?
            .context("private artifact control")?;
        let payload_root = open_existing_run_root(&repository, family)?;
        let payload = payload_root.bind_existing_direct_child_directory(run_id.as_str())?;
        let intent = ArtifactRetentionIntent {
            run_id: run_id.as_str().to_string(),
            payload_root: payload_root.identity().clone(),
            payload: payload.identity().clone(),
            control_runs: control.runs.identity().clone(),
            control_run: control.run.identity().clone(),
            quarantine: retention_item_quarantine_name(run_id.as_str(), payload.identity())?
                .into_string()
                .expect("UTF-8 retention quarantine name"),
        };
        AtomicStateWriter::write_direct(
            &control.root,
            RETENTION_INTENT,
            &serde_json::to_vec(&intent)?,
        )?;
        {
            let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
            crate::safe_state::interrupt_after_quarantine_container_prepare();
            let error = crate::safe_state::remove_quarantined_direct_child_tree(
                &control.runs,
                run_id.as_str(),
                &intent.control_run,
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )
            .err()
            .context("expected preparation interruption")?;
            assert!(format!("{error:#}")
                .contains("injected interruption after durable quarantine container preparation"));
        }
        let cleanup = crate::safe_state::quarantined_direct_child_cleanup_name(
            run_id.as_str(),
            &intent.control_run,
        )?;
        assert!(control.runs.direct_child_exists(run_id.as_str())?);
        assert!(control.runs.direct_child_exists(&cleanup)?);
        assert!(crate::safe_state::quarantined_payload_root(
            &control.runs,
            &cleanup,
            &intent.control_run
        )?
        .is_none());
        prune_runs(repo, family, 0, false)?;
        assert!(read_retention_intent(&control.root)?.is_none());
        assert!(!control.runs.direct_child_exists(run_id.as_str())?);
        assert!(!control.runs.direct_child_exists(&cleanup)?);
        assert!(!payload_root.direct_child_exists(run_id.as_str())?);
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn retention_intent_recovers_orphan_proofs_in_payload_and_control_roots() -> Result<()> {
    for control_crash in [false, true] {
        let temp = TempDir::new()?;
        let payload_root = SafeRoot::open_or_create(temp.path().join("payloads"))?;
        let quarantine = SafeRoot::open_or_create(temp.path().join("quarantine"))?;
        let controls = SafeRoot::open_or_create(temp.path().join("controls"))?;
        let payload = payload_root.reserve_direct_child_directory("retention-run")?;
        let control = controls.reserve_direct_child_directory("retention-run")?;
        let intent = ArtifactRetentionIntent {
            run_id: "retention-run".to_string(),
            payload_root: payload_root.identity().clone(),
            payload: payload.identity().clone(),
            control_runs: controls.identity().clone(),
            control_run: control.identity().clone(),
            quarantine: retention_item_quarantine_name("retention-run", payload.identity())?
                .into_string()
                .expect("UTF-8 quarantine coordinate"),
        };
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        if control_crash {
            crate::safe_state::quarantine_directory_between(
                &payload_root,
                OsStr::new(&intent.run_id),
                &quarantine,
                OsStr::new(&intent.quarantine),
                &intent.payload,
            )?;
            crate::safe_state::remove_quarantined_direct_child_tree(
                &quarantine,
                &intent.quarantine,
                &intent.payload,
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )?;
            crate::safe_state::interrupt_quarantine_container_cleanup(true);
            assert!(remove_direct_child_tree(
                &controls,
                &intent.run_id,
                Some(&intent.control_run),
                TreeLinkPolicy::RejectLinksAndSpecialFiles
            )
            .is_err());
            assert_eq!(controls.direct_child_names_bounded(8)?.len(), 1);
        } else {
            crate::safe_state::interrupt_quarantine_container_cleanup(true);
            assert!(
                finish_retention_intent(&payload_root, &quarantine, &controls, &intent).is_err()
            );
            let names = quarantine.direct_child_names_bounded(8)?;
            assert!(names
                .iter()
                .any(|name| crate::safe_state::is_empty_container_cleanup_proof(
                    &quarantine,
                    name
                )
                .unwrap_or(false)));
        }
        finish_retention_intent(&payload_root, &quarantine, &controls, &intent)?;
        // The intent can outlive both completed deletions as well.
        finish_retention_intent(&payload_root, &quarantine, &controls, &intent)?;
        assert!(payload_root.is_empty()?);
        assert!(quarantine.is_empty()?);
        assert!(controls.is_empty()?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn scratch_cleanup_recovers_orphan_proof_after_container_removal() -> Result<()> {
    let (_temp, repo) = committed_repo();
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Consult,
        RunId::new("scratch-orphan-proof")?,
        "consult",
    )?;
    let before = writer.run.direct_child_names_bounded(16)?;
    let scratch = writer.create_scratch_dir("incoming")?;
    let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
    crate::safe_state::interrupt_quarantine_container_cleanup(true);
    assert!(writer.discard_scratch(&scratch).is_err());
    assert!(!scratch.path().exists());
    assert_eq!(writer.outstanding_scratches.len(), 1);
    writer.discard_scratch(&scratch)?;
    assert!(writer.outstanding_scratches.is_empty());
    assert_eq!(writer.run.direct_child_names_bounded(16)?, before);
    Ok(())
}
