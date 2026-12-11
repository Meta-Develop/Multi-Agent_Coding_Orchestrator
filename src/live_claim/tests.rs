use super::*;
use std::sync::Arc;

#[cfg(target_os = "linux")]
#[test]
fn drvfs_link_fallback_creates_updates_and_releases_claims() -> Result<()> {
    let temp = tempfile::tempdir()?;
    SafeRoot::open_or_create(claims_dir(temp.path()))?;
    let draft = temp.path().join("draft.md");
    fs::write(
        &draft,
        initial_draft_text(
            "link-claim",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/claim.rs",
        ),
    )?;
    let _fault = ClaimAtomicTestFaultGuard::install(Some(libc::EINVAL), None);
    CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
    apply_with_clock(
        temp.path(),
        &draft,
        "owner",
        &LiveClock::parse("2026-05-20T00:00:00Z")?,
    )?;
    heartbeat_with_clock(
        temp.path(),
        "link-claim",
        "owner",
        &LiveClock::parse("2026-05-20T00:01:00Z")?,
    )?;
    let report = mutate_claim(
        temp.path(),
        "link-claim",
        "owner",
        &LiveClock::parse("2026-05-20T00:02:00Z")?,
        ClaimMutation::OwnerRelease {
            status: "done",
            reason: "finished",
        },
        |_| Ok(()),
    )?;
    assert_eq!(report.status.as_deref(), Some("done"));
    assert_eq!(
        fs::metadata(claims_dir(temp.path()).join("link-claim.md"))?.nlink(),
        1
    );
    assert!(fallback_residue_paths(&claims_dir(temp.path()))?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linked_claim_creation_recovers_only_identical_two_link_generations() -> Result<()> {
    for conflict in [false, true] {
        let temp = tempfile::tempdir()?;
        let root = SafeRoot::open_or_create(claims_dir(temp.path()))?;
        let lock = acquire_claim_board_lock(&root)?;
        let directory = open_claim_board_directory(&root)?;
        let contents = claim_text(
            "link-claim",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/claim.rs",
        );
        let staged =
            stage_claim_file(&directory, OsStr::new("link-claim.md"), contents.as_bytes())?;
        if conflict {
            let _fault = ClaimAtomicTestFaultGuard::install(
                None,
                Some(ClaimFallbackCrashPoint::LinkPublication),
            );
            CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
            assert!(
                move_regular_noreplace(&directory, &staged.name, OsStr::new("link-claim.md"))
                    .is_err()
            );
            // Simulate a concurrent writer replacing the published claim with a new generation.
            fs::remove_file(root.path().join("link-claim.md"))?;
            AtomicStateWriter::write_direct(&root, "link-claim.md", b"concurrent generation")?;
            assert_eq!(fs::metadata(root.path().join(&staged.name))?.nlink(), 1);
            assert!(recover_claim_fallback_transactions(&root, &lock).is_err());
            assert!(root.direct_child_exists(&staged.name)?);
            assert_eq!(
                fs::read(root.path().join("link-claim.md"))?,
                b"concurrent generation"
            );
        } else {
            let _fault = ClaimAtomicTestFaultGuard::install(
                Some(libc::EINVAL),
                Some(ClaimFallbackCrashPoint::LinkPublication),
            );
            CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
            assert!(
                move_regular_noreplace(&directory, &staged.name, OsStr::new("link-claim.md"))
                    .is_err()
            );
            assert_eq!(fs::metadata(root.path().join(&staged.name))?.nlink(), 2);
            recover_claim_fallback_transactions(&root, &lock)?;
            assert!(!root.direct_child_exists(&staged.name)?);
            assert_eq!(
                read_entry_generation(&root, OsStr::new("link-claim.md"), MAX_CLAIM_BYTES)?.bytes,
                contents.as_bytes()
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linked_existing_claim_recovers_displacement_and_publication_interruptions() -> Result<()> {
    for publish_new in [false, true] {
        let temp = tempfile::tempdir()?;
        write_claim(
            temp.path(),
            "link-existing",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let root = SafeRoot::open_existing(claims_dir(temp.path()))?;
        let lock = acquire_claim_board_lock(&root)?;
        let (_, board) = load_stable_claim_board(&root, &lock)?;
        let directory = open_claim_board_directory(&root)?;
        let target = OsStr::new("link-existing.md");
        let previous = board.entries.get(target).context("old generation")?;
        let updated = claim_text(
            "link-existing",
            "owner",
            "active",
            "2026-05-20T00:01:00Z",
            "src/claim.rs",
        );
        let staged = stage_claim_file(&directory, target, updated.as_bytes())?;
        let transaction = ClaimFallbackTransaction::new(target, &board, previous, &staged)?;
        let _fault = ClaimAtomicTestFaultGuard::install(Some(libc::EINVAL), None);
        CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
        if publish_new {
            rename_claim_entry(
                &directory,
                target,
                &transaction.name,
                libc::RENAME_NOREPLACE,
            )?;
            CLAIM_TEST_FALLBACK_CRASH
                .with(|value| value.set(Some(ClaimFallbackCrashPoint::LinkPublication)));
            assert!(
                rename_claim_entry(&directory, &staged.name, target, libc::RENAME_NOREPLACE)
                    .is_err()
            );
        } else {
            CLAIM_TEST_FALLBACK_CRASH
                .with(|value| value.set(Some(ClaimFallbackCrashPoint::LinkPublication)));
            assert!(rename_claim_entry(
                &directory,
                target,
                &transaction.name,
                libc::RENAME_NOREPLACE
            )
            .is_err());
        }
        prepare_claim_board(&root, &lock)?;
        let observed = read_entry_generation(&root, target, MAX_CLAIM_BYTES)?;
        assert_eq!(
            observed.bytes,
            if publish_new {
                updated.as_bytes()
            } else {
                previous.bytes.as_slice()
            }
        );
        assert!(fallback_residue_paths(root.path())?.is_empty());
        assert!(!root.direct_child_exists(&staged.name)?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_claim_link_preserves_board_with_duplicate_fallback_transactions() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "link-existing",
        "owner",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let root = SafeRoot::open_existing(claims_dir(temp.path()))?;
    let lock = acquire_claim_board_lock(&root)?;
    let (_, board) = load_stable_claim_board(&root, &lock)?;
    let directory = open_claim_board_directory(&root)?;
    let target = OsStr::new("link-existing.md");
    let previous = board.entries.get(target).context("old generation")?;
    let updated = claim_text(
        "link-existing",
        "owner",
        "active",
        "2026-05-20T00:01:00Z",
        "src/claim.rs",
    );
    let staged = stage_claim_file(&directory, target, updated.as_bytes())?;
    let transaction = ClaimFallbackTransaction::new(target, &board, previous, &staged)?;
    let intent = ClaimLinkIntent::new(target, &transaction.name, previous);
    {
        let _fault = ClaimAtomicTestFaultGuard::install(
            None,
            Some(ClaimFallbackCrashPoint::LinkPublication),
        );
        CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
        let error = move_regular_noreplace(&directory, target, &transaction.name)
            .expect_err("hard-link interruption must leave its journal");
        assert!(is_injected_claim_fallback_crash(&error));
    }
    let legacy = transaction
        .name
        .to_str()
        .context("fallback transaction name")?
        .replacen(
            CLAIM_FALLBACK_RESIDUE_PREFIX,
            LEGACY_CLAIM_FALLBACK_RESIDUE_PREFIX,
            1,
        );
    let legacy_path = root.path().join(legacy);
    fs::copy(root.path().join(&transaction.name), &legacy_path)?;
    let journal = root.path().join(&intent.name);
    let journal_before = fs::read(&journal)?;
    let max_entries = MAX_CLAIM_ENTRIES + MAX_CLAIM_RESIDUE_ENTRIES;
    let names_before = raw_claim_entry_names(&root, max_entries)?;

    let error = prepare_claim_board(&root, &lock)
        .expect_err("matching legacy and current fallbacks must fail closed");
    assert!(format!("{error:#}").contains("duplicate or ambiguous fallback transaction residue"));
    assert_eq!(raw_claim_entry_names(&root, max_entries)?, names_before);
    assert_eq!(read_linked_claim(&directory, target, 2)?, *previous);
    assert_eq!(
        read_linked_claim(&directory, &transaction.name, 2)?,
        *previous
    );
    assert_eq!(
        read_entry_generation(&root, &staged.name, MAX_CLAIM_BYTES)?,
        staged.generation
    );
    assert_eq!(fs::read(&legacy_path)?, previous.bytes);
    assert_eq!(fs::read(&journal)?, journal_before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_claim_link_intent_recovers_each_publication_phase() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for (source_present, target_present) in [(true, false), (true, true), (false, true)] {
        let temp = tempfile::tempdir()?;
        let root = SafeRoot::open_or_create(claims_dir(temp.path()))?;
        let lock = acquire_claim_board_lock(&root)?;
        let directory = open_claim_board_directory(&root)?;
        let target = OsStr::new("legacy-link.md");
        let contents = claim_text(
            "legacy-link",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/claim.rs",
        );
        let staged = stage_claim_file(&directory, target, contents.as_bytes())?;
        let intent = ClaimLinkIntent::new(&staged.name, target, &staged.generation);
        let name = intent.name.to_str().context("link intent name")?;
        let legacy = name.replacen(".mars-live-link-v1.", ".maco-live-link-v1.", 1);
        let journal = root.path().join(legacy);
        fs::write(&journal, b"")?;
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;
        let source = root.path().join(&staged.name);
        let published = root.path().join(target);
        match (source_present, target_present) {
            (true, true) => fs::hard_link(&source, &published)?,
            (false, true) => fs::rename(&source, &published)?,
            _ => {}
        }

        prepare_claim_board(&root, &lock)?;
        assert!(!source.exists());
        assert!(!journal.exists());
        assert_eq!(published.exists(), target_present);
        if target_present {
            assert_eq!(
                read_entry_generation(&root, target, MAX_CLAIM_BYTES)?,
                staged.generation
            );
        }
        assert_eq!(
            load_stable_claim_board(&root, &lock)?.0.len(),
            usize::from(target_present)
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_claim_replacement_recovers_displacement_and_publication() -> Result<()> {
    for (publish_new, linked, interrupt_restore) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (false, false, true),
    ] {
        let temp = tempfile::tempdir()?;
        write_claim(
            temp.path(),
            "legacy-old",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let root = SafeRoot::open_existing(claims_dir(temp.path()))?;
        let lock = acquire_claim_board_lock(&root)?;
        let (_, board) = load_stable_claim_board(&root, &lock)?;
        let directory = open_claim_board_directory(&root)?;
        let target = OsStr::new("legacy-old.md");
        let previous = board.entries.get(target).context("old generation")?;
        let updated = claim_text(
            "legacy-old",
            "owner",
            "active",
            "2026-05-20T00:01:00Z",
            "src/claim.rs",
        );
        let staged = stage_claim_file(&directory, target, updated.as_bytes())?;
        let transaction = ClaimFallbackTransaction::new(target, &board, previous, &staged)?;
        let legacy = transaction
            .name
            .to_str()
            .context("displaced claim name")?
            .replacen(".mars-live-old-v1.", ".maco-live-old-v1.", 1);
        let displaced = OsStr::new(&legacy);

        if linked {
            if publish_new {
                fs::rename(root.path().join(target), root.path().join(displaced))?;
            }
            let (source, destination) = if publish_new {
                (staged.name.as_os_str(), target)
            } else {
                (target, displaced)
            };
            let intent = ClaimLinkIntent::new(
                source,
                destination,
                if publish_new {
                    &staged.generation
                } else {
                    previous
                },
            );
            {
                let _fault = ClaimAtomicTestFaultGuard::install(
                    None,
                    Some(ClaimFallbackCrashPoint::LinkPublication),
                );
                CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
                let error = move_regular_noreplace(&directory, source, destination)
                    .expect_err("hard-link interruption must leave its journal");
                assert!(is_injected_claim_fallback_crash(&error));
            }
            let legacy_intent = intent.name.to_str().context("link intent name")?.replacen(
                ".mars-live-link-v1.",
                ".maco-live-link-v1.",
                1,
            );
            fs::rename(
                root.path().join(&intent.name),
                root.path().join(legacy_intent),
            )?;
        } else {
            fs::rename(root.path().join(target), root.path().join(displaced))?;
            if publish_new {
                fs::rename(root.path().join(&staged.name), root.path().join(target))?;
            }
        }

        if interrupt_restore {
            // Recovery on a filesystem without renameat2 leaves a current
            // link intent bound to the still-legacy displaced pathname.
            let _fault = ClaimAtomicTestFaultGuard::install(
                None,
                Some(ClaimFallbackCrashPoint::LinkPublication),
            );
            CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(Some(libc::EINVAL)));
            let error = prepare_claim_board(&root, &lock)
                .expect_err("restore interruption must leave mixed-version evidence");
            assert!(is_injected_claim_fallback_crash(&error));
            assert_eq!(read_linked_claim(&directory, displaced, 2)?, *previous);
            assert_eq!(read_linked_claim(&directory, target, 2)?, *previous);
        }
        prepare_claim_board(&root, &lock)?;
        assert!(!root.direct_child_exists(displaced)?);
        assert!(!root.direct_child_exists(&staged.name)?);
        let (_, recovered) = load_stable_claim_board(&root, &lock)?;
        assert_eq!(
            recovered.entries.get(target),
            Some(if publish_new {
                &staged.generation
            } else {
                previous
            }),
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_claim_link_intents_refuse_malformed_or_ambiguous_evidence() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for defect in ["identity", "duplicate", "nonempty", "unbound"] {
        let temp = tempfile::tempdir()?;
        let root = SafeRoot::open_or_create(claims_dir(temp.path()))?;
        let lock = acquire_claim_board_lock(&root)?;
        let directory = open_claim_board_directory(&root)?;
        let target = OsStr::new("legacy-link.md");
        let staged = stage_claim_file(&directory, target, b"legacy contents")?;
        let unknown = OsStr::new(".unknown-source");
        let source = if defect == "unbound" {
            fs::rename(root.path().join(&staged.name), root.path().join(unknown))?;
            unknown
        } else {
            staged.name.as_os_str()
        };
        fs::hard_link(root.path().join(source), root.path().join(target))?;
        let intent = ClaimLinkIntent::new(source, target, &staged.generation);
        let name = intent.name.to_str().context("link intent name")?;
        let mut legacy = name.replacen(".mars-live-link-v1.", ".maco-live-link-v1.", 1);
        if defect == "identity" {
            let identity_offset =
                ".maco-live-link-v1.".len() + intent.source.len() + intent.target.len() + 2;
            legacy.insert(identity_offset, '0');
        }
        let journal = root.path().join(legacy);
        fs::write(
            &journal,
            if defect == "nonempty" {
                b"x".as_slice()
            } else {
                b""
            },
        )?;
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o600))?;
        if defect == "duplicate" {
            fs::write(root.path().join(&intent.name), b"")?;
            fs::set_permissions(
                root.path().join(&intent.name),
                fs::Permissions::from_mode(0o600),
            )?;
        }

        let error = prepare_claim_board(&root, &lock).expect_err(defect);
        let expected = match defect {
            "identity" => "invalid claim link identity",
            "duplicate" => "duplicate or ambiguous claim link intents",
            "nonempty" => "empty and owner-private",
            _ => "endpoint is not bound",
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert!(journal.exists());
        assert_eq!(read_linked_claim(&directory, source, 2)?, staged.generation);
        assert_eq!(read_linked_claim(&directory, target, 2)?, staged.generation);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projection_intent_recovers_committed_authority_and_refuses_stable_identity_drift() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().join(LIVE_CONTROL_DIRECTORY))?;
    let projection = temp.path().join("projection");
    let placement = LivePlacement {
        root: Some(root.clone()),
        projection: Some(projection.clone()),
        context: None,
    };
    let lock = acquire_claim_board_lock(&root)?;
    let name = OsStr::new("projection-claim.md");
    let contents = claim_text(
        "projection-claim",
        "owner",
        "active",
        "2026-05-20T00:00:00Z",
        "src/projection.rs",
    );
    begin_projection(&placement, &lock, name, contents.as_bytes())?;
    AtomicStateWriter::write_direct(&root, name, contents.as_bytes())?;
    inspect_projection(&placement)?;
    sync_projection(&placement, &lock)?;
    assert_eq!(fs::read(projection.join(name))?, contents.as_bytes());
    inspect_projection(&placement)?;
    AtomicStateWriter::write_direct(
        &SafeRoot::open_existing(&projection)?,
        name,
        contents.as_bytes(),
    )?;
    assert!(inspect_projection(&placement).is_err());
    assert!(sync_projection(&placement, &lock).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn external_live_mutators_use_authority_and_synchronized_projection() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let base = fs::canonicalize(temp.path())?;
    let repo_path = base.join("repo");
    git2::Repository::init(&repo_path)?;
    SafeRoot::open_or_create(base.join("control"))?;
    let config = base.join("machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec(&crate::machine_global::MachineGlobalConfig {
            version: 1,
            state_root: base.join("machine-state"),
            repository_state_root: Some(base.join("control")),
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let selection = crate::machine_global::RepositoryStateSelection::load(&config)?
        .with_test_registry(base.join("registrations"));
    crate::machine_global::with_test_repository_state_selection(selection, || -> Result<()> {
        for (id, timestamp) in [
            ("stale-projection", "2026-05-20T00:00:00Z"),
            ("released-projection", "2026-05-20T02:00:00Z"),
        ] {
            let draft = base.join("draft.md");
            fs::write(
                &draft,
                initial_draft_text(id, "owner", "active", timestamp, "src/claim.rs"),
            )?;
            apply_with_clock(&repo_path, &draft, "owner", &LiveClock::parse(timestamp)?)?;
            if id == "stale-projection" {
                heartbeat_with_clock(
                    &repo_path,
                    id,
                    "owner",
                    &LiveClock::parse("2026-05-20T00:01:00Z")?,
                )?;
                override_release_with_clock(
                    &repo_path,
                    id,
                    "maintainer",
                    "stale claim",
                    &LiveClock::parse("2026-05-20T02:00:00Z")?,
                )?;
            } else {
                mutate_claim(
                    &repo_path,
                    id,
                    "owner",
                    &LiveClock::parse("2026-05-20T02:01:00Z")?,
                    ClaimMutation::OwnerRelease {
                        status: "done",
                        reason: "finished",
                    },
                    |_| Ok(()),
                )?;
            }
        }
        let now = LiveClock::parse("2026-05-20T02:02:00Z")?;
        assert_eq!(status(&repo_path, &now)?.claim_count, 2);
        assert_eq!(status(&repo_path, &now)?.lock_count, 0);
        assert!(validate(&repo_path, &now)?.valid);
        let placement = resolve_live_placement(&repo_path, false)?;
        let root = placement.root.as_ref().context("authority root")?;
        for id in ["stale-projection", "released-projection"] {
            let name = format!("{id}.md");
            assert_eq!(
                fs::read(root.path().join(&name))?,
                fs::read(claims_dir(&repo_path).join(&name))?
            );
        }
        assert!(!claims_dir(&repo_path).join(BOARD_LOCK_FILE).exists());
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn captured_claim_identity_is_live_on_parent_and_two_scoped_threads() {
    let identity = current_claim_process_identity();
    assert!(identity.process_start_time.is_some());
    let expected = ClaimProcessLivenessObservation {
        liveness: ClaimProcessLiveness::Live,
        reason: ClaimProcessLivenessReason::Matched,
    };
    assert_eq!(claim_process_liveness_observation(&identity), expected);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| claim_process_liveness_observation(&identity));
        let second = scope.spawn(|| claim_process_liveness_observation(&identity));
        assert_eq!(first.join().unwrap(), expected);
        assert_eq!(second.join().unwrap(), expected);
    });
}

#[test]
fn claim_liveness_observation_preserves_classification_and_single_probe() {
    let identity = ClaimProcessIdentity {
        pid: 17,
        process_start_time: Some("linux-v2:17:11111111-2222-3333-4444-555555555555:456".into()),
    };
    let cases = [
        (
            Ok("linux-v2:17:11111111-2222-3333-4444-555555555555:456".to_string()),
            ClaimProcessLiveness::Live,
            ClaimProcessLivenessReason::Matched,
        ),
        (
            Ok("linux-v2:17:11111111-2222-3333-4444-555555555555:457".to_string()),
            ClaimProcessLiveness::Interrupted,
            ClaimProcessLivenessReason::DifferentStartToken {
                pid: 17,
                expected: "linux-v2:17:11111111-2222-3333-4444-555555555555:456".into(),
                observed: "linux-v2:17:11111111-2222-3333-4444-555555555555:457".into(),
            },
        ),
        (
            Err(anyhow::Error::new(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            ))),
            ClaimProcessLiveness::Interrupted,
            ClaimProcessLivenessReason::ReadFailure {
                error_kind: Some(std::io::ErrorKind::NotFound),
            },
        ),
        (
            Err(
                anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                    .context("private reader context must not escape"),
            ),
            ClaimProcessLiveness::Unknown,
            ClaimProcessLivenessReason::ReadFailure {
                error_kind: Some(std::io::ErrorKind::PermissionDenied),
            },
        ),
        (
            Err(anyhow::anyhow!("private malformed process token")),
            ClaimProcessLiveness::Unknown,
            ClaimProcessLivenessReason::ReadFailure { error_kind: None },
        ),
    ];
    for (result, liveness, reason) in cases {
        let calls = std::cell::Cell::new(0);
        let observed = claim_process_liveness_observation_with_probe(&identity, |pid| {
            assert_eq!(pid, identity.pid);
            calls.set(calls.get() + 1);
            result
        });
        assert_eq!(calls.get(), 1);
        assert_eq!(
            observed,
            ClaimProcessLivenessObservation { liveness, reason }
        );
        assert!(!format!("{:?}", observed.reason).contains("private"));
    }
    let missing = ClaimProcessIdentity {
        process_start_time: None,
        ..identity
    };
    let observed = claim_process_liveness_observation_with_probe(&missing, |_| {
        panic!("missing recorded token must not probe")
    });
    assert_eq!(observed.liveness, ClaimProcessLiveness::Unknown);
    assert_eq!(
        observed.reason,
        ClaimProcessLivenessReason::MissingRecordedToken
    );
}

#[test]
fn claim_liveness_rejects_oversized_tokens_without_diagnostic_values() {
    let token = "界".repeat(512);
    let identity = ClaimProcessIdentity {
        pid: 17,
        process_start_time: Some(token.clone()),
    };
    let observed = claim_process_liveness_observation_with_probe(&identity, |_| {
        panic!("unsupported recorded token must not probe")
    });
    assert_eq!(observed.liveness, ClaimProcessLiveness::Unknown);
    assert_eq!(
        observed.reason,
        ClaimProcessLivenessReason::UnsupportedRecordedToken
    );
    assert!(!format!("{:?}", observed.reason).contains(&token));
}

#[test]
fn legacy_and_malformed_claim_incarnations_remain_unknown_without_probing() {
    for token in [
        "123:456",
        "malformed",
        "linux-v2:18:11111111-2222-3333-4444-555555555555:456",
    ] {
        let identity = ClaimProcessIdentity {
            pid: 17,
            process_start_time: Some(token.into()),
        };
        let observation = claim_process_liveness_observation_with_probe(&identity, |_| {
            panic!("unsupported record must not probe")
        });
        assert_eq!(observation.liveness, ClaimProcessLiveness::Unknown);
        assert_eq!(
            observation.reason,
            ClaimProcessLivenessReason::UnsupportedRecordedToken
        );
    }
}

#[test]
fn supported_claim_incarnations_refuse_changed_boot_ticks_and_mixed_schemes() {
    let identity = ClaimProcessIdentity {
        pid: 17,
        process_start_time: Some("linux-v2:17:11111111-2222-3333-4444-555555555555:456".into()),
    };
    for token in [
        "linux-v2:17:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:456",
        "linux-v2:17:11111111-2222-3333-4444-555555555555:457",
    ] {
        let observation =
            claim_process_liveness_observation_with_probe(&identity, |_| Ok(token.into()));
        assert_eq!(observation.liveness, ClaimProcessLiveness::Interrupted);
        assert_eq!(observation.reason.diagnostic_label(), "DifferentStartToken");
    }
    for token in [
        "123:456",
        "malformed",
        "linux-v2:18:11111111-2222-3333-4444-555555555555:456",
    ] {
        let observation =
            claim_process_liveness_observation_with_probe(&identity, |_| Ok(token.into()));
        assert_eq!(observation.liveness, ClaimProcessLiveness::Unknown);
        assert_eq!(
            observation.reason,
            ClaimProcessLivenessReason::UnsupportedObservedToken
        );
    }
}

#[cfg(target_os = "linux")]
struct ClaimAtomicTestFaultGuard {
    previous_errno: Option<i32>,
    previous_noreplace: Option<i32>,
    previous_crash: Option<ClaimFallbackCrashPoint>,
}

#[cfg(target_os = "linux")]
impl ClaimAtomicTestFaultGuard {
    fn install(
        errno: Option<i32>,
        crash: Option<ClaimFallbackCrashPoint>,
    ) -> ClaimAtomicTestFaultGuard {
        let previous_errno = CLAIM_TEST_EXCHANGE_ERRNO.with(|value| value.replace(errno));
        let previous_noreplace = CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.replace(None));
        let previous_crash = CLAIM_TEST_FALLBACK_CRASH.with(|value| value.replace(crash));
        ClaimAtomicTestFaultGuard {
            previous_errno,
            previous_noreplace,
            previous_crash,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ClaimAtomicTestFaultGuard {
    fn drop(&mut self) {
        CLAIM_TEST_EXCHANGE_ERRNO.with(|value| value.set(self.previous_errno));
        CLAIM_TEST_NOREPLACE_ERRNO.with(|value| value.set(self.previous_noreplace));
        CLAIM_TEST_FALLBACK_CRASH.with(|value| value.set(self.previous_crash));
    }
}

#[cfg(target_os = "linux")]
fn fallback_residue_paths(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = std::fs::read_dir(directory)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name.starts_with(CLAIM_FALLBACK_RESIDUE_PREFIX))
        })
        .collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

fn claim_text(
    claim_id: &str,
    owner: &str,
    status: &str,
    timestamp: &str,
    owned_surface: &str,
) -> String {
    format!(
            "# Claim: {claim_id}\n\n- Claim ID: {claim_id}\n- Owner: {owner}\n- Status: {status}\n- Created: {timestamp}\n- Updated: {timestamp}\n- Heartbeat: {timestamp}\n- Stale after minutes: 60\n- Owned files, regions, devices, or services:\n  - {owned_surface}: bounded test surface\n\n## Audit log\n\n- {timestamp} - {owner} created\n"
        )
}

fn initial_draft_text(
    claim_id: &str,
    owner: &str,
    status: &str,
    timestamp: &str,
    owned_surface: &str,
) -> String {
    format!(
            "# Claim: {claim_id}\n\n- Claim ID: {claim_id}\n- Owner: {owner}\n- Status: {status}\n- Created: {timestamp}\n- Updated: {timestamp}\n- Heartbeat: {timestamp}\n- Stale after minutes: 60\n- Owned files, regions, devices, or services:\n  - {owned_surface}: bounded test surface\n"
        )
}

fn write_claim(
    repo: &Path,
    claim_id: &str,
    owner: &str,
    status: &str,
    timestamp: &str,
) -> Result<PathBuf> {
    let directory = repo.join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{claim_id}.md"));
    std::fs::write(
        &path,
        claim_text(
            claim_id,
            owner,
            status,
            timestamp,
            "Host-global transient service and runtime coordination",
        ),
    )?;
    Ok(path)
}

#[test]
fn ensure_field_inserts_after_owner_when_owner_is_last_line() {
    let mut lines = vec![
        "# Claim: owner-last".to_string(),
        String::new(),
        "- Claim ID: `owner-last`".to_string(),
        "- Date: `2026-05-19`".to_string(),
        "- Status: `active`".to_string(),
        "- Owned files, regions, devices, or services:".to_string(),
        "  - `src/cli.rs`: test".to_string(),
        "- Owner: `worker-a`".to_string(),
    ];
    let owner_idx = lines
        .iter()
        .position(|line| line.starts_with("- Owner:"))
        .expect("owner line");
    ensure_field(&mut lines, "Updated", "2026-05-20T00:30:00Z");
    assert_eq!(lines[owner_idx], "- Owner: `worker-a`");
    assert_eq!(lines[owner_idx + 1], "- Updated: `2026-05-20T00:30:00Z`");
    assert_eq!(lines.len(), owner_idx + 2);
}

#[test]
fn ensure_field_inserts_before_owned_files_when_owner_precedes_heading() {
    let mut lines = vec![
        "# Claim: owner-before-files".to_string(),
        String::new(),
        "- Claim ID: `owner-before-files`".to_string(),
        "- Date: `2026-05-19`".to_string(),
        "- Status: `active`".to_string(),
        "- Owner: `worker-a`".to_string(),
        "- Owned files, regions, devices, or services:".to_string(),
        "  - `src/cli.rs`: test".to_string(),
    ];
    let owner_idx = lines
        .iter()
        .position(|line| line.starts_with("- Owner:"))
        .expect("owner line");
    ensure_field(&mut lines, "Updated", "2026-05-20T00:30:00Z");
    assert_eq!(lines[owner_idx], "- Owner: `worker-a`");
    assert_eq!(lines[owner_idx + 1], "- Updated: `2026-05-20T00:30:00Z`");
    assert!(lines[owner_idx + 2].starts_with("- Owned files"));
    assert_eq!(lines[owner_idx + 3], "  - `src/cli.rs`: test");
}

#[test]
fn heartbeat_accepts_owner_last_and_owner_before_owned_files_layouts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let directory = temp.path().join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;

    let owner_last = directory.join("owner-last.md");
    std::fs::write(
        &owner_last,
        "# Claim: owner-last\n\n- Claim ID: `owner-last`\n- Date: `2026-05-19`\n- Status: `active`\n- Owned files, regions, devices, or services:\n  - `src/cli.rs`: test\n- Owner: `worker-a`\n",
    )?;
    let owner_last_report = heartbeat_with_clock(temp.path(), "owner-last", "worker-a", &now)?;
    assert_eq!(owner_last_report.status.as_deref(), Some("active"));
    let owner_last_text = std::fs::read_to_string(&owner_last)?;
    assert!(owner_last_text.contains("- Heartbeat: `2026-05-20T00:30:00Z`"));
    assert!(owner_last_text.contains("  - `src/cli.rs`: test"));

    let owner_before = directory.join("owner-before-files.md");
    std::fs::write(
        &owner_before,
        "# Claim: owner-before-files\n\n- Claim ID: `owner-before-files`\n- Date: `2026-05-19`\n- Status: `active`\n- Owner: `worker-a`\n- Owned files, regions, devices, or services:\n  - `src/lib.rs`: test\n",
    )?;
    let owner_before_report =
        heartbeat_with_clock(temp.path(), "owner-before-files", "worker-a", &now)?;
    assert_eq!(owner_before_report.status.as_deref(), Some("active"));
    let owner_before_text = std::fs::read_to_string(&owner_before)?;
    assert!(owner_before_text.contains("- Heartbeat: `2026-05-20T00:30:00Z`"));
    assert!(
        owner_before_text.contains(
            "- Owned files, regions, devices, or services:\n  - `src/lib.rs`: test"
        ),
        "inserted field must not split the owned-files heading from its entries: {owner_before_text}"
    );
    Ok(())
}

#[test]
fn parser_accepts_legacy_and_nonfilesystem_surfaces_but_rejects_strict_grammar_errors() {
    let legacy = parse_claim_file(
            PathBuf::from(CLAIMS_DIR).join("legacy.md"),
            "# Claim: legacy\n\n- Owner: worker-a\n- Date: 2026-05-19\n- Status: active\n- Owned files, regions, devices, or services:\n  - Host-global transient service coordination: test\n",
        );
    assert!(legacy.issues.is_empty(), "{:?}", legacy.issues);
    assert_eq!(
        legacy.owned_files,
        vec![PathBuf::from("Host-global transient service coordination")]
    );

    let completed = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("completed.md"),
        &claim_text(
            "completed",
            "worker-a",
            "completed",
            "2026-05-19T00:00:00Z",
            "src/live_claim.rs",
        ),
    );
    assert!(completed.issues.iter().any(|issue| issue.field == "status"));

    let duplicate_owner = claim_text(
        "duplicate",
        "worker-a",
        "active",
        "2026-05-19T00:00:00Z",
        "src/live_claim.rs",
    )
    .replace("- Status:", "- Owner: worker-b\n- Status:");
    let duplicate = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("duplicate.md"),
        &duplicate_owner,
    );
    assert!(duplicate
        .issues
        .iter()
        .any(|issue| issue.message.contains("duplicate recognized field")));

    let mismatch = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("mismatch.md"),
        &claim_text(
            "different",
            "worker-a",
            "active",
            "2026-05-19T00:00:00Z",
            "src/live_claim.rs",
        ),
    );
    assert!(mismatch
        .issues
        .iter()
        .any(|issue| issue.message.contains("file name")));
}

#[test]
fn future_timestamps_are_unknown_and_cannot_be_override_released() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "future-claim",
        "future-claim",
        "active",
        "2026-05-21T00:00:00Z",
    )?;
    let now = LiveClock::parse("2026-05-20T00:00:00Z")?;
    let report = status(temp.path(), &now)?;
    assert_eq!(report.claims[0].liveness.state, "unknown");
    assert!(report.claims[0]
        .warnings
        .iter()
        .any(|warning| warning.contains("future")));
    let error = override_release_with_clock(
        temp.path(),
        "future-claim",
        "project-owner",
        "owner unavailable and bounded files are blocked",
        &now,
    )
    .expect_err("future claim must not be adopted as stale");
    assert!(error.to_string().contains("provably stale"));
    let heartbeat_error = heartbeat_with_clock(temp.path(), "future-claim", "future-claim", &now)
        .expect_err("future heartbeat generations must not be rolled back");
    assert!(heartbeat_error.to_string().contains("future or rollback"));
    Ok(())
}

#[test]
fn heartbeat_requires_exact_owner_and_override_requires_stale_safe_input() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = write_claim(
        temp.path(),
        "owner-claim",
        "owner-claim",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let original = std::fs::read(&path)?;
    let fresh = LiveClock::parse("2026-05-20T00:30:00Z")?;
    assert!(heartbeat_with_clock(temp.path(), "owner-claim", "other-owner", &fresh).is_err());
    assert_eq!(std::fs::read(&path)?, original);
    assert!(override_release_with_clock(
        temp.path(),
        "owner-claim",
        "project-owner",
        "fresh claim must remain owned",
        &fresh,
    )
    .is_err());
    assert_eq!(std::fs::read(&path)?, original);

    let stale = LiveClock::parse("2026-05-20T02:00:00Z")?;
    assert!(override_release_with_clock(
        temp.path(),
        "owner-claim",
        "project-owner",
        "line one\nline two",
        &stale,
    )
    .is_err());
    assert!(override_release_with_clock(
        temp.path(),
        "owner-claim",
        "project-owner",
        &format!("unsafe {} inline", char::from(96)),
        &stale,
    )
    .is_err());
    let report = heartbeat_with_clock(temp.path(), "owner-claim", "owner-claim", &fresh)?;
    assert_eq!(report.actor, "owner-claim");
    assert_eq!(
        report.file,
        PathBuf::from(CLAIMS_DIR).join("owner-claim.md")
    );
    let rollback = LiveClock::parse("2026-05-20T00:29:59Z")?;
    assert!(
        heartbeat_with_clock(temp.path(), "owner-claim", "owner-claim", &rollback)
            .expect_err("heartbeat rollback must fail")
            .to_string()
            .contains("future or rollback")
    );
    Ok(())
}

#[test]
fn atomic_mutation_cas_rejects_same_inode_and_replacement_races_for_every_mutator() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = write_claim(
        temp.path(),
        "content-race",
        "content-race",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let changed = claim_text(
        "content-race",
        "content-race",
        "active",
        "2026-05-20T00:01:00Z",
        "src/live_claim.rs",
    );
    let error = mutate_claim(
        temp.path(),
        "content-race",
        "content-race",
        &now,
        ClaimMutation::Heartbeat,
        |claim_path| {
            std::fs::write(claim_path, &changed)?;
            Ok(())
        },
    )
    .expect_err("same-inode content race must fail");
    assert!(error.to_string().contains("atomic mutation was refused"));
    assert_eq!(std::fs::read_to_string(&path)?, changed);

    for (claim_id, actor, mutation, mutation_now) in [
        (
            "heartbeat-race",
            "heartbeat-race",
            ClaimMutation::Heartbeat,
            "2026-05-20T00:30:00Z",
        ),
        (
            "release-race",
            "release-race",
            ClaimMutation::OwnerRelease {
                status: "done",
                reason: "bounded release race",
            },
            "2026-05-20T00:30:00Z",
        ),
        (
            "override-race",
            "project-owner",
            ClaimMutation::OverrideRelease {
                reason: "bounded override race",
            },
            "2026-05-20T02:00:00Z",
        ),
    ] {
        let second = tempfile::tempdir()?;
        let path = write_claim(
            second.path(),
            claim_id,
            claim_id,
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let replacement = claim_text(
            claim_id,
            claim_id,
            "active",
            "2026-05-20T00:02:00Z",
            "src/live_claim.rs",
        );
        let error = mutate_claim(
            second.path(),
            claim_id,
            actor,
            &LiveClock::parse(mutation_now)?,
            mutation,
            |claim_path| {
                std::fs::remove_file(claim_path)?;
                std::fs::write(claim_path, &replacement)?;
                Ok(())
            },
        )
        .expect_err("pathname replacement race must fail");
        assert!(error.to_string().contains("atomic mutation was refused"));
        assert_eq!(std::fs::read_to_string(&path)?, replacement);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unsupported_exchange_uses_noreplace_fallback_for_every_existing_claim_mutator() -> Result<()> {
    for (claim_id, actor, mutation, now, expected_status, expected_audit) in [
        (
            "fallback-heartbeat",
            "fallback-heartbeat",
            ClaimMutation::Heartbeat,
            "2026-05-20T00:30:00Z",
            "active",
            " heartbeat",
        ),
        (
            "fallback-release",
            "fallback-release",
            ClaimMutation::OwnerRelease {
                status: "done",
                reason: "bounded fallback release",
            },
            "2026-05-20T00:30:00Z",
            "done",
            "released claim as `done`",
        ),
        (
            "fallback-override",
            "project-owner",
            ClaimMutation::OverrideRelease {
                reason: "bounded stale fallback override",
            },
            "2026-05-20T02:00:00Z",
            "handoff",
            "override-release",
        ),
    ] {
        let temp = tempfile::tempdir()?;
        let path = write_claim(
            temp.path(),
            claim_id,
            claim_id,
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let report = {
            let _fault = ClaimAtomicTestFaultGuard::install(Some(libc::EINVAL), None);
            mutate_claim(
                temp.path(),
                claim_id,
                actor,
                &LiveClock::parse(now)?,
                mutation,
                |_| Ok(()),
            )?
        };
        assert_eq!(report.status.as_deref(), Some(expected_status));
        assert!(report.audit_entry.contains(expected_audit));
        assert!(std::fs::read_to_string(path)?.contains(expected_audit));
        assert!(fallback_residue_paths(&claims_dir(temp.path()))?.is_empty());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn non_capability_exchange_error_preserves_cause_and_never_falls_back() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = write_claim(
        temp.path(),
        "exchange-eio",
        "exchange-eio",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let original = std::fs::read(&path)?;
    let error = {
        let _fault = ClaimAtomicTestFaultGuard::install(Some(libc::EIO), None);
        heartbeat_with_clock(
            temp.path(),
            "exchange-eio",
            "exchange-eio",
            &LiveClock::parse("2026-05-20T00:30:00Z")?,
        )
        .expect_err("non-capability exchange errors must not enter the fallback")
    };
    let chain = format!("{error:#}");
    assert!(chain.contains("claim compare-and-swap exchange failed"));
    assert!(chain.contains("Input/output error"), "{chain}");
    assert_eq!(std::fs::read(&path)?, original);
    assert!(fallback_residue_paths(&claims_dir(temp.path()))?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn noreplace_fallback_rejects_target_and_other_board_generation_races() -> Result<()> {
    let target_race = tempfile::tempdir()?;
    let target_path = write_claim(
        target_race.path(),
        "fallback-target-race",
        "fallback-target-race",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let root = open_claims_root(&claims_dir(target_race.path()))?.context("target race root")?;
    let lock = acquire_claim_board_lock(&root)?;
    prepare_claim_board(&root, &lock)?;
    let (_, initial_board) = load_stable_claim_board(&root, &lock)?;
    let target_name = OsStr::new("fallback-target-race.md");
    let initial_target = initial_board
        .entries
        .get(target_name)
        .context("target race initial generation")?
        .clone();
    let directory = open_claim_board_directory(&root)?;
    let staged = stage_claim_file(&directory, target_name, b"bounded replacement")?;
    std::fs::remove_file(&target_path)?;
    std::fs::write(&target_path, b"racing direct replacement")?;
    let target_error = publish_existing_claim_noreplace_fallback(
        &root,
        &directory,
        &initial_board,
        target_name,
        &staged.generation.bytes,
        &initial_target,
        &staged,
    )
    .expect_err("fallback target CAS race must fail closed");
    assert!(format!("{target_error:#}").contains("old-generation residue was changed"));
    assert!(!target_path.exists());
    assert_eq!(
        fallback_residue_paths(&claims_dir(target_race.path()))?.len(),
        1
    );

    let board_race = tempfile::tempdir()?;
    let first_path = write_claim(
        board_race.path(),
        "fallback-board-first",
        "fallback-board-first",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let second_path = write_claim(
        board_race.path(),
        "fallback-board-second",
        "fallback-board-second",
        "done",
        "2026-05-20T00:00:00Z",
    )?;
    let original_first = std::fs::read(&first_path)?;
    let root = open_claims_root(&claims_dir(board_race.path()))?.context("board race root")?;
    let lock = acquire_claim_board_lock(&root)?;
    prepare_claim_board(&root, &lock)?;
    let (_, initial_board) = load_stable_claim_board(&root, &lock)?;
    let target_name = OsStr::new("fallback-board-first.md");
    let initial_target = initial_board
        .entries
        .get(target_name)
        .context("board race initial generation")?
        .clone();
    let directory = open_claim_board_directory(&root)?;
    let staged = stage_claim_file(&directory, target_name, b"bounded replacement")?;
    std::fs::write(
        &second_path,
        claim_text(
            "fallback-board-second",
            "fallback-board-second",
            "done",
            "2026-05-20T00:01:00Z",
            "src/changed.rs",
        ),
    )?;
    let board_error = publish_existing_claim_noreplace_fallback(
        &root,
        &directory,
        &initial_board,
        target_name,
        &staged.generation.bytes,
        &initial_target,
        &staged,
    )
    .expect_err("fallback whole-board CAS race must fail closed");
    assert!(format!("{board_error:#}").contains("another claim board entry changed"));
    assert_eq!(std::fs::read(&first_path)?, original_first);
    assert!(fallback_residue_paths(&claims_dir(board_race.path()))?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn noreplace_fallback_recovers_crashes_before_and_after_new_publication() -> Result<()> {
    for (claim_id, crash, expected_heartbeats) in [
        (
            "fallback-crash-old",
            ClaimFallbackCrashPoint::OldDisplacement,
            0,
        ),
        (
            "fallback-crash-new",
            ClaimFallbackCrashPoint::NewPublication,
            1,
        ),
    ] {
        let temp = tempfile::tempdir()?;
        let path = write_claim(
            temp.path(),
            claim_id,
            claim_id,
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let error = {
            let _fault = ClaimAtomicTestFaultGuard::install(Some(libc::EINVAL), Some(crash));
            heartbeat_with_clock(
                temp.path(),
                claim_id,
                claim_id,
                &LiveClock::parse("2026-05-20T00:30:00Z")?,
            )
            .expect_err("injected fallback crash must interrupt publication")
        };
        assert!(format!("{error:#}").contains("injected claim fallback crash"));
        assert_eq!(fallback_residue_paths(&claims_dir(temp.path()))?.len(), 1);
        assert_eq!(
            status(temp.path(), &LiveClock::parse("2026-05-20T00:31:00Z")?)?.claim_count,
            1
        );
        let recovered = std::fs::read_to_string(&path)?;
        assert_eq!(recovered.matches(" heartbeat").count(), expected_heartbeats);
        assert!(fallback_residue_paths(&claims_dir(temp.path()))?.is_empty());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn fallback_recovery_preserves_tampered_duplicate_and_unsafe_residue() -> Result<()> {
    fn leave_old_displacement(repo: &Path, claim_id: &str) -> Result<PathBuf> {
        write_claim(repo, claim_id, claim_id, "active", "2026-05-20T00:00:00Z")?;
        {
            let _fault = ClaimAtomicTestFaultGuard::install(
                Some(libc::EINVAL),
                Some(ClaimFallbackCrashPoint::OldDisplacement),
            );
            heartbeat_with_clock(
                repo,
                claim_id,
                claim_id,
                &LiveClock::parse("2026-05-20T00:30:00Z")?,
            )
            .expect_err("old displacement crash must leave transaction residue");
        }
        fallback_residue_paths(&claims_dir(repo))?
            .pop()
            .context("missing fallback residue")
    }

    let tampered = tempfile::tempdir()?;
    let tampered_residue = leave_old_displacement(tampered.path(), "tampered-residue")?;
    std::fs::write(&tampered_residue, b"tampered old generation")?;
    let tampered_error = status(tampered.path(), &LiveClock::parse("2026-05-20T00:31:00Z")?)
        .expect_err("tampered fallback residue must fail closed");
    assert!(format!("{tampered_error:#}").contains("old-generation residue was changed"));
    assert!(tampered_residue.exists());

    let duplicate = tempfile::tempdir()?;
    let first_residue = leave_old_displacement(duplicate.path(), "duplicate-residue")?;
    let directory = claims_dir(duplicate.path());
    let first_name = first_residue.file_name().context("fallback residue name")?;
    let transaction =
        ClaimFallbackTransaction::parse(first_name)?.context("parse fallback transaction")?;
    let duplicate_path = directory.join("duplicate-old-copy");
    std::fs::copy(&first_residue, &duplicate_path)?;
    let copied = read_entry_generation(
        &open_claims_root(&directory)?.context("duplicate residue root")?,
        OsStr::new("duplicate-old-copy"),
        MAX_CLAIM_BYTES,
    )?;
    let duplicate_name = OsString::from(format!(
        ".maco-live-old-v1.{}.{}.{}.{}.{:016x}.{:016x}.{:016x}.{:016x}.txn",
        transaction.target_checksum,
        transaction.old_checksum,
        transaction.new_checksum,
        transaction.other_board_checksum,
        copied.identity.device,
        copied.identity.file,
        transaction.new_identity.device,
        transaction.new_identity.file,
    ));
    std::fs::rename(&duplicate_path, directory.join(&duplicate_name))?;
    let duplicate_error = status(duplicate.path(), &LiveClock::parse("2026-05-20T00:31:00Z")?)
        .expect_err("duplicate fallback residue must fail closed");
    assert!(format!("{duplicate_error:#}").contains("duplicate or ambiguous"));
    assert!(first_residue.exists());
    assert!(directory.join(duplicate_name).exists());

    let unsafe_residue = tempfile::tempdir()?;
    let residue = leave_old_displacement(unsafe_residue.path(), "unsafe-residue")?;
    let external = unsafe_residue.path().join("external-old-generation");
    std::fs::write(&external, b"unsafe replacement")?;
    std::fs::remove_file(&residue)?;
    std::os::unix::fs::symlink(&external, &residue)?;
    let unsafe_error = status(
        unsafe_residue.path(),
        &LiveClock::parse("2026-05-20T00:31:00Z")?,
    )
    .expect_err("unsafe fallback residue must fail closed");
    assert!(format!("{unsafe_error:#}").contains("transaction residue is unsafe"));
    assert!(std::fs::symlink_metadata(&residue)?
        .file_type()
        .is_symlink());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_claim_replacement_refuses_noncanonical_or_rebound_residue() -> Result<()> {
    for defect in ["suffix", "identity", "target"] {
        let temp = tempfile::tempdir()?;
        let path = write_claim(
            temp.path(),
            "legacy-old",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let original = fs::read(&path)?;
        {
            let _fault = ClaimAtomicTestFaultGuard::install(
                Some(libc::EINVAL),
                Some(ClaimFallbackCrashPoint::OldDisplacement),
            );
            let error = heartbeat_with_clock(
                temp.path(),
                "legacy-old",
                "owner",
                &LiveClock::parse("2026-05-20T00:30:00Z")?,
            )
            .expect_err("old displacement must leave transaction residue");
            assert!(is_injected_claim_fallback_crash(&error));
        }
        let directory = claims_dir(temp.path());
        let current = fallback_residue_paths(&directory)?
            .pop()
            .context("old displacement")?;
        let name = current
            .file_name()
            .and_then(OsStr::to_str)
            .context("displaced claim name")?;
        let mut fields = name
            .strip_prefix(".mars-live-old-v1.")
            .context("current prefix")?
            .split('.')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        match defect {
            "suffix" => fields[8] = "tmp".into(),
            "identity" => fields[4].insert(0, '0'),
            _ => fields[0] = compact_claim_checksum(b"other-claim.md"),
        }
        let legacy = directory.join(format!(".maco-live-old-v1.{}", fields.join(".")));
        fs::rename(current, &legacy)?;

        let error =
            status(temp.path(), &LiveClock::parse("2026-05-20T00:31:00Z")?).expect_err(defect);
        let expected = match defect {
            "suffix" => "invalid claim transaction suffix",
            "identity" => "transaction identity is malformed",
            _ => "target binding does not match its old generation",
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert!(!path.exists());
        assert_eq!(fs::read(legacy)?, original);
    }
    Ok(())
}

#[test]
fn concurrent_heartbeats_preserve_both_audit_entries_under_board_lock() -> Result<()> {
    for iteration in 0..32 {
        let temp = Arc::new(tempfile::tempdir()?);
        let path = write_claim(
            temp.path(),
            "locked-claim",
            "locked-claim",
            "active",
            "2026-05-20T00:00:00Z",
        )?;
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let mut threads = Vec::new();
        for timestamp in ["2026-05-20T00:11:00Z", "2026-05-20T00:11:00Z"] {
            let temp = Arc::clone(&temp);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || -> Result<()> {
                barrier.wait();
                heartbeat_with_clock(
                    temp.path(),
                    "locked-claim",
                    "locked-claim",
                    &LiveClock::parse(timestamp)?,
                )?;
                Ok(())
            }));
        }
        barrier.wait();
        for thread in threads {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("heartbeat thread panicked"))??;
        }
        let content = std::fs::read_to_string(path)?;
        assert_eq!(
            content.matches(" heartbeat").count(),
            2,
            "iteration {iteration}"
        );
    }
    Ok(())
}

#[test]
fn stable_board_read_and_mutation_fence_cover_names_and_other_claim_generations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "first-claim",
        "first-claim",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let second_path = write_claim(
        temp.path(),
        "second-claim",
        "second-claim",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let second_content = claim_text(
        "second-claim",
        "second-claim",
        "active",
        "2026-05-20T00:01:00Z",
        "tests/live_cli.rs",
    );
    let root = open_claims_root(&claims_dir(temp.path()))?.context("claim root")?;
    let lock = acquire_claim_board_lock(&root)?;
    prepare_claim_board(&root, &lock)?;
    let read_error = load_stable_claim_board_with_hook(&root, &lock, || {
        std::fs::write(&second_path, &second_content)?;
        Ok(())
    })
    .expect_err("stable board reads must reject generation changes");
    assert!(read_error.to_string().contains("generation changed"));
    drop(lock);

    std::fs::write(
        &second_path,
        claim_text(
            "second-claim",
            "second-claim",
            "active",
            "2026-05-20T00:00:00Z",
            "tests/live_cli.rs",
        ),
    )?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let mutation_error = mutate_claim(
        temp.path(),
        "first-claim",
        "first-claim",
        &now,
        ClaimMutation::Heartbeat,
        |_| {
            std::fs::write(&second_path, &second_content)?;
            Ok(())
        },
    )
    .expect_err("mutation fence must cover every board entry");
    assert!(mutation_error
        .to_string()
        .contains("atomic mutation was refused"));
    Ok(())
}

#[test]
fn active_owned_paths_are_component_aware_and_fail_board_validation() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join("parent-claim.md"),
        claim_text(
            "parent-claim",
            "parent-claim",
            "active",
            "2026-05-20T00:00:00Z",
            "src/live_claim.rs",
        ),
    )?;
    let child = claim_text(
        "child-claim",
        "child-claim",
        "blocked",
        "2026-05-20T00:00:00Z",
        "src/live_claim.rs/tests",
    );
    std::fs::write(directory.join("child-claim.md"), child)?;
    let report = validate(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)?;
    assert!(!report.valid);
    assert_eq!(
        report
            .claims
            .iter()
            .filter(|claim| claim
                .issues
                .iter()
                .any(|issue| issue.message.contains("overlaps")))
            .count(),
        2
    );
    let status_error = status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)
        .expect_err("overlapping live claims must fail board validation");
    let status_message = status_error.to_string();
    assert!(status_message.contains("parent-claim.md"));
    assert!(status_message.contains("child-claim.md"));
    assert!(status_message.contains("overlapping"));
    assert!(status_message.contains("`owned_files`"));
    assert!(!status_message.contains("src/live_claim.rs"));
    assert!(!status_message.contains("src/live_claim.rs/tests"));

    std::fs::write(
        directory.join("child-claim.md"),
        claim_text(
            "child-claim",
            "child-claim",
            "handoff",
            "2026-05-20T00:00:00Z",
            "src/live_claim.rs/tests",
        ),
    )?;
    assert_eq!(
        status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)?.claim_count,
        2
    );
    Ok(())
}

#[test]
fn apply_admission_ignores_duplicate_ids_only_when_every_claim_is_non_conflicting() -> Result<()> {
    let timestamp = "2026-05-20T00:00:00Z";
    let duplicate_id = "raw-duplicate-id-value";
    let mut done = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("done.md"),
        &claim_text("done", "done", "done", timestamp, "src/done.rs"),
    );
    done.claim_id = Some(duplicate_id.to_string());
    let mut handoff = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("handoff.md"),
        &claim_text("handoff", "handoff", "handoff", timestamp, "src/handoff.rs"),
    );
    handoff.claim_id = Some(duplicate_id.to_string());

    ensure_claim_board_allows_apply(&[done.clone(), handoff.clone()])?;

    let strict_error = ensure_claim_board_valid(&[done.clone(), handoff.clone()])
        .expect_err("strict board validation must keep reporting terminal duplicates");
    let strict_message = strict_error.to_string();
    assert!(strict_message.contains("done.md"));
    assert!(strict_message.contains("handoff.md"));
    assert!(strict_message.contains("duplicate"));
    assert!(strict_message.contains("`claim_id`"));
    assert!(!strict_message.contains(duplicate_id));

    for status in ["active", "blocked", "completed"] {
        let mut conflicting = handoff.clone();
        conflicting.status = Some(status.to_string());
        let error = ensure_claim_board_allows_apply(&[done.clone(), conflicting])
            .expect_err("a duplicate id involving a classified or unclassified claim must block");
        let message = error.to_string();
        assert!(message.contains("done.md"));
        assert!(message.contains("handoff.md"));
        assert!(message.contains("duplicate"));
        assert!(message.contains("`claim_id`"));
        assert!(!message.contains(duplicate_id));
    }
    Ok(())
}

#[test]
fn apply_is_create_only_and_scope_changes_require_a_new_claim_id() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let draft = temp.path().join("claim-draft.md");
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    std::fs::write(
        &draft,
        initial_draft_text(
            "applied-claim",
            "applied-owner",
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;
    let created = apply_with_clock(temp.path(), &draft, "applied-owner", &now)?;
    assert!(created.created);
    let claim_path = directory.join("applied-claim.md");
    let created_content = std::fs::read_to_string(&claim_path)?;
    assert!(created_content.contains("created claim from bounded draft"));

    std::fs::write(
        &draft,
        initial_draft_text(
            "applied-claim",
            "applied-owner",
            "active",
            now.raw(),
            "src/changed-scope.rs",
        ),
    )?;
    let existing = apply_with_clock(temp.path(), &draft, "applied-owner", &now)
        .expect_err("existing claim updates must be refused even for the exact owner");
    assert!(existing.to_string().contains("create-only"));
    assert_eq!(std::fs::read_to_string(&claim_path)?, created_content);

    mutate_claim(
        temp.path(),
        "applied-claim",
        "applied-owner",
        &LiveClock::parse("2026-05-20T00:31:00Z")?,
        ClaimMutation::OwnerRelease {
            status: "handoff",
            reason: "scope change requires a new claim id",
        },
        |_| Ok(()),
    )?;
    let terminal_replay = apply_with_clock(temp.path(), &draft, "applied-owner", &now)
        .expect_err("released ids must not be replayed");
    assert!(terminal_replay.to_string().contains("create-only"));

    std::fs::write(
        &draft,
        initial_draft_text(
            "applied-claim-v2",
            "applied-owner",
            "active",
            now.raw(),
            "src/changed-scope.rs",
        ),
    )?;
    let replacement = apply_with_clock(temp.path(), &draft, "applied-owner", &now)?;
    assert_eq!(replacement.claim_id, "applied-claim-v2");
    assert!(replacement.created);
    Ok(())
}

#[test]
fn apply_ignores_malformed_terminal_claims_while_validation_reports_them() -> Result<()> {
    for status in ["done", "handoff"] {
        let temp = tempfile::tempdir()?;
        let directory = claims_dir(temp.path());
        std::fs::create_dir_all(&directory)?;
        let terminal_id = format!("malformed-{status}");
        let terminal_path = write_claim(
            temp.path(),
            &terminal_id,
            "terminal-owner",
            status,
            "2026-05-20T00:00:00Z",
        )?;
        let raw_owner = format!("TerminalOwnerSecret{status}");
        let malformed = std::fs::read_to_string(&terminal_path)?
            .replace("- Owner: terminal-owner", &format!("- Owner: {raw_owner}"));
        std::fs::write(&terminal_path, malformed)?;

        let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
        let draft = temp.path().join("claim-draft.md");
        let created_id = format!("created-after-{status}");
        std::fs::write(
            &draft,
            initial_draft_text(
                &created_id,
                "new-owner",
                "active",
                now.raw(),
                "src/new_scope.rs",
            ),
        )?;

        let created = apply_with_clock(temp.path(), &draft, "new-owner", &now)?;
        assert_eq!(created.claim_id, created_id);
        let validation = validate(temp.path(), &now)?;
        assert!(!validation.valid);
        let terminal = validation
            .claims
            .iter()
            .find(|claim| {
                claim.file
                    == PathBuf::from(CLAIMS_DIR)
                        .join(&terminal_id)
                        .with_extension("md")
            })
            .context("terminal claim validation")?;
        assert!(terminal
            .issues
            .iter()
            .any(|issue| issue.severity == "error" && issue.field == "owner"));
        assert!(!serde_json::to_string(&validation)?.contains(&raw_owner));
    }
    Ok(())
}

#[test]
fn apply_rejects_malformed_live_claims_with_file_and_field_only() -> Result<()> {
    for status in ["active", "blocked"] {
        let temp = tempfile::tempdir()?;
        let malformed_id = format!("malformed-{status}");
        let raw_owner = format!("LiveOwnerSecret{status}");
        write_claim(
            temp.path(),
            &malformed_id,
            &raw_owner,
            status,
            "2026-05-20T00:00:00Z",
        )?;
        let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
        let draft = temp.path().join("claim-draft.md");
        let created_id = format!("blocked-by-{status}");
        std::fs::write(
            &draft,
            initial_draft_text(
                &created_id,
                "new-owner",
                "active",
                now.raw(),
                "src/new_scope.rs",
            ),
        )?;

        let error = apply_with_clock(temp.path(), &draft, "new-owner", &now)
            .expect_err("a malformed live claim must block creation");
        let message = error.to_string();
        assert!(message.contains(&format!("{malformed_id}.md")));
        assert!(message.contains("`owner`"));
        assert!(!message.contains(&raw_owner));
        assert!(!claims_dir(temp.path())
            .join(format!("{created_id}.md"))
            .exists());
    }
    Ok(())
}

#[test]
fn apply_does_not_trust_a_duplicate_terminal_status_when_diagnostics_are_full() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let mut malformed = "\u{1}\n".repeat(MAX_CLAIM_ISSUES);
    malformed.push_str(&claim_text(
        "ambiguous-terminal",
        "terminal-owner",
        "done",
        "2026-05-20T00:00:00Z",
        "src/terminal.rs",
    ));
    malformed = malformed.replace("- Status: done", "- Status: done\n- Status: active");
    let malformed_file = PathBuf::from(CLAIMS_DIR).join("ambiguous-terminal.md");
    let parsed = parse_claim_file(malformed_file.clone(), &malformed);
    assert_eq!(parsed.issues.len(), MAX_CLAIM_ISSUES);
    assert!(parsed.issues.iter().all(|issue| issue.field == "line"));
    assert_eq!(parsed.status.as_deref(), Some("done"));
    assert!(!parsed.status_is_trustworthy);
    std::fs::write(directory.join("ambiguous-terminal.md"), malformed)?;

    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let draft = temp.path().join("claim-draft.md");
    std::fs::write(
        &draft,
        initial_draft_text(
            "blocked-by-ambiguous-terminal",
            "new-owner",
            "active",
            now.raw(),
            "src/new_scope.rs",
        ),
    )?;
    let error = apply_with_clock(temp.path(), &draft, "new-owner", &now)
        .expect_err("a structurally ambiguous status must block apply admission");
    let message = error.to_string();
    assert!(message.contains("ambiguous-terminal.md"));
    assert!(message.contains("`status`"));
    assert!(!message.contains("done"));
    assert!(!message.contains("active"));
    assert!(!directory.join("blocked-by-ambiguous-terminal.md").exists());
    Ok(())
}

#[test]
fn apply_does_not_trust_a_duplicate_terminal_status_after_the_line_limit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let mut malformed = claim_text(
        "line-limited-terminal",
        "terminal-owner",
        "done",
        "2026-05-20T00:00:00Z",
        "src/terminal.rs",
    );
    malformed.push_str(&"\n".repeat(MAX_CLAIM_LINES));
    malformed.push_str("- Status: active\n");
    let malformed_file = PathBuf::from(CLAIMS_DIR).join("line-limited-terminal.md");
    let parsed = parse_claim_file(malformed_file, &malformed);
    assert_eq!(parsed.status.as_deref(), Some("done"));
    assert!(!parsed.status_is_trustworthy);
    assert!(parsed.issues.iter().any(|issue| issue.field == "lines"));
    assert!(!parsed.issues.iter().any(|issue| issue.field == "status"));
    std::fs::write(directory.join("line-limited-terminal.md"), malformed)?;

    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let draft = temp.path().join("claim-draft.md");
    std::fs::write(
        &draft,
        initial_draft_text(
            "blocked-by-line-limited-terminal",
            "new-owner",
            "active",
            now.raw(),
            "src/new_scope.rs",
        ),
    )?;
    let error = apply_with_clock(temp.path(), &draft, "new-owner", &now)
        .expect_err("a status hidden after the parser line limit must block admission");
    let message = error.to_string();
    assert!(message.contains("line-limited-terminal.md"));
    assert!(message.contains("`status`"));
    assert!(!message.contains("done"));
    assert!(!message.contains("active"));
    assert!(!directory
        .join("blocked-by-line-limited-terminal.md")
        .exists());
    Ok(())
}

#[test]
fn apply_rejects_a_malformed_draft_with_file_and_field_only() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir_all(claims_dir(temp.path()))?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let draft = temp.path().join("claim-draft.md");
    let raw_owner = "MalformedDraftOwnerSecret";
    std::fs::write(
        &draft,
        initial_draft_text(
            "malformed-draft",
            raw_owner,
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;

    let error = apply_with_clock(temp.path(), &draft, "draft-owner", &now)
        .expect_err("the supported write path must reject a malformed draft");
    let message = error.to_string();
    assert!(message.contains("malformed-draft.md"));
    assert!(message.contains("`owner`"));
    assert!(!message.contains(raw_owner));
    assert!(!claims_dir(temp.path()).join("malformed-draft.md").exists());
    Ok(())
}

#[test]
fn apply_rejects_old_future_terminal_and_audit_replay_drafts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir_all(claims_dir(temp.path()))?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let cases = [
        (
            "old-draft",
            "active",
            "2026-05-20T00:20:00Z",
            false,
            "too old",
        ),
        (
            "future-draft",
            "active",
            "2026-05-20T00:31:00Z",
            false,
            "future",
        ),
        (
            "terminal-draft",
            "done",
            "2026-05-20T00:30:00Z",
            false,
            "initial status active",
        ),
        (
            "audit-draft",
            "active",
            "2026-05-20T00:30:00Z",
            true,
            "audit history",
        ),
    ];
    for (claim_id, status, timestamp, with_audit, expected) in cases {
        let draft = temp.path().join(format!("{claim_id}.draft"));
        let mut content =
            initial_draft_text(claim_id, claim_id, status, timestamp, "src/live_claim.rs");
        if with_audit {
            content.push_str("\n## Audit log\n\n- forged prior history\n");
        }
        std::fs::write(&draft, content)?;
        let error = apply_with_clock(temp.path(), &draft, claim_id, &now)
            .expect_err("unsafe initial draft generation must be refused");
        assert!(error.to_string().contains(expected), "{error:#}");
        assert!(!claims_dir(temp.path())
            .join(format!("{claim_id}.md"))
            .exists());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn apply_binds_draft_parent_leaf_and_board_aliases_without_following_links() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let board_claim = write_claim(
        temp.path(),
        "board-source",
        "board-source",
        "done",
        now.raw(),
    )?;

    let inside = apply_with_clock(temp.path(), &board_claim, "board-source", &now)
        .expect_err("board-internal drafts must be refused");
    assert!(inside.to_string().contains("outside"));

    let hardlink = temp.path().join("hardlinked-draft.md");
    std::fs::hard_link(&board_claim, &hardlink)?;
    let hardlink_error = apply_with_clock(temp.path(), &hardlink, "board-source", &now)
        .expect_err("board hard links must be refused");
    assert!(hardlink_error.to_string().contains("bounded no-follow"));
    std::fs::remove_file(&hardlink)?;

    let alias = temp.path().join("claim-board-alias");
    symlink(&directory, &alias)?;
    let alias_error = apply_with_clock(
        temp.path(),
        &alias.join("board-source.md"),
        "board-source",
        &now,
    )
    .expect_err("board symlink aliases must be refused");
    assert!(alias_error.to_string().contains("parent"));

    let draft_parent = temp.path().join("draft-parent");
    let replacement_parent = temp.path().join("replacement-parent");
    std::fs::create_dir(&draft_parent)?;
    std::fs::create_dir(&replacement_parent)?;
    let draft = draft_parent.join("ancestor-race.md");
    std::fs::write(
        &draft,
        initial_draft_text(
            "ancestor-race",
            "ancestor-race",
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;
    let moved_parent = temp.path().join("draft-parent-original");
    let race = apply_with_clock_and_hooks(
        temp.path(),
        &draft,
        "ancestor-race",
        &now,
        |_| {
            std::fs::rename(&draft_parent, &moved_parent)?;
            symlink(&replacement_parent, &draft_parent)?;
            Ok(())
        },
        |_| Ok(()),
    )
    .expect_err("ancestor symlink replacement must invalidate the bound draft");
    assert!(race.to_string().contains("parent binding changed"));
    Ok(())
}

#[test]
fn apply_create_race_never_replaces_a_concurrently_created_target() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    let draft = temp.path().join("create-race.draft");
    std::fs::write(
        &draft,
        initial_draft_text(
            "create-race",
            "create-race",
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;
    let raced_content = claim_text(
        "create-race",
        "racing-owner",
        "done",
        now.raw(),
        "src/raced.rs",
    );
    let target = directory.join("create-race.md");
    let error = apply_with_clock_and_hooks(
        temp.path(),
        &draft,
        "create-race",
        &now,
        |_| Ok(()),
        |_| {
            std::fs::write(&target, &raced_content)?;
            Ok(())
        },
    )
    .expect_err("create-only rename must refuse a concurrently appearing target");
    assert!(error.to_string().contains("atomic mutation was refused"));
    assert_eq!(std::fs::read_to_string(&target)?, raced_content);
    Ok(())
}

#[cfg(unix)]
#[test]
fn claim_writer_residue_is_canonically_scavenged_and_unknown_residue_is_refused() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "residue-claim",
        "residue-claim",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let directory = claims_dir(temp.path());
    let known = directory.join(".residue-claim.md.1-2.tmp");
    std::fs::write(&known, b"bounded residue")?;
    std::fs::set_permissions(&known, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)?.claim_count,
        1
    );
    assert!(!known.exists());

    let interrupted_create = directory.join(".new-residue-claim.md.3-4.tmp");
    std::fs::write(&interrupted_create, b"bounded interrupted create residue")?;
    std::fs::set_permissions(&interrupted_create, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)?.claim_count,
        1
    );
    assert!(!interrupted_create.exists());

    let unknown = directory.join(".residue-claim.md.bad.tmp");
    std::fs::write(&unknown, b"unknown residue")?;
    std::fs::set_permissions(&unknown, std::fs::Permissions::from_mode(0o600))?;
    let error = status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)
        .expect_err("unknown writer residue must fail closed");
    assert!(error.to_string().contains("unknown writer residue"));
    assert!(unknown.exists());
    Ok(())
}

#[test]
fn stale_release_compacts_audit_growth_instead_of_becoming_unreleasable() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = write_claim(
        temp.path(),
        "audit-growth",
        "audit-growth",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let mut content = std::fs::read_to_string(&path)?;
    while content.len() < MAX_CLAIM_BYTES as usize - 16 {
        content.push_str("- old bounded audit entry 0123456789012345678901234567890123456789\n");
    }
    content.truncate(MAX_CLAIM_BYTES as usize - 16);
    while !content.ends_with('\n') {
        content.pop();
    }
    std::fs::write(&path, content)?;

    let report = override_release_with_clock(
        temp.path(),
        "audit-growth",
        "project-owner",
        "stale owner unavailable",
        &LiveClock::parse("2026-05-20T02:00:00Z")?,
    )?;
    assert_eq!(report.status.as_deref(), Some("handoff"));
    let released = std::fs::read_to_string(path)?;
    assert!(released.contains("prior audit history compacted"));
    assert!(released.contains("override-release"));
    assert!(released.len() <= MAX_CLAIM_BYTES as usize);
    Ok(())
}

#[cfg(unix)]
#[test]
fn board_loader_rejects_links_special_files_unsafe_extras_and_bounds_without_path_leaks(
) -> Result<()> {
    use std::os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::symlink,
    };

    let temp = tempfile::tempdir()?;
    let directory = temp.path().join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;
    let external = temp.path().join("external-secret");
    std::fs::write(
        &external,
        claim_text(
            "linked",
            "linked",
            "active",
            "2026-05-20T00:00:00Z",
            "src/live_claim.rs",
        ),
    )?;
    symlink(&external, directory.join("linked.md"))?;
    let error = status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)
        .expect_err("claim symlink must fail closed");
    assert!(!error.to_string().contains(&external.display().to_string()));
    std::fs::remove_file(directory.join("linked.md"))?;

    std::fs::hard_link(&external, directory.join("hardlinked.md"))?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join("hardlinked.md"))?;

    let fifo_path = directory.join("fifo.md");
    let fifo = std::ffi::CString::new(fifo_path.as_os_str().as_bytes())?;
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(&fifo_path)?;

    std::fs::create_dir(directory.join("directory.md"))?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_dir(directory.join("directory.md"))?;

    std::fs::write(
        directory.join("oversized.md"),
        vec![b'x'; MAX_CLAIM_BYTES as usize + 1],
    )?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join("oversized.md"))?;

    std::fs::write(directory.join("nonutf.md"), [0xff, 0xfe])?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join("nonutf.md"))?;

    let non_utf_name = OsString::from_vec(b"nonutf-\xff.md".to_vec());
    std::fs::write(directory.join(&non_utf_name), b"bounded")?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join(&non_utf_name))?;

    std::fs::write(directory.join("unexpected.bin"), b"unexpected")?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join("unexpected.bin"))?;

    symlink(&external, directory.join(TEMPLATE_FILE))?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());
    std::fs::remove_file(directory.join(TEMPLATE_FILE))?;

    std::fs::remove_file(directory.join(BOARD_LOCK_FILE))?;
    symlink(&external, directory.join(BOARD_LOCK_FILE))?;
    assert!(status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?).is_err());

    let linked_root = tempfile::tempdir()?;
    std::fs::create_dir_all(linked_root.path().join(".agents/live"))?;
    symlink(&directory, linked_root.path().join(CLAIMS_DIR))?;
    assert!(status(
        linked_root.path(),
        &LiveClock::parse("2026-05-20T00:30:00Z")?
    )
    .is_err());
    Ok(())
}

#[test]
fn board_entry_count_is_bounded_before_claim_contents_are_parsed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;
    for index in 0..=MAX_CLAIM_ENTRIES {
        std::fs::write(directory.join(format!("claim-{index}.md")), b"")?;
    }
    let error = status(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)
        .expect_err("entry count must be bounded");
    assert!(error.to_string().contains("entry limit"));
    Ok(())
}

#[test]
fn real_board_style_surfaces_load_until_legacy_completed_status_fails_closed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join("global-validation.md"),
        claim_text(
            "global-validation",
            "global-validation",
            "active",
            "2026-05-20T00:00:00Z",
            "Host-global transient service units, cgroups, and runtime directories",
        ),
    )?;
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    assert_eq!(status(temp.path(), &now)?.claim_count, 1);
    std::fs::write(
        directory.join("legacy-status.md"),
        claim_text(
            "legacy-status",
            "legacy-status",
            "completed",
            "2026-05-20T00:00:00Z",
            "src/live_claim.rs",
        ),
    )?;
    let draft = temp.path().join("claim-draft.md");
    std::fs::write(
        &draft,
        initial_draft_text(
            "new-real-board-claim",
            "new-owner",
            "active",
            now.raw(),
            "src/new_scope.rs",
        ),
    )?;
    let error = apply_with_clock(temp.path(), &draft, "new-owner", &now)
        .expect_err("an unsupported status cannot be classified as non-conflicting");
    let message = error.to_string();
    assert!(message.contains("legacy-status.md"));
    assert!(message.contains("`status`"));
    assert!(!message.contains("completed"));
    assert!(!directory.join("new-real-board-claim.md").exists());
    let validation = validate(temp.path(), &now)?;
    assert!(!validation.valid);
    let legacy = validation
        .claims
        .iter()
        .find(|claim| claim.file.ends_with("legacy-status.md"))
        .context("legacy completed validation")?;
    assert!(legacy
        .issues
        .iter()
        .any(|issue| issue.severity == "error" && issue.field == "status"));
    Ok(())
}

#[test]
fn validation_includes_parser_errors_and_duplicate_claim_ids_without_raw_values() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let directory = temp.path().join(CLAIMS_DIR);
    std::fs::create_dir_all(&directory)?;
    let first = claim_text(
        "first",
        "first",
        "waiting-secret-value",
        "malformed-secret-timestamp",
        "src/live_claim.rs",
    )
    .replace("- Owner: first", "- Owner: first\n- Owner: duplicate-owner");
    std::fs::write(directory.join("first.md"), first)?;
    let second = claim_text(
        "first",
        "second",
        "active",
        "2026-05-20T00:00:00Z",
        "src/live_claim.rs",
    );
    std::fs::write(directory.join("second.md"), second)?;

    let report = validate(temp.path(), &LiveClock::parse("2026-05-20T00:30:00Z")?)?;
    assert!(!report.valid);
    let serialized = serde_json::to_string(&report)?;
    assert!(serialized.contains("duplicate recognized field"));
    assert!(serialized.contains("duplicated across claim files"));
    assert!(!serialized.contains("waiting-secret-value"));
    assert!(!serialized.contains("malformed-secret-timestamp"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn apply_accepts_empty_claim_board_lock_with_synthesized_0755() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let lock_path = directory.join(BOARD_LOCK_FILE);
    std::fs::write(&lock_path, b"")?;
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o755))?;

    let draft = temp.path().join("claim-draft.md");
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    std::fs::write(
        &draft,
        initial_draft_text(
            "ntfs-lock",
            "repro-owner",
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;
    let created = apply_with_clock(temp.path(), &draft, "repro-owner", &now)?;
    assert!(created.created);
    assert!(directory.join("ntfs-lock.md").exists());
    assert_eq!(std::fs::read(&lock_path)?, b"");
    assert_eq!(
        std::fs::symlink_metadata(&lock_path)?.permissions().mode() & 0o777,
        0o755
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn apply_rejects_writable_or_nonempty_claim_board_lock() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let directory = claims_dir(temp.path());
    std::fs::create_dir_all(&directory)?;
    let draft = temp.path().join("claim-draft.md");
    let now = LiveClock::parse("2026-05-20T00:30:00Z")?;
    std::fs::write(
        &draft,
        initial_draft_text(
            "lock-reject",
            "repro-owner",
            "active",
            now.raw(),
            "src/live_claim.rs",
        ),
    )?;

    let lock_path = directory.join(BOARD_LOCK_FILE);
    std::fs::write(&lock_path, b"")?;
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o775))?;
    let writable = apply_with_clock(temp.path(), &draft, "repro-owner", &now)
        .expect_err("group-writable claim board lock must fail");
    assert!(writable
        .to_string()
        .contains("claim board lock is unsafe or unavailable"));
    assert!(!directory.join("lock-reject.md").exists());

    std::fs::write(&lock_path, b"not-empty")?;
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o755))?;
    let nonempty = apply_with_clock(temp.path(), &draft, "repro-owner", &now)
        .expect_err("nonempty claim board lock must fail");
    assert!(nonempty
        .to_string()
        .contains("claim board lock is unsafe or unavailable"));
    assert!(!directory.join("lock-reject.md").exists());
    Ok(())
}

#[test]
fn reader_requires_canonical_claim_timestamps() -> Result<()> {
    let rejected = [
        ("unpadded-date", "2026-1-1"),
        ("unpadded-time", "2026-1-1T00:00:00Z"),
        ("year-zero", "0000-02-29T00:00:00Z"),
        ("leap-second", "2026-01-01T00:00:60Z"),
    ];
    for (id, timestamp) in rejected {
        assert!(parse_canonical_timestamp_seconds(timestamp).is_err());
        let parsed = parse_claim_file(
            PathBuf::from(CLAIMS_DIR).join(format!("{id}.md")),
            &claim_text(id, id, "active", timestamp, "src/live_claim.rs"),
        );
        assert!(parsed.issues.iter().any(|issue| {
            issue.field == "created"
                && issue.message == "claim timestamp is malformed or out of bounds"
        }));
    }
    for (id, timestamp) in &rejected[1..] {
        let temp = tempfile::tempdir()?;
        write_claim(temp.path(), id, id, "active", timestamp)?;
        assert!(status(temp.path(), &LiveClock::parse("2026-01-02T00:00:00Z")?).is_err());
        let now = LiveClock::parse("2026-01-02T00:00:00Z")?;
        let parsed = parse_claim_file(
            PathBuf::from(CLAIMS_DIR).join(format!("{id}.md")),
            &claim_text(id, id, "active", timestamp, "src/live_claim.rs"),
        );
        let summary = summary_from_parsed(&parsed, &now);
        assert_eq!(summary.liveness.state, "unknown");
        assert_eq!(summary.liveness.age_minutes, None);
    }
    for timestamp in [
        "2026-01-01",
        "2026-01-01T00:00:00Z",
        "`2026-01-01T00:00:00Z`",
    ] {
        let canonical = parse_canonical_timestamp_seconds(timestamp)?;
        let seconds = parse_timestamp_seconds(timestamp)?;
        assert_eq!(canonical, seconds);
    }
    let parsed = parse_claim_file(
        PathBuf::from(CLAIMS_DIR).join("canonical.md"),
        &claim_text(
            "canonical",
            "canonical",
            "active",
            "2026-01-01T00:00:00Z",
            "src/live_claim.rs",
        ),
    );
    assert!(!parsed
        .issues
        .iter()
        .any(|issue| matches!(issue.field.as_str(), "created" | "updated" | "heartbeat")));
    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "canonical",
        "canonical",
        "active",
        "2026-01-01T00:00:00Z",
    )?;
    let report = status(temp.path(), &LiveClock::parse("2026-01-01T00:30:00Z")?)?;
    assert_eq!(report.claims[0].liveness.state, "fresh");
    assert_eq!(report.claims[0].liveness.age_minutes, Some(30));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_claim_staging_preserves_previous_generation_and_scavenges_temp() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_claim(
        temp.path(),
        "staged-update",
        "owner",
        "active",
        "2026-05-20T00:00:00Z",
    )?;
    let root = SafeRoot::open_existing(claims_dir(temp.path()))?;
    let lock = acquire_claim_board_lock(&root)?;
    let target = OsStr::new("staged-update.md");
    let previous = read_entry_generation(&root, target, MAX_CLAIM_BYTES)?;
    let staged = stage_claim_file(
        &open_claim_board_directory(&root)?,
        target,
        b"interrupted unpublished update",
    )?;
    assert_ne!(staged.generation.identity, previous.identity);
    assert_eq!(fs::metadata(root.path().join(&staged.name))?.nlink(), 1);
    prepare_claim_board(&root, &lock)?;
    assert!(!root.direct_child_exists(&staged.name)?);
    assert_eq!(
        read_entry_generation(&root, target, MAX_CLAIM_BYTES)?,
        previous
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn projection_fixture() -> Result<(tempfile::TempDir, LivePlacement, KernelStateLock)> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().join(LIVE_CONTROL_DIRECTORY))?;
    let lock = acquire_claim_board_lock(&root)?;
    let placement = LivePlacement {
        root: Some(root),
        projection: Some(temp.path().join("projection")),
        context: None,
    };
    Ok((temp, placement, lock))
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_live_claim_lock_reuses_base_inode_and_refuses_split_coordination() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(claims_dir(temp.path()))?;
    let legacy_name = ".maco-live-claims.lock";
    let renamed_name = ".mars-live-claims.lock";
    let base_lock = KernelStateLock::acquire_direct_empty_coordination(&root, legacy_name)?;
    let identity = base_lock.identity().clone();
    drop(base_lock);

    let lock = acquire_claim_board_lock(&root)?;
    assert_eq!(lock.identity(), &identity);
    prepare_claim_board(&root, &lock)?;
    assert!(load_stable_claim_board(&root, &lock)?.0.is_empty());
    assert!(!root.direct_child_exists(renamed_name)?);

    let base_descriptor = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.path().join(legacy_name))?;
    let try_base_lock =
        || unsafe { libc::flock(base_descriptor.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(try_base_lock(), -1);
    assert_eq!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::WouldBlock
    );
    AtomicStateWriter::write_direct(&root, renamed_name, b"")?;
    assert!(verify_claim_board_lock(&root, &lock).is_err());
    assert!(acquire_claim_board_lock(&root).is_err());
    drop(lock);
    assert_eq!(try_base_lock(), 0);

    let renamed_only = SafeRoot::open_or_create(temp.path().join("renamed-only"))?;
    AtomicStateWriter::write_direct(&renamed_only, renamed_name, b"")?;
    assert!(acquire_claim_board_lock(&renamed_only).is_err());
    assert!(!renamed_only.direct_child_exists(legacy_name)?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_projection_manifest_preserves_binding_and_refuses_competing_manifest() -> Result<()> {
    let (_temp, placement, lock) = projection_fixture()?;
    let root = placement.root.as_ref().context("authority")?;
    let projection =
        SafeRoot::open_or_create(placement.projection.as_ref().context("projection")?)?;
    let name = "legacy-claim.md";
    let contents = b"legacy projection bytes";
    AtomicStateWriter::write_direct(root, name, contents)?;
    AtomicStateWriter::write_direct(&projection, name, contents)?;
    let projected = read_entry_generation(&projection, OsStr::new(name), MAX_CLAIM_BYTES)?;
    let legacy = serde_json::json!({
        "records": {
            (name): {
                "sha256": sha256_hex(contents),
                "bytes": contents.len(),
                "identity": projected.identity
            }
        },
        "pending": null
    });
    let legacy_name = ".maco-live-projection-v1.json";
    AtomicStateWriter::write_direct(root, legacy_name, &serde_json::to_vec(&legacy)?)?;
    inspect_projection(&placement)?;
    sync_projection(&placement, &lock)?;
    assert!(!root.direct_child_exists(PROJECTION_MANIFEST)?);

    let mut forged = legacy.clone();
    forged["records"][name]["identity"] = serde_json::to_value(root.identity())?;
    AtomicStateWriter::write_direct(root, legacy_name, &serde_json::to_vec(&forged)?)?;
    assert!(inspect_projection(&placement).is_err());
    assert!(sync_projection(&placement, &lock).is_err());
    assert_eq!(fs::read(projection.path().join(name))?, contents);
    AtomicStateWriter::write_direct(root, legacy_name, &serde_json::to_vec(&legacy)?)?;

    begin_projection(&placement, &lock, OsStr::new(name), b"next generation")?;
    AtomicStateWriter::write_direct(root, name, b"next generation")?;
    sync_projection(&placement, &lock)?;
    inspect_projection(&placement)?;
    assert_eq!(fs::read(projection.path().join(name))?, b"next generation");
    assert!(!root.direct_child_exists(PROJECTION_MANIFEST)?);

    let manifest = fs::read(root.path().join(legacy_name))?;
    AtomicStateWriter::write_direct(root, PROJECTION_MANIFEST, &manifest)?;
    assert!(inspect_projection(&placement).is_err());
    assert!(sync_projection(&placement, &lock).is_err());
    assert_eq!(fs::read(root.path().join(legacy_name))?, manifest);
    assert_eq!(fs::read(root.path().join(PROJECTION_MANIFEST))?, manifest);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_projection_stage_recovers_only_canonical_bound_evidence() -> Result<()> {
    for defect in [None, Some("checksum"), Some("identity"), Some("name")] {
        let (_temp, placement, lock) = projection_fixture()?;
        let root = placement.root.as_ref().context("authority")?;
        let projection =
            SafeRoot::open_or_create(placement.projection.as_ref().context("projection")?)?;
        let name = "pending-legacy.md";
        let contents = b"pending projection bytes";
        AtomicStateWriter::write_direct(root, name, contents)?;
        let stage_name = if defect == Some("name") {
            ".maco-projection-v1.007-9.txn"
        } else {
            ".maco-projection-v1.7-9.txn"
        };
        let stage = projection.reserve_direct_child_directory(stage_name)?;
        let mut legacy = serde_json::json!({
            "records": {},
            "pending": {
                "name": name,
                "contents": contents.as_slice(),
                "sha256": sha256_hex(contents),
                "stage": {
                    "directory": stage_name,
                    "directory_identity": stage.identity(),
                    "identity": null,
                    "cleanup_authorized": false
                }
            }
        });
        if defect == Some("checksum") {
            legacy["pending"]["sha256"] = sha256_hex(b"other bytes").into();
        }
        if defect == Some("identity") {
            legacy["pending"]["stage"]["directory_identity"] =
                serde_json::to_value(projection.identity())?;
        }
        let legacy_name = ".maco-live-projection-v1.json";
        let original = serde_json::to_vec(&legacy)?;
        AtomicStateWriter::write_direct(root, legacy_name, &original)?;
        if let Some(defect) = defect {
            assert!(inspect_projection(&placement).is_err(), "{defect}");
            assert!(sync_projection(&placement, &lock).is_err(), "{defect}");
            assert!(projection.direct_child_exists(stage_name)?);
            assert!(!projection.direct_child_exists(name)?);
            assert_eq!(fs::read(root.path().join(legacy_name))?, original);
        } else {
            inspect_projection(&placement)?;
            sync_projection(&placement, &lock)?;
            assert_eq!(fs::read(projection.path().join(name))?, contents);
            assert!(!projection.direct_child_exists(stage_name)?);
            assert!(read_projection_manifest(root)?.pending.is_none());
            inspect_projection(&placement)?;
        }
        assert!(!root.direct_child_exists(PROJECTION_MANIFEST)?);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projection_recovers_empty_and_partial_staging_but_refuses_unknown_or_replaced_temps(
) -> Result<()> {
    for partial in [0, 17] {
        for tamper in ["none", "identity", "contents", "unknown"] {
            let (_temp, placement, lock) = projection_fixture()?;
            let root = placement.root.as_ref().context("authority")?;
            let name = OsStr::new("staged-projection.md");
            let contents = claim_text(
                "staged-projection",
                "owner",
                "active",
                "2026-05-20T00:00:00Z",
                "src/staged.rs",
            );
            begin_projection(&placement, &lock, name, contents.as_bytes())?;
            AtomicStateWriter::write_direct(root, name, contents.as_bytes())?;
            PROJECTION_WRITE_CRASH.with(|fault| fault.set(Some(partial)));
            assert!(sync_projection(&placement, &lock).is_err());
            inspect_projection(&placement)?;
            let manifest = read_projection_manifest(root)?;
            let stage = manifest
                .pending
                .as_ref()
                .and_then(|intent| intent.stage.as_ref())
                .context("stage")?;
            let projection =
                SafeRoot::open_existing(placement.projection.as_ref().context("projection")?)?;
            let slot = projection_stage_root(&projection, stage)?.context("stage root")?;
            assert_eq!(fs::read(slot.path().join("next"))?.len(), partial);
            match tamper {
                "identity" if partial != 0 => {
                    AtomicStateWriter::write_direct(&slot, "next", &contents.as_bytes()[..partial])?
                }
                "identity" => continue, // The planned, empty inode has not yet been recorded.
                "contents" => {
                    fs::write(slot.path().join("next"), b"foreign")?;
                }
                "unknown" => AtomicStateWriter::write_direct(
                    &projection,
                    ".staged-projection.md.3-4.tmp",
                    b"",
                )?,
                _ => {}
            }
            if tamper == "none" {
                sync_projection(&placement, &lock)?;
                inspect_projection(&placement)?;
                assert_eq!(fs::read(projection.path().join(name))?, contents.as_bytes());
                assert!(!projection.direct_child_exists(&stage.directory)?);
            } else {
                assert!(inspect_projection(&placement).is_err(), "{tamper}");
                assert!(sync_projection(&placement, &lock).is_err(), "{tamper}");
                assert!(slot.direct_child_exists("next")?);
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projection_replacement_recovers_every_publication_boundary() -> Result<()> {
    for phase in [
        "after displacement",
        "after publication",
        "after stage unlink",
        "after cleanup authorization",
        "after previous unlink",
        "after directory removal",
    ] {
        let (_temp, placement, lock) = projection_fixture()?;
        let root = placement.root.as_ref().context("authority")?;
        let name = OsStr::new("replace-projection.md");
        let old = claim_text(
            "replace-projection",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/old.rs",
        );
        begin_projection(&placement, &lock, name, old.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, old.as_bytes())?;
        sync_projection(&placement, &lock)?;
        let updated = old.replace("src/old.rs", "src/updated.rs");
        begin_projection(&placement, &lock, name, updated.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, updated.as_bytes())?;
        PROJECTION_MOVE_CRASH.with(|fault| fault.set(Some(phase)));
        assert!(sync_projection(&placement, &lock).is_err(), "{phase}");
        inspect_projection(&placement)?;
        sync_projection(&placement, &lock)?;
        inspect_projection(&placement)?;
        assert_eq!(
            fs::read(
                placement
                    .projection
                    .as_ref()
                    .context("projection")?
                    .join(name)
            )?,
            updated.as_bytes()
        );
        assert!(read_projection_manifest(root)?.pending.is_none());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projection_recovery_refuses_missing_previous_and_post_displacement_partial_next() -> Result<()> {
    for tamper in [
        "missing previous",
        "empty next",
        "prefix next",
        "replaced next",
    ] {
        let (_temp, placement, lock) = projection_fixture()?;
        let root = placement.root.as_ref().context("authority")?;
        let name = OsStr::new("protected-projection.md");
        let old = claim_text(
            "protected-projection",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/old.rs",
        );
        begin_projection(&placement, &lock, name, old.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, old.as_bytes())?;
        sync_projection(&placement, &lock)?;
        let updated = old.replace("src/old.rs", "src/new.rs");
        begin_projection(&placement, &lock, name, updated.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, updated.as_bytes())?;
        let phase = if tamper == "missing previous" {
            "after stage unlink"
        } else {
            "after displacement"
        };
        PROJECTION_MOVE_CRASH.with(|fault| fault.set(Some(phase)));
        assert!(sync_projection(&placement, &lock).is_err());
        let manifest = read_projection_manifest(root)?;
        let stage = manifest
            .pending
            .as_ref()
            .and_then(|intent| intent.stage.as_ref())
            .context("stage")?;
        assert!(!stage.cleanup_authorized);
        let projection =
            SafeRoot::open_existing(placement.projection.as_ref().context("projection")?)?;
        let slot = projection_stage_root(&projection, stage)?.context("slot")?;
        let stage_bytes = match tamper {
            "missing previous" => {
                fs::remove_file(slot.path().join("previous"))?;
                None
            }
            "replaced next" => {
                // Keep the old inode alive so replacement cannot reuse it.
                fs::rename(
                    slot.path().join("next"),
                    root.path()
                        .parent()
                        .context("authority parent")?
                        .join("retained-stage"),
                )?;
                AtomicStateWriter::write_direct(&slot, "next", &updated.as_bytes()[..17])?;
                Some(updated.as_bytes()[..17].to_vec())
            }
            _ => {
                let bytes = if tamper == "empty next" {
                    &updated.as_bytes()[..0]
                } else {
                    &updated.as_bytes()[..17]
                };
                fs::write(slot.path().join("next"), bytes)?;
                Some(bytes.to_vec())
            }
        };
        let manifest_before = fs::read(root.path().join(PROJECTION_MANIFEST))?;
        assert!(inspect_projection(&placement).is_err(), "{tamper}");
        assert!(sync_projection(&placement, &lock).is_err(), "{tamper}");
        assert_eq!(
            fs::read(root.path().join(PROJECTION_MANIFEST))?,
            manifest_before
        );
        if let Some(bytes) = stage_bytes {
            assert_eq!(fs::read(slot.path().join("next"))?, bytes, "{tamper}");
            assert_eq!(fs::read(slot.path().join("previous"))?, old.as_bytes());
        } else {
            assert_eq!(fs::read(projection.path().join(name))?, updated.as_bytes());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unsupported_projection_publication_preserves_displaced_generation_for_retry() -> Result<()> {
    for errno in [libc::EINVAL, libc::EOPNOTSUPP] {
        let (_temp, placement, lock) = projection_fixture()?;
        let root = placement.root.as_ref().context("authority")?;
        let name = OsStr::new("link-projection.md");
        let old = claim_text(
            "link-projection",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/old.rs",
        );
        begin_projection(&placement, &lock, name, old.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, old.as_bytes())?;
        sync_projection(&placement, &lock)?;
        let updated = old.replace("src/old.rs", "src/new.rs");
        begin_projection(&placement, &lock, name, updated.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, updated.as_bytes())?;
        PROJECTION_LINK_ERRNO.with(|fault| fault.set(Some(errno)));
        let error = sync_projection(&placement, &lock).expect_err("unsupported linkat");
        assert!(format!("{error:#}").contains("previous are preserved for retry"));
        let manifest = read_projection_manifest(root)?;
        let stage = manifest
            .pending
            .as_ref()
            .and_then(|intent| intent.stage.as_ref())
            .context("stage")?;
        let projection =
            SafeRoot::open_existing(placement.projection.as_ref().context("projection")?)?;
        let slot = projection_stage_root(&projection, stage)?.context("slot")?;
        assert_eq!(fs::read(slot.path().join("previous"))?, old.as_bytes());
        assert_eq!(fs::read(slot.path().join("next"))?, updated.as_bytes());
        assert!(!projection.direct_child_exists(name)?);
        inspect_projection(&placement)?;
        sync_projection(&placement, &lock)?;
        assert_eq!(fs::read(projection.path().join(name))?, updated.as_bytes());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projection_refuses_generation_changed_between_snapshot_and_displacement() -> Result<()> {
    for replace_inode in [false, true] {
        let (_temp, placement, lock) = projection_fixture()?;
        let root = placement.root.as_ref().context("authority")?;
        let name = OsStr::new("raced-projection.md");
        let contents = claim_text(
            "raced-projection",
            "owner",
            "active",
            "2026-05-20T00:00:00Z",
            "src/old.rs",
        );
        begin_projection(&placement, &lock, name, contents.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, contents.as_bytes())?;
        sync_projection(&placement, &lock)?;
        let updated = contents.replace("src/old.rs", "src/new.rs");
        begin_projection(&placement, &lock, name, updated.as_bytes())?;
        AtomicStateWriter::write_direct(root, name, updated.as_bytes())?;
        let projection =
            SafeRoot::open_existing(placement.projection.as_ref().context("projection")?)?;
        let raced = projection.clone();
        PROJECTION_BEFORE_DISPLACE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if replace_inode {
                    AtomicStateWriter::write_direct(
                        &raced,
                        "raced-projection.md",
                        b"concurrent edit",
                    )
                    .expect("replace inode");
                } else {
                    fs::write(raced.path().join("raced-projection.md"), b"concurrent edit")
                        .expect("in-place edit");
                }
            }))
        });
        let error =
            sync_projection(&placement, &lock).expect_err("raced generation must be refused");
        assert!(error.to_string().contains("tampered"));
        assert!(!projection.direct_child_exists(name)?);
        let manifest = read_projection_manifest(root)?;
        let stage = manifest
            .pending
            .as_ref()
            .and_then(|intent| intent.stage.as_ref())
            .context("preserved stage")?;
        let slot = projection_stage_root(&projection, stage)?.context("stage")?;
        assert_eq!(fs::read(slot.path().join("previous"))?, b"concurrent edit");
        assert!(sync_projection(&placement, &lock).is_err());
        assert_eq!(fs::read(root.path().join(name))?, updated.as_bytes());
    }
    Ok(())
}
