use super::*;

fn unchanged_preview() -> Result<(tempfile::TempDir, MergeApplyPreview)> {
    let temp = tempfile::tempdir()?;
    let repo = Repository::init(temp.path())?;
    fs::write(temp.path().join("README.md"), b"captured baseline\n")?;
    let mut index = repo.index()?;
    index.add_path(Path::new("README.md"))?;
    index.write()?;
    let tree = repo.find_tree(index.write_tree()?)?;
    let signature = git2::Signature::now("fixture", "fixture@example.invalid")?;
    let base = repo.commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])?;
    let metadata = WorktreeMergeMetadata {
        agent_id: "child-a".into(),
        worktree_path: temp.path().into(),
        branch: "fixture".into(),
        primary_repo_root: temp.path().into(),
        primary_head: Some(base.to_string()),
        agent_head: Some(base.to_string()),
        merge_base: Some(base.to_string()),
        base_matches_primary: Some(true),
    };
    let candidate = MergeCandidate {
        validation_binding: candidate_validation_binding(&metadata, &[])?,
        metadata,
        claimed_paths: vec!["README.md".into()],
        changed_paths: vec![],
        changes: vec![],
        unclaimed_changed_paths: vec![],
        diff: DiffOutput {
            summary: summarize_text("", 1),
            full: Some(String::new()),
        },
        validations: vec![],
        validation_evidence: ValidationEvidenceBundle::default(),
        raw_diff: vec![],
        snapshot_tree: tree.id(),
    };
    let preview = build_merge_apply_preview(
        candidate,
        MergeForceOptions::default(),
        false,
        MergeApplyReviewIntent::default(),
    )?;
    Ok((temp, preview))
}

#[test]
fn unchanged_held_out_baseline_requires_consistent_immutable_identity() -> Result<()> {
    let (_temp, preview) = unchanged_preview()?;
    verify_unchanged_candidate_baseline(&preview)?;
    assert_eq!(
        preview.safety.apply_check.status,
        SafetyCheckStatus::Skipped
    );
    assert_eq!(preview.safety.apply_mode, ApplyMode::None);
    // The merge validation constructor still refuses the unchanged candidate.
    let error = CandidateValidationSandbox::create_with_local_git_options(
        &preview,
        MergeLocalGitOptions::default(),
    )
    .err()
    .context("merge validation must require an applicable patch")?;
    assert!(error.to_string().contains("successfully applicable"));

    for invalid in [
        "tree",
        "digest",
        "binding",
        "changed",
        "changes",
        "unclaimed",
        "patch",
        "failed",
        "passed",
        "direct",
        "stale",
        "unknown-base",
        "missing-head",
        "collection-base",
    ] {
        let mut wrong = preview.clone();
        match invalid {
            "tree" => wrong.candidate.snapshot_tree = Oid::ZERO_SHA1,
            "digest" => wrong.candidate.validation_binding.diff_oid = Oid::ZERO_SHA1.to_string(),
            "binding" => wrong.candidate.validation_binding.agent_id = "another-agent".into(),
            "changed" => wrong.candidate.changed_paths.push("README.md".into()),
            "changes" => wrong.candidate.changes.push(ChangedPath {
                path: "README.md".into(),
                kind: ChangeKind::Modified,
            }),
            "unclaimed" => wrong
                .candidate
                .unclaimed_changed_paths
                .push("README.md".into()),
            "patch" => wrong.candidate.raw_diff = b"not a patch".to_vec(),
            "failed" => wrong.safety.apply_check.status = SafetyCheckStatus::Failed,
            "passed" => wrong.safety.apply_check.status = SafetyCheckStatus::Passed,
            "direct" => wrong.safety.apply_mode = ApplyMode::Direct,
            "stale" => wrong.candidate.metadata.base_matches_primary = Some(false),
            "unknown-base" => wrong.candidate.metadata.base_matches_primary = None,
            "missing-head" => wrong.candidate.metadata.primary_head = None,
            "collection-base" => {
                wrong.candidate.metadata.merge_base = Some(Oid::ZERO_SHA1.to_string());
            }
            _ => unreachable!(),
        }
        if matches!(invalid, "missing-head" | "collection-base") {
            wrong.candidate.validation_binding =
                candidate_validation_binding(&wrong.candidate.metadata, &[])?;
        }
        assert!(
            verify_unchanged_candidate_baseline(&wrong).is_err(),
            "{invalid}"
        );
        // Refusal must precede Git preparation and command dispatch.
        assert!(
            CandidateValidationSandbox::create_exact_with_local_git_options(
                &wrong,
                MergeLocalGitOptions::default(),
            )
            .is_err(),
            "{invalid}"
        );
    }
    Ok(())
}

#[test]
fn unchanged_held_out_baseline_rejects_a_moved_primary_head_even_with_the_same_tree() -> Result<()>
{
    let (temp, preview) = unchanged_preview()?;
    let repo = Repository::open(temp.path())?;
    let parent = repo.head()?.peel_to_commit()?;
    let signature = git2::Signature::now("fixture", "fixture@example.invalid")?;
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "new primary identity",
        &parent.tree()?,
        &[&parent],
    )?;
    assert!(verify_unchanged_candidate_baseline(&preview).is_err());
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn unchanged_held_out_baseline_uses_shared_materialization_and_integrity() -> Result<()> {
    skip_without_containment!(ok);
    let (_temp, preview) = unchanged_preview()?;
    let sandbox = CandidateValidationSandbox::create_exact_with_local_git_options(
        &preview,
        MergeLocalGitOptions::default(),
    )?;
    assert_eq!(
        fs::read(sandbox.path().join("README.md"))?,
        b"captured baseline\n"
    );
    verify_materialized_candidate(&preview, &sandbox.current_integrity(&preview)?)?;
    fs::write(sandbox.path().join("README.md"), b"mutated baseline\n")?;
    let report = sandbox.enforce_candidate_integrity(
        &preview,
        ValidationReport {
            name: "fixture".into(),
            status: ValidationStatus::Passed,
            message: None,
            paths: vec![],
        },
    );
    assert_eq!(report.status, ValidationStatus::Failed);
    assert_eq!(preview.safety.apply_mode, ApplyMode::None);
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn held_out_public_shell_omits_only_a_redundant_file_binding() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let profile = isolated_check_profile(temp.path(), temp.path(), temp.path())?;
    for relative in ["true", "./checks/verify", "checks/verify"] {
        assert_eq!(command_profile(profile.clone(), relative), profile);
    }
    assert_eq!(command_profile(profile.clone(), "/bin/sh"), profile);
    for missing in [
        "/maco-missing-held-out-executable",
        "/usr/bin/maco-missing-held-out-executable",
    ] {
        assert_eq!(
            command_profile(profile.clone(), missing),
            profile.clone().with_visible_read_only_file(missing)
        );
    }
    let private = temp.path().join("private-program");
    fs::write(&private, b"private fixture")?;
    assert_eq!(
        command_profile(profile.clone(), private.to_str().context("fixture path")?),
        profile.with_visible_read_only_file(private)
    );
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn held_out_relative_programs_require_an_executable_in_the_isolated_view() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    fs::create_dir_all(workspace.join("checks"))?;
    let verify = workspace.join("checks/verify");
    fs::write(&verify, b"#!/bin/sh\nexit 127\n")?;
    fs::set_permissions(&verify, fs::Permissions::from_mode(0o755))?;
    let environment = validation_command_environment(&temp.path().join("environment"))?;
    for program in ["true", "./checks/verify", "checks/verify"] {
        validate_relative_program(program, &workspace, &environment)?;
    }
    for missing in [
        "maco-missing-held-out-executable",
        "./missing-check",
        "checks/missing",
    ] {
        assert!(validate_relative_program(missing, &workspace, &environment).is_err());
    }
    // A host file reached through a workspace symlink is not a workspace tool.
    let outside = temp.path().join("outside");
    fs::copy(&verify, &outside)?;
    symlink(&outside, workspace.join("escape"))?;
    assert!(validate_relative_program("./escape", &workspace, &environment).is_err());
    fs::set_permissions(&verify, fs::Permissions::from_mode(0o644))?;
    assert!(validate_relative_program("./checks/verify", &workspace, &environment).is_err());
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn held_out_missing_relative_programs_are_unknown_but_target_exit_127_is_failed() -> Result<()> {
    skip_without_containment!(ok);
    let (_temp, preview) = unchanged_preview()?;
    let cancellation = ProcessCancellation::new();
    for program in [
        "maco-missing-held-out-executable",
        "./missing-check",
        "checks/missing",
    ] {
        let observation = run(
            &preview,
            &[program.into()],
            Instant::now() + Duration::from_secs(30),
            &cancellation,
        );
        assert_eq!(observation.status, CommandObservationStatus::Unknown);
        assert_eq!(observation.exit_code, None);
    }
    // The relative shell is available via the trusted PATH: its own failure
    // must not be confused with the guardian failing to exec a missing target.
    let observation = run(
        &preview,
        &["sh".into(), "-c".into(), "exit 127".into()],
        Instant::now() + Duration::from_secs(30),
        &cancellation,
    );
    assert_eq!(observation.status, CommandObservationStatus::Failed);
    assert_eq!(observation.exit_code, Some(127));
    Ok(())
}
