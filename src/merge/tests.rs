use super::*;
use crate::megafile::{FileSizeSample, MegafileRecordKind, MegafileThresholdCalibration};
use crate::worktree::WorktreeCreateOptions;
use git2::Signature;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};

static VALIDATION_ENVIRONMENT_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn dirty_primary_uses_admission_runtime_ownership_and_exact_untracked_status() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let repo = Repository::init(temp.path())?;
    fs::write(temp.path().join("source.txt"), b"fixture")?;
    commit_all_for_semantic_test(&repo, "base")?;
    for root in [
        ".mars",
        ".mars-cache",
        ".agents/live",
        ".agents/temp",
        ".agents/storage",
    ] {
        let relative = Path::new(root).join("state.json");
        let path = temp.path().join(&relative);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, b"{}")?;
        assert_eq!(
            dirty_primary_check(temp.path())?.status,
            SafetyCheckStatus::Passed,
            "{root}"
        );
        let mut index = repo.index()?;
        index.add_path(&relative)?;
        index.write()?;
        assert_eq!(
            dirty_primary_check(temp.path())?.paths,
            vec![relative.clone()]
        );
        commit_all_for_semantic_test(&repo, "tracked runtime fixture")?;
        fs::write(&path, b"tracked edit")?;
        assert_eq!(
            dirty_primary_check(temp.path())?.paths,
            vec![relative.clone()]
        );
        fs::remove_file(&path)?;
        assert_eq!(
            dirty_primary_check(temp.path())?.paths,
            vec![relative.clone()]
        );
        index = repo.index()?;
        index.remove_path(&relative)?;
        index.write()?;
        // Staged deletion plus a new worktree file must also remain a blocker.
        fs::write(&path, b"untracked replacement")?;
        assert_eq!(
            dirty_primary_check(temp.path())?.paths,
            vec![relative.clone()]
        );
        fs::remove_file(&path)?;
        commit_all_for_semantic_test(&repo, "remove runtime fixture")?;
    }
    for relative in [
        "user.txt",
        ".agents/config.json",
        ".agents/temporary/file",
        ".mars-visible",
        ".codex/config.toml",
    ] {
        let path = temp.path().join(relative);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, b"user state")?;
        assert_eq!(
            dirty_primary_check(temp.path())?.paths,
            vec![PathBuf::from(relative)]
        );
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn trusted_owner_root_uid_is_always_accepted() {
    for mapping in ["30033 0 1", "0 100000 65536", "", "malformed"] {
        for overflow in ["65534", "invalid"] {
            let owners = trusted_owner_namespace(mapping, overflow, 30033);
            for ancestor in [None, Some(Path::new("/")), Some(Path::new("/usr"))] {
                assert!(trusted_executable_owner(0, ancestor, owners));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn trusted_owner_overflow_requires_valid_unmapped_root() {
    for mapping in ["30033 0 1", " 30033 0 1\n", "30033 0 1\n40000 100000 10\n"] {
        let owners = trusted_owner_namespace(mapping, "65534\n", 30033);
        assert_eq!(owners, Some((65534, 30033)));
        for ancestor in [None, Some(Path::new("/")), Some(Path::new("/usr"))] {
            assert!(trusted_executable_owner(65534, ancestor, owners));
            assert!(!trusted_executable_owner(12345, ancestor, owners));
        }
    }
    for mapping in [
        "0 100000 65536",
        "30033 0 1\n0 100000 65536",
        "",
        "\n",
        "malformed",
        "30033 0",
        "30033 0 1 extra",
        "30033 invalid 1",
        "30033 0 0",
        "30033 0 -1",
        "4294967295 0 2",
        "30033 4294967295 2",
        "30033 0 1\nmalformed",
    ] {
        let owners = trusted_owner_namespace(mapping, "65534", 30033);
        assert_eq!(owners, None, "mapping: {mapping:?}");
        for ancestor in [None, Some(Path::new("/")), Some(Path::new("/usr"))] {
            assert!(!trusted_executable_owner(65534, ancestor, owners));
            assert!(!trusted_executable_owner(12345, ancestor, owners));
        }
    }
    for overflow in ["", "invalid", "65534 extra", "4294967296"] {
        let owners = trusted_owner_namespace("30033 0 1", overflow, 30033);
        assert_eq!(owners, None);
        assert!(!trusted_executable_owner(65534, None, owners));
    }
}

#[cfg(unix)]
#[test]
fn trusted_owner_effective_uid_exception_is_only_for_root_ancestor() {
    let owners = trusted_owner_namespace("30033 0 1", "65534", 30033);
    assert!(trusted_executable_owner(
        30033,
        Some(Path::new("/")),
        owners
    ));
    for ancestor in [None, Some(Path::new("/usr")), Some(Path::new("/usr/bin"))] {
        assert!(!trusted_executable_owner(30033, ancestor, owners));
    }
    for (mapping, overflow) in [
        ("0 100000 65536", "65534"),
        ("", "65534"),
        ("malformed", "65534"),
        ("30033 0 1", "invalid"),
    ] {
        let owners = trusted_owner_namespace(mapping, overflow, 30033);
        for ancestor in [None, Some(Path::new("/")), Some(Path::new("/usr"))] {
            assert!(!trusted_executable_owner(30033, ancestor, owners));
        }
    }
}

#[cfg(unix)]
#[test]
fn trusted_owner_system_resolver_returns_checked_target_instead_of_replaceable_symlink() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().expect("temporary fixture directory");
    let target = temp.path().join("trusted-program");
    let replacement = temp.path().join("replacement");
    let alias = temp.path().join("program");
    fs::write(&target, b"trusted fixture").expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("chmod target");
    fs::write(&replacement, b"replacement fixture").expect("write replacement");
    symlink(target.file_name().unwrap(), &alias).expect("create alias");

    // Supply a simulated namespace; this regression never reads /proc.
    let overflow = fs::metadata(&target).expect("target metadata").uid();
    let owners = trusted_owner_namespace("30033 0 1", &overflow.to_string(), 30033);
    let resolved = crate::process_runner::trusted_system_executable_with_owners(
        &[alias.to_str().expect("fixture path")],
        owners,
    )
    .expect("trusted target");
    assert_eq!(
        resolved,
        fs::canonicalize(&target).expect("canonical target")
    );
    fs::remove_file(&alias).expect("remove original alias");
    symlink(replacement.file_name().unwrap(), &alias).expect("replace alias");
    assert_eq!(
        fs::read(&resolved).expect("read resolved target"),
        b"trusted fixture"
    );
    assert_eq!(
        fs::read(&alias).expect("read replaced alias"),
        b"replacement fixture"
    );
}

const ARBITRATION_PATCH_A: &[u8] = b"diff --git a/shared.txt b/shared.txt\nindex 1111111..2222222 100644\n--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,2 @@\n base\n+side-a\n";
const ARBITRATION_PATCH_B: &[u8] = b"diff --git a/shared.txt b/shared.txt\nindex 1111111..3333333 100644\n--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,2 @@\n base\n+side-b\n";
const ARBITRATION_PATCH_BOTH: &[u8] = b"diff --git a/shared.txt b/shared.txt\nindex 1111111..4444444 100644\n--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,3 @@\n base\n+side-a\n+side-b\n";
const ARBITRATION_BASE: &str = "1111111111111111111111111111111111111111";

#[derive(Clone)]
struct FakeArbitrationEnvironment {
    prepared: PreparedMergeArbitration,
    candidate_diff: Vec<u8>,
    validation_status: ValidationStatus,
}

impl ArbitrationEnvironment for FakeArbitrationEnvironment {
    fn prepare(&self, _options: &MergeArbitrationOptions) -> Result<PreparedMergeArbitration> {
        Ok(self.prepared.clone())
    }

    fn materialize_candidate(
        &self,
        prepared: &PreparedMergeArbitration,
        _proposal: &ArbitrationProposal,
    ) -> Result<MergeApplyPreview> {
        Ok(fake_arbitration_preview(
            prepared,
            self.candidate_diff.clone(),
        ))
    }

    fn validate_candidate(
        &self,
        _preview: &MergeApplyPreview,
        _commands: &[CandidateValidationCommand],
    ) -> Result<Vec<ValidationReport>> {
        Ok(vec![ValidationReport {
            name: "fake candidate validation".to_string(),
            status: self.validation_status,
            message: None,
            paths: vec![PathBuf::from("shared.txt")],
        }])
    }

    fn current_primary_state_sha256(&self, prepared: &PreparedMergeArbitration) -> Result<String> {
        Ok(prepared.primary_state_sha256.clone())
    }
}

struct TrustedStaticArbitrationRunner {
    proposal: ArbitrationProposal,
}

impl ArbitrationRunner for TrustedStaticArbitrationRunner {
    fn run(&self, _request: &ArbitrationRunnerRequest) -> Result<ArbitrationRunnerResult> {
        Ok(ArbitrationRunnerResult {
            proposal: self.proposal.clone(),
            execution: ArbitrationRunnerExecution {
                kind: "trusted_fake_test".to_string(),
                trusted_local_boundary: true,
                command: Vec::new(),
                exit_code: Some(0),
                timed_out: false,
            },
        })
    }
}

fn fake_arbitration_prepared(
    repo: &Path,
    sides: [ArbitrationSide; 2],
    source_diffs: [Vec<u8>; 2],
) -> PreparedMergeArbitration {
    let side_evidence = std::array::from_fn(|index| ArbitrationSideEvidence {
        participant: sides[index].clone(),
        head_oid: if index == 0 {
            "2222222222222222222222222222222222222222".to_string()
        } else {
            "3333333333333333333333333333333333333333".to_string()
        },
        tree_oid: if index == 0 {
            "4444444444444444444444444444444444444444".to_string()
        } else {
            "5555555555555555555555555555555555555555".to_string()
        },
        base_oid: ARBITRATION_BASE.to_string(),
        diff_sha256: sha256_hex(&source_diffs[index]),
        diff_bytes: source_diffs[index].len(),
        diff: String::from_utf8_lossy(&source_diffs[index]).into_owned(),
        changed_paths: vec![PathBuf::from("shared.txt")],
        candidate_binding: None,
    });
    let input = ArbitrationInput {
        version: ARBITRATION_INPUT_VERSION,
        arbiter_id: "neutral-arbiter".to_string(),
        reviewed_base_oid: ARBITRATION_BASE.to_string(),
        neutral_worktree: ArbitrationNeutralWorktree {
            agent_id: "neutral-arbiter".to_string(),
            path: repo.join("neutral-worktree"),
            branch: "mars/neutral-arbiter".to_string(),
            exact_base_oid: ARBITRATION_BASE.to_string(),
            inherited_claim: false,
        },
        sides: side_evidence,
        relevant_path_claims: Vec::new(),
        relevant_semantic_intents: Vec::new(),
        semantic_classification: SemanticConflictClassification::no_conflict(),
    };
    let mut input_json = serde_json::to_vec_pretty(&input).expect("serialize fake input");
    input_json.push(b'\n');
    PreparedMergeArbitration {
        input,
        input_sha256: sha256_hex(&input_json),
        input_json,
        primary_repo_root: repo.to_path_buf(),
        primary_state_sha256: sha256_hex(b"stable primary"),
        source_diffs,
    }
}

fn fake_arbitration_preview(
    prepared: &PreparedMergeArbitration,
    raw_diff: Vec<u8>,
) -> MergeApplyPreview {
    let metadata = WorktreeMergeMetadata {
        agent_id: prepared.input.arbiter_id.clone(),
        worktree_path: prepared.input.neutral_worktree.path.clone(),
        branch: prepared.input.neutral_worktree.branch.clone(),
        primary_repo_root: prepared.primary_repo_root.clone(),
        primary_head: Some(ARBITRATION_BASE.to_string()),
        agent_head: Some(ARBITRATION_BASE.to_string()),
        merge_base: Some(ARBITRATION_BASE.to_string()),
        base_matches_primary: Some(true),
    };
    let binding =
        candidate_validation_binding(&metadata, &raw_diff).expect("fake candidate binding");
    let candidate = MergeCandidate {
        metadata,
        claimed_paths: vec![PathBuf::from("shared.txt")],
        changed_paths: vec![PathBuf::from("shared.txt")],
        changes: vec![ChangedPath {
            path: PathBuf::from("shared.txt"),
            kind: ChangeKind::Modified,
        }],
        unclaimed_changed_paths: Vec::new(),
        diff: DiffOutput {
            summary: summarize_text(
                &String::from_utf8_lossy(&raw_diff),
                DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
            ),
            full: Some(String::from_utf8_lossy(&raw_diff).into_owned()),
        },
        validations: Vec::new(),
        validation_binding: binding,
        validation_evidence: ValidationEvidenceBundle::default(),
        raw_diff,
        snapshot_tree: Oid::from_str(ARBITRATION_BASE).expect("fake tree"),
    };
    MergeApplyPreview {
        review_intent: MergeApplyReviewIntent::default(),
        candidate,
        safety: MergeApplySafety {
            primary_state_unchanged: passed_safety_check(),
            dirty_primary: passed_safety_check(),
            stale_base: passed_safety_check(),
            apply_check: passed_safety_check(),
            unclaimed_edits: passed_safety_check(),
            validation: passed_safety_check(),
            validation_evidence: ValidationEvidenceCheck {
                status: SafetyCheckStatus::Passed,
                binding_status: ValidationBindingStatus::NotRequired,
                message: None,
                paths: Vec::new(),
            },
            megafile: passed_safety_check(),
            megafile_warnings: Vec::new(),
            megafile_decomposition_target: None,
            megafile_decomposition_evidence: None,
            megafile_blocking: false,
            validation_required: false,
            candidate_validation_commands: Vec::new(),
            force_options: MergeForceOptions::default(),
            apply_mode: ApplyMode::Direct,
            semantic_conflicts: SemanticConflictClassification::no_conflict(),
            readiness: ApplyReadiness {
                status: ApplyReadinessStatus::Safe,
                blockers: Vec::new(),
                forced: Vec::new(),
                details: Vec::new(),
            },
        },
    }
}

fn fake_arbitration_options(repo: &Path, run_id: &str) -> MergeArbitrationOptions {
    MergeArbitrationOptions {
        repo: repo.to_path_buf(),
        run_id: RunId::new(run_id).expect("fake run id"),
        arbiter_agent_id: "neutral-arbiter".to_string(),
        sides: [
            ArbitrationSideSpec::Agent {
                agent_id: "agent-a".to_string(),
                claimed_paths: vec![PathBuf::from("shared.txt")],
            },
            ArbitrationSideSpec::Agent {
                agent_id: "agent-b".to_string(),
                claimed_paths: vec![PathBuf::from("shared.txt")],
            },
        ],
        validation_commands: vec![CandidateValidationCommand {
            command: "fake validation".to_string(),
        }],
        approve: true,
        codex_bin: PathBuf::from("unused"),
        timeout: Duration::from_secs(1),
        worktree_root: None,
        machine_global_config: repo.join("unused-machine-global.json"),
        machine_global_runtime_root_id: "runtime".to_string(),
        decision_refs: Vec::new(),
        source_run_id: None,
    }
}

fn matching_source_assignment_plan_json() -> serde_json::Value {
    serde_json::json!({
        "assignments": [{
            "id": "agent-a",
            "phase": "execution",
            "role": "child_orchestrator",
            "assigned_paths": ["shared.txt"],
            "worker_assignments": [],
            "decision_refs": [{
                "question_key": "api.transport",
                "expected_resolution": "Use HTTP"
            }]
        }]
    })
}

#[test]
fn source_supervise_assignment_refs_match_agent_sides_for_unused_merge_run_id() {
    let temp = tempfile::tempdir().expect("tempdir");
    git2::Repository::init(temp.path()).expect("init repo");
    let options = fake_arbitration_options(temp.path(), "fresh-merge-id");
    let side_ids = options
        .sides
        .iter()
        .filter_map(|side| match side {
            ArbitrationSideSpec::Agent { agent_id, .. } => Some(agent_id.as_str()),
            ArbitrationSideSpec::Primary => None,
        })
        .collect::<BTreeSet<_>>();
    let references = assignment_decision_refs_from_plan_value(
        &matching_source_assignment_plan_json(),
        &side_ids,
    )
    .expect("matching source assignment refs must be collected");
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].question_key(), "api.transport");
    assert_eq!(references[0].expected_resolution(), Some("Use HTTP"));
    assert_ne!(options.run_id.as_str(), "source-supervise");
    assert!(
        ArtifactRunReader::open(temp.path(), RunArtifactFamily::Supervise, &options.run_id)
            .is_err(),
        "merge run_id must stay a distinct unused arbitration id"
    );
}

#[cfg(unix)]
#[test]
fn source_supervise_assignment_refs_are_collected_from_finalized_source_run() {
    let temp = tempfile::tempdir().expect("tempdir");
    git2::Repository::init(temp.path()).expect("init repo");
    let run_id = RunId::new("source-supervise").expect("source run id");
    let mut writer = ArtifactRunWriter::reserve(
        temp.path(),
        RunArtifactFamily::Supervise,
        run_id,
        "merge-decision-ref-test",
    )
    .expect("reserve source supervise run");
    writer
        .write_bytes(
            "assignments/supervisor-plan.json",
            matching_source_assignment_plan_json()
                .to_string()
                .as_bytes(),
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write source supervisor plan");
    writer
        .write_bytes(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            br#"{"test":true}"#,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .expect("write source final report");
    writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .expect("finalize source supervise run");

    let mut options = fake_arbitration_options(temp.path(), "fresh-merge-id");
    options.source_run_id = Some(RunId::new("source-supervise").expect("source run id"));
    let references = collect_merge_arbitration_decision_refs(&options)
        .expect("matching source assignment refs must be collected");
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].question_key(), "api.transport");
    assert_eq!(references[0].expected_resolution(), Some("Use HTTP"));
}

#[test]
fn source_run_id_equal_to_merge_run_id_fails_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    git2::Repository::init(temp.path()).expect("init repo");
    let mut options = fake_arbitration_options(temp.path(), "same-id");
    options.source_run_id = Some(options.run_id.clone());
    let error = collect_merge_arbitration_decision_refs(&options)
        .expect_err("source_run_id must stay distinct from merge run_id");
    assert!(
        format!("{error:#}").contains("must differ"),
        "distinct-id refusal must be named: {error:#}"
    );
}

#[test]
fn unreadable_source_run_id_fails_closed_before_merge_reserve() {
    let temp = tempfile::tempdir().expect("tempdir");
    git2::Repository::init(temp.path()).expect("init repo");
    let mut options = fake_arbitration_options(temp.path(), "fresh-merge-id");
    options.source_run_id = Some(RunId::new("missing-source").expect("missing source run id"));
    let error = collect_merge_arbitration_decision_refs(&options)
        .expect_err("unreadable source_run_id must fail closed");
    assert!(
        format!("{error:#}").contains("unreadable"),
        "unreadable source run must be named: {error:#}"
    );
}

#[test]
fn missing_source_run_id_without_cli_refs_stays_empty_and_creates_no_store() {
    let temp = tempfile::tempdir().expect("tempdir");
    git2::Repository::init(temp.path()).expect("init repo");
    let options = fake_arbitration_options(temp.path(), "fresh-merge-id");
    let references = collect_merge_arbitration_decision_refs(&options)
        .expect("absent source_run_id must not read merge run artifacts");
    assert!(references.is_empty());
    check_merge_arbitration_decision_refs(temp.path(), &references)
        .expect("empty refs must not require a store");
    assert!(
        crate::decision_store::DecisionStore::open_existing(temp.path())
            .expect("read-only query")
            .is_none()
    );
    assert!(
        !temp.path().join(".git").join("maco").exists(),
        "empty assignment refs must not create Git-common decision-store state"
    );
}

#[test]
fn arbitration_strict_parser_and_static_runner_are_bounded_and_non_authoritative() {
    let digest = "1".repeat(64);
    let bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "input_sha256": digest,
        "disposition": "escalated",
        "rationale": "human review required",
        "candidate_patch": null,
    }))
    .expect("proposal JSON");
    let runner = StaticArbitrationRunner::from_bytes(bytes).expect("static runner");
    let result = runner
        .run(&ArbitrationRunnerRequest {
            prompt_path: PathBuf::from("prompt"),
            output_schema_path: PathBuf::from("schema"),
            output_last_message_path: PathBuf::from("output"),
            json_log_path: PathBuf::from("log"),
            neutral_worktree_path: PathBuf::from("neutral"),
            hidden_primary_root: PathBuf::from("primary"),
            run_id: "run".to_string(),
            arbiter_id: "neutral-arbiter".to_string(),
            #[cfg(target_os = "linux")]
            reviewed_paths: Vec::new(),
        })
        .expect("static result");
    assert!(!result.execution.trusted_local_boundary);

    let missing = br#"{"version":1,"input_sha256":"1111111111111111111111111111111111111111111111111111111111111111","disposition":"escalated","rationale":"review"}"#;
    assert!(parse_arbitration_proposal(missing)
        .expect_err("missing candidate field")
        .to_string()
        .contains("candidate_patch"));
    assert!(
        parse_arbitration_proposal(&vec![b'x'; MAX_ARBITRATION_PROPOSAL_BYTES + 1])
            .expect_err("oversized proposal")
            .to_string()
            .contains("exceeds")
    );
}

#[test]
fn arbitration_prompt_cap_fits_existing_external_runner_boundary() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut prepared = fake_arbitration_prepared(
        temp.path(),
        [
            ArbitrationSide::Agent {
                id: "agent-a".to_string(),
            },
            ArbitrationSide::Primary,
        ],
        [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
    );
    prepared.input_json = vec![b'x'; MAX_ARBITRATION_INPUT_BYTES];
    assert!(arbitration_prompt(&prepared).len() <= MAX_ARBITRATION_PROMPT_BYTES);
}

#[test]
fn arbitration_preservation_counts_duplicate_occurrences() {
    let duplicate = b"diff --git a/shared.txt b/shared.txt\nindex 1111111..2222222 100644\n--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,3 @@\n base\n+repeat\n+repeat\n";
    let one_duplicate = b"diff --git a/shared.txt b/shared.txt\nindex 1111111..2222222 100644\n--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,2 @@\n base\n+repeat\n";
    let sides = [
        ArbitrationSideEvidence {
            participant: ArbitrationSide::Agent {
                id: "agent-a".to_string(),
            },
            head_oid: "2".repeat(40),
            tree_oid: "3".repeat(40),
            base_oid: ARBITRATION_BASE.to_string(),
            diff_sha256: sha256_hex(duplicate),
            diff_bytes: duplicate.len(),
            diff: String::from_utf8_lossy(duplicate).into_owned(),
            changed_paths: vec![PathBuf::from("shared.txt")],
            candidate_binding: None,
        },
        ArbitrationSideEvidence {
            participant: ArbitrationSide::Agent {
                id: "agent-b".to_string(),
            },
            head_oid: "4".repeat(40),
            tree_oid: "5".repeat(40),
            base_oid: ARBITRATION_BASE.to_string(),
            diff_sha256: sha256_hex(ARBITRATION_PATCH_B),
            diff_bytes: ARBITRATION_PATCH_B.len(),
            diff: String::from_utf8_lossy(ARBITRATION_PATCH_B).into_owned(),
            changed_paths: vec![PathBuf::from("shared.txt")],
            candidate_binding: None,
        },
    ];
    let proofs = prove_both_sides_preserved(
        &sides,
        &[duplicate.to_vec(), ARBITRATION_PATCH_B.to_vec()],
        one_duplicate,
    )
    .expect("preservation proof");
    assert!(!proofs[0].preserved);
    assert_eq!(proofs[0].required_additions, 2);
    assert_eq!(proofs[0].preserved_additions, 1);
}

#[test]
fn fake_arbitration_exercises_accepted_rejected_and_escalated_journals_without_primary_apply() {
    let cases = [
        (
            "fake-arbitration-accepted",
            ARBITRATION_PATCH_BOTH.to_vec(),
            ValidationStatus::Passed,
            true,
            ArbitrationOutcome::Accepted,
        ),
        (
            "fake-arbitration-discarded",
            ARBITRATION_PATCH_A.to_vec(),
            ValidationStatus::Passed,
            true,
            ArbitrationOutcome::Rejected,
        ),
        (
            "fake-arbitration-validation",
            ARBITRATION_PATCH_BOTH.to_vec(),
            ValidationStatus::Failed,
            true,
            ArbitrationOutcome::Rejected,
        ),
        (
            "fake-arbitration-unapproved",
            ARBITRATION_PATCH_BOTH.to_vec(),
            ValidationStatus::Passed,
            false,
            ArbitrationOutcome::Escalated,
        ),
    ];
    for (run_id, candidate_diff, validation_status, approve, expected) in cases {
        let temp = tempfile::tempdir().expect("tempdir");
        WorktreeManager::init_repository(temp.path(), "main").expect("init fake repo");
        let prepared = fake_arbitration_prepared(
            temp.path(),
            [
                ArbitrationSide::Agent {
                    id: "agent-a".to_string(),
                },
                ArbitrationSide::Agent {
                    id: "agent-b".to_string(),
                },
            ],
            [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
        );
        let environment = FakeArbitrationEnvironment {
            prepared: prepared.clone(),
            candidate_diff,
            validation_status,
        };
        let runner = TrustedStaticArbitrationRunner {
            proposal: ArbitrationProposal {
                version: ARBITRATION_PROPOSAL_VERSION,
                input_sha256: prepared.input_sha256.clone(),
                disposition: ArbitrationProposalDisposition::Proposed,
                rationale: "bounded fake rationale".to_string(),
                candidate_patch: Some(
                    "fake patch bytes are materialized by the fake environment".to_string(),
                ),
            },
        };
        let mut options = fake_arbitration_options(temp.path(), run_id);
        options.approve = approve;
        let report =
            arbitrate_merge_with_environment(options, &runner, &environment).expect("report");
        assert_eq!(report.outcome, expected);
        assert!(!report.primary_mutated);
        assert!(report.later_ordinary_merge_apply_required);
        assert_eq!(primary_repo_path_for_verification(&prepared), temp.path());
    }
}

#[test]
fn static_fake_cannot_claim_accepted_arbitration_authority() {
    let temp = tempfile::tempdir().expect("tempdir");
    WorktreeManager::init_repository(temp.path(), "main").expect("init fake repo");
    let prepared = fake_arbitration_prepared(
        temp.path(),
        [
            ArbitrationSide::Agent {
                id: "agent-a".to_string(),
            },
            ArbitrationSide::Primary,
        ],
        [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
    );
    let environment = FakeArbitrationEnvironment {
        prepared: prepared.clone(),
        candidate_diff: ARBITRATION_PATCH_BOTH.to_vec(),
        validation_status: ValidationStatus::Passed,
    };
    let output = serde_json::to_vec(&ArbitrationProposal {
        version: ARBITRATION_PROPOSAL_VERSION,
        input_sha256: prepared.input_sha256,
        disposition: ArbitrationProposalDisposition::Proposed,
        rationale: "static fake proposal".to_string(),
        candidate_patch: Some("fake patch".to_string()),
    })
    .expect("static output");
    let runner = StaticArbitrationRunner::from_bytes(output).expect("static runner");
    let mut options = fake_arbitration_options(temp.path(), "static-fake-nonauthoritative");
    options.sides[1] = ArbitrationSideSpec::Primary;
    let report =
        arbitrate_merge_with_environment(options, &runner, &environment).expect("static report");
    assert_eq!(report.outcome, ArbitrationOutcome::Escalated);
    assert!(!report.approved);
    assert!(!report.runner.trusted_local_boundary);
    assert!(matches!(report.sides[1], ArbitrationSide::Primary));
}

#[test]
fn arbitration_tampered_input_digest_is_rejected_before_candidate_evaluation() {
    let temp = tempfile::tempdir().expect("tempdir");
    WorktreeManager::init_repository(temp.path(), "main").expect("init fake repo");
    let prepared = fake_arbitration_prepared(
        temp.path(),
        [
            ArbitrationSide::Agent {
                id: "agent-a".to_string(),
            },
            ArbitrationSide::Agent {
                id: "agent-b".to_string(),
            },
        ],
        [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
    );
    let environment = FakeArbitrationEnvironment {
        prepared,
        candidate_diff: ARBITRATION_PATCH_BOTH.to_vec(),
        validation_status: ValidationStatus::Passed,
    };
    let runner = TrustedStaticArbitrationRunner {
        proposal: ArbitrationProposal {
            version: ARBITRATION_PROPOSAL_VERSION,
            input_sha256: "f".repeat(64),
            disposition: ArbitrationProposalDisposition::Proposed,
            rationale: "tampered input binding".to_string(),
            candidate_patch: Some("fake patch".to_string()),
        },
    };
    let error = arbitrate_merge_with_environment(
        fake_arbitration_options(temp.path(), "tampered-input"),
        &runner,
        &environment,
    )
    .expect_err("tampered digest");
    assert!(error.to_string().contains("does not match"));
}

fn exact_test_validation_binding() -> CandidateValidationBinding {
    CandidateValidationBinding {
        version: VALIDATION_BINDING_VERSION,
        agent_id: "agent-a".to_string(),
        primary_head: Some("1111111111111111111111111111111111111111".to_string()),
        agent_head: Some("2222222222222222222222222222222222222222".to_string()),
        merge_base: Some("1111111111111111111111111111111111111111".to_string()),
        diff_oid: "3333333333333333333333333333333333333333".to_string(),
    }
}

fn passed_test_validation_report() -> ValidationReport {
    ValidationReport {
        name: " unit ".to_string(),
        status: ValidationStatus::Passed,
        message: None,
        paths: vec![
            PathBuf::from("src/../README.md"),
            PathBuf::from("README.md"),
        ],
    }
}

#[test]
fn exact_bound_validation_factory_canonicalizes_passed_evidence() {
    let binding = exact_test_validation_binding();

    let bound =
        ValidationEvidenceBundle::bound_to(binding.clone(), vec![passed_test_validation_report()])
            .expect("construct exact bound evidence");

    assert_eq!(bound.binding(), &binding);
    assert_eq!(bound.evidence().groups.len(), 1);
    let group = &bound.evidence().groups[0];
    assert_eq!(group.binding.as_ref(), Some(&binding));
    assert_eq!(group.reports.len(), 1);
    assert_eq!(group.reports[0].name, "unit");
    assert_eq!(group.reports[0].paths, vec![PathBuf::from("README.md")]);
}

#[test]
fn exact_bound_validation_factory_rejects_malformed_or_nonpassing_input() {
    assert!(
        ValidationEvidenceBundle::bound_to(exact_test_validation_binding(), Vec::new())
            .expect_err("empty evidence must be refused")
            .to_string()
            .contains("at least one passed")
    );

    let mut malformed = exact_test_validation_binding();
    malformed.version = VALIDATION_BINDING_VERSION + 1;
    assert!(
        ValidationEvidenceBundle::bound_to(malformed, vec![passed_test_validation_report()])
            .expect_err("malformed binding must be refused")
            .to_string()
            .contains("unsupported validation binding version")
    );

    let mut malformed_oid = exact_test_validation_binding();
    malformed_oid.diff_oid = "ABC".to_string();
    let malformed_oid_error =
        ValidationEvidenceBundle::bound_to(malformed_oid, vec![passed_test_validation_report()])
            .expect_err("malformed binding OID must be refused");
    assert!(
        format!("{malformed_oid_error:#}").contains("canonical 40-character lowercase"),
        "unexpected error: {malformed_oid_error:#}"
    );

    let mut skipped = passed_test_validation_report();
    skipped.status = ValidationStatus::Skipped;
    assert!(
        ValidationEvidenceBundle::bound_to(exact_test_validation_binding(), vec![skipped])
            .expect_err("nonpassing report must be refused")
            .to_string()
            .contains("only passed validation reports")
    );

    let mut absolute = passed_test_validation_report();
    absolute.paths = vec![PathBuf::from("/private/result")];
    let absolute_error =
        ValidationEvidenceBundle::bound_to(exact_test_validation_binding(), vec![absolute])
            .expect_err("absolute evidence path must be refused");
    assert!(
        format!("{absolute_error:#}").contains("repository-relative"),
        "unexpected error: {absolute_error:#}"
    );
}

#[test]
fn exact_bound_validation_upgrade_rejects_legacy_and_multiple_groups() {
    let report = passed_test_validation_report();
    assert!(ValidationEvidenceBundle::legacy(vec![report.clone()])
        .try_into_exact_bound()
        .expect_err("legacy evidence must not become bound")
        .to_string()
        .contains("legacy unbound"));

    let first =
        ValidationEvidenceBundle::bound_to(exact_test_validation_binding(), vec![report.clone()])
            .expect("first bound evidence");
    let mut combined = first.evidence().clone();
    combined.extend(
        ValidationEvidenceBundle::bound_to(exact_test_validation_binding(), vec![report])
            .expect("second bound evidence")
            .evidence()
            .clone(),
    );
    assert!(combined
        .try_into_exact_bound()
        .expect_err("multi-group evidence must be refused")
        .to_string()
        .contains("exactly one bound group"));
}

fn create_managed_merge_fixture(
    root: &Path,
) -> (PathBuf, WorktreeManager, WorktreeRecord, WorktreeRecord) {
    let repo_path = root.join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repository");
    fs::write(repo_path.join("README.md"), "# Test\n").expect("write README");
    let repo = crate::git_repository::open(&repo_path).expect("open repository");
    let mut index = repo.index().expect("open index");
    index
        .add_path(Path::new("README.md"))
        .expect("stage README");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit fixture");
    drop(tree);
    drop(repo);

    let manager = WorktreeManager::new(&repo_path);
    let agent_a = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-a".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create agent-a worktree");
    let agent_b = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-b".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create agent-b worktree");
    (repo_path, manager, agent_a, agent_b)
}

fn create_semantic_merge_fixture(root: &Path, files: &[(&str, &str)]) -> (PathBuf, WorktreeRecord) {
    let repo_path = root.join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repository");
    for (path, contents) in files {
        let path = repo_path.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create semantic fixture parent");
        }
        fs::write(path, contents).expect("write semantic fixture file");
    }
    let repo = crate::git_repository::open(&repo_path).expect("open repository");
    commit_all_for_semantic_test(&repo, "initial semantic fixture")
        .expect("commit semantic fixture");
    drop(repo);

    let manager = WorktreeManager::new(&repo_path);
    let agent = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-a".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create semantic agent worktree");
    (repo_path, agent)
}

fn commit_all_for_semantic_test(repo: &Repository, message: &str) -> Result<Oid> {
    let mut index = repo.index().context("open semantic fixture index")?;
    index
        .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
        .context("stage semantic fixture")?;
    index.write().context("write semantic fixture index")?;
    let tree_id = index.write_tree().context("write semantic fixture tree")?;
    let tree = repo
        .find_tree(tree_id)
        .context("find semantic fixture tree")?;
    let signature =
        Signature::now("mars test", "mars-test@example.invalid").context("signature")?;
    let parent = repo.head().ok().and_then(|head| head.peel_to_commit().ok());
    let parents = parent.iter().collect::<Vec<_>>();
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        message,
        &tree,
        &parents,
    )
    .context("commit semantic fixture")
}

fn semantic_preview_options(repo_path: &Path, claim: &str) -> MergePreviewOptions {
    MergePreviewOptions {
        collect: MergeCollectOptions {
            repo: repo_path.to_path_buf(),
            agent_id: "agent-a".to_string(),
            claimed_paths: vec![PathBuf::from(claim)],
            include_full_diff: false,
            diff_summary_char_limit: DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
            validations: Vec::new(),
        },
        forces: MergeForceOptions::default(),
        require_validation: false,
        review_intent: MergeApplyReviewIntent::default(),
    }
}

fn reviewed_watermark_with_policy(
    options: &MergePreviewOptions,
    validation_evidence: &ValidationEvidenceBundle,
    policy: &MegafileMergePolicy,
) -> MergePreviewFreshnessWatermark {
    let preview = preview_merge_apply_with_megafile_policy(
        options.clone(),
        validation_evidence.clone(),
        policy.clone(),
    )
    .expect("capture exact reviewed preview");
    MergePreviewFreshnessWatermark::capture_from_preview(&preview)
        .expect("capture reviewed preview watermark")
}

fn megafile_test_policy(block: bool, decomposition_target: Option<&str>) -> MegafileMergePolicy {
    MegafileMergePolicy {
        block,
        decomposition_target: decomposition_target.map(PathBuf::from),
        decomposition_run_id: None,
        thresholds: MegafileThresholds {
            calibration: MegafileThresholdCalibration::Configured,
            file_bytes: 1,
            collision_count: 1,
            ..MegafileThresholds::provisional_bootstrap()
        },
    }
}

fn seed_megafile(repo_path: &Path, policy: &MegafileMergePolicy) {
    MegafileStore::open_with_thresholds(repo_path, policy.thresholds.clone())
        .expect("open megafile store")
        .record_file_samples([FileSizeSample {
            path: PathBuf::from("README.md"),
            bytes: 7,
            lines: 1,
        }])
        .expect("seed megafile");
}

fn megafile_preview_options(
    repo_path: &Path,
    claims: Vec<PathBuf>,
    validations: Vec<ValidationReport>,
    require_validation: bool,
) -> MergePreviewOptions {
    MergePreviewOptions {
        collect: MergeCollectOptions {
            repo: repo_path.to_path_buf(),
            agent_id: "agent-a".to_string(),
            claimed_paths: claims,
            include_full_diff: true,
            diff_summary_char_limit: DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
            validations,
        },
        forces: MergeForceOptions::default(),
        require_validation,
        review_intent: MergeApplyReviewIntent {
            require_validation_after_candidate: require_validation,
            ..MergeApplyReviewIntent::default()
        },
    }
}

fn newest_numeric_state_json(root: &Path) -> Option<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut candidates = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).expect("read authenticated state directory") {
            let entry = entry.expect("state directory entry");
            let file_type = entry.file_type().expect("state entry type");
            let path = entry.path();
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file()
                && path.extension().and_then(OsStr::to_str) == Some("json")
                && path
                    .file_stem()
                    .and_then(OsStr::to_str)
                    .is_some_and(|stem| {
                        !stem.is_empty() && stem.bytes().all(|byte| byte.is_ascii_digit())
                    })
            {
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    candidates.pop()
}

#[test]
fn megafile_policy_is_warn_only_by_default_and_reuses_typed_blocker_detail() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate");
    let policy = megafile_test_policy(false, None);
    seed_megafile(&repo_path, &policy);
    let validation = ValidationReport {
        name: "megafile-unit".to_string(),
        status: ValidationStatus::Passed,
        message: None,
        paths: vec![PathBuf::from("README.md")],
    };

    let warning = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &repo_path,
            vec![PathBuf::from("README.md")],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::legacy(vec![validation.clone()]),
        policy.clone(),
    )
    .expect("warn-only preview");
    assert_eq!(warning.safety.readiness.status, ApplyReadinessStatus::Safe);
    assert!(!warning.safety.megafile_blocking);
    assert_eq!(warning.safety.megafile_warnings.len(), 1);
    assert_eq!(
        warning.safety.megafile_warnings[0].path,
        PathBuf::from("README.md")
    );

    let blocked = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &repo_path,
            vec![PathBuf::from("README.md")],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::legacy(vec![validation]),
        MegafileMergePolicy {
            block: true,
            ..policy
        },
    )
    .expect("blocking preview");
    assert_eq!(
        blocked.safety.readiness.status,
        ApplyReadinessStatus::Blocked
    );
    let detail = blocked
        .safety
        .readiness
        .details
        .iter()
        .find(|detail| detail.kind == ApplyBlocker::ExcludedReference)
        .expect("megafile blocker detail");
    assert_eq!(detail.paths, vec![PathBuf::from("README.md")]);
    assert!(detail
        .message
        .as_deref()
        .is_some_and(|message| message.contains("threshold-crossing megafiles")));
    assert_eq!(detail.validation_reports[0].name, "megafile-unit");
    assert!(detail.validation_commands.is_empty());
    assert!(detail
        .next_safe_operation
        .as_deref()
        .is_some_and(|operation| operation.contains("megafile_decomposition assignment")));
}

#[test]
fn decomposition_bypass_requires_finalized_evidence_and_diff_backed_structure() {
    skip_without_containment!();
    let bare_temp = tempfile::tempdir().expect("bare tempdir");
    let (bare_repo, bare_agent) =
        create_semantic_merge_fixture(bare_temp.path(), &[("README.md", "# Test\n")]);
    fs::write(bare_agent.path.join("README.md"), "x\n").expect("shrink bare target");
    fs::create_dir_all(bare_agent.path.join("src")).expect("create bare replacement parent");
    fs::write(bare_agent.path.join("src/readme_part.md"), "part\n")
        .expect("write bare replacement");
    let bare_policy = megafile_test_policy(true, Some("README.md"));
    seed_megafile(&bare_repo, &bare_policy);
    let bare_error = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &bare_repo,
            vec![
                PathBuf::from("README.md"),
                PathBuf::from("src/readme_part.md"),
            ],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::default(),
        bare_policy,
    )
    .expect_err("bare decomposition target must not self-authorize");
    assert!(format!("{bare_error:#}").contains("requires a finalized supervise run id"));

    let grown_temp = tempfile::tempdir().expect("grown tempdir");
    let (grown_repo, grown_agent) =
        create_semantic_merge_fixture(grown_temp.path(), &[("README.md", "# Test\n")]);
    fs::write(
        grown_agent.path.join("README.md"),
        "# Candidate target grew\n",
    )
    .expect("grow target");
    fs::write(grown_agent.path.join("unrelated.txt"), "unrelated\n")
        .expect("write unrelated claimed file");
    let grown_run = RunId::new("grown-target-evidence").expect("grown run id");
    crate::supervise::write_test_finalized_megafile_decomposition_evidence(
        &grown_repo,
        grown_run.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("unrelated.txt")],
    )
    .expect("write grown evidence");
    let mut grown_policy = megafile_test_policy(true, Some("README.md"));
    grown_policy.decomposition_run_id = Some(grown_run);
    seed_megafile(&grown_repo, &grown_policy);
    let grown_error = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &grown_repo,
            vec![PathBuf::from("README.md"), PathBuf::from("unrelated.txt")],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::default(),
        grown_policy,
    )
    .expect_err("grown target plus unrelated file must not qualify");
    assert!(format!("{grown_error:#}").contains("did not shrink"));

    let existing_temp = tempfile::tempdir().expect("existing replacement tempdir");
    let (existing_repo, existing_agent) = create_semantic_merge_fixture(
        existing_temp.path(),
        &[
            ("README.md", "# Test target contents\n"),
            ("existing.md", "old\n"),
        ],
    );
    fs::write(existing_agent.path.join("README.md"), "x\n").expect("shrink target");
    fs::write(existing_agent.path.join("existing.md"), "modified\n")
        .expect("modify existing pseudo replacement");
    let existing_run = RunId::new("existing-replacement-evidence").expect("existing run id");
    crate::supervise::write_test_finalized_megafile_decomposition_evidence(
        &existing_repo,
        existing_run.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("existing.md")],
    )
    .expect("write existing replacement evidence");
    let mut existing_policy = megafile_test_policy(true, Some("README.md"));
    existing_policy.decomposition_run_id = Some(existing_run);
    seed_megafile(&existing_repo, &existing_policy);
    let existing_error = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &existing_repo,
            vec![PathBuf::from("README.md"), PathBuf::from("existing.md")],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::default(),
        existing_policy,
    )
    .expect_err("modified existing file must not qualify as a replacement");
    assert!(format!("{existing_error:#}").contains("is not newly added"));

    let empty_temp = tempfile::tempdir().expect("empty replacement tempdir");
    let (empty_repo, empty_agent) = create_semantic_merge_fixture(
        empty_temp.path(),
        &[("README.md", "# Test target contents\n")],
    );
    fs::write(empty_agent.path.join("README.md"), "x\n").expect("shrink empty-case target");
    fs::write(empty_agent.path.join("empty.md"), "").expect("write empty replacement");
    let empty_run = RunId::new("empty-replacement-evidence").expect("empty run id");
    crate::supervise::write_test_finalized_megafile_decomposition_evidence(
        &empty_repo,
        empty_run.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("empty.md")],
    )
    .expect("write empty replacement evidence");
    let mut empty_policy = megafile_test_policy(true, Some("README.md"));
    empty_policy.decomposition_run_id = Some(empty_run);
    seed_megafile(&empty_repo, &empty_policy);
    let empty_error = preview_merge_apply_with_megafile_policy(
        megafile_preview_options(
            &empty_repo,
            vec![PathBuf::from("README.md"), PathBuf::from("empty.md")],
            Vec::new(),
            false,
        ),
        ValidationEvidenceBundle::default(),
        empty_policy,
    )
    .expect_err("empty replacement must not qualify");
    assert!(format!("{empty_error:#}").contains("is empty"));
}

#[test]
fn decomposition_completion_is_persisted_only_after_successful_merge() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "x\n").expect("shrink target");
    fs::create_dir_all(agent.path.join("src")).expect("create replacement parent");
    fs::write(agent.path.join("src/readme_part.md"), "extracted\n").expect("write replacement");
    let run_id = RunId::new("accepted-decomposition").expect("run id");
    crate::supervise::write_test_finalized_megafile_decomposition_evidence(
        &repo_path,
        run_id.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("src/readme_part.md")],
    )
    .expect("write finalized decomposition evidence");
    let mut policy = megafile_test_policy(true, Some("README.md"));
    policy.decomposition_run_id = Some(run_id);
    seed_megafile(&repo_path, &policy);
    let claims = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];

    let blocked_options = megafile_preview_options(&repo_path, claims.clone(), Vec::new(), true);
    let blocked_evidence = ValidationEvidenceBundle::default();
    let blocked_review =
        reviewed_watermark_with_policy(&blocked_options, &blocked_evidence, &policy);
    let blocked = merge_apply_report_with_megafile_policy_internal(
        MergeApplyOptions {
            preview: blocked_options,
            candidate_validation_commands: Vec::new(),
            reviewed_watermark: blocked_review,
        },
        blocked_evidence,
        policy.clone(),
    )
    .expect("validation-blocked decomposition");
    assert_eq!(blocked.status, MergeApplyReportStatus::Blocked);
    assert!(blocked.accepted_decomposition.is_none());
    assert!(
        !MegafileStore::open_with_thresholds(&repo_path, policy.thresholds.clone())
            .expect("reopen store")
            .report()
            .expect("report before merge")
            .records
            .iter()
            .any(|record| matches!(
                record.kind,
                MegafileRecordKind::AcceptedDecomposition { .. }
            ))
    );

    let applied_options = megafile_preview_options(&repo_path, claims, Vec::new(), false);
    let applied_evidence = ValidationEvidenceBundle::default();
    let applied_review =
        reviewed_watermark_with_policy(&applied_options, &applied_evidence, &policy);
    let applied = merge_apply_report_with_megafile_policy_internal(
        MergeApplyOptions {
            preview: applied_options,
            candidate_validation_commands: Vec::new(),
            reviewed_watermark: applied_review,
        },
        applied_evidence,
        policy.clone(),
    )
    .expect("apply typed decomposition");
    assert_eq!(applied.status, MergeApplyReportStatus::Applied);
    assert_eq!(
        applied
            .accepted_decomposition
            .as_ref()
            .map(|assessment| assessment.accepted_decompositions),
        Some(1)
    );
    let records = MegafileStore::open_with_thresholds(&repo_path, policy.thresholds)
        .expect("reopen store after merge")
        .report()
        .expect("report after merge")
        .records;
    let accepted = records
        .iter()
        .filter_map(|record| match &record.kind {
            MegafileRecordKind::AcceptedDecomposition { replacement_paths } => {
                Some(replacement_paths)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(accepted, vec![&vec![PathBuf::from("src/readme_part.md")]]);
}

#[test]
fn review_freshness_rejects_content_substitution_before_decomposition_telemetry() {
    skip_without_containment!();
    for changed_file in ["target", "replacement"] {
        let temp = tempfile::tempdir().expect("tempdir");
        let (repo_path, agent) =
            create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
        fs::write(agent.path.join("README.md"), "x\n").expect("shrink target");
        fs::create_dir_all(agent.path.join("src")).expect("create replacement parent");
        fs::write(agent.path.join("src/readme_part.md"), "reviewed\n")
            .expect("write reviewed replacement");
        let run_id = RunId::new(format!("content-substitution-{changed_file}")).expect("run id");
        crate::supervise::write_test_finalized_megafile_decomposition_evidence(
            &repo_path,
            run_id.clone(),
            "agent-a",
            "worker-a",
            PathBuf::from("README.md"),
            vec![PathBuf::from("src/readme_part.md")],
        )
        .expect("write content-bound finalized evidence");

        let mut policy = megafile_test_policy(true, Some("README.md"));
        policy.decomposition_run_id = Some(run_id);
        seed_megafile(&repo_path, &policy);
        let claims = vec![
            PathBuf::from("README.md"),
            PathBuf::from("src/readme_part.md"),
        ];
        let preview_options = megafile_preview_options(&repo_path, claims, Vec::new(), false);
        let validation_evidence = ValidationEvidenceBundle::default();
        let reviewed =
            reviewed_watermark_with_policy(&preview_options, &validation_evidence, &policy);

        match changed_file {
            "target" => {
                fs::write(agent.path.join("README.md"), "y\n").expect("substitute target bytes");
            }
            "replacement" => {
                fs::write(agent.path.join("src/readme_part.md"), "substituted\n")
                    .expect("substitute replacement bytes");
            }
            _ => unreachable!(),
        }

        let error = merge_apply_report_with_megafile_policy_internal(
            MergeApplyOptions {
                preview: preview_options,
                candidate_validation_commands: Vec::new(),
                reviewed_watermark: reviewed,
            },
            validation_evidence,
            policy.clone(),
        )
        .expect_err("post-review same-path content substitution must be rejected");
        assert!(
            format!("{error:#}").contains("candidate snapshot")
                || format!("{error:#}").contains("candidate diff")
                || format!("{error:#}").contains(
                    "current decomposition candidate content binding does not match the exact supervisor-inspected candidate"
                ),
            "unexpected {changed_file} substitution error: {error:#}"
        );
        assert!(
            !MegafileStore::open_with_thresholds(&repo_path, policy.thresholds)
                .expect("reopen store after rejected substitution")
                .report()
                .expect("report after rejected substitution")
                .records
                .iter()
                .any(|record| matches!(
                    record.kind,
                    MegafileRecordKind::AcceptedDecomposition { .. }
                )),
            "{changed_file} substitution recorded decomposition completion"
        );
    }
}

#[test]
fn collision_decision_is_persisted_without_weakening_merge_blockers() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate");
    fs::write(repo_path.join("README.md"), "# Primary\n").expect("edit primary");
    let policy = megafile_test_policy(false, None);

    let preview_options = megafile_preview_options(
        &repo_path,
        vec![PathBuf::from("README.md")],
        Vec::new(),
        false,
    );
    let validation_evidence = ValidationEvidenceBundle::default();
    let reviewed = reviewed_watermark_with_policy(&preview_options, &validation_evidence, &policy);
    let report = merge_apply_report_with_megafile_policy_internal(
        MergeApplyOptions {
            preview: preview_options,
            candidate_validation_commands: Vec::new(),
            reviewed_watermark: reviewed,
        },
        validation_evidence,
        policy.clone(),
    )
    .expect("blocked collision report");
    assert_eq!(report.status, MergeApplyReportStatus::Blocked);
    assert_eq!(
        report.recorded_collision_paths,
        vec![PathBuf::from("README.md")]
    );
    assert!(report
        .preview
        .safety
        .readiness
        .blockers
        .contains(&ApplyBlocker::DirtyPrimary));
    let assessment = MegafileStore::open_with_thresholds(&repo_path, policy.thresholds)
        .expect("open collision store")
        .assess_path("README.md")
        .expect("assess collision path")
        .expect("collision assessment");
    assert_eq!(assessment.collisions_in_window, 1);
}

#[test]
fn public_programmatic_apply_wrappers_fail_closed_without_repository_access() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate");
    let preview_options = megafile_preview_options(
        &repo_path,
        vec![PathBuf::from("README.md")],
        Vec::new(),
        false,
    );
    let preview = preview_merge_apply(preview_options.clone()).expect("review preview");
    let reviewed =
        MergePreviewFreshnessWatermark::capture_from_preview(&preview).expect("review watermark");
    let lock_path = repo_path
        .join(".git/maco/state")
        .join(REPOSITORY_MUTATION_LOCK_FILE);
    fs::create_dir_all(lock_path.parent().expect("lock parent")).expect("create lock parent");
    fs::write(&lock_path, b"existing lock bytes\n").expect("seed lock bytes");
    let repo = crate::git_repository::open(&repo_path).expect("open primary repository");
    let observe_primary = || {
        let head = repo.head().ok().and_then(|head| head.target());
        let index = fs::read(repo.path().join("index")).expect("read primary index");
        let status = repo
            .statuses(None)
            .expect("read primary status")
            .iter()
            .map(|entry| (entry.path_bytes().to_vec(), entry.status().bits()))
            .collect::<Vec<_>>();
        (head, index, status)
    };
    let before = observe_primary();
    let lock_before = fs::read(&lock_path).expect("read initial lock bytes");
    let apply_options = || MergeApplyOptions {
        preview: preview_options.clone(),
        candidate_validation_commands: Vec::new(),
        reviewed_watermark: reviewed.clone(),
    };
    let validation_evidence = ValidationEvidenceBundle::default();
    let results = [
        apply_merge_result(apply_options()),
        apply_merge_result_with_evidence(apply_options(), validation_evidence.clone()),
        merge_apply_report(apply_options()),
        merge_apply_report_with_evidence(apply_options(), validation_evidence.clone()),
        merge_apply_report_with_megafile_policy(
            apply_options(),
            validation_evidence,
            MegafileMergePolicy::default(),
        ),
    ];

    for result in results {
        let error = result.expect_err("direct programmatic apply must be disabled");
        assert_eq!(error.to_string(), DIRECT_PROGRAMMATIC_APPLY_DISABLED);
    }
    assert_eq!(observe_primary(), before);
    assert_eq!(
        fs::read(&lock_path).expect("read final lock bytes"),
        lock_before
    );
}

#[test]
fn valid_mismatched_watermark_refuses_before_touching_existing_lock_bytes() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate");
    let preview_options = megafile_preview_options(
        &repo_path,
        vec![PathBuf::from("README.md")],
        Vec::new(),
        false,
    );
    let preview = preview_merge_apply(preview_options.clone()).expect("review preview");
    let mut reviewed =
        MergePreviewFreshnessWatermark::capture_from_preview(&preview).expect("review watermark");
    reviewed.base_preview.sha256 = "ab".repeat(32);
    let lock_path = repo_path
        .join(".git/maco/state")
        .join(REPOSITORY_MUTATION_LOCK_FILE);
    fs::create_dir_all(lock_path.parent().expect("lock parent")).expect("create lock parent");
    fs::write(&lock_path, b"existing lock bytes\n").expect("seed lock bytes");
    let lock_before = fs::read(&lock_path).expect("read initial lock bytes");

    let error = merge_apply_report_with_megafile_policy_and_local_git_options(
        MergeApplyOptions {
            preview: preview_options,
            candidate_validation_commands: Vec::new(),
            reviewed_watermark: reviewed,
        },
        ValidationEvidenceBundle::default(),
        MegafileMergePolicy::default(),
        MergeLocalGitOptions::default(),
    )
    .expect_err("valid mismatched watermark must refuse before lock acquisition");
    let freshness = error
        .downcast_ref::<MergePreviewFreshnessError>()
        .expect("typed review freshness error");
    assert_eq!(
        freshness.binding_status(),
        MergeReviewBindingStatus::Substituted
    );
    assert_eq!(
        fs::read(&lock_path).expect("read final lock bytes"),
        lock_before
    );
}

#[test]
fn authenticated_megafile_failure_refuses_merge_before_primary_mutation() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) =
        create_semantic_merge_fixture(temp.path(), &[("README.md", "# Test\n")]);
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate");
    let policy = megafile_test_policy(false, None);
    seed_megafile(&repo_path, &policy);
    let preview_options = megafile_preview_options(
        &repo_path,
        vec![PathBuf::from("README.md")],
        Vec::new(),
        false,
    );
    let validation_evidence = ValidationEvidenceBundle::default();
    let reviewed = reviewed_watermark_with_policy(&preview_options, &validation_evidence, &policy);
    let snapshot = newest_numeric_state_json(
        &repo_path.join(".git/maco/state/authenticated-megafile-history-v1"),
    )
    .expect("authenticated megafile snapshot");
    fs::write(snapshot, b"{\"tampered\":true}\n").expect("tamper authenticated snapshot");

    let error = merge_apply_report_with_megafile_policy_internal(
        MergeApplyOptions {
            preview: preview_options,
            candidate_validation_commands: Vec::new(),
            reviewed_watermark: reviewed,
        },
        validation_evidence,
        policy,
    )
    .expect_err("tampered telemetry must refuse merge");
    assert!(format!("{error:#}").contains("authenticated megafile telemetry"));
    assert_eq!(
        fs::read_to_string(repo_path.join("README.md")).expect("read primary"),
        "# Test\n"
    );
}

#[test]
fn semantic_conflicts_report_same_function_and_dependent_files() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) = create_semantic_merge_fixture(
        temp.path(),
        &[
            ("src/lib.rs", "pub mod consumer;\npub mod shared;\n"),
            ("src/shared.rs", "pub fn compute() -> i32 {\n    1\n}\n"),
            (
                "src/consumer.rs",
                "use crate::shared::compute;\n\npub fn consume() -> i32 { compute() }\n",
            ),
        ],
    );
    fs::write(
        agent.path.join("src/shared.rs"),
        "pub fn compute() -> i32 {\n    2\n}\n",
    )
    .expect("edit candidate function");
    fs::write(
        repo_path.join("src/shared.rs"),
        "pub fn compute() -> i32 {\n    3\n}\n",
    )
    .expect("edit primary function");
    let primary = crate::git_repository::open(&repo_path).expect("open primary");
    commit_all_for_semantic_test(&primary, "change primary function")
        .expect("commit primary function");

    let preview = preview_merge_apply(semantic_preview_options(&repo_path, "src/shared.rs"))
        .expect("preview semantic conflict");
    let semantic = &preview.safety.semantic_conflicts;
    assert!(semantic.advisory);
    assert_eq!(
        semantic.status,
        SemanticConflictClassificationStatus::Classified
    );
    assert!(!semantic.degraded);
    assert_eq!(semantic.risk, SemanticConflictRisk::Medium);
    assert_eq!(
        semantic.conflict_paths,
        vec![PathBuf::from("src/shared.rs")]
    );
    let overlap = semantic.overlaps.first().expect("semantic overlap");
    assert_eq!(overlap.kind, SemanticConflictOverlapKind::SymbolLevel);
    assert!(overlap
        .common_symbols
        .iter()
        .any(|symbol| symbol.name == "compute"));
    assert!(overlap
        .impacted_files
        .contains(&PathBuf::from("src/consumer.rs")));
    assert_eq!(
        preview.safety.readiness.status,
        ApplyReadinessStatus::Blocked
    );
    assert!(preview
        .safety
        .readiness
        .blockers
        .contains(&ApplyBlocker::ApplyCheckFailed));
    let preview_json = serde_json::to_value(&preview).expect("serialize semantic preview");
    assert_eq!(
        preview_json["safety"]["semantic_conflicts"]["overlaps"][0]["kind"],
        "symbol_level"
    );

    let apply_options = semantic_preview_options(&repo_path, "src/shared.rs");
    let reviewed_preview = preview_merge_apply(apply_options.clone())
        .expect("capture exact reviewed semantic preview");
    let reviewed_watermark =
        MergePreviewFreshnessWatermark::capture_from_preview(&reviewed_preview)
            .expect("capture semantic reviewed watermark");
    let report = merge_apply_report_internal(MergeApplyOptions {
        preview: apply_options,
        candidate_validation_commands: Vec::new(),
        reviewed_watermark,
    })
    .expect("build blocked apply report");
    assert_eq!(report.status, MergeApplyReportStatus::Blocked);
    assert_eq!(
        report.preview.safety.semantic_conflicts.overlaps[0].kind,
        SemanticConflictOverlapKind::SymbolLevel
    );
    let report_json = serde_json::to_value(&report).expect("serialize semantic apply report");
    assert!(
        report_json.get("lifecycle").is_none(),
        "manual merge JSON must remain unchanged when lifecycle automation is disabled"
    );
    assert_eq!(
        report_json["preview"]["safety"]["semantic_conflicts"]["advisory"],
        true
    );
}

#[test]
fn semantic_conflicts_classify_import_only_as_low_risk() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) = create_semantic_merge_fixture(
        temp.path(),
        &[
            (
                "src/lib.rs",
                "use crate::alpha::item;\n\npub mod alpha;\npub mod beta;\n\npub fn call() {}\n",
            ),
            ("src/alpha.rs", "pub fn item() {}\npub fn renamed() {}\n"),
            ("src/beta.rs", "pub fn item() {}\n"),
        ],
    );
    fs::write(
        agent.path.join("src/lib.rs"),
        "use crate::beta::item;\n\npub mod alpha;\npub mod beta;\n\npub fn call() {}\n",
    )
    .expect("edit candidate import");
    fs::write(
        repo_path.join("src/lib.rs"),
        "use crate::alpha::renamed;\n\npub mod alpha;\npub mod beta;\n\npub fn call() {}\n",
    )
    .expect("edit primary import");
    let primary = crate::git_repository::open(&repo_path).expect("open primary");
    commit_all_for_semantic_test(&primary, "change primary import").expect("commit primary import");

    let preview = preview_merge_apply(semantic_preview_options(&repo_path, "src/lib.rs"))
        .expect("preview import conflict");
    let semantic = &preview.safety.semantic_conflicts;
    assert_eq!(
        semantic.status,
        SemanticConflictClassificationStatus::Classified
    );
    assert!(!semantic.degraded);
    assert_eq!(semantic.risk, SemanticConflictRisk::Low);
    let overlap = semantic.overlaps.first().expect("import overlap");
    assert_eq!(overlap.kind, SemanticConflictOverlapKind::ImportOnly);
    assert_eq!(overlap.risk, SemanticConflictRisk::Low);
    assert!(overlap.primary.import_only);
    assert!(overlap.candidate.import_only);
    assert!(!overlap.primary.touched_imports.is_empty());
    assert!(!overlap.candidate.touched_imports.is_empty());
}

#[test]
fn semantic_conflicts_report_signature_and_impl_overlap() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) = create_semantic_merge_fixture(
            temp.path(),
            &[(
                "src/lib.rs",
                "pub struct Worker;\n\nimpl Worker {\n    pub fn run(&self, value: i32) -> i32 { value }\n}\n",
            )],
        );
    fs::write(
            agent.path.join("src/lib.rs"),
            "pub struct Worker;\n\nimpl Worker {\n    pub fn run(&self, value: i64) -> i32 { value as i32 }\n}\n",
        )
        .expect("edit candidate signature");
    fs::write(
            repo_path.join("src/lib.rs"),
            "pub struct Worker;\n\nimpl Worker {\n    pub fn run(&self, value: i32) -> i64 { value as i64 }\n}\n",
        )
        .expect("edit primary signature");
    let primary = crate::git_repository::open(&repo_path).expect("open primary");
    commit_all_for_semantic_test(&primary, "change primary signature")
        .expect("commit primary signature");

    let preview = preview_merge_apply(semantic_preview_options(&repo_path, "src/lib.rs"))
        .expect("preview signature conflict");
    let overlap = preview
        .safety
        .semantic_conflicts
        .overlaps
        .first()
        .expect("signature overlap");
    assert_eq!(overlap.kind, SemanticConflictOverlapKind::SignatureLevel);
    assert_eq!(overlap.risk, SemanticConflictRisk::High);
    assert!(overlap
        .common_symbols
        .iter()
        .any(|symbol| symbol.name == "run"));
    assert!(overlap
        .common_impls
        .iter()
        .any(|symbol| symbol.impl_target.as_deref() == Some("Worker")));
    assert!(overlap
        .common_modules
        .iter()
        .any(|module| module == "crate"));
}

#[test]
fn semantic_conflicts_mark_unresolved_paths_as_degraded() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, agent) = create_semantic_merge_fixture(
        temp.path(),
        &[
            ("README.md", "# Base\n"),
            ("src/lib.rs", "pub fn ok() {}\n"),
        ],
    );
    fs::write(agent.path.join("README.md"), "# Candidate\n").expect("edit candidate readme");
    fs::write(repo_path.join("README.md"), "# Primary\n").expect("edit primary readme");
    let primary = crate::git_repository::open(&repo_path).expect("open primary");
    commit_all_for_semantic_test(&primary, "change primary readme").expect("commit primary readme");

    let preview = preview_merge_apply(semantic_preview_options(&repo_path, "README.md"))
        .expect("preview unresolved conflict");
    let semantic = &preview.safety.semantic_conflicts;
    assert_eq!(
        semantic.status,
        SemanticConflictClassificationStatus::Degraded
    );
    assert!(semantic.degraded);
    assert_eq!(semantic.risk, SemanticConflictRisk::Unknown);
    assert_eq!(semantic.confidence, SemanticConflictConfidence::None);
    assert_eq!(
        semantic.overlaps[0].kind,
        SemanticConflictOverlapKind::Unresolved
    );
    assert!(!semantic.overlaps[0].notes.is_empty());
}

#[test]
fn candidate_collection_holds_read_lease_until_snapshot_finishes() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, manager, agent_a, agent_b) = create_managed_merge_fixture(temp.path());
    fs::write(agent_a.path.join("README.md"), "# Agent change\n").expect("edit agent worktree");
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let collector_repo = repo_path.clone();
    let collector = std::thread::spawn(move || {
        collect_agent_result_with_evidence_after_lease(
            MergeCollectOptions {
                repo: collector_repo,
                agent_id: "agent-a".to_string(),
                claimed_paths: vec![PathBuf::from("README.md")],
                include_full_diff: false,
                diff_summary_char_limit: DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                validations: Vec::new(),
            },
            ValidationEvidenceBundle::default(),
            || {
                ready_tx.send(()).expect("publish acquired read lease");
                release_rx.recv().expect("release collector");
            },
        )
    });

    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("collector acquired read lease");
    let writer_error = manager
        .acquire_write_execution_lease("agent-a")
        .expect_err("collector read lease must exclude a writer");
    assert!(writer_error.to_string().contains("exclusive write lease"));
    let removal_error = manager
        .remove("agent-a", true, false)
        .expect_err("collector read lease must exclude removal");
    assert!(removal_error
        .to_string()
        .contains("active cooperative execution lease"));

    let unrelated = manager
        .acquire_write_execution_lease("agent-b")
        .expect("unrelated worktree writer remains available");
    assert_eq!(unrelated.path(), agent_b.path);
    drop(unrelated);

    release_tx.send(()).expect("release collector");
    let candidate = collector
        .join()
        .expect("join collector")
        .expect("collect candidate");
    assert_eq!(candidate.changed_paths, vec![PathBuf::from("README.md")]);
    let released = manager
        .acquire_write_execution_lease("agent-a")
        .expect("collector releases read lease after snapshot");
    drop(released);
    let removed = manager
        .remove("agent-a", true, false)
        .expect("collector releases removal authority after snapshot");
    assert!(!removed.path.exists());
}

#[test]
fn exact_pr_base_candidate_excludes_original_pr_change_from_repair_claim() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let (repo_path, manager, _agent_a, _agent_b) = create_managed_merge_fixture(temp.path());
    let repository = crate::git_repository::open(&repo_path).expect("open primary");
    let primary_head = repository.head().unwrap().target().expect("primary A");
    let parent = repository
        .find_commit(primary_head)
        .expect("primary commit");
    let parent_tree = parent.tree().expect("primary tree");
    let mut builder = repository
        .treebuilder(Some(&parent_tree))
        .expect("PR tree builder");
    let pr_blob = repository
        .blob(b"original PR-only change\n")
        .expect("PR blob");
    builder
        .insert("PR_ONLY.md", pr_blob, 0o100644)
        .expect("insert PR path");
    let pr_tree = repository
        .find_tree(builder.write().expect("write PR tree"))
        .expect("find PR tree");
    let signature =
        Signature::now("mars test", "mars-test@example.invalid").expect("fixture signature");
    let source_head = repository
        .commit(
            None,
            &signature,
            &signature,
            "source PR",
            &pr_tree,
            &[&parent],
        )
        .expect("create B without moving primary A");
    assert_eq!(repository.head().unwrap().target(), Some(primary_head));
    let child = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "source-repair".to_string(),
            branch: None,
            base: Some(source_head.to_string()),
            worktree_root: None,
        })
        .expect("create child at B");
    fs::write(child.path.join("REPAIR.md"), "repair-only change\n")
        .expect("write repair candidate");
    let lease = manager
        .acquire_write_execution_lease("source-repair")
        .expect("lease source child");
    let snapshot = capture_exact_base_worktree_with_write_lease(
        &repo_path,
        "source-repair",
        &[PathBuf::from("REPAIR.md")],
        &lease,
        source_head,
    )
    .expect("capture only B to C");
    assert_eq!(snapshot.changed_paths, vec![PathBuf::from("REPAIR.md")]);
    assert_eq!(snapshot.primary_head, primary_head);
    assert_eq!(snapshot.agent_head, source_head);
    assert_eq!(snapshot.merge_base, Some(primary_head));
    let diff = String::from_utf8(snapshot.raw_diff).expect("UTF-8 fixture diff");
    assert!(diff.contains("REPAIR.md"));
    assert!(!diff.contains("PR_ONLY.md"));
    // Candidate capture writes new objects in a disposable private Git store.
    // Independently construct the exact expected B + repair tree in this fixture.
    let repair_blob = repository
        .blob(b"repair-only change\n")
        .expect("repair blob");
    let mut expected_builder = repository
        .treebuilder(Some(&pr_tree))
        .expect("expected repair tree builder");
    expected_builder
        .insert("REPAIR.md", repair_blob, 0o100644)
        .expect("insert repair path");
    let expected_tree = expected_builder
        .write()
        .expect("write expected repair tree");
    assert_eq!(snapshot.snapshot_tree, expected_tree);
    let tree = repository
        .find_tree(expected_tree)
        .expect("expected repair tree");
    assert!(tree.get_name("PR_ONLY.md").is_some());
    assert!(tree.get_name("REPAIR.md").is_some());
    assert_eq!(repository.head().unwrap().target(), Some(primary_head));
}

#[test]
fn required_process_output_rejects_unverified_side_effect_evidence() {
    let output = ProcessOutput {
        status: None,
        duration: Duration::ZERO,
        timed_out: false,
        process_tree: ContainmentEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::DirectChild,
        ),
        side_effects: crate::process_runner::SideEffectConfinementEvidence::Unverified(
            crate::process_runner::SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        ),
        stdout: crate::process_runner::CapturedBytes::default(),
        stderr: crate::process_runner::CapturedBytes::default(),
        process_error: None,
        stdin_error: None,
    };

    let error = require_verified_process_output(
        "test command",
        &output,
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
    )
    .unwrap_err();

    assert!(error.to_string().contains("without exact verified"));
}

#[test]
fn required_network_output_rejects_even_verified_wrong_profile() {
    let output = ProcessOutput {
        status: None,
        duration: Duration::ZERO,
        timed_out: false,
        process_tree: ContainmentEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::DirectChild,
        ),
        side_effects: crate::process_runner::SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        ),
        stdout: crate::process_runner::CapturedBytes::default(),
        stderr: crate::process_runner::CapturedBytes::default(),
        process_error: None,
        stdin_error: None,
    };
    assert!(require_verified_process_output(
        "network test command",
        &output,
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
    )
    .is_err());
}

#[test]
fn local_git_timeout_override_reaches_candidate_snapshot_diff_deadline() {
    let local_git = MergeLocalGitOptions::from_seconds(900).expect("parse raised budget");
    let base = Oid::from_str("1111111111111111111111111111111111111111").expect("base oid");
    let snapshot = Oid::from_str("2222222222222222222222222222222222222222").expect("snapshot oid");

    let diff = collect_snapshot_diff_with_runner(
        base,
        snapshot,
        local_git,
        |operation, stdin, label, effective_timeout, deadline_knobs| {
            assert_eq!(effective_timeout, Duration::from_secs(900));
            assert_eq!(
                deadline_knobs,
                Some((
                    LOCAL_GIT_PROCESS_TIMEOUT_FLAG,
                    LOCAL_GIT_PROCESS_TIMEOUT_ENV,
                ))
            );
            assert_eq!(label, "collect candidate snapshot diff");
            assert_eq!(operation.first(), Some(&"diff"));
            assert!(matches!(stdin, StdinMode::Null));
            Ok(RequiredCommandOutput {
                success: true,
                stdout: b"raised-budget-diff".to_vec(),
                stderr: Vec::new(),
            })
        },
    )
    .expect("collect snapshot diff");

    assert_eq!(diff, b"raised-budget-diff");
}

#[test]
fn local_git_timeout_reaches_apply_validation_recapture_boundary() {
    let local_git = MergeLocalGitOptions::from_seconds(900).expect("parse raised budget");
    let mut captures = 0;

    let captured = capture_matching_candidate_validation_snapshot(local_git, |effective| {
        captures += 1;
        assert_eq!(effective, local_git);
        Ok(Some(b"stable-validation-snapshot".to_vec()))
    })
    .expect("capture matching validation snapshots");

    assert_eq!(captures, 2);
    assert_eq!(captured, b"stable-validation-snapshot");
}

#[test]
fn local_git_timeout_reaches_megafile_recapture_boundary() {
    let local_git = MergeLocalGitOptions::from_seconds(900).expect("parse raised budget");
    let mut captures = 0;

    let captured = capture_matching_decomposition_snapshot(local_git, |effective| {
        captures += 1;
        assert_eq!(effective, local_git);
        Ok(Some(b"stable-decomposition-snapshot".to_vec()))
    })
    .expect("capture matching decomposition snapshots");

    assert_eq!(captures, 2);
    assert_eq!(captured, b"stable-decomposition-snapshot");
}

#[test]
fn default_only_candidate_snapshot_diff_omits_knob_hint() {
    let base = Oid::from_str("1111111111111111111111111111111111111111").expect("base oid");
    let snapshot = Oid::from_str("2222222222222222222222222222222222222222").expect("snapshot oid");

    let diff = collect_snapshot_diff_with_runner(
        base,
        snapshot,
        MergeLocalGitOptions::default(),
        |_, _, _, effective_timeout, deadline_knobs| {
            assert_eq!(effective_timeout, Duration::from_secs(120));
            assert_eq!(deadline_knobs, None);
            Ok(RequiredCommandOutput {
                success: true,
                stdout: b"default-budget-diff".to_vec(),
                stderr: Vec::new(),
            })
        },
    )
    .expect("collect default snapshot diff");

    assert_eq!(diff, b"default-budget-diff");
}

#[test]
fn local_git_timeout_default_and_invalid_overrides_are_typed() {
    assert_eq!(
        parse_local_git_process_timeout(None).expect("default timeout"),
        Duration::from_secs(120)
    );
    assert_eq!(
        MergeLocalGitOptions::default().candidate_snapshot_diff_timeout,
        Duration::from_secs(120)
    );
    assert_eq!(
        MergeLocalGitOptions::default().candidate_snapshot_diff_deadline_knobs,
        None
    );
    assert_eq!(
        parse_local_git_process_timeout(Some("86400")).expect("maximum timeout"),
        Duration::from_secs(86_400)
    );
    assert!(matches!(
        parse_local_git_process_timeout(Some("0")),
        Err(LocalGitProcessTimeoutError::OutOfRange { seconds: 0, .. })
    ));
    assert!(matches!(
        parse_local_git_process_timeout(Some("86401")),
        Err(LocalGitProcessTimeoutError::OutOfRange {
            seconds: 86401,
            max_seconds: 86400,
        })
    ));
}

#[test]
fn local_git_deadline_diagnostic_names_effective_budget_and_knob() {
    let output = ProcessOutput {
        status: None,
        duration: Duration::from_secs(900),
        timed_out: true,
        process_tree: ContainmentEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::DirectChild,
        ),
        side_effects: SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        ),
        stdout: crate::process_runner::CapturedBytes::default(),
        stderr: crate::process_runner::CapturedBytes::default(),
        process_error: None,
        stdin_error: None,
    };

    let error = require_verified_process_output_with_deadline_hint(
        "collect candidate snapshot diff",
        &output,
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        Some((
            Duration::from_secs(900),
            LOCAL_GIT_PROCESS_TIMEOUT_FLAG,
            LOCAL_GIT_PROCESS_TIMEOUT_ENV,
        )),
    )
    .expect_err("deadline must fail");
    let message = error.to_string();
    assert!(message.contains("effective 900-second"));
    assert!(message.contains(LOCAL_GIT_PROCESS_TIMEOUT_FLAG));
    assert!(message.contains(LOCAL_GIT_PROCESS_TIMEOUT_ENV));

    let generic_error = require_verified_process_output_with_deadline_hint(
        "other local Git operation",
        &output,
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        None,
    )
    .expect_err("generic deadline must fail");
    let generic_message = generic_error.to_string();
    assert_eq!(
        generic_message,
        "other local Git operation exceeded its total operation deadline"
    );
    assert!(!generic_message.contains(LOCAL_GIT_PROCESS_TIMEOUT_FLAG));
    assert!(!generic_message.contains(LOCAL_GIT_PROCESS_TIMEOUT_ENV));
}

#[test]
fn trusted_network_environment_and_stdin_fail_closed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let global_config = temp.path().join("global-config");
    write_private_file(&global_config, b"").expect("global config");
    let mut environment = minimal_network_environment().expect("minimal environment");
    environment.insert(
        "GIT_CONFIG_GLOBAL".to_string(),
        global_config.to_string_lossy().into_owned(),
    );
    validate_fixed_network_environment(&environment, temp.path())
        .expect("exact network environment");
    environment.insert(
        "HTTPS_PROXY".to_string(),
        "https://proxy.invalid".to_string(),
    );
    assert!(validate_fixed_network_environment(&environment, temp.path()).is_err());
    environment.remove("HTTPS_PROXY");

    let git = resolve_trusted_executable("git").expect("trusted git");
    assert!(validate_fixed_network_command(
        "network stdin test",
        &git,
        &[OsString::from("ls-remote")],
        temp.path(),
        &environment,
        &StdinMode::Inherit,
        Duration::from_secs(1),
        1024,
        0,
    )
    .is_err());
}

#[cfg(unix)]
fn private_runtime_test_root(temp: &tempfile::TempDir) -> PathBuf {
    let root = temp.path().join("runtime");
    create_private_directory(&root).expect("create private runtime test root");
    root
}

#[cfg(target_os = "linux")]
fn rewrite_private_runtime_owner(path: &Path, owner: &PrivateRuntimeOwner) {
    let mut bytes = serde_json::to_vec(owner).expect("serialize private runtime owner");
    bytes.push(b'\n');
    let owner_path = owner.kind.owner_path(path, PrivateRuntimeLayout::Active);
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&owner_path)
        .expect("open private runtime owner for rewrite");
    file.write_all(&bytes)
        .expect("rewrite private runtime owner");
    file.sync_all().expect("persist rewritten runtime owner");
}

#[cfg(unix)]
fn private_runtime_owner_for_test(kind: PrivateRuntimeKind, nonce: &str) -> PrivateRuntimeOwner {
    PrivateRuntimeOwner {
        version: PRIVATE_RUNTIME_OWNER_VERSION,
        pid: std::process::id(),
        process_start: private_runtime_current_process_start_identity()
            .expect("current process identity"),
        boot_id: private_runtime_boot_id().expect("current boot identity"),
        created_unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("current time")
            .as_secs(),
        kind,
        nonce: nonce.to_string(),
    }
}

#[cfg(unix)]
fn create_incomplete_private_runtime(
    root: &Path,
    kind: PrivateRuntimeKind,
    nonce: &str,
    create_validation_git: bool,
    write_owner_temp: bool,
    publish_owner: bool,
) -> PathBuf {
    let owner = private_runtime_owner_for_test(kind, nonce);
    let layout = PrivateRuntimeLayout::Active;
    let path = root.join(format!(
        "{}{}-{}",
        kind.prefix(layout),
        owner.pid,
        owner.nonce
    ));
    reserve_owner_only_directory(&path).expect("reserve incomplete private runtime");
    let owner_path = kind.owner_path(&path, layout);
    let parent = owner_path.parent().expect("owner parent");
    if create_validation_git && kind == PrivateRuntimeKind::CandidateValidation {
        create_private_directory(parent).expect("create incomplete validation gitdir");
    }
    if write_owner_temp || publish_owner {
        if kind == PrivateRuntimeKind::CandidateValidation && !parent.exists() {
            create_private_directory(parent).expect("create owner parent");
        }
        let mut bytes = serde_json::to_vec(&owner).expect("serialize owner");
        bytes.push(b'\n');
        let temporary = parent.join(format!(".{PRIVATE_RUNTIME_OWNER_FILE}.{nonce}.tmp"));
        write_private_file(&temporary, &bytes).expect("write owner temp");
        if publish_owner {
            fs::rename(&temporary, &owner_path).expect("publish owner");
        }
    }
    path
}

#[test]
fn successful_status_cannot_bypass_nonverified_containment_seam() {
    let error = require_verified_containment(
        "synthetic successful command",
        ContainmentEvidence::TrustedBestEffort(
            crate::process_runner::ContainmentBackend::UnixProcessGroup,
        ),
    )
    .expect_err("non-verified containment must be rejected");
    assert!(error.to_string().contains("without verified-empty"));
}

#[test]
fn candidate_validation_total_deadline_returns_failed_report() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let started = std::time::Instant::now();
    let report = run_candidate_validation_command_with_timeout(
        temp.path(),
        &temp.path().join("validation-environment"),
        &CandidateValidationCommand {
            command: "sleep 2".to_string(),
        },
        0,
        &[PathBuf::from("README.md")],
        Duration::from_millis(100),
    );
    assert_eq!(report.status, ValidationStatus::Failed);
    assert_eq!(report.paths, vec![PathBuf::from("README.md")]);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(report
        .message
        .as_deref()
        .is_some_and(|message| message.contains("deadline") || message.contains("timed out")));
}

#[test]
fn candidate_validation_clears_shell_startup_and_private_network_environment() {
    skip_without_containment!();
    let _environment_guard = VALIDATION_ENVIRONMENT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let temp = tempfile::tempdir().expect("tempdir");
    let bash_startup = temp.path().join("bash-startup");
    let sh_startup = temp.path().join("sh-startup");
    let marker = temp.path().join("startup-ran");
    fs::write(
        &bash_startup,
        format!("printf injected > '{}'\n", marker.display()),
    )
    .expect("write bash startup");
    fs::write(
        &sh_startup,
        format!("printf injected > '{}'\n", marker.display()),
    )
    .expect("write sh startup");
    let old_bash_env = env::var_os("BASH_ENV");
    let old_env = env::var_os("ENV");
    let old_token = env::var_os("OPENAI_API_KEY");
    // SAFETY: these tests restore the process environment before returning and the values are
    // used only to verify the child allowlist. The test suite does not otherwise rely on them.
    unsafe {
        env::set_var("BASH_ENV", &bash_startup);
        env::set_var("ENV", &sh_startup);
        env::set_var("OPENAI_API_KEY", "validation-secret-value");
    }
    let command = if cfg!(unix) {
        "bash -c 'test -z \"$OPENAI_API_KEY\" && test -z \"$BASH_ENV\" && test -z \"$ENV\"'"
    } else {
        "exit 0"
    };
    let report = run_candidate_validation_command_with_timeout(
        temp.path(),
        &temp.path().join("validation-environment"),
        &CandidateValidationCommand {
            command: command.to_string(),
        },
        0,
        &[],
        Duration::from_secs(10),
    );
    // SAFETY: restore the exact previous process environment values.
    unsafe {
        restore_test_environment("BASH_ENV", old_bash_env);
        restore_test_environment("ENV", old_env);
        restore_test_environment("OPENAI_API_KEY", old_token);
    }
    assert_eq!(report.status, ValidationStatus::Passed, "{report:?}");
    assert!(!marker.exists(), "shell startup injection must not execute");
}

#[test]
fn candidate_validation_redacts_registered_private_output() {
    let _environment_guard = VALIDATION_ENVIRONMENT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let temp = tempfile::tempdir().expect("tempdir");
    let old_secret = env::var_os("MARS_VALIDATION_TEST_SECRET");
    let old_openai_key = env::var_os("OPENAI_API_KEY");
    let old_aws_key = env::var_os("AWS_ACCESS_KEY_ID");
    // SAFETY: the environment value is scoped to this test and restored below.
    unsafe {
        env::set_var(
            "MARS_VALIDATION_TEST_SECRET",
            "candidate-validation-super-secret",
        );
        env::set_var("OPENAI_API_KEY", "openai-validation-private-key");
        env::set_var("AWS_ACCESS_KEY_ID", "aws-validation-access-key");
    }
    let report = run_candidate_validation_command_with_timeout(
            temp.path(),
            &temp.path().join("validation-environment"),
            &CandidateValidationCommand {
                command: "printf '%s %s %s\\n' candidate-validation-super-secret openai-validation-private-key aws-validation-access-key >&2; exit 1".to_string(),
            },
            0,
            &[PathBuf::from("README.md")],
            Duration::from_secs(10),
        );
    // SAFETY: restore the exact previous process environment value.
    unsafe {
        restore_test_environment("MARS_VALIDATION_TEST_SECRET", old_secret);
        restore_test_environment("OPENAI_API_KEY", old_openai_key);
        restore_test_environment("AWS_ACCESS_KEY_ID", old_aws_key);
    }
    let message = report.message.expect("failed validation message");
    assert_eq!(report.status, ValidationStatus::Failed);
    assert!(!message.contains("candidate-validation-super-secret"));
    assert!(!message.contains("openai-validation-private-key"));
    assert!(!message.contains("aws-validation-access-key"));
    assert!(message.contains("<redacted:validation-private-env>"));
}

#[test]
fn repository_index_digest_rejects_oversized_file_before_reading() {
    let temp = tempfile::tempdir().expect("tempdir");
    let index = temp.path().join("index");
    let file = fs::File::create(&index).expect("create sparse index");
    file.set_len(REPOSITORY_INDEX_MAX_BYTES + 1)
        .expect("size sparse index");

    let error = hash_optional_file(&index).expect_err("oversized index must fail closed");

    assert!(error.to_string().contains("bounded real regular file"));
}

#[cfg(unix)]
fn run_git_with_umask(repo: &Path, umask: libc::mode_t, args: &[&str]) -> std::process::Output {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new("git");
    command
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_COUNT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: pre_exec runs in the forked child. umask is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            libc::umask(umask);
            Ok(())
        });
    }
    command.output().expect("spawn git")
}

#[cfg(unix)]
fn assert_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let actual = fs::symlink_metadata(path)
        .unwrap_or_else(|_| panic!("stat {}", path.display()))
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(actual, mode, "{}", path.display());
}

#[cfg(unix)]
#[test]
fn repository_index_digest_tightens_owned_group_writable_git_index() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    let init = run_git_with_umask(repo, 0o002, &["init", "-q"]);
    assert!(
        init.status.success(),
        "git init: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    fs::write(repo.join("tracked.txt"), "tracked\n").expect("write tracked file");
    let add = run_git_with_umask(repo, 0o002, &["add", "--", "tracked.txt"]);
    assert!(
        add.status.success(),
        "git add: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let index = repo.join(".git/index");
    let before = fs::symlink_metadata(&index)
        .expect("index")
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(
        before & 0o022,
        0,
        "git under umask 002 must leave a group-writable index, got {before:o}"
    );
    let directory = repo.join("group-writable");
    fs::create_dir(&directory).expect("directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).expect("chmod directory");
    let digest = hash_optional_file(&index).expect("owned single-link index is tightened");
    assert!(digest.is_some());
    let after_metadata = fs::symlink_metadata(&index).expect("index");
    let after = after_metadata.permissions().mode() & 0o777;
    assert_eq!(after & 0o077, 0, "tightened index mode {after:o}");
    assert_eq!(after & 0o600, 0o600);
    assert_eq!(after_metadata.nlink(), 1);
    assert_eq!(
        fs::symlink_metadata(&directory)
            .expect("directory")
            .permissions()
            .mode()
            & 0o777,
        0o775
    );
    assert_eq!(hash_optional_file(&index).expect("stable index"), digest);
}

#[cfg(unix)]
#[test]
fn repository_index_digest_refuses_hardlinked_group_writable_index_without_chmod() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let temp = tempfile::tempdir().expect("tempdir");
    let index = temp.path().join("index");
    let other = temp.path().join("index-link");
    fs::write(&index, b"DIRC").expect("write index");
    fs::set_permissions(&index, fs::Permissions::from_mode(0o664)).expect("chmod index");
    fs::hard_link(&index, &other).expect("hard link");
    let error = hash_optional_file(&index).expect_err("hardlinked index must fail closed");
    assert!(error
        .to_string()
        .contains("foreign owner, multiple links, or unsafe write mode"));
    for path in [&index, &other] {
        let metadata = fs::symlink_metadata(path).expect("stat link");
        assert_eq!(metadata.nlink(), 2);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o664);
    }
}

#[cfg(unix)]
#[test]
fn repository_index_digest_refuses_symlink_directory_fifo_and_special_mode_without_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().expect("tempdir");
    let target = temp.path().join("real");
    fs::write(&target, b"DIRC").expect("write target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o664)).expect("chmod target");
    let link = temp.path().join("index-link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let error = hash_optional_file(&link).expect_err("symlink index must fail closed");
    assert!(error.to_string().contains("bounded real regular file"));
    assert_mode(&target, 0o664);

    let directory = temp.path().join("index-dir");
    fs::create_dir(&directory).expect("directory");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).expect("chmod directory");
    let error = hash_optional_file(&directory).expect_err("directory index must fail closed");
    assert!(error.to_string().contains("bounded real regular file"));
    assert_mode(&directory, 0o775);

    let fifo = temp.path().join("index-fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("fifo path");
    // SAFETY: name is NUL-terminated and this test owns the temporary directory.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o664) }, 0);
    fs::set_permissions(&fifo, fs::Permissions::from_mode(0o664)).expect("chmod fifo");
    let error = hash_optional_file(&fifo).expect_err("fifo index must fail closed");
    assert!(error.to_string().contains("bounded real regular file"));
    assert_mode(&fifo, 0o664);

    let special = temp.path().join("index-special");
    fs::write(&special, b"DIRC").expect("write special");
    fs::set_permissions(&special, fs::Permissions::from_mode(0o4664)).expect("chmod special");
    let error = hash_optional_file(&special).expect_err("special mode must fail closed");
    assert!(error
        .to_string()
        .contains("foreign owner, multiple links, or unsafe write mode"));
    assert_mode(&special, 0o4664);
}

unsafe fn restore_test_environment(key: &str, value: Option<OsString>) {
    match value {
        Some(value) => {
            // SAFETY: caller guarantees serialized restoration of the test process environment.
            unsafe { env::set_var(key, value) }
        }
        None => {
            // SAFETY: caller guarantees serialized restoration of the test process environment.
            unsafe { env::remove_var(key) }
        }
    }
}

#[test]
fn candidate_capture_quota_rejects_oversized_changed_file_before_git_spawn() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = Repository::init(temp.path()).expect("init repo");
    let oversized = temp.path().join("oversized.bin");
    let file = fs::File::create(&oversized).expect("create oversized file");
    file.set_len(VALIDATION_RAW_MAX_SINGLE_FILE_BYTES + 1)
        .expect("size oversized file");

    let error = snapshot_worktree_candidate(&repo, temp.path(), None)
        .expect_err("oversized candidate must fail");

    assert!(error.to_string().contains("single-file limit"));
}

fn passed_validation_evidence_check() -> ValidationEvidenceCheck {
    ValidationEvidenceCheck {
        status: SafetyCheckStatus::Passed,
        binding_status: ValidationBindingStatus::Bound,
        message: None,
        paths: Vec::new(),
    }
}

#[test]
fn classifies_unclaimed_paths_by_repo_relative_claim_coverage() {
    let changed = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/lib.rs"),
        PathBuf::from("src/nested/mod.rs"),
        PathBuf::from("tests/smoke.rs"),
    ];
    let claims = vec![PathBuf::from("README.md"), PathBuf::from("src")];

    assert_eq!(
        unclaimed_paths(&changed, &claims),
        vec![PathBuf::from("tests/smoke.rs")]
    );
}

#[test]
fn normalizes_and_collapses_claim_paths() {
    let paths = normalize_claim_paths(vec![
        PathBuf::from("src/lib.rs"),
        PathBuf::from("src"),
        PathBuf::from("README.md"),
        PathBuf::from("src/../README.md"),
    ])
    .expect("normalize paths");

    assert_eq!(
        paths,
        vec![PathBuf::from("README.md"), PathBuf::from("src")]
    );
}

#[test]
fn candidate_capture_retries_until_two_complete_snapshots_match() {
    let mut captures = vec![Some(1_u8), Some(2), Some(3), Some(3)].into_iter();

    let captured =
        capture_two_matching(|| Ok(captures.next().flatten())).expect("capture should stabilize");

    assert_eq!(captured, 3);
}

#[test]
fn candidate_capture_fails_closed_after_bounded_instability() {
    let mut captures = vec![Some(1_u8), Some(2), Some(1), Some(2), Some(1), Some(2)].into_iter();

    let error = capture_two_matching(|| Ok(captures.next().flatten()))
        .expect_err("capture should remain unstable");

    assert!(error.to_string().contains("state changed"));
}

#[test]
fn safety_classification_blocks_unforced_failures() {
    let failed = SafetyCheck {
        status: SafetyCheckStatus::Failed,
        message: None,
        paths: vec![PathBuf::from("README.md")],
    };
    let passed = SafetyCheck {
        status: SafetyCheckStatus::Passed,
        message: None,
        paths: Vec::new(),
    };
    let evidence = passed_validation_evidence_check();
    let checks = SafetyChecks {
        primary_state_unchanged: &passed,
        dirty_primary: &failed,
        stale_base: &passed,
        apply_check: &passed,
        unclaimed_edits: &failed,
        validation: &passed,
        validation_evidence: &evidence,
        megafile: &passed,
        validations: &[],
        require_validation: false,
        validation_commands: &[],
        validation_related_paths: &[],
    };

    let readiness = classify_apply_safety(checks, &MergeForceOptions::default());

    assert_eq!(readiness.status, ApplyReadinessStatus::Blocked);
    assert_eq!(
        readiness.blockers,
        vec![ApplyBlocker::DirtyPrimary, ApplyBlocker::UnclaimedEdits]
    );
    assert!(readiness.forced.is_empty());
    assert_eq!(readiness.details.len(), 2);
    assert_eq!(readiness.details[0].kind, ApplyBlocker::DirtyPrimary);
    assert_eq!(
        readiness.details[0].disposition,
        ApplyBlockerDisposition::Blocked
    );
    assert_eq!(readiness.details[0].check_status, SafetyCheckStatus::Failed);
    assert_eq!(readiness.details[0].paths, vec![PathBuf::from("README.md")]);
}

#[test]
fn safety_classification_marks_allowed_risks_as_forced() {
    let failed = SafetyCheck {
        status: SafetyCheckStatus::Failed,
        message: None,
        paths: Vec::new(),
    };
    let passed = SafetyCheck {
        status: SafetyCheckStatus::Passed,
        message: None,
        paths: Vec::new(),
    };
    let evidence = passed_validation_evidence_check();
    let checks = SafetyChecks {
        primary_state_unchanged: &passed,
        dirty_primary: &failed,
        stale_base: &failed,
        apply_check: &passed,
        unclaimed_edits: &passed,
        validation: &passed,
        validation_evidence: &evidence,
        megafile: &passed,
        validations: &[],
        require_validation: false,
        validation_commands: &[],
        validation_related_paths: &[],
    };

    let readiness = classify_apply_safety(
        checks,
        &MergeForceOptions {
            allow_dirty_primary: true,
            allow_stale_base: true,
            ..MergeForceOptions::default()
        },
    );

    assert_eq!(readiness.status, ApplyReadinessStatus::Forced);
    assert!(readiness.blockers.is_empty());
    assert_eq!(
        readiness.forced,
        vec![ApplyBlocker::DirtyPrimary, ApplyBlocker::StaleBase]
    );
    assert_eq!(
        readiness.details[0].disposition,
        ApplyBlockerDisposition::Forced
    );
}

#[test]
fn apply_check_failures_are_not_forceable_by_policy_flags() {
    let failed = SafetyCheck {
        status: SafetyCheckStatus::Failed,
        message: None,
        paths: Vec::new(),
    };
    let passed = SafetyCheck {
        status: SafetyCheckStatus::Passed,
        message: None,
        paths: Vec::new(),
    };
    let evidence = passed_validation_evidence_check();
    let checks = SafetyChecks {
        primary_state_unchanged: &passed,
        dirty_primary: &passed,
        stale_base: &passed,
        apply_check: &failed,
        unclaimed_edits: &passed,
        validation: &passed,
        validation_evidence: &evidence,
        megafile: &passed,
        validations: &[],
        require_validation: false,
        validation_commands: &[],
        validation_related_paths: &[],
    };

    let readiness = classify_apply_safety(
        checks,
        &MergeForceOptions {
            allow_apply_conflicts: true,
            ..MergeForceOptions::default()
        },
    );

    assert_eq!(readiness.status, ApplyReadinessStatus::Blocked);
    assert_eq!(readiness.blockers, vec![ApplyBlocker::ApplyCheckFailed]);
}

#[test]
fn primary_state_drift_is_a_distinct_unforceable_blocker() {
    let failed = SafetyCheck {
        status: SafetyCheckStatus::Failed,
        message: Some(
            "primary repository state changed after the merge safety preview (HEAD)".to_string(),
        ),
        paths: Vec::new(),
    };
    let passed = SafetyCheck {
        status: SafetyCheckStatus::Passed,
        message: None,
        paths: Vec::new(),
    };
    let evidence = passed_validation_evidence_check();
    let checks = SafetyChecks {
        primary_state_unchanged: &failed,
        dirty_primary: &passed,
        stale_base: &passed,
        apply_check: &passed,
        unclaimed_edits: &passed,
        validation: &passed,
        validation_evidence: &evidence,
        megafile: &passed,
        validations: &[],
        require_validation: false,
        validation_commands: &[],
        validation_related_paths: &[],
    };

    let readiness = classify_apply_safety(
        checks,
        &MergeForceOptions {
            allow_dirty_primary: true,
            allow_stale_base: true,
            allow_apply_conflicts: true,
            allow_unclaimed_edits: true,
            ..MergeForceOptions::default()
        },
    );

    assert_eq!(readiness.status, ApplyReadinessStatus::Blocked);
    assert_eq!(readiness.blockers, vec![ApplyBlocker::PrimaryStateChanged]);
    assert!(readiness.forced.is_empty());
    assert_eq!(
        gate_check_source_for_apply_blocker(ApplyBlocker::PrimaryStateChanged),
        GateCheckSource::PrimaryDrift
    );
    assert_eq!(
        blocker_label(ApplyBlocker::PrimaryStateChanged),
        "primary_state_changed"
    );
}

#[test]
fn repo_common_lock_persists_file_and_kernel_unlocks_on_drop() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    Repository::init(&repo_path).expect("init repo");
    let lock = RepoCommonLock::acquire(&repo_path, "merge-apply").expect("acquire lock");
    let path = repo_path
        .join(".git/maco/state")
        .join(REPOSITORY_MUTATION_LOCK_FILE);
    let contender = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open stable lock file");
    assert!(matches!(
        contender.try_lock().expect_err("kernel lock must contend"),
        fs::TryLockError::WouldBlock
    ));

    drop(lock);
    contender.try_lock().expect("kernel lock released on drop");
    contender.unlock().expect("unlock contender");

    assert!(path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            fs::metadata(&path)
                .expect("lock metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        for directory in [
            repo_path.join(".git/maco"),
            repo_path.join(".git/maco/state"),
        ] {
            assert_eq!(
                fs::metadata(directory)
                    .expect("managed directory metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }
}

#[test]
fn initialized_repository_fingerprint_ignores_ignored_output() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = Repository::init(temp.path()).expect("init repo");
    fs::write(temp.path().join(".gitignore"), "ignored/\n").expect("write ignore");
    fs::write(temp.path().join("tracked.txt"), "tracked\n").expect("write tracked");
    let mut index = repo.index().expect("open index");
    index
        .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
        .expect("add files");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit");

    let before = validation_repository_fingerprint_with_local_git_options(
        &repo,
        temp.path(),
        None,
        MergeLocalGitOptions::default(),
        0,
    )
    .expect("baseline fingerprint");
    fs::create_dir(temp.path().join("ignored")).expect("create ignored output");
    fs::write(
        temp.path().join("ignored/build.bin"),
        vec![7_u8; 1024 * 1024],
    )
    .expect("write ignored output");
    let after = validation_repository_fingerprint_with_local_git_options(
        &repo,
        temp.path(),
        None,
        MergeLocalGitOptions::default(),
        0,
    )
    .expect("updated fingerprint");

    assert_eq!(before, after);
}

#[test]
fn initialized_submodule_marker_directory_is_not_recursively_hashed() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join(".git");
    fs::create_dir(&marker).expect("create marker directory");
    let large = fs::File::create(marker.join("large-object")).expect("create large object");
    large
        .set_len(VALIDATION_RAW_MAX_SINGLE_FILE_BYTES + 1)
        .expect("size large object");

    let fingerprint =
        validation_submodule_marker_fingerprint(&marker).expect("fingerprint marker identity only");

    assert_eq!(fingerprint.entries.len(), 1);
    assert_eq!(
        fingerprint.entries[0].kind,
        ValidationFilesystemEntryKind::Directory
    );
}

#[test]
fn uninitialized_submodule_raw_fingerprint_fails_with_typed_size_limit() {
    let temp = tempfile::tempdir().expect("tempdir");
    let large = fs::File::create(temp.path().join("large.bin")).expect("create large file");
    large
        .set_len(VALIDATION_RAW_MAX_SINGLE_FILE_BYTES + 1)
        .expect("size large file");

    let error = validation_filesystem_fingerprint(temp.path())
        .expect_err("oversized raw fallback must fail closed");

    assert!(matches!(
        error.downcast_ref::<ValidationFilesystemFingerprintError>(),
        Some(ValidationFilesystemFingerprintError::SingleFileTooLarge { .. })
    ));
}

#[test]
fn candidate_validation_rejects_failed_apply_and_mismatched_materialization() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    fs::create_dir(&repo_path).expect("create repo dir");
    let repo = Repository::init(&repo_path).expect("init repo");
    fs::write(repo_path.join("README.md"), "# Smoke\n").expect("write readme");
    let mut index = repo.index().expect("open index");
    index.add_path(Path::new("README.md")).expect("add readme");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature =
        Signature::now("mars test", "mars-test@example.invalid").expect("create signature");
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "initial commit",
        &tree,
        &[],
    )
    .expect("commit");

    let passed = SafetyCheck {
        status: SafetyCheckStatus::Passed,
        message: None,
        paths: Vec::new(),
    };
    let preview = MergeApplyPreview {
        review_intent: MergeApplyReviewIntent::default(),
        candidate: MergeCandidate {
            metadata: WorktreeMergeMetadata {
                agent_id: "agent-a".to_string(),
                worktree_path: repo_path.clone(),
                branch: "mars/agent-a".to_string(),
                primary_repo_root: repo_path.clone(),
                primary_head: None,
                agent_head: None,
                merge_base: None,
                base_matches_primary: Some(true),
            },
            claimed_paths: vec![PathBuf::from("README.md")],
            changed_paths: vec![PathBuf::from("README.md")],
            changes: vec![ChangedPath {
                path: PathBuf::from("README.md"),
                kind: ChangeKind::Modified,
            }],
            unclaimed_changed_paths: Vec::new(),
            diff: DiffOutput {
                summary: OutputSummary {
                    text: "invalid patch".to_string(),
                    truncated: false,
                },
                full: Some("this is not a patch\n".to_string()),
            },
            validations: Vec::new(),
            validation_binding: CandidateValidationBinding {
                version: VALIDATION_BINDING_VERSION,
                agent_id: "agent-a".to_string(),
                primary_head: None,
                agent_head: None,
                merge_base: None,
                diff_oid: Oid::hash_object(ObjectType::Blob, b"this is not a patch\n")
                    .expect("hash invalid patch")
                    .to_string(),
            },
            validation_evidence: ValidationEvidenceBundle::default(),
            raw_diff: b"this is not a patch\n".to_vec(),
            snapshot_tree: tree_id,
        },
        safety: MergeApplySafety {
            primary_state_unchanged: passed.clone(),
            dirty_primary: passed.clone(),
            stale_base: passed.clone(),
            apply_check: passed.clone(),
            unclaimed_edits: passed.clone(),
            validation: passed,
            validation_evidence: passed_validation_evidence_check(),
            megafile: SafetyCheck {
                status: SafetyCheckStatus::Passed,
                message: None,
                paths: Vec::new(),
            },
            megafile_warnings: Vec::new(),
            megafile_decomposition_target: None,
            megafile_decomposition_evidence: None,
            megafile_blocking: false,
            validation_required: false,
            candidate_validation_commands: Vec::new(),
            force_options: MergeForceOptions::default(),
            apply_mode: ApplyMode::Direct,
            semantic_conflicts: SemanticConflictClassification::no_conflict(),
            readiness: ApplyReadiness {
                status: ApplyReadinessStatus::Safe,
                blockers: Vec::new(),
                forced: Vec::new(),
                details: Vec::new(),
            },
        },
    };

    let exact = CandidateValidationSandboxIntegrity {
        binding: preview.candidate.validation_binding.clone(),
        repository: ValidationRepositoryFingerprint {
            head: None,
            index_digest: None,
            status: vec![],
            snapshot_tree: tree_id,
            submodules: vec![],
        },
    };
    verify_materialized_candidate(&preview, &exact).expect("exact snapshot");
    let mut wrong = exact.clone();
    wrong.binding.diff_oid = "0".repeat(40);
    assert!(verify_materialized_candidate(&preview, &wrong).is_err());
    wrong = exact;
    wrong.repository.snapshot_tree = Oid::ZERO_SHA1;
    assert!(verify_materialized_candidate(&preview, &wrong).is_err());
    verify_materialized_tree_bytes(&repo, &repo_path, tree_id).expect("exact raw bytes");
    fs::write(repo_path.join("README.md"), "# Smoke\r\n").expect("change raw bytes");
    assert!(verify_materialized_tree_bytes(&repo, &repo_path, tree_id).is_err());
    fs::write(repo_path.join("README.md"), "# Smoke\n").expect("restore raw bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            repo_path.join("README.md"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(verify_materialized_tree_bytes(&repo, &repo_path, tree_id).is_err());
        fs::set_permissions(
            repo_path.join("README.md"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    for (status, mode) in [
        (SafetyCheckStatus::Failed, ApplyMode::None),
        (SafetyCheckStatus::Passed, ApplyMode::None),
        (SafetyCheckStatus::Failed, ApplyMode::Direct),
    ] {
        let mut failed = preview.clone();
        failed.safety.apply_check.status = status;
        failed.safety.apply_mode = mode;
        // This refusal must precede filesystem preparation and process launch.
        failed.candidate.metadata.primary_repo_root = repo_path.join("missing");
        let error = CandidateValidationSandbox::create_exact_with_local_git_options(
            &failed,
            MergeLocalGitOptions::default(),
        )
        .err()
        .expect("failed application cannot validate base");
        assert!(error.to_string().contains("successfully applicable"));
    }
    let result = CandidateValidationSandbox::create_with_local_git_options(
        &preview,
        MergeLocalGitOptions::default(),
    );

    assert!(result.is_err());
    let output = crate::test_git::fixture_git_command(&repo_path)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .expect("list worktrees");
    assert!(output.status.success());
    let worktrees = String::from_utf8_lossy(&output.stdout);
    assert!(
        !worktrees.contains("mars-candidate-validation-"),
        "{worktrees}"
    );
}

#[test]
fn truncates_output_by_char_boundary() {
    let summary = summarize_text("aé日b", 3);

    assert_eq!(summary.text, "aé日");
    assert!(summary.truncated);

    let untruncated = summarize_text("abc", 3);
    assert_eq!(untruncated.text, "abc");
    assert!(!untruncated.truncated);
}

#[test]
fn native_executable_magic_accepts_thin_and_fat_macho() {
    for magic in [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
        [0xca, 0xfe, 0xba, 0xbf],
        [0xbf, 0xba, 0xfe, 0xca],
    ] {
        assert!(is_native_executable_magic(magic));
    }
    assert!(!is_native_executable_magic(*b"#!/b"));
}

#[test]
fn network_environment_classifies_command_execution_overrides_as_injection() {
    for key in [
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_CURL_VERBOSE",
    ] {
        assert!(is_git_injection_environment_key(key), "missed {key}");
    }
}

#[cfg(unix)]
#[test]
fn trusted_executable_validation_rejects_user_owned_path_shadow() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let shadow = temp.path().join("git");
    fs::write(&shadow, b"\x7fELFfake").expect("write shadow");
    fs::set_permissions(&shadow, fs::Permissions::from_mode(0o755)).expect("chmod shadow");

    assert!(validate_trusted_unix_executable(&shadow).is_err());
    assert!(resolve_trusted_executable("git").is_ok());
}

#[test]
fn trusted_executable_candidates_exclude_direct_nix_store_path_entries() {
    let candidates = trusted_executable_entry_candidates_for_os("git", false);
    assert_eq!(
        candidates,
        [
            PathBuf::from("/run/current-system/sw/bin/git"),
            PathBuf::from("/usr/bin/git"),
            PathBuf::from("/bin/git"),
        ]
    );
    assert!(candidates
        .iter()
        .all(|candidate| !candidate.starts_with("/nix/store")));
}

#[test]
fn macos_trusted_executable_candidates_use_only_fixed_homebrew_and_system_entries() {
    for name in ["git", "gh"] {
        assert_eq!(
            trusted_executable_entry_candidates_for_os(name, true),
            ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
                .map(|directory| Path::new(directory).join(name))
        );
        assert_eq!(
            trusted_executable_entry_candidates_for_os(name, false),
            ["/run/current-system/sw/bin", "/usr/bin", "/bin"]
                .map(|directory| Path::new(directory).join(name))
        );
        #[cfg(unix)]
        assert_eq!(
            trusted_executable_entry_candidates(name),
            trusted_executable_entry_candidates_for_os(name, cfg!(target_os = "macos"))
        );
    }
}

#[cfg(unix)]
#[test]
fn trusted_runtime_is_owner_only_and_ignores_ambient_temp_paths() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().expect("repo tempdir");
    let runtime = trusted_runtime_root(temp.path()).expect("trusted runtime");
    let metadata = fs::symlink_metadata(&runtime).expect("runtime metadata");
    // SAFETY: geteuid has no arguments and returns the effective numeric uid.
    let uid = unsafe { libc::geteuid() };
    assert_eq!(metadata.uid(), uid);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    assert!(!runtime.starts_with(temp.path()));
}

#[cfg(unix)]
#[test]
fn private_runtime_all_kinds_publish_owner_retain_live_and_reuse_lock_inode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let mut lock_inode = None;
    for kind in [
        PrivateRuntimeKind::CandidateCapture,
        PrivateRuntimeKind::CandidateValidation,
        PrivateRuntimeKind::PublicationGit,
        PrivateRuntimeKind::GhConfig,
    ] {
        let runtime = PrivateRuntimeDirectory::create_in_root(&root, kind).expect("create runtime");
        let owner_path = kind.owner_path(runtime.path(), PrivateRuntimeLayout::Active);
        let owner_metadata = fs::symlink_metadata(&owner_path).expect("owner metadata");
        assert_eq!(owner_metadata.permissions().mode() & 0o777, 0o600);
        let (owner, _) = read_private_runtime_owner(&owner_path).expect("read runtime owner");
        assert_eq!(owner.kind, kind);
        assert_eq!(owner.pid, std::process::id());
        if kind == PrivateRuntimeKind::CandidateValidation {
            assert_eq!(
                owner_path.parent(),
                Some(runtime.path().join(".git").as_path())
            );
        } else {
            assert_eq!(owner_path.parent(), Some(runtime.path()));
        }

        let report = scavenge_private_runtime_orphans(&root).expect("scan live runtime");
        assert_eq!(
            report,
            PrivateRuntimeScavengeReport {
                removed: 0,
                retained: 0,
            }
        );
        assert!(runtime.path().exists());
        let path = runtime.path().to_path_buf();
        drop(runtime);
        assert!(!path.exists());

        let lock = fs::symlink_metadata(root.join(PRIVATE_RUNTIME_LOCK_FILE))
            .expect("persistent runtime lock");
        assert_eq!(lock.nlink(), 1);
        match lock_inode {
            Some(inode) => assert_eq!(lock.ino(), inode),
            None => lock_inode = Some(lock.ino()),
        }
    }
}

#[cfg(unix)]
#[test]
fn private_runtime_root_lock_serializes_concurrent_creators() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let held = PrivateRuntimeRootLock::acquire(&root, PrivateRuntimeLayout::Active)
        .expect("hold runtime lock");
    let (sender, receiver) = std::sync::mpsc::channel();
    let child_root = root.clone();
    let worker = std::thread::spawn(move || {
        let result = PrivateRuntimeDirectory::create_in_root(
            &child_root,
            PrivateRuntimeKind::CandidateCapture,
        )
        .map(|runtime| {
            let path = runtime.path().to_path_buf();
            drop(runtime);
            path
        });
        sender.send(result).expect("send creator result");
    });
    assert!(matches!(
        receiver.recv_timeout(Duration::from_millis(150)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    drop(held);
    let path = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("creator completed after unlock")
        .expect("creator result");
    worker.join().expect("join creator");
    assert!(!path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_scavenger_reclaims_reused_and_missing_pid_but_retains_live_owner() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);

    let live = PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::CandidateCapture)
        .expect("create live runtime");
    let live_path = live.path().to_path_buf();
    let report = scavenge_private_runtime_orphans(&root).expect("scan live owner");
    assert_eq!(report.removed, 0);
    assert!(live_path.exists());

    let mut reused =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::PublicationGit)
            .expect("create reused PID fixture");
    let reused_path = reused.path().to_path_buf();
    let mut reused_owner = reused.owner.clone();
    let Some(ProcessStartIdentity::LinuxProcStartTicks(start)) =
        reused_owner.process_start.as_mut()
    else {
        panic!("Linux owner omitted start ticks");
    };
    *start = start.saturating_add(1);
    rewrite_private_runtime_owner(&reused_path, &reused_owner);
    drop(reused.lease.take());
    fs::remove_file(reused_path.join(PRIVATE_RUNTIME_LEASE_FILE))
        .expect("simulate pre-lease owner");
    let report = scavenge_private_runtime_orphans(&root).expect("reclaim reused PID owner");
    assert_eq!(report.removed, 1);
    assert!(!reused_path.exists());

    let mut missing = PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::GhConfig)
        .expect("create missing PID fixture");
    let missing_path = missing.path().to_path_buf();
    drop(missing.lease.take());
    fs::remove_file(missing_path.join(PRIVATE_RUNTIME_LEASE_FILE))
        .expect("simulate pre-lease owner");
    let report = scavenge_private_runtime_orphans_with(
        &root,
        private_runtime_boot_id().expect("boot id").as_deref(),
        |_| Ok(None),
    )
    .expect("reclaim missing PID owner");
    assert_eq!(report.removed, 1);
    assert!(!missing_path.exists());
    assert!(live_path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_lease_distinguishes_live_owners_from_prior_boot_residue() {
    for kind in [
        PrivateRuntimeKind::GhConfig,
        PrivateRuntimeKind::CandidateValidation,
    ] {
        assert_private_runtime_lease_boot_reclamation(kind);
    }
}

#[cfg(target_os = "linux")]
fn assert_private_runtime_lease_boot_reclamation(kind: PrivateRuntimeKind) {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let runtime = PrivateRuntimeDirectory::create_in_root(&root, kind).expect("reserve runtime");
    let path = runtime.path().to_path_buf();
    let mut other_boot_owner = runtime.owner.clone();
    let other_boot = fs::read_to_string("/proc/sys/kernel/random/uuid").expect("fixture UUID");
    assert_ne!(other_boot_owner.boot_id.as_deref(), Some(other_boot.trim()));
    other_boot_owner.boot_id = Some(other_boot.trim().to_owned());
    rewrite_private_runtime_owner(&path, &other_boot_owner);

    let _live_probe = PrivateRuntimeDirectory::create_in_root(&root, kind)
        .expect("reserve while another owner holds its lease");
    assert!(path.is_dir());
    drop(runtime);
    // The altered owner record prevents normal Drop cleanup, but Drop closes the lease.
    assert!(path.is_dir());
    let _fresh = PrivateRuntimeDirectory::create_in_root(&root, kind)
        .expect("reserve after reclaiming the unlocked lease");
    assert!(!path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_reservation_recovers_from_scavenger_scan_overflow() {
    let temp = tempfile::tempdir().expect("tempdir");
    let uid = unsafe { libc::geteuid() };
    let root = temp.path().join(format!("mars-runtime-{uid}"));
    create_private_directory(&root).expect("create runtime root");
    let layout = PrivateRuntimeLayout::Active;
    drop(PrivateRuntimeRootLock::acquire(&root, layout).expect("create persistent root lock"));
    let kind = PrivateRuntimeKind::GhConfig;
    let other_boot = fs::read_to_string("/proc/sys/kernel/random/uuid").expect("fixture UUID");
    let paths: Vec<_> = (0..PRIVATE_RUNTIME_SCAN_MAX_DIRECTORIES + 6)
        .map(|index| {
            let mut owner = private_runtime_owner_for_test(kind, &format!("{}-0", 20_000 + index));
            owner.boot_id = Some(other_boot.trim().to_owned());
            let path = root.join(format!(
                "{}{}-{}",
                kind.prefix(layout),
                owner.pid,
                owner.nonce
            ));
            create_private_directory(&path).expect("create ambiguous pre-lease reservation");
            write_private_runtime_owner(&path, &owner).expect("write ambiguous owner");
            path
        })
        .collect();
    let dead = fs::read_dir(&root)
        .expect("read runtime root")
        .map(|entry| entry.expect("read reservation").path())
        .find(|path| paths.contains(path))
        .expect("first reservation in bounded window");
    drop(create_private_runtime_lease(&dead, kind).expect("simulate an abandoned lease"));

    let error =
        scavenge_private_runtime_orphans(&root).expect_err("direct scan must reject overflow");
    assert!(error.to_string().contains("unbounded scavenging"));
    assert!(paths.iter().all(|path| path.is_dir()));

    let fresh = PrivateRuntimeDirectory::create_in_root(&root, kind)
        .expect("reserve despite retained entries above the scan limit");
    assert!(fresh.path().is_dir());
    assert!(!dead.exists());
    assert!(paths
        .iter()
        .filter(|path| **path != dead)
        .all(|path| path.is_dir()));
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_scavenger_reclaims_legacy_residue_with_impossible_pids() {
    let temp = tempfile::tempdir().expect("tempdir");
    let uid = unsafe { libc::geteuid() };
    let active = temp.path().join(format!("mars-runtime-{uid}"));
    let legacy = temp.path().join(format!("maco-runtime-{uid}"));
    create_private_directory(&active).expect("create active root");

    let kind = PrivateRuntimeKind::GhConfig;
    let legacy_roots = std::slice::from_ref(&legacy);
    let runtime =
        PrivateRuntimeDirectory::create_in_root_with_legacy_roots(&active, kind, legacy_roots)
            .expect("reserve with no legacy root");
    assert!(!legacy.exists());

    std::os::unix::fs::symlink(&active, &legacy).expect("create unsafe legacy root fixture");
    let error = scavenge_legacy_private_runtime_orphans(&legacy, None)
        .expect_err("reject a symlink legacy root");
    assert!(error.to_string().contains("not a real directory"));
    assert!(!active.join(".maco-private-runtime.lock").exists());
    fs::remove_file(&legacy).expect("remove fixture symlink");
    create_private_directory(&legacy).expect("create legacy root fixture");

    // No Linux PID namespace can contain a PID outside the pid_t range.
    let impossible_pid = u32::MAX;
    let impossible_owner = PrivateRuntimeOwner {
        pid: impossible_pid,
        ..private_runtime_owner_for_test(kind, "1003-0")
    };
    let incomplete = legacy.join(format!("maco-gh-config-{impossible_pid}-1001-0"));
    let corrupt = legacy.join(format!("maco-gh-config-{impossible_pid}-1002-0"));
    let impossible = legacy.join(format!("maco-gh-config-{impossible_pid}-1003-0"));
    let active_name = legacy.join(format!("mars-gh-config-{impossible_pid}-1004-0"));
    for path in [&incomplete, &corrupt, &impossible, &active_name] {
        create_private_directory(path).expect("create residue fixture");
    }
    write_private_file(
        &impossible.join("maco-runtime-owner.json"),
        &serde_json::to_vec(&impossible_owner).expect("serialize legacy owner"),
    )
    .expect("write legacy owner");
    write_private_file(&corrupt.join("maco-runtime-owner.json"), b"{broken")
        .expect("write malformed legacy owner");

    let fresh =
        PrivateRuntimeDirectory::create_in_root_with_legacy_roots(&active, kind, legacy_roots)
            .expect("reserve after legacy scavenging");
    assert!(runtime.path().exists());
    assert!(fresh.path().exists());
    assert!(legacy.join(".maco-private-runtime.lock").is_file());
    assert!(!legacy.join(".mars-private-runtime.lock").exists());
    for residue in [&incomplete, &corrupt, &impossible] {
        assert!(!residue.exists(), "retained legacy residue {residue:?}");
    }
    assert!(active_name.is_dir());
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_scavenger_checks_both_legacy_parents_after_selection_changes() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let temp = fixture
        .path()
        .canonicalize()
        .expect("canonical fixture parent");
    let run_user = temp.join("run-user");
    let fallback = temp.join("tmp");
    let repo_root = temp.join("checkout");
    for parent in [&fallback, &repo_root] {
        create_private_directory(parent).expect("create fixture parent");
    }
    let uid = unsafe { libc::geteuid() };
    let active_name = format!("mars-runtime-{uid}");
    let kind = PrivateRuntimeKind::GhConfig;
    // Supply an isolated temporary parent in place of the system /tmp.
    let reserve = || {
        PrivateRuntimeDirectory::create_with_unix_runtime_parents(
            &repo_root,
            kind,
            &run_user,
            || Ok(fallback.clone()),
        )
    };
    let original = reserve().expect("reserve using the fallback while preferred parent is absent");
    let fallback_active = fallback.join(&active_name);
    assert_eq!(original.path().parent(), Some(fallback_active.as_path()));

    let legacy_name = format!("maco-runtime-{uid}");
    let residue_name = format!("maco-gh-config-{}-1100-0", u32::MAX);
    let seed_legacy_parent = |parent: &Path| {
        let legacy = parent.join(&legacy_name);
        create_private_directory(&legacy).expect("create legacy runtime");
        create_private_directory(&legacy.join(&residue_name)).expect("create legacy residue");
        legacy
    };
    let fallback_legacy = seed_legacy_parent(&fallback);
    create_private_directory(&run_user).expect("make preferred parent available");
    let run_user_legacy = seed_legacy_parent(&run_user);

    let fresh = reserve().expect("reserve in preferred runtime and scavenge both legacy roots");

    let active = run_user.join(active_name);
    assert_eq!(fresh.path().parent(), Some(active.as_path()));
    assert!(original.path().is_dir());
    for legacy in [&fallback_legacy, &run_user_legacy] {
        assert!(!legacy.join(&residue_name).exists());
        assert!(legacy.join(".maco-private-runtime.lock").is_file());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_scavenger_preserves_live_owners_with_different_boot_id_views() {
    let temp = tempfile::tempdir().expect("tempdir");
    let uid = unsafe { libc::geteuid() };
    let active = temp.path().join(format!("mars-runtime-{uid}"));
    let legacy = temp.path().join(format!("maco-runtime-{uid}"));
    let kind = PrivateRuntimeKind::PublicationGit;
    let mut owner = private_runtime_owner_for_test(kind, "1300-0");
    // Keep a real live PID and start time, and model a virtualized boot ID
    // with a fresh UUID. This does not represent a reboot.
    let virtual_boot_id =
        fs::read_to_string("/proc/sys/kernel/random/uuid").expect("read fixture UUID");
    let virtual_boot_id = virtual_boot_id.trim();
    assert_ne!(owner.boot_id.as_deref(), Some(virtual_boot_id));
    owner.boot_id = Some(virtual_boot_id.to_owned());

    let reservations = [
        (&active, PrivateRuntimeLayout::Active),
        (&legacy, PrivateRuntimeLayout::Legacy),
    ]
    .map(|(root, layout)| {
        create_private_directory(root).expect("create runtime root fixture");
        let path = root.join(format!(
            "{}{}-{}",
            kind.prefix(layout),
            owner.pid,
            owner.nonce
        ));
        create_private_directory(&path).expect("reserve runtime directory");
        write_private_file(
            &kind.owner_path(&path, layout),
            &serde_json::to_vec(&owner).expect("serialize live owner"),
        )
        .expect("write live owner");
        path
    });

    let _fresh = PrivateRuntimeDirectory::create_in_root_with_legacy_roots(
        &active,
        kind,
        std::slice::from_ref(&legacy),
    )
    .expect("reserve with live owners reporting a different boot ID");
    for path in reservations {
        assert!(path.is_dir(), "removed live reservation {path:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_scavenger_preserves_legacy_owners_with_uncertain_pid_namespace() {
    let temp = tempfile::tempdir().expect("tempdir");
    let uid = unsafe { libc::geteuid() };
    let active = temp.path().join(format!("mars-runtime-{uid}"));
    let legacy = temp.path().join(format!("maco-runtime-{uid}"));
    create_private_directory(&active).expect("create active root");
    create_private_directory(&legacy).expect("create legacy root fixture");

    let kind = PrivateRuntimeKind::GhConfig;
    let live_owner = private_runtime_owner_for_test(kind, "2000-0");
    let live = legacy.join(format!("maco-gh-config-{}-2000-0", live_owner.pid));
    let unverifiable = legacy.join(format!("maco-gh-config-{}-2001-0", live_owner.pid));
    let incomplete = legacy.join(format!("maco-gh-config-{}-2002-0", live_owner.pid));
    let mut unverifiable_owner = live_owner.clone();
    unverifiable_owner.nonce = "2001-0".to_string();
    for (path, owner) in [(&live, &live_owner), (&unverifiable, &unverifiable_owner)] {
        create_private_directory(path).expect("create legacy reservation");
        write_private_file(
            &path.join("maco-runtime-owner.json"),
            &serde_json::to_vec(owner).expect("serialize legacy owner"),
        )
        .expect("write legacy owner");
    }
    create_private_directory(&incomplete).expect("create reservation without owner record");

    let _fresh = PrivateRuntimeDirectory::create_in_root_with_legacy_roots(
        &active,
        kind,
        std::slice::from_ref(&legacy),
    )
    .expect("reserve with live legacy owners");
    assert!(live.is_dir());
    assert!(unverifiable.is_dir());
    assert!(incomplete.is_dir());

    let Some(ProcessStartIdentity::LinuxProcStartTicks(start)) = live_owner.process_start else {
        panic!("Linux owner omitted start ticks");
    };
    let layout = PrivateRuntimeLayout::Legacy;
    let _lock = PrivateRuntimeRootLock::acquire(&legacy, layout).expect("lock legacy runtime");
    for lookup in [
        Ok(Some(ProcessStartIdentity::LinuxProcStartTicks(start))),
        Ok(None),
        Ok(Some(ProcessStartIdentity::LinuxProcStartTicks(start + 1))),
        Err("synthetic process identity lookup failure"),
    ] {
        let report = scavenge_private_runtime_orphans_locked_with(
            &legacy,
            layout,
            live_owner.boot_id.as_deref(),
            |_| lookup.clone().map_err(anyhow::Error::msg),
            false,
        )
        .expect("local PID lookup cannot establish ownership in another namespace");
        assert_eq!(report.removed, 0);
        assert!(live.is_dir());
        assert!(unverifiable.is_dir());
        assert!(incomplete.is_dir());
    }
}

#[cfg(unix)]
#[test]
fn private_runtime_scavenger_retains_corrupt_unknown_and_unverifiable_entries_per_directory() {
    use std::os::unix::ffi::OsStringExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let mut corrupt =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::CandidateCapture)
            .expect("create corrupt fixture");
    let corrupt_path = corrupt.path().to_path_buf();
    fs::write(
        PrivateRuntimeKind::CandidateCapture
            .owner_path(&corrupt_path, PrivateRuntimeLayout::Active),
        b"{broken",
    )
    .expect("corrupt owner");
    drop(corrupt.lease.take());

    let unknown = root.join("mars-publication-git-not-a-valid-reservation");
    create_private_directory(&unknown).expect("create unknown managed entry");
    let mut non_utf8_name = PrivateRuntimeKind::CandidateValidation
        .prefix(PrivateRuntimeLayout::Active)
        .as_bytes()
        .to_vec();
    non_utf8_name.extend_from_slice(b"1-20000-0-");
    non_utf8_name.push(0xff);
    let non_utf8 = root.join(OsString::from_vec(non_utf8_name));
    create_private_directory(&non_utf8).expect("create non-UTF-8 managed entry");
    let mut unverifiable =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::GhConfig)
            .expect("create unverifiable fixture");
    let unverifiable_path = unverifiable.path().to_path_buf();
    drop(unverifiable.lease.take());
    fs::remove_file(unverifiable_path.join(PRIVATE_RUNTIME_LEASE_FILE))
        .expect("simulate pre-lease owner");

    let report = scavenge_private_runtime_orphans_with(
        &root,
        private_runtime_boot_id().expect("boot id").as_deref(),
        |_| bail!("synthetic identity lookup failure"),
    )
    .expect("per-directory failures must not abort bounded scan");
    assert_eq!(report.removed, 0);
    assert_eq!(
        report.retained,
        if cfg!(target_os = "linux") { 4 } else { 3 }
    );
    assert!(corrupt_path.exists());
    assert!(unknown.exists());
    assert!(non_utf8.exists());
    assert!(unverifiable_path.exists());

    let fresh =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::CandidateValidation)
            .expect("retained entries must not globally block a fresh reservation");
    assert!(fresh.path().exists());
}

#[cfg(unix)]
#[test]
fn private_runtime_scavenger_recovers_each_owner_publication_crash_point() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let kinds = [
        PrivateRuntimeKind::CandidateCapture,
        PrivateRuntimeKind::CandidateValidation,
        PrivateRuntimeKind::PublicationGit,
        PrivateRuntimeKind::GhConfig,
    ];
    let mut paths = Vec::new();
    for (kind_index, kind) in kinds.into_iter().enumerate() {
        paths.push(create_incomplete_private_runtime(
            &root,
            kind,
            &format!("{}-0", 10_000 + kind_index),
            false,
            false,
            false,
        ));
        if kind == PrivateRuntimeKind::CandidateValidation {
            paths.push(create_incomplete_private_runtime(
                &root, kind, "11000-0", true, false, false,
            ));
        }
        paths.push(create_incomplete_private_runtime(
            &root,
            kind,
            &format!("{}-1", 12_000 + kind_index),
            kind == PrivateRuntimeKind::CandidateValidation,
            true,
            false,
        ));
        paths.push(create_incomplete_private_runtime(
            &root,
            kind,
            &format!("{}-2", 13_000 + kind_index),
            kind == PrivateRuntimeKind::CandidateValidation,
            true,
            true,
        ));
    }
    let report = scavenge_private_runtime_orphans_with(
        &root,
        private_runtime_boot_id().expect("boot id").as_deref(),
        |_| Ok(None),
    )
    .expect("recover interrupted reservations");
    assert_eq!(report.removed, paths.len());
    assert_eq!(report.retained, 0);
    assert!(paths.iter().all(|path| !path.exists()));
}

#[cfg(target_os = "linux")]
#[test]
fn private_runtime_parent_sigkill_residue_is_reclaimed_on_next_entry() {
    const CHILD_ROOT: &str = "MARS_TEST_PRIVATE_RUNTIME_CHILD_ROOT";
    const CHILD_READY: &str = "MARS_TEST_PRIVATE_RUNTIME_CHILD_READY";
    if let (Some(root), Some(ready)) = (env::var_os(CHILD_ROOT), env::var_os(CHILD_READY)) {
        let runtime = PrivateRuntimeDirectory::create_in_root(
            Path::new(&root),
            PrivateRuntimeKind::CandidateCapture,
        )
        .expect("child creates private runtime");
        fs::write(&ready, runtime.path().as_os_str().as_encoded_bytes())
            .expect("publish child runtime path");
        loop {
            std::thread::park_timeout(Duration::from_secs(60));
        }
    }

    use std::os::unix::ffi::OsStringExt;
    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let ready = temp.path().join("ready");
    let executable = env::current_exe().expect("current test executable");
    let mut child = Command::new(executable)
        .args([
            "--exact",
            "merge::tests::private_runtime_parent_sigkill_residue_is_reclaimed_on_next_entry",
            "--nocapture",
        ])
        .env(CHILD_ROOT, &root)
        .env(CHILD_READY, &ready)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn private runtime crash child");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "private runtime crash child did not publish its path"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let path = PathBuf::from(OsString::from_vec(
        fs::read(&ready).expect("read child runtime path"),
    ));
    assert!(path.exists());
    // SAFETY: child.id identifies the live subprocess created above.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGKILL) }, 0);
    child.wait().expect("reap crash child");
    let report = scavenge_private_runtime_orphans(&root).expect("reclaim crashed owner");
    assert_eq!(report.removed, 1);
    assert_eq!(report.retained, 0);
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn private_runtime_fd_cleanup_never_follows_symlink_or_hardlink_outside_root() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let outside = temp.path().join("outside");
    create_private_directory(&outside).expect("create outside directory");
    let marker = outside.join("marker");
    fs::write(&marker, "preserve\n").expect("write outside marker");
    let hardlink_target = outside.join("hardlink-target");
    fs::write(&hardlink_target, "preserve hardlink\n").expect("write hardlink target");

    let mut runtime =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::CandidateCapture)
            .expect("create stale runtime");
    let runtime_path = runtime.path().to_path_buf();
    symlink(&outside, runtime_path.join("escape")).expect("create escape symlink");
    fs::hard_link(&hardlink_target, runtime_path.join("hardlink"))
        .expect("create outside hardlink");
    drop(runtime.lease.take());
    let report = scavenge_private_runtime_orphans_with(
        &root,
        private_runtime_boot_id().expect("boot id").as_deref(),
        |_| Ok(None),
    )
    .expect("reclaim runtime containing links");
    assert_eq!(report.removed, 1);
    assert_eq!(
        fs::read_to_string(&marker).expect("outside marker"),
        "preserve\n"
    );
    assert_eq!(
        fs::read_to_string(&hardlink_target).expect("outside hardlink target"),
        "preserve hardlink\n"
    );

    let top_level = root.join(format!(
        "{}{}-14000-0",
        PrivateRuntimeKind::GhConfig.prefix(PrivateRuntimeLayout::Active),
        std::process::id()
    ));
    symlink(&outside, &top_level).expect("create top-level managed symlink");
    let report = scavenge_private_runtime_orphans(&root).expect("retain top-level symlink");
    assert_eq!(report.retained, 1);
    assert!(top_level.symlink_metadata().is_ok());
    assert!(marker.exists());
}

#[cfg(unix)]
#[test]
fn private_runtime_fd_cleanup_race_never_escapes_managed_directory() {
    use std::{
        os::unix::fs::symlink,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
    };

    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    let outside = temp.path().join("outside-race");
    create_private_directory(&outside).expect("create outside race directory");
    let marker = outside.join("marker");
    fs::write(&marker, "outside survives\n").expect("write outside race marker");

    let mut runtime =
        PrivateRuntimeDirectory::create_in_root(&root, PrivateRuntimeKind::CandidateCapture)
            .expect("create race runtime");
    let runtime_path = runtime.path().to_path_buf();
    let race = runtime_path.join("race");
    let holding = runtime_path.join("holding");
    create_private_directory(&race).expect("create raced child");
    fs::write(race.join("inside"), "inside\n").expect("write raced child content");
    drop(runtime.lease.take());

    let running = Arc::new(AtomicBool::new(true));
    let worker_running = Arc::clone(&running);
    let worker_outside = outside.clone();
    let worker = std::thread::spawn(move || {
        while worker_running.load(Ordering::Acquire) {
            if fs::rename(&race, &holding).is_ok() {
                if symlink(&worker_outside, &race).is_ok() {
                    std::thread::yield_now();
                    let _ = fs::remove_file(&race);
                }
                let _ = fs::rename(&holding, &race);
            } else {
                std::thread::yield_now();
            }
        }
    });
    let report = scavenge_private_runtime_orphans_with(
        &root,
        private_runtime_boot_id().expect("boot id").as_deref(),
        |_| Ok(None),
    )
    .expect("race cleanup remains bounded");
    running.store(false, Ordering::Release);
    worker.join().expect("join race worker");
    assert_eq!(report.removed + report.retained, 1);
    assert_eq!(
        fs::read_to_string(&marker).expect("outside race marker"),
        "outside survives\n"
    );
}

#[cfg(unix)]
#[test]
fn private_runtime_scan_entry_and_tree_depth_bounds_fail_before_deletion() {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };

    let temp = tempfile::tempdir().expect("tempdir");
    let root = private_runtime_test_root(&temp);
    for index in 0..=PRIVATE_RUNTIME_SCAN_MAX_DIRECTORIES {
        let path = root.join(format!(
            "{}{}-{}-0",
            PrivateRuntimeKind::CandidateCapture.prefix(PrivateRuntimeLayout::Active),
            std::process::id(),
            20_000 + index
        ));
        create_private_directory(&path).expect("create bounded scan fixture");
    }
    let error = scavenge_private_runtime_orphans(&root)
        .expect_err("managed directory count overflow must fail");
    assert!(error.to_string().contains("unbounded scavenging"));

    let tree_root = temp.path().join("tree");
    create_private_directory(&tree_root).expect("create bounded tree root");
    create_private_directory(&tree_root.join("child")).expect("create bounded child");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let tree = options.open(&tree_root).expect("open bounded tree");
    let device = tree.metadata().expect("tree metadata").dev() as libc::dev_t;
    let mut entries = 1;
    let error =
        validate_private_runtime_contents_unix(tree.as_raw_fd(), device, &mut entries, 1, 16, 0)
            .expect_err("entry overflow must fail before deletion");
    assert!(error.to_string().contains("bounded directory-entry limit"));
    assert!(tree_root.join("child").exists());

    let mut entries = 1;
    let error =
        validate_private_runtime_contents_unix(tree.as_raw_fd(), device, &mut entries, 16, 0, 0)
            .expect_err("depth overflow must fail before deletion");
    assert!(error.to_string().contains("depth limit"));
    assert!(tree_root.join("child").exists());
}

#[test]
fn parses_git_apply_paths_from_standard_errors() {
    let stderr = "\
error: patch failed: README.md:1
error: README.md: patch does not apply
error: src/lib.rs: does not match index
";

    assert_eq!(
        parse_git_apply_error_paths(stderr),
        vec![PathBuf::from("README.md"), PathBuf::from("src/lib.rs")]
    );
}

#[test]
fn localized_git_apply_messages_do_not_parse() {
    let stderr = "\
Fehler: Patch fehlgeschlagen: README.md:1
error: README.md: Patch lässt sich nicht anwenden
";
    assert!(parse_git_apply_error_paths(stderr).is_empty());
}

#[test]
fn isolated_git_environment_pins_c_locale() {
    let mut inherited = BTreeMap::from([
        ("LANG".to_string(), "de_DE.UTF-8".to_string()),
        ("LC_ALL".to_string(), "de_DE.UTF-8".to_string()),
        ("LC_CTYPE".to_string(), "de_DE.UTF-8".to_string()),
        ("LC_MESSAGES".to_string(), "de_DE.UTF-8".to_string()),
    ]);
    pin_parsed_git_locale(&mut inherited);
    assert_eq!(inherited.get("LC_ALL").map(String::as_str), Some("C"));
    assert_eq!(inherited.get("LANG").map(String::as_str), Some("C"));
    assert!(!inherited.contains_key("LC_CTYPE"));
    assert!(!inherited.contains_key("LC_MESSAGES"));

    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
    let environment = capture_git_environment(&repo_path).expect("capture git environment");
    assert_eq!(environment.get("LC_ALL").map(String::as_str), Some("C"));
    assert_eq!(environment.get("LANG").map(String::as_str), Some("C"));
}

#[cfg(unix)]
#[test]
fn isolated_git_workspace_profile_exposes_primary_common_dir() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repo");
    let repo = crate::git_repository::open(&repo_path).expect("open repo");
    let context = TemporaryIndex::create(repo.commondir()).expect("create isolated index");
    let common_dir = std::fs::canonicalize(repo.commondir()).expect("canonicalize commondir");
    let objects = std::fs::canonicalize(common_dir.join("objects")).expect("canonicalize objects");
    let profile =
        isolated_git_workspace_profile(&context, &repo_path).expect("isolated git profile");
    let visible = profile.visible_read_only_roots();
    assert!(
        visible.contains(&objects),
        "isolated git profile must expose the primary object store, got {visible:?}"
    );
    assert!(
        visible.contains(&common_dir),
        "isolated git profile must expose the primary Git common dir, got {visible:?}"
    );
    if let Ok(sensitive) = crate::artifacts::state_auth::sensitive_state_root(&common_dir) {
        assert!(
            profile.hidden_roots().contains(&sensitive),
            "isolated git profile must hide repository sensitive state"
        );
    }
}

#[test]
#[cfg(unix)]
fn isolated_git_profiles_reject_redirected_source_objects() -> Result<()> {
    use std::os::unix::fs::symlink;

    for redirect_before_initialization in [false, true] {
        let temp = tempfile::tempdir()?;
        let source = Repository::init(temp.path().join("source"))?;
        let other = Repository::init(temp.path().join("other"))?;
        let common = fs::canonicalize(source.commondir())?;
        let other_objects = fs::canonicalize(other.commondir().join("objects"))?;
        let directory = temp.path().join("isolated");
        create_private_directory(&directory)?;
        for name in ["maco", "maco-state-migration-v1"] {
            fs::create_dir(common.join(name))?;
        }
        let context = if redirect_before_initialization {
            None
        } else {
            Some(TemporaryIndex::initialize_existing(
                &directory, &common, None,
            )?)
        };
        fs::rename(common.join("objects"), common.join("original-objects"))?;
        symlink(&other_objects, common.join("objects"))?;
        if let Some(context) = context {
            for profile in [
                isolated_git_workspace_profile(
                    &context,
                    source.workdir().context("source worktree")?,
                ),
                isolated_git_workspace_profile_with_writable_worktree(
                    &context,
                    source.workdir().context("source worktree")?,
                ),
            ] {
                let error = profile
                    .err()
                    .context("redirected objects must reject the profile")?;
                assert!(error.to_string().contains("repository association"));
            }
        } else {
            let error = TemporaryIndex::initialize_existing(&directory, &common, None)
                .err()
                .context("redirected objects must reject index initialization")?;
            assert!(error
                .to_string()
                .contains("redirected source object directory"));
            assert!(!directory.join("objects").exists());
        }
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn candidate_validation_lease_requires_private_git_directory() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let kind = PrivateRuntimeKind::CandidateValidation;
    let directory = temp.path();
    let git_dir = directory.join(".git");
    assert_eq!(private_runtime_lease_is_held(directory, kind)?, None);

    let target = directory.join("target");
    create_private_directory(&target)?;
    symlink(&target, &git_dir)?;
    assert!(private_runtime_lease_is_held(directory, kind).is_err());
    fs::remove_file(&git_dir)?;

    fs::write(&git_dir, b"not a directory")?;
    assert!(private_runtime_lease_is_held(directory, kind).is_err());
    fs::remove_file(&git_dir)?;

    create_private_directory(&git_dir)?;
    fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o755))?;
    assert!(private_runtime_lease_is_held(directory, kind).is_err());
    Ok(())
}

#[test]
#[cfg(unix)]
fn exact_candidate_validation_keeps_the_lease_outside_the_snapshot() -> Result<()> {
    skip_without_containment!(ok);
    let temp = tempfile::tempdir()?;
    let (repo_path, agent) = create_semantic_merge_fixture(
        temp.path(),
        &[
            (".gitignore", "!/.mars-runtime-lease.lock\n"),
            ("README.md", "baseline\n"),
        ],
    );
    let lease_path = Path::new(PRIVATE_RUNTIME_LEASE_FILE);
    for (path, contents) in [
        ("README.md", "candidate\n"),
        (PRIVATE_RUNTIME_LEASE_FILE, "repository-owned content\n"),
    ] {
        fs::write(agent.path.join(path), contents)?;
        let preview = preview_merge_apply(semantic_preview_options(&repo_path, path))?;
        let sandbox = CandidateValidationSandbox::create_exact_with_local_git_options(
            &preview,
            MergeLocalGitOptions::default(),
        )?;
        assert_eq!(
            private_runtime_lease_is_held(sandbox.path(), PrivateRuntimeKind::CandidateValidation)?,
            Some(true)
        );
        let repo = crate::git_repository::open(sandbox.path())?;
        let tree = repo.find_tree(preview.candidate.snapshot_tree)?;
        if path == PRIVATE_RUNTIME_LEASE_FILE {
            let entry = tree.get_path(lease_path)?;
            assert_eq!(repo.find_blob(entry.id())?.content(), contents.as_bytes());
        } else {
            assert!(tree.get_path(lease_path).is_err());
            assert!(!sandbox.path().join(lease_path).exists());
            fs::write(agent.path.join(path), "baseline\n")?;
        }
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn isolated_candidate_git_profiles_mask_source_controls_not_disposable_index() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let repo = Repository::init(temp.path().join("source"))?;
    let common = fs::canonicalize(repo.commondir())?;
    let runtime =
        PrivateRuntimeDirectory::create(&common, PrivateRuntimeKind::CandidateValidation)?;
    let context = TemporaryIndex::create_in_managed(&runtime, &common)?;
    assert!(context.directory.join(PRIVATE_RUNTIME_LEASE_FILE).is_file());
    assert!(!runtime.path().join(PRIVATE_RUNTIME_LEASE_FILE).exists());
    for profile in [
        isolated_git_workspace_profile(&context, runtime.path())?,
        isolated_git_workspace_profile_with_writable_worktree(&context, runtime.path())?,
    ] {
        for name in ["maco", "maco-state-migration-v1"] {
            assert!(profile.hidden_roots().contains(&common.join(name)));
        }
        assert!(profile.hidden_roots().iter().all(|mask| {
            !mask.starts_with(&context.directory) && !context.directory.starts_with(mask)
        }));
        assert_eq!(
            profile.writable_artifact_roots(),
            std::slice::from_ref(&context.directory)
        );
    }
    Ok(())
}

#[test]
fn validation_reports_accept_external_and_summary_shapes() {
    let value = serde_json::json!({
        "agents": [
            {
                "id": "agent-a",
                "validation": [
                    {
                        "name": "unit",
                        "status": "failed",
                        "message": "tests failed",
                        "paths": ["src/lib.rs"]
                    }
                ]
            },
            {
                "id": "agent-b",
                "validation": [
                    {"name": "fmt", "status": "succeeded"}
                ]
            }
        ]
    });

    let reports = validation_reports_from_json_for_agent(&value, Some("agent-a"))
        .expect("parse agent validation reports");

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].name, "unit");
    assert_eq!(reports[0].status, ValidationStatus::Failed);
    assert_eq!(reports[0].message.as_deref(), Some("tests failed"));
    assert_eq!(reports[0].paths, vec![PathBuf::from("src/lib.rs")]);
}

#[test]
fn validation_reports_do_not_treat_agent_summary_as_validation() {
    let value = serde_json::json!({
        "agents": [
            {
                "id": "agent-a",
                "paths": ["README.md"],
                "command": "cargo test",
                "status": "succeeded"
            }
        ]
    });

    let reports = validation_reports_from_json_for_agent(&value, Some("agent-a"))
        .expect("parse empty validation reports");

    assert!(reports.is_empty());
}

#[test]
fn validation_check_uses_explicit_paths_for_failures() {
    let validation = validation_check(
        &[ValidationReport {
            name: "unit".to_string(),
            status: ValidationStatus::Failed,
            message: Some("failed".to_string()),
            paths: vec![PathBuf::from("src/lib.rs")],
        }],
        false,
    );

    assert_eq!(validation.status, SafetyCheckStatus::Failed);
    assert_eq!(validation.paths, vec![PathBuf::from("src/lib.rs")]);
}

#[test]
fn static_arbitration_runner_is_test_only_nongrant_and_does_not_spawn() {
    let digest = "2".repeat(64);
    let bytes = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "input_sha256": digest,
        "disposition": "escalated",
        "rationale": "static fake does not spawn",
        "candidate_patch": null,
    }))
    .expect("proposal JSON");
    let runner = StaticArbitrationRunner::from_bytes(bytes).expect("static runner");
    let result = runner
        .run(&ArbitrationRunnerRequest {
            prompt_path: PathBuf::from("prompt"),
            output_schema_path: PathBuf::from("schema"),
            output_last_message_path: PathBuf::from("output"),
            json_log_path: PathBuf::from("log"),
            neutral_worktree_path: PathBuf::from("neutral"),
            hidden_primary_root: PathBuf::from("primary"),
            run_id: "run-static-nongrant".to_string(),
            arbiter_id: "neutral-arbiter".to_string(),
            #[cfg(target_os = "linux")]
            reviewed_paths: Vec::new(),
        })
        .expect("static result");
    assert_eq!(result.execution.kind, "static_fake");
    assert!(!result.execution.trusted_local_boundary);
    assert!(result.execution.command.is_empty());
    assert_eq!(result.execution.exit_code, Some(0));
}

#[cfg(target_os = "linux")]
fn chmod_merge_control_roots(workspace: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for control_root in [".git", ".mars", ".mars-cache", ".codex", ".agents"] {
        let path = workspace.join(control_root);
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_merge_arbiter_fixture_agent(dir: &Path, marker: &Path, hold: bool) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let agent = dir.join("fixture-agent.sh");
    let body = if hold {
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '%s\\n%s\\n' \"$MARS_RUN_ID\" \"$MARS_TASK_ID\" > '{}/lifecycle-env'\nwhile [ ! -f '{}/provider-release' ]; do sleep 0.01; done\nexit 0\n",
            marker.display(),
            dir.display(),
            dir.display()
        )
    } else {
        format!(
            "#!/bin/sh\nwhile IFS= read -r _line; do\n    :\ndone\ntouch '{}'\nexit 0\n",
            marker.display()
        )
    };
    fs::write(&agent, body)?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
    Ok(fs::canonicalize(&agent)?)
}

#[cfg(target_os = "linux")]
fn prepared_merge_arbiter_command(
    run_id: &str,
    arbiter_id: &str,
    hold: bool,
) -> Result<(
    tempfile::TempDir,
    ExternalAgentCommand,
    PathBuf,
    PathBuf,
    PathBuf,
)> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let hidden_primary = temp.path().join("primary");
    let neutral = temp.path().join("neutral");
    git2::Repository::init(&hidden_primary)?;
    git2::Repository::init(&neutral)?;
    chmod_merge_control_roots(&hidden_primary)?;
    chmod_merge_control_roots(&neutral)?;
    let incoming = neutral.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let marker = neutral.join("child-process-started");
    let agent = write_merge_arbiter_fixture_agent(&neutral, &marker, hold)?;
    let prompt = hidden_primary.join("prompt.md");
    fs::write(&prompt, "fixture merge arbiter prompt\n")?;
    let schema = hidden_primary.join("arbitration-output.schema.json");
    fs::write(&schema, "{}\n")?;
    let request = ArbitrationRunnerRequest {
        prompt_path: prompt,
        output_schema_path: schema,
        output_last_message_path: incoming.join("proposal.json"),
        json_log_path: incoming.join("arbiter.jsonl"),
        neutral_worktree_path: neutral.clone(),
        hidden_primary_root: hidden_primary.clone(),
        run_id: run_id.to_string(),
        arbiter_id: arbiter_id.to_string(),
        reviewed_paths: Vec::new(),
    };
    let runner = ExternalArbitrationRunner {
        codex_bin: agent,
        timeout: Duration::from_secs(5),
        machine_global_config: hidden_primary.join("unused-machine-global.json"),
        machine_global_runtime_root_id: "runtime".to_string(),
    };
    let mut command = prepare_merge_arbiter_command(&runner, &request)?;
    command.machine_global_retention = None;
    command.output_schema = None;
    Ok((temp, command, marker, hidden_primary, neutral))
}

#[cfg(target_os = "linux")]
fn assert_merge_arbiter_sink_refused(
    report: &crate::external_agent::ExternalAgentRun,
    marker: &Path,
    cause: AssignmentProcessLaunchGrantError,
) {
    assert!(
        !marker.exists(),
        "merge arbiter process must not spawn: {:?}",
        report.error
    );
    assert!(!report.stdout.target_launch_attempted);
    assert!(
        report.error.as_deref().is_some_and(|error| {
            error.contains("assignment process launch grant failed closed")
                && error.contains(cause.cause_id())
        }),
        "unexpected merge arbiter process refusal: {:?}",
        report.error
    );
}

#[cfg(target_os = "linux")]
#[test]
fn matching_merge_arbiter_process_grant_launches_local_fixture_once_and_lists_canonical_auditor(
) -> Result<()> {
    use crate::agent_lifecycle::{AgentListFilter, AgentRegistry};
    use crate::external_agent::run_external_agent_nonpublishable_simulation;
    use std::time::Instant;

    let run_id = "run-merge-arbiter-fixture";
    let arbiter_id = "neutral-arbiter";
    let (temp, command, marker, hidden_primary, neutral) =
        prepared_merge_arbiter_command(run_id, arbiter_id, true)?;
    let _temp = temp;
    assert_eq!(
        command.assignment_process_launch_kind,
        Some(AssignmentProcessLaunchKind::MergeArbiter)
    );
    assert_eq!(
        command
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some(AgentRole::Auditor.as_str())
    );
    assert_eq!(command.model, None);
    assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
    assert_eq!(
        command.assignment_process_launch_duty.as_deref(),
        Some(MERGE_ARBITER_PROCESS_DUTY)
    );
    assert_eq!(
        command.program.file_name().and_then(|name| name.to_str()),
        Some("fixture-agent.sh")
    );
    let replay = command
        .assignment_process_launch_grant
        .clone()
        .expect("production helper must attach a merge-arbiter grant");
    assert_eq!(replay.kind(), AssignmentProcessLaunchKind::MergeArbiter);
    assert_eq!(replay.run_id(), run_id);
    assert_eq!(replay.subject(), arbiter_id);
    assert_eq!(replay.duty(), MERGE_ARBITER_PROCESS_DUTY);
    assert_eq!(replay.model(), None);

    let registry = AgentRegistry::open(&hidden_primary)?;
    let runner = std::thread::spawn({
        let command = command.clone();
        move || run_external_agent_nonpublishable_simulation(&command)
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let observed = (|| -> Result<Option<_>> {
        loop {
            if let Some(record) = registry
                .list(&AgentListFilter::default())?
                .into_iter()
                .next()
            {
                return Ok(Some(record));
            }
            if runner.is_finished() || Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    fs::write(neutral.join("provider-release"), b"")?;
    let report = runner
        .join()
        .map_err(|_| anyhow!("merge arbiter fixture runner thread panicked"))?;
    let record = observed?.context("merge arbiter auditor lifecycle was not observable")?;
    assert!(
        report.simulation_succeeded(),
        "unexpected merge arbiter fixture report: {report:#?}"
    );
    assert_eq!(report.exit_code, Some(0));
    assert!(report.stdout.target_launch_attempted);
    assert!(marker.exists());
    assert_eq!(record.role, AgentRole::Auditor.as_str());
    assert_eq!(record.run_id, run_id);
    assert_eq!(record.task_id, arbiter_id);
    assert_eq!(record.repo, hidden_primary);
    assert_eq!(
        fs::read_to_string(neutral.join("lifecycle-env"))?,
        format!("{run_id}\n{arbiter_id}\n")
    );
    assert!(registry.list(&AgentListFilter::default())?.is_empty());

    let (temp_replay, mut replay_command, replay_marker, _, _) =
        prepared_merge_arbiter_command(run_id, arbiter_id, false)?;
    let _temp_replay = temp_replay;
    replay_command.assignment_process_launch_grant = Some(replay);
    let replay_report = run_external_agent_nonpublishable_simulation(&replay_command);
    assert_merge_arbiter_sink_refused(
        &replay_report,
        &replay_marker,
        AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn merge_arbiter_process_grant_missing_wrong_kind_identity_duty_model_replay_fail_closed(
) -> Result<()> {
    use crate::external_agent::run_external_agent_nonpublishable_simulation;
    use crate::mutation_taxonomy::CONSULTANT_PROCESS_DUTY;

    let (temp, command, marker, _hidden_primary, _neutral) =
        prepared_merge_arbiter_command("run-merge-arbiter-refuse", "neutral-arbiter", false)?;
    let _temp = temp;
    let grant = command
        .assignment_process_launch_grant
        .clone()
        .expect("production helper must attach a merge-arbiter grant");

    let mut missing = command.clone();
    missing.assignment_process_launch_grant = None;
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&missing),
        &marker,
        AssignmentProcessLaunchGrantError::MissingGrant,
    );

    let mut missing_kind = command.clone();
    missing_kind.assignment_process_launch_kind = None;
    missing_kind.assignment_process_launch_grant = None;
    assert!(missing_kind.assignment_process_launch_kind.is_none());
    assert!(missing_kind.assignment_process_launch_grant.is_none());
    assert_eq!(
        missing_kind.invocation,
        ExternalAgentInvocation::CodexSupervisor
    );

    let mut wrong_kind = command.clone();
    wrong_kind.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::ConsultCodex);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&wrong_kind),
        &marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let mut inbox_kind = command.clone();
    inbox_kind.assignment_process_launch_kind =
        Some(AssignmentProcessLaunchKind::InboxIndependentAuditor);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&inbox_kind),
        &marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let mut parent_kind = command.clone();
    parent_kind.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::ParentAuditor);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&parent_kind),
        &marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let mut child_kind = command.clone();
    child_kind.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::AssignmentChild);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&child_kind),
        &marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let mut wrong_identity = command.clone();
    if let Some(identity) = &mut wrong_identity.agent_lifecycle {
        identity.task_id = "other-arbiter".to_string();
    }
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&wrong_identity),
        &marker,
        AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let mut wrong_duty = command.clone();
    wrong_duty.assignment_process_launch_duty = Some(CONSULTANT_PROCESS_DUTY.to_string());
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&wrong_duty),
        &marker,
        AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let mut wrong_model = command.clone();
    wrong_model.model = Some("gpt-5.6-sol".to_string());
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&wrong_model),
        &marker,
        AssignmentProcessLaunchGrantError::IdentityMismatch,
    );

    let matching = run_external_agent_nonpublishable_simulation(&command);
    assert_eq!(matching.error, None, "{matching:?}");
    assert_eq!(matching.exit_code, Some(0));
    assert!(matching.stdout.target_launch_attempted);
    assert!(marker.exists());

    let (temp_replay, mut replay_command, replay_marker, _, _) =
        prepared_merge_arbiter_command("run-merge-arbiter-refuse", "neutral-arbiter", false)?;
    let _temp_replay = temp_replay;
    replay_command.assignment_process_launch_grant = Some(grant);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&replay_command),
        &replay_marker,
        AssignmentProcessLaunchGrantError::AlreadyConsumed,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn merge_arbiter_generic_writable_worker_masquerade_and_consultant_invocation_refuse() -> Result<()>
{
    use crate::external_agent::run_external_agent_nonpublishable_simulation;
    use crate::mutation_taxonomy::{
        admit_consult_codex_process_intent, admit_merge_arbiter_process_intent,
        CONSULTANT_PROCESS_DUTY,
    };
    use std::os::unix::fs::PermissionsExt;

    let run_id = "run-merge-arbiter-masquerade";
    let arbiter_id = "neutral-arbiter";
    let (temp, merge_command, _marker, hidden_primary, neutral) =
        prepared_merge_arbiter_command(run_id, arbiter_id, false)?;
    let _temp = temp;
    let merge_grant = admit_merge_arbiter_process_intent(
        run_id,
        arbiter_id,
        MERGE_ARBITER_PROCESS_LAUNCH_ATTEMPT,
        Path::new("codex"),
        None,
        MERGE_ARBITER_PROCESS_DUTY,
    )?;

    let worker_incoming = neutral.join("worker-incoming");
    fs::create_dir_all(&worker_incoming)?;
    fs::set_permissions(&worker_incoming, fs::Permissions::from_mode(0o700))?;
    let worker_marker = neutral.join("worker-started");
    let worker = ExternalAgentCommand::codex(
        &merge_command.program,
        &neutral,
        hidden_primary.join("prompt.md"),
        worker_incoming.join("events.jsonl"),
        worker_incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_agent_lifecycle(
        &hidden_primary,
        AgentRole::Worker.as_str(),
        run_id,
        arbiter_id,
    )
    .with_assignment_process_launch(AssignmentProcessLaunchKind::MergeArbiter, merge_grant);
    assert_eq!(worker.invocation, ExternalAgentInvocation::CodexSupervisor);
    assert_eq!(worker.workspace_access, WorkspaceAccess::ReadWrite);
    assert_eq!(
        worker
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str()),
        Some(AgentRole::Worker.as_str())
    );
    assert!(worker.hidden_roots.is_empty());
    assert_eq!(
        worker
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.run_id.as_str()),
        Some(run_id)
    );
    assert_eq!(
        worker
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.task_id.as_str()),
        Some(arbiter_id)
    );
    assert_eq!(
        worker.assignment_process_launch_duty.as_deref(),
        Some(MERGE_ARBITER_PROCESS_DUTY)
    );
    assert_eq!(worker.model, None);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&worker),
        &worker_marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let consultant_grant = admit_merge_arbiter_process_intent(
        run_id,
        arbiter_id,
        MERGE_ARBITER_PROCESS_LAUNCH_ATTEMPT,
        Path::new("codex"),
        None,
        MERGE_ARBITER_PROCESS_DUTY,
    )?;
    let consultant_incoming = neutral.join("consultant-incoming");
    fs::create_dir_all(&consultant_incoming)?;
    fs::set_permissions(&consultant_incoming, fs::Permissions::from_mode(0o700))?;
    let consultant_marker = neutral.join("consultant-started");
    let consultant = ExternalAgentCommand::codex_read_only_consultant(
        &merge_command.program,
        &neutral,
        hidden_primary.join("prompt.md"),
        consultant_incoming.join("events.jsonl"),
        consultant_incoming.join("last-message.txt"),
        Duration::from_secs(5),
    )
    .with_hidden_root(&hidden_primary)
    .with_agent_lifecycle(
        &hidden_primary,
        AgentRole::Auditor.as_str(),
        run_id,
        arbiter_id,
    )
    .with_assignment_process_launch(AssignmentProcessLaunchKind::MergeArbiter, consultant_grant);
    assert_eq!(
        consultant.invocation,
        ExternalAgentInvocation::CodexConsultant
    );
    assert_eq!(consultant.workspace_access, WorkspaceAccess::ReadOnly);
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&consultant),
        &consultant_marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );

    let consult_kind_grant = admit_consult_codex_process_intent(
        run_id,
        arbiter_id,
        MERGE_ARBITER_PROCESS_LAUNCH_ATTEMPT,
        Path::new("codex"),
        None,
        CONSULTANT_PROCESS_DUTY,
    )?;
    let mut consult_kind_on_merge = merge_command.clone();
    consult_kind_on_merge = consult_kind_on_merge.with_assignment_process_launch(
        AssignmentProcessLaunchKind::ConsultCodex,
        consult_kind_grant,
    );
    assert_merge_arbiter_sink_refused(
        &run_external_agent_nonpublishable_simulation(&consult_kind_on_merge),
        &worker_marker,
        AssignmentProcessLaunchGrantError::KindMismatch,
    );
    Ok(())
}

mod required_network_direct_cancellation_tests {
    use super::*;
    use crate::process_runner::ProcessCancellation;
    use std::collections::BTreeMap;

    #[test]
    fn network_direct_cancellable_matches_validation_failure_of_non_cancellable() {
        let temp = tempfile::tempdir().expect("tempdir");
        let profile = TrustedFixedNetworkProfile::read_write(temp.path())
            .with_resource_limits(Default::default());
        let program = PathBuf::from("/usr/bin/git");
        let args = Vec::new();
        let environment = BTreeMap::new();
        let err_direct = run_required_network_direct(
            "",
            program.clone(),
            args.clone(),
            temp.path(),
            environment.clone(),
            StdinMode::Null,
            Duration::from_secs(1),
            1024,
            0,
            profile.clone(),
        )
        .expect_err("empty label");
        let cancellation = ProcessCancellation::new();
        let err_cancellable = run_required_network_direct_cancellable(
            "",
            program,
            args,
            temp.path(),
            environment,
            StdinMode::Null,
            Duration::from_secs(1),
            1024,
            0,
            profile,
            &cancellation,
        )
        .expect_err("empty label");
        assert_eq!(err_direct.to_string(), err_cancellable.to_string());
    }

    #[cfg(unix)]
    #[test]
    fn required_direct_cancellable_honours_pre_spawn_cancellation() {
        let temp = tempfile::tempdir().expect("tempdir");
        crate::test_git::fixture_git_command(temp.path())
            .args(["init"])
            .status()
            .expect("git init");
        let profile = StrictOfflineWorkspaceProfile::read_write(temp.path());
        let environment = capture_git_environment(temp.path()).expect("git environment");
        let cancellation = ProcessCancellation::new();
        cancellation.cancel();
        let error = run_required_direct_with_profile(
            "cancelled required direct",
            resolve_trusted_executable("git").expect("trusted git"),
            vec![OsString::from("--version")],
            temp.path(),
            environment,
            StdinMode::Null,
            Duration::from_secs(5),
            1024,
            0,
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
            SideEffectConfinementProfileKind::StrictOfflineWorkspace,
            None,
            Some(&cancellation),
        )
        .expect_err("cancelled before spawn");
        assert!(
            error.to_string().to_ascii_lowercase().contains("cancel"),
            "{error}"
        );
    }

    #[cfg(target_os = "linux")]
    mod network_direct_cancellable_flock_fixture {
        use super::*;
        use crate::process_runner::ProcessCancellation;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        const POLL_INTERVAL: Duration = Duration::from_millis(10);
        const READY_BOUND: Duration = Duration::from_secs(30);
        const CLEANUP_BOUND: Duration = Duration::from_secs(10);

        enum NonblockingFlock {
            Acquired,
            WouldBlock,
        }

        fn open_liveness_lock_fd(path: &Path) -> std::io::Result<fs::File> {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
        }

        fn try_nonblocking_exclusive_flock(
            file: &fs::File,
        ) -> Result<NonblockingFlock, std::io::Error> {
            // SAFETY: flock operates on this live owned descriptor and does not access memory.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(NonblockingFlock::Acquired);
            }
            let error = std::io::Error::last_os_error();
            let code = error.raw_os_error();
            if code == Some(libc::EWOULDBLOCK) || code == Some(libc::EAGAIN) {
                return Ok(NonblockingFlock::WouldBlock);
            }
            Err(error)
        }

        fn unlock_flock(file: &fs::File) {
            // SAFETY: unlocking this live descriptor is advisory cleanup; closing also releases it.
            let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        }

        fn descendant_ready_observed(path: &Path) -> bool {
            fs::read(path)
                .map(|bytes| bytes == b"R" || bytes == b"R\n")
                .unwrap_or(false)
        }

        fn assert_descendant_holds_exclusive_lock(file: &fs::File, path: &Path) {
            match try_nonblocking_exclusive_flock(file) {
                Ok(NonblockingFlock::WouldBlock) => {}
                Ok(NonblockingFlock::Acquired) => {
                    unlock_flock(file);
                    panic!(
                        "descendant did not hold exclusive flock on {} before cancellation",
                        path.display()
                    );
                }
                Err(error) => panic!("nonblocking flock on {}: {error}", path.display()),
            }
        }

        fn assert_post_join_lock_released(file: &fs::File, path: &Path) {
            match try_nonblocking_exclusive_flock(file) {
                Ok(NonblockingFlock::Acquired) => unlock_flock(file),
                Ok(NonblockingFlock::WouldBlock) => panic!(
                    "setsid descendant still holds exclusive flock on {} after runner join",
                    path.display()
                ),
                Err(error) => panic!(
                    "nonblocking flock on {} after runner join: {error}",
                    path.display()
                ),
            }
        }

        /// Unwind cleanup only: never panic; report errors without masking the original failure.
        fn wait_lock_released_bounded(
            path: &Path,
            deadline: std::time::Instant,
        ) -> Result<(), String> {
            while std::time::Instant::now() < deadline {
                match open_liveness_lock_fd(path) {
                    Ok(file) => match try_nonblocking_exclusive_flock(&file) {
                        Ok(NonblockingFlock::Acquired) => {
                            unlock_flock(&file);
                            return Ok(());
                        }
                        Ok(NonblockingFlock::WouldBlock) => {}
                        Err(error) => return Err(error.to_string()),
                    },
                    Err(error) => return Err(error.to_string()),
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err("timed out waiting for descendant flock release during emergency cleanup".into())
        }

        struct EmergencyReleaseGuard {
            emergency_file: PathBuf,
            liveness_file: PathBuf,
            proof_complete: bool,
        }

        impl EmergencyReleaseGuard {
            fn new(emergency_file: PathBuf, liveness_file: PathBuf) -> Self {
                Self {
                    emergency_file,
                    liveness_file,
                    proof_complete: false,
                }
            }

            fn mark_proof_complete(&mut self) {
                self.proof_complete = true;
            }
        }

        impl Drop for EmergencyReleaseGuard {
            fn drop(&mut self) {
                if self.proof_complete {
                    return;
                }
                let release_err = fs::write(&self.emergency_file, b"go\n").err();
                let lock_err = wait_lock_released_bounded(
                    &self.liveness_file,
                    std::time::Instant::now() + CLEANUP_BOUND,
                )
                .err();
                if release_err.is_some() || lock_err.is_some() {
                    eprintln!(
                        "network cancellable fixture emergency cleanup: release={release_err:?} flock={lock_err:?}"
                    );
                }
            }
        }

        struct OwnedRunner {
            cancellation: ProcessCancellation,
            worker: Option<std::thread::JoinHandle<Result<RequiredCommandOutput>>>,
        }

        impl Drop for OwnedRunner {
            fn drop(&mut self) {
                self.cancellation.cancel();
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
            }
        }

        #[test]
        fn required_network_direct_cancellable_cleans_setsid_descendant_after_post_spawn_cancel() {
            let temp = tempfile::tempdir().expect("tempdir");
            let liveness_file = temp.path().join("descendant-liveness");
            write_private_file(&liveness_file, b"").expect("liveness file");
            let descendant_ready_marker = temp.path().join("descendant-ready");
            let emergency_file = temp.path().join("emergency-release");
            let mut emergency_guard =
                EmergencyReleaseGuard::new(emergency_file.clone(), liveness_file.clone());

            crate::test_git::fixture_git_command(temp.path())
                .args(["init"])
                .status()
                .expect("git init");
            let global_config = temp.path().join("global-config");
            write_private_file(&global_config, b"").expect("global config");
            let mut environment = minimal_network_environment().expect("network environment");
            environment.insert(
                "GIT_CONFIG_GLOBAL".to_string(),
                global_config.to_string_lossy().into_owned(),
            );
            let profile = TrustedFixedNetworkProfile::read_write(temp.path())
                .with_resource_limits(Default::default());

            let parent_ready = temp.path().join("child-ready");
            let script = temp.path().join("cancellable-network-fixture.sh");
            write_private_file(
                &script,
                format!(
                    "#!/bin/sh\n\
setsid sh -c 'exec 3<>\"{liveness}\"; flock -x 3 || exit 1; printf R >\"{descendant_ready_marker}\"; while [ ! -e \"{emergency}\" ]; do sleep 0.01; done' &\n\
touch \"{parent_ready}\"\n\
trap '' TERM\n\
while :; do sleep 1; done\n",
                    liveness = liveness_file.display(),
                    descendant_ready_marker = descendant_ready_marker.display(),
                    emergency = emergency_file.display(),
                    parent_ready = parent_ready.display(),
                )
                .as_bytes(),
            )
            .expect("write network cancellation fixture");
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
                .expect("fixture executable");

            let cancellation = ProcessCancellation::new();
            let program = resolve_trusted_executable("git").expect("trusted git");
            let args = vec![
                OsString::from("-c"),
                OsString::from(format!(
                    "alias.mars-network-cancel=!{}",
                    script.to_string_lossy()
                )),
                OsString::from("mars-network-cancel"),
            ];
            let workdir = temp.path().to_path_buf();
            let worker_cancellation = cancellation.clone();
            let worker = std::thread::spawn(move || {
                run_required_network_direct_cancellable(
                    "trusted network cancellable regression",
                    program,
                    args,
                    &workdir,
                    environment,
                    StdinMode::Null,
                    Duration::from_secs(60),
                    4096,
                    0,
                    profile,
                    &worker_cancellation,
                )
            });

            let mut owned = OwnedRunner {
                cancellation,
                worker: Some(worker),
            };

            let ready_deadline = std::time::Instant::now() + READY_BOUND;
            while std::time::Instant::now() < ready_deadline
                && !(parent_ready.exists() && descendant_ready_observed(&descendant_ready_marker))
                && !owned
                    .worker
                    .as_ref()
                    .is_some_and(std::thread::JoinHandle::is_finished)
            {
                std::thread::sleep(POLL_INTERVAL);
            }
            let descendant_ready = descendant_ready_observed(&descendant_ready_marker);
            if !parent_ready.exists() || !descendant_ready {
                owned.cancellation.cancel();
                let result = owned.worker.take().expect("runner thread").join();
                panic!(
                    "network cancellation fixture not ready: parent={} descendant={descendant_ready}; runner={result:?}",
                    parent_ready.exists()
                );
            }

            let lock_probe = open_liveness_lock_fd(&liveness_file).unwrap_or_else(|error| {
                panic!("open liveness lock {}: {error}", liveness_file.display())
            });
            assert_descendant_holds_exclusive_lock(&lock_probe, &liveness_file);

            owned.cancellation.cancel();
            let join_started = std::time::Instant::now();
            let result = owned
                .worker
                .take()
                .expect("runner thread")
                .join()
                .expect("runner thread panicked");
            let error = result.expect_err("post-spawn cancellation must fail closed");
            let message = error.to_string();
            assert!(
                message
                    .starts_with("trusted network cancellable regression process cleanup failed:")
                    && message.contains("cancelled by its run supervisor"),
                "{error}"
            );
            assert!(
                join_started.elapsed() < READY_BOUND,
                "runner join exceeded bound after cancellation: {:?}",
                join_started.elapsed()
            );

            let post_join_lock = open_liveness_lock_fd(&liveness_file).unwrap_or_else(|error| {
                panic!("open liveness lock {}: {error}", liveness_file.display())
            });
            assert_post_join_lock_released(&post_join_lock, &liveness_file);
            emergency_guard.mark_proof_complete();
        }
    }
}

#[test]
fn arbitration_error_scratch_cleanup_requires_classified_quiescence() -> Result<()> {
    struct FailingRunner {
        quiescence: Option<bool>,
        scratch: Mutex<Option<PathBuf>>,
    }
    impl ArbitrationRunner for FailingRunner {
        fn run(&self, request: &ArbitrationRunnerRequest) -> Result<ArbitrationRunnerResult> {
            let scratch = request
                .output_last_message_path
                .parent()
                .unwrap()
                .to_path_buf();
            fs::write(
                scratch.join("possible-writer-output"),
                b"retained failure evidence",
            )?;
            *self.scratch.lock().unwrap() = Some(scratch);
            let error = anyhow!("injected runner failure");
            match self.quiescence {
                Some(scratch_quiescent) => {
                    Err(error.context(ArbitrationRunnerFailure { scratch_quiescent }))
                }
                None => Err(error),
            }
        }
    }
    for (run_id, quiescence, retained) in [
        ("scratch-unknown", None, true),
        ("scratch-not-quiescent", Some(false), true),
        ("scratch-quiescent", Some(true), false),
    ] {
        let temp = tempfile::tempdir()?;
        WorktreeManager::init_repository(temp.path(), "main")?;
        let prepared = fake_arbitration_prepared(
            temp.path(),
            [
                ArbitrationSide::Agent {
                    id: "agent-a".to_string(),
                },
                ArbitrationSide::Agent {
                    id: "agent-b".to_string(),
                },
            ],
            [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
        );
        fs::create_dir(&prepared.input.neutral_worktree.path)?;
        let neutral_marker = prepared
            .input
            .neutral_worktree
            .path
            .join("preserved-neutral");
        fs::write(&neutral_marker, b"neutral state")?;
        let environment = FakeArbitrationEnvironment {
            prepared,
            candidate_diff: ARBITRATION_PATCH_BOTH.to_vec(),
            validation_status: ValidationStatus::Passed,
        };
        let runner = FailingRunner {
            quiescence,
            scratch: Mutex::new(None),
        };
        let error = arbitrate_merge_with_environment(
            fake_arbitration_options(temp.path(), run_id),
            &runner,
            &environment,
        )
        .expect_err("runner failure cannot produce arbitration acceptance");
        assert!(
            error.to_string().contains("injected runner failure")
                || error
                    .chain()
                    .any(|cause| cause.to_string() == "injected runner failure")
        );
        let scratch = runner
            .scratch
            .lock()
            .unwrap()
            .clone()
            .expect("runner reached incoming scratch");
        assert_eq!(scratch.exists(), retained, "{run_id}");
        assert_eq!(
            scratch.join("possible-writer-output").exists(),
            retained,
            "{run_id}"
        );
        assert_eq!(fs::read(neutral_marker)?, b"neutral state");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn selected_merge_review_fixture(
    repo: &Path,
) -> (ExternalArbitrationRunner, ArbitrationRunnerRequest) {
    (
        ExternalArbitrationRunner {
            codex_bin: PathBuf::from("unlaunchable-merge-review-sentinel"),
            timeout: Duration::from_secs(17),
            machine_global_config: repo.join("unused-machine-global.json"),
            machine_global_runtime_root_id: "fixture-runtime".to_string(),
        },
        ArbitrationRunnerRequest {
            prompt_path: repo.join("prompt.md"),
            output_schema_path: repo.join("schema.json"),
            output_last_message_path: repo.join("incoming/proposal.json"),
            json_log_path: repo.join("incoming/arbiter.jsonl"),
            neutral_worktree_path: repo.join("neutral"),
            hidden_primary_root: repo.to_path_buf(),
            run_id: "fresh-selected-merge-review".to_string(),
            arbiter_id: "neutral-review-auditor".to_string(),
            reviewed_paths: vec![PathBuf::from("shared.txt")],
        },
    )
}

#[cfg(target_os = "linux")]
#[test]
fn selected_merge_review_plan_and_empty_account_catalog_refuse_without_authority() -> Result<()> {
    use crate::selection::routing_policy::{
        bind_routing_policy, load_routing_policy, validate_selected_launch,
    };
    use crate::supervise::{SupervisorAdmissionConfig, SupervisorAdmissionPolicyInput};
    let temp = tempfile::tempdir()?;
    WorktreeManager::init_repository(temp.path(), "main")?;
    let (runner, request) = selected_merge_review_fixture(temp.path());
    let plan = merge_arbiter_selection_plan(&runner, &request)?;
    assert!(plan.task.contains(&request.run_id));
    assert!(plan.task.contains("both source proposals"));
    assert_eq!(plan.child_timeout_seconds, runner.timeout.as_secs());
    assert_eq!(plan.assignments.len(), 1);
    assert_eq!(plan.assignments[0].id, request.arbiter_id);
    assert_eq!(plan.assignments[0].role, AgentRole::Auditor);
    assert!(plan.role_models.is_empty());
    let frozen = load_routing_policy(temp.path())?;
    let _policy = bind_routing_policy(Some(frozen.clone()))?;
    let assessment = merge_arbiter_task_assessment(&plan, &frozen)?;
    let admission = SupervisorAdmissionPolicyInput::resolve(
        temp.path(),
        1,
        SupervisorAdmissionConfig::default(),
        SupervisorAdmissionConfig::default(),
    )?;
    let objective = crate::objective_profile::resolve_objective_profile(temp.path(), None)?;
    let error = crate::supervise::select_account_review_auditor_with_assessment(
        &plan,
        &frozen,
        &[],
        &admission,
        &objective,
        Some(&assessment),
    )
    .expect_err("empty account catalog must refuse before selection");
    let expected =
        "normal intake requires a selected account with observed supported model/effort metadata";
    assert!(error.chain().any(|cause| cause.to_string() == expected));
    assert!(validate_selected_launch(
        AgentRole::Auditor.as_str(),
        "unselected-runtime",
        "unselected-model",
        "unselected-effort",
    )
    .is_err());
    assert!(!request.output_last_message_path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn selected_merge_review_assessment_uses_declared_task_and_source_scope() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let prepared = fake_arbitration_prepared(
        temp.path(),
        [ArbitrationSide::Primary, ArbitrationSide::Primary],
        [ARBITRATION_PATCH_A.to_vec(), ARBITRATION_PATCH_B.to_vec()],
    );
    let (runner, mut request) = selected_merge_review_fixture(temp.path());
    request.reviewed_paths = arbitration_candidate_scope(&prepared.input.sides)?;
    let plan = merge_arbiter_selection_plan(&runner, &request)?;
    assert_eq!(plan.assignments[0].assigned_paths, request.reviewed_paths);
    let frozen = crate::selection::routing_policy::load_routing_policy(temp.path())?;
    let assessment = merge_arbiter_task_assessment(&plan, &frozen)?;
    assessment.validate_for_task(&frozen, &plan.task)?;
    assert_eq!(assessment.features.scope_paths, 1);
    assert_eq!(assessment.policy_sha256, frozen.sha256);
    assert!(assessment
        .validate_for_task(&frozen, &format!("{} changed", plan.task))
        .is_err());
    let mut foreign = frozen.clone();
    foreign.policy.unknown_access_policy =
        crate::selection::routing_policy::UnknownAccessPolicy::Reject;
    foreign.sha256 = sha256_hex(&serde_json::to_vec(&foreign.policy)?);
    assert!(assessment.validate_for_task(&foreign, &plan.task).is_err());
    for scope in [Vec::new(), vec![PathBuf::from("../escape")]] {
        request.reviewed_paths = scope;
        let invalid = merge_arbiter_selection_plan(&runner, &request)?;
        assert!(merge_arbiter_task_assessment(&invalid, &frozen).is_err());
    }
    assert!(!request.output_last_message_path.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn selected_merge_shared_completion_refuses_public_success_and_retains_original_error() -> Result<()>
{
    use crate::external_agent::{CapturedOutput, ExternalAgentRun, ExternalProgramTrust};
    let temp = tempfile::tempdir()?;
    let (runner, request) = selected_merge_review_fixture(temp.path());
    let command = prepare_merge_arbiter_command(&runner, &request)?;
    let mut run = ExternalAgentRun {
        command: vec!["public-success-claim".to_string()],
        cwd: command.cwd.clone(),
        timeout_seconds: 17,
        exit_code: Some(0),
        duration_ms: 1,
        timed_out: false,
        process_tree: None,
        side_effects: None,
        publishable: true,
        program_trust: ExternalProgramTrust::ExplicitCustom,
        codex_permissions: None,
        stdout: CapturedOutput::default(),
        stderr: CapturedOutput::default(),
        error: Some("original synthetic runtime refusal".to_string()),
        output_last_message: Some(b"{}".to_vec()),
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        cursor_managed_parent_evidence: None,
        codex_parent_evidence: None,
    };
    run.stdout.target_launch_attempted = true;
    let error = qualified_selected_merge_output(&run, &command)
        .expect_err("public success cannot qualify held merge output");
    assert!(error.chain().any(|cause| cause
        .to_string()
        .contains("selected merge authority missing")));
    assert!(error.chain().any(|cause| cause
        .to_string()
        .contains("original synthetic runtime refusal")));
    assert!(
        !error
            .downcast_ref::<ArbitrationRunnerFailure>()
            .context("missing settlement classification")?
            .scratch_quiescent
    );
    let restored: ExternalAgentRun = serde_json::from_value(serde_json::to_value(&run)?)?;
    assert!(qualified_selected_merge_output(&restored, &command).is_err());
    Ok(())
}
