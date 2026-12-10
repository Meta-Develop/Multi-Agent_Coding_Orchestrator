//! Explicit tracked code/test scope backed by an operator-owned validation policy.
//! Declarations are never successful execution evidence. Only the parent runs checks.
use super::*;
use crate::safe_state::BoundedRegularReader;
use anyhow::ensure;
use std::time::Instant;

const PREFIX: &str = "mars-preclaim-v1:";
const KIND: &str = "bounded_code_change";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub kind: String,
    pub version: u32,
    pub paths: Vec<String>,
    pub verification_target: String,
    pub task: String,
    pub command_sha256: String,
    pub validation_policy: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AssignmentBinding {
    id: String,
    phase: AssignmentPhase,
    role: AgentRole,
    role_category: RoleCategory,
    task_sha256: String,
}

impl AssignmentBinding {
    fn from_assignment(a: &OrchestratorAssignment) -> Result<Self> {
        Ok(Self {
            id: a.id.clone(),
            phase: a.phase,
            role: a.role,
            role_category: a
                .role_category
                .context("bounded change requires an explicit role category")?,
            task_sha256: digest(
                a.task
                    .as_deref()
                    .context("bounded change task is missing")?
                    .as_bytes(),
            ),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Contract {
    pub paths: Vec<String>,
    pub verification_target: String,
    pub base_head: String,
    pub base_tree: String,
    pub validation_policy: PathBuf,
    pub policy_sha256: String,
    pub command_sha256: String,
    pub argv: Vec<String>,
    pub executable_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_dependencies: Option<crate::merge::held_out::CargoDependencies>,
    execution_assignment: AssignmentBinding,
    planning_assignment: Option<AssignmentBinding>,
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    commands: Vec<String>,
    #[serde(default)]
    cargo_dependencies: Option<crate::merge::held_out::CargoDependencies>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct CheckReceipt {
    version: u32,
    run_id: String,
    contract_sha256: String,
    candidate: CandidateValidationBinding,
    candidate_revalidated: bool,
    observation: crate::merge::held_out::CommandObservation,
}

fn digest(bytes: &[u8]) -> String {
    crate::artifacts::state_auth::sha256_hex(bytes)
}

fn exact_paths(paths: &[String], target: &str) -> Result<()> {
    ensure!(
        !paths.is_empty() && paths.len() <= 3,
        "bounded code change requires 1 to 3 existing tracked files"
    );
    let mut unique = BTreeSet::new();
    for path in paths {
        ensure!(
            !path.is_empty()
                && path.len() <= 1024
                && path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_./-".contains(&c))
                && path
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != ".." && !p.starts_with('.'))
                && unique.insert(path),
            "bounded code change requires distinct canonical non-hidden paths"
        );
    }
    ensure!(
        paths.iter().any(|p| p == target),
        "bounded check target must be in the proposed files"
    );
    Ok(())
}

// Deliberately narrow adapters. Neither prose nor a shell parser chooses a program.
#[cfg(unix)]
fn adapter(command: &str, target: &str) -> Result<Vec<String>> {
    ensure!(
        command.len() <= 4096 && command.is_ascii(),
        "unsupported bounded check command"
    );
    let argv = command.split(' ').map(str::to_string).collect::<Vec<_>>();
    ensure!(
        argv.iter().all(|s| !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_./:-".contains(&c))),
        "bounded check requires simple direct argv; shell syntax is unsupported"
    );
    let program = Path::new(argv.first().context("missing bounded check command")?);
    ensure!(
        program.is_absolute(),
        "bounded check executable must be an absolute operator-approved path"
    );
    let name = program
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    let target_module = Path::new(target)
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or_default();
    let cargo_filter = name == "cargo"
        && argv.len() == 6
        && argv[1..5] == ["test", "--offline", "--locked", "--lib"]
        && !argv[5].starts_with('-')
        && argv[5].contains("::")
        && argv[5].split("::").all(|part| {
            !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
        && argv[5]
            .split("::")
            .any(|part| part == target_module || part == format!("{target_module}_tests"))
        && target.ends_with(".rs");
    let python = (name == "python3"
        || name
            .strip_prefix("python3.")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())))
        && argv.len() == 4
        && argv[1] == "-I"
        && argv[2] == "-B"
        && argv[3] == target
        && target.ends_with(".py");
    ensure!(cargo_filter || python, "unsupported bounded check: use absolute cargo test --offline --locked --lib <module::filter> or absolute Python3 -I -B <exact target.py>");
    Ok(argv)
}

type PolicyIdentity = (
    String,
    Vec<String>,
    String,
    Option<crate::merge::held_out::CargoDependencies>,
);

#[cfg(not(unix))]
fn policy(
    _repo: &Path,
    _path: &Path,
    _command_sha256: &str,
    _target: &str,
) -> Result<PolicyIdentity> {
    bail!("bounded code change policy identity is unsupported on this host; no check can be authorized")
}

#[cfg(unix)]
fn policy(repo: &Path, path: &Path, command_sha256: &str, target: &str) -> Result<PolicyIdentity> {
    ensure!(cfg!(unix), "bounded code change policy identity is unsupported on this host; no check can be authorized");
    ensure!(
        path.components().all(|p| matches!(
            p,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )),
        "validation policy path must be canonical absolute form"
    );
    ensure!(
        path.is_absolute() && !path.starts_with(repo),
        "validation policy must be outside the repository"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let private = |m: &std::fs::Metadata| -> Result<()> {
            ensure!(
                m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
                "bounded check policy must be owner-private"
            );
            Ok(())
        };
        let parent = std::fs::symlink_metadata(path.parent().context("policy parent missing")?)?;
        ensure!(
            parent.is_dir() && !parent.file_type().is_symlink(),
            "policy parent must be a private directory"
        );
        private(&parent)?;
        let bytes = BoundedRegularReader::read_tree_no_follow_validated(path, 65536, private)?;
        let policy: Policy =
            serde_json::from_slice(&bytes).context("invalid bounded validation policy")?;
        ensure!(
            policy.version == 1 && !policy.commands.is_empty() && policy.commands.len() <= 8,
            "bounded validation requires operator policy version 1 and 1 to 8 commands"
        );
        let commands = policy
            .commands
            .iter()
            .filter(|command| digest(command.as_bytes()) == command_sha256)
            .collect::<Vec<_>>();
        ensure!(
            commands.len() == 1,
            "named check is missing or ambiguous in operator policy"
        );
        let mut argv = adapter(commands[0], target)?;
        // Pin a symlink-resolved executable, never PATH or the candidate's program.
        let executable = std::fs::canonicalize(&argv[0])?;
        ensure!(
            !executable.starts_with(repo)
                && !executable.starts_with("/home")
                && !executable.starts_with("/root")
                && std::env::var_os("HOME").is_none_or(|home| !executable.starts_with(home)),
            "bounded check executable must be outside the repository and ambient home"
        );
        let executable_bytes = BoundedRegularReader::read_tree_no_follow_validated(
            &executable,
            64 * 1024 * 1024,
            |m| {
                ensure!(
                    m.mode() & 0o111 != 0 && m.mode() & 0o022 == 0,
                    "bounded check executable is not trusted/executable"
                );
                Ok(())
            },
        )?;
        if argv.get(1).is_some_and(|s| s == "test") {
            let cargo_hash = policy
                .cargo_dependencies
                .as_ref()
                .context("Cargo policy requires explicit pinned dependencies")?
                .validate(repo, &executable)?;
            ensure!(
                cargo_hash == digest(&executable_bytes),
                "Cargo executable changed during policy acquisition"
            );
        } else {
            ensure!(
                policy.cargo_dependencies.is_none(),
                "Python policy cannot expose Cargo dependencies"
            );
        }
        argv[0] = executable
            .to_str()
            .context("bounded executable path is not UTF-8")?
            .to_string();
        Ok((
            digest(&bytes),
            argv,
            digest(&executable_bytes),
            policy.cargo_dependencies,
        ))
    }
}

fn base(repo: &Path, paths: &[String]) -> Result<(String, String)> {
    let repository = git2::Repository::open(repo)?;
    ensure!(
        !repository.head_detached()?,
        "bounded change requires an attached immutable HEAD"
    );
    ensure!(
        !super::repository::repository_is_dirty(&repository, "bounded base status unavailable")?,
        "bounded change requires a clean repository"
    );
    let commit = repository.head()?.peel_to_commit()?;
    let tree = commit.tree()?;
    for path in paths {
        let entry = tree.get_path(Path::new(path))?;
        ensure!(
            matches!(entry.filemode(), 0o100644 | 0o100755),
            "bounded scope must be tracked regular files"
        );
        BoundedRegularReader::read_tree_no_follow(repo.join(path), 16 * 1024 * 1024)?;
    }
    Ok((commit.id().to_string(), tree.id().to_string()))
}

pub(super) fn declaration(assignment: &OrchestratorAssignment) -> Result<Option<Contract>> {
    let Some(notes) = assignment.notes.as_deref() else {
        return Ok(None);
    };
    let Some(json) = notes.strip_prefix(PREFIX) else {
        return Ok(None);
    };
    // Discriminate the typed envelope before interpreting this contract's payload.
    // Ordinary notes and other directives may mention KIND in arbitrary fields.
    #[derive(Deserialize)]
    struct Envelope {
        verification_contract: Option<Discriminator>,
    }
    #[derive(Deserialize)]
    struct Discriminator {
        kind: Option<String>,
    }
    let envelope: Envelope = serde_json::from_str(json)?;
    if envelope
        .verification_contract
        .and_then(|v| v.kind)
        .as_deref()
        != Some(KIND)
    {
        return Ok(None);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Directive {
        verification_contract: Verification,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Verification {
        kind: String,
        contract: Contract,
    }
    let directive: Directive = serde_json::from_str(json)?;
    ensure!(
        directive.verification_contract.kind == KIND,
        "invalid bounded check kind"
    );
    Ok(Some(directive.verification_contract.contract))
}

pub(super) fn validate(
    repo: &Path,
    assignments: &[OrchestratorAssignment],
    contract: &Contract,
) -> Result<()> {
    exact_paths(&contract.paths, &contract.verification_target)?;
    ensure!(
        base(repo, &contract.paths)? == (contract.base_head.clone(), contract.base_tree.clone()),
        "bounded change immutable base is stale"
    );
    ensure!(
        policy(
            repo,
            &contract.validation_policy,
            &contract.command_sha256,
            &contract.verification_target
        )? == (
            contract.policy_sha256.clone(),
            contract.argv.clone(),
            contract.executable_sha256.clone(),
            contract.cargo_dependencies.clone()
        ),
        "bounded check command/policy identity changed"
    );
    let expected = 1 + usize::from(contract.planning_assignment.is_some());
    ensure!(
        assignments.len() == expected,
        "bounded change assignment set differs"
    );
    let mut participants = BTreeSet::new();
    for a in assignments {
        ensure!(
            participants.insert(&a.id),
            "bounded change has duplicate assignment identities"
        );
        let binding = AssignmentBinding::from_assignment(a)?;
        let execution = binding == contract.execution_assignment;
        let planning = contract.planning_assignment.as_ref() == Some(&binding);
        ensure!(
            (execution
                && a.phase == AssignmentPhase::Execution
                && a.role == AgentRole::Worker
                && a.role_category == Some(RoleCategory::NonDelegatingTerminalWorker))
                || (planning
                    && a.phase == AssignmentPhase::Planning
                    && a.role == AgentRole::ChildOrchestrator
                    && a.role_category == Some(RoleCategory::DelegatingCoordinator)),
            "bounded change assignment identity/role/task differs"
        );
        ensure!(
            a.assigned_paths == contract.paths.iter().map(PathBuf::from).collect::<Vec<_>>()
                && a.semantic_symbols.is_empty()
                && a.semantic_modules.is_empty()
                && a.worker_assignments.is_empty()
                && a.environment_requirements.is_empty()
                && a.licensed_breakage.is_none()
                && a.decision_refs.is_empty()
                && declaration(a)?.as_ref() == Some(contract),
            "bounded change proposed files or declaration differ"
        );
    }
    if let Some(planning) = &contract.planning_assignment {
        let worker = assignments
            .iter()
            .find(|a| a.id == contract.execution_assignment.id)
            .context("bounded Worker missing")?;
        let planner = assignments
            .iter()
            .find(|a| a.id == planning.id)
            .context("bounded planner missing")?;
        let expected = format!("Read-only planning gate for workstream '{}'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{}", worker.id, worker.task.as_deref().unwrap_or_default());
        ensure!(
            planner.task.as_deref() == Some(expected.as_str()),
            "bounded planning task differs from the execution task"
        );
    }
    Ok(())
}

pub(super) fn validate_plan(
    repo: Option<&Path>,
    plan: &SupervisorPlan,
    expected: Option<&Contract>,
) -> Result<()> {
    if let Some(contract) = expected {
        validate(
            repo.context("bounded change repository missing")?,
            &plan.assignments,
            contract,
        )?;
    }
    for a in &plan.assignments {
        if let Some(contract) = declaration(a)? {
            ensure!(
                Some(&contract) == expected,
                "bounded change plan declaration is missing or differs"
            );
            ensure!(
                plan.review_lenses
                    .iter()
                    .any(|lens| matches!(lens.backend, ReviewLensBackendConfig::Model { .. })),
                "bounded change requires independent parent review"
            );
            validate(
                repo.context("bounded check requires a repository for validation")?,
                &plan.assignments,
                &contract,
            )?;
        }
    }
    Ok(())
}

pub(super) fn author(repo: &Path, request: Request) -> Result<LoadedSupervisorPlan> {
    ensure!(
        request.kind == KIND && request.version == 1,
        "unsupported bounded code change version"
    );
    exact_paths(&request.paths, &request.verification_target)?;
    ensure!(
        !request.task.trim().is_empty()
            && request.task.len() <= 4096
            && request
                .task
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\t')),
        "bounded task must be 1 to 4096 UTF-8 bytes"
    );
    let (head, tree) = base(repo, &request.paths)?;
    let (policy_sha256, argv, executable_sha256, cargo_dependencies) = policy(
        repo,
        &request.validation_policy,
        &request.command_sha256,
        &request.verification_target,
    )?;
    let proposal = planning::TaskDecompositionProposal {
        fragments: vec![planning::TaskSpecFragment {
            id: "bounded-scope".into(),
            text: request.task.clone(),
        }],
        assignments: vec![planning::TaskAssignmentProposal {
            id: "bounded-code-change".into(),
            task: request.task.clone(),
            fragment_ids: vec!["bounded-scope".into()],
            assigned_paths: request.paths.iter().map(PathBuf::from).collect(),
            semantic_symbols: vec![],
            semantic_modules: vec![],
            decision_dependencies: vec![],
        }],
        coverage_gaps: vec![],
        diagnostics: Default::default(),
        disjointness: planning::TaskDisjointnessReport {
            disjoint: true,
            ..Default::default()
        },
    };
    let mut loaded = super::plan_api::supervisor_plan_and_consultant_from_goal_spec_proposal(
        "",
        &request.task,
        None,
        proposal,
        Some(repo),
    )?;
    let execution = loaded
        .plan
        .assignments
        .iter()
        .find(|a| a.phase == AssignmentPhase::Execution)
        .context("bounded execution missing")?;
    let contract = Contract {
        paths: request.paths,
        verification_target: request.verification_target,
        base_head: head,
        base_tree: tree,
        validation_policy: request.validation_policy,
        policy_sha256,
        command_sha256: request.command_sha256,
        argv,
        executable_sha256,
        cargo_dependencies,
        execution_assignment: AssignmentBinding::from_assignment(execution)?,
        planning_assignment: loaded
            .plan
            .assignments
            .iter()
            .find(|a| a.phase == AssignmentPhase::Planning)
            .map(AssignmentBinding::from_assignment)
            .transpose()?,
    };
    let notes = format!(
        "{PREFIX}{}",
        json!({"verification_contract":{"kind":KIND,"contract":contract}})
    );
    for a in &mut loaded.plan.assignments {
        a.notes = Some(notes.clone());
    }
    loaded.plan_metadata.bounded_code_change = Some(contract);
    validate_plan(
        Some(repo),
        &loaded.plan,
        loaded.plan_metadata.bounded_code_change.as_ref(),
    )?;
    Ok(loaded)
}

impl CheckReceipt {
    fn passed_for(
        &self,
        run_id: &str,
        contract: &Contract,
        candidate: &CandidateValidationBinding,
    ) -> Result<bool> {
        Ok(self.version == 1
            && self.run_id == run_id
            && self.contract_sha256 == digest(&serde_json::to_vec(contract)?)
            && &self.candidate == candidate
            && self.candidate_revalidated
            && self.observation.status == crate::merge::held_out::CommandObservationStatus::Passed
            && self.observation.materialized_tree.is_some()
            && self.observation.exit_code == Some(0)
            && !self.observation.timed_out)
    }
}

/// Execute the named check at the parent-captured candidate before independent review.
/// The durable receipt is bound into review through parent validation_results.
pub(super) fn check_candidate(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    candidate: Option<&SupervisorCandidateInspection>,
    report: &mut OrchestratorReviewReport,
) -> Result<()> {
    let Some(contract) = declaration(&preflight.assignment)? else {
        return Ok(());
    };
    ensure!(
        preflight.assignment.phase == AssignmentPhase::Execution,
        "bounded check requires execution assignment"
    );
    let run_id = context.options.run_id.as_str();
    let receipt = (|| -> Result<CheckReceipt> {
        ensure!(
            context.options.runtime != SupervisorRuntime::Fake,
            "bounded checks cannot authorize fake execution"
        );
        let candidate = candidate.context("bounded check candidate evidence is missing")?;
        ensure!(
            base(context.repo, &contract.paths)?
                == (contract.base_head.clone(), contract.base_tree.clone()),
            "bounded check requires the clean immutable base"
        );
        let budget = context.budget_ledger.report()?;
        ensure!(
            budget.new_dispatch_allowed,
            "run budget prevents bounded check dispatch"
        );
        let remaining = budget
            .remaining
            .max_duration_seconds
            .unwrap_or(601)
            .saturating_sub(1)
            .min(600);
        ensure!(
            remaining > 0,
            "run deadline prevents bounded check dispatch"
        );
        let deadline = Instant::now() + Duration::from_secs(remaining);
        let (policy_hash, argv, executable_hash, cargo_dependencies) = policy(
            context.repo,
            &contract.validation_policy,
            &contract.command_sha256,
            &contract.verification_target,
        )?;
        ensure!(
            policy_hash == contract.policy_sha256
                && argv == contract.argv
                && executable_hash == contract.executable_sha256
                && cargo_dependencies == contract.cargo_dependencies,
            "bounded check trusted command changed"
        );
        ensure!(
            candidate.binding.primary_head.as_deref() == Some(&contract.base_head)
                && candidate.binding.agent_id == preflight.assignment.id
                && !candidate.changed_paths.is_empty()
                && candidate
                    .changed_paths
                    .iter()
                    .all(|p| contract.paths.iter().any(|allowed| Path::new(allowed) == p)),
            "bounded check candidate base, assignment or paths differ"
        );
        let lease = preflight
            .worktree_write_lease
            .as_ref()
            .context("bounded check has no isolated write lease")?;
        let preview = crate::merge::preview_merge_apply_with_evidence_and_write_lease(
            crate::merge::MergePreviewOptions {
                collect: MergeCollectOptions {
                    repo: context.repo.into(),
                    agent_id: preflight.assignment.id.clone(),
                    claimed_paths: preflight.assignment.assigned_paths.clone(),
                    include_full_diff: true,
                    diff_summary_char_limit: 1,
                    validations: vec![],
                },
                forces: crate::merge::MergeForceOptions::default(),
                require_validation: false,
                review_intent: crate::merge::MergeApplyReviewIntent::default(),
            },
            ValidationEvidenceBundle::default(),
            lease,
        )?;
        ensure!(
            preview.candidate.validation_binding == candidate.binding,
            "bounded check candidate is stale"
        );
        ensure!(
            preview.safety.apply_check.status == crate::merge::SafetyCheckStatus::Passed
                && preview.safety.apply_mode == crate::merge::ApplyMode::Direct
                && preview.safety.dirty_primary.status == crate::merge::SafetyCheckStatus::Passed
                && preview.safety.primary_state_unchanged.status
                    == crate::merge::SafetyCheckStatus::Passed,
            "bounded candidate cannot be applied to a clean unchanged primary"
        );
        // Capture objects for uncommitted Worker edits are private and ephemeral;
        // never assume snapshot_tree is available in the primary object database.
        BoundedRegularReader::read_tree_no_follow(
            preview
                .candidate
                .metadata
                .worktree_path
                .join(&contract.verification_target),
            16 * 1024 * 1024,
        )?;
        let mut receipt = CheckReceipt {
            version: 1,
            run_id: run_id.into(),
            contract_sha256: digest(&serde_json::to_vec(&contract)?),
            candidate: candidate.binding.clone(),
            candidate_revalidated: false,
            observation: crate::merge::held_out::CommandObservation::unknown(
                "named check has not completed",
            ),
        };
        retain(context, &preflight.assignment.id, &receipt)?;
        receipt.observation = crate::merge::held_out::run_check(
            &preview,
            &contract.argv,
            deadline,
            preflight.managed_process_cancellation().cancellation(),
            contract.argv.get(1).is_some_and(|arg| arg == "test"),
            contract.cargo_dependencies.as_ref(),
        );
        receipt.candidate_revalidated =
            super::assignment_execution::inspect_assignment_candidate(context, preflight)?.binding
                == candidate.binding
                && policy(
                    context.repo,
                    &contract.validation_policy,
                    &contract.command_sha256,
                    &contract.verification_target,
                )? == (
                    contract.policy_sha256.clone(),
                    contract.argv.clone(),
                    contract.executable_sha256.clone(),
                    contract.cargo_dependencies.clone(),
                )
                && base(context.repo, &contract.paths)?
                    == (contract.base_head.clone(), contract.base_tree.clone())
                && Instant::now() < deadline;
        retain(context, &preflight.assignment.id, &receipt)?;
        Ok(receipt)
    })();
    let passed = receipt_passes(
        run_id,
        &contract,
        candidate.map(|c| &c.binding),
        receipt.as_ref().ok(),
    );
    report.validation_results.push(ValidationResult {
        name: format!("parent bounded check: {}", contract.command_sha256),
        status: if passed {
            ReviewStatus::Succeeded
        } else {
            ReviewStatus::Failed
        },
        command: contract.argv.clone(),
        message: Some(match receipt {
            Ok(r) => serde_json::to_string(&r)?,
            Err(e) => format!("bounded check unavailable: {e:#}"),
        }),
    });
    if !passed {
        report.status = ReviewStatus::Failed;
        report.accepted = false;
        report.rejected = true;
    }
    Ok(())
}

fn receipt_passes(
    run_id: &str,
    contract: &Contract,
    candidate: Option<&CandidateValidationBinding>,
    receipt: Option<&CheckReceipt>,
) -> bool {
    candidate.zip(receipt).is_some_and(|(candidate, receipt)| {
        receipt
            .passed_for(run_id, contract, candidate)
            .unwrap_or(false)
    })
}

fn retain(
    context: &AssignmentExecutionContext<'_, '_>,
    id: &str,
    receipt: &CheckReceipt,
) -> Result<()> {
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        writer.append_json_line(
            Path::new("reports").join(format!("{id}-bounded-check.jsonl")),
            receipt,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        Ok(())
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fixture() -> Result<(tempfile::TempDir, PathBuf, Request)> {
        // The policy parent must be private even under a permissive host umask.
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo)?;
        let repository = git2::Repository::init(&repo)?;
        std::fs::create_dir(repo.join("src"))?;
        std::fs::create_dir(repo.join("tests"))?;
        std::fs::write(
            repo.join("src/calc.py"),
            "def add(left, right):\n    return 0\n",
        )?;
        std::fs::write(
            repo.join("tests/check.py"),
            r#"import os, pathlib, runpy
source = pathlib.Path('src/calc.py')
assert source.read_bytes()
try:
    with source.open('r+b'):
        pass
except PermissionError:
    pass
except OSError as error:
    import errno
    assert error.errno == errno.EROFS
else:
    raise AssertionError('candidate source allowed writable open')
for key in ('HOME', 'TMPDIR'):
    output = pathlib.Path(os.environ[key]) / 'private-fixture-output'
    output.write_text('private writable state')
    assert output.read_text() == 'private writable state'
assert runpy.run_path(str(source))['add'](1, 2) == 3
print('bounded fixture assertion executed; source read-only; private state writable')
"#,
        )?;
        let mut index = repository.index()?;
        index.add_all(["src", "tests"], git2::IndexAddOption::DEFAULT, None)?;
        index.write()?;
        let tree = repository.find_tree(index.write_tree()?)?;
        let sig = git2::Signature::now("bounded fixture", "fixture@example.invalid")?;
        repository.commit(Some("HEAD"), &sig, &sig, "benign fixture base", &tree, &[])?;
        let policy_path = temp.path().join("policy.json");
        let command = "/usr/bin/python3 -I -B tests/check.py";
        std::fs::write(
            &policy_path,
            serde_json::to_vec(&json!({"version":1,"commands":[command]}))?,
        )?;
        std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o600))?;
        let request = Request {
            kind: KIND.into(), version: 1,
            paths: vec!["src/calc.py".into(), "tests/check.py".into()],
            verification_target: "tests/check.py".into(),
            task: "Fix add in src/calc.py and keep tests/check.py as its deterministic regression check.".into(),
            command_sha256: digest(command.as_bytes()), validation_policy: policy_path,
        };
        Ok((temp, repo, request))
    }

    #[test]
    fn bounded_code_change_binds_command_role_base_paths_and_test_target() -> Result<()> {
        let (_temp, repo, request) = fixture()?;
        let loaded = author(&repo, request.clone())?;
        let contract = loaded.plan_metadata.bounded_code_change.as_ref().unwrap();
        assert_eq!(
            loaded
                .plan
                .assignments
                .iter()
                .find(|a| a.phase == AssignmentPhase::Execution)
                .unwrap()
                .task
                .as_deref(),
            Some(request.task.as_str())
        );
        validate(&repo, &loaded.plan.assignments, contract)?;
        for change in 0..10 {
            let mut candidate = loaded.clone();
            let mut contract = contract.clone();
            match change {
                0 => contract.command_sha256 = "0".repeat(64),
                1 => contract.base_head = "0".repeat(40),
                2 => contract.base_tree = "0".repeat(40),
                3 => candidate.plan.assignments[0].role = AgentRole::Researcher,
                4 => candidate.plan.assignments[0]
                    .assigned_paths
                    .pop()
                    .map(|_| ())
                    .unwrap(),
                5 => contract.verification_target = "src/calc.py".into(),
                6 => contract.argv.push("--foreign".into()),
                7 => candidate.plan.assignments[0].notes = None,
                8 => contract.execution_assignment.task_sha256 = "0".repeat(64),
                _ => contract.policy_sha256 = "0".repeat(64),
            }
            assert!(
                validate(&repo, &candidate.plan.assignments, &contract).is_err(),
                "change {change}"
            );
        }
        let mut without_review = loaded.clone();
        without_review.plan.review_lenses.clear();
        assert!(validate_plan(Some(&repo), &without_review.plan, Some(contract)).is_err());
        let mut missing = loaded.clone();
        for a in &mut missing.plan.assignments {
            a.notes = None;
        }
        assert!(validate_plan(Some(&repo), &missing.plan, Some(contract)).is_err());
        let document = super::super::plan_api::supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )?;
        super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(
            &document.to_string(),
            Some(&repo),
        )?;
        std::fs::write(repo.join("src/calc.py"), "changed after planning\n")?;
        assert!(validate(&repo, &loaded.plan.assignments, contract).is_err());
        Ok(())
    }

    #[test]
    fn bounded_code_change_clean_base_allows_only_runtime_untracked_state() -> Result<()> {
        let (_temp, repo, request) = fixture()?;
        let loaded = author(&repo, request)?;
        let contract = loaded.plan_metadata.bounded_code_change.as_ref().unwrap();
        std::fs::create_dir_all(repo.join(".mars/o2/runs/native/reports"))?;
        std::fs::write(
            repo.join(".mars/o2/runs/native/reports/pending.json"),
            b"{}",
        )?;
        validate_plan(Some(&repo), &loaded.plan, Some(contract))?;
        for root in [
            ".agents/temp",
            ".agents/storage",
            ".agents/live",
            ".mars-cache",
        ] {
            std::fs::create_dir_all(repo.join(root))?;
            std::fs::write(repo.join(root).join("pending.json"), b"{}")?;
        }
        validate_plan(Some(&repo), &loaded.plan, Some(contract))?;
        for path in ["user.txt", ".mars-visible", ".agents/config.json"] {
            let file = repo.join(path);
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::write(&file, b"user change")?;
            assert!(
                validate_plan(Some(&repo), &loaded.plan, Some(contract)).is_err(),
                "{path}"
            );
            std::fs::remove_file(file)?;
        }
        // Runtime filtering applies only to WT_NEW, never tracked edits or staged files.
        let repository = git2::Repository::open(&repo)?;
        let mut index = repository.index()?;
        index.add_path(Path::new(".agents/temp/pending.json"))?;
        index.write()?;
        assert!(validate_plan(Some(&repo), &loaded.plan, Some(contract)).is_err());
        Ok(())
    }

    #[test]
    fn bounded_code_change_discriminates_only_exact_typed_directives() -> Result<()> {
        let (_temp, repo, request) = fixture()?;
        let loaded = author(&repo, request)?;
        let mut plan = loaded.plan.clone();
        for notes in [
            "Please mention bounded_code_change in the release notes".to_string(),
            format!("{PREFIX}{{\"verification_contract\":{{\"kind\":\"other\",\"path\":\"bounded_code_change.txt\"}}}}"),
            format!("{PREFIX}{{\"ordinary\":\"bounded_code_change\"}}"),
        ] {
            for assignment in &mut plan.assignments {
                assignment.notes = Some(notes.clone());
                assert!(declaration(assignment)?.is_none());
            }
            validate_plan(Some(&repo), &plan, None)?;
            if !notes.starts_with(PREFIX) {
                let mut ordinary = loaded.clone();
                ordinary.plan = plan.clone();
                ordinary.plan_metadata.bounded_code_change = None;
                let document = super::super::plan_api::supervisor_plan_value(
                    &ordinary.plan, &ordinary.consultant, &ordinary.assignment_metadata, &ordinary.plan_metadata,
                )?;
                super::super::plan_api::parse_supervisor_plan_with_consultant_in_repo(&document.to_string(), Some(&repo))?;
            }
        }
        for notes in [
            format!(
                "{PREFIX}{{\"verification_contract\":{{\"kind\":\"{KIND}\",\"contract\":{{}}}}}}"
            ),
            format!(
                "{PREFIX}{{\"verification_contract\":{{\"kind\":\"{KIND}\",\"kind\":\"other\"}}}}"
            ),
            format!("{PREFIX}{{"),
        ] {
            plan.assignments[0].notes = Some(notes);
            assert!(declaration(&plan.assignments[0]).is_err());
        }
        assert!(declaration(&loaded.plan.assignments[0])?.is_some());
        Ok(())
    }

    #[test]
    fn bounded_code_change_missing_candidate_or_unknown_check_cannot_pass() -> Result<()> {
        let (_temp, repo, request) = fixture()?;
        let loaded = author(&repo, request)?;
        let contract = loaded.plan_metadata.bounded_code_change.as_ref().unwrap();
        let candidate = CandidateValidationBinding {
            version: 1,
            agent_id: contract.execution_assignment.id.clone(),
            primary_head: Some(contract.base_head.clone()),
            agent_head: Some(contract.base_head.clone()),
            merge_base: Some(contract.base_head.clone()),
            diff_oid: "0".repeat(40),
        };
        let receipt = CheckReceipt {
            version: 1,
            run_id: "fixture".into(),
            contract_sha256: digest(&serde_json::to_vec(contract)?),
            candidate: candidate.clone(),
            candidate_revalidated: false,
            observation: crate::merge::held_out::CommandObservation::unknown(
                "check was not executed",
            ),
        };
        assert!(!receipt.passed_for("fixture", contract, &candidate)?);
        let missing: Option<&CheckReceipt> = None;
        assert!(!receipt_passes(
            "fixture",
            contract,
            Some(&candidate),
            missing
        ));
        assert!(!receipt_passes("fixture", contract, None, Some(&receipt)));
        let mut unmaterialized = receipt;
        unmaterialized.candidate_revalidated = true;
        unmaterialized.observation.status =
            crate::merge::held_out::CommandObservationStatus::Passed;
        unmaterialized.observation.exit_code = Some(0);
        assert!(!unmaterialized.passed_for("fixture", contract, &candidate)?);
        Ok(())
    }

    #[test]
    fn bounded_code_change_cargo_requires_explicit_inputs_before_admission() -> Result<()> {
        let (temp, repo, request) = fixture()?;
        let cargo = temp.path().join("cargo");
        std::fs::write(&cargo, b"\x7fELF not executed fixture")?;
        std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o500))?;
        let command = format!(
            "{} test --offline --locked --lib lib_tests::regression",
            cargo.display()
        );
        std::fs::write(
            &request.validation_policy,
            serde_json::to_vec(&json!({"version":1,"commands":[command]}))?,
        )?;
        let error = policy(
            &repo,
            &request.validation_policy,
            &digest(command.as_bytes()),
            "src/lib.rs",
        )
        .unwrap_err();
        assert!(error.to_string().contains("explicit pinned dependencies"));
        Ok(())
    }

    #[test]
    fn bounded_code_change_refuses_prose_shell_unapproved_check_and_extra_scope() -> Result<()> {
        let (_temp, repo, mut request) = fixture()?;
        assert!(adapter(
            "/usr/bin/cargo test --offline --locked --lib review::tests",
            "src/review.rs"
        )
        .is_ok());
        assert!(adapter(
            "/usr/bin/cargo test --offline --locked --lib acceptance::review_lens_evidence_tests",
            "src/supervise/tests/review_lens_evidence.rs"
        )
        .is_ok());
        assert!(adapter(
            "/usr/bin/cargo test --offline --locked --lib review::tests",
            "src/unrelated.rs"
        )
        .is_err());
        for command in [
            "python3 -I -B tests/check.py",
            "/bin/sh -c true",
            "/usr/bin/python3 -c print(1)",
            "/usr/bin/python3 -I -B other.py",
            "/usr/bin/cargo test --lib",
            "/usr/bin/cargo test --offline --locked --lib --help",
        ] {
            assert!(
                adapter(command, &request.verification_target).is_err(),
                "{command}"
            );
        }
        request.command_sha256 = digest(b"task says run any command");
        assert!(author(&repo, request.clone()).is_err());
        request
            .paths
            .extend(["src/more.py".into(), "src/extra.py".into()]);
        assert!(author(&repo, request).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires explicitly prepared public Rust fixture policy and verified native containment"]
    fn bounded_code_change_executes_locked_vendored_rust_fixture() -> Result<()> {
        use crate::merge::{MergeApplyReviewIntent, MergeForceOptions, MergePreviewOptions};
        use crate::process_runner::ProcessCancellation;
        use crate::worktree::{WorktreeCreateOptions, WorktreeManager};
        let (_temp, repo, mut request) = fixture()?;
        let policy_path = PathBuf::from(
            std::env::var_os("MARS_BOUNDED_RUST_FIXTURE_POLICY")
                .context("explicit owner-private Rust fixture policy required")?,
        );
        let bytes = BoundedRegularReader::read_tree_no_follow(&policy_path, 65536)?;
        let configured: Policy = serde_json::from_slice(&bytes)?;
        ensure!(
            configured.commands.len() == 1,
            "fixture requires one reviewed command"
        );
        ensure!(
            configured.commands[0]
                .ends_with(" test --offline --locked --lib lib_tests::uses_vendored_dependency"),
            "unexpected Rust fixture filter"
        );
        std::fs::write(
            repo.join("Cargo.toml"),
            include_str!("../../tests/fixtures/bounded_rust/Cargo.toml"),
        )?;
        std::fs::write(
            repo.join("Cargo.lock"),
            include_str!("../../tests/fixtures/bounded_rust/Cargo.lock"),
        )?;
        let source = "pub fn sum(a: u32, b: u32) -> u32 { 0 }\n#[cfg(test)] mod lib_tests { #[test] fn uses_vendored_dependency() { assert_eq!(super::sum(1, 2), 3); } }\n";
        std::fs::write(repo.join("src/lib.rs"), source)?;
        let repository = git2::Repository::open(&repo)?;
        let mut index = repository.index()?;
        for path in ["Cargo.toml", "Cargo.lock", "src/lib.rs"] {
            index.add_path(Path::new(path))?;
        }
        index.write()?;
        let tree = repository.find_tree(index.write_tree()?)?;
        let parent = repository.head()?.peel_to_commit()?;
        let sig = git2::Signature::now("bounded fixture", "fixture@example.invalid")?;
        repository.commit(
            Some("HEAD"),
            &sig,
            &sig,
            "disposable Rust fixture",
            &tree,
            &[&parent],
        )?;
        request.paths = vec!["src/lib.rs".into()];
        request.verification_target = "src/lib.rs".into();
        request.task = "Repair sum and execute its vendored Rust fixture regression".into();
        request.validation_policy = policy_path;
        request.command_sha256 = digest(configured.commands[0].as_bytes());
        let loaded = author(&repo, request)?;
        let contract = loaded.plan_metadata.bounded_code_change.as_ref().unwrap();
        let id = &contract.execution_assignment.id;
        let manager = WorktreeManager::new(&repo);
        let worker = manager.create_for_test(WorktreeCreateOptions {
            agent_id: id.clone(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
        let lease = manager.acquire_write_execution_lease(id)?;
        let capture = || {
            crate::merge::preview_merge_apply_with_evidence_and_write_lease(
                MergePreviewOptions {
                    collect: MergeCollectOptions {
                        repo: repo.clone(),
                        agent_id: id.clone(),
                        claimed_paths: vec!["src/lib.rs".into()],
                        include_full_diff: true,
                        diff_summary_char_limit: 4096,
                        validations: vec![],
                    },
                    forces: MergeForceOptions::default(),
                    require_validation: false,
                    review_intent: MergeApplyReviewIntent::default(),
                },
                ValidationEvidenceBundle::default(),
                &lease,
            )
        };
        for (implementation, expected) in [
            (
                "bounded_fixture_dep::add(a, b)",
                crate::merge::held_out::CommandObservationStatus::Passed,
            ),
            (
                "bounded_fixture_dep::add(a, b) + 1",
                crate::merge::held_out::CommandObservationStatus::Failed,
            ),
        ] {
            std::fs::write(
                worker.path.join("src/lib.rs"),
                source.replace("{ 0 }", &format!("{{ {implementation} }}")),
            )?;
            let preview = capture()?;
            let observation = crate::merge::held_out::run_check(
                &preview,
                &contract.argv,
                Instant::now() + Duration::from_secs(120),
                &ProcessCancellation::new(),
                true,
                contract.cargo_dependencies.as_ref(),
            );
            assert_eq!(observation.status, expected, "{observation:?}");
            assert_eq!(
                observation.materialized_tree.as_deref(),
                Some(preview.candidate.snapshot_tree.to_string().as_str())
            );
        }
        assert_eq!(std::fs::read_to_string(repo.join("src/lib.rs"))?, source);
        validate_plan(Some(&repo), &loaded.plan, Some(contract))?;
        Ok(())
    }

    // This is a real isolated process test, never a model/acceptance fixture.
    // Run explicitly on a host with native containment and Git installed.
    #[test]
    #[ignore = "requires verified native process containment and local Git; parent qualification owns execution"]
    fn bounded_code_change_executes_positive_and_negative_isolated_test() -> Result<()> {
        use crate::merge::{MergeApplyReviewIntent, MergeForceOptions, MergePreviewOptions};
        use crate::process_runner::ProcessCancellation;
        use crate::worktree::{WorktreeCreateOptions, WorktreeManager};
        let (_temp, repo, request) = fixture()?;
        let loaded = author(&repo, request)?;
        let contract = loaded.plan_metadata.bounded_code_change.as_ref().unwrap();
        let id = &contract.execution_assignment.id;
        let manager = WorktreeManager::new(&repo);
        let worker = manager.create_for_test(WorktreeCreateOptions {
            agent_id: id.clone(),
            branch: None,
            base: None,
            worktree_root: None,
        })?;
        let lease = manager.acquire_write_execution_lease(id)?;
        let capture = || {
            crate::merge::preview_merge_apply_with_evidence_and_write_lease(
                MergePreviewOptions {
                    collect: MergeCollectOptions {
                        repo: repo.clone(),
                        agent_id: id.clone(),
                        claimed_paths: contract.paths.iter().map(PathBuf::from).collect(),
                        include_full_diff: true,
                        diff_summary_char_limit: 4096,
                        validations: vec![],
                    },
                    forces: MergeForceOptions::default(),
                    require_validation: false,
                    review_intent: MergeApplyReviewIntent::default(),
                },
                ValidationEvidenceBundle::default(),
                &lease,
            )
        };
        std::fs::write(
            worker.path.join("src/calc.py"),
            "def add(left, right):\n    return left + right\n",
        )?;
        let positive = capture()?;
        let observation = crate::merge::held_out::run(
            &positive,
            &contract.argv,
            Instant::now() + Duration::from_secs(30),
            &ProcessCancellation::new(),
        );
        assert_eq!(
            observation.status,
            crate::merge::held_out::CommandObservationStatus::Passed,
            "{observation:?}"
        );
        assert_eq!(observation.exit_code, Some(0));
        let receipt = CheckReceipt {
            version: 1,
            run_id: "fixture-run".into(),
            contract_sha256: digest(&serde_json::to_vec(contract)?),
            candidate: positive.candidate.validation_binding.clone(),
            candidate_revalidated: capture()?.candidate.validation_binding
                == positive.candidate.validation_binding,
            observation,
        };
        assert!(receipt.passed_for(
            "fixture-run",
            contract,
            &positive.candidate.validation_binding
        )?);
        assert!(!receipt.passed_for(
            "foreign-run",
            contract,
            &positive.candidate.validation_binding
        )?);
        let assignment = loaded
            .plan
            .assignments
            .iter()
            .find(|a| a.id == *id)
            .unwrap();
        let inspection = SupervisorCandidateInspection {
            binding: positive.candidate.validation_binding.clone(),
            changed_paths: positive.candidate.changed_paths.clone(),
        };
        let mut report: OrchestratorReviewReport = serde_json::from_value(
            json!({"id":id,"role":"child_orchestrator","status":"failed","accepted":false,"rejected":true}),
        )?;
        report.validation_results.push(ValidationResult {
            name: "parent bounded check".into(),
            status: ReviewStatus::Succeeded,
            command: contract.argv.clone(),
            message: Some(serde_json::to_string(&receipt)?),
        });
        let before =
            supervisor_review_lens_binding_material(assignment, &report, Some(&inspection), None)?;
        report.validation_results[0].message =
            Some("candidate check receipt missing or changed".into());
        let after =
            supervisor_review_lens_binding_material(assignment, &report, Some(&inspection), None)?;
        assert_ne!(before.validation_bindings, after.validation_bindings);
        assert_eq!(
            std::fs::read_to_string(repo.join("src/calc.py"))?,
            "def add(left, right):\n    return 0\n"
        );
        std::fs::write(
            worker.path.join("src/calc.py"),
            "def add(left, right):\n    return -1\n",
        )?;
        let negative = capture()?;
        assert!(!receipt.passed_for(
            "fixture-run",
            contract,
            &negative.candidate.validation_binding
        )?);
        let failed = crate::merge::held_out::run(
            &negative,
            &contract.argv,
            Instant::now() + Duration::from_secs(30),
            &ProcessCancellation::new(),
        );
        assert_eq!(
            failed.status,
            crate::merge::held_out::CommandObservationStatus::Failed,
            "{failed:?}"
        );
        assert_ne!(failed.exit_code, Some(0));
        std::fs::write(
            repo.join("src/calc.py"),
            "primary changed after collection\n",
        )?;
        let unapplied = capture()?;
        assert_eq!(
            unapplied.candidate.validation_binding,
            negative.candidate.validation_binding
        );
        assert_eq!(unapplied.safety.apply_mode, crate::merge::ApplyMode::None);
        let refused = crate::merge::held_out::run(
            &unapplied,
            &contract.argv,
            Instant::now() + Duration::from_secs(30),
            &ProcessCancellation::new(),
        );
        assert_ne!(
            refused.status,
            crate::merge::held_out::CommandObservationStatus::Passed
        );
        assert!(refused.materialized_tree.is_none());
        Ok(())
    }
}
