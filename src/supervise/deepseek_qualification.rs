//! Run-scoped operator authority for bounded DeepSeek headless qualification.
//!
//! The flag is bound only from explicit CLI intake. Environment variables and
//! serialized plans do not mint it. Binding the flag alone grants nothing:
//! private intent must be archived before the exact Worker becomes a candidate.
//! Managed confinement, selected identity, journals and settled usage remain
//! independent gates. No qualification attempt promotes production capability.

use super::{
    AgentRole, AssignmentPhase, OrchestratorAssignment, RoleCategory, SupervisorBudgetConfig,
    SupervisorPlan, SupervisorRunOptions, SupervisorRuntime, UnavailableModelFallback,
};
use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

type RunKey = (PathBuf, String);
pub(crate) const EVIDENCE_PATH: &str = "qualification/deepseek-headless.json";

#[derive(Clone)]
struct Candidate {
    assignment_id: String,
    model: String,
    effort: String,
    archived_intent: Option<Arc<crate::safe_state::RegularFileBindingGuard>>,
}

impl Candidate {
    fn archive_is_current(&self) -> bool {
        match &self.archived_intent {
            Some(binding) => binding.verify().is_ok(),
            // Only admit_for_test installs an unarchived synthetic candidate.
            None => cfg!(test),
        }
    }
}

static OPERATOR_RUNS: Mutex<BTreeMap<RunKey, Option<Candidate>>> = Mutex::new(BTreeMap::new());

pub(crate) struct OperatorRunGuard(RunKey);

impl Drop for OperatorRunGuard {
    fn drop(&mut self) {
        OPERATOR_RUNS
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.0);
    }
}

/// Called only by explicit CLI intake.
pub(crate) fn bind_operator_run(repo: &Path, run_id: &str) -> Result<OperatorRunGuard> {
    if run_id.is_empty() {
        bail!("--qualify-deepseek-headless requires an explicit run id");
    }
    let key = (repo.to_path_buf(), run_id.to_string());
    let mut runs = OPERATOR_RUNS
        .lock()
        .map_err(|_| anyhow::anyhow!("DeepSeek qualification authority lock is poisoned"))?;
    if runs.contains_key(&key) {
        bail!("duplicate DeepSeek headless qualification authority for this run");
    }
    runs.insert(key.clone(), None);
    Ok(OperatorRunGuard(key))
}

pub(crate) fn operator_flag_bound(repo: &Path, run_id: &str) -> bool {
    OPERATOR_RUNS
        .lock()
        .ok()
        .is_some_and(|runs| runs.contains_key(&(repo.to_path_buf(), run_id.to_string())))
}

pub(crate) fn admits_worker(repo: &Path, run_id: &str, assignment_id: &str) -> bool {
    OPERATOR_RUNS.lock().ok().is_some_and(|runs| {
        runs.get(&(repo.to_path_buf(), run_id.to_string()))
            .and_then(Option::as_ref)
            .is_some_and(|candidate| {
                candidate.assignment_id == assignment_id && candidate.archive_is_current()
            })
    })
}

pub(crate) fn writable_candidate_matches(
    repo: &Path,
    run_id: &str,
    assignment_id: &str,
    model: Option<&str>,
    effort: Option<&str>,
) -> bool {
    OPERATOR_RUNS.lock().ok().is_some_and(|runs| {
        runs.get(&(repo.to_path_buf(), run_id.to_string()))
            .and_then(Option::as_ref)
            .is_some_and(|candidate| {
                candidate.assignment_id == assignment_id
                    && model == Some(candidate.model.as_str())
                    && effort == Some(candidate.effort.as_str())
                    && candidate.archive_is_current()
            })
    })
}

pub(super) fn selection_matches(repo: &Path, run_id: &str, model: &str, effort: &str) -> bool {
    OPERATOR_RUNS.lock().ok().is_some_and(|runs| {
        runs.get(&(repo.to_path_buf(), run_id.to_string()))
            .and_then(Option::as_ref)
            .is_some_and(|candidate| {
                candidate.model == model
                    && candidate.effort == effort
                    && candidate.archive_is_current()
            })
    })
}

#[cfg(all(test, any(target_os = "linux", not(unix))))]
pub(crate) fn admit_for_test(
    repo: &Path,
    run_id: &str,
    assignment_id: &str,
    model: &str,
    effort: &str,
) -> OperatorRunGuard {
    let guard = bind_operator_run(repo, run_id).unwrap();
    *OPERATOR_RUNS.lock().unwrap().get_mut(&guard.0).unwrap() = Some(Candidate {
        assignment_id: assignment_id.into(),
        model: model.into(),
        effort: effort.into(),
        archived_intent: None,
    });
    guard
}

pub(super) fn terminal_worker(assignment: &OrchestratorAssignment) -> bool {
    assignment.phase == AssignmentPhase::Execution
        && assignment.role == AgentRole::Worker
        && assignment.effective_role_category() == RoleCategory::NonDelegatingTerminalWorker
        && assignment.worker_assignments.is_empty()
}

/// Validate the authored/effective shape without treating a plan as authority.
pub(super) fn validate_assignment(
    assignment: &OrchestratorAssignment,
    runtime: SupervisorRuntime,
) -> Result<()> {
    if runtime != SupervisorRuntime::DeepSeek {
        return Ok(());
    }
    if assignment.role == AgentRole::Researcher {
        return super::researcher::validate_researcher_assignment(assignment);
    }
    if terminal_worker(assignment) && assignment.licensed_breakage.is_none() {
        return Ok(());
    }
    bail!("DeepSeek assignment '{}' requires a read-only Researcher or a bounded qualification terminal Worker; authority and delegation roles are refused", assignment.id)
}

fn qualification_candidate(
    options: &SupervisorRunOptions,
    plan: &SupervisorPlan,
    budget: &SupervisorBudgetConfig,
) -> Result<Candidate> {
    if options.runtime != SupervisorRuntime::Codex
        || options.parent_node.is_some()
        || plan.assignments.len() != 1
        || plan.max_child_retries != 0
        || plan.max_gate_corrections != 0
        || !(1..=1200).contains(&plan.child_timeout_seconds)
        || !matches!(budget.limits.hard_tokens, Some(1..=160_000))
        || budget
            .role_token_reservations
            .get(&AgentRole::Worker)
            .is_none_or(|n| *n == 0)
    {
        bail!("DeepSeek qualification requires top-level Codex control, one assignment, zero retries/corrections, 1..=1200 seconds and <=160000 hard tokens with a positive Worker reservation");
    }
    let worker = &plan.assignments[0];
    if worker.runtime != Some(SupervisorRuntime::DeepSeek)
        || !terminal_worker(worker)
        || worker.assigned_paths.is_empty()
        || worker.licensed_breakage.is_some()
    {
        bail!("DeepSeek qualification requires exactly one execution-phase non-delegating terminal DeepSeek Worker with assigned paths and no licensed breakage");
    }
    let selection = plan
        .role_models
        .get(&AgentRole::Worker)
        .context("DeepSeek qualification requires explicit Worker model and effort")?;
    if selection.unavailable_model_fallback != UnavailableModelFallback::FailClosed {
        bail!("DeepSeek qualification requires fail-closed Worker model availability");
    }
    Ok(Candidate {
        assignment_id: worker.id.clone(),
        model: crate::runtime_adapter::deepseek::validate_model(selection.model.as_deref())?.into(),
        effort: crate::runtime_adapter::deepseek::validate_effort(
            selection.reasoning_effort.as_deref(),
        )?
        .into(),
        archived_intent: None,
    })
}

/// Archive intent before exposing the exception. This is neither confinement
/// proof nor a completed qualification receipt, and cannot be restored on resume.
pub(crate) fn archive_and_admit(
    writer: &mut ArtifactRunWriter,
    repo: &Path,
    options: &SupervisorRunOptions,
    plan: &SupervisorPlan,
    budget: &SupervisorBudgetConfig,
) -> Result<()> {
    let mut runs = OPERATOR_RUNS
        .lock()
        .map_err(|_| anyhow::anyhow!("DeepSeek qualification authority lock is poisoned"))?;
    let Some(slot) = runs.get_mut(&(repo.to_path_buf(), options.run_id.as_str().to_string()))
    else {
        return Ok(());
    };
    if slot.is_some() {
        bail!("DeepSeek qualification intent was already archived for this run");
    }
    if crate::artifacts::discover_repo_root(&options.repo)? != repo
        || writer.run_dir()
            != crate::artifacts::run_dir(
                repo,
                crate::artifacts::RunArtifactFamily::Supervise,
                &options.run_id,
            )
    {
        bail!("DeepSeek qualification intent writer belongs to another repository or run");
    }
    let mut candidate = qualification_candidate(options, plan, budget)?;
    let record = writer.write_json(EVIDENCE_PATH, &json!({
        "schema_version": 1,
        "source": "operator_cli",
        "flag": "--qualify-deepseek-headless",
        "qualification_only": true,
        "issue": 840,
        "run_id": options.run_id.as_str(),
        "assignment_id": candidate.assignment_id,
        "supervisor_runtime": "codex",
        "worker_runtime": "deepseek",
        "model": candidate.model,
        "reasoning_effort": candidate.effort,
        "protocol_version": crate::runtime_adapter::deepseek::PROTOCOL_VERSION,
        "hard_tokens": budget.limits.hard_tokens,
        "worker_token_reservation": budget.role_token_reservations[&AgentRole::Worker],
        "child_timeout_seconds": plan.child_timeout_seconds,
        "max_child_retries": 0,
        "max_gate_corrections": 0,
        "required_launch_evidence": ["managed_worktree", "held_path_claims", "selected_identity", "native_delegation_disabled", "audited_composed_profile_closure", "privacy_patch", "budget_reservation"],
        "required_result_evidence": ["quiescent_process", "held_worker_journal", "complete_native_usage", "invocation_wide_usage", "settled_reservation"],
        "production_qualified": false
    }), ArtifactFileDisposition::PrivateEvidence)?;
    let binding = crate::safe_state::RegularFileBindingGuard::bind(
        writer.run_dir().join(EVIDENCE_PATH),
        64 * 1024,
    )?;
    if crate::artifacts::state_auth::sha256_hex(binding.contents()) != record.sha256 {
        bail!("DeepSeek qualification intent changed before admission");
    }
    candidate.archived_intent = Some(Arc::new(binding));
    *slot = Some(candidate);
    Ok(())
}

pub(crate) const fn production_qualified() -> bool {
    false
}

pub(crate) fn writable_refusal(operator_flag_bound: bool) -> String {
    crate::runtime_adapter::deepseek::writable_admission_message(
        operator_flag_bound,
        production_qualified(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_adapter::RuntimeCapabilities;
    use crate::{artifacts::RunArtifactFamily, orchestrator::RunId};

    #[test]
    fn bound_flag_does_not_admit_writable_work() {
        let dir = tempfile::tempdir().unwrap();
        let unbound = writable_refusal(false);
        assert!(unbound.contains(crate::runtime_adapter::deepseek::WRITABLE_ADMISSION_REFUSAL));
        assert!(unbound.contains("operator flag bound: false"));
        assert!(unbound.contains("production_qualified: false"));
        let _guard = bind_operator_run(dir.path(), "run-1").unwrap();
        assert!(operator_flag_bound(dir.path(), "run-1"));
        assert!(!admits_worker(dir.path(), "run-1", "worker"));
        assert!(!production_qualified());
        let bound = writable_refusal(operator_flag_bound(dir.path(), "run-1"));
        assert!(bound.contains("operator flag bound: true"));
        assert!(bound.contains("production_qualified: false"));
        assert!(!RuntimeCapabilities::DEEPSEEK.admits_worktree_writable());
        assert!(!RuntimeCapabilities::DEEPSEEK_HEADLESS_READ_ONLY.admits_worktree_writable());
        drop(_guard);
        assert!(!operator_flag_bound(dir.path(), "run-1"));
    }

    fn fixture(repo: &Path) -> (SupervisorRunOptions, SupervisorPlan, SupervisorBudgetConfig) {
        let mut value: serde_json::Value = serde_json::from_str(include_str!(
            "../../examples/supervise/qualification-grok47-acp.json"
        ))
        .unwrap();
        value["assignments"][0]["runtime"] = json!("deepseek");
        value["role_models"]["worker"]["model"] = json!("deepseek-synthetic");
        value["role_models"]["worker"]["reasoning_effort"] = json!("high");
        let plan = serde_json::from_value(value.clone()).unwrap();
        let budget = serde_json::from_value(value["run_budget"].clone()).unwrap();
        let options = SupervisorRunOptions {
            repo: repo.into(),
            plan_file: "unused.json".into(),
            run_id: RunId::new("deepseek-qualification-evidence").unwrap(),
            parent_node: None,
            codex_bin: "codex".into(),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: Default::default(),
            budget_overrides: Default::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        };
        (options, plan, budget)
    }

    #[test]
    fn candidate_requires_exact_bounded_terminal_worker_and_explicit_identity() {
        let temp = tempfile::tempdir().unwrap();
        let (options, plan, budget) = fixture(temp.path());
        assert!(qualification_candidate(&options, &plan, &budget).is_ok());
        for case in [
            "retries",
            "corrections",
            "timeout",
            "zero-timeout",
            "multiple",
            "phase",
            "role",
            "category",
            "runtime",
            "paths",
            "effort",
            "model",
            "fallback",
        ] {
            let mut changed = plan.clone();
            match case {
                "retries" => changed.max_child_retries = 1,
                "corrections" => changed.max_gate_corrections = 1,
                "timeout" => changed.child_timeout_seconds = 1201,
                "zero-timeout" => changed.child_timeout_seconds = 0,
                "multiple" => changed.assignments.push(changed.assignments[0].clone()),
                "phase" => changed.assignments[0].phase = AssignmentPhase::Planning,
                "role" => changed.assignments[0].role = AgentRole::ChildOrchestrator,
                "category" => {
                    changed.assignments[0].role_category = Some(RoleCategory::DelegatingCoordinator)
                }
                "runtime" => changed.assignments[0].runtime = None,
                "paths" => changed.assignments[0].assigned_paths.clear(),
                "effort" => {
                    changed
                        .role_models
                        .get_mut(&AgentRole::Worker)
                        .unwrap()
                        .reasoning_effort = Some("xhigh".into())
                }
                "model" => {
                    changed
                        .role_models
                        .get_mut(&AgentRole::Worker)
                        .unwrap()
                        .model = None
                }
                "fallback" => {
                    changed
                        .role_models
                        .get_mut(&AgentRole::Worker)
                        .unwrap()
                        .unavailable_model_fallback = UnavailableModelFallback::RuntimeDefault
                }
                _ => unreachable!(),
            }
            assert!(
                qualification_candidate(&options, &changed, &budget).is_err(),
                "{case}"
            );
        }
        for tokens in [None, Some(0), Some(160_001)] {
            let mut changed = budget.clone();
            changed.limits.hard_tokens = tokens;
            assert!(qualification_candidate(&options, &plan, &changed).is_err());
        }
        let mut no_reservation = budget.clone();
        no_reservation.role_token_reservations.clear();
        assert!(qualification_candidate(&options, &plan, &no_reservation).is_err());
        let mut nested = options.clone();
        nested.parent_node = Some("parent".into());
        assert!(qualification_candidate(&nested, &plan, &budget).is_err());
        nested.parent_node = None;
        nested.runtime = SupervisorRuntime::DeepSeek;
        assert!(qualification_candidate(&nested, &plan, &budget).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn archived_intent_is_required_and_cannot_authorize_another_identity_or_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let repo = temp.path().canonicalize()?;
        let (options, plan, budget) = fixture(&repo);
        let run = options.run_id.as_str();
        let worker = &plan.assignments[0].id;
        assert!(!admits_worker(&repo, run, worker));
        let guard = bind_operator_run(&repo, run)?;
        assert!(bind_operator_run(&repo, run).is_err());
        assert!(!admits_worker(&repo, run, worker));
        let mut wrong_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            RunId::new("other-qualification-run")?,
            "qualification-test",
        )?;
        assert!(archive_and_admit(&mut wrong_writer, &repo, &options, &plan, &budget).is_err());
        assert!(!admits_worker(&repo, run, worker));
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "qualification-test",
        )?;
        std::fs::write(writer.run_dir().join("qualification"), "blocked directory")?;
        assert!(archive_and_admit(&mut writer, &repo, &options, &plan, &budget).is_err());
        assert!(!admits_worker(&repo, run, worker));
        std::fs::remove_file(writer.run_dir().join("qualification"))?;
        archive_and_admit(&mut writer, &repo, &options, &plan, &budget)?;
        assert!(admits_worker(&repo, run, worker));
        assert!(writable_candidate_matches(
            &repo,
            run,
            worker,
            Some("deepseek-synthetic"),
            Some("high")
        ));
        for (other_repo, other_run, other_worker, model, effort) in [
            (
                repo.as_path(),
                "other-run",
                worker.as_str(),
                Some("deepseek-synthetic"),
                Some("high"),
            ),
            (
                repo.as_path(),
                run,
                "other-worker",
                Some("deepseek-synthetic"),
                Some("high"),
            ),
            (
                Path::new("other-repo"),
                run,
                worker.as_str(),
                Some("deepseek-synthetic"),
                Some("high"),
            ),
            (
                repo.as_path(),
                run,
                worker.as_str(),
                Some("different-model"),
                Some("high"),
            ),
            (
                repo.as_path(),
                run,
                worker.as_str(),
                Some("deepseek-synthetic"),
                Some("max"),
            ),
            (repo.as_path(), run, worker.as_str(), None, Some("high")),
        ] {
            assert!(!writable_candidate_matches(
                other_repo,
                other_run,
                other_worker,
                model,
                effort
            ));
        }
        let evidence: serde_json::Value =
            serde_json::from_slice(&std::fs::read(writer.run_dir().join(EVIDENCE_PATH))?)?;
        assert_eq!(evidence["production_qualified"], false);
        assert_eq!(evidence["source"], "operator_cli");
        assert_eq!(evidence["assignment_id"], worker.as_str());
        assert!(archive_and_admit(&mut writer, &repo, &options, &plan, &budget).is_err());
        drop(guard);
        assert!(!admits_worker(&repo, run, worker));
        // A saved receipt is not authority for a resumed run.
        let _new_guard = bind_operator_run(&repo, run)?;
        assert!(!admits_worker(&repo, run, worker));
        assert!(!production_qualified());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn missing_tampered_or_replaced_intent_revokes_worker_and_selection_admission() -> Result<()> {
        for case in ["missing", "tampered", "replaced"] {
            let temp = tempfile::tempdir()?;
            git2::Repository::init(temp.path())?;
            let repo = temp.path().canonicalize()?;
            let (options, plan, budget) = fixture(&repo);
            let run = options.run_id.as_str();
            let worker = &plan.assignments[0].id;
            let _guard = bind_operator_run(&repo, run)?;
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                options.run_id.clone(),
                "qualification-test",
            )?;
            archive_and_admit(&mut writer, &repo, &options, &plan, &budget)?;
            assert!(admits_worker(&repo, run, worker));
            assert!(selection_matches(&repo, run, "deepseek-synthetic", "high"));
            let path = writer.run_dir().join(EVIDENCE_PATH);
            match case {
                "missing" => std::fs::remove_file(&path)?,
                "tampered" => std::fs::write(&path, b"{}")?,
                "replaced" => {
                    let replacement = path.with_extension("replacement");
                    std::fs::write(&replacement, std::fs::read(&path)?)?;
                    std::fs::remove_file(&path)?;
                    std::fs::rename(replacement, &path)?;
                }
                _ => unreachable!(),
            }
            assert!(operator_flag_bound(&repo, run));
            assert!(!admits_worker(&repo, run, worker), "{case}");
            assert!(
                !selection_matches(&repo, run, "deepseek-synthetic", "high"),
                "{case}"
            );
            assert!(
                !writable_candidate_matches(
                    &repo,
                    run,
                    worker,
                    Some("deepseek-synthetic"),
                    Some("high")
                ),
                "{case}"
            );
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[test]
    fn unsupported_archive_custody_cannot_admit_worker_or_selection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let repo = temp.path().canonicalize()?;
        let (options, plan, _) = fixture(&repo);
        let run = options.run_id.as_str();
        let worker = &plan.assignments[0].id;
        let _guard = bind_operator_run(&repo, run)?;
        let error = match ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "unsupported-custody-test",
        ) {
            Ok(_) => bail!("unsupported private archive custody unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}")
                .contains("verified no-follow safe-root handles are unsupported on this platform"),
            "{error:#}"
        );
        assert!(operator_flag_bound(&repo, run));
        assert!(!admits_worker(&repo, run, worker));
        assert!(!selection_matches(&repo, run, "deepseek-synthetic", "high"));
        assert!(!writable_candidate_matches(
            &repo,
            run,
            worker,
            Some("deepseek-synthetic"),
            Some("high")
        ));
        assert!(!production_qualified());
        Ok(())
    }
}
