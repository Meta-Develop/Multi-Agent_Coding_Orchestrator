#[cfg(target_os = "linux")]
use super::*;

#[cfg(target_os = "linux")]
#[test]
fn authenticated_source_head_binds_real_child_base_at_admission() {
    skip_without_containment!();
    for scenario in [
        "different_primary",
        "equal_head",
        "primary_moves_before_admission",
    ] {
        let (temp, repo) = injected_repository();
        let primary_a = current_head_oid(&repo).expect("initial primary head");
        fs::write(repo.join("README.md"), "authenticated PR head B\n")
            .expect("write source head fixture");
        commit_injected_repository(&repo, "source head B");
        let source_b = current_head_oid(&repo).expect("source head B");
        let expected = source_b;
        if scenario == "different_primary" {
            run_injected_git(&repo, &["reset", "--hard", &primary_a.to_string()]);
        }
        let assignment = injected_assignment(false);
        let plan = injected_plan(assignment.clone(), 0);
        let _cam = crate::supervise::scheduler::install_positive_injected_cam_fixture(
            &temp,
            &test_runtime_model_catalog(&plan, SupervisorRuntime::Codex)
                .expect("supplied positive fixture catalog"),
        )
        .expect("hold one isolated injected CAM observation for this source scenario");
        let plan_file = temp.path().join("source-base-plan.json");
        let mut metadata = SupervisorPlanMetadata::default();
        let _routing_policy = bind_assessed_injected_plan(&plan, &repo, &mut metadata)
            .expect("bind assessed injected source-base plan");
        let mut document = serde_json::to_value(&plan).expect("serialize supervisor plan");
        document["resolved_routing_policy"] =
            serde_json::to_value(&metadata.resolved_routing_policy)
                .expect("serialize resolved routing policy");
        document["task_routing_assessment"] =
            serde_json::to_value(&metadata.task_routing_assessment)
                .expect("serialize task routing assessment");
        fs::write(
            &plan_file,
            serde_json::to_vec_pretty(&document).expect("serialize supervisor plan"),
        )
        .expect("write supervisor plan");
        let run_id = RunId::new(format!("source-base-{}", scenario.replace('_', "-")))
            .expect("scenario run id");
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file,
            run_id: run_id.clone(),
            parent_node: None,
            codex_bin: PathBuf::from("unused-injected-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(injected_machine_global_retention(temp.path())),
        };
        let source_dispatch_started = AtomicBool::new(false);
        let cancellation_observed = AtomicBool::new(false);
        let primary_at_admission = std::cell::Cell::new(None);
        let mut before_dispatch = |_plan: &SupervisorPlan| {
            if scenario == "primary_moves_before_admission" {
                fs::write(repo.join("README.md"), "primary head C\n")
                    .expect("write concurrent primary change");
                commit_injected_repository(&repo, "primary head C after admission");
            }
            primary_at_admission.set(Some(
                current_head_oid(&repo).expect("admitted primary HEAD"),
            ));
            Ok(None)
        };
        let mut invocations = 0_usize;
        let mut runner = |command: &ExternalAgentCommand, _cancel: &ProcessCancellation| {
            invocations += 1;
            assert_eq!(
                current_head_oid(&command.cwd).expect("actual child execution head"),
                expected,
                "model dispatch must execute from authenticated source head"
            );
            if command
                .output_last_message
                .to_string_lossy()
                .contains("review-auditor")
            {
                let child = injected_child_report(&assignment);
                write_injected_json(
                    &command.output_last_message,
                    &injected_auditor_report(&assignment, &child),
                );
            } else {
                fs::write(command.cwd.join("README.md"), "child candidate\n")
                    .expect("write injected candidate");
                let mut child = injected_child_report(&assignment);
                child.files_changed = vec![PathBuf::from("README.md")];
                write_injected_json(&command.output_last_message, &child);
            }
            injected_verified_run(command)
        };
        let cascade = run_supervisor_plan_file_cascade_with_runner_and_gate_for_autopilot(
            options,
            &run_id,
            None,
            &cancellation_observed,
            AutopilotSourceDispatchBinding {
                started: &source_dispatch_started,
                expected_head: Some(expected),
                generated_document: None,
            },
            &mut before_dispatch,
            &mut runner,
        )
        .expect("finalize bound source supervisor run");
        assert!(
            invocations > 0,
            "authenticated source B must reach supervised runner for {scenario}"
        );
        assert!(cascade
            .source_report
            .gate_denials
            .iter()
            .all(|denial| denial.context.owner != "source_head_not_execution_base"));
        assert_eq!(
            current_head_oid(&repo).expect("primary after source-rooted dispatch"),
            primary_at_admission
                .get()
                .expect("captured admitted primary"),
            "source-rooted dispatch must preserve the admitted primary for {scenario}"
        );
        if scenario == "different_primary" {
            assert_eq!(
                primary_at_admission.get(),
                Some(primary_a),
                "A and B differ at supervisor admission"
            );
        }
    }
}
