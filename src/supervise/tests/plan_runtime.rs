use super::*;

#[test]
fn deepseek_plan_shapes_allow_qualification_worker_but_refuse_authority_and_delegation(
) -> Result<()> {
    let worker: OrchestratorAssignment = serde_json::from_value(json!({
        "id": "qualification-worker", "phase": "execution", "runtime": "deepseek",
        "role": "worker", "role_category": "non_delegating_terminal_worker",
        "assigned_paths": ["README.md"], "worker_assignments": []
    }))?;
    let mut plan: SupervisorPlan = serde_json::from_str(include_str!(
        "../../../examples/supervise/qualification-grok47-acp.json"
    ))?;
    plan.assignments = vec![worker.clone()];
    // Shape validation alone must not reject the in-scope writable Worker,
    // nor grant any run-scoped exception to it.
    validate_assignment_phase_contract(&plan)?;
    assert!(!deepseek_qualification::admits_worker(
        Path::new("unbound"),
        "run",
        &worker.id
    ));
    for role in [
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Auditor,
        AgentRole::GateClassifier,
    ] {
        let mut changed = plan.clone();
        changed.assignments[0].role = role;
        changed.assignments[0].role_category = None;
        assert!(
            validate_assignment_phase_contract(&changed).is_err(),
            "{role:?}"
        );
    }
    let mut planning = plan.clone();
    planning.assignments[0].phase = AssignmentPhase::Planning;
    assert!(validate_assignment_phase_contract(&planning).is_err());
    let mut delegating = plan.clone();
    delegating.assignments[0].role_category = Some(RoleCategory::DelegatingCoordinator);
    assert!(validate_assignment_phase_contract(&delegating).is_err());
    let mut nested = plan.clone();
    nested.assignments[0]
        .worker_assignments
        .push(serde_json::from_value(json!({
            "id": "nested-worker", "assigned_paths": ["README.md"]
        }))?);
    assert!(validate_assignment_phase_contract(&nested).is_err());
    plan.assignments[0].role = AgentRole::Researcher;
    plan.assignments[0].role_category = Some(RoleCategory::ReadOnlyResearcher);
    validate_assignment_phase_contract(&plan)?;
    plan.assignments[0].role_category = None;
    assert!(validate_assignment_phase_contract(&plan).is_err());
    plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    assert!(validate_assignment_phase_contract(&plan).is_err());
    Ok(())
}

// Bounded repository inventory needs Linux containment; parsing authored plans
// and validating their shapes below remain available on every platform.
#[cfg(not(target_os = "linux"))]
#[test]
fn planning_entry_points_reject_unavailable_bounded_inventory() {
    let (temp, repo) = injected_repository();
    let spec = "- Update README.md.\n";
    let task_file = temp.path().join("task.md");
    fs::write(&task_file, spec).expect("write portable task fixture");
    let goal_error = supervisor_plan_document_from_goal_spec(&repo, "Update readme", spec)
        .expect_err("goal planning must reject unavailable bounded inventory");
    let task_error = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect_err("task-file planning must reject unavailable bounded inventory");
    let config = crate::planning::ProviderPlanningConfig::new("lower", "planner-model");
    let mut provider = crate::llm::fake::FakeProvider::new("fake-planner", "planner-model");
    let provider_error = crate::planning::propose_task_decomposition_with_provider(
        &repo,
        "Update readme",
        spec,
        &mut provider,
        &config,
    )
    .expect_err("provider planning must reject inventory before requesting a proposal");
    for error in [goal_error, task_error, provider_error] {
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("repository inventory failed"),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains(
                "bounded worktree status requires the verified Linux containment boundary"
            ),
            "{diagnostic}"
        );
    }
}

// The ordinary supervisor core must reject unsupported no-follow state access
// even for a simulation, a catalog failure, or a malformed objective profile.
#[cfg(not(unix))]
#[test]
fn supervisor_entry_point_rejects_unsupported_state_before_dispatch_or_artifacts() {
    let (temp, repo) = injected_repository();
    fs::write(
        repo.join(crate::objective_profile::OBJECTIVE_PROFILE_OVERRIDE_FILE),
        br#"{"schema_version":1,"profiles":[],"unexpected":true}"#,
    )
    .expect("write invalid objective profile fixture");
    for (case, runtime) in [
        ("unsupported-state-codex", SupervisorRuntime::Codex),
        ("unsupported-state-fake", SupervisorRuntime::Fake),
        ("unsupported-state-catalog", SupervisorRuntime::Codex),
    ] {
        let plan = injected_plan(injected_assignment(false), 0);
        let mut options = injected_options(&repo, temp.path(), case);
        options.runtime = runtime;
        let catalog = if case == "unsupported-state-catalog" {
            Err(Box::new(EnvironmentFailure::runtime_model_catalog(
                "injected catalog failure".to_string(),
            )))
        } else if runtime == SupervisorRuntime::Fake {
            Ok(RuntimeModelCatalog::LocalDeterministicFake)
        } else {
            Ok(injected_codex_runtime_catalog(&[DEFAULT_PROFILE_MODEL]))
        };
        let mut invocations = 0;
        let mut runner = |_command: &ExternalAgentCommand| {
            invocations += 1;
            panic!("unsupported state access must prevent external dispatch")
        };
        let error = run_supervisor_plan_with_runtime_model_catalog_and_runner(
            plan,
            SupervisorConsultantPlan::default(),
            options,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            catalog,
            &mut runner,
        )
        .expect_err("unsupported state backend must fail closed");
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("repository worktree is not safely reachable"),
            "{case}: {diagnostic}"
        );
        assert!(
            diagnostic
                .contains("verified no-follow safe-root handles are unsupported on this platform"),
            "{case}: {diagnostic}"
        );
        assert_eq!(invocations, 0, "{case}");
        assert!(
            !repo
                .join(RunArtifactFamily::Supervise.run_root())
                .join(case)
                .exists(),
            "unsupported backend must not create invocation scratch or journals: {case}"
        );
    }
}

#[cfg(not(unix))]
#[test]
fn operator_prior_binding_rejects_unsupported_path_confinement() {
    let (_temp, repo) = injected_repository();
    let relative = Path::new("objective-profile-fixture-prior.json");
    fs::write(repo.join(relative), b"{}\n").expect("write regular prior fixture");
    let error = match super::prior_input::bind_operator_prior_data(&repo, relative) {
        Ok(_) => panic!("unsupported prior confinement must not install a binding"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains(
            "operator prior data requires Unix component-wise repository path confinement"
        ),
        "unexpected prior confinement error: {error:#}"
    );
    assert!(super::prior_input::captured_binding().is_none());
}

fn operator_summary_report() -> SupervisorFinalReport {
    serde_json::from_str(include_str!(
        "../../../fixtures/schemas/supervisor-final-report-v1.valid.json"
    ))
    .unwrap()
}

fn operator_summary_denial(name: &str) -> GateDenial {
    GateDenial::from_claim_conflict(name, name, ["src/lib.rs"]).unwrap()
}

fn operator_summary_outcome(
    denial: &GateDenial,
    terminal_class: GateCorrectionTerminalClass,
    correction_attempts: u8,
) -> GateCorrectionOutcomeRecord {
    GateCorrectionOutcomeRecord {
        denial_id: denial.denial_id.as_str().to_string(),
        correction_correlation_id: denial.correction_correlation_id.as_str().to_string(),
        route: denial.route,
        terminal_class,
        correction_attempts,
    }
}

#[test]
fn operator_summary_resolved_denials_are_unique_ordered_and_use_last_attempts() {
    let mut report = operator_summary_report();
    let first = operator_summary_denial("first");
    let second = operator_summary_denial("second");
    report.gate_denials = vec![first.clone(), second.clone(), first.clone()];
    report.gate_correction_outcomes = vec![
        operator_summary_outcome(&second, GateCorrectionTerminalClass::SelfCorrected, 2),
        operator_summary_outcome(&first, GateCorrectionTerminalClass::SelfCorrected, 1),
        operator_summary_outcome(&first, GateCorrectionTerminalClass::SelfCorrected, 3),
    ];

    let summary = render_supervisor_operator_summary(&report);
    assert!(!summary.contains("## Failures"));
    let resolved = summary
        .split_once("## Resolved gate denials\n\n")
        .unwrap()
        .1
        .split_once("\n\n## Remaining risk")
        .unwrap()
        .0;
    assert_eq!(
        resolved,
        format!(
            "- gate: {} (self-corrected; correction attempts: 3)\n- gate: {} (self-corrected; correction attempts: 2)",
            first.denial_id.as_str(),
            second.denial_id.as_str()
        )
    );
}

#[test]
fn operator_summary_unresolved_denials_remain_failures() {
    let mut report = operator_summary_report();
    let exhausted = operator_summary_denial("exhausted");
    let escalated = operator_summary_denial("escalated");
    let no_outcome = operator_summary_denial("no-outcome");
    let mixed = operator_summary_denial("mixed");
    let mixed_reversed = operator_summary_denial("mixed-reversed");
    report.gate_denials = vec![
        exhausted.clone(),
        escalated.clone(),
        no_outcome,
        mixed.clone(),
        mixed_reversed.clone(),
    ];
    report.gate_correction_outcomes = vec![
        operator_summary_outcome(&exhausted, GateCorrectionTerminalClass::Exhausted, 2),
        operator_summary_outcome(&escalated, GateCorrectionTerminalClass::Escalated, 1),
        operator_summary_outcome(&mixed, GateCorrectionTerminalClass::SelfCorrected, 1),
        operator_summary_outcome(&mixed, GateCorrectionTerminalClass::Exhausted, 2),
        operator_summary_outcome(&mixed_reversed, GateCorrectionTerminalClass::Exhausted, 2),
        operator_summary_outcome(
            &mixed_reversed,
            GateCorrectionTerminalClass::SelfCorrected,
            1,
        ),
    ];

    let summary = render_supervisor_operator_summary(&report);
    assert!(!summary.contains("## Resolved gate denials"));
    let failures = summary
        .split_once("## Failures\n\n")
        .unwrap()
        .1
        .split_once("\n\n## Remaining risk")
        .unwrap()
        .0;
    assert_eq!(
        failures,
        report
            .gate_denials
            .iter()
            .map(|denial| format!("- gate: {}", denial.denial_id.as_str()))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn operator_summary_error_findings_follow_environment_and_gates_in_report_order() {
    let mut report = operator_summary_report();
    let unresolved = operator_summary_denial("unresolved");
    let resolved = operator_summary_denial("resolved");
    report.gate_denials = vec![resolved.clone(), unresolved.clone()];
    report.gate_correction_outcomes = vec![operator_summary_outcome(
        &resolved,
        GateCorrectionTerminalClass::SelfCorrected,
        1,
    )];
    report.environment_failures = vec![EnvironmentFailure::runtime_model_catalog(
        "catalog unavailable".to_string(),
    )];
    report.findings = [
        (FindingSeverity::Warning, "warning omitted"),
        (FindingSeverity::Error, "first error"),
        (FindingSeverity::Info, "info omitted"),
        (FindingSeverity::Error, "second error"),
    ]
    .into_iter()
    .map(|(severity, message)| Finding {
        severity,
        message: message.to_string(),
        paths: Vec::new(),
    })
    .collect();

    let summary = render_supervisor_operator_summary(&report);
    let failures = summary
        .split_once("## Failures\n\n")
        .unwrap()
        .1
        .split_once("\n\n## Resolved gate denials")
        .unwrap()
        .0;
    assert_eq!(
        failures,
        format!(
            "- environment: environment preflight reported runtime_model_catalog_unavailable: catalog unavailable\n- gate: {}\n- finding: first error\n- finding: second error",
            unresolved.denial_id.as_str()
        )
    );
    assert!(!summary.contains("warning omitted"));
    assert!(!summary.contains("info omitted"));
    assert!(summary.contains(&format!(
        "- gate: {} (self-corrected; correction attempts: 1)\n\n## Remaining risk",
        resolved.denial_id.as_str()
    )));
}

#[test]
fn operator_summary_findings_are_redacted_single_line_bounded_and_nonempty() {
    let mut report = operator_summary_report();
    let secret = "FINDING_SECRET_MARKER_83";
    report.findings = [
        format!("first line\r\nAPI_TOKEN={secret}\nlast\tline\u{0000}"),
        "\r\n\t\u{0000}".to_string(),
        "é".repeat(MAX_ENVIRONMENT_FAILURE_DIAGNOSTIC_CHARS + 1),
    ]
    .into_iter()
    .map(|message| Finding {
        severity: FindingSeverity::Error,
        message,
        paths: Vec::new(),
    })
    .collect();

    let summary = render_supervisor_operator_summary(&report);
    assert!(summary.contains("## Failures"));
    assert!(!summary.contains(secret));
    assert!(!summary
        .chars()
        .any(|character| { character.is_control() && character != '\n' }));
    let messages = summary
        .lines()
        .filter_map(|line| line.strip_prefix("- finding: "))
        .collect::<Vec<_>>();
    assert_eq!(messages.len(), 3);
    assert_eq!(
        messages[0],
        "first line API_TOKEN <redacted:secret> last line"
    );
    assert_eq!(messages[1], "<no message>");
    assert_eq!(
        messages[2].chars().count(),
        MAX_ENVIRONMENT_FAILURE_DIAGNOSTIC_CHARS
    );
    assert!(messages[2].ends_with(ENVIRONMENT_FAILURE_DIAGNOSTIC_TRUNCATION_MARKER));
    assert!(!summary.contains("## Resolved gate denials"));
}

#[test]
fn operator_summary_without_failures_omits_both_sections() {
    let mut report = operator_summary_report();
    report.findings = [FindingSeverity::Warning, FindingSeverity::Info]
        .into_iter()
        .map(|severity| Finding {
            severity,
            message: "non-error finding".to_string(),
            paths: Vec::new(),
        })
        .collect();

    let summary = render_supervisor_operator_summary(&report);
    assert!(!summary.contains("## Failures"));
    assert!(!summary.contains("## Resolved gate denials"));
    assert!(!summary.contains("- finding:"));
}

fn operator_pricing_fields(value: &Value) -> Value {
    Value::Object(
        [
            "pricing_contract",
            "pricing_plan_id",
            "model_pricing",
            "pricing_binding",
        ]
        .into_iter()
        .filter_map(|field| {
            value
                .get(field)
                .map(|value| (field.to_owned(), value.clone()))
        })
        .collect(),
    )
}

#[test]
fn operator_contract_plan_loader_is_strict_bounded_and_schema_visible() {
    let mut plan = injected_plan(injected_assignment(false), 0);
    inject_priced_process_roles(&mut plan, "synthetic-model", 2.0);
    let document = super::budget::operator_pricing_document(&plan);
    let source = document.to_string();
    let loaded = parse_supervisor_plan_with_consultant(&source).unwrap();
    let normalized = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .unwrap();
    let reloaded = parse_supervisor_plan_with_consultant(&normalized.to_string()).unwrap();
    assert_eq!(
        loaded.plan_metadata.operator_pricing,
        reloaded.plan_metadata.operator_pricing
    );

    let schema: Value = serde_json::from_str(include_str!(
        "../../../schemas/operator-pricing-plan-v1.schema.json"
    ))
    .unwrap();
    assert_eq!(schema, operator_pricing_plan_schema_value());
    let url = "urn:test:operator-pricing-plan";
    let mut compiler = boon::Compiler::new();
    compiler.set_default_draft(boon::Draft::V2020_12);
    compiler.add_resource(url, schema).unwrap();
    let mut schemas = boon::Schemas::new();
    let index = compiler.compile(url, &mut schemas).unwrap();
    schemas
        .validate(&operator_pricing_fields(&document), index)
        .unwrap();
    schemas
        .validate(&operator_pricing_fields(&normalized), index)
        .unwrap();
    schemas.validate(&json!({}), index).unwrap();
    let mut unknown_field = operator_pricing_fields(&document);
    unknown_field["unexpected"] = json!(true);
    assert!(schemas.validate(&unknown_field, index).is_err());
    for fixture in [
        include_str!("../../../fixtures/schemas/operator-pricing-plan-v1.valid.json"),
        include_str!("../../../fixtures/schemas/operator-pricing-plan-zero-v1.valid.json"),
    ] {
        let mut fixture_plan: SupervisorPlan = serde_json::from_str(fixture).unwrap();
        assert!(operator_pricing::load(fixture, &mut fixture_plan)
            .unwrap()
            .is_some());
    }
    let mut invalid = document.clone();
    invalid["pricing_contract"]["unexpected"] = json!(true);
    assert!(schemas
        .validate(&operator_pricing_fields(&invalid), index)
        .is_err());
    assert!(parse_supervisor_plan_with_consultant(&invalid.to_string()).is_err());

    for duplicate in [
        source.replacen("\"schema_version\":1", "\"schema_version\":1,\"schema_version\":1", 1),
        source.replacen("\"input_usd_per_million_tokens\":2.0", "\"input_usd_per_million_tokens\":2.0,\"input_usd_per_million_tokens\":2.0", 1),
        source.replacen("\"model_pricing\":", &format!("\"model_pricing\":{},\"model_pricing\":", document["model_pricing"]), 1),
        source.replacen("\"synthetic-model\":{", "\"synthetic-model\":{\"input_usd_per_million_tokens\":2.0,\"output_usd_per_million_tokens\":2.0},\"synthetic-model\":{", 1),
    ] {
        assert_ne!(duplicate, source);
        assert!(parse_supervisor_plan_with_consultant(&duplicate).is_err());
    }
    assert!(parse_supervisor_plan_with_consultant(
        &" ".repeat(MAX_SUPERVISOR_INPUT_BYTES as usize + 1)
    )
    .is_err());
}

#[cfg(unix)]
#[test]
fn operator_contract_frozen_bytes_and_resume_reject_mutation_expiry_and_scope() {
    let (_temp, repo) = injected_repository();
    let mut plan = injected_plan(injected_assignment(false), 0);
    inject_priced_process_roles(&mut plan, "synthetic-model", 0.0);
    let document = super::budget::operator_pricing_document(&plan);
    let price_bytes = serde_json::to_string_pretty(&document["model_pricing"]).unwrap();
    let contract_bytes = serde_json::to_string_pretty(&document["pricing_contract"]).unwrap();
    let source = document
        .to_string()
        .replace(&document["model_pricing"].to_string(), &price_bytes)
        .replace(&document["pricing_contract"].to_string(), &contract_bytes);
    let loaded = parse_supervisor_plan_with_consultant(&source).unwrap();
    let binding =
        serde_json::to_value(loaded.plan_metadata.operator_pricing.as_ref().unwrap()).unwrap();
    assert_eq!(binding["contract_json"], contract_bytes);
    assert_eq!(binding["price_map_json"], price_bytes);
    let run_id = RunId::new("operator-contract-frozen").unwrap();
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "pricing-test",
    )
    .unwrap();
    write_plan_snapshot(
        &mut writer,
        Path::new("assignments/supervisor-plan.json"),
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .unwrap();
    let archived_schema = writer
        .read_authenticated(
            Path::new("schemas/operator-pricing-plan-v1.schema.json"),
            MAX_SUPERVISOR_REPORT_BYTES,
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&archived_schema).unwrap(),
        operator_pricing_plan_schema_value()
    );
    let snapshot = writer
        .read_authenticated(
            Path::new("assignments/supervisor-plan.json"),
            MAX_SUPERVISOR_INPUT_BYTES as usize,
        )
        .unwrap();
    operator_pricing::verify_snapshot(&snapshot, Some(&loaded.plan_metadata)).unwrap();
    for changed in [
        document.to_string(),
        source.replace("synthetic-plan", "different-plan"),
    ] {
        let current = parse_supervisor_plan_with_consultant(&changed).unwrap();
        assert!(
            operator_pricing::verify_snapshot(&snapshot, Some(&current.plan_metadata)).is_err()
        );
    }
    let mut expired = document.clone();
    expired["pricing_contract"]["valid_through"] = json!("2001-01-01");
    let expired = parse_supervisor_plan_with_consultant(&expired.to_string()).unwrap();
    let expired = supervisor_plan_value(
        &expired.plan,
        &expired.consultant,
        &expired.assignment_metadata,
        &expired.plan_metadata,
    )
    .unwrap();
    assert!(
        operator_pricing::verify_snapshot(&serde_json::to_vec(&expired).unwrap(), None).is_err()
    );
    let mut changed_plan = loaded.plan.clone();
    changed_plan
        .model_pricing
        .get_mut("synthetic-model")
        .unwrap()
        .input_usd_per_million_tokens = 1.0;
    assert!(supervisor_plan_value(
        &changed_plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata
    )
    .is_err());
    writer
        .write_bytes(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            b"{}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )
        .unwrap();
    let path = writer.run_dir().join("assignments/supervisor-plan.json");
    writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .unwrap();
    operator_pricing::verify_continuation(&repo, &run_id, Some(&loaded.plan_metadata)).unwrap();
    fs::write(path, b"{}\n").unwrap();
    assert!(
        operator_pricing::verify_continuation(&repo, &run_id, Some(&loaded.plan_metadata)).is_err()
    );
}
#[cfg(target_os = "linux")]
use crate::supervise::selection_bridge::{
    bind_test_selector_triple_catalog, selector_effort_as_str,
};

#[cfg(unix)]
fn default_resolved_objective_profile() -> ResolvedObjectiveProfile {
    ResolvedObjectiveProfile {
        profile: crate::objective_profile::default_objective_profile()
            .binding()
            .expect("default objective profile binding"),
        source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
    }
}

fn quota_config_fixture(extra: &str) -> String {
    format!(
        r#"{{
          "version": 1,
          "pools": [{{
            "runtime": "codex",
            "account": "operator",
            "pool_kind": "subscription_included",
            "window": "calendar_month",
            "nominal_capacity": {{"units": 1000}},
            "rate_limits": {{"max_concurrent_sessions": 2}},
            "exhaustion_behavior": "fail_closed"{extra}
          }}]
        }}"#
    )
}

#[test]
fn operator_quota_config_binding_is_repository_local_strict_and_scoped() {
    let temp = tempfile::tempdir().expect("temp repo");
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).expect("create repo");
    Repository::init(&repo).expect("initialize repo");
    fs::create_dir(repo.join("config")).expect("create config directory");
    fs::write(repo.join("config/quota.json"), quota_config_fixture(""))
        .expect("write quota config");

    assert!(current_operator_quota_config_binding().is_none());
    {
        let _guard = bind_operator_quota_config(&repo, "config/quota.json")
            .expect("bind strict repository-local quota config");
        let context = live_quota_context_for_run(&repo)
            .expect("load live quota context")
            .expect("configured quota context");
        assert_eq!(context.relative_path, PathBuf::from("config/quota.json"));
        assert_eq!(context.config.pools.len(), 1);
        assert_eq!(
            live_quota_concurrency_bound(&context).expect("cap"),
            Some(2)
        );
    }
    assert!(current_operator_quota_config_binding().is_none());

    for unsafe_path in [
        PathBuf::from("../outside.json"),
        repo.join("config/quota.json"),
    ] {
        let error = bind_operator_quota_config(&repo, &unsafe_path)
            .expect_err("quota config path must be repository-relative");
        assert!(
            error.to_string().contains("repository-relative"),
            "unexpected unsafe-path error: {error:#}"
        );
    }

    fs::write(
        repo.join("config/unknown.json"),
        quota_config_fixture(", \"unknown\": true"),
    )
    .expect("write invalid strict config");
    let error = bind_operator_quota_config(&repo, "config/unknown.json")
        .expect_err("unknown quota config field must fail closed");
    assert!(error.to_string().contains("strict schema"), "{error:#}");
}

#[cfg(unix)]
#[test]
fn operator_quota_config_binding_refuses_symlinked_input() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp repo");
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).expect("create repo");
    Repository::init(&repo).expect("initialize repo");
    fs::write(repo.join("quota-target.json"), quota_config_fixture(""))
        .expect("write quota target");
    symlink("quota-target.json", repo.join("quota-link.json")).expect("create quota symlink");

    let error = bind_operator_quota_config(&repo, "quota-link.json")
        .expect_err("quota config symlink must fail closed");
    assert!(
        format!("{error:#}")
            .to_ascii_lowercase()
            .contains("symbolic"),
        "unexpected symlink refusal: {error:#}"
    );
}

#[cfg(unix)]
#[test]
fn completed_quota_refresh_switches_the_next_actual_assignment_launch_to_cursor() {
    use crate::{
        budget_ledger::WorkspaceBudgetLedger,
        optimizer::{
            ids::RuntimeSlug,
            quota_pools::{
                AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
                PoolReference, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
            },
        },
    };

    let (temp, repo_path) = injected_repository();
    fs::write(repo_path.join("SECOND.md"), "second baseline\n").expect("write second fixture");
    commit_injected_repository(&repo_path, "second fixture path");
    fs::create_dir(repo_path.join("config")).expect("create quota config directory");
    let cursor_reference = PoolReference {
        runtime: RuntimeSlug::new("cursor").expect("cursor runtime"),
        account: AccountId::new("cursor-metered").expect("cursor account"),
        window: ResetWindow::None,
    };
    let quota_config = QuotaConfig {
        version: QUOTA_CONFIG_VERSION,
        pools: vec![
            EntitlementDescriptor {
                runtime: RuntimeSlug::new("codex").expect("codex runtime"),
                account: AccountId::new("codex-included").expect("codex account"),
                pool_kind: PoolKind::SubscriptionIncluded,
                window: ResetWindow::None,
                nominal_capacity: NominalCapacity::Units(10),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::Degrade,
                authorized_alternatives: vec![cursor_reference.clone()],
                declared_list_price_microunits: None,
            },
            EntitlementDescriptor {
                runtime: cursor_reference.runtime.clone(),
                account: cursor_reference.account.clone(),
                pool_kind: PoolKind::Metered,
                window: cursor_reference.window,
                nominal_capacity: NominalCapacity::Unknown,
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: Some(500),
            },
        ],
    };
    quota_config.validate().expect("valid degrade quota config");
    fs::write(
        repo_path.join("config/quota.json"),
        serde_json::to_vec_pretty(&quota_config).expect("serialize quota config"),
    )
    .expect("write quota config");
    let cursor_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/runtime_adapter/cursor/captured-minimal-20260820.txt");
    let _catalog_guard = bind_test_cursor_catalog_fixture(&cursor_fixture)
        .expect("bind hermetic advertised Cursor catalog");
    let _quota_guard = bind_operator_quota_config(&repo_path, "config/quota.json")
        .expect("bind operator quota config");

    let mut first = injected_named_assignment("quota-first", "README.md");
    first.role = AgentRole::Worker;
    first.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let mut second = injected_named_assignment("quota-second", "SECOND.md");
    second.role = AgentRole::Worker;
    second.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let mut plan = injected_multi_plan(vec![first.clone(), second.clone()], 0);
    let options = injected_options(&repo_path, temp.path(), "quota-live-sequential");
    let catalog = test_runtime_model_catalog(&plan, SupervisorRuntime::Codex)
        .expect("construct Codex test catalog");
    let advertised = advertised_catalogs_for_launch(&repo_path)
        .expect("load hermetic advertised runtime catalogs");
    let quota_context = LiveQuotaSelectionContext {
        repo: repo_path.clone(),
        relative_path: PathBuf::from("config/quota.json"),
        config: quota_config.clone(),
    };
    let admission = SupervisorAdmissionPolicyInput::resolve_with_quota(
        &repo_path,
        1,
        SupervisorAdmissionConfig::default(),
        SupervisorAdmissionConfig::default(),
        Some(&quota_context),
    )
    .expect("resolve quota-aware admission input");
    let mut budget_ledger =
        RunBudgetLedger::new(RunBudgetLimits::default()).expect("create run budget ledger");
    budget_ledger
        .attach_quota_config(&repo_path, options.run_id.as_str(), &quota_config)
        .expect("attach quota config to shared run budget ledger");
    let resolved_profile = default_resolved_objective_profile();
    let mut metadata = SupervisorPlanMetadata::default();
    let _routing_policy =
        crate::supervise::bind_assessed_injected_plan(&plan, &repo_path, &mut metadata)
            .expect("assess the actual quota-refresh task");
    let selection = initialize_supervisor_selection_with_assessment(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &admission,
        &advertised,
        Some(&resolved_profile),
        SupervisorQuotaSelectionInput {
            context: Some(&quota_context),
            ledger: Some(&budget_ledger),
        },
        None,
        &[],
        metadata.task_routing_assessment.as_ref(),
    )
    .expect("initialize automatic live quota selection");
    assert!(selection.selection_preflight_failure.is_none());
    let initial_worker = selection
        .decisions
        .iter()
        .find(|event| event.role == AgentRole::Worker)
        .expect("initial Worker selection");
    assert_eq!(
        initial_worker
            .provenance
            .choice
            .as_ref()
            .expect("initial Worker choice")
            .candidate
            .runtime,
        "codex"
    );
    let automatic_state = selection
        .automatic_state
        .expect("automatic live quota replay state");
    let selected_models = plan
        .role_models
        .values()
        .filter_map(|selection| selection.model.clone())
        .collect::<Vec<_>>();
    for model in selected_models {
        plan.model_pricing.insert(
            model,
            ModelPricing {
                input_usd_per_million_tokens: 1.0,
                output_usd_per_million_tokens: 1.0,
            },
        );
    }
    let budget_config = SupervisorBudgetConfig {
        worker_live_token_limits: BTreeMap::new(),
        limits: RunBudgetLimits::default(),
        role_token_reservations: BTreeMap::from([(AgentRole::Worker, 10)]),
    };
    let launches = Mutex::new(Vec::<(String, SupervisorRuntime, Option<String>)>::new());
    let runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .expect("UTF-8 output name");
        let assignment = if name.contains(&first.id) {
            &first
        } else if name.contains(&second.id) {
            &second
        } else {
            panic!("unexpected assignment output {name}")
        };
        let auditor = name.contains("review-auditor");
        if auditor {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(assignment, &injected_child_report(assignment)),
            );
            write_injected_usage(command, 0, 0);
            return injected_verified_run(command);
        }

        let launch_runtime = if command.runtime_adapter.is_some() {
            SupervisorRuntime::Cursor
        } else {
            SupervisorRuntime::Codex
        };
        launches.lock().expect("launch observations").push((
            assignment.id.clone(),
            launch_runtime,
            command.model.clone(),
        ));
        write_injected_assignment_report(command, assignment);
        if assignment.id == first.id {
            write_injected_usage(command, 7, 3);
            injected_verified_run(command)
        } else {
            write_injected_usage(command, 2, 1);
            let mut run = injected_verified_run(command);
            if launch_runtime == SupervisorRuntime::Cursor {
                assert_eq!(command.program, PathBuf::from("cursor-agent"));
                run.publishable = false;
                run.program_trust = ExternalProgramTrust::ExplicitCustom;
                run.codex_permissions = None;
                run.side_effects = Some(SideEffectConfinementEvidence::Verified(
                    SideEffectConfinementProfileKind::ExternalCursor,
                ));
                run.cursor_managed_parent_evidence =
                    Some(crate::runtime_adapter::CursorManagedParentEvidence {
                        peer_verified: true,
                        admitted_attempts: 1,
                        completed_attempts: 1,
                        usage_attempts_covered: 1,
                        usage_is_incomplete: Some(false),
                        input_tokens: Some(2),
                        output_tokens: Some(1),
                        cache_read_tokens: Some(0),
                        cache_write_tokens: Some(0),
                        ..Default::default()
                    });
            }
            run
        }
    };

    let first_command = ExternalAgentCommand::codex(
        &options.codex_bin,
        &repo_path,
        temp.path().join("quota-first-prompt.md"),
        temp.path().join("quota-first-log.jsonl"),
        temp.path().join("quota-first-output.json"),
        Duration::from_secs(10),
    );
    let first_policy = AssignmentBudgetPolicy::default();
    let (first_launch_runtime, first_command) = bind_selected_assignment_launch_for_test(
        first_command,
        &first,
        &first_policy,
        &plan,
        &options,
        &catalog,
    )
    .expect("bind initial Codex launch");
    assert_eq!(first_launch_runtime, SupervisorRuntime::Codex);
    let mut first_budget = match reserve_dispatch_budget(
        &plan,
        &budget_config,
        &budget_ledger,
        (AgentRole::Worker, first_launch_runtime),
        &first_command,
    )
    .expect("reserve first assignment budget")
    {
        DispatchBudgetAdmission::Admitted(reservation) => reservation,
        DispatchBudgetAdmission::Refused(refusal) => {
            panic!("first assignment budget was refused: {refusal:?}")
        }
    };
    first_budget
        .mark_invoked_for_runtime(first_launch_runtime)
        .expect("mark first Codex dispatch invoked");
    let first_run = runner(&first_command);
    let first_settlement = first_budget
        .settle(&first_run, first_launch_runtime, &first_command)
        .expect("settle completed first Codex assignment");
    assert_eq!(
        first_settlement.reliability,
        DispatchUsageReliability::Reliable
    );
    assert_eq!(
        first_settlement
            .observed_usage
            .expect("first completed usage")
            .total_tokens,
        10
    );

    let completed_report = budget_ledger
        .report()
        .expect("completed first-assignment budget report");
    let second_policy = assignment_policy_after_completed_settlement_for_test(
        automatic_state,
        &second,
        &completed_report,
        &plan,
        &catalog,
        SupervisorRuntime::Codex,
    )
    .expect("refresh live quota selection through scheduler admission policy");
    assert_eq!(
        second_policy.selected_runtime_for(AgentRole::Worker),
        Some(SupervisorRuntime::Cursor)
    );
    let second_decision = second_policy
        .selector_decisions
        .iter()
        .find(|event| {
            event.assignment_id.as_deref() == Some("quota-second")
                && event.role == AgentRole::Worker
        })
        .expect("second assignment live selection");
    let second_choice = second_decision
        .provenance
        .choice
        .as_ref()
        .expect("second assignment choice");
    assert_eq!(second_choice.candidate.runtime, "cursor");
    assert_eq!(
        second_decision
            .provenance
            .quota
            .as_ref()
            .expect("second assignment quota provenance")
            .disposition,
        crate::selection::QuotaDecisionDisposition::Degraded
    );
    let cursor_model = second_choice.candidate.model.clone();
    let mut second_plan = second_policy.apply(&plan);
    assert_eq!(
        second_plan
            .role_models
            .get(&AgentRole::Worker)
            .and_then(|selection| selection.model.clone())
            .as_deref(),
        Some(cursor_model.as_str())
    );
    second_plan.model_pricing.insert(
        cursor_model.clone(),
        ModelPricing {
            input_usd_per_million_tokens: 1.0,
            output_usd_per_million_tokens: 1.0,
        },
    );
    #[cfg(target_os = "linux")]
    let _cursor_account = {
        use crate::account_authority::CURSOR_PROVIDER_ID;
        use coding_agent_manager_lib::{
            account_authority::{authority_id_for, StoredAccountRegistry},
            model::{AuthKind, StoredAccountMaterial},
            paths::stored_accounts_path,
        };

        struct CursorAccountGuard<'a> {
            run: &'a RunId,
            _registry: StoredAccountRegistry,
        }
        impl Drop for CursorAccountGuard<'_> {
            fn drop(&mut self) {
                crate::account_authority::record_observed_cursor_selection(
                    Some(self.run.as_str()),
                    CURSOR_PROVIDER_ID,
                    None,
                    None,
                );
            }
        }

        assert!(repo_path.starts_with(temp.path()));
        assert!(
            crate::account_authority::cursor_run_account_binding(options.run_id.as_str()).is_none()
        );
        let registry = StoredAccountRegistry::new(stored_accounts_path(
            &temp.path().join("quota-cursor-account"),
        ));
        registry
            .begin_add(
                CURSOR_PROVIDER_ID,
                "quota-cursor-fixture",
                "Synthetic quota-refresh Cursor account",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin owned synthetic Cursor account");
        registry
            .complete_add(CURSOR_PROVIDER_ID, "quota-cursor-fixture")
            .expect("complete owned synthetic Cursor account");
        registry
            .select_complete_revision(CURSOR_PROVIDER_ID, "quota-cursor-fixture", None)
            .expect("select owned synthetic Cursor account");
        let binding = registry
            .selected_binding(CURSOR_PROVIDER_ID)
            .expect("read owned Cursor account")
            .expect("selected owned Cursor account");
        crate::account_authority::record_observed_cursor_selection(
            Some(options.run_id.as_str()),
            CURSOR_PROVIDER_ID,
            Some(authority_id_for(registry.metadata_path())),
            Some(&binding),
        )
        .expect("freeze owned quota-refresh Cursor account");
        CursorAccountGuard {
            run: &options.run_id,
            _registry: registry,
        }
    };
    let second_command = ExternalAgentCommand::codex(
        &options.codex_bin,
        &repo_path,
        temp.path().join("quota-second-prompt.md"),
        temp.path().join("quota-second-log.jsonl"),
        temp.path().join("quota-second-output.json"),
        Duration::from_secs(10),
    );
    let (second_launch_runtime, second_command) = bind_selected_assignment_launch_for_test(
        second_command,
        &second,
        &second_policy,
        &second_plan,
        &options,
        &catalog,
    )
    .expect("bind degraded Cursor launch");
    assert_eq!(second_launch_runtime, SupervisorRuntime::Cursor);
    let mut second_budget = match reserve_dispatch_budget(
        &second_plan,
        &budget_config,
        &budget_ledger,
        (AgentRole::Worker, second_launch_runtime),
        &second_command,
    )
    .expect("reserve second assignment budget")
    {
        DispatchBudgetAdmission::Admitted(reservation) => reservation,
        DispatchBudgetAdmission::Refused(refusal) => {
            panic!("second assignment budget was refused: {refusal:?}")
        }
    };
    second_budget
        .mark_invoked_for_runtime(second_launch_runtime)
        .expect("mark second Cursor dispatch invoked");
    let second_run = runner(&second_command);
    let second_settlement = second_budget
        .settle(&second_run, second_launch_runtime, &second_command)
        .expect("settle completed second Cursor assignment");
    assert_eq!(
        second_settlement.reliability,
        DispatchUsageReliability::Estimated
    );
    assert_eq!(
        second_settlement
            .observed_usage
            .expect("second completed usage")
            .total_tokens,
        3
    );

    let observed_launches = launches.lock().expect("launch observations").clone();
    assert_eq!(observed_launches.len(), 2);
    assert_eq!(observed_launches[0].1, SupervisorRuntime::Codex);
    assert_eq!(observed_launches[1].1, SupervisorRuntime::Cursor);
    assert_eq!(
        observed_launches[1].2.as_deref(),
        Some(cursor_model.as_str())
    );
    drop(second_budget);
    drop(first_budget);
    drop(second_policy);
    drop(budget_ledger);
    let workspace =
        WorkspaceBudgetLedger::open_or_create(&repo_path).expect("reopen completed quota ledger");
    let now = crate::budget_ledger::unix_now().expect("ledger observation time");
    let codex = workspace
        .pool_usage(&quota_config.pools[0].key(), now)
        .expect("Codex pool usage");
    let cursor = workspace
        .pool_usage(&quota_config.pools[1].key(), now)
        .expect("Cursor pool usage");
    assert_eq!(codex.tokens, 10);
    assert_eq!(cursor.tokens, 10);
    assert_eq!(cursor.requests, 1);
}

#[cfg(unix)]
#[test]
fn fake_runtime_refuses_operator_quota_before_dispatch_and_no_config_stays_legacy() {
    let (temp, repo_path) = injected_repository();
    fs::create_dir(repo_path.join("config")).expect("create quota config directory");
    fs::write(
        repo_path.join("config/quota.json"),
        quota_config_fixture(""),
    )
    .expect("write quota config");
    let plan = injected_plan(injected_assignment(false), 0);
    let mut options = injected_options(&repo_path, temp.path(), "fake-quota-refusal");
    options.runtime = SupervisorRuntime::Fake;
    let invocations = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&invocations);
    let mut runner = move |_command: &ExternalAgentCommand| {
        observed.fetch_add(1, Ordering::SeqCst);
        panic!("Fake quota refusal must happen before dispatch")
    };
    let error = {
        let _quota_guard = bind_operator_quota_config(&repo_path, "config/quota.json")
            .expect("bind operator quota config");
        run_supervisor_plan_with_runtime_model_catalog_and_runner(
            plan.clone(),
            SupervisorConsultantPlan::default(),
            options,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            Ok(RuntimeModelCatalog::LocalDeterministicFake),
            &mut runner,
        )
        .expect_err("Fake runtime with quota config must refuse")
    };
    assert!(
        error
            .to_string()
            .contains("operator quota config is not valid for the nonpublishable Fake"),
        "unexpected Fake quota refusal: {error:#}"
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    let mut legacy_options = injected_options(&repo_path, temp.path(), "fake-no-quota-legacy");
    legacy_options.runtime = SupervisorRuntime::Fake;
    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        legacy_options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Ok(RuntimeModelCatalog::LocalDeterministicFake),
        &mut runner,
    )
    .expect("unconfigured Fake runtime retains legacy behavior");
    assert!(
        report.success,
        "unexpected legacy Fake failure: {report:#?}"
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
}

#[test]
fn default_child_timeout_covers_nested_worker_and_auditor_turns() {
    assert_eq!(default_child_timeout_seconds(), 1_200);
}

#[test]
fn objective_profile_request_round_trips_outside_the_public_plan_struct() {
    let default_document = serde_json::from_slice::<Value>(&bounded_loader_plan_json())
        .expect("parse default plan fixture");
    let default_loaded = parse_supervisor_plan_with_consultant(&default_document.to_string())
        .expect("load omitted objective profile");
    assert!(default_loaded.plan_metadata.objective_profile.is_none());
    let default_normalized = supervisor_plan_value(
        &default_loaded.plan,
        &default_loaded.consultant,
        &default_loaded.assignment_metadata,
        &default_loaded.plan_metadata,
    )
    .expect("normalize omitted objective profile");
    assert!(default_normalized.get("objective_profile").is_none());

    let mut named_document = default_document;
    named_document["objective_profile"] = json!("review-balanced-v2");
    let named_loaded = parse_supervisor_plan_with_consultant(&named_document.to_string())
        .expect("load named objective profile");
    assert_eq!(
        named_loaded.plan_metadata.objective_profile.as_deref(),
        Some("review-balanced-v2")
    );
    assert!(named_loaded
        .plan_metadata
        .resolved_objective_profile
        .is_none());
    let named_normalized = supervisor_plan_value(
        &named_loaded.plan,
        &named_loaded.consultant,
        &named_loaded.assignment_metadata,
        &named_loaded.plan_metadata,
    )
    .expect("normalize named objective profile");
    assert_eq!(named_normalized["objective_profile"], "review-balanced-v2");
    let reparsed = parse_supervisor_plan_with_consultant(&named_normalized.to_string())
        .expect("reparse named objective profile");
    assert_eq!(reparsed, named_loaded);

    named_document["objective_profile"] = json!({"id": "not-a-string"});
    let error = parse_supervisor_plan_with_consultant(&named_document.to_string())
        .expect_err("non-string objective profile request must fail");
    assert!(format!("{error:#}").contains("objective_profile must be a string"));
}

#[cfg(unix)]
#[test]
fn authored_profile_reaches_verified_scheduler_selection_and_exact_score_evidence() {
    let (temp, repo_path) = injected_repository();
    let profile_id = "review-sensitive-routing-v1";
    // Keep the profile-sensitive choice within the required Codex model.
    // Synthetic effort economics make high cheaper initially while xhigh needs
    // less human review; these are test priors, not provider prices/evidence.
    let mut priors = super::selection_bridge::base_selector_priors_with_terminal_worker_economics()
        .expect("profile fixture baseline priors");
    let model = priors
        .models
        .iter_mut()
        .find(|model| model.runtime == "codex" && model.model == FRONTIER_PROFILE_MODEL)
        .expect("required Codex profile");
    model.source_id = "synthetic-objective-profile-effort-tradeoff".to_string();
    model.prior_scope = "nonlive objective-profile fixture only".to_string();
    for row in &mut model.class_fit {
        if row.task_class == "localized_code_change"
            && row.effort == crate::selection::ReasoningEffort::High
        {
            row.execution_cost_microunits = 60_000;
            row.review_cost_microunits = 30_000;
        }
    }
    let snapshot = super::prior_input::OperatorPriorSnapshot {
        public_benchmarks: Vec::new(),
        schema_version: 1,
        dataset_id: "synthetic-objective-profile".to_string(),
        revision: format!("{}+effort-tradeoff-fixture", priors.revision),
        published_on: priors.published_on,
        models: priors.models,
        capability_policy: default_model_capability_policy(),
    };
    let prior_path = Path::new("objective-profile-fixture-prior.json");
    fs::write(
        repo_path.join(prior_path),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    let _prior = super::prior_input::bind_operator_prior_data(&repo_path, prior_path)
        .expect("bind synthetic objective-profile effort priors");
    fs::write(
        repo_path.join(crate::objective_profile::OBJECTIVE_PROFILE_OVERRIDE_FILE),
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "profiles": [{
                "id": profile_id,
                "version": 1,
                "quality": {
                    "held_out_percent": 50,
                    "breadth_percent": 25,
                    "anti_shortcut_percent": 25
                },
                "tradeoffs": {
                    "monetary_cost_percent": 25,
                    "quota_consumption_percent": 0,
                    "latency_percent": 0,
                    "retry_rework_percent": 0,
                    "human_review_percent": 75
                }
            }]
        }))
        .expect("serialize objective profile override"),
    )
    .expect("write objective profile override");

    let mut assignment = injected_assignment(false);
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let plan_document =
        serde_json::to_value(injected_plan(assignment, 0)).expect("serialize injected plan");
    let mut authored_document = plan_document.clone();
    authored_document["objective_profile"] = json!(profile_id);
    let mut default_loaded =
        parse_supervisor_plan_with_consultant(&plan_document.to_string()).expect("default plan");
    let mut authored_loaded = parse_supervisor_plan_with_consultant(&authored_document.to_string())
        .expect("authored objective-profile plan");
    let _routing_policy = bind_assessed_injected_plan(
        &default_loaded.plan,
        &repo_path,
        &mut default_loaded.plan_metadata,
    )
    .expect("assess the actual objective-profile fixture task");
    authored_loaded.plan_metadata.resolved_routing_policy =
        default_loaded.plan_metadata.resolved_routing_policy.clone();
    authored_loaded.plan_metadata.task_routing_assessment =
        default_loaded.plan_metadata.task_routing_assessment.clone();
    assert_eq!(
        authored_loaded.plan_metadata.objective_profile.as_deref(),
        Some(profile_id)
    );

    let catalog = RuntimeModelCatalog::Codex(
        CodexRuntimeModelCatalog::from_slugs(
            crate::selection::built_in_prior_dataset()
                .expect("built-in selector priors")
                .models
                .into_iter()
                .filter(|prior| prior.runtime == "codex")
                .filter(|prior| {
                    crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&prior.model)
                })
                .map(|prior| prior.model),
        )
        .expect("Codex selector catalog"),
    );
    let catalog = Ok(catalog);
    #[cfg(target_os = "linux")]
    let _cam = crate::supervise::scheduler::install_positive_injected_cam_fixture(
        &temp,
        catalog
            .as_ref()
            .expect("successful supplied fixture catalog"),
    )
    .expect("hold isolated injected CAM observation for both profiles");
    let admission = SupervisorAdmissionPolicyInput::resolve(
        &repo_path,
        1,
        SupervisorAdmissionConfig::default(),
        SupervisorAdmissionConfig::default(),
    )
    .expect("resolve selector admission");

    let default = initialize_supervisor_selection_from_prepared_metadata(
        &mut default_loaded.plan,
        &mut default_loaded.plan_metadata,
        PreparedSupervisorSelectionRequest {
            codex_bin: None,
            assignment_shapes: None,
            repo: &repo_path,
            current_run: None,
            runtime: SupervisorRuntime::Codex,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            runtime_model_catalog: &catalog,
            admission_policy_input: &admission,
            quota: SupervisorQuotaSelectionInput::default(),
        },
    )
    .expect("default verified scheduler selection");
    let adjusted = initialize_supervisor_selection_from_prepared_metadata(
        &mut authored_loaded.plan,
        &mut authored_loaded.plan_metadata,
        PreparedSupervisorSelectionRequest {
            codex_bin: None,
            assignment_shapes: None,
            repo: &repo_path,
            current_run: None,
            runtime: SupervisorRuntime::Codex,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            runtime_model_catalog: &catalog,
            admission_policy_input: &admission,
            quota: SupervisorQuotaSelectionInput::default(),
        },
    )
    .expect("authored verified scheduler selection");

    fn worker_decision(resolution: &SupervisorSelectionResolution) -> &SupervisorSelectionEvent {
        resolution
            .decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .expect("worker selector decision")
    }
    let default_worker = worker_decision(&default);
    let adjusted_worker = worker_decision(&adjusted);
    let default_choice = default_worker
        .provenance
        .choice
        .as_ref()
        .expect("default worker choice");
    let adjusted_choice = adjusted_worker
        .provenance
        .choice
        .as_ref()
        .expect("adjusted worker choice");
    assert_ne!(default_choice.candidate, adjusted_choice.candidate);
    assert_eq!(default_choice.candidate.model, FRONTIER_PROFILE_MODEL);
    assert_eq!(adjusted_choice.candidate.model, FRONTIER_PROFILE_MODEL);
    assert_eq!(
        default_choice.candidate.effort,
        crate::selection::ReasoningEffort::High
    );
    assert_eq!(
        adjusted_choice.candidate.effort,
        crate::selection::ReasoningEffort::Xhigh
    );
    assert_eq!(
        adjusted_choice.reason,
        crate::selection::ChoiceReason::LoadedRoutingPolicy
    );

    let resolved = &adjusted_worker.provenance.resolved_objective_profile;
    assert_eq!(resolved.profile.id, profile_id);
    assert_eq!(
        resolved.source,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride
    );
    assert_eq!(resolved.profile.tradeoffs.monetary_cost_percent, 25);
    assert_eq!(resolved.profile.tradeoffs.human_review_percent, 75);
    assert_eq!(resolved.profile.tradeoffs.quota_consumption_percent, 0);
    assert_eq!(resolved.profile.tradeoffs.latency_percent, 0);
    assert_eq!(resolved.profile.tradeoffs.retry_rework_percent, 0);
    let selected_score = adjusted_worker
        .provenance
        .candidate_set
        .iter()
        .find(|candidate| candidate.candidate == adjusted_choice.candidate)
        .and_then(|candidate| candidate.score.as_ref())
        .expect("selected candidate score evidence");
    assert_eq!(
        selected_score.routing_score_semantics,
        crate::selection::RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
    );
    assert_eq!(
        selected_score.routing_tradeoff_weights,
        resolved.profile.tradeoffs
    );
    assert_eq!(selected_score.retry_rework_adjustment_microunits, 0);
    assert_eq!(
        selected_score.human_review_adjustment_microunits,
        selected_score.human_review_cost_proxy_microunits * 75 / 25
    );
    assert_eq!(
        selected_score.total_adjustment_microunits,
        selected_score.human_review_adjustment_microunits
    );
    assert_eq!(
        selected_score.total_score_microunits,
        selected_score.legacy_baseline_score_microunits
            + selected_score.total_adjustment_microunits
    );
    assert_eq!(
        authored_loaded.plan_metadata.resolved_objective_profile,
        Some(resolved.clone())
    );
    drop(temp);
}

#[test]
fn cost_weighted_and_quality_weighted_profiles_select_distinct_acceptable_outcomes() {
    use crate::objective_profile::{
        select_from_frontier, FrontierAxes, ObjectiveProfileSource, QualityOperationsBalance,
    };

    let outcome = |quality_basis_points: u32, monetary_cost: f64| FrontierAxes {
        held_out_quality_basis_points: quality_basis_points,
        breadth_quality_basis_points: quality_basis_points,
        anti_shortcut_quality_basis_points: quality_basis_points,
        monetary_cost,
        quota_consumption: 0.0,
        latency: 0.0,
        retry_rework: 0.0,
        human_review: 0.0,
    };
    let frontier = [
        ("quality-first".to_string(), outcome(9_700, 0.8)),
        ("cost-first".to_string(), outcome(9_000, 0.2)),
    ];
    assert!(frontier.iter().all(|(_, outcome)| {
        outcome.held_out_quality_basis_points >= 9_000
            && outcome.breadth_quality_basis_points >= 9_000
            && outcome.anti_shortcut_quality_basis_points >= 9_000
    }));

    let profile = |id: &str, quality_percent: u32| {
        let mut profile = crate::objective_profile::default_objective_profile();
        profile.id = id.to_string();
        profile.quality_operations_balance = QualityOperationsBalance {
            quality_percent,
            operations_percent: 100 - quality_percent,
        };
        ResolvedObjectiveProfile {
            profile: profile.binding().expect("acceptance profile binding"),
            source: ObjectiveProfileSource::RepositoryOverride,
        }
    };
    let cost_profile = profile("acceptance-cost-weighted-v1", 0);
    let quality_profile = profile("acceptance-quality-weighted-v1", 100);

    let cost_selection = select_from_frontier(&cost_profile, &frontier)
        .expect("cost-weighted selection")
        .expect("non-empty cost frontier");
    let quality_selection = select_from_frontier(&quality_profile, &frontier)
        .expect("quality-weighted selection")
        .expect("non-empty quality frontier");

    assert_eq!(cost_selection.selected_profile_id, "cost-first");
    assert_eq!(quality_selection.selected_profile_id, "quality-first");
    assert_eq!(
        cost_selection.runner_up_profile_id.as_deref(),
        Some("quality-first")
    );
    assert_eq!(
        quality_selection.runner_up_profile_id.as_deref(),
        Some("cost-first")
    );
    assert_eq!(
        cost_selection.profile_hash,
        cost_profile.profile.content_hash
    );
    assert_eq!(
        quality_selection.profile_hash,
        quality_profile.profile.content_hash
    );
    assert_ne!(cost_selection.profile_hash, quality_selection.profile_hash);
    assert!(cost_selection.selected_score < cost_selection.runner_up_score.unwrap());
    assert!(quality_selection.selected_score < quality_selection.runner_up_score.unwrap());
    let selected_cost = |selection: &crate::objective_profile::ObjectiveSelection| {
        frontier
            .iter()
            .find(|(id, _)| id == &selection.selected_profile_id)
            .map(|(_, outcome)| outcome.monetary_cost)
            .expect("selected frontier cost")
    };
    assert_eq!(selected_cost(&cost_selection), 0.2);
    assert_eq!(selected_cost(&quality_selection), 0.8);
    let measurable_cost_difference =
        selected_cost(&quality_selection) - selected_cost(&cost_selection);
    assert!((measurable_cost_difference - 0.6).abs() < 1e-12);
}

#[test]
fn authored_serial_plan_reports_independent_scope_width_warning() {
    let mut assignment = injected_assignment(false);
    assignment.assigned_paths = vec![PathBuf::from("README.md"), PathBuf::from("src/planning.rs")];
    let plan = injected_plan(assignment, 0);

    let warning =
        supervisor_plan_fan_out_width_warning(&plan).expect("serial fan-out width warning");

    assert_eq!(warning.code, "planning_width_pinned_to_one");
    assert_eq!(warning.independent_scope_count, 2);
    assert!(warning.message.contains("serializes work that can fan out"));
    println!(
        "width_warning_demo {}",
        serde_json::to_string(&warning).expect("serialize warning")
    );
    validate_legacy_supervisor_plan(plan).expect("warning does not invalidate authored plan");
}

#[test]
fn old_and_new_supervisor_model_economics_schema_round_trip() {
    let old_json = serde_json::from_slice::<Value>(&bounded_loader_plan_json())
        .expect("parse old plan fixture");
    let old = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&old_json).expect("serialize old plan"),
    )
    .expect("old plan remains valid");
    assert!(old.plan.role_models.is_empty());
    assert!(old.plan.model_pricing.is_empty());
    let old_round_trip = supervisor_plan_value(
        &old.plan,
        &old.consultant,
        &old.assignment_metadata,
        &old.plan_metadata,
    )
    .expect("serialize old plan");
    assert!(old_round_trip.get("role_models").is_none());
    assert!(old_round_trip.get("model_pricing").is_none());

    let mut new_json = old_json;
    let object = new_json.as_object_mut().expect("plan object");
    object.insert(
        "role_models".to_string(),
        json!({
            "supervisor": {
                "model": "supervisor-model",
                "reasoning_effort": "xhigh"
            },
            "child_orchestrator": {
                "model": " planner-model ",
                "reasoning_effort": " high "
            },
            "worker": {
                "model": "worker-model",
                "reasoning_effort": "low"
            },
            "auditor": {
                "model": "auditor-model",
                "reasoning_effort": "xhigh"
            }
        }),
    );
    object.insert(
        "model_pricing".to_string(),
        json!({
            "planner-model": {
                "input_usd_per_million_tokens": 2.5,
                "output_usd_per_million_tokens": 10.0
            },
            "worker-model": {
                "input_usd_per_million_tokens": 0.25,
                "output_usd_per_million_tokens": 1.0
            }
        }),
    );
    let new = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&new_json).expect("serialize new plan"),
    )
    .expect("new model economics plan");
    assert_eq!(
        new.plan.role_models[&AgentRole::Supervisor]
            .model
            .as_deref(),
        Some("supervisor-model")
    );
    assert_eq!(
        new.plan.role_models[&AgentRole::Supervisor]
            .reasoning_effort
            .as_deref(),
        Some("xhigh")
    );
    assert_eq!(new.plan.role_models.len(), 4);
    assert_eq!(
        new.plan.role_models[&AgentRole::ChildOrchestrator]
            .model
            .as_deref(),
        Some("planner-model")
    );
    assert_eq!(
        new.plan.role_models[&AgentRole::ChildOrchestrator]
            .reasoning_effort
            .as_deref(),
        Some("high")
    );
    let normalized = supervisor_plan_value(
        &new.plan,
        &new.consultant,
        &new.assignment_metadata,
        &new.plan_metadata,
    )
    .expect("serialize new plan");
    let reparsed = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&normalized).expect("serialize normalized new plan"),
    )
    .expect("reparse normalized new plan");
    assert_eq!(reparsed, new);

    let mut empty_model = new.plan.clone();
    empty_model
        .role_models
        .get_mut(&AgentRole::Worker)
        .expect("worker selection")
        .model = Some("  ".to_string());
    assert!(validate_legacy_supervisor_plan(empty_model)
        .expect_err("empty present model must fail")
        .to_string()
        .contains("role_models.worker.model cannot be empty"));

    let mut invalid_pricing = new.plan;
    invalid_pricing.model_pricing.insert(
        "bad-model".to_string(),
        ModelPricing {
            input_usd_per_million_tokens: f64::INFINITY,
            output_usd_per_million_tokens: 1.0,
        },
    );
    assert!(validate_legacy_supervisor_plan(invalid_pricing)
        .expect_err("non-finite pricing must fail")
        .to_string()
        .contains("finite, non-negative"));
}

#[test]
fn assignment_phase_is_required_and_fail_closed() {
    let explicit = serde_json::from_slice::<Value>(&bounded_loader_plan_json())
        .expect("parse explicit plan fixture");
    let loaded = parse_supervisor_plan_with_consultant(&explicit.to_string())
        .expect("explicit execution phase");
    assert_eq!(loaded.plan.assignments[0].phase, AssignmentPhase::Execution);
    let normalized = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .expect("normalize explicit plan");
    assert_eq!(normalized["assignments"][0]["phase"], "execution");

    let mut omitted = explicit.clone();
    omitted["assignments"][0]
        .as_object_mut()
        .expect("assignment object")
        .remove("phase");
    let omitted_error = parse_supervisor_plan_with_consultant(&omitted.to_string())
        .expect_err("omitted phase must not grant execution authority");
    assert!(format!("{omitted_error:#}").contains("missing field `phase`"));

    let mut mixed = explicit.clone();
    mixed["max_depth"] = json!(3);
    mixed["max_child_assignments"] = json!(2);
    mixed["assignments"][0]["child_assignments"] = json!([{
        "id": "nested-without-phase",
        "assigned_paths": ["src/nested.rs"],
        "worker_assignments": []
    }]);
    let mixed_error = parse_supervisor_plan_with_consultant(&mixed.to_string())
        .expect_err("mixed explicit and omitted phase authority must fail closed");
    assert!(format!("{mixed_error:#}").contains("missing field `phase`"));

    let mut unknown = explicit.clone();
    unknown["assignments"][0]["phase"] = json!("untrusted");
    let unknown_error = parse_supervisor_plan_with_consultant(&unknown.to_string())
        .expect_err("unknown phase must be rejected by typed deserialization");
    assert!(format!("{unknown_error:#}").contains("unknown variant `untrusted`"));

    let mut null_phase = explicit.clone();
    null_phase["assignments"][0]["phase"] = Value::Null;
    let null_error = parse_supervisor_plan_with_consultant(&null_phase.to_string())
        .expect_err("null phase must not grant execution authority");
    assert!(format!("{null_error:#}").contains("supervisor plan fields are invalid"));

    let direct_assignment = json!({
        "id": "direct-without-phase",
        "assigned_paths": ["README.md"]
    });
    assert!(serde_json::from_value::<OrchestratorAssignment>(direct_assignment).is_err());
}

#[test]
fn planning_phase_rejects_execution_authority() {
    let mut document =
        serde_json::from_slice::<Value>(&bounded_loader_plan_json()).expect("parse plan fixture");
    document["assignments"][0]["phase"] = json!("planning");
    document["assignments"][0]["worker_assignments"] = json!([{
        "id": "forbidden-worker",
        "assigned_paths": ["README.md"]
    }]);
    let error = parse_supervisor_plan_with_consultant(&document.to_string())
        .expect_err("planning assignment must not delegate execution");
    assert!(error
        .to_string()
        .contains("may not declare terminal worker assignments"));
}

#[test]
fn assignment_reasoning_effort_round_trips_and_rejects_unknown_values() {
    let mut document = serde_json::from_slice::<Value>(&bounded_loader_plan_json())
        .expect("parse supervisor plan fixture");
    document["assignments"][0]["reasoning_effort"] = json!("low");
    let loaded = parse_supervisor_plan_with_consultant(&document.to_string())
        .expect("typed assignment effort");
    let assignment_id = loaded.plan.assignments[0].id.clone();
    assert_eq!(
        loaded.assignment_metadata.reasoning_effort(&assignment_id),
        Some(ReasoningEffort::Low)
    );
    let normalized = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .expect("serialize assignment effort");
    assert_eq!(normalized["assignments"][0]["reasoning_effort"], "low");
    let reparsed = parse_supervisor_plan_with_consultant(&normalized.to_string())
        .expect("reparse assignment effort");
    assert_eq!(reparsed, loaded);

    document["assignments"][0]["reasoning_effort"] = json!("turbo");
    let error = parse_supervisor_plan_with_consultant(&document.to_string())
        .expect_err("unknown assignment effort must be typed-rejected");
    assert!(
        format!("{error:#}").contains("reasoning_effort is invalid"),
        "unexpected rejection: {error:#}"
    );
}

fn ssh_executor_selection_json() -> Value {
    json!({
        "kind": "ssh",
        "target": {
            "host_id": "build-host",
            "endpoint": "build.example.invalid",
            "user": "runner",
            "port": 22,
            "helper": "/usr/libexec/mars-helper",
            "root": "/srv/mars"
        }
    })
}

fn executor_plan_digest(loaded: &LoadedSupervisorPlan) -> String {
    normalized_supervisor_plan_sha256(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .expect("bind executor plan")
}

#[test]
fn assignment_executor_omission_and_explicit_local_preserve_plan_binding() {
    let mut document: Value = serde_json::from_slice(&bounded_loader_plan_json()).unwrap();
    let omitted = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
    assert_eq!(
        omitted.assignment_metadata.executor("child-a", None),
        ExecutorSelection::Local
    );
    let normalized = supervisor_plan_value(
        &omitted.plan,
        &omitted.consultant,
        &omitted.assignment_metadata,
        &omitted.plan_metadata,
    )
    .unwrap();
    assert!(normalized["assignments"][0].get("executor").is_none());
    document["assignments"][0]["executor"] = json!({"kind": "local"});
    let explicit = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
    assert_eq!(explicit, omitted);
    assert_eq!(
        executor_plan_digest(&explicit),
        executor_plan_digest(&omitted)
    );
    assignment_executor::validate_assignment_executors_pre_dispatch(&explicit.assignment_metadata)
        .expect("Local remains admitted");
}

#[test]
fn explicit_ssh_selection_roundtrips_and_never_falls_back() {
    let mut document: Value = serde_json::from_slice(&bounded_loader_plan_json()).unwrap();
    let local = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
    document["assignments"][0]["executor"] = ssh_executor_selection_json();
    let remote = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
    let normalized = supervisor_plan_value(
        &remote.plan,
        &remote.consultant,
        &remote.assignment_metadata,
        &remote.plan_metadata,
    )
    .unwrap();
    assert_eq!(
        normalized["assignments"][0]["executor"],
        ssh_executor_selection_json()
    );
    assert_eq!(
        parse_supervisor_plan_with_consultant(&normalized.to_string()).unwrap(),
        remote
    );
    let digest = executor_plan_digest(&remote);
    assert_ne!(digest, executor_plan_digest(&local));
    for (field, replacement) in [
        ("host_id", json!("other-host")),
        ("endpoint", json!("other.example.invalid")),
        ("user", json!("other-runner")),
        ("port", json!(2222)),
        ("helper", json!("/opt/mars-helper")),
        ("root", json!("/srv/other")),
    ] {
        let mut changed = document.clone();
        changed["assignments"][0]["executor"]["target"][field] = replacement;
        let loaded = parse_supervisor_plan_with_consultant(&changed.to_string()).unwrap();
        assert_ne!(digest, executor_plan_digest(&loaded), "unbound {field}");
    }

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repository");
    Repository::init(&repo).unwrap();
    ensure_test_repository_identity(&repo);
    fs::write(repo.join("README.md"), "baseline\n").unwrap();
    let options = injected_options(&repo, temp.path(), "ssh-must-not-launch");
    let error = run_supervisor_plan_with_runner_and_creation(
        remote,
        options,
        1,
        SupervisorExecutionRuntime::Verified,
        SupervisorWorktreeCreation::ExistingOnly,
        Ok(RuntimeModelCatalog::LocalDeterministicFake),
        &|_, _, _| panic!("SSH selection must never reach the local runner"),
    )
    .expect_err("SSH must refuse before repository preparation or launch");
    let diagnostic = format!("{error:#}");
    for expected in [
        "child-a",
        "build-host",
        "unknown or untrusted",
        "production executor bridge",
        "without Local fallback",
    ] {
        assert!(diagnostic.contains(expected), "{diagnostic}");
    }
    assert!(
        !repo.join(".mars").exists(),
        "refusal must precede worktree/artifact creation"
    );
}

#[test]
fn assignment_executor_rejects_unknown_kinds_and_invalid_ssh_targets() {
    let mut invalid = vec![
        Value::Null,
        json!("ssh"),
        json!({"kind": "unknown"}),
        json!({"kind": "local", "target": {}}),
        json!({"kind": "ssh"}),
        json!({"kind": "ssh", "target": "unknown-host"}),
    ];
    for (field, replacement) in [
        ("host_id", json!("")),
        ("endpoint", json!("-option")),
        ("endpoint", json!("host;command")),
        ("user", json!("-option")),
        ("port", json!(0)),
        ("root", json!("/srv/../other")),
        ("helper", json!("relative/helper")),
        ("identity_file", json!("/private/key")),
        ("known_hosts_file", json!("/private/hosts")),
    ] {
        let mut selection = ssh_executor_selection_json();
        selection["target"][field] = replacement;
        invalid.push(selection);
    }
    for selection in invalid {
        let mut document: Value = serde_json::from_slice(&bounded_loader_plan_json()).unwrap();
        document["assignments"][0]["executor"] = selection.clone();
        parse_supervisor_plan_with_consultant(&document.to_string())
            .expect_err(&format!("invalid executor accepted: {selection}"));
    }
}

#[test]
fn ssh_executor_cannot_be_erased_by_plan_only_loaders() {
    let temp = tempfile::tempdir().unwrap();
    Repository::init(temp.path()).unwrap();
    let plan_file = temp.path().join("plan.json");
    let mut document: Value = serde_json::from_slice(&bounded_loader_plan_json()).unwrap();
    document["assignments"][0]["executor"] = ssh_executor_selection_json();
    fs::write(&plan_file, document.to_string()).unwrap();
    for result in [
        load_supervisor_plan_file(&plan_file),
        load_supervisor_plan_file_in_repo(&plan_file, temp.path()),
        supervisor_plan_from_task_file(temp.path(), &plan_file),
    ] {
        let error = result.expect_err("plan-only API must not discard SSH selection");
        assert!(format!("{error:#}").contains("without Local fallback"));
    }
    let normalized = supervisor_plan_document_from_task_file(temp.path(), &plan_file)
        .expect("document API preserves selection without granting launch authority");
    assert_eq!(
        normalized["assignments"][0]["executor"],
        ssh_executor_selection_json()
    );
}

#[test]
fn recursive_and_nested_worker_executors_remain_bound_and_fail_closed() {
    let source = json!({
        "version": 1, "task": "recursive executor selection", "max_depth": 3,
        "max_child_assignments": 2,
        "assignments": [{
            "id": "parent", "phase": "execution", "assigned_paths": ["src/root.rs"],
            "worker_assignments": [{"id": "worker", "assigned_paths": ["src/root.rs"]}],
            "authored_independent_checks": [{
                "worker_id": "worker", "assigned_paths": ["src/root.rs"],
                "check_path": "checks/check_root.py",
                "argv": ["/usr/bin/python3", "-I", "-B", "checks/check_root.py"]
            }],
            "child_assignments": [{
                "id": "child", "phase": "execution", "assigned_paths": ["src/child.rs"],
                "worker_assignments": []
            }]
        }]
    });
    let local = parse_supervisor_plan_with_consultant(&source.to_string()).unwrap();
    for nested_worker in [false, true] {
        let mut document = source.clone();
        let (owner, worker) = if nested_worker {
            document["assignments"][0]["worker_assignments"][0]["executor"] =
                ssh_executor_selection_json();
            ("parent", Some("worker"))
        } else {
            document["assignments"][0]["child_assignments"][0]["executor"] =
                ssh_executor_selection_json();
            ("child", None)
        };
        let loaded = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
        assert!(loaded
            .assignment_metadata
            .executor(owner, worker)
            .ssh_target()
            .is_some());
        assert_eq!(
            loaded.assignment_metadata.executor("parent", None),
            ExecutorSelection::Local
        );
        assert_ne!(executor_plan_digest(&loaded), executor_plan_digest(&local));
        let normalized = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap();
        assert_eq!(
            normalized["assignments"][0]["authored_independent_checks"],
            source["assignments"][0]["authored_independent_checks"]
        );
        let reparsed = parse_supervisor_plan_with_consultant(&normalized.to_string()).unwrap();
        assert_eq!(reparsed, loaded);
        assert_eq!(
            executor_plan_digest(&reparsed),
            executor_plan_digest(&loaded)
        );
        assignment_executor::validate_assignment_executors_pre_dispatch(
            &reparsed.assignment_metadata,
        )
        .expect_err("nested SSH must also refuse");
        let mut retained = loaded.assignment_metadata.clone();
        retained.retain_assignment(owner);
        assert_eq!(retained.executors, loaded.assignment_metadata.executors);
        retained.retain_assignment("unrelated");
        assert!(retained.executors.is_empty());
    }
}

#[test]
fn supervisor_plan_loads_executable_stacked_review_lens_configuration() {
    let mut value =
        serde_json::from_slice::<Value>(&bounded_loader_plan_json()).expect("parse base plan");
    let object = value.as_object_mut().expect("plan object");
    object.insert(
        "review_lenses".to_string(),
        json!([
            {
                "id": "diff-security",
                "backend": {
                    "kind": "model",
                    "backend_id": "provider-alpha",
                    "model": "model-alpha",
                    "reasoning_effort": "high"
                },
                "information_scope": "diff_only"
            },
            {
                "id": "report-consistency",
                "backend": {
                    "kind": "model",
                    "backend_id": "provider-beta",
                    "model": "model-beta",
                    "reasoning_effort": "xhigh"
                },
                "information_scope": "output_report_only"
            }
        ]),
    );
    object.insert(
        "review_aggregation_policy".to_string(),
        json!({"kind": "validated_quorum", "minimum_accepts": 2}),
    );
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&value).expect("serialize stacked plan"),
    )
    .expect("load stacked review lens plan");
    assert_eq!(loaded.plan.review_lenses.len(), 2);
    assert_eq!(
        loaded.plan.review_lenses[0].backend.backend_id(),
        "provider-alpha"
    );
    assert_eq!(loaded.plan.review_lenses[0].backend.model(), "model-alpha");
    assert_eq!(
        loaded.plan.review_lenses[0].backend.reasoning_effort(),
        Some("high")
    );
    assert_eq!(
        loaded.plan.review_lenses[1].information_scope,
        ReviewInformationScope::OutputReportOnly
    );
    assert_eq!(
        loaded.plan.review_aggregation_policy,
        ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 2 }
    );
}

#[test]
fn default_stacked_uncorrelated_review_lenses_return_three_distinct_scopes() {
    let lenses = default_stacked_uncorrelated_review_lenses();
    assert_eq!(lenses.len(), 3);
    assert_eq!(lenses[0].id, "parent-acceptance");
    assert_eq!(
        lenses[0].information_scope,
        ReviewInformationScope::FullChildTranscript
    );
    assert_eq!(lenses[0].backend.backend_id(), "automatic");
    assert_eq!(lenses[0].backend.model(), "automatic");
    assert_eq!(lenses[0].backend.reasoning_effort(), None);
    assert_eq!(lenses[1].id, "output-only");
    assert_eq!(
        lenses[1].information_scope,
        ReviewInformationScope::OutputReportOnly
    );
    assert_eq!(lenses[1].backend.backend_id(), "automatic");
    assert_eq!(lenses[1].backend.model(), "automatic");
    assert_eq!(lenses[1].backend.reasoning_effort(), None);
    assert_eq!(lenses[2].id, "diff-only");
    assert_eq!(
        lenses[2].information_scope,
        ReviewInformationScope::DiffOnly
    );
    assert_eq!(lenses[2].backend.backend_id(), "automatic");
    assert_eq!(lenses[2].backend.model(), "automatic");
    assert_eq!(lenses[2].backend.reasoning_effort(), None);
    assert_ne!(lenses[0].information_scope, lenses[1].information_scope);
    assert_ne!(lenses[0].information_scope, lenses[2].information_scope);
    assert_ne!(lenses[1].information_scope, lenses[2].information_scope);
}

#[test]
fn default_supervisor_review_lenses_are_the_stacked_uncorrelated_scopes() {
    let lenses = default_supervisor_review_lenses();
    assert_eq!(lenses, default_stacked_uncorrelated_review_lenses());
    assert_eq!(lenses.len(), 3);
    assert_eq!(lenses[0].id, "parent-acceptance");
    assert_eq!(
        lenses[0].information_scope,
        ReviewInformationScope::FullChildTranscript
    );
    assert_eq!(lenses[0].backend.reasoning_effort(), None);
    assert_eq!(lenses[1].id, "output-only");
    assert_eq!(
        lenses[1].information_scope,
        ReviewInformationScope::OutputReportOnly
    );
    assert_eq!(lenses[1].backend.reasoning_effort(), None);
    assert_eq!(lenses[2].id, "diff-only");
    assert_eq!(
        lenses[2].information_scope,
        ReviewInformationScope::DiffOnly
    );
    assert_eq!(lenses[2].backend.reasoning_effort(), None);

    let omitted = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("utf8 plan"),
    )
    .expect("omitted review_lenses deserialize the stacked default");
    assert_eq!(omitted.plan.review_lenses, lenses);
    assert_eq!(
        omitted.plan.review_aggregation_policy,
        ReviewAggregationPolicy::AllMustAccept
    );
    validate_legacy_supervisor_plan(omitted.plan)
        .expect("omitted-lens plan validates as the three-scope stack");
}

#[test]
fn default_stacked_uncorrelated_review_lenses_validate_with_quorum() {
    let mut loaded = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("utf8 plan"),
    )
    .expect("load default plan fixture");
    loaded.plan.review_lenses = default_stacked_uncorrelated_review_lenses();
    loaded.plan.review_aggregation_policy =
        ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 2 };
    let validated = validate_legacy_supervisor_plan(loaded.plan)
        .expect("stacked helper plan validates with quorum");
    assert_eq!(
        validated.review_lenses,
        default_stacked_uncorrelated_review_lenses()
    );
    assert_eq!(
        validated.review_aggregation_policy,
        ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 2 }
    );
}

fn duplicate_full_transcript_review_lenses_json() -> Value {
    json!([
        {
            "id": "parent-acceptance",
            "backend": {
                "kind": "model",
                "backend_id": "openai",
                "model": "shared-auditor",
                "reasoning_effort": "xhigh"
            },
            "information_scope": "full_child_transcript"
        },
        {
            "id": "second-acceptance",
            "backend": {
                "kind": "model",
                "backend_id": "openai",
                "model": "shared-auditor",
                "reasoning_effort": "xhigh"
            },
            "information_scope": "full_child_transcript"
        }
    ])
}

#[test]
fn supervisor_plan_rejects_duplicate_review_lens_information_scope_without_override() {
    let mut value =
        serde_json::from_slice::<Value>(&bounded_loader_plan_json()).expect("parse base plan");
    let object = value.as_object_mut().expect("plan object");
    object.insert(
        "review_lenses".to_string(),
        duplicate_full_transcript_review_lenses_json(),
    );
    let error = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&value).expect("serialize duplicate-scope plan"),
    )
    .expect_err("omitted override plus duplicate scope must reject");
    let message = format!("{error:#}");
    assert!(
        message.contains("duplicate information_scope"),
        "unexpected rejection: {message}"
    );
}

#[test]
fn supervisor_plan_accepts_duplicate_review_lens_information_scope_with_override() {
    let mut value =
        serde_json::from_slice::<Value>(&bounded_loader_plan_json()).expect("parse base plan");
    let object = value.as_object_mut().expect("plan object");
    object.insert(
        "review_lenses".to_string(),
        duplicate_full_transcript_review_lenses_json(),
    );
    object.insert(
        "review_lens_correlation".to_string(),
        json!("allow_same_scope"),
    );
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&value).expect("serialize override plan"),
    )
    .expect("explicit allow_same_scope must accept duplicate scopes");
    assert_eq!(
        loaded.plan.review_lens_correlation,
        ReviewLensCorrelation::AllowSameScope
    );
    assert_eq!(loaded.plan.review_lenses.len(), 2);
}

#[test]
fn supervisor_plan_accepts_single_review_lens_without_override() {
    let mut loaded = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("utf8 plan"),
    )
    .expect("load default plan fixture");
    loaded.plan.review_lenses = single_parent_acceptance_review_lenses();
    let validated =
        validate_legacy_supervisor_plan(loaded.plan).expect("single-lens plans must stay valid");
    assert_eq!(validated.review_lenses.len(), 1);
    assert_eq!(
        validated.review_lens_correlation,
        ReviewLensCorrelation::DistinctScopes
    );
}

#[test]
fn supervisor_plan_accepts_shared_auditor_model_with_distinct_scopes() {
    let mut loaded = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("utf8 plan"),
    )
    .expect("load default plan fixture");
    loaded.plan.review_lenses = crate::review::cheap_default_review_lenses();
    let validated = validate_legacy_supervisor_plan(loaded.plan)
        .expect("same model plus distinct scopes must stay valid");
    assert_eq!(
        validated.review_lenses[0].backend,
        validated.review_lenses[1].backend
    );
    assert_ne!(
        validated.review_lenses[0].information_scope,
        validated.review_lenses[1].information_scope
    );
}

#[test]
fn recursive_supervisor_plan_flattens_and_preserves_schedule_on_round_trip() {
    let source = json!({
        "version": 1,
        "task": "recursive plan",
        "max_depth": 3,
        "max_child_assignments": 2,
        "spec_fragment_ids": ["SPEC-root", "SPEC-child", "SPEC-gap"],
        "assignments": [{
            "id": "root-child",
            "phase": "execution",
            "assigned_paths": ["src/root.rs"],
            "spec_fragment_ids": ["SPEC-root"],
            "worker_assignments": [],
            "child_assignments": [{
                "id": "nested-child",
                "phase": "execution",
                "assigned_paths": ["src/nested.rs"],
                "spec_fragment_ids": ["SPEC-child"],
                "worker_assignments": []
            }]
        }]
    });
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&source).expect("serialize recursive source"),
    )
    .expect("parse recursive plan");
    assert_eq!(
        loaded
            .plan
            .assignments
            .iter()
            .map(|assignment| assignment.id.as_str())
            .collect::<Vec<_>>(),
        vec!["root-child", "nested-child"]
    );
    assert!(loaded
        .plan
        .assignments
        .iter()
        .all(|assignment| assignment.phase == AssignmentPhase::Execution));
    assert_eq!(
        loaded.plan_metadata.assignment_schedule,
        vec![
            AssignmentScheduleEntry {
                assignment_id: "root-child".to_string(),
                parent_assignment_id: None,
                depth: 2,
                flattened_index: 0,
            },
            AssignmentScheduleEntry {
                assignment_id: "nested-child".to_string(),
                parent_assignment_id: Some("root-child".to_string()),
                depth: 3,
                flattened_index: 1,
            },
        ]
    );
    assert_eq!(
        loaded.plan_metadata.coverage_gaps,
        vec![SupervisorCoverageGap {
            kind: CoverageGapKind::UnassignedSpecFragment,
            spec_fragment_id: Some("SPEC-gap".to_string()),
            assignment_id: None,
            message: "spec fragment 'SPEC-gap' is not mapped to an assignment".to_string(),
        }]
    );

    let normalized = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .expect("normalize recursive plan");
    assert_eq!(
        normalized["assignments"]
            .as_array()
            .expect("normalized assignments")
            .len(),
        2
    );
    assert!(normalized["assignments"][0]
        .get("child_assignments")
        .is_none());
    let reparsed = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&normalized).expect("serialize normalized plan"),
    )
    .expect("reparse normalized recursive plan");
    assert_eq!(reparsed, loaded);
}

#[cfg(target_os = "linux")]
#[test]
fn goal_spec_planning_emits_nested_workstream_hierarchies_with_workers_and_gaps() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    Repository::init(repo).expect("initialize repository");
    fs::create_dir_all(repo.join("src")).expect("create src");
    fs::write(repo.join("src/alpha.rs"), "pub struct AlphaHandler;\n").expect("write alpha");
    fs::write(repo.join("src/beta.rs"), "pub struct BetaHandler;\n").expect("write beta");

    let document = supervisor_plan_document_from_goal_spec(
        repo,
        "Implement the requested changes.",
        "- Update AlphaHandler.\n- Update BetaHandler.\n- Explain the unmatched frobnicator.",
    )
    .expect("plan goal/spec");
    let assignments = document["assignments"]
        .as_array()
        .expect("assignments array");
    assert_eq!(document["max_depth"], 3);
    assert_eq!(document["max_child_assignments"], 4);
    assert_eq!(assignments.len(), 4);
    assert_eq!(assignments[0]["id"], "assignment-001-planning");
    assert_eq!(assignments[0]["phase"], "planning");
    assert_eq!(assignments[0]["assigned_paths"], json!(["src/alpha.rs"]));
    assert_eq!(
        assignments[0]["semantic_symbols"],
        json!(["crate::alpha::AlphaHandler"])
    );
    assert!(assignments[0]["worker_assignments"]
        .as_array()
        .expect("planning workers")
        .is_empty());
    assert!(assignments[0].get("spec_fragment_ids").is_none());
    assert!(assignments[0]["task"]
        .as_str()
        .expect("planning task")
        .contains("Read-only planning gate"));
    assert_eq!(assignments[1]["id"], "assignment-001");
    assert_eq!(assignments[1]["phase"], "execution");
    assert_eq!(assignments[1]["assigned_paths"], json!(["src/alpha.rs"]));
    assert_eq!(assignments[1]["spec_fragment_ids"], json!(["fragment-002"]));
    assert_eq!(assignments[1]["task"], "Update AlphaHandler.");
    for index in [0, 2] {
        assert_eq!(assignments[index]["role"], "child_orchestrator");
    }
    for index in [1, 3] {
        assert_eq!(assignments[index]["role"], "worker");
        assert_eq!(
            assignments[index]["role_category"],
            "non_delegating_terminal_worker"
        );
        assert_eq!(assignments[index]["worker_assignments"], json!([]));
    }
    assert_eq!(assignments[2]["id"], "assignment-002-planning");
    assert_eq!(assignments[2]["phase"], "planning");
    assert_eq!(assignments[2]["assigned_paths"], json!(["src/beta.rs"]));
    assert!(assignments[2]["worker_assignments"]
        .as_array()
        .expect("planning workers")
        .is_empty());
    assert_eq!(assignments[3]["id"], "assignment-002");
    assert_eq!(assignments[3]["phase"], "execution");
    assert_eq!(assignments[3]["assigned_paths"], json!(["src/beta.rs"]));
    assert_eq!(assignments[3]["spec_fragment_ids"], json!(["fragment-003"]));
    assert_eq!(
        document["assignment_schedule"],
        json!([
            {
                "assignment_id": "assignment-001-planning",
                "depth": 2,
                "flattened_index": 0
            },
            {
                "assignment_id": "assignment-001",
                "parent_assignment_id": "assignment-001-planning",
                "depth": 3,
                "flattened_index": 1
            },
            {
                "assignment_id": "assignment-002-planning",
                "depth": 2,
                "flattened_index": 2
            },
            {
                "assignment_id": "assignment-002",
                "parent_assignment_id": "assignment-002-planning",
                "depth": 3,
                "flattened_index": 3
            }
        ])
    );
    assert_eq!(
        document["coverage_gaps"]
            .as_array()
            .expect("coverage gaps")
            .iter()
            .map(|gap| gap["spec_fragment_id"].as_str().expect("fragment id"))
            .collect::<Vec<_>>(),
        vec!["fragment-001", "fragment-004"]
    );
    assert!(document.get("task_routing_assessment").is_none());
    assert!(document.get("resolved_routing_policy").is_some());

    let repeated = supervisor_plan_document_from_goal_spec(
        repo,
        "Implement the requested changes.",
        "- Update AlphaHandler.\n- Update BetaHandler.\n- Explain the unmatched frobnicator.",
    )
    .expect("repeat goal/spec planning");
    assert_eq!(repeated, document);

    let reparsed = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&document).expect("serialize generated plan"),
    )
    .expect("reparse generated plan");
    assert!(reparsed.assignment_metadata.workers.is_empty());
    assert!(reparsed.plan_metadata.task_routing_assessment.is_none());
    assert!(reparsed.plan_metadata.resolved_routing_policy.is_some());
    let schedule = &reparsed.plan_metadata.assignment_schedule;
    let mut outcomes = vec![None, None, None, None];
    assert_eq!(
        assignment_admission_state(1, schedule, &outcomes).unwrap(),
        AssignmentAdmissionState::Waiting
    );
    outcomes[0] = Some(AssignmentExecutionOutcome {
        report: Some(injected_child_report(&reparsed.plan.assignments[0])),
        ..AssignmentExecutionOutcome::default()
    });
    assert_eq!(
        assignment_admission_state(1, schedule, &outcomes).unwrap(),
        AssignmentAdmissionState::Ready
    );
    outcomes[0].as_mut().unwrap().assignment_failed = true;
    assert_eq!(
        assignment_admission_state(1, schedule, &outcomes).unwrap(),
        AssignmentAdmissionState::Suppressed {
            parent_assignment_id: "assignment-001-planning".to_string()
        }
    );
    assert_eq!(
        assignment_admission_state(2, schedule, &outcomes).unwrap(),
        AssignmentAdmissionState::Ready
    );
    assert_eq!(
        reparsed.plan.review_lenses,
        default_supervisor_review_lenses()
    );
    assert_eq!(
        reparsed.plan.review_aggregation_policy,
        ReviewAggregationPolicy::AllMustAccept
    );
    assert_eq!(
        reparsed.plan.max_gate_corrections,
        GENERATED_PLAN_MAX_GATE_CORRECTIONS
    );
    let renormalized = supervisor_plan_value(
        &reparsed.plan,
        &reparsed.consultant,
        &reparsed.assignment_metadata,
        &reparsed.plan_metadata,
    )
    .expect("renormalize generated plan");
    assert_eq!(renormalized, document);

    #[cfg(target_os = "linux")]
    match super::super::scheduler::select_normal_intake(
        repo,
        &RunId::new("gap-unassessed-intake").expect("gap-unassessed-intake run id"),
        &reparsed.plan,
        reparsed
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .expect("frozen routing policy present"),
        None,
        super::super::scheduler::NormalIntakeConfig {
            admission_overrides: SupervisorAdmissionConfig::default(),
            max_concurrent_children: 1,
            objective_profile: None,
            codex_bin: Path::new("codex"),
        },
    ) {
        Ok(_) => panic!("unassessed gap document must refuse normal intake"),
        Err(error) => assert!(
            format!("{error:#}").contains("automatic task assessment is unassessed"),
            "unexpected intake error: {error:#}"
        ),
    }

    let mut stripped = document;
    for assignment in stripped["assignments"]
        .as_array_mut()
        .expect("generated assignments")
    {
        assignment
            .as_object_mut()
            .expect("generated assignment object")
            .remove("phase");
    }
    let error = parse_supervisor_plan_with_consultant(&stripped.to_string())
        .expect_err("stripping every generated phase must fail closed");
    assert!(format!("{error:#}").contains("missing field `phase`"));
}

#[cfg(target_os = "linux")]
#[test]
fn authoritative_single_file_goal_lowers_to_one_direct_worker() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    Repository::init(repo).expect("initialize repository");
    fs::write(repo.join("RELEASE_NOTES.md"), "# Releases\n").expect("write release notes");
    fs::write(
        repo.join("src.rs"),
        "pub fn write() {}\npub fn commit() {}\n",
    )
    .expect("write semantic decoys");

    let document = supervisor_plan_document_from_goal_spec(
        repo,
        "Smoke goal — prove a managed-worktree child write",
        r#"## Goal

Add a single new line at the end of `RELEASE_NOTES.md`. Do not change any other file.

## Spec

- Edit only `RELEASE_NOTES.md`.
- Commit the change with message `docs: child write`.

## Acceptance

- `RELEASE_NOTES.md` ends with the new line and is committed."#,
    )
    .expect("plan authoritative single-file goal");

    let assignments = document["assignments"]
        .as_array()
        .expect("assignments array");
    assert_eq!(assignments.len(), 1);
    assert_eq!(assignments[0]["id"], "assignment-001");
    assert_eq!(assignments[0]["phase"], "execution");
    assert_eq!(assignments[0]["role"], "worker");
    assert_eq!(
        assignments[0]["role_category"],
        "non_delegating_terminal_worker"
    );
    assert_eq!(assignments[0]["worker_assignments"], json!([]));
    assert_eq!(
        assignments[0]["assigned_paths"],
        json!(["RELEASE_NOTES.md"])
    );
    assert_eq!(assignments[0]["semantic_symbols"], json!([]));
    assert_eq!(assignments[0]["semantic_modules"], json!([]));
    assert_eq!(
        document["assignment_schedule"],
        json!([
            {
                "assignment_id": "assignment-001",
                "depth": 2,
                "flattened_index": 0
            }
        ])
    );
    assert!(document.get("coverage_gaps").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn literal_existing_file_edit_lowers_to_direct_grok_eligible_worker() {
    skip_without_containment!();
    let (_temp, repo) = injected_repository();
    let task = "In README.md, replace baseline with exactly: MARS literal routing reached the terminal worker. Verify the result with git diff --check and confirm README.md contains exactly that line.";
    let mut plan =
        supervisor_plan_from_goal_spec(&repo, "", task).expect("plan literal existing-file edit");
    let [execution] = plan.assignments.as_slice() else {
        panic!("literal existing-file plan must contain one direct execution worker");
    };
    assert_eq!(execution.phase, AssignmentPhase::Execution);
    assert_eq!(execution.role, AgentRole::Worker);
    assert_eq!(
        execution.role_category,
        Some(RoleCategory::NonDelegatingTerminalWorker)
    );
    assert!(execution.worker_assignments.is_empty());
    assert!(execution
        .notes
        .as_deref()
        .is_some_and(|notes| notes.contains("direct_existing_git_visible_regular_file_edit")));

    plan.role_models.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some("grok-4.6".to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let execution = plan.assignments[0].clone();
    let resolved = runtime_resolved_prompt_plan(
        &plan,
        &execution,
        SupervisorRuntime::Grok,
        SupervisorRuntime::Grok,
        &RuntimeModelCatalog::OperatorDeclared,
    )
    .expect("resolve direct Grok terminal worker");
    let worker = effective_role_model_selection(&resolved, AgentRole::Worker);
    assert_eq!(worker.model.as_deref(), Some("grok-4.6"));
    assert_eq!(worker.reasoning_effort.as_deref(), Some("xhigh"));
    assert_eq!(
        worker.unavailable_model_fallback,
        UnavailableModelFallback::FailClosed
    );

    let mut ordinary = supervisor_plan_from_goal_spec(&repo, "", "Update README.md.")
        .expect("plan ordinary README task");
    assert_eq!(ordinary.assignments[0].role, AgentRole::Worker);
    assert!(ordinary.assignments[0].worker_assignments.is_empty());
    assert!(!ordinary.assignments[0]
        .notes
        .as_deref()
        .is_some_and(|notes| notes.contains("existing_git_visible_regular_file_edit")));
    ordinary.role_models = plan.role_models.clone();
    let resolved = runtime_resolved_prompt_plan(
        &ordinary,
        &ordinary.assignments[0],
        SupervisorRuntime::Grok,
        SupervisorRuntime::Grok,
        &RuntimeModelCatalog::OperatorDeclared,
    )
    .expect("resolve ordinary generated terminal worker");
    assert_eq!(
        effective_role_model_selection(&resolved, AgentRole::Worker),
        worker
    );
}

#[cfg(target_os = "linux")]
#[test]
fn plain_text_task_without_actionable_scope_returns_guidance() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    Repository::init(&repo).expect("initialize repository");
    fs::write(repo.join("README.md"), "# fixture\n").expect("write readme");
    let task_file = temp.path().join("task.txt");
    fs::write(&task_file, "Explain the unmatched frobnicator.\n").expect("write task");

    let error = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect_err("scope-free task must fail");
    let error = format!("{error:#}");
    assert!(error.contains("produced no actionable workstreams"));
    assert!(error.contains("repository path, Rust module, or Rust symbol"));
    assert!(error.contains("documentation, policy, and script files are valid scopes"));
}

#[cfg(target_os = "linux")]
#[test]
fn plain_text_policy_and_script_task_emits_workstreams() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    Repository::init(&repo).expect("initialize repository");
    fs::create_dir_all(repo.join(".agents/skills/agent-orchestration")).expect("create skills");
    fs::create_dir_all(repo.join(".agents/scripts")).expect("create scripts");
    fs::write(
        repo.join(".agents/skills/agent-orchestration/SKILL.md"),
        "# Orchestration\n",
    )
    .expect("write skill");
    fs::write(repo.join(".agents/scripts/o2-autopilot"), "#!/bin/sh\n").expect("write script");
    let task_file = temp.path().join("task.md");
    fs::write(
        &task_file,
        "- Update `.agents/skills/agent-orchestration/SKILL.md`.\n\
         - Update `.agents/scripts/o2-autopilot`.\n",
    )
    .expect("write task");

    let document = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect("plan policy/script task");
    let assignments = document["assignments"]
        .as_array()
        .expect("assignments array");
    assert_eq!(assignments.len(), 1);
    let assignment_id = assignments[0]["id"]
        .as_str()
        .expect("coordinated Execution parent id");
    assert!(
        assignment_id.starts_with("coordinated-execution-"),
        "coordinated Execution identity uses coordinated-execution- prefix, got {assignment_id}"
    );
    let hash_suffix = assignment_id
        .strip_prefix("coordinated-execution-")
        .expect("combined assignment prefix");
    assert_eq!(hash_suffix.len(), 16);
    assert!(
        hash_suffix
            .chars()
            .all(|ch| matches!(ch, '0'..='9' | 'a'..='f')),
        "combined identity suffix must be 16 lowercase hex, got {hash_suffix}"
    );
    let repeated = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect("repeat plan policy/script task");
    assert_eq!(
        repeated["assignments"][0]["id"]
            .as_str()
            .expect("repeated coordinated Execution parent id"),
        assignment_id
    );
    assert_eq!(assignments[0]["phase"], "execution");
    assert_eq!(assignments[0]["role"], "child_orchestrator");
    assert_eq!(assignments[0]["role_category"], "delegating_coordinator");
    assert_eq!(
        assignments[0]["assigned_paths"],
        json!([
            ".agents/scripts/o2-autopilot",
            ".agents/skills/agent-orchestration/SKILL.md"
        ])
    );
    let parent_task = assignments[0]["task"]
        .as_str()
        .expect("coordinated Execution parent task");
    let original_task = fs::read_to_string(&task_file).expect("read original task");
    assert_eq!(parent_task.trim(), original_task.trim());
    assert!(parent_task.contains(".agents/skills/agent-orchestration/SKILL.md"));
    assert!(parent_task.contains(".agents/scripts/o2-autopilot"));
    assert_eq!(
        assignments[0]["spec_fragment_ids"],
        json!(["fragment-001", "fragment-002"])
    );
    let workers = assignments[0]["worker_assignments"]
        .as_array()
        .expect("nested worker_assignments");
    assert_eq!(workers.len(), 2);
    assert_eq!(workers[0]["id"], "assignment-001");
    assert_eq!(workers[1]["id"], "assignment-002");
    for worker in workers {
        assert_eq!(worker["role"], "worker");
        assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
        assert!(worker.get("worker_assignments").is_none());
        let worker_paths = worker["assigned_paths"].as_array().expect("worker paths");
        assert_eq!(worker_paths.len(), 1);
        let worker_task = worker["task"].as_str().expect("worker task");
        let path = worker_paths[0].as_str().expect("worker path");
        assert!(worker_task.contains(path));
        let fragments = worker["spec_fragment_ids"]
            .as_array()
            .expect("worker spec_fragment_ids");
        assert_eq!(fragments.len(), 1);
    }
    assert_eq!(
        workers[0]["assigned_paths"],
        json!([".agents/skills/agent-orchestration/SKILL.md"])
    );
    assert_eq!(
        workers[1]["assigned_paths"],
        json!([".agents/scripts/o2-autopilot"])
    );
    assert_eq!(workers[0]["spec_fragment_ids"], json!(["fragment-001"]));
    assert_eq!(workers[1]["spec_fragment_ids"], json!(["fragment-002"]));
    let worker_path_set: BTreeSet<String> = workers
        .iter()
        .map(|worker| {
            worker["assigned_paths"][0]
                .as_str()
                .expect("worker path")
                .to_string()
        })
        .collect();
    assert_eq!(
        worker_path_set,
        BTreeSet::from([
            ".agents/scripts/o2-autopilot".to_string(),
            ".agents/skills/agent-orchestration/SKILL.md".to_string(),
        ])
    );
    let scopes = assignments
        .iter()
        .map(|assignment| {
            assignment["assigned_paths"]
                .as_array()
                .expect("paths")
                .iter()
                .map(|path| path.as_str().expect("path").to_string())
                .collect::<Vec<_>>()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        scopes,
        BTreeSet::from([vec![
            ".agents/scripts/o2-autopilot".to_string(),
            ".agents/skills/agent-orchestration/SKILL.md".to_string(),
        ]])
    );
}

#[cfg(target_os = "linux")]
fn write_per_coordinator_bound_policy(repo: &std::path::Path) {
    let mut policy = serde_json::from_str::<serde_json::Value>(include_str!(
        "../../selection/data/routing-policy.json"
    ))
    .expect("bundled routing policy");
    policy["tree"]["max_workers_per_coordinator"] = json!(2);
    fs::write(
        repo.join(crate::selection::routing_policy::ROUTING_POLICY_FILE),
        serde_json::to_string(&policy).expect("serialize bounded policy"),
    )
    .expect("write bounded routing policy");
}

#[cfg(target_os = "linux")]
fn coordinated_fixture_paths() -> Vec<&'static str> {
    vec![
        ".agents/skills/agent-orchestration/SKILL.md",
        ".agents/skills/agent-orchestration/reference.md",
        ".agents/scripts/o2-autopilot",
        ".agents/scripts/o2-audit-trail",
    ]
}

#[cfg(target_os = "linux")]
fn write_coordinated_fixture(repo: &std::path::Path) {
    Repository::init(repo).expect("initialize repository");
    fs::create_dir_all(repo.join(".agents/skills/agent-orchestration")).expect("create skills");
    fs::create_dir_all(repo.join(".agents/scripts")).expect("create scripts");
    fs::write(
        repo.join(".agents/skills/agent-orchestration/SKILL.md"),
        "# Orchestration\n",
    )
    .expect("write skill");
    fs::write(
        repo.join(".agents/skills/agent-orchestration/reference.md"),
        "# Reference\n",
    )
    .expect("write reference");
    fs::write(repo.join(".agents/scripts/o2-autopilot"), "#!/bin/sh\n").expect("write script");
    fs::write(repo.join(".agents/scripts/o2-audit-trail"), "#!/bin/sh\n")
        .expect("write helper script");
}

#[cfg(target_os = "linux")]
fn coordinated_task_file(temp: &std::path::Path, paths: &[&str]) -> std::path::PathBuf {
    let task_file = temp.join("task.md");
    let task = paths
        .iter()
        .map(|path| format!("- Update `{path}`.\n"))
        .collect::<String>();
    fs::write(&task_file, task).expect("write task");
    task_file
}

#[cfg(target_os = "linux")]
fn assert_unbounded_coordinated_baseline(document: &serde_json::Value, expected_workers: usize) {
    assert_eq!(document["max_gate_corrections"], 2);
    let assignments = document["assignments"].as_array().expect("assignments");
    assert_eq!(assignments.len(), 1);
    let parent = &assignments[0];
    assert!(parent["id"]
        .as_str()
        .expect("coordinator id")
        .starts_with("coordinated-execution-"));
    assert_eq!(parent["phase"], "execution");
    assert_eq!(parent["role"], "child_orchestrator");
    assert_eq!(parent["role_category"], "delegating_coordinator");
    let workers = parent["worker_assignments"]
        .as_array()
        .expect("coordinated workers");
    assert_eq!(workers.len(), expected_workers);
    for worker in workers {
        assert_eq!(worker["role"], "worker");
        assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn per_coordinator_bound_keeps_two_workstreams_in_one_coordinator() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    let paths = coordinated_fixture_paths()[..2].to_vec();
    write_coordinated_fixture(&repo);
    let task_file = coordinated_task_file(temp.path(), &paths);

    let unbounded =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("plan without the bound");
    assert_unbounded_coordinated_baseline(&unbounded, 2);
    write_per_coordinator_bound_policy(&repo);
    let bounded =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("plan with the bound");
    assert_eq!(bounded["max_gate_corrections"], 2);
    assert_eq!(bounded["assignments"], unbounded["assignments"]);
    assert_eq!(
        bounded["assignment_schedule"],
        unbounded["assignment_schedule"]
    );
    let decision = &bounded["depth_decision"];
    assert_eq!(decision["mode"], "applied");
    assert_eq!(decision["record"]["decision"]["kind"], "selected");
    assert_eq!(decision["record"]["decision"]["depth"], 2);
    assert_eq!(decision["record"]["decision"]["workers"], 2);
    assert_eq!(decision["record"]["decision"]["coordinators"], 1);
}

#[cfg(target_os = "linux")]
#[test]
fn per_coordinator_bound_nests_four_workstreams_under_a_planning_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    let paths = coordinated_fixture_paths();
    write_coordinated_fixture(&repo);
    let task_file = coordinated_task_file(temp.path(), &paths);

    let unbounded =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("plan without the bound");
    assert_unbounded_coordinated_baseline(&unbounded, 4);
    write_per_coordinator_bound_policy(&repo);

    let document =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("plan nested tree");
    assert_eq!(document["max_gate_corrections"], 2);
    let assignments = document["assignments"].as_array().expect("assignments");
    assert_eq!(assignments.len(), 3);
    let root = &assignments[0];
    let root_id = root["id"].as_str().expect("planning root id");
    let root_hash = root_id
        .strip_prefix("coordinated-planning-")
        .expect("planning root prefix");
    assert_eq!(root_hash.len(), 16);
    assert!(root_hash
        .chars()
        .all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));
    assert_eq!(root["phase"], "planning");
    assert_eq!(root["role"], "child_orchestrator");
    assert_eq!(root["role_category"], "delegating_coordinator");
    assert_eq!(root["worker_assignments"], json!([]));
    let root_paths = root["assigned_paths"].as_array().expect("root paths");
    assert_eq!(root_paths.len(), 4);
    let root_task = root["task"].as_str().expect("planning root task");
    assert!(root_task.contains("Read-only planning gate"));
    assert!(root["notes"]
        .as_str()
        .expect("root notes")
        .contains("parent-gated"));
    let coordinator_ids: Vec<String> = (1..=2)
        .map(|index| format!("coordinated-execution-{root_hash}-{index}"))
        .collect();
    for (coordinator, coordinator_id) in assignments[1..].iter().zip(&coordinator_ids) {
        assert_eq!(coordinator["id"], json!(coordinator_id));
        assert_eq!(coordinator["phase"], "execution");
        assert_eq!(coordinator["role"], "child_orchestrator");
        assert_eq!(coordinator["role_category"], "delegating_coordinator");
        let workers = coordinator["worker_assignments"]
            .as_array()
            .expect("workers");
        assert_eq!(workers.len(), 2);
        for worker in workers {
            assert_eq!(worker["role"], "worker");
            assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
        }
    }
    let first_workers = assignments[1]["worker_assignments"]
        .as_array()
        .expect("first coordinator workers");
    let second_workers = assignments[2]["worker_assignments"]
        .as_array()
        .expect("second coordinator workers");
    assert_eq!(
        first_workers[0]["assigned_paths"],
        json!([".agents/skills/agent-orchestration/SKILL.md"])
    );
    assert_eq!(
        first_workers[1]["assigned_paths"],
        json!([".agents/skills/agent-orchestration/reference.md"])
    );
    assert_eq!(
        second_workers[0]["assigned_paths"],
        json!([".agents/scripts/o2-autopilot"])
    );
    assert_eq!(
        second_workers[1]["assigned_paths"],
        json!([".agents/scripts/o2-audit-trail"])
    );
    assert_eq!(
        assignments[1]["assigned_paths"],
        json!([
            ".agents/skills/agent-orchestration/SKILL.md",
            ".agents/skills/agent-orchestration/reference.md"
        ])
    );
    assert_eq!(
        assignments[2]["assigned_paths"],
        json!([
            ".agents/scripts/o2-audit-trail",
            ".agents/scripts/o2-autopilot"
        ])
    );
    let schedule = document["assignment_schedule"]
        .as_array()
        .expect("schedule");
    assert_eq!(schedule.len(), 3);
    assert_eq!(schedule[0]["assignment_id"], json!(root_id));
    assert_eq!(schedule[0]["parent_assignment_id"], json!(null));
    assert_eq!(schedule[0]["depth"], 2);
    assert_eq!(schedule[0]["flattened_index"], 0);
    for (entry, coordinator_id) in schedule[1..].iter().zip(&coordinator_ids) {
        assert_eq!(entry["assignment_id"], json!(coordinator_id));
        assert_eq!(entry["parent_assignment_id"], json!(root_id));
        assert_eq!(entry["depth"], 3);
    }
    assert_eq!(schedule[1]["flattened_index"], 1);
    assert_eq!(schedule[2]["flattened_index"], 2);
    assert_eq!(document["max_depth"], 4);
    let decision = &document["depth_decision"];
    assert_eq!(decision["mode"], "applied");
    assert_eq!(decision["record"]["decision"]["kind"], "selected");
    assert_eq!(decision["record"]["decision"]["depth"], 3);
    assert_eq!(decision["record"]["decision"]["workers"], 4);
    assert_eq!(decision["record"]["decision"]["coordinators"], 3);
    let repeated =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("repeat nested plan");
    assert_eq!(repeated, document);
}

#[cfg(target_os = "linux")]
#[test]
fn per_coordinator_bound_refuses_a_single_worker_coordinator() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    let paths = coordinated_fixture_paths()[..3].to_vec();
    write_coordinated_fixture(&repo);
    let task_file = coordinated_task_file(temp.path(), &paths);

    let unbounded =
        supervisor_plan_document_from_task_file(&repo, &task_file).expect("plan without the bound");
    assert_unbounded_coordinated_baseline(&unbounded, 2);
    assert_eq!(
        unbounded["fanout_decision"]["workload_prior"],
        "bounded_workstream_prior"
    );
    assert_eq!(
        unbounded["fanout_decision"]["record"]["input"]["work_units"],
        3
    );
    write_per_coordinator_bound_policy(&repo);

    let error = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect_err("single-Worker coordinator must fail");
    let error = format!("{error:#}");
    assert!(error.contains("a nested Execution coordinator needs at least two Workers"));
}

#[cfg(target_os = "linux")]
#[test]
fn plain_text_gitignored_policy_path_emits_workstream() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    Repository::init(&repo).expect("initialize repository");
    fs::write(repo.join(".gitignore"), ".agents/\n").expect("write gitignore");
    fs::create_dir_all(repo.join(".agents/skills/agent-orchestration")).expect("create skills");
    fs::write(
        repo.join(".agents/skills/agent-orchestration/SKILL.md"),
        "# Orchestration\n",
    )
    .expect("write skill");
    fs::write(repo.join("README.md"), "# fixture\n").expect("write readme");
    let task_file = temp.path().join("task.md");
    fs::write(
        &task_file,
        "- Update `.agents/skills/agent-orchestration/SKILL.md`.\n",
    )
    .expect("write task");

    let document = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect("plan gitignored policy path");
    let assignments = document["assignments"]
        .as_array()
        .expect("assignments array");
    assert_eq!(assignments.len(), 1);
    assert_eq!(assignments[0]["id"], "assignment-001");
    assert_eq!(assignments[0]["phase"], "execution");
    assert_eq!(assignments[0]["role"], "worker");
    assert_eq!(
        assignments[0]["role_category"],
        "non_delegating_terminal_worker"
    );
    assert_eq!(assignments[0]["worker_assignments"], json!([]));
    assert_eq!(
        assignments[0]["assigned_paths"],
        json!([".agents/skills/agent-orchestration/SKILL.md"])
    );
    assert_eq!(assignments[0]["spec_fragment_ids"], json!(["fragment-001"]));
    let scopes = assignments
        .iter()
        .map(|assignment| {
            assignment["assigned_paths"]
                .as_array()
                .expect("paths")
                .iter()
                .map(|path| path.as_str().expect("path").to_string())
                .collect::<Vec<_>>()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        scopes,
        BTreeSet::from([vec![
            ".agents/skills/agent-orchestration/SKILL.md".to_string()
        ]])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn plain_text_task_with_missing_named_path_surfaces_cause() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    Repository::init(&repo).expect("initialize repository");
    fs::write(repo.join("README.md"), "# fixture\n").expect("write readme");
    let task_file = temp.path().join("task.md");
    fs::write(&task_file, "- Update `.agents/skills/missing/SKILL.md`.\n").expect("write task");

    let error = supervisor_plan_document_from_task_file(&repo, &task_file)
        .expect_err("missing named path must fail");
    let error = format!("{error:#}");
    assert!(error.contains("failed to plan plain-text task specification"));
    assert!(error.contains("failed to decompose goal/spec into repository workstreams"));
    assert!(error.contains(".agents/skills/missing/SKILL.md"));
    assert!(error.contains("not a readable regular file"));
}

#[test]
fn supervisor_depth_bounds_are_configurable_and_enforced() {
    let recursive = |max_depth| {
        json!({
            "version": 1,
            "task": "depth bounds",
            "max_depth": max_depth,
            "max_child_assignments": 2,
            "assignments": [{
                "id": "root-child",
                "phase": "execution",
                "assigned_paths": ["src/root.rs"],
                "child_assignments": [{
                    "id": "nested-child",
                    "phase": "execution",
                    "assigned_paths": ["src/nested.rs"]
                }]
            }]
        })
    };
    assert!(parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&recursive(3)).expect("serialize depth-three plan")
    )
    .is_ok());
    assert!(parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&recursive(2)).expect("serialize shallow plan")
    )
    .expect_err("nested assignment must exceed max depth two")
    .to_string()
    .contains("depth 3"));

    for invalid_depth in [1, MAX_SUPERVISOR_DEPTH.saturating_add(1)] {
        let source = json!({
            "version": 1,
            "task": "invalid depth",
            "max_depth": invalid_depth,
            "max_child_assignments": 1,
            "assignments": [{
                "id": "child-a",
                "phase": "execution",
                "assigned_paths": ["README.md"]
            }]
        });
        assert!(parse_supervisor_plan_with_consultant(
            &serde_json::to_string(&source).expect("serialize invalid depth")
        )
        .is_err());
    }
}

#[test]
fn supervisor_represents_and_validates_assignment_trees_to_arbitrary_configured_depth() {
    let source = json!({
        "version": 1,
        "task": "deep recursive plan",
        "max_depth": 5,
        "max_child_assignments": 4,
        "assignments": [{
            "id": "depth-2",
            "phase": "execution",
            "assigned_paths": ["src/depth_2.rs"],
            "child_assignments": [{
                "id": "depth-3",
                "phase": "execution",
                "assigned_paths": ["src/depth_3.rs"],
                "child_assignments": [{
                    "id": "depth-4",
                    "phase": "execution",
                    "assigned_paths": ["src/depth_4.rs"],
                    "child_assignments": [{
                        "id": "depth-5",
                        "phase": "execution",
                        "assigned_paths": ["src/depth_5.rs"]
                    }]
                }]
            }]
        }]
    });
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&source).expect("serialize deep plan"),
    )
    .expect("parse deep plan");
    assert_eq!(
        loaded
            .plan_metadata
            .assignment_schedule
            .iter()
            .map(|entry| {
                (
                    entry.assignment_id.as_str(),
                    entry.parent_assignment_id.as_deref(),
                    entry.depth,
                    entry.flattened_index,
                )
            })
            .collect::<Vec<_>>(),
        vec![
            ("depth-2", None, 2, 0),
            ("depth-3", Some("depth-2"), 3, 1),
            ("depth-4", Some("depth-3"), 4, 2),
            ("depth-5", Some("depth-4"), 5, 3),
        ]
    );

    let mut too_shallow = source;
    too_shallow["max_depth"] = json!(4);
    assert!(parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&too_shallow).expect("serialize shallow bound")
    )
    .expect_err("deepest assignment must exceed configured bound")
    .to_string()
    .contains("depth 5"));
}

#[test]
fn supervisor_allows_overlapping_scopes_only_across_strict_lineage() {
    let ancestor_overlap = json!({
        "version": 1,
        "task": "lineage overlap",
        "max_depth": 3,
        "max_child_assignments": 2,
        "assignments": [{
            "id": "planning-root",
            "phase": "planning",
            "assigned_paths": ["src/shared.rs"],
            "semantic_symbols": ["crate::shared::Shared"],
            "child_assignments": [{
                "id": "execution-child",
                "phase": "execution",
                "assigned_paths": ["src/shared.rs"],
                "semantic_symbols": ["crate::shared::Shared"]
            }]
        }]
    });
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&ancestor_overlap).expect("serialize lineage overlap"),
    )
    .expect("strict ancestor overlap is dependency-gated");
    assert!(schedule_entries_share_strict_lineage(
        &loaded.plan_metadata.assignment_schedule,
        0,
        1
    ));

    let sibling_overlap = json!({
        "version": 1,
        "task": "sibling overlap",
        "max_depth": 3,
        "max_child_assignments": 3,
        "assignments": [{
            "id": "planning-root",
            "phase": "planning",
            "assigned_paths": ["src"],
            "child_assignments": [
                {
                    "id": "execution-a",
                    "phase": "execution",
                    "assigned_paths": ["src/shared.rs"]
                },
                {
                    "id": "execution-b",
                    "phase": "execution",
                    "assigned_paths": ["src/shared.rs"]
                }
            ]
        }]
    });
    let error = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&sibling_overlap).expect("serialize sibling overlap"),
    )
    .expect_err("sibling overlap remains concurrent and must be rejected")
    .to_string();
    assert!(error.contains("assignments 'execution-a'"));
    assert!(error.contains("'execution-b'"));
    assert!(error.contains("overlap after normalization"));
}

#[test]
fn hierarchy_admission_waits_for_accepted_successful_parent() {
    let assignments = [
        injected_named_assignment("planning-root", "src/shared.rs"),
        injected_named_assignment("execution-child", "src/shared.rs"),
    ];
    let schedule = vec![
        AssignmentScheduleEntry {
            assignment_id: "planning-root".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        },
        AssignmentScheduleEntry {
            assignment_id: "execution-child".to_string(),
            parent_assignment_id: Some("planning-root".to_string()),
            depth: 3,
            flattened_index: 1,
        },
    ];
    let mut outcomes = vec![None, None];
    assert_eq!(
        assignment_admission_state(1, &schedule, &outcomes)
            .expect("classify waiting execution child"),
        AssignmentAdmissionState::Waiting
    );

    outcomes[0] = Some(AssignmentExecutionOutcome {
        report: Some(injected_child_report(&assignments[0])),
        ..AssignmentExecutionOutcome::default()
    });
    assert_eq!(
        assignment_admission_state(1, &schedule, &outcomes)
            .expect("classify ready execution child"),
        AssignmentAdmissionState::Ready
    );
    assert!(assignment_outcome_succeeded(
        outcomes[0].as_ref().expect("successful parent outcome")
    ));
}

#[test]
fn failed_parent_suppresses_descendants_but_not_independent_roots() {
    let schedule = vec![
        AssignmentScheduleEntry {
            assignment_id: "failed-root".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        },
        AssignmentScheduleEntry {
            assignment_id: "suppressed-child".to_string(),
            parent_assignment_id: Some("failed-root".to_string()),
            depth: 3,
            flattened_index: 1,
        },
        AssignmentScheduleEntry {
            assignment_id: "suppressed-grandchild".to_string(),
            parent_assignment_id: Some("suppressed-child".to_string()),
            depth: 4,
            flattened_index: 2,
        },
        AssignmentScheduleEntry {
            assignment_id: "independent-root".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 3,
        },
    ];
    let mut outcomes = vec![
        Some(AssignmentExecutionOutcome {
            assignment_failed: true,
            ..AssignmentExecutionOutcome::default()
        }),
        None,
        None,
        None,
    ];
    assert_eq!(
        assignment_admission_state(1, &schedule, &outcomes).expect("classify failed-parent child"),
        AssignmentAdmissionState::Suppressed {
            parent_assignment_id: "failed-root".to_string()
        }
    );
    assert_eq!(
        assignment_admission_state(2, &schedule, &outcomes).expect("classify waiting grandchild"),
        AssignmentAdmissionState::Waiting
    );
    assert_eq!(
        assignment_admission_state(3, &schedule, &outcomes).expect("classify independent root"),
        AssignmentAdmissionState::Ready
    );

    let suppressed = injected_named_assignment("suppressed-child", "src/suppressed.rs");
    outcomes[1] = Some(suppressed_descendant_outcome(&suppressed, "failed-root"));
    assert_eq!(
        assignment_admission_state(2, &schedule, &outcomes)
            .expect("classify transitively suppressed grandchild"),
        AssignmentAdmissionState::Suppressed {
            parent_assignment_id: "suppressed-child".to_string()
        }
    );
}

#[test]
fn same_lineage_semantic_preview_excludes_ancestor_but_retains_independent_root() {
    let schedule = vec![
        AssignmentScheduleEntry {
            assignment_id: "planning-root".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        },
        AssignmentScheduleEntry {
            assignment_id: "execution-child".to_string(),
            parent_assignment_id: Some("planning-root".to_string()),
            depth: 3,
            flattened_index: 1,
        },
        AssignmentScheduleEntry {
            assignment_id: "independent-root".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 2,
        },
    ];
    let intent = |token, agent_id: &str| SemanticIntent {
        token: crate::semantic_coord::SemanticIntentToken::from_u64(token),
        agent_id: agent_id.to_string(),
        paths: vec![PathBuf::from("src/shared.rs")],
        symbols: Vec::new(),
        modules: vec!["crate::shared".to_string()],
        impacted_files: Vec::new(),
        task_digest: None,
        task_excerpt: None,
        notes: Vec::new(),
        warnings: Vec::new(),
    };
    let planned = vec![
        (0, intent(1, "planning-root")),
        (2, intent(2, "independent-root")),
    ];

    let relevant = semantic_preview_intents_for_assignment(1, &schedule, &planned);
    assert_eq!(
        relevant
            .iter()
            .map(|intent| intent.agent_id.as_str())
            .collect::<Vec<_>>(),
        vec!["independent-root"]
    );
}

#[test]
fn supervisor_rejects_normalized_path_symbol_and_module_collisions() {
    let collision_error = |mut left: Value, mut right: Value| {
        left["phase"] = json!("execution");
        right["phase"] = json!("execution");
        let source = json!({
            "version": 1,
            "task": "collision",
            "max_depth": 2,
            "max_child_assignments": 2,
            "assignments": [left, right]
        });
        parse_supervisor_plan_with_consultant(
            &serde_json::to_string(&source).expect("serialize collision plan"),
        )
        .expect_err("collision must fail before launch")
        .to_string()
    };
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/generated/../lib.rs"]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/lib.rs"]
        }),
    )
    .contains(&format!(
        "path '{}'",
        Path::new("src").join("lib.rs").display()
    )));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src"]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/nested/lib.rs"]
        }),
    )
    .contains("overlap after normalization"));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_symbols": [" crate :: SharedSymbol "]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_symbols": ["crate::SharedSymbol"]
        }),
    )
    .contains("semantic symbol 'crate::SharedSymbol'"));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_modules": [" shared "]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_modules": ["crate :: shared"]
        }),
    )
    .contains("semantic module 'crate::shared'"));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_modules": ["crate::shared"]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_modules": ["crate::shared::nested"]
        }),
    )
    .contains("semantic module hierarchy 'crate::shared' and 'crate::shared::nested'"));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_modules": ["crate::shared"]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_symbols": ["crate::shared::SharedSymbol"]
        }),
    )
    .contains("semantic module 'crate::shared' and symbol 'crate::shared::SharedSymbol'"));
}

#[test]
fn supervisor_rejects_normalized_worker_semantic_collisions() {
    let worker_collision_error = |first: Value, second: Value| {
        let source = json!({
            "version": 1,
            "task": "worker collision",
            "max_depth": 2,
            "max_child_assignments": 1,
            "assignments": [{
                "id": "child-a",
                "phase": "execution",
                "assigned_paths": ["src"],
                "worker_assignments": [first, second]
            }]
        });
        parse_supervisor_plan_with_consultant(
            &serde_json::to_string(&source).expect("serialize worker collision"),
        )
        .expect_err("worker collision must fail")
        .to_string()
    };
    assert!(worker_collision_error(
        json!({
            "id": "worker-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_modules": [" shared "]
        }),
        json!({
            "id": "worker-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_modules": ["crate :: shared"]
        }),
    )
    .contains("workers 'worker-a' and 'worker-b'"));
    assert!(worker_collision_error(
        json!({
            "id": "worker-a",
            "assigned_paths": ["src/a.rs"],
            "semantic_symbols": [" crate :: SharedSymbol "]
        }),
        json!({
            "id": "worker-b",
            "assigned_paths": ["src/b.rs"],
            "semantic_symbols": ["crate::SharedSymbol"]
        }),
    )
    .contains("semantic symbol 'crate::SharedSymbol'"));
    assert!(worker_collision_error(
        json!({
            "id": "worker-a",
            "assigned_paths": ["src/generated/../lib.rs"]
        }),
        json!({
            "id": "worker-b",
            "assigned_paths": ["src/lib.rs"]
        }),
    )
    .contains("overlaps worker"));
}

#[test]
fn supervisor_rejects_cross_assignment_worker_semantic_collisions() {
    let collision_error = |mut left: Value, mut right: Value| {
        left["phase"] = json!("execution");
        right["phase"] = json!("execution");
        let source = json!({
            "version": 1,
            "task": "cross assignment worker collision",
            "max_depth": 2,
            "max_child_assignments": 2,
            "assignments": [left, right]
        });
        parse_supervisor_plan_with_consultant(
            &serde_json::to_string(&source).expect("serialize cross assignment collision"),
        )
        .expect_err("cross assignment worker semantics must fail")
        .to_string()
    };
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a"],
            "worker_assignments": [{
                "id": "worker-a",
                "assigned_paths": ["src/a/worker.rs"],
                "semantic_symbols": [" crate :: SharedSymbol "]
            }]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b"],
            "worker_assignments": [{
                "id": "worker-b",
                "assigned_paths": ["src/b/worker.rs"],
                "semantic_symbols": ["crate::SharedSymbol"]
            }]
        }),
    )
    .contains("worker 'worker-a' under assignment 'child-a' and worker 'worker-b'"));
    assert!(collision_error(
        json!({
            "id": "child-a",
            "assigned_paths": ["src/a"],
            "semantic_modules": [" shared "]
        }),
        json!({
            "id": "child-b",
            "assigned_paths": ["src/b"],
            "worker_assignments": [{
                "id": "worker-b",
                "assigned_paths": ["src/b/worker.rs"],
                "semantic_modules": ["crate :: shared"]
            }]
        }),
    )
    .contains("assignment 'child-a' and worker 'worker-b'"));
}

#[test]
fn supervisor_traceability_reports_missing_changes_and_diff_binding() {
    let plan = injected_multi_plan(
        vec![
            injected_named_assignment("child-a", "src/a.rs"),
            injected_named_assignment("child-b", "src/b.rs"),
        ],
        0,
    );
    let metadata = SupervisorPlanMetadata {
        bounded_code_change: None,
        operator_pricing: None,
        applied_depth_decision: None,
        applied_fanout_decision: None,
        objective_profile: None,
        resolved_objective_profile: None,
        execution_target: None,
        spec_fragment_ids: vec!["SPEC-a".to_string(), "SPEC-b".to_string()],
        spec_fragment_ids_by_assignment: BTreeMap::from([
            ("child-a".to_string(), vec!["SPEC-a".to_string()]),
            ("child-b".to_string(), vec!["SPEC-b".to_string()]),
        ]),
        assignment_schedule: vec![
            AssignmentScheduleEntry {
                assignment_id: "child-a".to_string(),
                parent_assignment_id: None,
                depth: 2,
                flattened_index: 0,
            },
            AssignmentScheduleEntry {
                assignment_id: "child-b".to_string(),
                parent_assignment_id: None,
                depth: 2,
                flattened_index: 1,
            },
        ],
        coverage_gaps: Vec::new(),
        run_budget: SupervisorBudgetConfig::default(),
        run_budget_max_duration_seconds: None,
        admission: SupervisorAdmissionConfig::default(),
        evidence_only_reaudit: None,
        generated_follow_up: None,
        path_proposal: Default::default(),
        router: SupervisorRouterConfig::default(),
        task_routing_assessment: None,
        normal_intake_selection: None,
        normal_intake_decision: None,
        resolved_routing_policy: None,
    };
    let mut report_a = injected_child_report(&plan.assignments[0]);
    report_a.files_changed = vec![PathBuf::from("src/a.rs")];
    let mut report_b = injected_child_report(&plan.assignments[1]);
    report_b.files_changed.clear();
    let (traceability, gaps) = supervisor_assignment_traceability(
        &plan,
        &metadata,
        &[report_a, report_b],
        &BTreeMap::new(),
    );
    assert_eq!(traceability.len(), 2);
    assert_eq!(
        traceability[0].produced_changed_paths,
        vec![PathBuf::from("src/a.rs")]
    );
    assert!(traceability[0].produced_diff_binding.is_none());
    assert!(gaps.iter().any(|gap| {
        gap.kind == CoverageGapKind::MissingDiffBinding
            && gap.assignment_id.as_deref() == Some("child-a")
            && gap.spec_fragment_id.as_deref() == Some("SPEC-a")
    }));
    assert!(gaps.iter().any(|gap| {
        gap.kind == CoverageGapKind::NoProducedChanges
            && gap.assignment_id.as_deref() == Some("child-b")
            && gap.spec_fragment_id.as_deref() == Some("SPEC-b")
    }));
}

#[test]
fn supervisor_traceability_binds_ordinary_success_to_observed_paths_and_diff() {
    let plan = injected_multi_plan(vec![injected_named_assignment("child-a", "src/a.rs")], 0);
    let metadata = SupervisorPlanMetadata {
        bounded_code_change: None,
        operator_pricing: None,
        applied_depth_decision: None,
        applied_fanout_decision: None,
        objective_profile: None,
        resolved_objective_profile: None,
        execution_target: None,
        spec_fragment_ids: vec!["SPEC-a".to_string()],
        spec_fragment_ids_by_assignment: BTreeMap::from([(
            "child-a".to_string(),
            vec!["SPEC-a".to_string()],
        )]),
        assignment_schedule: vec![AssignmentScheduleEntry {
            assignment_id: "child-a".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        }],
        coverage_gaps: Vec::new(),
        run_budget: SupervisorBudgetConfig::default(),
        run_budget_max_duration_seconds: None,
        admission: SupervisorAdmissionConfig::default(),
        evidence_only_reaudit: None,
        generated_follow_up: None,
        path_proposal: Default::default(),
        router: SupervisorRouterConfig::default(),
        task_routing_assessment: None,
        normal_intake_selection: None,
        normal_intake_decision: None,
        resolved_routing_policy: None,
    };
    let mut report = injected_child_report(&plan.assignments[0]);
    report.files_changed = vec![PathBuf::from("src/a.rs")];
    let binding = CandidateValidationBinding {
        version: 1,
        agent_id: "child-a".to_string(),
        primary_head: Some("1111111111111111111111111111111111111111".to_string()),
        agent_head: Some("2222222222222222222222222222222222222222".to_string()),
        merge_base: Some("1111111111111111111111111111111111111111".to_string()),
        diff_oid: "3333333333333333333333333333333333333333".to_string(),
    };
    let inspections = BTreeMap::from([(
        "child-a".to_string(),
        SupervisorCandidateInspection {
            binding: binding.clone(),
            changed_paths: vec![PathBuf::from("src/a.rs")],
        },
    )]);

    let (traceability, gaps) =
        supervisor_assignment_traceability(&plan, &metadata, &[report], &inspections);

    assert!(gaps.is_empty());
    assert_eq!(traceability.len(), 1);
    assert_eq!(traceability[0].spec_fragment_ids, vec!["SPEC-a"]);
    assert_eq!(
        traceability[0].produced_changed_paths,
        vec![PathBuf::from("src/a.rs")]
    );
    assert_eq!(traceability[0].produced_diff_binding, Some(binding));
    assert_eq!(traceability[0].report_status, Some(ReviewStatus::Succeeded));
}

#[test]
fn admitted_nested_assignment_retains_ordinary_pipeline_and_acceptance_evidence() {
    let planning = injected_named_assignment("planning-root", "src/shared.rs");
    let mut execution = injected_named_assignment("execution-child", "src/shared.rs");
    execution.worker_assignments.push(WorkerAssignment {
        id: "execution-child-worker".to_string(),
        role: AgentRole::Worker,
        role_category: None,
        selection_source: None,
        assigned_paths: execution.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        task: Some("implement the nested execution task".to_string()),
        environment_requirements: Vec::new(),
        report_path: None,
    });
    let mut plan = injected_multi_plan(vec![planning.clone(), execution.clone()], 0);
    plan.max_depth = 3;
    let schedule = vec![
        AssignmentScheduleEntry {
            assignment_id: planning.id.clone(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        },
        AssignmentScheduleEntry {
            assignment_id: execution.id.clone(),
            parent_assignment_id: Some(planning.id.clone()),
            depth: 3,
            flattened_index: 1,
        },
    ];
    let outcomes = vec![
        Some(AssignmentExecutionOutcome {
            report: Some(injected_child_report(&planning)),
            ..AssignmentExecutionOutcome::default()
        }),
        None,
    ];
    assert_eq!(
        assignment_admission_state(1, &schedule, &outcomes).expect("admit execution child"),
        AssignmentAdmissionState::Ready
    );
    assert!(release_assignment_resources_after_completion(
        &plan, &schedule, 1
    ));

    #[cfg(windows)]
    let fixture_root = PathBuf::from(r"C:\tmp");
    #[cfg(not(windows))]
    let fixture_root = PathBuf::from("/tmp");
    let run_dir = fixture_root.join("mars-run");
    let incoming = run_dir.join("incoming");
    let report_path = incoming.join("execution-child.json");
    let schema_path = run_dir
        .join("schemas")
        .join("orchestrator-review-report.schema.json");
    let worker_schema_path = run_dir.join("schemas").join("worker-report.schema.json");
    let auditor_schema_path = run_dir.join("schemas").join("auditor-report.schema.json");
    let worktree = WorktreeRecord {
        name: execution.id.clone(),
        path: fixture_root.join("mars-nested-execution"),
        branch: "mars/execution-child".to_string(),
    };
    let claim = PathClaim {
        token: ClaimToken::from_u64(41),
        agent_id: execution.id.clone(),
        paths: execution.assigned_paths.clone(),
    };
    let prompt = child_orchestrator_prompt(ChildOrchestratorPromptContext {
        plan: &plan,
        execution_target: None,
        assignment: &execution,
        run_dir: &run_dir,
        worktree: &worktree,
        report_path: &report_path,
        schema_path: &schema_path,
        worker_schema_path: &worker_schema_path,
        auditor_schema_path: &auditor_schema_path,
        consultant: &SupervisorConsultantPlan::default(),
        claim_context: ChildPromptClaimContext {
            claim: &claim,
            semantic_intent_token: Some(43),
        },
    })
    .expect("render ordinary nested execution prompt");
    assert!(prompt.contains("Path claim token: 41"));
    assert!(prompt.contains("Semantic intent token: 43"));
    let worker_journal = incoming
        .join("worker-journals")
        .join("execution-child-worker.jsonl");
    assert!(prompt.contains(&worker_journal.display().to_string()));
    let exact_report_contract = format!(
        concat!(
            "Collection:\n",
            "- Artifact-only incoming root: {}\n",
            "- Exact report path for Codex CLI --output-last-message only (never tools): {}\n",
            "- Source writes only in assigned worktree paths; each worker journal is a separate exact precreated append-only file and the sole non-source write under a nonwritable parent (never create, replace, rename, link, or swap).\n",
            "- Schemas: OrchestratorReviewReport={}; WorkerReport={}; AuditorReport={}\n",
        ),
        incoming.display(),
        report_path.display(),
        schema_path.display(),
        worker_schema_path.display(),
        auditor_schema_path.display(),
    );
    assert!(
        prompt.contains(&exact_report_contract),
        "nested assignment must retain the exact report-root, output, schema, worker, auditor, and journal capability contract"
    );
    assert!(prompt.contains("Review auditor prompt template:"));

    let mut accepted_report = injected_child_report(&execution);
    accepted_report.files_changed = vec![PathBuf::from("src/shared.rs")];
    let accepted_audit = injected_auditor_report(&execution, &accepted_report);
    accepted_report.audit_reports.push(accepted_audit);
    let binding = CandidateValidationBinding {
        version: 1,
        agent_id: execution.id.clone(),
        primary_head: Some("1111111111111111111111111111111111111111".to_string()),
        agent_head: Some("2222222222222222222222222222222222222222".to_string()),
        merge_base: Some("1111111111111111111111111111111111111111".to_string()),
        diff_oid: "3333333333333333333333333333333333333333".to_string(),
    };
    let metadata = SupervisorPlanMetadata {
        bounded_code_change: None,
        operator_pricing: None,
        objective_profile: None,
        resolved_objective_profile: None,
        execution_target: None,
        spec_fragment_ids: vec!["SPEC-execution".to_string()],
        spec_fragment_ids_by_assignment: BTreeMap::from([(
            execution.id.clone(),
            vec!["SPEC-execution".to_string()],
        )]),
        applied_depth_decision: None,
        applied_fanout_decision: None,
        assignment_schedule: schedule,
        coverage_gaps: Vec::new(),
        run_budget: SupervisorBudgetConfig::default(),
        run_budget_max_duration_seconds: None,
        admission: SupervisorAdmissionConfig::default(),
        evidence_only_reaudit: None,
        generated_follow_up: None,
        path_proposal: Default::default(),
        router: SupervisorRouterConfig::default(),
        task_routing_assessment: None,
        normal_intake_selection: None,
        normal_intake_decision: None,
        resolved_routing_policy: None,
    };
    let inspections = BTreeMap::from([(
        execution.id.clone(),
        SupervisorCandidateInspection {
            binding: binding.clone(),
            changed_paths: vec![PathBuf::from("src/shared.rs")],
        },
    )]);
    let (traceability, gaps) =
        supervisor_assignment_traceability(&plan, &metadata, &[accepted_report], &inspections);
    assert!(gaps.iter().any(|gap| {
        gap.assignment_id.as_deref() == Some("planning-root")
            && gap.kind == CoverageGapKind::MissingAssignmentReport
    }));
    let execution_trace = traceability
        .iter()
        .find(|entry| entry.assignment_id == execution.id)
        .expect("execution traceability entry");
    assert_eq!(
        execution_trace.parent_assignment_id.as_deref(),
        Some("planning-root")
    );
    assert_eq!(execution_trace.produced_diff_binding, Some(binding));
    assert_eq!(execution_trace.report_status, Some(ReviewStatus::Succeeded));
}

#[test]
fn role_selection_produces_distinct_launched_role_argv() {
    let _capability =
        install_named_test_models(&["planner-model", "worker-model", "auditor-model"]);
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.role_models = BTreeMap::from([
        (
            AgentRole::ChildOrchestrator,
            RoleModelSelection {
                model: Some("planner-model".to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        ),
        (
            AgentRole::Worker,
            RoleModelSelection {
                model: Some("worker-model".to_string()),
                reasoning_effort: Some("low".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        ),
        (
            AgentRole::Auditor,
            RoleModelSelection {
                model: Some("auditor-model".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        ),
    ]);
    let base_command = || {
        ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/run/prompt.md",
            "/run/events.jsonl",
            "/run/report.json",
            Duration::from_secs(1),
        )
    };
    let catalog =
        injected_codex_runtime_catalog(&["planner-model", "worker-model", "auditor-model"]);
    let child = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        &catalog,
    )
    .expect("runtime catalog contains the configured child selection");
    let auditor = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::Auditor,
        SupervisorRuntime::Codex,
        &catalog,
    )
    .expect("runtime catalog contains the configured auditor selection");
    let child_argv = crate::external_agent::command_argv(&child)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let auditor_argv = crate::external_agent::command_argv(&auditor)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();

    assert!(child_argv
        .windows(2)
        .any(|arguments| arguments == ["-m", "planner-model"]));
    assert!(child_argv
        .windows(2)
        .any(|arguments| { arguments == ["-c", "model_reasoning_effort=\"high\""] }));
    assert!(auditor_argv
        .windows(2)
        .any(|arguments| arguments == ["-m", "auditor-model"]));
    assert!(auditor_argv
        .windows(2)
        .any(|arguments| { arguments == ["-c", "model_reasoning_effort=\"xhigh\""] }));
    assert!(!child_argv
        .iter()
        .any(|argument| argument.contains("worker-model")));
    assert_ne!(child_argv, auditor_argv);
}

#[cfg(target_os = "linux")]
#[test]
fn verified_supervise_dispatch_consumes_and_persists_the_selector_triple() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    let verification_target = PathBuf::from("tests/selector_triple.rs");
    fs::create_dir(repo_path.join("tests")).expect("create injected tests directory");
    fs::write(
        repo_path.join(&verification_target),
        "#[test]\nfn selector_triple_fixture() {}\n",
    )
    .expect("write injected selector test target");
    commit_injected_repository(&repo_path, "selector test target");

    let mut assignment = injected_assignment(true);
    assignment.assigned_paths = vec![verification_target.clone()];
    assignment.worker_assignments[0].assigned_paths = vec![verification_target];
    let plan = injected_plan(assignment.clone(), 0);
    let mut options =
        injected_options(&repo_path, temp.path(), "verified-selector-triple-dispatch");
    options.development_codex_network = true;
    let run_id = options.run_id.clone();
    let (_selector_fixture, catalog) = bind_test_selector_triple_catalog()
        .expect("construct selector-backed Codex catalog with a deterministic runner-up");
    #[cfg(target_os = "linux")]
    let _cam = crate::supervise::scheduler::install_positive_injected_cam_fixture(&temp, &catalog)
        .expect("hold isolated injected CAM observation with the same selector fixture");
    let mut child_commands = Vec::new();
    let mut observed_turns = Vec::new();
    let mut child_report = injected_child_report(&assignment);
    let mut worker_report = child_report
        .worker_reports
        .first()
        .expect("authored worker report")
        .clone();
    let mut runner = |command: &ExternalAgentCommand| {
        use crate::messaging::transport::{ENV_MESSAGE_ENDPOINT, ENV_MESSAGE_TOKEN};
        use std::collections::BTreeMap;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        assert!(command.development_codex_network_enabled());
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .expect("UTF-8 output name");
        let role = command
            .agent_lifecycle
            .as_ref()
            .map(|identity| identity.role.as_str());
        if name.contains("review-auditor") {
            observed_turns.push("review-auditor");
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child_report),
            );
            write_injected_usage(command, 8, 3);
            return injected_verified_run(command);
        }
        if command.codex_managed_worker_requests_enabled() {
            observed_turns.push("initial-parent");
            assert_eq!(role, Some("child_orchestrator"));
            assert_eq!(
                command.workspace_access,
                crate::process_runner::WorkspaceAccess::ReadOnly
            );
            assert!(command.codex_native_delegation_is_disabled());
            assert!(!command.codex_managed_readonly_continuation_enabled());
            let launch = command
                .assignment_messaging_launch()
                .expect("managed parent inbox launch");
            let env: BTreeMap<_, _> = launch
                .environment_for(run_id.as_str(), assignment.id.as_str())
                .expect("sealed parent launch environment")
                .into_iter()
                .collect();
            let mut stream = TcpStream::connect(&env[ENV_MESSAGE_ENDPOINT])
                .expect("connect managed parent inbox");
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .expect("bound worker-request write");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("bound worker-request read");
            writeln!(
                stream,
                "{}",
                json!({"bearer": env[ENV_MESSAGE_TOKEN], "request": {
                    "operation": "submit_worker_request",
                    "request_id": "r1",
                    "worker_id": worker_report.id.clone()
                }})
            )
            .expect("submit authored worker request");
            stream.flush().expect("flush authored worker request");
            let mut response = String::new();
            BufReader::new(stream)
                .read_line(&mut response)
                .expect("read worker-request admission");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&response).expect("decode admission")
                    ["ok"],
                true
            );
            let yield_turn = json!({
                "version": 1,
                "outcome": "yield_workers",
                "run_id": run_id.as_str(),
                "parent_id": assignment.id,
                "parent_attempt": 1,
                "requests": [{
                    "request_id": "r1",
                    "worker_id": worker_report.id.clone()
                }]
            });
            write_injected_json(&command.output_last_message, &yield_turn);
            write_injected_usage(command, 8, 3);
            let mut run = injected_verified_run(command);
            run.stdout.target_launch_attempted = true;
            run.output_last_message =
                Some(serde_json::to_vec(&yield_turn).expect("encode parent yield"));
            child_commands.push(command.clone());
            return run;
        }
        if role == Some("worker") {
            observed_turns.push("worker");
            assert_eq!(
                command.workspace_access,
                crate::process_runner::WorkspaceAccess::ReadWrite
            );
            assert_eq!(worker_report.id, "worker-a");
            let active_claims = SyncStore::open(&repo_path)
                .expect("open active selector claims")
                .snapshot()
                .expect("snapshot active selector claims");
            assert_eq!(active_claims.len(), 1);
            assert_eq!(active_claims[0].agent_id, assignment.id);
            assert_eq!(active_claims[0].paths, assignment.assigned_paths);
            let claim_token = active_claims[0].token.get();
            worker_report.claim_token = Some(claim_token);
            worker_report.semantic_intent_token = None;
            child_report.claim_token = Some(claim_token);
            child_report.semantic_intent_token = None;
            child_report.worker_reports = vec![worker_report.clone()];
            write_injected_json(&command.output_last_message, &worker_report);
            write_injected_usage(command, 8, 3);
            let mut run = injected_verified_run(command);
            run.stdout.target_launch_attempted = true;
            return run;
        }
        observed_turns.push("final-parent");
        assert_eq!(role, Some("child_orchestrator"));
        assert_eq!(
            command.workspace_access,
            crate::process_runner::WorkspaceAccess::ReadOnly
        );
        assert!(command.codex_native_delegation_is_disabled());
        assert!(command.codex_managed_readonly_continuation_enabled());
        assert!(!command.codex_managed_worker_requests_enabled());
        assert!(command.assignment_messaging_launch().is_none());
        let final_turn = json!({
            "version": 2,
            "run_id": run_id.as_str(),
            "parent_id": assignment.id,
            "source_parent_attempt": 1,
            "parent_attempt": 2,
            "completed_worker_ids": [worker_report.id.clone()],
            "turn": assignment_execution::parent_continuation_response::final_turn_for_test(command, &child_report)
        });
        write_injected_json(&command.output_last_message, &final_turn);
        write_injected_usage(command, 8, 3);
        let mut run = injected_verified_run(command);
        run.stdout.target_launch_attempted = true;
        run.output_last_message =
            Some(serde_json::to_vec(&final_turn).expect("encode final parent"));
        run
    };

    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::Verified,
        Ok(catalog),
        &mut runner,
    )
    .expect("run verified selector-backed supervise dispatch");

    assert!(report.success, "unexpected failed report: {report:#?}");
    assert_eq!(
        observed_turns,
        ["initial-parent", "worker", "final-parent", "review-auditor"]
    );
    assert_eq!(child_commands.len(), 1);
    let economics = report
        .role_economics_profile
        .as_ref()
        .expect("selector role economics evidence");
    let resolved_profile = economics
        .resolved_objective_profile
        .as_ref()
        .expect("omitted profile resolves to a frozen built-in default");
    assert_eq!(
        resolved_profile.source,
        crate::objective_profile::ObjectiveProfileSource::BuiltIn
    );
    assert_eq!(
        resolved_profile.profile.id,
        crate::objective_profile::DEFAULT_OBJECTIVE_PROFILE_ID
    );
    resolved_profile
        .profile
        .validate()
        .expect("built-in objective profile hash binding");
    let execution = economics
        .execution
        .as_ref()
        .expect("selector execution evidence");
    let decision = execution
        .selection_decisions
        .iter()
        .find(|decision| decision.role == AgentRole::ChildOrchestrator)
        .expect("ChildOrchestrator selector decision");
    let choice = decision
        .provenance
        .choice
        .as_ref()
        .expect("selected ChildOrchestrator choice");
    assert_eq!(
        decision.primary_cause,
        SupervisorSelectionEventCause::Initial
    );
    assert_eq!(
        decision.provenance.resolved_objective_profile,
        *resolved_profile
    );
    assert_eq!(
        decision
            .provenance
            .input_digests
            .resolved_objective_profile
            .algorithm,
        "sha256"
    );
    assert_eq!(
        decision
            .provenance
            .input_digests
            .resolved_objective_profile
            .value,
        crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(resolved_profile).expect("serialize frozen objective profile")
        )
    );
    let selected_score = decision
        .provenance
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == choice.candidate)
        .and_then(|evaluation| evaluation.score.as_ref())
        .expect("selected score evidence");
    assert_eq!(
        selected_score.total_score_microunits,
        choice.total_score_microunits
    );
    let runner_up = decision
        .provenance
        .runner_up_scores
        .first()
        .expect("runner-up decision evidence");
    assert_eq!(runner_up.rank, 2);
    assert_ne!(runner_up.candidate, choice.candidate);
    assert!(runner_up.total_score_microunits >= choice.total_score_microunits);
    let runner_up_evaluation = decision
        .provenance
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == runner_up.candidate)
        .expect("runner-up candidate evaluation");
    assert!(runner_up_evaluation.eligible);
    assert_eq!(
        runner_up_evaluation
            .score
            .as_ref()
            .expect("eligible runner-up score")
            .total_score_microunits,
        runner_up.total_score_microunits
    );
    let command = &child_commands[0];
    assert_eq!(choice.candidate.runtime, "codex");
    assert!(command.runtime_adapter.is_none());
    assert_eq!(
        command.model.as_deref(),
        Some(choice.candidate.model.as_str())
    );
    assert_eq!(
        command.reasoning_effort.as_deref(),
        Some(selector_effort_as_str(choice.candidate.effort))
    );

    assert_eq!(execution.selection_decisions.len(), 6);
    let ledger = execution
        .assignment_selection_ledger
        .iter()
        .find(|entry| {
            entry.assignment_id == assignment.id && entry.role == AgentRole::ChildOrchestrator
        })
        .expect("ChildOrchestrator selection ledger entry");
    assert_eq!(
        ledger.selection_source,
        AssignmentSelectionSource::Automatic
    );
    assert_eq!(ledger.selected_runtime.as_deref(), Some("codex"));
    assert_eq!(
        ledger.selected_model.as_deref(),
        Some(choice.candidate.model.as_str())
    );
    assert_eq!(
        ledger.selected_reasoning_effort.as_deref(),
        Some(selector_effort_as_str(choice.candidate.effort))
    );
    assert!(ledger.catalog_snapshot_digest.is_some());
    assert!(!ledger.catalog_revisions.is_empty());
    assert!(!ledger.rejected_candidates.is_empty());

    let reader = ArtifactRunReader::open(&repo_path, RunArtifactFamily::Supervise, &run_id)
        .expect("open persisted selector-backed supervise artifacts");
    let persisted = read_supervisor_final_report(&reader)
        .expect("read persisted selector-backed supervisor report");
    let persisted_execution = persisted
        .role_economics_profile
        .as_ref()
        .and_then(|profile| profile.execution.as_ref())
        .expect("persisted selector execution evidence");
    assert_eq!(
        persisted_execution.selection_decisions,
        execution.selection_decisions
    );
    assert_eq!(
        persisted_execution.assignment_selection_ledger,
        execution.assignment_selection_ledger
    );
    let persisted_ledger: AssignmentSelectionLedger = serde_json::from_slice(
        &reader
            .read(Path::new(SELECTION_LEDGER_RELATIVE))
            .expect("read persisted assignment selection ledger"),
    )
    .expect("decode persisted assignment selection ledger");
    assert_eq!(
        persisted_ledger.schema_version,
        ASSIGNMENT_SELECTION_LEDGER_SCHEMA_VERSION
    );
    assert_eq!(
        persisted_ledger.entries,
        execution.assignment_selection_ledger
    );
}

#[test]
fn no_override_selects_single_slug_effort_profile_for_every_role() {
    let plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    let profile = plan.effective_role_economics_profile();
    assert_eq!(profile.name, PROVISIONAL_DEFAULT_HYBRID_PROFILE_NAME);
    assert_eq!(
        profile.evidence,
        PROVISIONAL_DEFAULT_HYBRID_PROFILE_EVIDENCE
    );
    assert!(profile.evidence_notice.contains("production-ineligible"));
    assert!(!profile.production_eligible);
    assert_eq!(profile.model_availability, RoleModelAvailability::Unknown);
    assert!(profile.overridden_roles.is_empty());
    assert_eq!(profile.role_models.len(), 5);
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);
    for role in [
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Worker,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ] {
        assert!(
            profile.role_models[&role].model.is_none(),
            "omitted {role:?} model must remain selector input"
        );
        assert!(profile.role_models[&role].reasoning_effort.is_none());
        assert!(matches!(
            &profile.role_models[&role].unavailable_model_fallback,
            UnavailableModelFallback::FailClosed
        ));
        let resolved = catalog
            .resolve_role_model_selection(&profile.role_models[&role], SupervisorRuntime::Codex)
            .unwrap_or_else(|error| panic!("default {role:?} binding did not resolve: {error:#}"));
        assert_eq!(resolved.selection, profile.role_models[&role]);
        assert!(resolved.configured_model_chain.is_empty());
        assert_eq!(resolved.resolved_candidate_index, None);
    }

    let base_command = || {
        ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/run/prompt.md",
            "/run/events.jsonl",
            "/run/report.json",
            Duration::from_secs(1),
        )
    };
    let catalog = injected_codex_runtime_catalog(&[
        FRONTIER_PROFILE_MODEL,
        BALANCED_PROFILE_MODEL,
        ECONOMY_PROFILE_MODEL,
    ]);
    let runtime_profile = plan.effective_role_economics_profile_for_runtime(&catalog);
    assert_eq!(
        runtime_profile.model_availability,
        RoleModelAvailability::Unavailable
    );
    for role in [AgentRole::ChildOrchestrator, AgentRole::Auditor] {
        let error = match apply_role_model_selection(
            base_command(),
            &plan,
            role,
            SupervisorRuntime::Codex,
            &catalog,
        ) {
            Err(error) => error,
            Ok(_) => panic!("an omitted {role:?} model must not authorize a real-runtime command"),
        };
        assert!(error
            .to_string()
            .contains("without an authoritative trusted model identity"));
    }

    // Explicit fixture bindings exercise argv projection without supplying routing defaults.
    let mut configured_plan = plan.clone();
    for role in [AgentRole::ChildOrchestrator, AgentRole::Auditor] {
        configured_plan.role_models.insert(
            role,
            RoleModelSelection {
                model: Some(FRONTIER_PROFILE_MODEL.to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
    }
    let child = apply_role_model_selection(
        base_command(),
        &configured_plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        &catalog,
    )
    .expect("apply explicit child fixture selection");
    let child_argv = crate::external_agent::app_server_command_argv(&child)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        child_argv
            .windows(2)
            .any(|arguments| arguments == ["-c", "model=\"gpt-6.1-sol\""]),
        "writable child app-server argv did not preserve the explicit fixture model: {child_argv:?}"
    );
    assert!(child_argv
        .windows(2)
        .any(|arguments| arguments == ["-c", "model_reasoning_effort=\"xhigh\""]));

    let auditor = apply_role_model_selection(
        base_command(),
        &configured_plan,
        AgentRole::Auditor,
        SupervisorRuntime::Codex,
        &catalog,
    )
    .expect("apply explicit auditor fixture selection");
    let auditor_argv = crate::external_agent::command_argv(&auditor)
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(auditor_argv
        .windows(2)
        .any(|arguments| arguments == ["-m", FRONTIER_PROFILE_MODEL]));
    assert!(auditor_argv
        .windows(2)
        .any(|arguments| arguments == ["-c", "model_reasoning_effort=\"xhigh\""]));
}

#[test]
fn single_slug_profile_with_budget_chains_round_trips_through_plan_json() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.role_models = provisional_default_role_models();
    // Defaults are deliberately unresolved. Author the chain this test round-trips.
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::OrderedCatalogChain(
                OrderedCatalogFallback {
                    models: Vec::new(),
                    budget_degrade_models: vec![ECONOMY_PROFILE_MODEL.to_string()],
                    on_exhausted: TerminalUnavailableModelFallback::RuntimeDefault,
                },
            ),
        },
    );
    let document = serde_json::to_string(&plan).expect("serialize tiered plan");
    assert!(document.contains("ordered_catalog_chain"));
    let loaded = parse_supervisor_plan_with_consultant(&document).expect("reload tiered plan");
    assert_eq!(loaded.plan.role_models, plan.role_models);

    plan.role_models = all_frontier_role_models();
    for selection in plan.role_models.values_mut() {
        selection.model = Some(FRONTIER_PROFILE_MODEL.to_string());
        selection.reasoning_effort = Some("xhigh".to_string());
        selection.unavailable_model_fallback =
            UnavailableModelFallback::OrderedCatalogChain(OrderedCatalogFallback {
                models: Vec::new(),
                budget_degrade_models: vec![ECONOMY_PROFILE_MODEL.to_string()],
                on_exhausted: TerminalUnavailableModelFallback::RuntimeDefault,
            });
    }
    let document = serde_json::to_string(&plan).expect("serialize all-frontier plan");
    let loaded =
        parse_supervisor_plan_with_consultant(&document).expect("reload all-frontier plan");
    assert_eq!(loaded.plan.role_models, plan.role_models);
    assert_eq!(
        loaded.plan.effective_role_economics_profile().name,
        PROVISIONAL_DEFAULT_HYBRID_PROFILE_NAME
    );
    assert!(loaded
        .plan
        .role_models
        .values()
        .all(|selection| selection.model.as_deref() == Some(FRONTIER_PROFILE_MODEL)));
    assert!(loaded.plan.role_models.values().all(|selection| matches!(
        &selection.unavailable_model_fallback,
        UnavailableModelFallback::OrderedCatalogChain(OrderedCatalogFallback {
            models,
            ..
        }) if models.is_empty()
    )));
    assert_eq!(
        loaded.plan.role_models[&AgentRole::ChildOrchestrator].unavailable_model_fallback,
        UnavailableModelFallback::OrderedCatalogChain(OrderedCatalogFallback {
            models: Vec::new(),
            // gpt-5.6-terra is recorded as ineligible in the shipped capability
            // policy, so this authored fixture ladder only names luna.
            budget_degrade_models: vec![ECONOMY_PROFILE_MODEL.to_string()],
            on_exhausted: TerminalUnavailableModelFallback::RuntimeDefault,
        })
    );

    // Unmodified all_frontier_role_models() is what selects ALL_FRONTIER_PROFILE_NAME.
    let mut frontier_plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    frontier_plan.role_models = all_frontier_role_models();
    let document = serde_json::to_string(&frontier_plan).expect("serialize frontier profile plan");
    let loaded =
        parse_supervisor_plan_with_consultant(&document).expect("reload frontier profile plan");
    assert_eq!(loaded.plan.role_models, frontier_plan.role_models);
    assert_eq!(
        loaded.plan.effective_role_economics_profile().name,
        ALL_FRONTIER_PROFILE_NAME
    );
}

#[test]
fn admission_policy_inputs_round_trip_through_plan_json_and_reject_zero() {
    let mut document =
        serde_json::from_slice::<Value>(&bounded_loader_plan_json()).expect("parse plan fixture");
    document.as_object_mut().expect("plan object").insert(
        "concurrency".to_string(),
        json!({
            "max_concurrent_children": 12,
            "provider_inflight_limit": 9,
            "host_memory_available_mib": 8192,
            "host_memory_per_child_mib": 1024,
            "host_fd_available": 640,
            "host_fds_per_child": 128,
            "host_disk_available_mib": 9000,
            "host_disk_per_child_mib": 1000,
            "host_fallback_children": 2
        }),
    );
    let loaded = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&document).expect("serialize configured plan"),
    )
    .expect("parse configured admission policy");
    let normalized = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
    .expect("normalize configured admission policy");
    assert_eq!(normalized["concurrency"], document["concurrency"]);
    let reparsed = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&normalized).expect("serialize normalized policy"),
    )
    .expect("reparse normalized policy");
    assert_eq!(
        reparsed.plan_metadata.admission,
        loaded.plan_metadata.admission
    );

    document["concurrency"]["provider_inflight_limit"] = json!(0);
    assert!(parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&document).expect("serialize invalid policy")
    )
    .expect_err("zero provider quota must fail")
    .to_string()
    .contains("concurrency.provider_inflight_limit must be greater than zero"));
}

#[test]
fn ordered_catalog_chain_selects_first_available_model_with_typed_observation() {
    let configured = RoleModelSelection {
        model: Some(BALANCED_PROFILE_MODEL.to_string()),
        reasoning_effort: Some("xhigh".to_string()),
        unavailable_model_fallback: UnavailableModelFallback::OrderedCatalogChain(
            OrderedCatalogFallback {
                models: vec![
                    FRONTIER_PROFILE_MODEL.to_string(),
                    ECONOMY_PROFILE_MODEL.to_string(),
                ],
                budget_degrade_models: vec![ECONOMY_PROFILE_MODEL.to_string()],
                on_exhausted: TerminalUnavailableModelFallback::RuntimeDefault,
            },
        ),
    };
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);
    let resolved = catalog
        .resolve_role_model_selection(&configured, SupervisorRuntime::Codex)
        .expect("resolve fallback chain");
    assert_eq!(
        resolved.selection.model.as_deref(),
        Some(FRONTIER_PROFILE_MODEL)
    );
    assert_eq!(
        resolved.observation,
        ModelResolutionObservation::CatalogFallback
    );
    assert_eq!(resolved.resolved_candidate_index, Some(1));
    assert_eq!(
        resolved.configured_model_chain,
        vec![
            BALANCED_PROFILE_MODEL.to_string(),
            FRONTIER_PROFILE_MODEL.to_string(),
            ECONOMY_PROFILE_MODEL.to_string()
        ]
    );
}

#[test]
fn assignment_scoped_prompt_resolution_skips_irrelevant_cross_runtime_worker() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.assignments[0].phase = AssignmentPhase::Planning;
    plan.role_models.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some("grok-4.6".to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        },
    );
    let mut child_selection = configured_role_model_selection(&plan, AgentRole::ChildOrchestrator);
    child_selection.model = Some(FRONTIER_PROFILE_MODEL.to_string());
    plan.role_models
        .insert(AgentRole::ChildOrchestrator, child_selection);
    let assignment = plan.assignments[0].clone();
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);

    let resolved_prompt_plan = runtime_resolved_prompt_plan(
        &plan,
        &assignment,
        SupervisorRuntime::Codex,
        SupervisorRuntime::Grok,
        &catalog,
    )
    .expect("resolve only the directly launched planning role");
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::ChildOrchestrator)
            .model
            .as_deref(),
        Some(FRONTIER_PROFILE_MODEL)
    );
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::Worker)
            .model
            .as_deref(),
        Some("grok-4.6")
    );
}

#[test]
fn assignment_scoped_prompt_resolution_uses_direct_grok_worker_catalog() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    let mut child_selection = configured_role_model_selection(&plan, AgentRole::ChildOrchestrator);
    child_selection.unavailable_model_fallback = UnavailableModelFallback::RuntimeDefault;
    plan.role_models
        .insert(AgentRole::ChildOrchestrator, child_selection);
    plan.role_models.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some("grok-4.6".to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let mut assignment = plan.assignments[0].clone();
    assignment.runtime = Some(SupervisorRuntime::Grok);
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);

    let resolved_prompt_plan = runtime_resolved_prompt_plan(
        &plan,
        &assignment,
        SupervisorRuntime::Grok,
        SupervisorRuntime::Grok,
        &RuntimeModelCatalog::OperatorDeclared,
    )
    .expect("resolve the directly launched Grok Worker");

    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::Worker)
            .model
            .as_deref(),
        Some("grok-4.6")
    );
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::Worker)
            .unavailable_model_fallback,
        UnavailableModelFallback::FailClosed
    );
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::ChildOrchestrator)
            .unavailable_model_fallback,
        UnavailableModelFallback::RuntimeDefault
    );
}

#[test]
fn assignment_scoped_prompt_resolution_resolves_same_runtime_nested_worker() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.role_models.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some(ECONOMY_PROFILE_MODEL.to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let mut child_selection = configured_role_model_selection(&plan, AgentRole::ChildOrchestrator);
    child_selection.model = Some(FRONTIER_PROFILE_MODEL.to_string());
    plan.role_models
        .insert(AgentRole::ChildOrchestrator, child_selection);
    let mut assignment = plan.assignments[0].clone();
    assignment.worker_assignments.push(WorkerAssignment {
        id: "nested-worker".to_string(),
        role: AgentRole::Worker,
        role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
        selection_source: Some(AssignmentSelectionSource::Automatic),
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        task: Some("complete the nested worker task".to_string()),
        environment_requirements: Vec::new(),
        report_path: None,
    });
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL, ECONOMY_PROFILE_MODEL]);

    let resolved_prompt_plan = runtime_resolved_prompt_plan(
        &plan,
        &assignment,
        SupervisorRuntime::Codex,
        SupervisorRuntime::Codex,
        &catalog,
    )
    .expect("resolve the child and its same-runtime nested Worker");

    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::ChildOrchestrator)
            .model
            .as_deref(),
        Some(FRONTIER_PROFILE_MODEL)
    );
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::Worker)
            .model
            .as_deref(),
        Some(ECONOMY_PROFILE_MODEL)
    );
    assert_eq!(
        effective_role_model_selection(&resolved_prompt_plan, AgentRole::Worker)
            .unavailable_model_fallback,
        UnavailableModelFallback::FailClosed
    );
}

#[test]
fn ordered_catalog_chain_rejects_invalid_profile_data_during_plan_load() {
    for (label, chain, expected) in [
        (
            "whitespace",
            json!({"models": [" gpt-6.1-sol"], "on_exhausted": "runtime_default"}),
            "must be non-empty and trimmed",
        ),
        (
            "duplicate fallback",
            json!({"models": ["gpt-5.6-terra", "gpt-5.6-terra"], "on_exhausted": "runtime_default"}),
            "contains duplicate model",
        ),
        (
            "repeated primary",
            json!({"models": ["gpt-5.6-luna"], "on_exhausted": "runtime_default"}),
            "repeats configured model",
        ),
    ] {
        let mut document: serde_json::Value =
            serde_json::from_slice(&bounded_loader_plan_json()).expect("base plan JSON");
        document["role_models"] = json!({
            "worker": {
                "model": "gpt-5.6-luna",
                "unavailable_model_fallback": {"ordered_catalog_chain": chain}
            }
        });
        let error = format!(
            "{:#}",
            parse_supervisor_plan_with_consultant(&document.to_string()).expect_err(label)
        );
        assert!(error.contains(expected), "{label}: {error}");
    }
}

#[test]
fn gate_classifier_override_and_unavailable_fallback_are_independent() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.role_models.insert(
        AgentRole::GateClassifier,
        RoleModelSelection {
            model: Some("classifier-model".to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let profile = plan.effective_role_economics_profile();
    assert_eq!(
        profile.role_models[&AgentRole::GateClassifier]
            .model
            .as_deref(),
        Some("classifier-model")
    );
    assert_eq!(
        profile.role_models[&AgentRole::Auditor].model.as_deref(),
        None
    );
    assert_eq!(profile.overridden_roles, vec![AgentRole::GateClassifier]);

    let fallback = profile.role_models[&AgentRole::GateClassifier]
        .resolve_for_availability(RoleModelAvailability::Unavailable, SupervisorRuntime::Codex)
        .expect("runtime-default fallback");
    assert!(fallback.model.is_none());
    assert_eq!(fallback.reasoning_effort.as_deref(), Some("high"));
    let mut fake_only = provisional_default_role_model_selection(AgentRole::GateClassifier);
    fake_only.model = Some("classifier-model".to_string());
    fake_only.unavailable_model_fallback = UnavailableModelFallback::LocalDeterministicFake;
    let local_fake = RuntimeModelCatalog::LocalDeterministicFake
        .resolve_role_model_selection(&fake_only, SupervisorRuntime::Fake)
        .expect("local fake fallback");
    assert_eq!(local_fake.selection, RoleModelSelection::default());
    assert_eq!(
        local_fake.observation,
        ModelResolutionObservation::LocalDeterministicFake
    );
    assert!(injected_codex_runtime_catalog(&["unrelated-model"])
        .resolve_role_model_selection(&fake_only, SupervisorRuntime::Codex,)
        .expect_err("local fake cannot replace a Codex model")
        .to_string()
        .contains("valid only for the fake runtime"));
}

#[test]
fn unavailable_model_fallback_is_a_runtime_aware_command_contract() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some("preferred-model".to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let base_command = || {
        ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/run/prompt.md",
            "/run/events.jsonl",
            "/run/report.json",
            Duration::from_secs(1),
        )
    };
    let missing_catalog = injected_codex_runtime_catalog(&["different-model"]);
    let _capability = install_named_test_models(&["preferred-model"]);

    let runtime_default = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        &missing_catalog,
    )
    .expect_err("runtime-default selection is not capability evidence");
    assert!(
        format!("{runtime_default:#}")
            .contains("runtime-default model selection is not capability evidence"),
        "{runtime_default:#}"
    );

    plan.role_models
        .get_mut(&AgentRole::ChildOrchestrator)
        .expect("child selection")
        .unavailable_model_fallback = UnavailableModelFallback::FailClosed;
    let fail_closed_error = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        &missing_catalog,
    )
    .expect_err("fail_closed rejects runtime-advertised unavailability");
    assert!(format!("{fail_closed_error:#}").contains("fallback is fail_closed"));

    plan.role_models
        .get_mut(&AgentRole::ChildOrchestrator)
        .expect("child selection")
        .unavailable_model_fallback = UnavailableModelFallback::LocalDeterministicFake;
    let local_fake = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Fake,
        &RuntimeModelCatalog::LocalDeterministicFake,
    )
    .expect("the fake runtime may use its deterministic local fallback");
    assert_eq!(local_fake.model, None);
    let invalid_runtime_error = apply_role_model_selection(
        base_command(),
        &plan,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        &missing_catalog,
    )
    .expect_err("known-unavailable Codex cannot use the deterministic local fallback");
    assert!(format!("{invalid_runtime_error:#}").contains("valid only for the fake runtime"));
}

#[cfg(unix)]
#[test]
fn known_unavailable_child_runtime_default_is_refused_as_capability_evidence() {
    let _capability =
        install_named_test_models(&["unavailable-child-model", "available-auditor-model"]);
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment.clone(), 0);
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some("unavailable-child-model".to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    plan.role_models.insert(
        AgentRole::Auditor,
        RoleModelSelection {
            model: Some("available-auditor-model".to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let ReviewLensBackendConfig::Model {
        model,
        reasoning_effort,
        ..
    } = &mut plan.review_lenses[0].backend
    else {
        panic!("default supervisor lens must be model-backed");
    };
    *model = "available-auditor-model".to_string();
    *reasoning_effort = Some("xhigh".to_string());
    let options = injected_options(
        &repo_path,
        temp.path(),
        "known-unavailable-child-runtime-default",
    );
    let catalog = injected_codex_runtime_catalog(&["available-auditor-model"]);
    let mut invocations = 0usize;
    let mut runner = |_command: &ExternalAgentCommand| {
        invocations = invocations.saturating_add(1);
        panic!("runtime-default model selection must not reach dispatch")
    };

    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Ok(catalog),
        &mut runner,
    )
    .expect("runtime-default capability refusal should produce a finalized report");

    assert_eq!(invocations, 0);
    assert!(!report.success);
    assert!(
        report.findings.iter().any(|finding| {
            finding
                .message
                .contains("runtime-default model selection is not capability evidence")
        }),
        "expected capability refusal, got {report:#?}"
    );
    let resolved = report
        .role_economics_profile
        .as_ref()
        .and_then(|profile| profile.resolved_objective_profile.as_ref())
        .expect("new final report freezes the effective objective profile");
    assert_eq!(
        resolved.source,
        crate::objective_profile::ObjectiveProfileSource::BuiltIn
    );
    assert_eq!(
        resolved.profile,
        crate::objective_profile::default_objective_profile()
            .binding()
            .expect("default objective binding")
    );
    assert_eq!(resolved.profile.quality.held_out_percent, 50);
    assert_eq!(resolved.profile.quality.breadth_percent, 25);
    assert_eq!(resolved.profile.quality.anti_shortcut_percent, 25);
    assert_eq!(resolved.profile.tradeoffs.monetary_cost_percent, 100);
    let round_trip: SupervisorFinalReport = serde_json::from_value(
        serde_json::to_value(&report).expect("serialize objective profile evidence"),
    )
    .expect("round-trip objective profile evidence");
    assert_eq!(
        round_trip
            .role_economics_profile
            .and_then(|profile| profile.resolved_objective_profile),
        Some(resolved.clone())
    );
}

#[cfg(unix)]
#[test]
fn invalid_objective_profile_file_fails_before_external_dispatch() {
    let (temp, repo_path) = injected_repository();
    fs::write(
        repo_path.join(crate::objective_profile::OBJECTIVE_PROFILE_OVERRIDE_FILE),
        br#"{
          "schema_version": 1,
          "profiles": [],
          "unexpected": true
        }"#,
    )
    .expect("write invalid objective profile override");
    let plan = injected_plan(injected_assignment(false), 0);
    let options = injected_options(&repo_path, temp.path(), "invalid-objective-profile-file");
    let catalog = injected_codex_runtime_catalog(&[DEFAULT_PROFILE_MODEL]);
    let mut invocations = 0usize;
    let mut runner = |_command: &ExternalAgentCommand| {
        invocations = invocations.saturating_add(1);
        panic!("invalid objective profile configuration must prevent dispatch")
    };

    let error = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Ok(catalog),
        &mut runner,
    )
    .expect_err("invalid objective profile file must fail closed");

    assert_eq!(invocations, 0);
    assert!(
        format!("{error:#}").contains("unknown field"),
        "unexpected objective-profile error: {error:#}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn configured_lens_selection_supersedes_role_effort_and_uses_exact_selector_authorized_lens_effort()
{
    skip_without_containment!();
    let _capability = install_named_test_models(&[FRONTIER_PROFILE_MODEL]);
    let (temp, repo_path) = injected_repository();
    let mut policy = crate::selection::routing_policy::load_routing_policy(&repo_path)
        .expect("load fixture routing policy")
        .policy;
    let mut auditor_policy = policy.role(AgentRole::Auditor.as_str()).clone();
    auditor_policy.minimum_effort = Some(crate::selection::ReasoningEffort::Low);
    policy
        .role_preferences
        .insert(AgentRole::Auditor.as_str().to_string(), auditor_policy);
    fs::write(
        repo_path.join(crate::selection::routing_policy::ROUTING_POLICY_FILE),
        serde_json::to_vec(&policy).expect("serialize fixture routing policy"),
    )
    .expect("write fixture Auditor effort minimum");
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment.clone(), 0);
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    plan.role_models.insert(
        AgentRole::Auditor,
        RoleModelSelection {
            model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            reasoning_effort: Some("xhigh".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::RuntimeDefault,
        },
    );
    let ReviewLensBackendConfig::Model {
        model,
        reasoning_effort,
        ..
    } = &mut plan.review_lenses[0].backend
    else {
        panic!("default supervisor lens must be model-backed");
    };
    *model = FRONTIER_PROFILE_MODEL.to_string();
    // The selected fixture supplies evidence for this exact lens profile.
    // This low-effort lens meets the fixture's explicit Auditor minimum.
    // Below-minimum refusal is covered by selection_bridge::tests::
    // authored_review_lens_refusals_and_scope_exit_preserve_outer_authority.
    *reasoning_effort = Some("low".to_string());
    let options = injected_options(&repo_path, temp.path(), "independent-auditor-preference");
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);
    let mut child_seen = false;
    let mut auditor_seen = false;
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        if name.contains("review-auditor") {
            auditor_seen = true;
            assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
            assert_eq!(command.model.as_deref(), Some(FRONTIER_PROFILE_MODEL));
            assert_eq!(command.model_provider.as_deref(), None);
            assert_eq!(
                AgentRole::Auditor.reasoning_effort_floor(),
                Some(ReasoningEffort::Low)
            );
            crate::selection::routing_policy::validate_selected_launch(
                AgentRole::Auditor.as_str(),
                SupervisorRuntime::Codex.as_str(),
                FRONTIER_PROFILE_MODEL,
                "low",
            )
            .expect("lens launch must match its exact selector authorization");
            assert!(
                crate::selection::routing_policy::validate_selected_launch(
                    AgentRole::Auditor.as_str(),
                    SupervisorRuntime::Codex.as_str(),
                    FRONTIER_PROFILE_MODEL,
                    "xhigh",
                )
                .is_err(),
                "the role's prior effort must not retain lens launch authority"
            );
            assert!(fs::read_to_string(&command.prompt)
                .expect("read resolved auditor prompt")
                .contains("Reasoning effort: low"));
            let argv = crate::external_agent::command_argv(command)
                .into_iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert!(argv
                .windows(2)
                .any(|arguments| arguments == ["-m", FRONTIER_PROFILE_MODEL]));
            assert!(argv
                .windows(2)
                .any(|arguments| { arguments == ["-c", "model_reasoning_effort=\"low\""] }));
            assert!(
                argv.iter()
                    .all(|argument| !argument.contains("model_provider")),
                "lens backend id must not be copied into model_provider argv"
            );
            let child = injected_child_report(&assignment);
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
        } else {
            child_seen = true;
            assert_eq!(command.workspace_access, WorkspaceAccess::ReadWrite);
            let argv = crate::external_agent::app_server_command_argv(command)
                .into_iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            assert!(argv.windows(2).any(|arguments| {
                arguments[0] == "-c"
                    && arguments[1] == format!("model=\"{FRONTIER_PROFILE_MODEL}\"")
            }));
            write_injected_assignment_report(command, &assignment);
        }
        injected_verified_run(command)
    };

    let report = run_supervisor_plan_with_selected_nested_review_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        SupervisorBudgetConfig::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Some(catalog),
        &temp,
        &mut runner,
    )
    .expect("run selected child and independent configured lens");

    assert!(report.success, "unexpected failed report: {report:#?}");
    assert!(child_seen);
    assert!(auditor_seen);
    assert_eq!(
        report
            .role_economics_profile
            .as_ref()
            .map(|profile| profile.model_availability),
        Some(RoleModelAvailability::Available)
    );
}

#[cfg(unix)]
#[test]
fn known_unavailable_child_fail_closed_reaches_production_core_without_dispatch_or_scratch() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment, 0);
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some("unavailable-child-model".to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        },
    );
    let run_id = "known-unavailable-child-fail-closed";
    let options = injected_options(&repo_path, temp.path(), run_id);
    let catalog = injected_codex_runtime_catalog(&["different-model"]);
    let mut invocations = 0usize;
    let mut runner = |_command: &ExternalAgentCommand| {
        invocations = invocations.saturating_add(1);
        panic!("known-unavailable fail_closed selection must prevent dispatch")
    };

    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Ok(catalog),
        &mut runner,
    )
    .expect("fail_closed selection should produce a finalized rejection report");

    assert_eq!(invocations, 0);
    assert!(!report.success);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message.contains("fallback is fail_closed")));
    let run_root = repo_path
        .join(RunArtifactFamily::Supervise.run_root())
        .join(run_id);
    let scratch_entries = fs::read_dir(&run_root)
        .expect("read finalized fail_closed artifact root")
        .map(|entry| {
            entry
                .expect("read fail_closed artifact entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("incoming") || name.starts_with("capture"))
        .collect::<Vec<_>>();
    assert!(
        scratch_entries.is_empty(),
        "fail_closed command construction leaked invocation scratch: {scratch_entries:?}"
    );
    assert!(run_root.join(ARTIFACT_FINALIZATION_MARKER).exists());
}

#[cfg(unix)]
#[test]
fn local_deterministic_fake_fallback_reaches_shared_supervisor_core_without_external_dispatch() {
    skip_without_containment!();
    // Fake harness fallback is configured execution, not a provider-model claim.
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment, 0);
    for role in [AgentRole::ChildOrchestrator, AgentRole::Auditor] {
        plan.role_models.insert(
            role,
            RoleModelSelection {
                model: Some("codex-only-model".to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::LocalDeterministicFake,
            },
        );
    }
    let mut options = injected_options(&repo_path, temp.path(), "local-fake-fallback-shared-core");
    options.runtime = SupervisorRuntime::Fake;
    let mut invocations = 0usize;
    let mut runner = |_command: &ExternalAgentCommand| {
        invocations = invocations.saturating_add(1);
        panic!("deterministic fake fallback must not invoke the external runner")
    };

    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Ok(RuntimeModelCatalog::LocalDeterministicFake),
        &mut runner,
    )
    .expect("run deterministic fake fallback through the shared supervisor core");

    assert_eq!(invocations, 0);
    assert!(report.success, "unexpected fake-core failure: {report:#?}");
    assert!(!report.publishable);
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(
        report
            .role_economics_profile
            .as_ref()
            .map(|profile| profile.model_availability),
        Some(RoleModelAvailability::Unavailable)
    );
}

#[cfg(unix)]
#[test]
fn runtime_model_catalog_preflight_is_typed_persisted_and_short_circuits_assignment_preflight() {
    let (temp, repo_path) = injected_repository();
    let plan = injected_plan(injected_assignment(true), 0);
    let options = injected_options(
        &repo_path,
        temp.path(),
        "model-catalog-failure-before-dispatch",
    );
    let mut invocations = 0usize;
    let mut runner = |_command: &ExternalAgentCommand| {
        invocations = invocations.saturating_add(1);
        panic!("catalog preflight failure must prevent assignment environment preflight")
    };
    let run_id = options.run_id.clone();
    let secret = "CATALOG_SECRET_MARKER_83";
    let catalog_diagnostic = format!(
        "injected catalog acquisition failure\r\nAPI_TOKEN={secret}\n{}",
        "long diagnostic tail ".repeat(MAX_ENVIRONMENT_FAILURE_DIAGNOSTIC_CHARS)
    );

    let report = run_supervisor_plan_with_runtime_model_catalog_and_runner(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Err(Box::new(EnvironmentFailure::runtime_model_catalog(
            catalog_diagnostic,
        ))),
        &mut runner,
    )
    .expect("typed catalog failure must materialize as a terminal supervisor report");

    assert_eq!(invocations, 0);
    assert!(!report.success);
    assert!(!report.publishable);
    assert!(!report.accepted);
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(report.commands_run.is_empty());
    assert!(report.orchestrator_reports.is_empty());
    let profile = report
        .role_economics_profile
        .as_ref()
        .expect("catalog failure must still emit economics metadata");
    assert_eq!(
        profile.schema_version,
        SUPERVISOR_EXECUTION_TELEMETRY_SCHEMA_VERSION
    );
    assert_eq!(
        profile.model_catalog_observation,
        RuntimeModelCatalogObservation::ConsultationFailed
    );
    let execution = profile
        .execution
        .as_ref()
        .expect("catalog failure must still emit execution metadata");
    assert_eq!(execution.assignment_count, 1);
    assert_eq!(execution.started_assignment_count, 0);
    assert_eq!(execution.completed_assignment_count, 0);
    assert_eq!(execution.concurrency.achieved_max_concurrent_children, 0);
    assert!(execution.role_bindings.values().all(|binding| {
        binding.observation == RoleBindingObservation::CatalogUnavailable
            && binding.resolved_model.is_none()
            && binding.resolved_reasoning_effort.is_none()
    }));
    assert_eq!(
        execution.usage.observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert_eq!(report.role_usage.len(), 5);
    assert_eq!(report.environment_failures.len(), 1);
    assert_eq!(
        report.environment_failures[0].category,
        EnvironmentFailureCategory::RuntimeModelCatalogUnavailable
    );
    assert!(report.environment_failures[0].requirement.is_none());
    let canonical_prefix = "environment preflight reported runtime_model_catalog_unavailable";
    let summary = &report.environment_failures[0].summary;
    assert!(summary.starts_with(&format!(
        "{canonical_prefix}: injected catalog acquisition failure "
    )));
    assert!(summary.contains("API_TOKEN <redacted:secret>"));
    assert!(!summary.contains(secret));
    assert!(!summary
        .chars()
        .any(|character| matches!(character, '\r' | '\n')));
    let diagnostic = summary
        .strip_prefix(&format!("{canonical_prefix}: "))
        .expect("catalog failure summary retains a canonical bounded diagnostic");
    assert!(
        diagnostic.chars().count() <= MAX_ENVIRONMENT_FAILURE_DIAGNOSTIC_CHARS,
        "catalog diagnostic exceeded its Unicode-scalar limit"
    );
    assert!(diagnostic.ends_with(ENVIRONMENT_FAILURE_DIAGNOSTIC_TRUNCATION_MARKER));
    assert!(!report.environment_failures[0].remediation.is_empty());
    let operator_summary = render_supervisor_operator_summary(&report);
    assert!(operator_summary.contains(&format!("- environment: {summary}")));
    assert!(!operator_summary.contains(secret));

    let reader = ArtifactRunReader::open(&repo_path, RunArtifactFamily::Supervise, &run_id)
        .expect("typed catalog failure must finalize authenticated supervisor artifacts");
    let persisted_summary = String::from_utf8(
        reader
            .read(Path::new("SUMMARY.md"))
            .expect("read authenticated operator summary"),
    )
    .expect("authenticated operator summary is UTF-8");
    let persisted_environment_line = persisted_summary
        .lines()
        .find(|line| line.starts_with("- environment: "))
        .expect("operator summary contains the typed environment failure");
    assert_eq!(
        persisted_environment_line,
        format!("- environment: {summary}")
    );
    assert!(persisted_environment_line.contains("injected catalog acquisition failure"));
    assert!(persisted_environment_line.contains("API_TOKEN <redacted:secret>"));
    assert!(!persisted_summary.contains(secret));
    let persisted = read_supervisor_final_report(&reader)
        .expect("read persisted runtime catalog environment failure report");
    assert_eq!(persisted, report);
    assert_eq!(persisted.environment_failures[0].summary, *summary);
}

#[test]
fn runtime_model_catalog_empty_diagnostic_normalization_is_idempotent() {
    let run_id = RunId::new("model-catalog-empty-diagnostic").expect("valid run id");
    let mut report = artifact_test_final_report(&run_id);
    report.environment_failures = vec![EnvironmentFailure::runtime_model_catalog(
        "\r\n\t".to_string(),
    )];

    enforce_supervisor_final_environment_failure_outcome(&mut report);
    let normalized = report.environment_failures.clone();
    enforce_supervisor_final_environment_failure_outcome(&mut report);

    assert_eq!(report.environment_failures, normalized);
    assert_eq!(
        report.environment_failures[0].summary,
        "environment preflight reported runtime_model_catalog_unavailable"
    );
}

#[test]
fn process_role_usage_aggregation_prices_children_and_auditors() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.review_lenses = single_parent_acceptance_review_lenses();
    plan.model_pricing = BTreeMap::from([
        (
            "planner-model".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 2.0,
                output_usd_per_million_tokens: 8.0,
            },
        ),
        (
            "auditor-model".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 1.0,
                output_usd_per_million_tokens: 4.0,
            },
        ),
    ]);
    let ReviewLensBackendConfig::Model { model, .. } = &mut plan.review_lenses[0].backend else {
        panic!("default supervisor lens must be model-backed");
    };
    *model = "auditor-model".to_string();
    let samples = vec![
        RoleUsageSample {
            cost_usd: Some(0.0036),
            role: AgentRole::ChildOrchestrator,
            lens_id: None,
            model: Some("planner-model".to_string()),
            usage: Usage {
                input_tokens: 1_000,
                output_tokens: 200,
                total_tokens: 1_200,
            },
        },
        RoleUsageSample {
            cost_usd: Some(0.0018),
            role: AgentRole::ChildOrchestrator,
            lens_id: None,
            model: Some("planner-model".to_string()),
            usage: Usage {
                input_tokens: 500,
                output_tokens: 100,
                total_tokens: 600,
            },
        },
        RoleUsageSample {
            cost_usd: Some(0.0009),
            role: AgentRole::Auditor,
            lens_id: Some("parent-acceptance".to_string()),
            model: Some("auditor-model".to_string()),
            usage: Usage {
                input_tokens: 500,
                output_tokens: 100,
                total_tokens: 600,
            },
        },
        RoleUsageSample {
            cost_usd: Some(0.00045),
            role: AgentRole::Auditor,
            lens_id: Some("parent-acceptance".to_string()),
            model: Some("auditor-model".to_string()),
            usage: Usage {
                input_tokens: 250,
                output_tokens: 50,
                total_tokens: 300,
            },
        },
    ];
    let RoleUsageAggregation {
        reports: by_role,
        lens_reports,
        total_usage: total,
        total_cost_usd: cost,
        lens_total_usage,
        lens_total_cost_usd,
    } = role_usage_report(&plan, samples.clone()).expect("aggregate process usage");
    assert_eq!(
        by_role[&AgentRole::ChildOrchestrator].usage,
        Some(Usage {
            input_tokens: 1_500,
            output_tokens: 300,
            total_tokens: 1_800,
        })
    );
    assert_eq!(
        total,
        Some(Usage {
            input_tokens: 2_250,
            output_tokens: 450,
            total_tokens: 2_700,
        })
    );
    let expected_cost = 0.0054 + 0.00135;
    assert!((cost.expect("fully priced total") - expected_cost).abs() < 1e-12);
    assert_eq!(
        by_role[&AgentRole::Worker].observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert!(by_role[&AgentRole::Worker].usage.is_none());
    let worker_unavailable_reason = by_role[&AgentRole::Worker]
        .unavailable_reason
        .as_deref()
        .expect("worker usage unavailability reason");
    assert!(worker_unavailable_reason.contains("runtime-side role-tagged usage reporting"));
    assert!(worker_unavailable_reason.contains("separately observe a worker process"));
    assert!(worker_unavailable_reason.contains("runtime identity"));
    assert!(!worker_unavailable_reason.contains("child Codex sessions"));
    assert_eq!(
        by_role[&AgentRole::GateClassifier].observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert!(by_role[&AgentRole::GateClassifier].usage.is_none());
    assert!(by_role[&AgentRole::GateClassifier]
        .unavailable_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("deterministic local broker")));
    let serialized_worker =
        serde_json::to_value(&by_role[&AgentRole::Worker]).expect("serialize worker marker");
    assert_eq!(serialized_worker["observation"], "not_process_observable");
    assert!(serialized_worker.get("usage").is_none());
    assert!(serialized_worker["unavailable_reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("runtime-side role-tagged usage reporting")));
    assert_eq!(
        by_role[&AgentRole::Supervisor].observation,
        RoleUsageObservation::SupervisorAggregate
    );
    assert_eq!(by_role[&AgentRole::Supervisor].usage, total);
    assert_eq!(lens_reports.len(), 1);
    assert_eq!(lens_reports[0].lens_id, "parent-acceptance");
    assert_eq!(
        lens_reports[0].observation,
        RoleUsageObservation::ProcessObserved
    );
    assert_eq!(
        lens_reports[0].usage,
        Some(Usage {
            input_tokens: 750,
            output_tokens: 150,
            total_tokens: 900,
        })
    );
    assert_eq!(lens_total_usage, lens_reports[0].usage);
    assert_eq!(lens_total_cost_usd, lens_reports[0].cost_usd);

    plan.model_pricing.clear();
    let retained = role_usage_report(&plan, samples.clone())
        .expect("retain settled costs after plan pricing changes");
    assert_eq!(retained.total_cost_usd, cost);
    assert_eq!(retained.lens_total_cost_usd, lens_total_cost_usd);
    for (role, report) in &by_role {
        assert_eq!(retained.reports[role].cost_usd, report.cost_usd);
    }
    let unpriced_samples = samples
        .into_iter()
        .map(|mut sample| {
            sample.cost_usd = None;
            sample
        })
        .collect();
    let RoleUsageAggregation {
        reports: unpriced,
        lens_reports: unpriced_lenses,
        total_usage: unpriced_total,
        total_cost_usd: unpriced_cost,
        lens_total_usage: unpriced_lens_total,
        lens_total_cost_usd: unpriced_lens_cost,
    } = role_usage_report(&plan, unpriced_samples).expect("aggregate unpriced process usage");
    assert_eq!(unpriced_total, total);
    assert!(unpriced.values().all(|report| report.cost_usd.is_none()));
    assert!(unpriced_cost.is_none());
    assert_eq!(unpriced_lens_total, lens_total_usage);
    assert!(unpriced_lens_cost.is_none());
    assert!(unpriced_lenses
        .iter()
        .all(|report| report.cost_usd.is_none()));

    let mut incomplete = by_role;
    assert!(finalize_supervisor_cost(false, &mut incomplete, cost).is_none());
    assert!(incomplete[&AgentRole::Supervisor].cost_usd.is_none());
    assert!(incomplete[&AgentRole::Supervisor]
        .unavailable_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("at least one MARS-launched process")));
}

#[test]
fn process_role_usage_aggregation_prices_direct_workers() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.model_pricing = BTreeMap::from([
        (
            "worker-primary".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 2.0,
                output_usd_per_million_tokens: 8.0,
            },
        ),
        (
            "worker-fallback".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 1.0,
                output_usd_per_million_tokens: 4.0,
            },
        ),
    ]);
    let first_usage = Usage {
        input_tokens: 1_000,
        output_tokens: 200,
        total_tokens: 1_200,
    };
    let second_usage = Usage {
        input_tokens: 500,
        output_tokens: 100,
        total_tokens: 600,
    };

    let aggregation = role_usage_report(
        &plan,
        vec![
            RoleUsageSample {
                cost_usd: Some(plan.model_pricing["worker-primary"].cost_usd(first_usage)),
                role: AgentRole::Worker,
                lens_id: None,
                model: Some("worker-primary".to_string()),
                usage: first_usage,
            },
            RoleUsageSample {
                cost_usd: Some(plan.model_pricing["worker-fallback"].cost_usd(second_usage)),
                role: AgentRole::Worker,
                lens_id: None,
                model: Some("worker-fallback".to_string()),
                usage: second_usage,
            },
        ],
    )
    .expect("aggregate direct Worker process usage");

    let worker = &aggregation.reports[&AgentRole::Worker];
    let expected_usage = first_usage.saturating_add(second_usage);
    let expected_cost = 0.0036 + 0.0009;
    assert_eq!(
        worker.models,
        vec!["worker-fallback".to_string(), "worker-primary".to_string()]
    );
    assert_eq!(worker.usage, Some(expected_usage));
    assert!(worker
        .cost_usd
        .is_some_and(|cost| (cost - expected_cost).abs() < 1e-12));
    assert_eq!(worker.observation, RoleUsageObservation::ProcessObserved);
    assert!(worker.unavailable_reason.is_none());
    assert_eq!(aggregation.total_usage, Some(expected_usage));
    assert!(aggregation
        .total_cost_usd
        .is_some_and(|cost| (cost - expected_cost).abs() < 1e-12));
    assert_eq!(
        aggregation.reports[&AgentRole::Supervisor].usage,
        Some(expected_usage)
    );
}

#[test]
fn final_usage_evidence_preserves_rejected_and_active_auditor_models() {
    let assignment = injected_assignment(true);
    assert_eq!(assignment.role, AgentRole::ChildOrchestrator);
    assert_eq!(assignment.worker_assignments.len(), 1);
    assert_eq!(assignment.worker_assignments[0].role, AgentRole::Worker);
    let mut plan = injected_plan(assignment, 1);
    let lens_id = plan.review_lenses[0].id.clone();
    let backend_id = plan.review_lenses[0].backend.backend_id().to_string();
    let ReviewLensBackendConfig::Model { model, .. } = &mut plan.review_lenses[0].backend else {
        panic!("default supervisor lens must be model-backed");
    };
    *model = "auditor-initial".to_string();
    plan.model_pricing = BTreeMap::from([
        (
            "auditor-initial".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 1.0,
                output_usd_per_million_tokens: 2.0,
            },
        ),
        (
            "auditor-active".to_string(),
            ModelPricing {
                input_usd_per_million_tokens: 3.0,
                output_usd_per_million_tokens: 4.0,
            },
        ),
    ]);
    let rejected_usage = Usage {
        input_tokens: 100,
        output_tokens: 20,
        total_tokens: 120,
    };
    let accepted_usage = Usage {
        input_tokens: 200,
        output_tokens: 40,
        total_tokens: 240,
    };
    let aggregation = role_usage_report(
        &plan,
        vec![
            RoleUsageSample {
                cost_usd: Some(plan.model_pricing["auditor-initial"].cost_usd(rejected_usage)),
                role: AgentRole::Auditor,
                lens_id: Some(lens_id.clone()),
                model: Some("auditor-initial".to_string()),
                usage: rejected_usage,
            },
            RoleUsageSample {
                cost_usd: Some(plan.model_pricing["auditor-active"].cost_usd(accepted_usage)),
                role: AgentRole::Auditor,
                lens_id: Some(lens_id.clone()),
                model: Some("auditor-active".to_string()),
                usage: accepted_usage,
            },
        ],
    )
    .expect("aggregate final scheduler usage across an auditor retry switch");

    assert_eq!(aggregation.lens_reports.len(), 2);
    assert_eq!(aggregation.lens_reports[0].lens_id, lens_id);
    assert_eq!(aggregation.lens_reports[0].backend_id, backend_id);
    assert_eq!(aggregation.lens_reports[0].model, "auditor-active");
    assert_eq!(aggregation.lens_reports[0].usage, Some(accepted_usage));
    assert_eq!(aggregation.lens_reports[1].model, "auditor-initial");
    assert_eq!(aggregation.lens_reports[1].usage, Some(rejected_usage));
    let expected_total = rejected_usage.saturating_add(accepted_usage);
    assert_eq!(aggregation.lens_total_usage, Some(expected_total));
    assert_eq!(aggregation.total_usage, Some(expected_total));
    let rejected_cost = 0.00014;
    let accepted_cost = 0.00076;
    assert!(aggregation
        .lens_reports
        .iter()
        .find(|usage| usage.model == "auditor-initial")
        .and_then(|usage| usage.cost_usd)
        .is_some_and(|cost| (cost - rejected_cost).abs() < 1e-12));
    assert!(aggregation
        .lens_reports
        .iter()
        .find(|usage| usage.model == "auditor-active")
        .and_then(|usage| usage.cost_usd)
        .is_some_and(|cost| (cost - accepted_cost).abs() < 1e-12));
    assert!(aggregation.lens_total_cost_usd.is_some_and(|cost| (cost
        - rejected_cost
        - accepted_cost)
        .abs()
        < 1e-12));

    let run_id = RunId::new("active-auditor-final-usage").expect("valid run id");
    let mut final_report = artifact_test_final_report(&run_id);
    final_report.role_usage = aggregation.reports;
    final_report.review_lens_usage = aggregation.lens_reports;
    final_report.review_lens_total_usage = aggregation.lens_total_usage;
    final_report.review_lens_total_cost_usd = aggregation.lens_total_cost_usd;
    final_report.total_usage = aggregation.total_usage;
    final_report.total_cost_usd = aggregation.total_cost_usd;
    let persisted: SupervisorFinalReport = serde_json::from_value(
        serde_json::to_value(&final_report).expect("serialize active auditor final evidence"),
    )
    .expect("deserialize active auditor final evidence");
    assert_eq!(persisted.review_lens_usage[0].model, "auditor-active");
    assert_eq!(persisted.review_lens_usage[1].model, "auditor-initial");
    assert_eq!(persisted.review_lens_total_usage, Some(expected_total));

    let missing_model = role_usage_report(
        &plan,
        vec![RoleUsageSample {
            cost_usd: None,
            role: AgentRole::Auditor,
            lens_id: Some(plan.review_lenses[0].id.clone()),
            model: None,
            usage: Usage::default(),
        }],
    )
    .expect("unknown identity retains tokens without allocating cost");
    assert_eq!(missing_model.lens_reports[0].model, "unknown");
    assert_eq!(missing_model.lens_reports[0].usage, Some(Usage::default()));
    assert!(missing_model.lens_reports[0].cost_usd.is_none());
    assert!(missing_model.lens_reports[0].unavailable_reason.is_some());
    assert!(missing_model.total_cost_usd.is_none());
}

#[test]
fn empty_process_usage_has_no_synthetic_supervisor_or_worker_totals() {
    let mut plan = parse_supervisor_plan_with_consultant(
        std::str::from_utf8(&bounded_loader_plan_json()).expect("UTF-8 plan"),
    )
    .expect("base plan")
    .plan;
    plan.review_lenses = single_parent_acceptance_review_lenses();
    let RoleUsageAggregation {
        reports: by_role,
        lens_reports,
        total_usage: total,
        total_cost_usd: cost,
        lens_total_usage,
        lens_total_cost_usd,
    } = role_usage_report(&plan, Vec::new()).expect("empty process aggregation");
    assert!(total.is_none());
    assert!(cost.is_none());
    assert!(by_role[&AgentRole::Supervisor].usage.is_none());
    assert!(by_role[&AgentRole::Supervisor].cost_usd.is_none());
    assert!(by_role[&AgentRole::Worker].usage.is_none());
    assert_eq!(
        by_role[&AgentRole::Worker].observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert!(lens_total_usage.is_none());
    assert!(lens_total_cost_usd.is_none());
    assert_eq!(lens_reports.len(), 1);
    assert_eq!(
        lens_reports[0].observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert!(lens_reports[0]
        .unavailable_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("not heuristically allocated")));
}

#[test]
fn nested_process_usage_has_no_synthetic_worker_totals() {
    let assignment = injected_assignment(true);
    assert_eq!(assignment.role, AgentRole::ChildOrchestrator);
    assert_eq!(assignment.worker_assignments.len(), 1);
    let nested_plan = injected_plan(assignment, 1);
    let child_usage = Usage {
        input_tokens: 400,
        output_tokens: 100,
        total_tokens: 500,
    };
    let nested = role_usage_report(
        &nested_plan,
        vec![RoleUsageSample {
            cost_usd: None,
            role: AgentRole::ChildOrchestrator,
            lens_id: None,
            model: Some("planner-model".to_string()),
            usage: child_usage,
        }],
    )
    .expect("aggregate child-orchestrator usage without synthesizing nested Worker usage");
    let nested_worker = &nested.reports[&AgentRole::Worker];
    assert!(nested_worker.models.is_empty());
    assert!(nested_worker.usage.is_none());
    assert!(nested_worker.cost_usd.is_none());
    assert_eq!(
        nested_worker.observation,
        RoleUsageObservation::NotProcessObservable
    );
    assert!(nested_worker
        .unavailable_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("nested-worker delegation")));
    assert_eq!(nested.total_usage, Some(child_usage));
    assert_eq!(
        nested.reports[&AgentRole::Supervisor].usage,
        Some(child_usage)
    );
}

#[test]
fn supervisor_derives_review_coverage_from_assignment_and_run_report() {
    let assignment = injected_assignment(true);
    let mut child = injected_child_report(&assignment);
    child.files_changed = vec![PathBuf::from("docs/runtime-evidence.md")];
    let required = supervisor_review_coverage_requirement(&assignment, &child);
    assert_eq!(required.worker_ids, vec!["worker-a"]);
    assert_eq!(
        required.paths,
        vec![
            PathBuf::from("README.md"),
            PathBuf::from("docs/runtime-evidence.md")
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn stacked_review_lenses_execute_every_configured_boundary_and_aggregate() {
    skip_without_containment!();
    let _capability = install_named_test_models(&[FRONTIER_PROFILE_MODEL]);
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment.clone(), 0);
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            reasoning_effort: None,
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        },
    );
    plan.review_lenses = vec![
        ReviewLensConfig {
            id: "diff-security".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "provider-alpha".to_string(),
                model: FRONTIER_PROFILE_MODEL.to_string(),
                model_provider: None,
                reasoning_effort: Some("high".to_string()),
            },
            information_scope: ReviewInformationScope::DiffOnly,
        },
        ReviewLensConfig {
            id: "report-consistency".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "provider-beta".to_string(),
                model: FRONTIER_PROFILE_MODEL.to_string(),
                model_provider: None,
                reasoning_effort: Some("xhigh".to_string()),
            },
            information_scope: ReviewInformationScope::OutputReportOnly,
        },
    ];
    plan.review_aggregation_policy = ReviewAggregationPolicy::AllMustAccept;
    // Synthetic plan override for accounting assertions, not vendor pricing.
    plan.model_pricing = BTreeMap::from([(
        FRONTIER_PROFILE_MODEL.to_string(),
        ModelPricing {
            input_usd_per_million_tokens: 1.0,
            output_usd_per_million_tokens: 2.0,
        },
    )]);
    let options = injected_options(&repo_path, temp.path(), "stacked-review-lenses-execute");
    let run_id = options.run_id.clone();
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);
    let mut lens_commands = Vec::new();
    let mut lens_prompts = Vec::new();
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .expect("UTF-8 output name");
        if name.contains("review-auditor") {
            let mut audit =
                injected_auditor_report(&assignment, &injected_child_report(&assignment));
            audit.id = name
                .strip_suffix(".json")
                .expect("auditor JSON suffix")
                .to_string();
            write_injected_json(&command.output_last_message, &audit);
            lens_commands.push(command.clone());
            lens_prompts.push(fs::read_to_string(&command.prompt).expect("read lens prompt"));
            if name.contains("lens-0") {
                write_injected_usage(command, 100, 20);
            } else {
                write_injected_usage(command, 200, 40);
            }
        } else {
            write_injected_assignment_report(command, &assignment);
            write_injected_usage(command, 50, 10);
        }
        let mut run = injected_verified_run(command);
        if name.contains("review-auditor") {
            let observed_model = FRONTIER_PROFILE_MODEL;
            let observed_effort = command.reasoning_effort.as_deref().unwrap();
            crate::selection::routing_policy::validate_selected_launch(
                "auditor",
                "codex",
                observed_model,
                observed_effort,
            )
            .expect("current lens has exact selector authority before dispatch");
            let (other_model, other_effort) = if name.contains("lens-0") {
                (FRONTIER_PROFILE_MODEL, "xhigh")
            } else {
                (FRONTIER_PROFILE_MODEL, "high")
            };
            assert!(
                crate::selection::routing_policy::validate_selected_launch(
                    "auditor",
                    "codex",
                    other_model,
                    other_effort,
                )
                .is_err(),
                "a different lens is not simultaneously authorized"
            );
            retain_priced_single_turn_fixture(
                &mut run,
                command,
                observed_model,
                &fs::read(&command.json_log).expect("complete lens capture"),
            );
        }
        run
    };
    let report = run_supervisor_plan_with_selected_nested_review_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        SupervisorBudgetConfig::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Some(catalog),
        &temp,
        &mut runner,
    )
    .expect("run stacked review lenses");

    assert!(
        report.success,
        "unexpected stacked-lens failure: {report:#?}"
    );
    assert_eq!(lens_commands.len(), 2);
    assert_ne!(lens_commands[0].cwd, lens_commands[1].cwd);
    assert_eq!(lens_commands[0].model_provider.as_deref(), None);
    assert_eq!(
        lens_commands[0].model.as_deref(),
        Some(FRONTIER_PROFILE_MODEL)
    );
    // Preserve each lens's exact selected effort.
    assert_eq!(lens_commands[0].reasoning_effort.as_deref(), Some("high"));
    assert_eq!(lens_commands[1].model_provider.as_deref(), None);
    assert_eq!(
        lens_commands[1].model.as_deref(),
        Some(FRONTIER_PROFILE_MODEL)
    );
    assert_eq!(lens_commands[1].reasoning_effort.as_deref(), Some("xhigh"));
    assert!(lens_prompts[0].contains("\"scope\":\"diff_only\""));
    assert!(!lens_prompts[0].contains("\"scope\":\"output_report_only\""));
    assert!(lens_prompts[1].contains("\"scope\":\"output_report_only\""));
    assert!(!lens_prompts[1].contains("\"scope\":\"diff_only\""));
    let child = &report.orchestrator_reports[0];
    let aggregate = child
        .review_lens_aggregate
        .as_ref()
        .expect("parent-computed lens aggregate");
    assert_eq!(
        aggregate.authority(),
        ReviewLensAggregateAuthority::ParentComputed
    );
    assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
    assert_eq!(aggregate.lens_verdicts.len(), 2);
    assert_eq!(child.audit_reports.len(), 2);
    assert!(report.usage_complete);
    assert_eq!(report.review_lens_usage.len(), 2);
    assert!(report.review_lens_usage.iter().all(|usage| {
        usage.observation == RoleUsageObservation::ProcessObserved && usage.usage.is_some()
    }));
    let lens_usage = report
        .review_lens_usage
        .iter()
        .map(|row| (row.lens_id.as_str(), row.usage))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        lens_usage,
        BTreeMap::from([
            (
                "diff-security",
                Some(Usage {
                    input_tokens: 100,
                    output_tokens: 20,
                    total_tokens: 120,
                }),
            ),
            (
                "report-consistency",
                Some(Usage {
                    input_tokens: 200,
                    output_tokens: 40,
                    total_tokens: 240,
                }),
            ),
        ])
    );
    assert_eq!(
        report.review_lens_total_usage,
        Some(Usage {
            input_tokens: 300,
            output_tokens: 60,
            total_tokens: 360,
        })
    );
    assert!(report
        .review_lens_total_cost_usd
        .is_some_and(|cost| (cost - 0.00042).abs() < 1e-12));
    let reader = ArtifactRunReader::open(&repo_path, RunArtifactFamily::Supervise, &run_id)
        .expect("open stacked-lens artifacts");
    let events = read_finalized_orchestration_events(&reader);
    let selections = reader
        .read("evidence/review_lens_selections.jsonl")
        .expect("authenticated per-lens selection evidence");
    let selections = std::str::from_utf8(&selections)
        .unwrap()
        .lines()
        .map(|line| {
            serde_json::from_str::<SupervisorSelectionEvent>(line)
                .expect("retained lens selector decision")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selections.len(),
        2,
        "each dispatched lens retains its selector decision"
    );
    for (selection, command) in selections.into_iter().zip(&lens_commands) {
        let choice = selection.provenance.choice.as_ref().unwrap();
        assert_eq!(
            selection.provenance.status,
            crate::selection::DecisionStatus::Selected
        );
        assert_eq!(
            choice.candidate.model.as_str(),
            command.model.as_deref().unwrap()
        );
        assert_eq!(
            choice.candidate.effort.as_str(),
            command.reasoning_effort.as_deref().unwrap()
        );
        assert_eq!(
            selection.provenance.normalized_task.authority_role,
            crate::selection::AuthorityRole::ReviewAuditor
        );
    }
    let aggregate_event = events
        .iter()
        .find(|event| {
            event.kind == OrchestrationEventKind::Gate
                && event.payload.get("review_lens_aggregate").is_some()
        })
        .expect("strict aggregate gate event");
    assert_eq!(
        aggregate_event.payload["review_lens_aggregate"]["lens_verdicts"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    for audit in &child.audit_reports {
        assert!(events.iter().any(|event| {
            event.node == audit.id
                && event.kind == OrchestrationEventKind::Accept
                && event.payload["status"] == "succeeded"
        }));
    }
    let reloaded: SupervisorFinalReport = serde_json::from_value(
        serde_json::to_value(&report).expect("serialize stacked final report"),
    )
    .expect("deserialize stacked final report");
    assert_eq!(
        reloaded.orchestrator_reports[0]
            .review_lens_aggregate
            .as_ref()
            .map(ReviewLensAggregate::authority),
        Some(ReviewLensAggregateAuthority::DeserializedNonAuthoritative)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn unavailable_lens_runtime_selection_is_reported_and_journaled_procedurally() {
    skip_without_containment!();
    let _capability = install_named_test_models(&[FRONTIER_PROFILE_MODEL]);
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let mut plan = injected_plan(assignment.clone(), 0);
    plan.role_models.insert(
        AgentRole::ChildOrchestrator,
        RoleModelSelection {
            model: Some(FRONTIER_PROFILE_MODEL.to_string()),
            reasoning_effort: Some("high".to_string()),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        },
    );
    let ReviewLensBackendConfig::Model { model, .. } = &mut plan.review_lenses[0].backend else {
        panic!("default supervisor lens must be model-backed");
    };
    *model = "missing-lens-model".to_string();
    let options = injected_options(
        &repo_path,
        temp.path(),
        "unavailable-lens-selection-procedural",
    );
    let run_id = options.run_id.clone();
    let catalog = injected_codex_runtime_catalog(&[FRONTIER_PROFILE_MODEL]);
    let mut invocations = Vec::new();
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .expect("UTF-8 output name");
        invocations.push(name.to_string());
        assert!(!name.contains("review-auditor"));
        write_injected_assignment_report(command, &assignment);
        write_injected_usage(command, 50, 10);
        injected_verified_run(command)
    };
    let report = run_supervisor_plan_with_selected_nested_review_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        SupervisorBudgetConfig::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        Some(catalog),
        &temp,
        &mut runner,
    )
    .expect("finalize unavailable-lens procedural report");
    assert_eq!(invocations.len(), 1);
    assert!(!report.success);
    let aggregate = report.orchestrator_reports[0]
        .review_lens_aggregate
        .as_ref()
        .expect("procedural aggregate");
    assert_eq!(
        aggregate.decision,
        ReviewAggregationDecision::ProceduralFailure
    );
    assert_eq!(aggregate.procedural_failures, 1);
    assert_eq!(
        aggregate.lens_verdicts[0].effective_verdict,
        ReviewLensVerdictStatus::ProceduralFailure
    );
    assert_eq!(
        report.review_lens_usage[0].observation,
        RoleUsageObservation::NotProcessObservable
    );
    let reader = ArtifactRunReader::open(&repo_path, RunArtifactFamily::Supervise, &run_id)
        .expect("open procedural lens artifacts");
    assert!(read_finalized_orchestration_events(&reader)
        .iter()
        .any(|event| {
            event.kind == OrchestrationEventKind::Gate
                && event.payload["review_lens_aggregate"]["decision"] == "procedural_failure"
        }));
}

#[cfg(unix)]
#[test]
fn supervisor_input_loader_accepts_direct_regular_files_and_refuses_unsafe_inputs() {
    skip_without_containment!();
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    Repository::init(&repo).expect("initialize repository");
    fs::write(repo.join("README.md"), "# test\n").expect("write readme");

    let plain = temp.path().join("task.txt");
    fs::write(&plain, "Update README.md.\n").expect("write plain task");
    let loaded =
        supervisor_plan_and_consultant_from_task_file(&repo, &plain).expect("load plain task");
    assert_eq!(loaded.plan.task, "Update README.md.\n");
    assert_eq!(
        loaded
            .plan
            .assignments
            .iter()
            .map(|assignment| assignment.id.as_str())
            .collect::<Vec<_>>(),
        vec!["assignment-001"]
    );
    assert_eq!(loaded.plan.assignments[0].phase, AssignmentPhase::Execution);
    assert_eq!(loaded.plan.assignments[0].role, AgentRole::Worker);
    assert_eq!(
        loaded.plan.assignments[0].role_category,
        Some(RoleCategory::NonDelegatingTerminalWorker)
    );
    assert_eq!(
        loaded.plan.assignments[0].assigned_paths,
        vec![PathBuf::from("README.md")]
    );
    assert!(loaded.plan.assignments[0].worker_assignments.is_empty());
    assert_eq!(
        loaded.plan_metadata.assignment_schedule,
        vec![AssignmentScheduleEntry {
            assignment_id: "assignment-001".to_string(),
            parent_assignment_id: None,
            depth: 2,
            flattened_index: 0,
        }]
    );

    let plan = temp.path().join("plan.json");
    fs::write(&plan, bounded_loader_plan_json()).expect("write plan");
    assert_eq!(
        load_supervisor_plan_file(&plan)
            .expect("load direct regular plan")
            .task,
        "bounded loader"
    );

    let invalid_utf8 = temp.path().join("invalid.json");
    fs::write(&invalid_utf8, [0xff, 0xfe]).expect("write invalid utf8");
    assert!(load_supervisor_plan_file(&invalid_utf8)
        .expect_err("invalid UTF-8 must fail")
        .to_string()
        .contains("not valid UTF-8"));

    let oversized = temp.path().join("oversized.json");
    fs::write(
        &oversized,
        vec![b' '; usize::try_from(MAX_SUPERVISOR_INPUT_BYTES).unwrap_or(usize::MAX) + 1],
    )
    .expect("write oversized input");
    assert!(load_supervisor_plan_file(&oversized).is_err());

    let symlinked = temp.path().join("symlinked.json");
    symlink(&plan, &symlinked).expect("create plan symlink");
    assert!(load_supervisor_plan_file(&symlinked).is_err());

    let hardlinked = temp.path().join("hardlinked.json");
    fs::hard_link(&plan, &hardlinked).expect("create plan hardlink");
    assert!(load_supervisor_plan_file(&hardlinked).is_err());

    let fifo = temp.path().join("plan.fifo");
    let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("fifo path");
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    assert!(load_supervisor_plan_file(&fifo).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn provider_planning_session_lowers_recursive_tree_and_binds_run_identity() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    git2::Repository::init(repo).expect("init repo");
    std::fs::create_dir_all(repo.join("src")).expect("src dir");
    std::fs::write(repo.join("src/alpha.rs"), "pub fn alpha_task() {}\n").expect("alpha");
    std::fs::write(repo.join("src/beta.rs"), "pub fn beta_task() {}\n").expect("beta");
    let config = crate::planning::ProviderPlanningConfig::new("lower", "planner-model");
    let provider_plan = crate::planning::ProviderRecursiveTaskPlan {
        assignments: vec![crate::planning::ProviderTaskAssignmentTree {
            id: "parent".to_string(),
            task: "Coordinate alpha and beta".to_string(),
            fragment_ids: vec!["fragment-001".to_string(), "fragment-002".to_string()],
            assigned_paths: vec![PathBuf::from("src/alpha.rs"), PathBuf::from("src/beta.rs")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            decision_dependencies: Vec::new(),
            child_assignments: vec![
                crate::planning::ProviderTaskAssignmentTree {
                    id: "alpha".to_string(),
                    task: "Update alpha".to_string(),
                    fragment_ids: vec!["fragment-001".to_string()],
                    assigned_paths: vec![PathBuf::from("src/alpha.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: Vec::new(),
                    child_assignments: Vec::new(),
                },
                crate::planning::ProviderTaskAssignmentTree {
                    id: "beta".to_string(),
                    task: "Update beta".to_string(),
                    fragment_ids: vec!["fragment-002".to_string()],
                    assigned_paths: vec![PathBuf::from("src/beta.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: Vec::new(),
                    decision_dependencies: Vec::new(),
                    child_assignments: Vec::new(),
                },
            ],
        }],
    };
    let mut provider = crate::llm::fake::FakeProvider::new("fake-planner", "planner-model");
    provider
        .push_json_response("lower-proposal", &provider_plan)
        .expect("script recursive plan");
    let session = crate::planning::propose_task_decomposition_with_provider(
        repo,
        "",
        "- Update alpha behavior.\n- Update beta behavior.",
        &mut provider,
        &config,
    )
    .expect("provider session");

    let plan = supervisor_plan_from_task_planning_session(
        "",
        "- Update alpha behavior.\n- Update beta behavior.",
        &session,
    )
    .expect("lower provider session");
    assert_eq!(plan.assignments.len(), 3);
    assert_eq!(plan.assignments[0].id, "parent");
    assert_eq!(plan.assignments[0].phase, AssignmentPhase::Planning);
    assert!(plan.assignments[0].worker_assignments.is_empty());
    assert_eq!(plan.assignments[1].id, "alpha");
    assert_eq!(plan.assignments[1].phase, AssignmentPhase::Execution);
    assert_eq!(plan.assignments[0].role, AgentRole::ChildOrchestrator);
    for (index, path) in [(1, "src/alpha.rs"), (2, "src/beta.rs")] {
        let leaf = &plan.assignments[index];
        assert_eq!(leaf.role, AgentRole::Worker);
        assert_eq!(
            leaf.role_category,
            Some(RoleCategory::NonDelegatingTerminalWorker)
        );
        assert!(leaf.worker_assignments.is_empty());
        assert_eq!(leaf.assigned_paths, vec![PathBuf::from(path)]);
        assert_eq!(
            assignment_worker_journal_subject_ids(leaf).unwrap(),
            vec![leaf.id.as_str()]
        );
    }
    assert_eq!(plan.review_lenses, default_supervisor_review_lenses());
    assert_eq!(
        plan.review_aggregation_policy,
        ReviewAggregationPolicy::AllMustAccept
    );
    assert_eq!(plan.max_gate_corrections, 2);
    assert_eq!(plan.assignments[2].id, "beta");
    assert_eq!(plan.assignments[2].phase, AssignmentPhase::Execution);

    let run_id = crate::orchestrator::RunId::new("provider-bind-run").expect("valid run id");
    let bound = bind_provider_task_planning_session_to_supervisor_run(
        "",
        "- Update alpha behavior.\n- Update beta behavior.",
        &session,
        run_id.clone(),
    )
    .expect("bind provider session");
    assert_eq!(bound.execution_binding.run_id(), &run_id);
    assert_eq!(bound.plan.assignments.len(), 3);
    assert_eq!(
        bound.document["assignment_schedule"],
        json!([
            {"assignment_id": "parent", "depth": 2, "flattened_index": 0},
            {"assignment_id": "alpha", "parent_assignment_id": "parent", "depth": 3, "flattened_index": 1},
            {"assignment_id": "beta", "parent_assignment_id": "parent", "depth": 3, "flattened_index": 2}
        ])
    );
    assert_eq!(
        bound.document["assignments"][1]["spec_fragment_ids"],
        json!(["fragment-001"])
    );
    assert_eq!(
        bound.document["assignments"][2]["spec_fragment_ids"],
        json!(["fragment-002"])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn heuristic_feedback_replan_lowers_remaining_work_only() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path();
    git2::Repository::init(repo).expect("init repo");
    std::fs::create_dir_all(repo.join("src")).expect("src dir");
    std::fs::write(repo.join("src/alpha.rs"), "pub fn alpha_task() {}\n").expect("alpha");
    std::fs::write(repo.join("src/beta.rs"), "pub fn beta_task() {}\n").expect("beta");
    std::fs::write(repo.join("src/gamma.rs"), "pub fn gamma_task() {}\n").expect("gamma");
    let config = crate::planning::ProviderPlanningConfig::new("replan", "planner-model");
    let spec = "- Update alpha_task in src/alpha.rs.\n- Update beta_task in src/beta.rs.";
    let mut session = crate::planning::propose_task_decomposition_with_optional_provider(
        repo, "", spec, None, &config,
    )
    .expect("heuristic session");
    let feedback = crate::planning::TaskExecutionFeedback {
        completed_assignment_ids: vec!["assignment-001".to_string()],
        failed_assignment_ids: vec!["assignment-002".to_string()],
        coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
        notes: vec!["execution found the implementation in src/gamma.rs".to_string()],
    };

    let plan = supervisor_plan_from_feedback_replan(repo, "", spec, &mut session, &feedback)
        .expect("lower heuristic feedback re-plan");

    assert_eq!(session.replans_used(), 1);
    assert!(session.completed_fragment_ids().contains("fragment-001"));
    assert!(session
        .completed_assignments()
        .iter()
        .any(|assignment| assignment.id == "assignment-001"));
    assert!(session
        .proposal()
        .fragments
        .iter()
        .any(|fragment| fragment.id == "fragment-001"));
    assert!(session
        .proposal()
        .fragments
        .iter()
        .any(|fragment| fragment.id == "fragment-002"));
    assert_eq!(plan.assignments.len(), 1);
    assert_eq!(plan.assignments[0].id, "assignment-replan-01-001");
    assert_eq!(plan.assignments[0].phase, AssignmentPhase::Execution);
    assert_eq!(plan.assignments[0].role, AgentRole::Worker);
    assert_eq!(
        plan.assignments[0].role_category,
        Some(RoleCategory::NonDelegatingTerminalWorker)
    );
    assert!(plan.assignments[0].worker_assignments.is_empty());
    assert!(
        plan.assignments[0]
            .assigned_paths
            .contains(&PathBuf::from("src/gamma.rs")),
        "remaining work should pick up the feedback path: {:?}",
        plan.assignments[0].assigned_paths
    );
    assert!(plan
        .assignments
        .iter()
        .all(|assignment| assignment.id != "assignment-001"));
}

fn empty_scope_invalid_plan_json(include_viable_sibling: bool) -> String {
    let mut assignments = vec![json!({
        "id": "empty-child",
        "phase": "execution",
        "assigned_paths": [],
        "worker_assignments": []
    })];
    if include_viable_sibling {
        assignments.push(json!({
            "id": "viable-child",
            "phase": "execution",
            "assigned_paths": ["tests/preclaim_narrow.rs"],
            "worker_assignments": []
        }));
    }
    serde_json::to_string(&json!({
        "version": 1,
        "task": "empty-scope invalid park",
        "max_depth": 2,
        "max_child_assignments": 2,
        "max_child_retries": 0,
        "child_timeout_seconds": 60,
        "assignments": assignments
    }))
    .expect("serialize empty-scope plan")
}

#[cfg(target_os = "linux")]
fn recorded_preclaim_decision_rows(repo_path: &Path, run_id: &RunId) -> Vec<Value> {
    let reader = ArtifactRunReader::open(repo_path, RunArtifactFamily::Supervise, run_id)
        .expect("open empty-scope preclaim artifacts");
    let bytes = reader
        .read("preclaim/decisions.jsonl")
        .expect("read persisted pre-claim decisions");
    String::from_utf8(bytes)
        .expect("utf-8 pre-claim decisions")
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("parse pre-claim decision"))
        .collect()
}

#[test]
fn empty_scope_invalid_loader_still_rejects_malformed_escaping_and_overlap() {
    let loaded = parse_supervisor_plan_with_consultant(&empty_scope_invalid_plan_json(true))
        .expect("empty assigned_paths must load so preclaim Invalid can park");
    assert!(
        loaded.plan.assignments.iter().any(
            |assignment| assignment.id == "empty-child" && assignment.assigned_paths.is_empty()
        ),
        "empty-child must survive validation with empty assigned_paths: {:#?}",
        loaded.plan.assignments
    );
    assert!(
        loaded.plan.assignments.iter().any(|assignment| {
            assignment.id == "viable-child"
                && assignment.assigned_paths == [PathBuf::from("tests/preclaim_narrow.rs")]
        }),
        "viable sibling must still load: {:#?}",
        loaded.plan.assignments
    );

    let escape = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&json!({
            "version": 1,
            "task": "escape",
            "assignments": [{
                "id": "escape-child",
                "phase": "execution",
                "assigned_paths": ["../outside.rs"],
                "worker_assignments": []
            }]
        }))
        .expect("serialize escaping plan"),
    )
    .expect_err("escaping assigned_paths must still fail closed");
    let escape_text = format!("{escape:#}").to_ascii_lowercase();
    assert!(
        escape_text.contains("invalid paths") || escape_text.contains("escap"),
        "unexpected escaping-path error: {escape:#}"
    );

    let overlap = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&json!({
            "version": 1,
            "task": "overlap",
            "max_child_assignments": 2,
            "assignments": [
                {
                    "id": "child-a",
                    "phase": "execution",
                    "assigned_paths": ["src/lib.rs"],
                    "worker_assignments": []
                },
                {
                    "id": "child-b",
                    "phase": "execution",
                    "assigned_paths": ["src/lib.rs"],
                    "worker_assignments": []
                }
            ]
        }))
        .expect("serialize overlap plan"),
    )
    .expect_err("nonempty overlapping assigned_paths must still fail closed");
    assert!(
        format!("{overlap:#}").contains("overlap"),
        "unexpected overlap error: {overlap:#}"
    );

    let duplicate = parse_supervisor_plan_with_consultant(
        &serde_json::to_string(&json!({
            "version": 1,
            "task": "duplicate-id",
            "max_child_assignments": 2,
            "assignments": [
                {
                    "id": "child-a",
                    "phase": "execution",
                    "assigned_paths": ["README.md"],
                    "worker_assignments": []
                },
                {
                    "id": "child-a",
                    "phase": "execution",
                    "assigned_paths": ["src/lib.rs"],
                    "worker_assignments": []
                }
            ]
        }))
        .expect("serialize duplicate-id plan"),
    )
    .expect_err("duplicate assignment ids must still fail closed");
    assert!(
        format!("{duplicate:#}").contains("duplicate orchestrator assignment id"),
        "unexpected duplicate-id error: {duplicate:#}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn empty_scope_invalid_parks_without_worker_launch_while_sibling_still_dispatches() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    fs::create_dir_all(repo_path.join("tests")).expect("create tests directory");
    fs::write(
        repo_path.join("tests/preclaim_narrow.rs"),
        "#[test] fn preclaim_narrow_fixture() {}\n",
    )
    .expect("write recognized mapped test path");
    commit_injected_repository(&repo_path, "add recognized mapped test path");

    let loaded = parse_supervisor_plan_with_consultant(&empty_scope_invalid_plan_json(true))
        .expect("empty-scope mixed plan must pass production plan validation");
    #[cfg(target_os = "linux")]
    let _cam = crate::supervise::scheduler::install_positive_injected_cam_fixture(
        &temp,
        &test_runtime_model_catalog(&loaded.plan, SupervisorRuntime::Codex)
            .expect("supplied positive fixture catalog"),
    )
    .expect("hold isolated injected CAM observation");
    let viable = loaded
        .plan
        .assignments
        .iter()
        .find(|assignment| assignment.id == "viable-child")
        .cloned()
        .expect("viable-child present after validation");
    let options = injected_options(
        &repo_path,
        temp.path(),
        "empty-scope-invalid-park-with-sibling",
    );
    let run_id = options.run_id.clone();
    let mut child_launches = Vec::new();
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        if name.contains("review-auditor") {
            let child = injected_child_report(&viable);
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&viable, &child),
            );
        } else {
            child_launches.push(injected_command_assignment_id(command));
            write_injected_assignment_report(command, &viable);
        }
        injected_verified_run(command)
    };

    let report = run_supervisor_plan_with_runner(
        loaded.plan,
        loaded.consultant,
        options,
        SupervisorExecutionRuntime::Verified,
        &mut runner,
    )
    .expect("run verified empty-scope Invalid park with sibling dispatch");

    assert!(
        !child_launches.iter().any(|id| id == "empty-child"),
        "empty-scope Invalid must not launch a worker: {child_launches:?}"
    );
    assert_eq!(
        child_launches
            .iter()
            .filter(|id| *id == "viable-child")
            .count(),
        1,
        "recognized mapped sibling must still dispatch once: {child_launches:?}"
    );
    assert_eq!(
        report.claim_tokens.len(),
        1,
        "empty-scope park must not keep a claim; sibling keeps one: {:?}",
        report.claim_tokens
    );
    assert!(
        report.findings.iter().any(|finding| {
            finding.message.contains("pre-claim viability parked")
                && finding.message.contains("empty-child")
        }),
        "missing empty-child park finding: {:#?}",
        report.findings
    );

    let rows = recorded_preclaim_decision_rows(&repo_path, &run_id);
    let empty_row = rows
        .iter()
        .find(|row| row.get("assignment_id").and_then(Value::as_str) == Some("empty-child"))
        .unwrap_or_else(|| panic!("empty-child preclaim JSONL missing from {rows:?}"));
    assert_eq!(
        empty_row.get("disposition").and_then(Value::as_str),
        Some("park"),
        "empty-child JSONL: {empty_row}"
    );
    assert_eq!(
        empty_row.get("rejection_bucket").and_then(Value::as_str),
        Some("invalid"),
        "empty-child must reuse deterministic_bucket Invalid: {empty_row}"
    );
    let viable_row = rows
        .iter()
        .find(|row| row.get("assignment_id").and_then(Value::as_str) == Some("viable-child"))
        .unwrap_or_else(|| panic!("viable-child preclaim JSONL missing from {rows:?}"));
    assert_eq!(
        viable_row.get("disposition").and_then(Value::as_str),
        Some("claim"),
        "viable sibling JSONL: {viable_row}"
    );
}
