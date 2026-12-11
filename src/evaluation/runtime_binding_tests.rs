use super::*;
use crate::supervise::SupervisorRuntime;

fn pilot_manifest() -> ExperimentManifest {
    parse_observation_experiment_manifest(include_bytes!(
        "../../examples/supervise/model-mix-pilot-manifest.json"
    ))
    .unwrap()
}

fn direct_plan(dir: &std::path::Path) -> std::path::PathBuf {
    let mut plan: serde_json::Value =
        serde_json::from_slice(&caller_plan_document("direct-worker", false, false)).unwrap();
    plan["assignments"][0]["role"] = json!("worker");
    plan["assignments"][0]["role_category"] = json!("non_delegating_terminal_worker");
    plan["assignments"][0]["runtime"] = json!("grok");
    plan["assignments"][0]["worker_assignments"] = json!([]);
    let path = dir.join("provider-plan.json");
    fs::write(&path, serde_json::to_vec(&plan).unwrap()).unwrap();
    path
}

#[test]
fn pilot_manifest_validates_offline_with_three_fixed_budget_arms() {
    let manifest = pilot_manifest();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/supervise/model-mix-pilot-plan.json");
    let inputs = validate_held_out_comparison_inputs(&manifest, &path).unwrap();
    assert!(!inputs.production_eligible);
    assert_eq!(inputs.effective_plan_sha256.len(), 3);
    assert_eq!(
        inputs
            .effective_plan_sha256
            .values()
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    assert_eq!(manifest.repetitions, 1);
    assert_eq!(manifest.limits.wall_time_seconds, 3600);
    let plan: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(plan["run_budget"]["hard_tokens"], 160000);
    assert_eq!(plan["max_child_retries"], 0);
    assert_eq!(plan["max_gate_corrections"], 0);
    assert_eq!(plan["concurrency"]["max_concurrent_children"], 1);
    assert_eq!(plan["child_timeout_seconds"], 1200);
    assert!(plan.get("model_pricing").is_none());
    assert!(plan.get("pricing_contract").is_none());
    for profile in &manifest.profiles {
        assert!(profile
            .role_models
            .values()
            .all(|selection| selection.reasoning_effort.as_deref() == Some("xhigh")));
        for (role, selection) in &profile.role_models {
            if *role != AgentRole::Worker {
                assert_eq!(selection.model.as_deref(), Some("gpt-6.1-sol"));
            }
        }
    }
}

#[test]
fn runtime_overlay_preserves_common_plan_and_source_and_binds_all_interventions() {
    let manifest = pilot_manifest();
    let (_source, source_repo, base_commit) = init_committed_source_repo("baseline");
    let dir = tempfile::TempDir::new().unwrap();
    let path = direct_plan(dir.path());
    let original = fs::read(&path).unwrap();
    let frozen = crate::supervise::freeze_held_out_production_caller_plan(&path).unwrap();
    let source = HeldOutExplicitSourceBaseline {
        source_repo,
        base_commit,
    };
    let oid = resolve_held_out_explicit_source_baseline(&source).unwrap();
    let inputs = super::super::runtime_binding::comparison_inputs(
        &manifest,
        &frozen,
        Some(&source.source_repo),
    )
    .unwrap();
    let mut common = None;
    for profile in &manifest.profiles {
        let (isolated, bytes) = super::super::experiment::IsolatedSuperviseState::create_with_explicit_source_and_frozen_plan(&manifest, profile, 0, &source, oid, &frozen).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["assignments"][0]["runtime"],
            serde_json::to_value(profile.worker_runtime).unwrap()
        );
        assert_eq!(
            value["role_models"],
            serde_json::to_value(&profile.role_models).unwrap()
        );
        assert_eq!(
            git2::Repository::open(&isolated.repo)
                .unwrap()
                .head()
                .unwrap()
                .target(),
            Some(oid)
        );
        value.as_object_mut().unwrap().remove("role_models");
        value["assignments"][0]
            .as_object_mut()
            .unwrap()
            .remove("runtime");
        if let Some(expected) = &common {
            assert_eq!(expected, &value);
        }
        common.get_or_insert(value);
    }
    assert_eq!(original, fs::read(path).unwrap());
    let digest = super::super::runtime_binding::comparison_digest;
    let baseline = digest(
        &inputs,
        "commit-a",
        "tree-a",
        &json!({"codex":"/bound/codex"}),
    )
    .unwrap();
    assert_ne!(
        baseline,
        digest(
            &inputs,
            "commit-b",
            "tree-a",
            &json!({"codex":"/bound/codex"})
        )
        .unwrap()
    );
    assert_ne!(
        baseline,
        digest(
            &inputs,
            "commit-a",
            "tree-b",
            &json!({"codex":"/bound/codex"})
        )
        .unwrap()
    );
    assert_ne!(
        baseline,
        digest(
            &inputs,
            "commit-a",
            "tree-a",
            &json!({"codex":"/other/codex"})
        )
        .unwrap()
    );
    let mut changed = manifest.clone();
    changed.held_out_validation[0]
        .command
        .push("different-check".into());
    let changed =
        super::super::runtime_binding::comparison_inputs(&changed, &frozen, None).unwrap();
    assert_ne!(inputs.manifest_sha256, changed.manifest_sha256);
    assert_ne!(
        baseline,
        digest(
            &changed,
            "commit-a",
            "tree-a",
            &json!({"codex":"/bound/codex"})
        )
        .unwrap()
    );
}

#[test]
fn runtime_binding_refuses_partial_role_mismatch_fake_and_nonterminal_arms() {
    let manifest = pilot_manifest();
    let mut bad = manifest.clone();
    bad.profiles[1].worker_runtime = None;
    assert!(bad.validate_for_observation().is_err());
    let mut bad = manifest.clone();
    bad.profiles[1].role_models.remove(&AgentRole::Auditor);
    assert!(bad.validate_for_observation().is_err());
    let mut bad = manifest.clone();
    for profile in &mut bad.profiles {
        profile.role_models.remove(&AgentRole::Auditor);
    }
    assert!(bad.validate_for_observation().is_err());
    let mut bad = manifest.clone();
    bad.profiles[0].worker_runtime = Some(SupervisorRuntime::Fake);
    assert!(bad.validate_for_observation().is_err());
    assert!(manifest.validate().is_err());
    let dir = tempfile::TempDir::new().unwrap();
    let path = write_caller_plan(dir.path(), "nested", false, false);
    assert!(validate_held_out_comparison_inputs(&manifest, &path)
        .unwrap_err()
        .to_string()
        .contains("direct non-delegating"));
}

#[test]
#[cfg(target_os = "linux")]
fn paid_comparison_refuses_insufficient_pricing_before_reservation() {
    use crate::llm::{pricing_contract::price_map_sha256, provider::ModelPricing};

    let manifest = pilot_manifest();
    let mut baseline_only = manifest.clone();
    baseline_only.profiles.truncate(1);
    let mut inherited_grok = manifest.clone();
    inherited_grok.profiles.remove(0);
    for profile in &mut inherited_grok.profiles {
        profile.worker_runtime = None;
    }
    let (_source, source_repo, base_commit) = init_committed_source_repo("baseline");
    let dir = tempfile::TempDir::new().unwrap();
    let path = direct_plan(dir.path());
    let mut plan: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let (_artifact, artifact_repo) = artifact_owner();
    let mut request = real_provider_request(
        HeldOutExplicitSourceBaseline {
            source_repo,
            base_commit,
        },
        path,
    );
    request.runtime = SupervisorRuntime::Codex;
    let grok = fixture_runtime_executable(dir.path(), "grok-bin");
    request
        .additional_runtime_executables
        .push(HeldOutAdditionalRuntimeBinding {
            runtime: SupervisorRuntime::Grok,
            executable: grok.clone(),
        });
    let _runtime_bindings = crate::supervise::bind_explicit_runtime_executables(
        &request.source.source_repo,
        &crate::orchestrator::RunId::new("held-out-runtime-binding-preflight").unwrap(),
        request.runtime,
        &request.runtime_executable,
        &[(SupervisorRuntime::Grok, grok)],
    )
    .unwrap();

    let error =
        super::super::executed_experiment::run_held_out_real_provider_experiment_with_admission(
            &inherited_grok,
            request.clone(),
            &artifact_repo,
            || panic!("inherited Grok must refuse before reservation or paid dispatch"),
        )
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("requires an operator pricing contract"),
        "{error:#}"
    );
    no_reserved_runs(&artifact_repo);

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../fixtures/schemas/operator-pricing-plan-v1.valid.json"
    ))
    .unwrap();
    let rate: ModelPricing =
        serde_json::from_value(fixture["model_pricing"]["synthetic-fixture-model"].clone())
            .unwrap();
    let plan_id = fixture["pricing_plan_id"].as_str().unwrap();
    let codex_scope = ("codex", "gpt-6.1-sol", plan_id);
    let exact_grok = [("grok", "grok-4.6", plan_id), ("grok", "grok-4.7", plan_id)];
    for (comparison, grok_scopes, expected) in [
        (
            &manifest,
            &[][..],
            "sol-grok-4.6' worker has no operator pricing scope",
        ),
        (
            &manifest,
            &[("codex", "grok-4.6", plan_id), exact_grok[1]][..],
            "sol-grok-4.6' worker has no operator pricing scope",
        ),
        (
            &manifest,
            &[exact_grok[0], ("grok", "grok-4.7", "other-plan")][..],
            "sol-grok-4.7' worker has no operator pricing scope",
        ),
        (
            &manifest,
            &exact_grok[..],
            "pricing is unsupported for runtime 'grok', model 'grok-4.6'",
        ),
        (
            &inherited_grok,
            &exact_grok[..],
            "pricing is unsupported for runtime 'grok', model 'grok-4.6'",
        ),
        (
            &baseline_only,
            &[][..],
            "cannot verify exact operator pricing coverage for the bound account",
        ),
    ] {
        let mut prices = BTreeMap::new();
        let mut scopes = Vec::new();
        for (runtime, model, scope_plan) in
            std::iter::once(codex_scope).chain(grok_scopes.iter().copied())
        {
            prices.insert(model.to_string(), rate);
            scopes.push(json!({
                "runtime": runtime,
                "model": model,
                "account_id": "synthetic-fixture-account",
                "plan_id": scope_plan,
            }));
        }
        let mut contract = fixture["pricing_contract"].clone();
        contract["scopes"] = json!(scopes);
        contract["price_map_sha256"] = json!(price_map_sha256(&prices).unwrap());
        plan["pricing_contract"] = contract;
        plan["model_pricing"] = json!(prices);
        plan["pricing_plan_id"] = json!(plan_id);
        fs::write(&request.provider_plan, serde_json::to_vec(&plan).unwrap()).unwrap();

        let error =
            super::super::executed_experiment::run_held_out_real_provider_experiment_with_admission(
                comparison,
                request.clone(),
                &artifact_repo,
                || panic!("pricing must refuse before the reservation hook or any paid dispatch"),
            )
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");
        no_reserved_runs(&artifact_repo);
    }

    // Omitted runtime overrides still admit a legacy single-provider run to the reservation hook.
    baseline_only.profiles[0].worker_runtime = None;
    plan["assignments"][0]["runtime"] = json!("codex");
    for key in ["pricing_contract", "model_pricing", "pricing_plan_id"] {
        plan.as_object_mut().unwrap().remove(key);
    }
    fs::write(&request.provider_plan, serde_json::to_vec(&plan).unwrap()).unwrap();
    let error =
        super::super::executed_experiment::run_held_out_real_provider_experiment_with_admission(
            &baseline_only,
            request,
            &artifact_repo,
            || anyhow::bail!("legacy run reached the reservation hook"),
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "legacy run reached the reservation hook");
    no_reserved_runs(&artifact_repo);
}

#[test]
#[cfg(target_os = "linux")]
fn cross_runtime_unknown_identity_withholds_later_paid_cells_and_rejects_tampering() {
    let manifest = pilot_manifest();
    let (_source, source_repo, base_commit) = init_committed_source_repo("baseline");
    let dir = tempfile::TempDir::new().unwrap();
    let path = direct_plan(dir.path());
    let (_artifact, artifact_repo) = artifact_owner();
    let mut request = real_provider_request(
        HeldOutExplicitSourceBaseline {
            source_repo,
            base_commit,
        },
        path,
    );
    request.runtime = SupervisorRuntime::Codex;
    let mut calls = 0;
    let refused =
        super::super::executed_experiment::run_held_out_real_provider_experiment_with_dispatch(
            &manifest,
            request.clone(),
            &artifact_repo,
            |_, _, _| {
                panic!("missing allowlist must refuse before dispatch");
            },
        )
        .unwrap_err();
    assert!(refused.to_string().contains("allowlist"));
    no_reserved_runs(&artifact_repo);
    let grok = fixture_runtime_executable(dir.path(), "grok-bin");
    request
        .additional_runtime_executables
        .push(HeldOutAdditionalRuntimeBinding {
            runtime: SupervisorRuntime::Grok,
            executable: grok.clone(),
        });
    let _runtime_bindings = crate::supervise::bind_explicit_runtime_executables(
        &request.source.source_repo,
        &crate::orchestrator::RunId::new("held-out-runtime-binding-preflight").unwrap(),
        SupervisorRuntime::Codex,
        &request.runtime_executable,
        &[(SupervisorRuntime::Grok, grok)],
    )
    .unwrap();
    let missing_pricing =
        super::super::executed_experiment::run_held_out_real_provider_experiment_with_admission(
            &manifest,
            request.clone(),
            &artifact_repo,
            || anyhow::bail!("test barrier before reservation or provider dispatch"),
        )
        .unwrap_err();
    assert!(missing_pricing
        .to_string()
        .contains("requires an operator pricing contract"));
    no_reserved_runs(&artifact_repo);
    let results =
        super::super::executed_experiment::run_held_out_real_provider_experiment_with_dispatch(
            &manifest,
            request,
            &artifact_repo,
            |options, _, _| {
                calls += 1;
                let plan: serde_json::Value =
                    serde_json::from_slice(&fs::read(options.plan_file).unwrap()).unwrap();
                assert_eq!(plan["assignments"][0]["runtime"], "codex");
                anyhow::bail!("synthetic predispatch refusal: provider credentials revoked")
            },
        )
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(results.runs.len(), 3);
    assert!(
        !results.production_eligible
            && !results.eligible_for_production_economics
            && !results.eligible_to_justify_named_default
    );
    for run in &results.runs {
        let binding = run.profile_binding.as_ref().unwrap();
        assert_eq!(binding.roles.len(), manifest.profiles[0].role_models.len());
        assert!(binding
            .roles
            .values()
            .all(|role| role.observed_model.is_none()
                && role.observed_effort.is_none()
                && role.unavailable_reason.is_some()));
    }
    assert!(results.runs[1]
        .failure
        .as_ref()
        .unwrap()
        .contains("paid cell withheld"));
    assert!(results.runs[0]
        .failure
        .as_deref()
        .unwrap()
        .contains("credentials revoked"));
    assert!(results.observation_pareto_frontier.is_empty());
    let mut runs = results.runs.clone();
    runs[1].profile_binding.as_mut().unwrap().comparison_sha256 = "0".repeat(64);
    assert!(
        summarize_executed_observation_runs(&manifest, &results.manifest_sha256, &runs)
            .unwrap_err()
            .to_string()
            .contains("comparison hashes differ")
    );
    let mut runs = results.runs.clone();
    runs[1].profile_binding = None;
    assert!(
        summarize_executed_observation_runs(&manifest, &results.manifest_sha256, &runs).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn evaluation_preflight_refuses_symlinked_runtime_bindings_before_reservation() {
    let manifest = pilot_manifest();
    let (_source, source_repo, base_commit) = init_committed_source_repo("baseline");
    let plans = tempfile::TempDir::new().unwrap();
    let (_artifact, artifact_repo) = artifact_owner();
    let mut request = real_provider_request(
        HeldOutExplicitSourceBaseline {
            source_repo,
            base_commit,
        },
        direct_plan(plans.path()),
    );
    request.runtime = SupervisorRuntime::Codex;
    let grok = fixture_runtime_executable(plans.path(), "grok-bin");
    request.additional_runtime_executables = vec![HeldOutAdditionalRuntimeBinding {
        runtime: SupervisorRuntime::Grok,
        executable: grok.clone(),
    }];
    let run_id = crate::orchestrator::RunId::new("held-out-runtime-binding-preflight").unwrap();
    drop(
        crate::supervise::bind_explicit_runtime_executables(
            &request.source.source_repo,
            &run_id,
            request.runtime,
            &request.runtime_executable,
            &[(SupervisorRuntime::Grok, grok)],
        )
        .expect("canonical evaluation fixture bindings"),
    );
    for runtime in [SupervisorRuntime::Codex, SupervisorRuntime::Grok] {
        let mut aliased = request.clone();
        let executable = if runtime == SupervisorRuntime::Codex {
            &mut aliased.runtime_executable
        } else {
            &mut aliased.additional_runtime_executables[0].executable
        };
        let alias = plans.path().join(format!("{}-alias", runtime.as_str()));
        std::os::unix::fs::symlink(&*executable, &alias).unwrap();
        *executable = alias;
        let error = (|| {
            let additional = aliased
                .additional_runtime_executables
                .iter()
                .map(|binding| (binding.runtime, binding.executable.clone()))
                .collect::<Vec<_>>();
            let _runtime_bindings = crate::supervise::bind_explicit_runtime_executables(
                &aliased.source.source_repo,
                &run_id,
                aliased.runtime,
                &aliased.runtime_executable,
                &additional,
            )?;
            super::super::executed_experiment::run_held_out_real_provider_experiment_with_dispatch(
                &manifest,
                aliased,
                &artifact_repo,
                |_, _, _| panic!("symlinked runtime binding must refuse before dispatch"),
            )
        })()
        .expect_err("symlinked evaluation runtime binding");
        assert!(
            error
                .to_string()
                .contains("canonical path without symlinks"),
            "{runtime:?}: {error:#}"
        );
        no_reserved_runs(&request.source.source_repo);
        no_reserved_runs(&artifact_repo);
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentityReceiptCase {
    AppServer,
    Exec,
    LegacySummary,
    RequestedSummary,
    ProviderReported,
    ServedMismatch,
    EffortMismatch,
    RequestedMismatch,
    Missing,
    MissingSummary,
    SummaryMismatch,
    Tampered,
    UnknownRetry,
    WrongRole,
    WrongRuntime,
    WrongRun,
    WrongReportRun,
    Grok,
    GrokModelOnly,
    LegacyGrok,
    LabelsOnly,
}

/// Synthetic parent receipts exercise capture and withholding without starting a provider.
#[cfg(target_os = "linux")]
fn identity_receipt_experiment(case: IdentityReceiptCase) -> (ExecutedExperimentResults, usize) {
    use crate::artifacts::{
        state_auth::sha256_hex, ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily,
    };
    use crate::supervise::{
        HeldOutProductionExperimentOutcome, HeldOutProductionLaunchObservation,
        SupervisorFinalReport, SupervisorPlan,
    };
    let mut manifest = pilot_manifest();
    let template = manifest.profiles[0].clone();
    for profile in &mut manifest.profiles {
        profile.role_models = template.role_models.clone();
        profile.worker_runtime = template.worker_runtime;
        if matches!(
            case,
            IdentityReceiptCase::Grok
                | IdentityReceiptCase::GrokModelOnly
                | IdentityReceiptCase::LegacyGrok
        ) {
            profile.worker_runtime = Some(SupervisorRuntime::Grok);
            profile
                .role_models
                .get_mut(&AgentRole::Worker)
                .unwrap()
                .model = Some("grok-4.6".into());
        }
    }
    let (_source, source_repo, base_commit) = init_committed_source_repo("baseline");
    let plans = tempfile::TempDir::new().unwrap();
    let (_artifact, artifact_repo) = artifact_owner();
    let mut request = real_provider_request(
        HeldOutExplicitSourceBaseline {
            source_repo,
            base_commit,
        },
        direct_plan(plans.path()),
    );
    request.runtime = SupervisorRuntime::Codex;
    let grok = fixture_runtime_executable(plans.path(), "grok-bin");
    if matches!(
        case,
        IdentityReceiptCase::Grok
            | IdentityReceiptCase::GrokModelOnly
            | IdentityReceiptCase::LegacyGrok
    ) {
        request
            .additional_runtime_executables
            .push(HeldOutAdditionalRuntimeBinding {
                runtime: SupervisorRuntime::Grok,
                executable: grok.clone(),
            });
    }
    let _runtime_bindings = (matches!(
        case,
        IdentityReceiptCase::Grok
            | IdentityReceiptCase::GrokModelOnly
            | IdentityReceiptCase::LegacyGrok
    ))
    .then(|| {
        crate::supervise::bind_explicit_runtime_executables(
            &request.source.source_repo,
            &crate::orchestrator::RunId::new("held-out-runtime-binding-preflight").unwrap(),
            SupervisorRuntime::Codex,
            &request.runtime_executable,
            &[(SupervisorRuntime::Grok, grok)],
        )
        .unwrap()
    });
    let mut calls = 0;
    let results = super::super::executed_experiment::run_held_out_real_provider_experiment_with_dispatch(
        &manifest, request, &artifact_repo, |options, _, _| {
            calls += 1;
            let plan: SupervisorPlan = serde_json::from_slice(&fs::read(&options.plan_file)?).unwrap();
            let mut writer = ArtifactRunWriter::reserve(&options.repo, RunArtifactFamily::Supervise, options.run_id.clone(), "synthetic-identity-test")?;
            let mut tamper_path = None;
            for (role, selection) in &plan.role_models {
                if !matches!(role, AgentRole::Worker | AgentRole::Auditor) {
                    continue; // The direct Worker pilot does not invoke every declared role.
                }
                let worker = *role == AgentRole::Worker;
                let runtime = if worker { plan.assignments[0].runtime.unwrap() } else { options.runtime };
                let attempts = if worker && case == IdentityReceiptCase::UnknownRetry { 2 } else { 1 };
                for attempt in 1..=attempts {
                    let path = format!("logs/{}.attempt-{attempt}.summary.json", role.as_str());
                    let observed_model = if worker && case == IdentityReceiptCase::ServedMismatch { "other-model" } else { selection.model.as_deref().unwrap() };
                    let mut summary = json!({
                        "codex_parent_evidence": {
                            "codex_version":"0.162.0", "thread_id":format!("thread-{}-{attempt}", role.as_str()),
                            "requested_model":selection.model, "requested_effort":selection.reasoning_effort,
                            "rollout_model":"unknown", "rollout_effort":"unknown",
                            "observed_model":{"known":observed_model}, "observed_effort":{"known":"xhigh"},
                            "server_rerouted_model":null, "model_mismatch":false,
                            "turn_usage":{"status":"known","input_tokens":10,"output_tokens":4,"cached_input_tokens":0,"reasoning_output_tokens":1},
                            "resolution_status":"complete"
                        }
                    });
                    if case == IdentityReceiptCase::Exec {
                        summary["codex_parent_evidence"]["rollout_model"] = json!({"known":observed_model});
                        summary["codex_parent_evidence"]["rollout_effort"] = json!({"known":"xhigh"});
                    }
                    if worker && case == IdentityReceiptCase::RequestedMismatch {
                        summary["codex_parent_evidence"]["requested_effort"] = json!("low");
                    }
                    if worker && case == IdentityReceiptCase::EffortMismatch {
                        summary["codex_parent_evidence"]["observed_effort"] = json!({"known":"low"});
                    }
                    if matches!(case, IdentityReceiptCase::LegacySummary | IdentityReceiptCase::RequestedSummary | IdentityReceiptCase::ProviderReported) {
                        summary["runtime_identity"] = json!({
                            "requested_model":selection.model, "requested_effort":selection.reasoning_effort,
                            "model":observed_model, "effort":"xhigh"
                        });
                        if case != IdentityReceiptCase::LegacySummary {
                            let basis = if case == IdentityReceiptCase::ProviderReported { "provider_reported" } else { "requested" };
                            summary["runtime_identity"]["model_basis"] = json!(basis);
                            summary["runtime_identity"]["effort_basis"] = json!(basis);
                        }
                    }
                    if worker && matches!(case, IdentityReceiptCase::Grok | IdentityReceiptCase::GrokModelOnly | IdentityReceiptCase::LegacyGrok) {
                        summary = json!({"runtime_identity":{
                            "requested_model":selection.model,"requested_effort":selection.reasoning_effort,
                            "model":"grok-4.6-build","effort":null,
                            "model_basis":"provider_reported","effort_basis":"requested"
                        }});
                        if case == IdentityReceiptCase::LegacyGrok {
                            summary["runtime_identity"].as_object_mut().unwrap().remove("model_basis");
                            summary["runtime_identity"].as_object_mut().unwrap().remove("effort_basis");
                        }
                        if case == IdentityReceiptCase::GrokModelOnly {
                            summary["runtime_identity"]["effort_basis"] = serde_json::Value::Null;
                        }
                    }
                    if (worker && case == IdentityReceiptCase::LabelsOnly) || attempt == 2 {
                        summary = json!({"models":[selection.model],"model":selection.model,"reasoning_effort":"xhigh"});
                    }
                    let bytes = serde_json::to_vec(&summary)?;
                    if !(worker && case == IdentityReceiptCase::MissingSummary) {
                        writer.write_bytes(&path, &bytes, ArtifactFileDisposition::PrivateEvidence)?;
                    }
                    if !(worker && case == IdentityReceiptCase::Missing) {
                        let receipt = json!({
                            "version":1,
                            "binding":{
                                "run_id":if worker && case == IdentityReceiptCase::WrongRun { "another-run" } else { options.run_id.as_str() },
                                "task_id":role.as_str(), "parent":null, "attempt":attempt,
                                "role":if worker && case == IdentityReceiptCase::WrongRole { "auditor" } else { role.as_str() },
                                "runtime":if worker && case == IdentityReceiptCase::WrongRuntime { SupervisorRuntime::Grok } else { runtime },
                                "command_summary":path
                            },
                            "command_summary_sha256":if worker && case == IdentityReceiptCase::SummaryMismatch { "0".repeat(64) } else { sha256_hex(&bytes) }, "target_launch_attempted":true,
                            "target_process_tree":{"status":"unknown"}, "target_side_effects":{"status":"unknown"}
                        });
                        writer.write_json(std::path::Path::new(&path).with_extension("target-containment.json"), &receipt, ArtifactFileDisposition::PrivateEvidence)?;
                    }
                    if worker && case == IdentityReceiptCase::Tampered {
                        tamper_path = Some(writer.run_dir().join(path));
                    }
                }
            }
            let mut report: SupervisorFinalReport = serde_json::from_slice(&super::super::executed_measurements::supervisor_final_report_execution_fixture_bytes())?;
            report.run_id = options.run_id;
            if case == IdentityReceiptCase::WrongReportRun {
                report.run_id = crate::orchestrator::RunId::new("another-run").unwrap();
            }
            report.runtime = options.runtime;
            // Deliberately misleading role labels never override native observations.
            report.role_usage.insert(AgentRole::Worker, crate::supervise::RoleUsageReport {
                models: vec!["label-only-model".into()], usage: None, cost_usd: None,
                observation: crate::supervise::RoleUsageObservation::ProcessObserved, unavailable_reason: None,
            });
            let report_path = RunArtifactFamily::Supervise.final_report_relative_path();
            writer.write_json(&report_path, &report, ArtifactFileDisposition::PrivateEvidence)?;
            writer.finalize(&report_path, false)?;
            if let Some(path) = tamper_path { fs::write(path, b"tampered")?; }
            Ok(HeldOutProductionExperimentOutcome {
                report: Ok(report),
                launch: HeldOutProductionLaunchObservation { target_launch_attempted:false, native_runtime_result_captured:false },
            })
        },
    ).unwrap();
    assert!(
        !results.real_provider_executed
            && !results.production_eligible
            && !results.eligible_for_production_economics
            && !results.eligible_to_justify_named_default
    );
    (results, calls)
}

#[test]
#[cfg(target_os = "linux")]
fn authenticated_codex_role_receipts_distinguish_legacy_settings_and_provider_reports() {
    for case in [
        IdentityReceiptCase::AppServer,
        IdentityReceiptCase::Exec,
        IdentityReceiptCase::LegacySummary,
        IdentityReceiptCase::RequestedSummary,
        IdentityReceiptCase::ProviderReported,
    ] {
        let (results, calls) = identity_receipt_experiment(case);
        assert_eq!(calls, 1, "matching identity cannot replace missing usage");
        let run = &results.runs[0];
        let binding = run.profile_binding.as_ref().unwrap();
        let roles = binding
            .applied_role_selections(run.measurements.as_ref().unwrap())
            .unwrap();
        assert_eq!(
            roles.keys().copied().collect::<Vec<_>>(),
            vec![AgentRole::Worker, AgentRole::Auditor]
        );
        for role in [AgentRole::Worker, AgentRole::Auditor] {
            assert_eq!(
                roles[&role],
                (SupervisorRuntime::Codex, "gpt-6.1-sol", Some("xhigh"))
            );
            let role = &binding.roles[&role];
            let reported = case == IdentityReceiptCase::ProviderReported;
            assert_eq!(
                role.observed_model.as_deref(),
                reported.then_some("gpt-6.1-sol")
            );
            assert_eq!(role.observed_effort.as_deref(), reported.then_some("xhigh"));
            let expected = if reported {
                crate::runtime_adapter::IdentityBasis::ProviderReported
            } else {
                crate::runtime_adapter::IdentityBasis::Requested
            };
            assert_eq!(role.model_basis, Some(expected));
            assert_eq!(role.effort_basis, Some(expected));
            assert!(role.unavailable_reason.is_none());
        }
        assert!(binding.roles[&AgentRole::Supervisor]
            .unavailable_reason
            .is_some());
        assert!(results.runs[1]
            .failure
            .as_deref()
            .unwrap()
            .contains("complete process-observed usage is unavailable"));
        assert!(results.observation_pareto_frontier.is_empty());
    }
}

#[test]
#[cfg(target_os = "linux")]
fn authenticated_role_receipts_refuse_mismatch_and_withhold_later_cells() {
    for case in [
        IdentityReceiptCase::ServedMismatch,
        IdentityReceiptCase::EffortMismatch,
        IdentityReceiptCase::RequestedMismatch,
        IdentityReceiptCase::WrongRole,
        IdentityReceiptCase::WrongRuntime,
        IdentityReceiptCase::WrongRun,
        IdentityReceiptCase::WrongReportRun,
    ] {
        let (results, calls) = identity_receipt_experiment(case);
        assert_eq!(calls, 1);
        let role = &results.runs[0].profile_binding.as_ref().unwrap().roles[&AgentRole::Worker];
        assert!(role.observed_model.is_none() && role.observed_effort.is_none());
        assert!(role.unavailable_reason.is_some());
        assert!(results.runs[1]
            .failure
            .as_deref()
            .unwrap()
            .contains("paid cell withheld"));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn authenticated_role_receipts_missing_tampered_or_unknown_retry_stay_unknown() {
    for case in [
        IdentityReceiptCase::Missing,
        IdentityReceiptCase::Tampered,
        IdentityReceiptCase::MissingSummary,
        IdentityReceiptCase::SummaryMismatch,
        IdentityReceiptCase::UnknownRetry,
        IdentityReceiptCase::LabelsOnly,
    ] {
        let (results, calls) = identity_receipt_experiment(case);
        assert_eq!(calls, 1);
        let role = &results.runs[0].profile_binding.as_ref().unwrap().roles[&AgentRole::Worker];
        assert!(role.observed_model.is_none() && role.observed_effort.is_none());
        assert!(role.unavailable_reason.is_some());
        assert!(results.runs[1]
            .failure
            .as_deref()
            .unwrap()
            .contains("paid cell withheld"));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn authenticated_grok_role_receipt_uses_requested_effort_without_claiming_observation() {
    for case in [IdentityReceiptCase::Grok, IdentityReceiptCase::LegacyGrok] {
        let (results, calls) = identity_receipt_experiment(case);
        assert_eq!(calls, 1);
        let run = &results.runs[0];
        let binding = run.profile_binding.as_ref().unwrap();
        let role = &binding.roles[&AgentRole::Worker];
        assert_eq!(role.observed_model.as_deref(), Some("grok-4.6-build"));
        assert!(role.observed_effort.is_none() && role.unavailable_reason.is_none());
        assert_eq!(
            role.effort_basis,
            Some(crate::runtime_adapter::IdentityBasis::Requested)
        );
        assert_eq!(
            binding
                .applied_role_selections(run.measurements.as_ref().unwrap())
                .unwrap()[&AgentRole::Worker],
            (SupervisorRuntime::Grok, "grok-4.6-build", Some("xhigh"))
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn witnessed_grok_model_does_not_fill_unknown_effort_from_the_manifest() {
    let (results, calls) = identity_receipt_experiment(IdentityReceiptCase::GrokModelOnly);
    assert_eq!(calls, 1);
    let binding = results.runs[0].profile_binding.as_ref().unwrap();
    let role = &binding.roles[&AgentRole::Worker];
    assert_eq!(role.observed_model.as_deref(), Some("grok-4.6-build"));
    assert!(role.observed_effort.is_none() && role.effort_basis.is_none());
    assert!(results.runs[1]
        .failure
        .as_deref()
        .unwrap()
        .contains("incomplete launch-bound role identity for worker"));
    assert!(results.observation_pareto_frontier.is_empty());
}
