use super::HeldOutRealProviderExperimentRequest;
use crate::{
    evaluation::ExperimentManifest,
    llm::pricing_contract::OperatorPricingContract,
    supervise::{
        self, AgentRole, FrozenHeldOutProductionCallerPlan, SupervisorPlan, SupervisorRuntime,
    },
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::time::SystemTime;

#[derive(Deserialize)]
struct PricingDeclaration {
    pricing_contract: Option<OperatorPricingContract>,
    pricing_plan_id: Option<String>,
}

pub(super) fn admit_paid_comparison(
    manifest: &ExperimentManifest,
    request: &HeldOutRealProviderExperimentRequest,
    frozen: &FrozenHeldOutProductionCallerPlan,
) -> Result<bool> {
    let parent_runtime = request.runtime;
    let explicit_runtime = manifest
        .profiles
        .iter()
        .any(|profile| profile.worker_runtime.is_some());
    // With all overrides omitted, the validated effective plans inherit the same assignment runtime.
    let inherited_runtime = if explicit_runtime {
        parent_runtime
    } else {
        let profile = &manifest.profiles[0];
        let bytes = supervise::materialize_held_out_profile_runtime_caller_plan_in_repo(
            frozen,
            &profile.role_models,
            None,
            Some(&request.source.source_repo),
        )?;
        let plan: SupervisorPlan = serde_json::from_slice(&bytes)?;
        plan.assignments[0].runtime.unwrap_or(parent_runtime)
    };
    if !explicit_runtime && inherited_runtime == parent_runtime {
        return Ok(false);
    }
    require_paid_comparison_coverage(manifest, parent_runtime, inherited_runtime, frozen)?;
    Ok(true)
}

fn require_paid_comparison_coverage(
    manifest: &ExperimentManifest,
    parent_runtime: SupervisorRuntime,
    inherited_runtime: SupervisorRuntime,
    frozen: &FrozenHeldOutProductionCallerPlan,
) -> Result<()> {
    // The caller-plan loader has validated the contract and normalized rate digest.
    let declaration: PricingDeclaration = serde_json::from_slice(&frozen.caller_plan_bytes)?;
    let contract = declaration
        .pricing_contract
        .context("runtime-bound paid comparison requires an operator pricing contract")?;
    let plan_id = declaration
        .pricing_plan_id
        .context("runtime-bound paid comparison requires an explicit pricing_plan_id")?;
    let now = crate::orchestration_event::format_rfc3339_utc(SystemTime::now())?;
    let today = &now[..10];
    if today < contract.effective_date.as_str() || today > contract.valid_through.as_str() {
        bail!("runtime-bound paid comparison pricing contract is expired or not yet effective");
    }

    let mut unsupported = None;
    for profile in &manifest.profiles {
        let worker_runtime = profile.worker_runtime.unwrap_or(inherited_runtime);
        // The direct Worker and its independent Auditor are required for every paid cell.
        for (role, runtime) in [
            (AgentRole::Worker, worker_runtime),
            (AgentRole::Auditor, parent_runtime),
        ] {
            let model = profile
                .role_models
                .get(&role)
                .and_then(|selection| selection.model.as_deref())
                .context("runtime-bound paid comparison requires an explicit role model")?;
            if !contract.scopes.iter().any(|scope| {
                scope.runtime == runtime && scope.model == model && scope.plan_id == plan_id
            }) {
                bail!(
                    "profile '{}' {} has no operator pricing scope for runtime '{}', model '{model}', and pricing_plan_id '{plan_id}'",
                    profile.id,
                    role.as_str(),
                    runtime.as_str(),
                );
            }
            if runtime != SupervisorRuntime::Codex {
                unsupported.get_or_insert((&profile.id, role, runtime, model));
            }
        }
    }

    if let Some((profile, role, runtime, model)) = unsupported {
        bail!(
            "profile '{profile}' {} pricing is unsupported for runtime '{}', model '{model}': held-out evaluation lacks attributable non-Codex cost evidence",
            role.as_str(),
            runtime.as_str(),
        );
    }

    // Accounts are selected inside each supervisor run. A declared scope cannot
    // establish the actual account bound to a future launch.
    bail!("runtime-bound paid comparison cannot verify exact operator pricing coverage for the bound account before dispatch");
}
