//! Phase/model capability policy.
//!
//! Capability classification is evidence-backed configuration, not a compile-time
//! slug table. Unknown models have no judgment authority (fail closed).

use super::AgentRole;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
};

/// Capability classes used by phase-aware model selection.
///
/// Ordering is intentional: callers may select a more capable model than
/// required, but never a less capable one. `WeakMechanical` is reserved for
/// enumerated terminal duties, not a general implementation tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelCapabilityClass {
    WeakMechanical,
    GeneralJudgment,
    CriticalJudgment,
}

impl ModelCapabilityClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WeakMechanical => "weak_mechanical",
            Self::GeneralJudgment => "general_judgment",
            Self::CriticalJudgment => "critical_judgment",
        }
    }
}

/// Orchestration phases with materially different judgment requirements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestrationPhase {
    Discovery,
    Triage,
    Planning,
    MechanicalTerminal,
    Implementation,
    ValidationInterpretation,
    Merge,
    GateClassification,
    ReviewAcceptance,
    Audit,
}

impl OrchestrationPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Triage => "triage",
            Self::Planning => "planning",
            Self::MechanicalTerminal => "mechanical_terminal",
            Self::Implementation => "implementation",
            Self::ValidationInterpretation => "validation_interpretation",
            Self::Merge => "merge",
            Self::GateClassification => "gate_classification",
            Self::ReviewAcceptance => "review_acceptance",
            Self::Audit => "audit",
        }
    }

    pub const fn required_model_capability(self) -> ModelCapabilityClass {
        match self {
            Self::MechanicalTerminal => ModelCapabilityClass::WeakMechanical,
            Self::Discovery
            | Self::Triage
            | Self::Planning
            | Self::Implementation
            | Self::ValidationInterpretation
            | Self::Merge => ModelCapabilityClass::GeneralJudgment,
            Self::GateClassification | Self::ReviewAcceptance | Self::Audit => {
                ModelCapabilityClass::CriticalJudgment
            }
        }
    }

    pub const fn hard_excludes_weak_models(self) -> bool {
        !matches!(self, Self::MechanicalTerminal)
    }
}

/// Tracked lite instruction profile for mechanical-terminal weak models.
///
/// Judgment phases never receive this profile. `BudgetAction::Degrade` to a
/// weaker tier may attach it only when the degraded phase already permits
/// [`ModelCapabilityClass::WeakMechanical`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedLiteInstructionProfile {
    pub id: &'static str,
    pub version: u32,
    pub applies_to_phase: OrchestrationPhase,
}

pub const WEAK_MECHANICAL_LITE_PROFILE_ID: &str = "mars-weak-mechanical-lite-v1";
pub const WEAK_MECHANICAL_LITE_PROFILE_VERSION: u32 = 1;

/// Shipped mechanical-only lite profile. Discovery, triage, merge, gate, audit,
/// and review stay hard-excluded.
pub const WEAK_MECHANICAL_LITE_PROFILE: TrackedLiteInstructionProfile =
    TrackedLiteInstructionProfile {
        id: WEAK_MECHANICAL_LITE_PROFILE_ID,
        version: WEAK_MECHANICAL_LITE_PROFILE_VERSION,
        applies_to_phase: OrchestrationPhase::MechanicalTerminal,
    };

const WEAK_MECHANICAL_LITE_PROFILE_BODY: &str = "\
This session uses the weak-mechanical instruction profile.
- Execute only the assigned mechanical steps. Do not invent scope, policy, or extra work.
- Prefer the exact command, path, schema, or helper already named in this prompt.
- One instruction at a time. Do not stack compound judgment.
- If a required helper, schema, path, or command is missing or fails, stop and report the block. Do not fall back to open-ended judgment.
- Discovery, triage, merge, and acceptance decisions are out of scope. Report them upward instead of taking them over.
- Do not relax ownership, journaling, validation, or audit requirements.";

/// Closed list of duties that a constrained weak-model profile may perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MechanicalTerminalDuty {
    ApplyExplicitTextReplacement,
    RunPreselectedCommand,
    FormatPreselectedFiles,
    EnumerateDeclaredArtifacts,
    ValidateAgainstFixedSchema,
}

impl MechanicalTerminalDuty {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApplyExplicitTextReplacement => "apply_explicit_text_replacement",
            Self::RunPreselectedCommand => "run_preselected_command",
            Self::FormatPreselectedFiles => "format_preselected_files",
            Self::EnumerateDeclaredArtifacts => "enumerate_declared_artifacts",
            Self::ValidateAgainstFixedSchema => "validate_against_fixed_schema",
        }
    }
}

/// Auditable result of a successful phase/model policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseModelPolicyDecision {
    pub role: AgentRole,
    pub phase: OrchestrationPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanical_duty: Option<MechanicalTerminalDuty>,
    pub selected_capability: ModelCapabilityClass,
    pub required_capability: ModelCapabilityClass,
    pub weak_model_permitted: bool,
}

/// One evidence-backed model row in a capability policy.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilityEvidence {
    pub model: String,
    pub capability: ModelCapabilityClass,
    #[serde(default = "default_true")]
    pub eligible: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub as_of: String,
}

const fn default_true() -> bool {
    true
}

/// Versioned, operator-supplied capability policy.
///
/// Unknown slugs are not guessed. A model must have an eligible row before it
/// can receive judgment authority.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilityPolicy {
    pub id: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    pub models: Vec<ModelCapabilityEvidence>,
}

impl ModelCapabilityPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            bail!("model capability policy id cannot be empty");
        }
        if self.version == 0 {
            bail!("model capability policy version must be greater than zero");
        }
        let mut seen = BTreeMap::new();
        for entry in &self.models {
            let model = entry.model.trim();
            if model.is_empty() || model != entry.model {
                bail!("model capability policy entries must use non-empty trimmed slugs");
            }
            if seen.insert(model, ()).is_some() {
                bail!("model capability policy repeats model '{model}'");
            }
        }
        Ok(())
    }

    pub fn content_hash(&self) -> Result<String> {
        let payload = serde_json::to_vec(self).context("failed to serialize capability policy")?;
        Ok(crate::artifacts::state_auth::sha256_hex(&payload))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let policy: Self =
            serde_json::from_slice(bytes).context("model capability policy is not valid JSON")?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn lookup(&self, model: &str) -> Option<&ModelCapabilityEvidence> {
        self.models.iter().find(|entry| entry.model == model)
    }

    /// Eligible capability for `model` from this static/overlay table.
    ///
    /// This lookup does not consult measured catalog/evidence. Callers that
    /// grant judgment authority must go through
    /// [`validate_known_judgment_role_model`], which fail-closes when this
    /// table would override a dated ineligibility.
    pub fn capability_for(&self, model: &str) -> Option<ModelCapabilityClass> {
        self.lookup(model)
            .and_then(|entry| entry.eligible.then_some(entry.capability))
    }
}

/// Shipped capability history plus the 2026-10-22 owner baseline for gpt-6.1-sol.
///
/// This table is fallback-only when no measured catalog/evidence prior exists
/// for a slug. It must not authorize a model that dated evidence marks
/// ineligible. Runtime selection separately requires gpt-6.1-sol for every
/// Codex role. The historical `gpt-5.6-sol` is the judgment/planner tier. `gpt-5.6-luna` is a
/// capable worker for tightly specified leaves, not a weak-mechanical-only
/// model. `gpt-5.6-terra` is recorded as ineligible: weaker than luna on
/// agentic coding and more expensive per solved task.
pub fn default_model_capability_policy() -> ModelCapabilityPolicy {
    ModelCapabilityPolicy::from_json(include_bytes!("../selection/data/model-capabilities.json"))
        .expect("bundled dated model capability data must validate")
}

/// Shipped prohibitions cannot be relaxed by advertisements or input priors.
pub(crate) fn model_is_policy_prohibited(model: &str) -> bool {
    static POLICY: OnceLock<ModelCapabilityPolicy> = OnceLock::new();
    POLICY
        .get_or_init(default_model_capability_policy)
        .lookup(model)
        .is_some_and(|entry| !entry.eligible)
}

#[derive(Default)]
struct InstalledPolicyOverlays {
    next_id: u64,
    overlays: BTreeMap<u64, ModelCapabilityPolicy>,
}

fn installed_policy() -> &'static Mutex<InstalledPolicyOverlays> {
    static POLICY: OnceLock<Mutex<InstalledPolicyOverlays>> = OnceLock::new();
    POLICY.get_or_init(|| Mutex::new(InstalledPolicyOverlays::default()))
}

fn merge_capability_overlay(base: &mut ModelCapabilityPolicy, overlay: &ModelCapabilityPolicy) {
    for entry in &overlay.models {
        base.models.retain(|existing| existing.model != entry.model);
        base.models.push(entry.clone());
    }
    if !overlay.id.trim().is_empty() {
        base.id = overlay.id.clone();
    }
    if overlay.version > 0 {
        base.version = overlay.version;
    }
    if !overlay.source.is_empty() {
        base.source = overlay.source.clone();
    }
}

pub fn current_model_capability_policy() -> ModelCapabilityPolicy {
    if let Some(policy) = super::prior_input::current_capability_policy() {
        return policy;
    }
    let mut policy = default_model_capability_policy();
    if let Ok(guard) = installed_policy().lock() {
        for overlay in guard.overlays.values() {
            merge_capability_overlay(&mut policy, overlay);
        }
    }
    policy
}

pub fn install_model_capability_policy(
    policy: ModelCapabilityPolicy,
) -> Result<InstalledModelCapabilityPolicy> {
    policy.validate()?;
    let mut guard = installed_policy()
        .lock()
        .expect("model capability policy lock");
    let id = guard.next_id;
    guard.next_id = guard.next_id.saturating_add(1);
    guard.overlays.insert(id, policy);
    Ok(InstalledModelCapabilityPolicy { id })
}

/// Removes this install's overlay when dropped.
///
/// Overlays are merged onto the shipped default by install id, not by replacing a
/// single process-global policy. Concurrent test fixtures therefore cannot wipe
/// each other by restoring `None`.
pub struct InstalledModelCapabilityPolicy {
    id: u64,
}

impl Drop for InstalledModelCapabilityPolicy {
    fn drop(&mut self) {
        if let Ok(mut guard) = installed_policy().lock() {
            guard.overlays.remove(&self.id);
        }
    }
}

pub fn trusted_model_capability(model: &str) -> Option<ModelCapabilityClass> {
    current_model_capability_policy().capability_for(model)
}

pub const fn role_minimum_model_capability(role: AgentRole) -> ModelCapabilityClass {
    match role {
        AgentRole::Supervisor | AgentRole::ChildOrchestrator | AgentRole::Researcher => {
            ModelCapabilityClass::GeneralJudgment
        }
        AgentRole::Worker => ModelCapabilityClass::WeakMechanical,
        AgentRole::GateClassifier | AgentRole::Auditor => ModelCapabilityClass::CriticalJudgment,
    }
}

pub fn role_default_phase(role: AgentRole) -> Option<OrchestrationPhase> {
    match role {
        AgentRole::Supervisor | AgentRole::Researcher => Some(OrchestrationPhase::Planning),
        AgentRole::ChildOrchestrator => Some(OrchestrationPhase::Implementation),
        AgentRole::Worker => None,
        AgentRole::GateClassifier => Some(OrchestrationPhase::GateClassification),
        AgentRole::Auditor => Some(OrchestrationPhase::Audit),
    }
}

/// Validate an explicit phase/model binding before dispatch or budget
/// degradation.
pub fn validate_phase_model_binding(
    role: AgentRole,
    phase: OrchestrationPhase,
    mechanical_duty: Option<MechanicalTerminalDuty>,
    selected_capability: ModelCapabilityClass,
) -> Result<PhaseModelPolicyDecision> {
    match (phase, mechanical_duty) {
        (OrchestrationPhase::MechanicalTerminal, None) => {
            bail!("mechanical_terminal phase requires an enumerated mechanical duty")
        }
        (OrchestrationPhase::MechanicalTerminal, Some(_)) => {}
        (_, Some(_)) => {
            bail!("mechanical duties may only be bound to the mechanical_terminal phase")
        }
        (_, None) => {}
    }

    let phase_requirement = phase.required_model_capability();
    let role_requirement = role.minimum_model_capability();
    let required_capability = phase_requirement.max(role_requirement);
    let weak_model_permitted = role == AgentRole::Worker
        && phase == OrchestrationPhase::MechanicalTerminal
        && mechanical_duty.is_some();

    if selected_capability == ModelCapabilityClass::WeakMechanical && !weak_model_permitted {
        bail!(
            "weak-model binding is forbidden for role '{}' in phase '{}'; only enumerated mechanical terminal worker duties are eligible",
            role.as_str(),
            phase.as_str()
        );
    }
    if selected_capability < required_capability {
        bail!(
            "model capability '{selected}' is below the '{required}' floor for role '{}' in phase '{}'",
            role.as_str(),
            phase.as_str(),
            selected = selected_capability.as_str(),
            required = required_capability.as_str(),
        );
    }

    Ok(PhaseModelPolicyDecision {
        role,
        phase,
        mechanical_duty,
        selected_capability,
        required_capability,
        weak_model_permitted,
    })
}

/// Budget degradation uses the same fail-closed phase policy as initial model
/// binding.
pub fn validate_budget_model_degradation(
    role: AgentRole,
    phase: OrchestrationPhase,
    mechanical_duty: Option<MechanicalTerminalDuty>,
    target_capability: ModelCapabilityClass,
) -> Result<PhaseModelPolicyDecision> {
    validate_phase_model_binding(role, phase, mechanical_duty, target_capability).with_context(
        || {
            format!(
                "budget model degradation is not permitted for role '{}' in phase '{}'",
                role.as_str(),
                phase.as_str()
            )
        },
    )
}

fn recorded_model_capability_class(model: &str) -> Option<ModelCapabilityClass> {
    current_model_capability_policy()
        .lookup(model)
        .map(|entry| entry.capability)
}

/// Whether `phase` may ever receive the tracked lite instruction profile.
pub const fn phase_permits_lite_instruction_profile(phase: OrchestrationPhase) -> bool {
    !phase.hard_excludes_weak_models()
        && matches!(
            WEAK_MECHANICAL_LITE_PROFILE.applies_to_phase,
            OrchestrationPhase::MechanicalTerminal
        )
        && matches!(phase, OrchestrationPhase::MechanicalTerminal)
}

/// Attach the tracked lite profile only for Worker + MechanicalTerminal when
/// the selected model is recorded [`ModelCapabilityClass::WeakMechanical`].
pub fn lite_instruction_profile_applies(
    role: AgentRole,
    phase: OrchestrationPhase,
    model: Option<&str>,
) -> bool {
    role == AgentRole::Worker
        && phase_permits_lite_instruction_profile(phase)
        && matches!(
            model.and_then(recorded_model_capability_class),
            Some(ModelCapabilityClass::WeakMechanical)
        )
}

/// `BudgetAction::Degrade` to a weaker tier may apply the lite profile only
/// to phases that already allow `WeakMechanical`. Judgment phases stay
/// hard-excluded even when the degrade target is a weaker capability.
pub fn budget_degrade_attaches_lite_instruction_profile(
    role: AgentRole,
    phase: OrchestrationPhase,
    mechanical_duty: Option<MechanicalTerminalDuty>,
    target_capability: ModelCapabilityClass,
) -> bool {
    if !phase_permits_lite_instruction_profile(phase) {
        return false;
    }
    match validate_budget_model_degradation(role, phase, mechanical_duty, target_capability) {
        Ok(decision) => {
            decision.weak_model_permitted
                && target_capability == ModelCapabilityClass::WeakMechanical
        }
        Err(_) => false,
    }
}

/// Render the tracked lite profile section. Callers must gate with
/// [`lite_instruction_profile_applies`] so judgment phases never receive it.
pub fn render_mechanical_lite_instruction_profile_section() -> String {
    format!(
        "\nINSTRUCTION_PROFILE: {}\nReason: low_tier_capability\n\n{}\n",
        WEAK_MECHANICAL_LITE_PROFILE.id, WEAK_MECHANICAL_LITE_PROFILE_BODY
    )
}

/// Authorize the model that a catalog resolution actually selected.
///
/// A concrete resolved slug must have trusted capability evidence. Runtime-default
/// selection (`None` after a real-runtime fallback) is not evidence. Fake
/// configurations may keep configured evidence: an explicit local fake harness
/// claims no provider model, and a trusted configured slug remains evidence even
/// when the fake catalog does not expose it.
pub fn authorize_resolved_judgment_model(
    role: AgentRole,
    configured_model: Option<&str>,
    resolved_model: Option<&str>,
    observation: super::ModelResolutionObservation,
    runtime: super::SupervisorRuntime,
) -> Result<()> {
    if let Some(model) = resolved_model {
        return validate_known_judgment_role_model(role, Some(model));
    }
    match (runtime, observation) {
        // An explicitly fake, model-less selection is deterministic simulation,
        // including the catalog's empty-candidate PreferredModel resolution.
        // Configured and resolved slugs still take the capability checks.
        (
            super::SupervisorRuntime::Fake,
            super::ModelResolutionObservation::PreferredModel
            | super::ModelResolutionObservation::RuntimeDefault,
        ) if configured_model.is_none() => Ok(()),
        (
            super::SupervisorRuntime::Fake,
            super::ModelResolutionObservation::LocalDeterministicFake,
        ) => Ok(()),
        (super::SupervisorRuntime::Fake, _) => {
            validate_known_judgment_role_model(role, configured_model)
        }
        _ => validate_known_judgment_role_model(role, None),
    }
}

/// Whether the capability table records `model` as [`ModelCapabilityClass::WeakMechanical`].
///
/// This includes ineligible shipped rows such as terra. Executor bind uses it to
/// close the adapter skip without treating unclassified adapter slugs (Grok
/// `grok-4.6`) as mechanical.
pub fn recorded_model_is_weak_mechanical(model: &str) -> bool {
    // A historical tier is a recommendation, not a physical adapter constraint.
    if crate::selection::routing_policy::current_routing_policy().is_some() {
        return false;
    }
    matches!(
        recorded_model_capability_class(model),
        Some(ModelCapabilityClass::WeakMechanical)
    )
}

/// Authorize a catalog-resolved slug at an actual executor bind.
///
/// [`ModelCapabilityClass::WeakMechanical`] requires Worker + MechanicalTerminal
/// + an enumerated [`MechanicalTerminalDuty`]. Missing duty stays fail-closed.
///
/// Non-weak models keep [`validate_known_judgment_role_model`].
pub fn authorize_resolved_executor_model(
    role: AgentRole,
    configured_model: Option<&str>,
    resolved_model: Option<&str>,
    observation: super::ModelResolutionObservation,
    runtime: super::SupervisorRuntime,
    mechanical_duty: Option<MechanicalTerminalDuty>,
) -> Result<()> {
    if let Some(model) = resolved_model {
        return authorize_known_executor_role_model(role, Some(model), mechanical_duty);
    }
    match (runtime, observation) {
        // The CLI fake runtime has no provider model to authorize. Admit only
        // resolved, model-less simulation; never infer real-runtime authority.
        (
            super::SupervisorRuntime::Fake,
            super::ModelResolutionObservation::PreferredModel
            | super::ModelResolutionObservation::RuntimeDefault,
        ) if configured_model.is_none() => Ok(()),
        (
            super::SupervisorRuntime::Fake,
            super::ModelResolutionObservation::LocalDeterministicFake,
        ) => Ok(()),
        (super::SupervisorRuntime::Fake, _) => {
            authorize_known_executor_role_model(role, configured_model, mechanical_duty)
        }
        _ => authorize_known_executor_role_model(role, None, mechanical_duty),
    }
}

/// Fail-closed executor authority for a concrete role/model/duty triple.
pub fn authorize_known_executor_role_model(
    role: AgentRole,
    model: Option<&str>,
    mechanical_duty: Option<MechanicalTerminalDuty>,
) -> Result<()> {
    let Some(model) = model else {
        bail!(
            "role '{}' resolved without an authoritative trusted model identity; runtime-default model selection is not capability evidence",
            role.as_str()
        );
    };
    if crate::selection::routing_policy::current_routing_policy().is_some() {
        return crate::selection::routing_policy::validate_selected_model(role.as_str(), model);
    }
    reject_static_tier_override_of_measured(role, model)?;
    let Some(capability) = trusted_model_capability(model) else {
        bail!("model '{model}' has no trusted capability policy");
    };
    if capability == ModelCapabilityClass::WeakMechanical {
        let Some(duty) = mechanical_duty else {
            bail!(
                "real-runtime weak_mechanical Worker model '{model}' is unavailable: no trusted typed planner/runtime authority or exact-operation executor exists"
            );
        };
        validate_phase_model_binding(
            role,
            OrchestrationPhase::MechanicalTerminal,
            Some(duty),
            capability,
        )
        .map(|_| ())
        .with_context(|| {
            format!(
                "policy model '{model}' does not satisfy role '{}' mechanical-terminal executor binding",
                role.as_str()
            )
        })?;
        return Ok(());
    }
    validate_known_judgment_role_model(role, Some(model))
}

fn authority_role_for(role: AgentRole) -> crate::selection::AuthorityRole {
    match role {
        AgentRole::Supervisor => crate::selection::AuthorityRole::AcceptanceGate,
        AgentRole::ChildOrchestrator => crate::selection::AuthorityRole::Delegating,
        AgentRole::Worker | AgentRole::Researcher => crate::selection::AuthorityRole::TerminalLeaf,
        AgentRole::GateClassifier => crate::selection::AuthorityRole::FailureClassification,
        AgentRole::Auditor => crate::selection::AuthorityRole::ReviewAuditor,
    }
}

fn reject_static_tier_override_of_measured(role: AgentRole, model: &str) -> Result<()> {
    let eligibility = super::prior_input::current_measured_authority_eligibility(model, authority_role_for(role))
        .map_err(|error| {
            anyhow!(
                "measured catalog/evidence eligibility could not be loaded for model '{model}': {error}"
            )
        })?;
    match eligibility {
        crate::selection::MeasuredAuthorityEligibility::Ineligible { reason } => {
            bail!(
                "model '{model}' is ineligible by measured catalog/evidence for role '{}': {reason}; static capability tier cannot override measured eligibility",
                role.as_str()
            );
        }
        crate::selection::MeasuredAuthorityEligibility::Eligible
        | crate::selection::MeasuredAuthorityEligibility::NoDatedEvidence => Ok(()),
    }
}

/// Fail-closed authority check for a resolved role/model pair.
///
/// Missing model identity and unknown/ineligible slugs cannot grant judgment
/// authority. Measured catalog/evidence ineligibility wins over a static tier
/// row. The static table remains fallback only when no dated prior exists.
/// Workers are not granted weak-mechanical authority here; that requires a
/// typed mechanical-terminal executor bind
/// ([`authorize_known_executor_role_model`]) with an enumerated duty.
pub fn validate_known_judgment_role_model(role: AgentRole, model: Option<&str>) -> Result<()> {
    let Some(model) = model else {
        bail!(
            "role '{}' resolved without an authoritative trusted model identity; runtime-default model selection is not capability evidence",
            role.as_str()
        );
    };
    if crate::selection::routing_policy::current_routing_policy().is_some() {
        return crate::selection::routing_policy::validate_selected_model(role.as_str(), model);
    }
    reject_static_tier_override_of_measured(role, model)?;
    let Some(capability) = trusted_model_capability(model) else {
        bail!("model '{model}' has no trusted capability policy");
    };
    let Some(phase) = role_default_phase(role) else {
        if capability == ModelCapabilityClass::WeakMechanical {
            bail!(
                "real-runtime weak_mechanical Worker model '{model}' is unavailable: no trusted typed planner/runtime authority or exact-operation executor exists"
            );
        }
        return Ok(());
    };
    validate_phase_model_binding(role, phase, None, capability)
        .map(|_| ())
        .with_context(|| {
            format!(
                "policy model '{}' does not satisfy role '{}' judgment floor",
                model,
                role.as_str()
            )
        })
}

/// Whether `model` is an eligible degrade target for `role`.
pub fn model_is_eligible_degrade_target(role: AgentRole, model: &str) -> bool {
    validate_known_judgment_role_model(role, Some(model)).is_ok()
}

#[cfg(test)]
pub fn install_test_fixture_models(
    models: &[(&str, ModelCapabilityClass)],
) -> Result<InstalledModelCapabilityPolicy> {
    let mut policy = default_model_capability_policy();
    policy.id = "mars-test-fixture-capability-v1".to_string();
    policy.source = "test fixture overlay; not production evidence".to_string();
    for (model, capability) in models {
        policy.models.retain(|entry| entry.model != *model);
        policy.models.push(ModelCapabilityEvidence {
            model: (*model).to_string(),
            capability: *capability,
            eligible: true,
            evidence: "test fixture model; expresses pricing/degrade intent without colliding with shipped slugs".to_string(),
            as_of: "test".to_string(),
        });
    }
    install_model_capability_policy(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervise::{ModelResolutionObservation, SupervisorRuntime, BALANCED_PROFILE_MODEL};

    #[test]
    fn default_policy_ranks_luna_above_ineligible_terra() {
        let policy = default_model_capability_policy();
        policy.validate().expect("default policy");
        assert_eq!(
            policy.capability_for("gpt-5.6-sol"),
            Some(ModelCapabilityClass::CriticalJudgment)
        );
        assert_eq!(
            policy.capability_for("gpt-5.6-luna"),
            Some(ModelCapabilityClass::GeneralJudgment)
        );
        assert_eq!(policy.capability_for("gpt-5.6-terra"), None);
        assert!(policy
            .lookup("gpt-5.6-terra")
            .is_some_and(|entry| !entry.eligible));
        assert_eq!(policy.capability_for("unknown-model"), None);
        assert!(!policy.content_hash().expect("hash").is_empty());
    }

    #[test]
    fn unknown_and_ineligible_models_fail_closed_for_judgment_roles() {
        let error =
            validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("priced-model"))
                .expect_err("unknown model");
        assert!(error
            .to_string()
            .contains("has no trusted capability policy"));

        let terra =
            validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("gpt-5.6-terra"))
                .expect_err("ineligible terra");
        let terra_message = terra.to_string();
        assert!(
            terra_message.contains("static capability tier cannot override measured eligibility")
                || terra_message.contains("has no trusted capability policy"),
            "{terra_message}"
        );

        let luna_child =
            validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("gpt-5.6-luna"))
                .expect_err("luna measured evidence forbids delegating judgment");
        assert!(luna_child
            .to_string()
            .contains("static capability tier cannot override measured eligibility"));
        validate_known_judgment_role_model(AgentRole::Worker, Some("gpt-5.6-luna"))
            .expect("luna remains a measured leaf worker");
        validate_known_judgment_role_model(AgentRole::Auditor, Some("gpt-5.6-sol"))
            .expect("sol is critical judgment");
        let auditor_luna =
            validate_known_judgment_role_model(AgentRole::Auditor, Some("gpt-5.6-luna"))
                .expect_err("luna is below auditor floor");
        let auditor_message = auditor_luna.to_string();
        assert!(
            auditor_message.contains("static capability tier cannot override measured eligibility")
                || auditor_message.contains("judgment floor"),
            "{auditor_message}"
        );
    }

    #[test]
    fn static_tier_cannot_override_measured_ineligibility() {
        let policy = default_model_capability_policy();
        assert_eq!(
            policy.capability_for("gpt-5.6-luna"),
            Some(ModelCapabilityClass::GeneralJudgment),
            "static table remains as fallback classification"
        );
        let error =
            validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("gpt-5.6-luna"))
                .expect_err("static GeneralJudgment must not authorize luna for delegating");
        assert!(error
            .to_string()
            .contains("static capability tier cannot override measured eligibility"));

        let overlay = install_model_capability_policy(ModelCapabilityPolicy {
            id: "mars-test-terra-override-v1".to_string(),
            version: 1,
            source: "test overlay that tries to revive a measured-ineligible slug".to_string(),
            models: vec![ModelCapabilityEvidence {
                model: "gpt-5.6-terra".to_string(),
                capability: ModelCapabilityClass::CriticalJudgment,
                eligible: true,
                evidence: "overlay must not beat measured prohibition".to_string(),
                as_of: "test".to_string(),
            }],
        })
        .expect("install contradictory overlay");
        assert_eq!(
            current_model_capability_policy().capability_for("gpt-5.6-terra"),
            Some(ModelCapabilityClass::CriticalJudgment)
        );
        let terra =
            validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("gpt-5.6-terra"))
                .expect_err("overlay cannot revive measured-ineligible terra");
        assert!(terra
            .to_string()
            .contains("static capability tier cannot override measured eligibility"));
        drop(overlay);
    }

    #[test]
    fn weak_models_cannot_take_judgment_phases() {
        let error = validate_phase_model_binding(
            AgentRole::ChildOrchestrator,
            OrchestrationPhase::Implementation,
            None,
            ModelCapabilityClass::WeakMechanical,
        )
        .expect_err("weak child");
        assert!(error
            .to_string()
            .contains("weak-model binding is forbidden"));

        validate_phase_model_binding(
            AgentRole::Worker,
            OrchestrationPhase::MechanicalTerminal,
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
            ModelCapabilityClass::WeakMechanical,
        )
        .expect("enumerated mechanical worker duty");

        validate_budget_model_degradation(
            AgentRole::Auditor,
            OrchestrationPhase::Audit,
            None,
            ModelCapabilityClass::GeneralJudgment,
        )
        .expect_err("auditor cannot degrade below critical");

        for phase in [
            OrchestrationPhase::Discovery,
            OrchestrationPhase::Triage,
            OrchestrationPhase::Planning,
            OrchestrationPhase::Implementation,
            OrchestrationPhase::ValidationInterpretation,
            OrchestrationPhase::Merge,
            OrchestrationPhase::GateClassification,
            OrchestrationPhase::ReviewAcceptance,
            OrchestrationPhase::Audit,
        ] {
            assert!(
                phase.hard_excludes_weak_models(),
                "{} must stay hard-excluded",
                phase.as_str()
            );
            assert!(!phase_permits_lite_instruction_profile(phase));
            assert!(!lite_instruction_profile_applies(
                AgentRole::Worker,
                phase,
                Some(BALANCED_PROFILE_MODEL),
            ));
            assert!(!budget_degrade_attaches_lite_instruction_profile(
                AgentRole::Worker,
                phase,
                Some(MechanicalTerminalDuty::RunPreselectedCommand),
                ModelCapabilityClass::WeakMechanical,
            ));
            assert!(validate_phase_model_binding(
                AgentRole::Worker,
                phase,
                None,
                ModelCapabilityClass::WeakMechanical,
            )
            .is_err());
            assert!(validate_known_judgment_role_model(
                AgentRole::ChildOrchestrator,
                Some("unknown-local-model"),
            )
            .is_err());
        }
    }

    #[test]
    fn lite_profile_is_mechanical_terminal_only_including_after_budget_degrade() {
        assert_eq!(
            WEAK_MECHANICAL_LITE_PROFILE.applies_to_phase,
            OrchestrationPhase::MechanicalTerminal
        );
        assert_eq!(
            WEAK_MECHANICAL_LITE_PROFILE.id,
            "mars-weak-mechanical-lite-v1"
        );
        assert!(phase_permits_lite_instruction_profile(
            OrchestrationPhase::MechanicalTerminal
        ));
        assert!(lite_instruction_profile_applies(
            AgentRole::Worker,
            OrchestrationPhase::MechanicalTerminal,
            Some(BALANCED_PROFILE_MODEL),
        ));
        assert!(!lite_instruction_profile_applies(
            AgentRole::Worker,
            OrchestrationPhase::MechanicalTerminal,
            Some("unknown-local-model"),
        ));
        assert!(!lite_instruction_profile_applies(
            AgentRole::Auditor,
            OrchestrationPhase::MechanicalTerminal,
            Some(BALANCED_PROFILE_MODEL),
        ));
        assert!(budget_degrade_attaches_lite_instruction_profile(
            AgentRole::Worker,
            OrchestrationPhase::MechanicalTerminal,
            Some(MechanicalTerminalDuty::ValidateAgainstFixedSchema),
            ModelCapabilityClass::WeakMechanical,
        ));
        assert!(!budget_degrade_attaches_lite_instruction_profile(
            AgentRole::Auditor,
            OrchestrationPhase::Audit,
            None,
            ModelCapabilityClass::WeakMechanical,
        ));
        assert!(!budget_degrade_attaches_lite_instruction_profile(
            AgentRole::ChildOrchestrator,
            OrchestrationPhase::Implementation,
            None,
            ModelCapabilityClass::GeneralJudgment,
        ));
        let section = render_mechanical_lite_instruction_profile_section();
        assert!(section.contains("INSTRUCTION_PROFILE: mars-weak-mechanical-lite-v1"));
        assert!(section.contains("stop and report the block"));
        assert!(
            section.contains("Discovery, triage, merge, and acceptance decisions are out of scope")
        );
    }

    #[test]
    fn fixture_overlay_restores_previous_policy() {
        let probe = "policy-restore-probe-model";
        let _guard = install_test_fixture_models(&[(probe, ModelCapabilityClass::GeneralJudgment)])
            .expect("install fixture");
        validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some(probe))
            .expect("fixture model is authorized");
        drop(_guard);
        validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some(probe))
            .expect_err("overlay must not leak");
    }

    #[test]
    fn concurrent_fixture_overlays_do_not_wipe_each_other() {
        let first = install_test_fixture_models(&[(
            "overlay-a-model",
            ModelCapabilityClass::GeneralJudgment,
        )])
        .expect("install first overlay");
        let second = install_test_fixture_models(&[(
            "overlay-b-model",
            ModelCapabilityClass::CriticalJudgment,
        )])
        .expect("install second overlay");
        validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("overlay-a-model"))
            .expect("first overlay remains visible");
        validate_known_judgment_role_model(AgentRole::Auditor, Some("overlay-b-model"))
            .expect("second overlay is visible");
        drop(first);
        validate_known_judgment_role_model(AgentRole::ChildOrchestrator, Some("overlay-a-model"))
            .expect_err("dropped overlay must not leak");
        validate_known_judgment_role_model(AgentRole::Auditor, Some("overlay-b-model"))
            .expect("surviving overlay must outlive a sibling drop");
        drop(second);
        validate_known_judgment_role_model(AgentRole::Auditor, Some("overlay-b-model"))
            .expect_err("second overlay must not leak");
    }

    #[test]
    fn fake_runtime_keeps_configured_evidence_when_slug_is_not_observable() {
        authorize_resolved_judgment_model(
            AgentRole::ChildOrchestrator,
            Some("gpt-5.6-sol"),
            None,
            ModelResolutionObservation::RuntimeDefault,
            SupervisorRuntime::Fake,
        )
        .expect("configured sol remains evidence on the fake runtime");
        authorize_resolved_judgment_model(
            AgentRole::ChildOrchestrator,
            Some("codex-only-model"),
            None,
            ModelResolutionObservation::LocalDeterministicFake,
            SupervisorRuntime::Fake,
        )
        .expect("explicit fake harness claims no provider model");
        authorize_resolved_judgment_model(
            AgentRole::ChildOrchestrator,
            Some("preferred-model"),
            None,
            ModelResolutionObservation::RuntimeDefault,
            SupervisorRuntime::Codex,
        )
        .expect_err("runtime-default on a real runtime is not capability evidence");
        authorize_resolved_judgment_model(
            AgentRole::Auditor,
            Some("unknown-model"),
            Some("unknown-model"),
            ModelResolutionObservation::PreferredModel,
            SupervisorRuntime::Codex,
        )
        .expect_err("unknown resolved slugs stay fail-closed");
    }

    #[test]
    fn model_less_fake_binding_is_resolved_simulation_only() {
        for observation in [
            ModelResolutionObservation::PreferredModel,
            ModelResolutionObservation::RuntimeDefault,
            ModelResolutionObservation::LocalDeterministicFake,
        ] {
            for result in [
                authorize_resolved_executor_model(
                    AgentRole::ChildOrchestrator,
                    None,
                    None,
                    observation,
                    SupervisorRuntime::Fake,
                    None,
                ),
                authorize_resolved_judgment_model(
                    AgentRole::ChildOrchestrator,
                    None,
                    None,
                    observation,
                    SupervisorRuntime::Fake,
                ),
            ] {
                result.expect("explicit model-less fake resolution is simulation");
            }
            for runtime in [
                SupervisorRuntime::Codex,
                SupervisorRuntime::Grok,
                SupervisorRuntime::Cursor,
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::GeminiCli,
                SupervisorRuntime::DeepSeek,
            ] {
                for result in [
                    authorize_resolved_executor_model(
                        AgentRole::ChildOrchestrator,
                        None,
                        None,
                        observation,
                        runtime,
                        None,
                    ),
                    authorize_resolved_judgment_model(
                        AgentRole::ChildOrchestrator,
                        None,
                        None,
                        observation,
                        runtime,
                    ),
                ] {
                    let error = result.expect_err("real runtimes require model identity");
                    assert!(error
                        .to_string()
                        .contains("without an authoritative trusted model identity"));
                }
            }
        }
        for observation in [
            ModelResolutionObservation::NotResolved,
            ModelResolutionObservation::CatalogFallback,
        ] {
            assert!(authorize_resolved_executor_model(
                AgentRole::ChildOrchestrator,
                None,
                None,
                observation,
                SupervisorRuntime::Fake,
                None,
            )
            .is_err());
            assert!(authorize_resolved_judgment_model(
                AgentRole::ChildOrchestrator,
                None,
                None,
                observation,
                SupervisorRuntime::Fake,
            )
            .is_err());
        }
    }

    #[test]
    fn fake_binding_keeps_configured_and_resolved_role_prohibitions() {
        let model = "fixture-fake-bind-weak-mechanical";
        let _guard = install_test_fixture_models(&[(model, ModelCapabilityClass::WeakMechanical)])
            .expect("install mechanical-only fixture");
        for (configured, resolved) in [(Some(model), None), (None, Some(model))] {
            for result in [
                authorize_resolved_executor_model(
                    AgentRole::ChildOrchestrator,
                    configured,
                    resolved,
                    ModelResolutionObservation::RuntimeDefault,
                    SupervisorRuntime::Fake,
                    None,
                ),
                authorize_resolved_judgment_model(
                    AgentRole::ChildOrchestrator,
                    configured,
                    resolved,
                    ModelResolutionObservation::RuntimeDefault,
                    SupervisorRuntime::Fake,
                ),
            ] {
                result.expect_err("fake runtime must not hide a model's role prohibition");
            }
        }
    }

    #[test]
    fn weak_mechanical_executor_requires_typed_duty_and_restores_overlay() {
        assert_eq!(role_default_phase(AgentRole::Worker), None);
        assert!(
            default_model_capability_policy()
                .lookup(BALANCED_PROFILE_MODEL)
                .is_some_and(|entry| {
                    entry.capability == ModelCapabilityClass::WeakMechanical && !entry.eligible
                }),
            "shipped terra row must stay ineligible WeakMechanical"
        );
        assert_eq!(
            default_model_capability_policy()
                .models
                .iter()
                .filter(|entry| entry.model.starts_with("fixture-"))
                .count(),
            0,
            "no shipped fixture WeakMechanical row"
        );

        let fixture = "fixture-weak-mechanical-executor";
        let overlay =
            install_test_fixture_models(&[(fixture, ModelCapabilityClass::WeakMechanical)])
                .expect("install fixture");
        assert!(recorded_model_is_weak_mechanical(fixture));
        let missing_duty =
            authorize_known_executor_role_model(AgentRole::Worker, Some(fixture), None)
                .expect_err("missing duty");
        assert!(
            missing_duty.to_string().contains(
                "no trusted typed planner/runtime authority or exact-operation executor exists"
            ),
            "{missing_duty:#}"
        );
        authorize_known_executor_role_model(
            AgentRole::Worker,
            Some(fixture),
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect("typed duty authorizes the overlay executor");
        let auditor = authorize_known_executor_role_model(
            AgentRole::Auditor,
            Some(fixture),
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect_err("judgment role cannot take WeakMechanical");
        assert!(
            auditor
                .to_string()
                .contains("weak-model binding is forbidden")
                || auditor.to_string().contains("mechanical-terminal executor"),
            "{auditor:#}"
        );
        authorize_known_executor_role_model(AgentRole::Worker, Some("gpt-5.6-luna"), None)
            .expect("general Worker luna remains unchanged");
        let terra = authorize_known_executor_role_model(
            AgentRole::Worker,
            Some(BALANCED_PROFILE_MODEL),
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect_err("terra stays ineligible");
        let terra_message = terra.to_string();
        assert!(
            terra_message.contains("static capability tier cannot override measured eligibility")
                || terra_message.contains("has no trusted capability policy"),
            "{terra_message}"
        );
        drop(overlay);
        authorize_known_executor_role_model(
            AgentRole::Worker,
            Some(fixture),
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect_err("overlay Drop must restore");
        assert!(!recorded_model_is_weak_mechanical(fixture));
        assert_eq!(role_default_phase(AgentRole::Worker), None);
    }
}
