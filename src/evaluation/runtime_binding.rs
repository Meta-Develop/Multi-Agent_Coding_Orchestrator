//! Requested cross-runtime interventions and common comparison inputs.
use super::{EvaluationError, ExperimentManifest};
use crate::{
    artifacts::state_auth::sha256_hex,
    runtime_adapter::{effort_matches_request, IdentityBasis},
    supervise::{
        self, AgentRole, RoleUsageObservation, SupervisorRuntime, UnavailableModelFallback,
    },
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldOutComparisonInputs {
    pub manifest_sha256: String,
    pub caller_plan_sha256: String,
    pub common_plan_sha256: String,
    pub effective_plan_sha256: BTreeMap<String, String>,
    pub production_eligible: bool,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedProfileBinding {
    pub comparison_sha256: String,
    pub effective_plan_sha256: String,
    pub roles: BTreeMap<AgentRole, ObservedRoleIdentity>,
}

/// Requested configuration is never treated as provider-resolved identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedRoleIdentity {
    pub requested_runtime: SupervisorRuntime,
    pub requested_model: Option<String>,
    pub requested_effort: Option<String>,
    pub observed_model: Option<String>,
    pub observed_effort: Option<String>,
    #[serde(default)]
    pub model_basis: Option<IdentityBasis>,
    #[serde(default)]
    pub effort_basis: Option<IdentityBasis>,
    pub unavailable_reason: Option<String>,
}

impl ObservedRoleIdentity {
    fn applied_selection(&self) -> Option<(SupervisorRuntime, &str, Option<&str>)> {
        let model = match (self.model_basis, self.observed_model.as_deref()) {
            (Some(IdentityBasis::ProviderReported), Some(model)) if !model.trim().is_empty() => {
                model
            }
            (Some(IdentityBasis::Requested), None)
                if matches!(
                    self.requested_runtime,
                    SupervisorRuntime::Codex | SupervisorRuntime::Cursor
                ) =>
            {
                self.requested_model
                    .as_deref()
                    .filter(|model| !model.trim().is_empty())?
            }
            _ => return None,
        };
        let effort = match (self.effort_basis, self.observed_effort.as_deref()) {
            (Some(IdentityBasis::ProviderReported), Some(effort)) if !effort.trim().is_empty() => {
                Some(effort)
            }
            (Some(IdentityBasis::Requested), None)
                if effort_matches_request(self.requested_effort.as_deref(), None) =>
            {
                self.requested_effort.as_deref()
            }
            // Gemini's managed bootstrap is model-only.
            (None, None)
                if self.requested_runtime == SupervisorRuntime::GeminiCli
                    && self.requested_effort.is_none() =>
            {
                None
            }
            _ => return None,
        };
        Some((self.requested_runtime, model, effort))
    }

    fn complete(&self) -> bool {
        self.applied_selection().is_some()
    }
}

pub(super) type AppliedRoleSelections<'a> =
    BTreeMap<AgentRole, (SupervisorRuntime, &'a str, Option<&'a str>)>;

impl ObservedProfileBinding {
    pub(super) fn worker_uses_secondary_runtime(&self) -> bool {
        self.roles
            .get(&AgentRole::Worker)
            .zip(self.roles.get(&AgentRole::Auditor))
            .is_some_and(|(worker, auditor)| worker.requested_runtime != auditor.requested_runtime)
    }

    /// A direct Worker and its independent review must both dispatch. Other
    /// declared roles participate only when the parent observed or charged work.
    pub(super) fn applied_role_selections(
        &self,
        measurements: &super::ObservedRunMeasurements,
    ) -> Result<AppliedRoleSelections<'_>> {
        let mut required =
            std::collections::BTreeSet::from([AgentRole::Worker, AgentRole::Auditor]);
        for (role, usage) in &measurements.role_usage {
            if usage.observation == RoleUsageObservation::ProcessObserved && usage.usage.is_some() {
                required.insert(*role);
            }
        }
        if let Some(pricing) = &measurements.pricing {
            required.extend(pricing.charges.iter().map(|charge| charge.role));
        }
        required.extend(self.roles.iter().filter_map(|(role, identity)| {
            (identity.model_basis.is_some() || identity.effort_basis.is_some()).then_some(*role)
        }));
        required
            .into_iter()
            .map(|role| {
                let selection = self
                    .roles
                    .get(&role)
                    .and_then(ObservedRoleIdentity::applied_selection)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "incomplete launch-bound role identity for {}",
                            role.as_str()
                        )
                    })?;
                Ok((role, selection))
            })
            .collect()
    }

    pub(super) fn observe(&mut self, reader: &crate::artifacts::ArtifactRunReader) {
        for (role, identity) in &mut self.roles {
            match supervise::observed_role_identity(
                reader,
                *role,
                identity.requested_runtime,
                identity.requested_model.as_deref(),
                identity.requested_effort.as_deref(),
            ) {
                Ok(observation) => {
                    identity.observed_model = observation.model;
                    identity.observed_effort = observation.effort;
                    identity.model_basis = observation.model_basis;
                    identity.effort_basis = observation.effort_basis;
                    identity.unavailable_reason = (!identity.complete())
                    .then(|| "complete source-bound model/effort identity is unavailable for every dispatch of this role".into());
                }
                Err(error) => {
                    identity.model_basis = None;
                    identity.effort_basis = None;
                    identity.observed_model = None;
                    identity.observed_effort = None;
                    identity.unavailable_reason =
                        Some(format!("native role identity refused: {error}"));
                }
            }
        }
    }

    pub(super) fn requested(
        profile: &super::EvaluationProfile,
        primary: SupervisorRuntime,
        comparison_sha256: &str,
        effective_plan_sha256: &str,
        effective_worker_runtime: SupervisorRuntime,
    ) -> Self {
        Self {
            comparison_sha256: comparison_sha256.into(),
            effective_plan_sha256: effective_plan_sha256.into(),
            roles: profile.role_models.iter().map(|(role, selection)| (*role, ObservedRoleIdentity {
                requested_runtime: if *role == AgentRole::Worker { effective_worker_runtime } else { primary },
                requested_model: selection.model.clone(),
                requested_effort: selection.reasoning_effort.clone(),
                model_basis: None,
                effort_basis: None,
                observed_model: None,
                observed_effort: None,
                unavailable_reason: Some("provider-resolved per-role model/effort is not established by requested plan, catalog resolution, or role usage labels; inspect retained native evidence".into()),
            })).collect(),
        }
    }
}

pub(super) fn validate_observed_bindings(
    manifest: &ExperimentManifest,
    runs: &[super::ObservedExperimentRun],
) -> Result<()> {
    if !requires_runtime_bound_evidence(manifest, runs) {
        return Ok(());
    }
    manifest.validate_for_observation()?;
    let mut comparison = None;
    for run in runs {
        let profile = manifest
            .profiles
            .iter()
            .find(|profile| profile.id == run.held_out.run.profile_id)
            .ok_or_else(|| anyhow::anyhow!("unknown runtime-bound profile"))?;
        let binding = run
            .profile_binding
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing cross-runtime comparison binding"))?;
        for digest in [&binding.comparison_sha256, &binding.effective_plan_sha256] {
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("invalid cross-runtime comparison digest");
            }
        }
        if comparison.is_some_and(|expected| expected != &binding.comparison_sha256) {
            bail!("incomparable arms: comparison hashes differ");
        }
        comparison.get_or_insert(&binding.comparison_sha256);
        if binding.roles.len() != profile.role_models.len() {
            bail!("incomparable arms: requested role identity set differs");
        }
        for (role, selection) in &profile.role_models {
            let identity = binding
                .roles
                .get(role)
                .ok_or_else(|| anyhow::anyhow!("missing requested role identity"))?;
            if identity.requested_model != selection.model
                || identity.requested_effort != selection.reasoning_effort
                || (*role == AgentRole::Worker
                    && profile
                        .worker_runtime
                        .is_some_and(|runtime| identity.requested_runtime != runtime))
            {
                bail!("requested role identity differs from manifest");
            }
            if identity.observed_model.as_deref().is_some_and(|observed| {
                identity
                    .requested_model
                    .as_deref()
                    .is_some_and(|requested| {
                        if identity.requested_runtime == SupervisorRuntime::Grok {
                            !crate::runtime_adapter::grok::identity::served_model_matches(
                                requested, observed,
                            )
                        } else {
                            requested != observed
                        }
                    })
            }) || identity.observed_effort.as_deref().is_some_and(|observed| {
                identity
                    .requested_effort
                    .as_deref()
                    .is_some_and(|requested| requested != observed)
            }) {
                bail!("observed role identity differs from requested dispatch");
            }
            if !identity.complete()
                && identity
                    .unavailable_reason
                    .as_ref()
                    .is_none_or(|reason| reason.trim().is_empty())
            {
                bail!("unknown observed identity requires an explicit reason");
            }
        }
    }
    Ok(())
}

pub(super) fn requires_runtime_bound_evidence(
    manifest: &ExperimentManifest,
    runs: &[super::ObservedExperimentRun],
) -> bool {
    manifest
        .profiles
        .iter()
        .any(|profile| profile.worker_runtime.is_some())
        || runs.iter().any(|run| {
            run.measurements
                .as_ref()
                .is_some_and(super::ObservedRunMeasurements::captured_runtime_bound_comparison)
                || run
                    .profile_binding
                    .as_ref()
                    .is_some_and(ObservedProfileBinding::worker_uses_secondary_runtime)
        })
}

pub(super) fn validate_profile_runtime_bindings(
    manifest: &ExperimentManifest,
) -> Result<(), EvaluationError> {
    let bound = manifest
        .profiles
        .iter()
        .any(|profile| profile.worker_runtime.is_some());
    let roles = manifest
        .profiles
        .first()
        .map(|profile| profile.role_models.keys().collect::<Vec<_>>());
    for profile in &manifest.profiles {
        let refuse = |message: &str| EvaluationError::InvalidManifest {
            field: format!("profiles.{}.worker_runtime", profile.id),
            message: message.into(),
        };
        if Some(profile.role_models.keys().collect::<Vec<_>>()) != roles {
            return Err(refuse("incomparable arms: role sets differ"));
        }
        if bound {
            if [
                AgentRole::Supervisor,
                AgentRole::ChildOrchestrator,
                AgentRole::Worker,
                AgentRole::Researcher,
                AgentRole::GateClassifier,
                AgentRole::Auditor,
            ]
            .iter()
            .any(|role| !profile.role_models.contains_key(role))
            {
                return Err(refuse(
                    "runtime-bound arms must explicitly bind model/effort for all six roles",
                ));
            }
            if !matches!(
                profile.worker_runtime,
                Some(SupervisorRuntime::Codex | SupervisorRuntime::Grok)
            ) {
                return Err(refuse(
                    "every arm must explicitly bind worker_runtime to codex or grok",
                ));
            }
            for selection in profile.role_models.values() {
                if selection
                    .reasoning_effort
                    .as_ref()
                    .is_none_or(|effort| effort.trim().is_empty())
                    || selection.unavailable_model_fallback != UnavailableModelFallback::FailClosed
                {
                    return Err(refuse("runtime-bound arms require explicit effort and fail_closed model selection for every role"));
                }
            }
        }
    }
    Ok(())
}

/// Offline declaration validation only; no executable, account, or provider is consulted.
pub fn validate_held_out_comparison_inputs(
    manifest: &ExperimentManifest,
    provider_plan: &Path,
) -> Result<HeldOutComparisonInputs> {
    manifest.validate_for_observation()?;
    let frozen = supervise::freeze_held_out_production_caller_plan_in_repo(provider_plan, None)?;
    comparison_inputs(manifest, &frozen, None)
}

pub(super) fn comparison_inputs(
    manifest: &ExperimentManifest,
    frozen: &supervise::FrozenHeldOutProductionCallerPlan,
    repo: Option<&Path>,
) -> Result<HeldOutComparisonInputs> {
    let mut common = None;
    let mut effective_plan_sha256 = BTreeMap::new();
    for profile in &manifest.profiles {
        let bytes = supervise::materialize_held_out_profile_runtime_caller_plan_in_repo(
            frozen,
            &profile.role_models,
            profile.worker_runtime,
            repo,
        )?;
        let mut invariant: Value = serde_json::from_slice(&bytes)?;
        invariant
            .as_object_mut()
            .expect("supervisor plan object")
            .remove("role_models");
        if profile.worker_runtime.is_some() {
            invariant["assignments"][0]
                .as_object_mut()
                .expect("assignment object")
                .remove("runtime");
        }
        let digest = sha256_hex(&serde_json::to_vec(&invariant)?);
        if common.as_ref().is_some_and(|expected| expected != &digest) {
            bail!(
                "incomparable arms: effective task, validation, review, limits or metadata differ"
            );
        }
        common.get_or_insert(digest);
        effective_plan_sha256.insert(profile.id.clone(), sha256_hex(&bytes));
    }
    Ok(HeldOutComparisonInputs {
        manifest_sha256: sha256_hex(&serde_json::to_vec(manifest)?),
        caller_plan_sha256: frozen.caller_plan_sha256.clone(),
        common_plan_sha256: common.ok_or_else(|| anyhow::anyhow!("comparison has no arms"))?,
        effective_plan_sha256,
        production_eligible: false,
        notice: "offline declaration binding only; source snapshot, runtime executables, account, priors, provider identity, usage and operator pricing still require live evidence".into(),
    })
}

pub(super) fn comparison_digest(
    inputs: &HeldOutComparisonInputs,
    source_commit: &str,
    source_tree: &str,
    runtime_bindings: &Value,
) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(&json!({
        "schema": "held_out_cross_runtime_comparison_v1",
        "inputs": inputs,
        "source_commit": source_commit,
        "source_tree": source_tree,
        "runtime_bindings": runtime_bindings,
    }))?))
}
