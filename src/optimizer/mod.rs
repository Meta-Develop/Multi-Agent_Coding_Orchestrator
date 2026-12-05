//! Provider-neutral execution-policy optimizer core.
//!
//! This tree is the foundation of umbrella #157. Later phases implement the
//! traits defined here — they plug in by adding implementors, not by editing
//! the action/policy/state types or trait signatures.
//!
//! | Module | Later owner |
//! | --- | --- |
//! | `telemetry` | #159 |
//! | `features` | #163 |
//! | `failure_classifier`, `trajectory` | #164 |
//! | `policy` candidate generation | #165 |
//! | `replay` | #166 |
//! | `evaluation_fn` | #157 first slice (quality-hard, min cost-to-certification) |
//! | `depth_decision` | #830 first slice (per-task coordination depth) |
//! | `seed_evidence` | #180 campaign observation re-home (evidence, not rules) |
//! | `predictor`, `feasibility`, `objective`, `online_router`, `explanation` | #167 |
//! | `value_of_information`, `hedge` | #168 |
//! | `global_search`, `safe_set`, `shadow` | #169 |
//! | `drift`, `adaptation` | #170 |
//!
//! Provider adapters stay outside this module (`src/runtime_adapter.rs` /
//! the #146 boundary). The core depends on capabilities, not CLI assumptions.
//!
//! Trust-lane siblings (`blinding`, `evidence_pool`, `merge_authority`,
//! `escaped_defect`) plug in beside this foundation. They do not edit the
//! action/policy/state IDs, trait signatures, the append-only
//! [`QualityContract`] API, or the keyed [`ResourceVector`] core.
//!
//! Contract quota pools (`quota_pools`, issue #151) are the local-first cost
//! input for later selector scoring. They do not edit operator labels,
//! difficulty, or switch-cost types.

pub mod action;
pub mod adaptation;
pub mod blinding;
pub mod calibration;
pub mod catalog;
pub mod certification;
pub mod depth_decision;
pub mod difficulty;
mod digest;
pub mod drift;
pub mod error;
pub mod escaped_defect;
pub mod evaluation_fn;
pub mod evidence_pool;
pub mod explanation;
pub mod failure_classifier;
pub mod fanout_decision;
pub mod feasibility;
pub mod features;
pub mod global_search;
pub mod hedge;
pub mod ids;
pub mod merge_authority;
pub mod objective;
pub mod online_router;
pub mod operator_labels;
pub mod policy;
pub mod predictor;
pub mod quality;
pub mod quota_pools;
pub mod replay;
pub mod resources;
pub mod safe_set;
pub mod seed_evidence;
pub mod shadow;
pub mod state;
pub mod switch_cost;
pub mod taxonomy;
pub mod telemetry;
pub mod trajectory;
pub mod value_of_information;
mod weight_profile;

pub use action::{
    enumerate_compatible_actions, ActionTemplate, AgentRole, CanonicalEffort, EffortMapper,
    EffortMapperRegistry, ExecutionBudget, ModelAction, NativeEffort, ResolvedRuntimeModel,
    RuntimeModelId, StaticEffortMapper, TopologySpec, VerifierProfile,
};
pub use catalog::{ModelCatalogSnapshot, RuntimeModelCatalog};
pub use certification::{
    select_under_quality_constraint, CandidateBinding, CertificationPlan, CertificationResult,
    FailClosedCertifier, QualityCertifier, ScoredCandidate, SelectionOutcome, TaskBinding,
};
pub use drift::{AdaptationStore, DriftDetector, LedgerReserveRecalibrator, ReserveRecalibrator};
pub use error::OptimizerError;
pub use evaluation_fn::{
    EvaluatedPolicy, EvaluationFunction, EvaluationOutcome, PolicyRejection, RejectionReason,
};
pub use global_search::{
    ConstrainedTpeOptimizer, GlobalPolicyOptimizer, OptimizationHistory, PolicySearchSpace,
};
pub use online_router::{OnlineRouter, RouterDecision};
pub use policy::{PolicyEdge, PolicyGraph, PolicyNode, TransitionCondition, TransitionEvidence};
pub use predictor::{PolicyOutcomeDistribution, PolicyPredictor};
pub use quality::QualityContract;
pub use quota_pools::{
    build_quota_selector_input, ConsumptionLedger, EntitlementDescriptor, ExhaustionBehavior,
    PoolReference, QuotaConfig, QuotaSelectorInput,
};
pub use resources::{
    DispatchClass, DispatchDecision, DispatchRequest, ResourceObserver, ResourceSnapshot,
    ResourceVector,
};
pub use seed_evidence::{
    load_shipped_seed_evidence, SeedEvidenceDocument, SeedObservation, SEED_EVIDENCE_SCHEMA,
};
pub use state::OptimizerState;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::optimizer::drift::{DriftDetector, ReserveRecalibrator};
    use crate::optimizer::failure_classifier::FailureClassifier;
    use crate::optimizer::feasibility::FeasibilityChecker;
    use crate::optimizer::features::FeatureExtractor;
    use crate::optimizer::hedge::HedgePlanner;
    use crate::optimizer::objective::ObjectiveEvaluator;
    use crate::optimizer::replay::ReplayStore;
    use crate::optimizer::safe_set::SafeSetStore;
    use crate::optimizer::shadow::ShadowEvaluator;
    use crate::optimizer::telemetry::TelemetrySink;
    use crate::optimizer::value_of_information::ValueOfInformation;

    #[test]
    fn specified_traits_are_object_safe() {
        fn catalog(_: &dyn RuntimeModelCatalog) {}
        fn predictor(_: &dyn PolicyPredictor) {}
        fn certifier(_: &dyn QualityCertifier) {}
        fn observer(_: &dyn ResourceObserver) {}
        fn global(_: &dyn GlobalPolicyOptimizer) {}
        fn router(_: &dyn OnlineRouter) {}
        fn effort(_: &dyn EffortMapper) {}
        fn features(_: &dyn FeatureExtractor) {}
        fn telemetry(_: &dyn TelemetrySink) {}
        fn feasibility(_: &dyn FeasibilityChecker) {}
        fn objective(_: &dyn ObjectiveEvaluator) {}
        fn failures(_: &dyn FailureClassifier) {}
        fn voi(_: &dyn ValueOfInformation) {}
        fn hedge(_: &dyn HedgePlanner) {}
        fn safe(_: &dyn SafeSetStore) {}
        fn shadow(_: &dyn ShadowEvaluator) {}
        fn replay(_: &dyn ReplayStore) {}
        fn drift(_: &dyn DriftDetector) {}
        fn recal(_: &dyn ReserveRecalibrator) {}

        let _ = (
            catalog as fn(&dyn RuntimeModelCatalog),
            predictor as fn(&dyn PolicyPredictor),
            certifier as fn(&dyn QualityCertifier),
            observer as fn(&dyn ResourceObserver),
            global as fn(&dyn GlobalPolicyOptimizer),
            router as fn(&dyn OnlineRouter),
            effort as fn(&dyn EffortMapper),
            features as fn(&dyn FeatureExtractor),
            telemetry as fn(&dyn TelemetrySink),
            feasibility as fn(&dyn FeasibilityChecker),
            objective as fn(&dyn ObjectiveEvaluator),
            failures as fn(&dyn FailureClassifier),
            voi as fn(&dyn ValueOfInformation),
            hedge as fn(&dyn HedgePlanner),
            safe as fn(&dyn SafeSetStore),
            shadow as fn(&dyn ShadowEvaluator),
            replay as fn(&dyn ReplayStore),
            drift as fn(&dyn DriftDetector),
            recal as fn(&dyn ReserveRecalibrator),
        );
    }
}
