//! Providerless per-task worker fan-out decisions for #829.
//!
//! The host ceiling is an admission input, not a requested worker count. This
//! module compares task topologies below that ceiling using the #157 quality
//! floor and minimum-cost evaluation function. The recorded prior is explicitly
//! uncalibrated; this module neither launches workers nor changes role authority.
//! Goal/spec lowering already selects a topology with the depth optimizer.
//! This comparison requires launch admission and capability evidence, and its
//! single-Worker and hedge candidates do not preserve a one-Worker-per-workstream plan.

use serde::{Deserialize, Serialize};

use super::action::CanonicalEffort;
use super::evaluation_fn::{EvaluatedPolicy, EvaluationFunction, EvaluationOutcome};
use super::ids::PolicyId;

/// Schema tag for serialized fan-out decision records.
pub const FANOUT_DECISION_SCHEMA: &str = "mars.fanout_decision.v1";

/// Authority boundary whose capability floor must be checked before competition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleAuthorityClass {
    /// Executes a bounded assignment without further delegation.
    TerminalWorker,
    /// Exercises judgment, coordination, review or acceptance authority.
    JudgmentOrCoordinator,
}

/// Inputs for one task; capability evidence must cover the requested authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanOutDecisionInput {
    /// Independently executable units supplied by decomposition.
    pub disjoint_work_units: u32,
    /// Total useful work before topology overhead or duplicate execution.
    pub estimated_work_tokens: u64,
    /// Estimated timeout risk, from 0 through 10000 basis points.
    pub timeout_risk_bp: u16,
    /// Admitted peak concurrency, including a triggered hedge.
    pub host_concurrency_ceiling: u32,
    /// Maximum total tokens, including coordination and hedge execution.
    pub budget_token_ceiling: u64,
    /// Authority for which capability evidence was assessed.
    pub role_authority: RoleAuthorityClass,
    /// Already admitted model identity; prohibited identities still fail closed.
    pub candidate_model: String,
    /// Whether the candidate meets the capability floor for this authority.
    pub capability_floor_met: bool,
    /// Effort passed through unchanged; fan-out never relaxes it.
    pub requested_effort: CanonicalEffort,
}

/// Explicit, uncalibrated quality and token-cost prior carried by every record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanOutCostModel {
    /// Work tokens one worker can execute without overload quality loss.
    pub worker_capacity_tokens: u64,
    /// Coordination cost for each parallel worker beyond the first.
    pub coordination_overhead_per_parallel_worker_tokens: u64,
    /// Fixed trigger cost in addition to reserving a full duplicate execution.
    pub delayed_hedge_trigger_cost_tokens: u64,
    /// Quality before overload, splitting and timeout adjustments.
    pub base_quality_bp: u16,
    /// Quality lost per additional parallel worker.
    pub parallel_split_penalty_bp: u16,
    /// Quality gained per additional parallel worker before split penalties.
    pub parallel_split_gain_bp: u16,
    /// Maximum hedge recovery at 10000 bp timeout risk, scaled by actual risk.
    pub hedge_quality_gain_bp: u16,
}

impl FanOutCostModel {
    /// A replaceable prior, not measured production quality or economics.
    pub fn uncalibrated_prior() -> Self {
        Self {
            worker_capacity_tokens: 400_000,
            coordination_overhead_per_parallel_worker_tokens: 60_000,
            delayed_hedge_trigger_cost_tokens: 20_000,
            base_quality_bp: 9_500,
            parallel_split_penalty_bp: 200,
            parallel_split_gain_bp: 100,
            hedge_quality_gain_bp: 4_500,
        }
    }
}

/// Task topologies corresponding to direct, parallel and delayed-hedge policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FanOutTopology {
    /// One execution with no duplicate or coordination overhead.
    SingleWorker,
    /// Independent work split across this many workers.
    ParallelWorkers { worker_count: u32 },
    /// One primary plus one standby execution if the risk trigger fires.
    DelayedHedge {
        primary_workers: u32,
        hedge_trigger_risk_bp: u16,
    },
}

/// One candidate in deterministic topology/count order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanOutCandidate {
    pub topology: FanOutTopology,
    pub policy_id: PolicyId,
    /// Peak worker count, including the standby worker for a delayed hedge.
    pub worker_count: u32,
    /// Useful tokens per worker; a hedge duplicates rather than splits the work.
    pub per_worker_load_tokens: u64,
    pub quality_lower_confidence_bp: u16,
    /// Conservative total; a hedge reserves both full executions.
    pub estimated_cost_tokens: u64,
    /// One token maps to one micro-unit as a deterministic ranking proxy.
    pub cost_to_certification_micros: i64,
    pub resource_constraints_satisfied: bool,
}

/// The chosen topology or a refusal when the quality/budget contract cannot hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FanOutDecision {
    Selected {
        topology: FanOutTopology,
        /// Peak concurrency, including a standby hedge when applicable.
        worker_count: u32,
        effort: CanonicalEffort,
        estimated_cost_tokens: u64,
    },
    Refused {
        reason: String,
    },
}

/// Complete replayable decision, including all rejected candidates and reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanOutDecisionRecord {
    pub schema: String,
    pub input: FanOutDecisionInput,
    pub model: FanOutCostModel,
    pub quality_threshold_bp: u16,
    pub candidates: Vec<FanOutCandidate>,
    /// The #157 outcome, unchanged.
    pub evaluation: EvaluationOutcome,
    pub decision: FanOutDecision,
    /// One human-readable reason per candidate, in candidate order.
    pub reasons: Vec<String>,
}

/// Invalid inputs and hard safety gates, checked before candidate competition.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FanOutDecisionError {
    #[error("model {model:?} is prohibited for every authority class")]
    ProhibitedModel { model: String },
    #[error("model {model:?} does not meet the capability floor for {role_authority:?}")]
    CapabilityFloorNotMet {
        model: String,
        role_authority: RoleAuthorityClass,
    },
    #[error("fan-out decision needs at least one disjoint work unit")]
    ZeroWorkUnits,
    #[error("host_concurrency_ceiling must be at least 1")]
    ZeroConcurrencyCeiling,
    #[error("budget_token_ceiling must be at least 1")]
    ZeroBudgetCeiling,
    #[error("worker capacity must be at least 1 token")]
    ZeroWorkerCapacity,
    #[error("{field} ({observed_bp} bp) exceeds 10000 bp")]
    InvalidBasisPoints {
        field: &'static str,
        observed_bp: u16,
    },
    #[error("candidate token cost or its micro-unit conversion overflowed")]
    CostOverflow,
}

/// Compare task topologies without invoking providers or changing admission.
pub fn decide_fanout(
    input: &FanOutDecisionInput,
    model: &FanOutCostModel,
    evaluation: &EvaluationFunction,
) -> Result<FanOutDecisionRecord, FanOutDecisionError> {
    validate(input, model)?;

    let mut candidates = vec![build_candidate(FanOutTopology::SingleWorker, input, model)?];
    let parallel_ceiling = input
        .disjoint_work_units
        .min(input.host_concurrency_ceiling);
    for worker_count in 2..=parallel_ceiling {
        candidates.push(build_candidate(
            FanOutTopology::ParallelWorkers { worker_count },
            input,
            model,
        )?);
    }
    if input.timeout_risk_bp > 0 && input.host_concurrency_ceiling >= 2 {
        candidates.push(build_candidate(
            FanOutTopology::DelayedHedge {
                primary_workers: 1,
                hedge_trigger_risk_bp: input.timeout_risk_bp,
            },
            input,
            model,
        )?);
    }

    let evaluated: Vec<EvaluatedPolicy> = candidates
        .iter()
        .map(|candidate| EvaluatedPolicy {
            policy_id: candidate.policy_id.clone(),
            // Prior-based structural eligibility, not live artifact certification.
            certified_quality: true,
            quality_lower_confidence_bp: candidate.quality_lower_confidence_bp,
            cost_to_certification_micros: candidate.cost_to_certification_micros,
            resource_constraints_satisfied: candidate.resource_constraints_satisfied,
            effort: input.requested_effort.clone(),
        })
        .collect();
    let outcome = evaluation.evaluate(&evaluated);
    let decision = match &outcome {
        EvaluationOutcome::Selected { policy_id, .. } => {
            match candidates
                .iter()
                .find(|candidate| &candidate.policy_id == policy_id)
            {
                Some(candidate) => FanOutDecision::Selected {
                    topology: candidate.topology.clone(),
                    worker_count: candidate.worker_count,
                    effort: input.requested_effort.clone(),
                    estimated_cost_tokens: candidate.estimated_cost_tokens,
                },
                None => FanOutDecision::Refused {
                    reason: "evaluation selected an unknown fan-out candidate".to_string(),
                },
            }
        }
        EvaluationOutcome::Infeasible { reason, .. } => FanOutDecision::Refused {
            reason: reason.clone(),
        },
    };
    let reasons = candidates
        .iter()
        .map(|candidate| reason_for(candidate, &outcome))
        .collect();

    Ok(FanOutDecisionRecord {
        schema: FANOUT_DECISION_SCHEMA.to_string(),
        input: input.clone(),
        model: model.clone(),
        quality_threshold_bp: evaluation.quality_threshold_bp(),
        candidates,
        evaluation: outcome,
        decision,
        reasons,
    })
}

fn validate(
    input: &FanOutDecisionInput,
    model: &FanOutCostModel,
) -> Result<(), FanOutDecisionError> {
    // Collapse case, whitespace and punctuation so display aliases such as
    // "GPT-6 Astra" cannot bypass the same prohibition as runtime slugs.
    let normalized: String = input
        .candidate_model
        .trim()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect();
    if matches!(normalized.as_str(), "gpt6astra" | "gpt56terra") {
        return Err(FanOutDecisionError::ProhibitedModel {
            model: input.candidate_model.clone(),
        });
    }
    if !input.capability_floor_met {
        return Err(FanOutDecisionError::CapabilityFloorNotMet {
            model: input.candidate_model.clone(),
            role_authority: input.role_authority,
        });
    }
    if input.disjoint_work_units == 0 {
        return Err(FanOutDecisionError::ZeroWorkUnits);
    }
    if input.host_concurrency_ceiling == 0 {
        return Err(FanOutDecisionError::ZeroConcurrencyCeiling);
    }
    if input.budget_token_ceiling == 0 {
        return Err(FanOutDecisionError::ZeroBudgetCeiling);
    }
    if model.worker_capacity_tokens == 0 {
        return Err(FanOutDecisionError::ZeroWorkerCapacity);
    }
    for (field, observed_bp) in [
        ("timeout_risk_bp", input.timeout_risk_bp),
        ("base_quality_bp", model.base_quality_bp),
        ("parallel_split_penalty_bp", model.parallel_split_penalty_bp),
        ("parallel_split_gain_bp", model.parallel_split_gain_bp),
        ("hedge_quality_gain_bp", model.hedge_quality_gain_bp),
    ] {
        if observed_bp > 10_000 {
            return Err(FanOutDecisionError::InvalidBasisPoints { field, observed_bp });
        }
    }
    Ok(())
}

fn build_candidate(
    topology: FanOutTopology,
    input: &FanOutDecisionInput,
    model: &FanOutCostModel,
) -> Result<FanOutCandidate, FanOutDecisionError> {
    let (worker_count, split_workers, extra_cost_tokens, id) = match &topology {
        FanOutTopology::SingleWorker => (1, 1, 0, "fanout-single".to_string()),
        FanOutTopology::ParallelWorkers { worker_count } => {
            let coordination = u64::from(*worker_count - 1)
                .checked_mul(model.coordination_overhead_per_parallel_worker_tokens)
                .ok_or(FanOutDecisionError::CostOverflow)?;
            (
                *worker_count,
                *worker_count,
                coordination,
                format!("fanout-parallel-{worker_count}"),
            )
        }
        FanOutTopology::DelayedHedge { .. } => {
            let duplicate = input
                .estimated_work_tokens
                .checked_add(model.delayed_hedge_trigger_cost_tokens)
                .ok_or(FanOutDecisionError::CostOverflow)?;
            (2, 1, duplicate, "fanout-delayed-hedge".to_string())
        }
    };
    let estimated_cost_tokens = input
        .estimated_work_tokens
        .checked_add(extra_cost_tokens)
        .ok_or(FanOutDecisionError::CostOverflow)?;
    let cost_to_certification_micros =
        i64::try_from(estimated_cost_tokens).map_err(|_| FanOutDecisionError::CostOverflow)?;
    let per_worker_load_tokens = input
        .estimated_work_tokens
        .div_ceil(u64::from(split_workers));

    let extra_workers = u64::from(split_workers - 1);
    let split_quality = (u64::from(model.base_quality_bp)
        + extra_workers * u64::from(model.parallel_split_gain_bp))
    .min(10_000)
    .saturating_sub(extra_workers * u64::from(model.parallel_split_penalty_bp));
    let capacity_quality = if per_worker_load_tokens > model.worker_capacity_tokens {
        // u128 avoids overflow even for u64::MAX work/capacity inputs.
        ((u128::from(split_quality) * u128::from(model.worker_capacity_tokens))
            / u128::from(per_worker_load_tokens)) as u64
    } else {
        split_quality
    };
    // Uncalibrated assumption: timeout risk loses half its bp from quality.
    // A delayed hedge recovers risk-scaled quality but never fixes overload.
    let hedge_recovery = if matches!(topology, FanOutTopology::DelayedHedge { .. }) {
        u64::from(model.hedge_quality_gain_bp) * u64::from(input.timeout_risk_bp) / 10_000
    } else {
        0
    };
    let quality_lower_confidence_bp = capacity_quality
        .saturating_sub(u64::from(input.timeout_risk_bp) / 2)
        .saturating_add(hedge_recovery)
        .min(capacity_quality) as u16;

    Ok(FanOutCandidate {
        topology,
        policy_id: PolicyId::new(id).expect("generated fan-out policy identity is valid"),
        worker_count,
        per_worker_load_tokens,
        quality_lower_confidence_bp,
        estimated_cost_tokens,
        cost_to_certification_micros,
        resource_constraints_satisfied: estimated_cost_tokens <= input.budget_token_ceiling,
    })
}

fn reason_for(candidate: &FanOutCandidate, outcome: &EvaluationOutcome) -> String {
    let rejected = match outcome {
        EvaluationOutcome::Selected { rejected, .. }
        | EvaluationOutcome::Infeasible { rejected, .. } => rejected,
    };
    let status = if let Some(rejection) = rejected
        .iter()
        .find(|rejection| rejection.policy_id == candidate.policy_id)
    {
        format!("rejected ({:?})", rejection.reason)
    } else if outcome.selected_policy() == Some(&candidate.policy_id) {
        "selected".to_string()
    } else if let EvaluationOutcome::Infeasible { reason, .. } = outcome {
        format!("refused ({reason})")
    } else {
        "feasible, not selected".to_string()
    };
    format!(
        "{}: {status}; {} workers, quality {} bp, cost {} tokens, budget satisfied: {}",
        candidate.policy_id,
        candidate.worker_count,
        candidate.quality_lower_confidence_bp,
        candidate.estimated_cost_tokens,
        candidate.resource_constraints_satisfied
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::optimizer::evaluation_fn::RejectionReason;

    fn input() -> FanOutDecisionInput {
        FanOutDecisionInput {
            disjoint_work_units: 1,
            estimated_work_tokens: 20_000,
            timeout_risk_bp: 0,
            host_concurrency_ceiling: 4,
            budget_token_ceiling: 2_000_000,
            role_authority: RoleAuthorityClass::TerminalWorker,
            candidate_model: "qualified-worker".to_string(),
            capability_floor_met: true,
            requested_effort: CanonicalEffort::XHigh,
        }
    }

    fn decide(input: &FanOutDecisionInput) -> FanOutDecisionRecord {
        decide_fanout(
            input,
            &FanOutCostModel::uncalibrated_prior(),
            &EvaluationFunction::shipped_default(),
        )
        .expect("valid inputs")
    }

    #[test]
    fn small_single_unit_selects_single_worker_and_preserves_effort() {
        let record = decide(&input());
        assert_eq!(record.candidates.len(), 1);
        assert_eq!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::SingleWorker,
                worker_count: 1,
                effort: CanonicalEffort::XHigh,
                estimated_cost_tokens: 20_000,
            }
        );
    }

    #[test]
    fn high_load_selects_parallel_workers_at_host_ceiling() {
        let input = FanOutDecisionInput {
            disjoint_work_units: 8,
            estimated_work_tokens: 1_200_000,
            host_concurrency_ceiling: 3,
            ..input()
        };
        let record = decide(&input);
        assert_eq!(record.candidates.len(), 3);
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::ParallelWorkers { worker_count: 3 },
                worker_count: 3,
                ..
            }
        ));
        assert!(record
            .candidates
            .iter()
            .all(|candidate| candidate.worker_count <= 3));
    }

    #[test]
    fn decomposition_and_host_each_bound_parallelism() {
        let record = decide(&FanOutDecisionInput {
            disjoint_work_units: 2,
            estimated_work_tokens: 800_000,
            ..input()
        });
        assert_eq!(record.candidates.len(), 2);
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                worker_count: 2,
                ..
            }
        ));
        let record = decide(&FanOutDecisionInput {
            disjoint_work_units: 8,
            estimated_work_tokens: 800_000,
            timeout_risk_bp: 9_000,
            host_concurrency_ceiling: 1,
            ..input()
        });
        assert_eq!(record.candidates.len(), 1);
        assert!(matches!(record.decision, FanOutDecision::Refused { .. }));
    }

    #[test]
    fn minimum_feasible_count_wins_below_the_host_ceiling() {
        let record = decide(&FanOutDecisionInput {
            disjoint_work_units: 8,
            estimated_work_tokens: 800_000,
            ..input()
        });
        assert_eq!(record.candidates.len(), 4);
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::ParallelWorkers { worker_count: 2 },
                ..
            }
        ));
    }

    #[test]
    fn split_quality_gain_can_make_parallelism_feasible_without_overload() {
        let model = FanOutCostModel {
            parallel_split_gain_bp: 300,
            parallel_split_penalty_bp: 100,
            ..FanOutCostModel::uncalibrated_prior()
        };
        let input = FanOutDecisionInput {
            disjoint_work_units: 2,
            ..input()
        };
        let record = decide_fanout(&input, &model, &EvaluationFunction::new(9_600))
            .expect("valid split prior");
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::ParallelWorkers { worker_count: 2 },
                ..
            }
        ));
    }

    #[test]
    fn every_canonical_effort_is_preserved_without_substitution() {
        for effort in [
            CanonicalEffort::Minimal,
            CanonicalEffort::Low,
            CanonicalEffort::Medium,
            CanonicalEffort::High,
            CanonicalEffort::XHigh,
            CanonicalEffort::Max,
            CanonicalEffort::ProviderNative("native-effort".to_string()),
        ] {
            let record = decide(&FanOutDecisionInput {
                requested_effort: effort.clone(),
                ..input()
            });
            assert!(matches!(
                record.decision,
                FanOutDecision::Selected { effort: observed, .. } if observed == effort
            ));
        }
    }

    #[test]
    fn high_timeout_risk_selects_delayed_hedge() {
        let record = decide(&FanOutDecisionInput {
            timeout_risk_bp: 9_000,
            ..input()
        });
        assert_eq!(record.candidates.len(), 2);
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::DelayedHedge {
                    primary_workers: 1,
                    hedge_trigger_risk_bp: 9_000
                },
                worker_count: 2,
                estimated_cost_tokens: 60_000,
                ..
            }
        ));
    }

    #[test]
    fn budget_prunes_parallel_and_hedge_candidates() {
        let record = decide(&FanOutDecisionInput {
            disjoint_work_units: 4,
            timeout_risk_bp: 1,
            budget_token_ceiling: 20_000,
            ..input()
        });
        assert!(matches!(
            record.decision,
            FanOutDecision::Selected {
                topology: FanOutTopology::SingleWorker,
                ..
            }
        ));
        match record.evaluation {
            EvaluationOutcome::Selected { rejected, .. } => {
                assert_eq!(rejected.len(), 4);
                assert!(rejected.iter().all(
                    |rejection| rejection.reason == RejectionReason::ProviderResourceConstraint
                ));
            }
            other => panic!("expected selection, got {other:?}"),
        }
    }

    #[test]
    fn insufficient_budget_or_quality_refuses() {
        for input in [
            FanOutDecisionInput {
                budget_token_ceiling: 19_999,
                ..input()
            },
            FanOutDecisionInput {
                estimated_work_tokens: 1_200_000,
                ..input()
            },
        ] {
            let record = decide(&input);
            assert!(matches!(record.decision, FanOutDecision::Refused { .. }));
            assert!(matches!(
                record.evaluation,
                EvaluationOutcome::Infeasible { .. }
            ));
        }
        let model = FanOutCostModel {
            base_quality_bp: 1_000,
            ..FanOutCostModel::uncalibrated_prior()
        };
        let record = decide_fanout(&input(), &model, &EvaluationFunction::shipped_default())
            .expect("valid prior");
        assert!(matches!(record.decision, FanOutDecision::Refused { .. }));
    }

    #[test]
    fn prohibited_models_fail_closed_before_other_validation() {
        for model in [
            "GPT-6 Astra",
            "gpt-6-astra",
            " gPt-6-AsTrA ",
            "gpt-5.6-terra",
            " GPT_5.6 Terra ",
        ] {
            let input = FanOutDecisionInput {
                candidate_model: model.to_string(),
                capability_floor_met: false,
                disjoint_work_units: 0,
                ..input()
            };
            assert!(matches!(
                decide_fanout(
                    &input,
                    &FanOutCostModel::uncalibrated_prior(),
                    &EvaluationFunction::shipped_default()
                ),
                Err(FanOutDecisionError::ProhibitedModel { .. })
            ));
        }
    }

    #[test]
    fn every_authority_requires_its_capability_floor() {
        for role_authority in [
            RoleAuthorityClass::TerminalWorker,
            RoleAuthorityClass::JudgmentOrCoordinator,
        ] {
            let input = FanOutDecisionInput {
                role_authority,
                capability_floor_met: false,
                ..input()
            };
            assert!(matches!(
                decide_fanout(&input, &FanOutCostModel::uncalibrated_prior(), &EvaluationFunction::shipped_default()),
                Err(FanOutDecisionError::CapabilityFloorNotMet { role_authority: observed, .. }) if observed == role_authority
            ));
        }
    }

    #[test]
    fn invalid_input_bounds_fail_closed() {
        for (input, error) in [
            (
                FanOutDecisionInput {
                    disjoint_work_units: 0,
                    ..input()
                },
                FanOutDecisionError::ZeroWorkUnits,
            ),
            (
                FanOutDecisionInput {
                    host_concurrency_ceiling: 0,
                    ..input()
                },
                FanOutDecisionError::ZeroConcurrencyCeiling,
            ),
            (
                FanOutDecisionInput {
                    budget_token_ceiling: 0,
                    ..input()
                },
                FanOutDecisionError::ZeroBudgetCeiling,
            ),
            (
                FanOutDecisionInput {
                    timeout_risk_bp: 10_001,
                    ..input()
                },
                FanOutDecisionError::InvalidBasisPoints {
                    field: "timeout_risk_bp",
                    observed_bp: 10_001,
                },
            ),
        ] {
            assert_eq!(
                decide_fanout(
                    &input,
                    &FanOutCostModel::uncalibrated_prior(),
                    &EvaluationFunction::shipped_default()
                ),
                Err(error)
            );
        }
        assert!(matches!(
            decide(&FanOutDecisionInput {
                timeout_risk_bp: 10_000,
                ..input()
            })
            .decision,
            FanOutDecision::Selected { .. }
        ));
    }

    #[test]
    fn invalid_prior_is_rejected() {
        let prior = FanOutCostModel::uncalibrated_prior();
        for model in [
            FanOutCostModel {
                worker_capacity_tokens: 0,
                ..prior.clone()
            },
            FanOutCostModel {
                base_quality_bp: 10_001,
                ..prior.clone()
            },
            FanOutCostModel {
                parallel_split_penalty_bp: 10_001,
                ..prior.clone()
            },
            FanOutCostModel {
                parallel_split_gain_bp: 10_001,
                ..prior.clone()
            },
            FanOutCostModel {
                hedge_quality_gain_bp: 10_001,
                ..prior
            },
        ] {
            assert!(
                decide_fanout(&input(), &model, &EvaluationFunction::shipped_default()).is_err()
            );
        }
    }

    #[test]
    fn checked_costs_never_saturate_or_wrap() {
        let evaluation = EvaluationFunction::shipped_default();
        let prior = FanOutCostModel::uncalibrated_prior();
        let input = FanOutDecisionInput {
            disjoint_work_units: 3,
            timeout_risk_bp: 1,
            ..input()
        };
        for model in [
            FanOutCostModel {
                coordination_overhead_per_parallel_worker_tokens: u64::MAX,
                ..prior.clone()
            },
            FanOutCostModel {
                delayed_hedge_trigger_cost_tokens: u64::MAX,
                ..prior.clone()
            },
        ] {
            assert_eq!(
                decide_fanout(&input, &model, &evaluation),
                Err(FanOutDecisionError::CostOverflow)
            );
        }
        for estimated_work_tokens in [u64::MAX, i64::MAX as u64 + 1] {
            let input = FanOutDecisionInput {
                estimated_work_tokens,
                ..input.clone()
            };
            assert_eq!(
                decide_fanout(&input, &prior, &evaluation),
                Err(FanOutDecisionError::CostOverflow)
            );
        }
    }

    #[test]
    fn records_serialize_deterministically_and_preserve_evaluation() {
        let input = FanOutDecisionInput {
            disjoint_work_units: 3,
            timeout_risk_bp: 9_000,
            ..input()
        };
        let record = decide(&input);
        let json = serde_json::to_string(&record).expect("serialize");
        assert_eq!(
            json,
            serde_json::to_string(&decide(&input)).expect("serialize again")
        );
        assert_eq!(
            serde_json::from_str::<FanOutDecisionRecord>(&json).expect("round trip"),
            record
        );
        assert_eq!(record.schema, FANOUT_DECISION_SCHEMA);
        assert_eq!(record.reasons.len(), record.candidates.len());
        assert!(record.reasons.iter().all(|reason| !reason.is_empty()));
        let candidates: Vec<_> = record
            .candidates
            .iter()
            .map(|candidate| EvaluatedPolicy {
                policy_id: candidate.policy_id.clone(),
                certified_quality: true,
                quality_lower_confidence_bp: candidate.quality_lower_confidence_bp,
                cost_to_certification_micros: candidate.cost_to_certification_micros,
                resource_constraints_satisfied: candidate.resource_constraints_satisfied,
                effort: input.requested_effort.clone(),
            })
            .collect();
        assert_eq!(
            record.evaluation,
            EvaluationFunction::shipped_default().evaluate(&candidates)
        );
    }

    #[test]
    fn input_and_prior_deny_unknown_fields() {
        let mut input = serde_json::to_value(input()).expect("input value");
        input["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<FanOutDecisionInput>(input).is_err());
        let mut model =
            serde_json::to_value(FanOutCostModel::uncalibrated_prior()).expect("model value");
        model["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<FanOutCostModel>(model).is_err());
    }
}
