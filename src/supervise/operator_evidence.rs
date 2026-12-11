//! Read-only facts from the normal authenticated status readers. These records
//! carry no acceptance, checkpoint-resume, steering or dispatch authority.
use super::*;

const MAX_ROWS: usize = 64;
const MAX_WEEKLY_WARNINGS: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperatorEvidence {
    pub version: u32,
    pub progress: Option<OperatorProgress>,
    pub independent_review: Vec<OperatorReview>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub weekly_quota_warnings: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperatorProgress {
    pub source: OperatorProgressSource,
    pub assignments: Vec<OperatorAssignmentProgress>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorProgressSource {
    AuthenticatedCheckpoint,
    AuthenticatedFinalReport,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperatorAssignmentProgress {
    pub assignment_id: String,
    pub checkpoint_state: Option<OperatorCheckpointState>,
    pub report_status: Option<ReviewStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorCheckpointState {
    Completed,
    Pending,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperatorReview {
    pub assignment_id: String,
    pub auditor_id: String,
    /// Qualification describes the recorded review's scope/provenance only.
    /// Even a qualified succeeded report is not an approval token.
    pub qualified: bool,
    pub status: ReviewStatus,
    /// The already-recorded effective lens verdict, not a recomputed approval.
    pub outcome: Option<ReviewLensVerdictStatus>,
    pub rejection_kind: Option<AuditorRejectionKind>,
}

pub(super) fn project(
    final_report: Option<&SupervisorFinalReport>,
    checkpoint: Option<&SupervisorCheckpointSnapshot>,
) -> OperatorEvidence {
    let mut evidence = OperatorEvidence {
        version: 1,
        progress: None,
        independent_review: Vec::new(),
        weekly_quota_warnings: Vec::new(),
        truncated: false,
    };
    if let Some(report) = final_report {
        evidence.truncated = report.assignment_traceability.len() > MAX_ROWS;
        evidence.progress = Some(OperatorProgress {
            source: OperatorProgressSource::AuthenticatedFinalReport,
            assignments: report
                .assignment_traceability
                .iter()
                .take(MAX_ROWS)
                .map(|row| OperatorAssignmentProgress {
                    assignment_id: row.assignment_id.clone(),
                    checkpoint_state: None,
                    report_status: row.report_status,
                })
                .collect(),
        });
    } else if let Some(snapshot) = checkpoint {
        let mut assignments = Vec::new();
        for (ids, state) in [
            (
                &snapshot.completed_assignments,
                OperatorCheckpointState::Completed,
            ),
            (
                &snapshot.pending_assignments,
                OperatorCheckpointState::Pending,
            ),
            (
                &snapshot.uncertain_assignments,
                OperatorCheckpointState::Uncertain,
            ),
        ] {
            for id in ids {
                if assignments.len() == MAX_ROWS {
                    evidence.truncated = true;
                    break;
                }
                assignments.push(OperatorAssignmentProgress {
                    assignment_id: id.clone(),
                    checkpoint_state: Some(state),
                    report_status: None,
                });
            }
        }
        evidence.progress = Some(OperatorProgress {
            source: OperatorProgressSource::AuthenticatedCheckpoint,
            assignments,
        });
    }
    // A planned final report is retained inside the authenticated checkpoint.
    // Copy its review facts without inventing a finalized artifact or success.
    let review_summary = final_report.or_else(|| {
        checkpoint.and_then(|snapshot| snapshot.final_report.as_ref().map(|plan| &plan.report))
    });
    if let Some(report) = review_summary {
        for finding in &report.findings {
            if finding.severity != FindingSeverity::Warning
                || !finding
                    .message
                    .starts_with(account_quota::WEEKLY_WARNING_PREFIX)
                || evidence.weekly_quota_warnings.contains(&finding.message)
            {
                continue;
            }
            if evidence.weekly_quota_warnings.len() == MAX_WEEKLY_WARNINGS {
                evidence.truncated = true;
                break;
            }
            evidence.weekly_quota_warnings.push(finding.message.clone());
        }
        for parent in &report.orchestrator_reports {
            // Foreign/ambiguous report rows never become review indicators.
            if report
                .assignment_traceability
                .iter()
                .filter(|row| row.assignment_id == parent.id)
                .count()
                != 1
                || report
                    .orchestrator_reports
                    .iter()
                    .filter(|row| row.id == parent.id)
                    .count()
                    != 1
            {
                continue;
            }
            for audit in &parent.audit_reports {
                if evidence.independent_review.len() == MAX_ROWS {
                    evidence.truncated = true;
                    break;
                }
                let qualified = parent
                    .audit_reports
                    .iter()
                    .filter(|row| row.id == audit.id)
                    .count()
                    == 1
                    && qualified_review(&report.runtime, parent, audit);
                let recorded = recorded_review(parent, audit).map(|row| row.effective_verdict);
                let outcome = if qualified
                    || (report.runtime != SupervisorRuntime::Fake
                        && recorded == Some(ReviewLensVerdictStatus::ProceduralFailure))
                {
                    recorded
                } else {
                    None
                };
                evidence.independent_review.push(OperatorReview {
                    assignment_id: parent.id.clone(),
                    auditor_id: audit.id.clone(),
                    qualified,
                    status: audit.status,
                    outcome,
                    rejection_kind: audit.rejection_kind,
                });
            }
        }
    }
    evidence
}

fn qualified_review(
    runtime: &SupervisorRuntime,
    parent: &OrchestratorReviewReport,
    audit: &AuditorReport,
) -> bool {
    let Some(aggregate) = parent.review_lens_aggregate.as_ref() else {
        return false;
    };
    let Some(row) = recorded_review(parent, audit) else {
        return false;
    };
    // Use persisted supervisor-required coverage, rather than reconstructing
    // it from child reports or reconstituting ParentComputed approval authority.
    let required = &aggregate.required_coverage;
    runtime != &SupervisorRuntime::Fake
        && row.validation_errors.is_empty()
        && row.effective_verdict != ReviewLensVerdictStatus::ProceduralFailure
        && !required.paths.is_empty()
        && required.worker_ids.iter().all(|id| {
            row.coverage.worker_ids.contains(id) && audit.reviewed_worker_ids.contains(id)
        })
        && required
            .paths
            .iter()
            .all(|path| row.coverage.paths.contains(path) && audit.reviewed_paths.contains(path))
        && row.evidence.iter().any(|evidence| {
            evidence.kind == ReviewLensEvidenceKind::ModelReview
                && evidence.lens == row.lens
                && Some(&evidence.request_binding) == row.request_binding.as_ref()
                && evidence.coverage == row.coverage
        })
        && audit.role == AgentRole::Auditor
        && audit.read_only
        && audit.no_further_delegation == Some(true)
        && !audit.commands_run.is_empty()
        && !audit.validation_results.is_empty()
        && !audit.remaining_risk.trim().is_empty()
        && !audit.next_safe_action.trim().is_empty()
}

fn recorded_review<'a>(
    parent: &'a OrchestratorReviewReport,
    audit: &AuditorReport,
) -> Option<&'a crate::review::AggregatedReviewLensVerdict> {
    let prefix = format!("{}-review-auditor-lens-", parent.id);
    let index = audit.id.strip_prefix(&prefix)?;
    let ordinal = index.parse::<usize>().ok()?;
    if ordinal.to_string() != index {
        return None;
    }
    let row = parent
        .review_lens_aggregate
        .as_ref()?
        .lens_verdicts
        .get(ordinal)?;
    (row.reported && row.request_binding.is_some()).then_some(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_auditor_ids_use_native_producer_and_consumer_boundaries() {
        // Shared with the Python decoder fixtures. Do not guess a larger token
        // bound: exercise the actual producer and native lifecycle consumer.
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../fixtures/operator-evidence/auditor-id-bounds.json"
        ))
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        git2::Repository::init(temp.path()).unwrap();
        for case in fixtures.as_array().unwrap() {
            let parent_id = "w".repeat(case["assignment_bytes"].as_u64().unwrap() as usize);
            assert_eq!(normalize_agent_id(&parent_id).unwrap(), parent_id);
            let assignment: OrchestratorAssignment = serde_json::from_value(json!({
                "id": parent_id, "phase": "execution", "role": "worker"
            }))
            .unwrap();
            let id =
                review_lens_auditor_id(&assignment, case["lens_index"].as_u64().unwrap() as usize);
            assert_eq!(id.len(), case["auditor_bytes"].as_u64().unwrap() as usize);
            assert_eq!(
                crate::agent_lifecycle::AgentLaunchMetadata::new(
                    temp.path(),
                    "auditor",
                    "operator-fixture",
                    &id,
                )
                .is_ok(),
                case["native_consumer_accepts"].as_bool().unwrap()
            );

            let report: SupervisorFinalReport = serde_json::from_value(json!({
                "version": 1, "run_id": "operator-fixture", "role": "supervisor", "repo": ".",
                "plan_file": "plan.json", "run_dir": ".mars/runs/operator-fixture", "runtime": "codex",
                "publishable": false, "success": false, "accepted": false, "rejected": true,
                "status": "failed", "remaining_risk": "bounded", "next_safe_action": "inspect",
                "assignment_traceability": [{"assignment_id": assignment.id, "depth": 1, "flattened_index": 0}],
                "orchestrator_reports": [{"id": assignment.id, "role": "worker", "accepted": false,
                    "rejected": true, "status": "rejected", "audit_reports": [{"id": id,
                        "role": "auditor", "accepted": false, "rejected": true, "status": "rejected"}]}]
            })).unwrap();
            let projected = project(Some(&report), None);
            assert_eq!(projected.independent_review[0].auditor_id, id);
            assert_eq!(
                projected.progress.unwrap().assignments[0].assignment_id,
                assignment.id
            );
        }
    }

    #[test]
    fn missing_authenticated_sources_have_no_indicators() {
        let value = serde_json::to_value(project(None, None)).unwrap();
        assert_eq!(
            value,
            json!({"version": 1, "progress": null,
            "independent_review": [], "truncated": false})
        );
    }

    #[test]
    fn review_qualification_is_separate_from_outcome_and_acceptance() {
        // Controlled fixtures deserialize through the native typed wire shape;
        // changing runtime exercises projection only, never a model launch.
        let mut parent: OrchestratorReviewReport = serde_json::from_value(json!({
            "id": "worker", "role": "worker", "assigned_paths": ["README.md"],
            "accepted": false, "rejected": true, "status": "rejected",
            "worker_reports": [{"id": "worker", "role": "worker", "accepted": false,
                "rejected": true, "status": "rejected"}],
            "audit_reports": [{"id": "audit", "role": "auditor", "accepted": false,
                "rejected": true, "status": "rejected", "remaining_risk": "bounded",
                "next_safe_action": "inspect authenticated source",
                "commands_run": [{"command": ["review"], "cwd": ".", "exit_code": 0,
                    "status": "succeeded", "timeout_seconds": 1, "duration_ms": 1,
                    "timed_out": false, "stdout": "", "stderr": ""}],
                "validation_results": [{"name": "review", "status": "succeeded", "command": ["review"]}]}]
        }))
        .unwrap();
        let audit = &mut parent.audit_reports[0];
        audit.id = format!("{}-review-auditor-lens-0", parent.id);
        // A real native case: raw status can succeed with a typed rejection.
        audit.status = ReviewStatus::Succeeded;
        audit.rejection_kind = Some(AuditorRejectionKind::ImplementationDefect);
        audit.read_only = true;
        audit.no_further_delegation = Some(true);
        audit.reviewed_worker_ids = parent.worker_reports.iter().map(|w| w.id.clone()).collect();
        audit.reviewed_paths = parent.assigned_paths.clone();
        assert!(!qualified_review(
            &SupervisorRuntime::Codex,
            &parent,
            &parent.audit_reports[0]
        ));
        let lens = default_supervisor_review_lenses().remove(0);
        // Derive the request's content identity through the real digest builder.
        let output_report = serde_json::to_string(&parent).unwrap();
        let request = build_review_lens_request(
            &lens,
            ReviewLensRequestSources {
                child_transcript: "bounded test transcript",
                diff: "bounded test diff",
                output_report: &output_report,
            },
        )
        .unwrap();
        let coverage = ReviewLensCoverage {
            worker_ids: vec!["worker".into()],
            paths: vec!["README.md".into()],
        };
        let verdict = ReviewLensVerdict::for_lens(
            &lens,
            request.request_binding,
            ReviewLensVerdictStatus::Reject,
            coverage.clone(),
            vec![(
                ReviewLensEvidenceKind::ModelReview,
                "retained parent evidence".into(),
            )],
        )
        .unwrap();
        let aggregate = crate::review::aggregate_review_lenses(
            &[lens],
            ReviewAggregationPolicy::AllMustAccept,
            ReviewCoverageRequirement {
                worker_ids: coverage.worker_ids,
                paths: coverage.paths,
            },
            vec![verdict],
        )
        .unwrap();
        // Exercise exactly the persisted JSON read, without restoring authority.
        parent.review_lens_aggregate =
            Some(serde_json::from_value(serde_json::to_value(aggregate).unwrap()).unwrap());
        assert_eq!(
            parent.review_lens_aggregate.as_ref().unwrap().authority(),
            ReviewLensAggregateAuthority::DeserializedNonAuthoritative
        );
        assert_eq!(
            recorded_review(&parent, &parent.audit_reports[0])
                .unwrap()
                .effective_verdict,
            ReviewLensVerdictStatus::Reject
        );
        assert!(!qualified_review(
            &SupervisorRuntime::Fake,
            &parent,
            &parent.audit_reports[0]
        ));
        assert!(qualified_review(
            &SupervisorRuntime::Codex,
            &parent,
            &parent.audit_reports[0]
        ));
        let mut report: SupervisorFinalReport = serde_json::from_value(json!({
            "version": 1, "run_id": "operator-fixture", "role": "supervisor", "repo": ".",
            "plan_file": "plan.json", "run_dir": ".mars/runs/operator-fixture", "runtime": "codex",
            "publishable": false, "success": false, "accepted": false, "rejected": true,
            "status": "failed", "remaining_risk": "PRIVATE", "next_safe_action": "PRIVATE",
            "assignment_traceability": [{"assignment_id": "worker", "depth": 1, "flattened_index": 0}],
            "orchestrator_reports": [parent]
        })).unwrap();
        let projected = project(Some(&report), None);
        assert!(projected.independent_review[0].qualified);
        assert_eq!(
            projected.independent_review[0].outcome,
            Some(ReviewLensVerdictStatus::Reject)
        );
        assert!(!serde_json::to_string(&projected)
            .unwrap()
            .contains("PRIVATE"));
        report.runtime = SupervisorRuntime::Fake;
        let simulated = project(Some(&report), None);
        assert!(!simulated.independent_review[0].qualified);
        assert_eq!(simulated.independent_review[0].outcome, None);
        report.assignment_traceability.clear();
        assert!(project(Some(&report), None).independent_review.is_empty());
        parent.audit_reports[0].read_only = false;
        assert!(!qualified_review(
            &SupervisorRuntime::Codex,
            &parent,
            &parent.audit_reports[0]
        ));
    }
}
