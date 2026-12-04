use super::*;

struct StructuralReviewFixture {
    lens: ReviewLensConfig,
    request: ReviewLensRequest,
    expected_auditor_id: String,
    child: OrchestratorReviewReport,
    auditor: AuditorReport,
    parent_process: CommandRunRecord,
}

impl StructuralReviewFixture {
    fn new() -> Result<Self> {
        let assignment = injected_assignment(false);
        let child = injected_child_report(&assignment);
        let mut auditor = injected_auditor_report(&assignment, &child);
        let parent_process = injected_command_record();
        auditor.commands_run.push(parent_process.clone());
        let mut lens = single_parent_acceptance_review_lenses().remove(0);
        lens.information_scope = ReviewInformationScope::DiffOnly;
        let request = build_review_lens_request(
            &lens,
            ReviewLensRequestSources {
                child_transcript: "withheld child transcript",
                diff: "+requested README line",
                output_report: "withheld child report",
            },
        )?;
        Ok(Self {
            lens,
            request,
            expected_auditor_id: auditor.id.clone(),
            child,
            auditor,
            parent_process,
        })
    }

    fn evaluate(&mut self, process_procedural_failure: bool) -> Result<ReviewLensVerdict> {
        let verdict = review_lens_verdict_from_auditor(
            &self.lens,
            &self.request,
            &self.expected_auditor_id,
            &self.auditor,
            &self.parent_process,
            self.child.licensed_breakage_review.as_ref(),
            process_procedural_failure,
        )?;
        record_review_lens_structural_findings(
            &self.lens,
            &self.expected_auditor_id,
            &self.auditor,
            &mut self.child,
        );
        self.child.audit_reports.push(self.auditor.clone());
        Ok(verdict)
    }

    fn license(&mut self) {
        self.child.licensed_breakage_review = Some(LicensedBreakageReview {
            declaration_sha256: "declared-digest".to_string(),
            migration_rationale: "update the named dependent next".to_string(),
            failures: Vec::new(),
        });
    }
}

#[test]
fn every_invalid_review_lens_structure_has_a_scoped_child_finding() -> Result<()> {
    for (case, requirement) in [
        (
            "paths",
            "reviewed_paths must pass repository-relative path normalization",
        ),
        (
            "workers",
            "reviewed_worker_ids must pass agent ID normalization",
        ),
        ("id", "id must match the expected auditor ID"),
        ("role", "role must be auditor"),
        ("delegation-missing", "no_further_delegation must be true"),
        ("delegation-false", "no_further_delegation must be true"),
        ("read-only", "read_only must be true"),
        ("commands", "commands_run must contain at least one record"),
        (
            "validations",
            "validation_results must contain at least one entry",
        ),
        (
            "license",
            "licensed_breakage_review requires exactly one succeeded licensed_breakage_declaration validation whose message matches declaration_sha256",
        ),
        ("risk", "remaining_risk must not be blank"),
        ("action", "next_safe_action must not be blank"),
        (
            "accepted-rejection-kind",
            "rejection_kind must be absent for an accepted succeeded report",
        ),
        (
            "rejected-rejection-kind",
            "rejection_kind must be present for a rejected report",
        ),
        (
            "rejected-status-rejection-kind",
            "rejection_kind must be present for a rejected report",
        ),
    ] {
        let mut fixture = StructuralReviewFixture::new()?;
        match case {
            "paths" => fixture.auditor.reviewed_paths = vec![PathBuf::from("../outside.rs")],
            "workers" => fixture.auditor.reviewed_worker_ids = vec!["invalid/worker".into()],
            "id" => fixture.auditor.id = "another-auditor".into(),
            "role" => fixture.auditor.role = AgentRole::Worker,
            "delegation-missing" => fixture.auditor.no_further_delegation = None,
            "delegation-false" => fixture.auditor.no_further_delegation = Some(false),
            "read-only" => fixture.auditor.read_only = false,
            "commands" => fixture.auditor.commands_run.clear(),
            "validations" => fixture.auditor.validation_results.clear(),
            "license" => fixture.license(),
            "risk" => fixture.auditor.remaining_risk = " \n\t".into(),
            "action" => fixture.auditor.next_safe_action = " \n\t".into(),
            "accepted-rejection-kind" => {
                fixture.auditor.rejection_kind = Some(AuditorRejectionKind::EvidenceQuality);
            }
            "rejected-rejection-kind" => fixture.auditor.rejected = true,
            "rejected-status-rejection-kind" => fixture.auditor.status = ReviewStatus::Rejected,
            _ => unreachable!("unknown structural test case"),
        }
        let original_child = fixture.child.clone();
        let original_auditor = fixture.auditor.clone();
        let verdict = fixture.evaluate(false)?;
        assert_eq!(
            verdict.verdict,
            ReviewLensVerdictStatus::ProceduralFailure,
            "{case}"
        );
        assert!(verdict.evidence.is_empty(), "{case}");
        assert_eq!(fixture.child.findings.len(), 1, "{case}");
        let finding = &fixture.child.findings[0];
        assert_eq!(finding.severity, FindingSeverity::Error, "{case}");
        assert!(finding.message.contains(fixture.lens.id.as_str()), "{case}");
        assert!(finding.message.ends_with(requirement), "{case}: {finding:?}");
        assert_eq!(fixture.child.audit_reports, vec![original_auditor]);
        let mut expected_child = original_child;
        expected_child.findings = fixture.child.findings.clone();
        expected_child.audit_reports = fixture.child.audit_reports.clone();
        assert_eq!(fixture.child, expected_child, "{case}");
    }
    Ok(())
}

#[test]
fn review_lens_structure_reports_all_failures_and_preserves_existing_findings() -> Result<()> {
    let mut fixture = StructuralReviewFixture::new()?;
    let existing = Finding {
        severity: FindingSeverity::Info,
        message: "existing implementation evidence".into(),
        paths: vec![PathBuf::from("README.md")],
    };
    fixture.child.findings.push(existing.clone());
    fixture.auditor.reviewed_paths = vec![PathBuf::from("../outside.rs")];
    fixture.auditor.reviewed_worker_ids = vec!["..".into()];
    fixture.auditor.id = "wrong-auditor".into();
    fixture.auditor.role = AgentRole::Worker;
    fixture.auditor.no_further_delegation = None;
    fixture.auditor.read_only = false;
    fixture.auditor.commands_run.clear();
    fixture.auditor.validation_results.clear();
    fixture.license();
    fixture.auditor.remaining_risk.clear();
    fixture.auditor.next_safe_action.clear();
    fixture.auditor.rejection_kind = Some(AuditorRejectionKind::ImplementationDefect);
    let verdict = fixture.evaluate(true)?;
    assert_eq!(verdict.verdict, ReviewLensVerdictStatus::ProceduralFailure);
    assert!(verdict.coverage.paths.is_empty());
    assert!(verdict.coverage.worker_ids.is_empty());
    assert_eq!(fixture.child.findings.len(), 13);
    assert_eq!(fixture.child.findings[0], existing);
    let messages = fixture.child.findings[1..]
        .iter()
        .map(|finding| finding.message.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(messages.len(), 12);
    assert!(messages
        .iter()
        .all(|message| message.contains(fixture.lens.id.as_str())));
    Ok(())
}

#[test]
fn review_lens_license_diagnostics_enforce_the_unchanged_marker_contract() -> Result<()> {
    for case in [
        "valid",
        "duplicate",
        "failed",
        "missing-digest",
        "wrong-digest",
        "unexpected",
    ] {
        let mut fixture = StructuralReviewFixture::new()?;
        if case != "unexpected" {
            fixture.license();
        }
        let marker = ValidationResult {
            name: LICENSED_BREAKAGE_AUDIT_VALIDATION_NAME.into(),
            status: ReviewStatus::Succeeded,
            command: Vec::new(),
            message: Some("declared-digest".into()),
        };
        let mut changed_marker = marker.clone();
        match case {
            "duplicate" => fixture.auditor.validation_results.push(marker),
            "failed" => changed_marker.status = ReviewStatus::Failed,
            "missing-digest" => changed_marker.message = None,
            "wrong-digest" => changed_marker.message = Some("different-digest".into()),
            _ => {}
        }
        fixture.auditor.validation_results.push(changed_marker);
        let verdict = fixture.evaluate(false)?;
        if case == "valid" {
            assert_eq!(verdict.verdict, ReviewLensVerdictStatus::Accept);
            assert!(fixture.child.findings.is_empty());
        } else {
            assert_eq!(verdict.verdict, ReviewLensVerdictStatus::ProceduralFailure);
            assert_eq!(fixture.child.findings.len(), 1, "{case}");
            let message = &fixture.child.findings[0].message;
            if case == "unexpected" {
                assert!(message.ends_with("validation_results must not contain a licensed_breakage_declaration marker without licensed_breakage_review"));
            } else {
                assert!(message.ends_with("licensed_breakage_review requires exactly one succeeded licensed_breakage_declaration validation whose message matches declaration_sha256"));
            }
        }
    }
    Ok(())
}

#[test]
fn valid_diff_review_with_no_command_keeps_its_verdict_and_has_no_structural_findings() -> Result<()>
{
    for case in [
        "accept",
        "reject-flag",
        "reject-status",
        "process-failure",
        "failed-status",
        "failed-status-rejection-kind",
    ] {
        let mut fixture = StructuralReviewFixture::new()?;
        assert!(fixture.auditor.validation_results[0].command.is_empty());
        let expected = match case {
            "reject-flag" | "reject-status" => {
                fixture.auditor.accepted = false;
                fixture.auditor.rejected = case == "reject-flag";
                fixture.auditor.status = if case == "reject-status" {
                    ReviewStatus::Rejected
                } else {
                    ReviewStatus::Succeeded
                };
                fixture.auditor.rejection_kind = Some(AuditorRejectionKind::ImplementationDefect);
                ReviewLensVerdictStatus::Reject
            }
            "process-failure" => ReviewLensVerdictStatus::ProceduralFailure,
            "failed-status" | "failed-status-rejection-kind" => {
                fixture.auditor.accepted = false;
                fixture.auditor.status = ReviewStatus::Failed;
                if case == "failed-status-rejection-kind" {
                    fixture.auditor.rejection_kind = Some(AuditorRejectionKind::EvidenceQuality);
                }
                ReviewLensVerdictStatus::ProceduralFailure
            }
            _ => ReviewLensVerdictStatus::Accept,
        };
        let verdict = fixture.evaluate(case == "process-failure")?;
        assert_eq!(verdict.verdict, expected, "{case}");
        assert!(fixture.child.findings.is_empty(), "{case}");
        assert_eq!(
            verdict.evidence.is_empty(),
            expected == ReviewLensVerdictStatus::ProceduralFailure,
            "{case}"
        );
    }
    let mut empty_coverage = StructuralReviewFixture::new()?;
    empty_coverage.auditor.reviewed_paths.clear();
    empty_coverage.auditor.reviewed_worker_ids.clear();
    assert_eq!(
        empty_coverage.evaluate(false)?.verdict,
        ReviewLensVerdictStatus::Accept
    );
    assert!(empty_coverage.child.findings.is_empty());
    Ok(())
}

#[test]
fn collected_parent_lens_explains_empty_validation_results_in_the_child_report() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let lens_id = plan.review_lenses[0].id.clone();
    let options = injected_options(&repo_path, temp.path(), "empty-lens-validations");
    let mut runner = |command: &ExternalAgentCommand| {
        let child = injected_child_report(&assignment);
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        if name.contains("review-auditor") {
            let mut auditor = injected_auditor_report(&assignment, &child);
            auditor.validation_results.clear();
            write_injected_json(&command.output_last_message, &auditor);
        } else {
            write_injected_json(&command.output_last_message, &child);
        }
        injected_verified_run(command)
    };
    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("collect a structurally invalid parent review lens");
    assert!(!report.success);
    let child = &report.orchestrator_reports[0];
    assert!(child.audit_reports[0].validation_results.is_empty());
    assert!(child.findings.iter().any(|finding| {
        finding.severity == FindingSeverity::Error
            && finding.message.contains(lens_id.as_str())
            && finding
                .message
                .ends_with("validation_results must contain at least one entry")
    }));
    let aggregate = child
        .review_lens_aggregate
        .as_ref()
        .expect("parent-computed review lens aggregate");
    assert_eq!(
        aggregate.decision,
        ReviewAggregationDecision::ProceduralFailure
    );
    assert_eq!(aggregate.procedural_failures, 1);
    assert_eq!(
        aggregate.lens_verdicts[0].reported_verdict,
        ReviewLensVerdictStatus::ProceduralFailure
    );
}
