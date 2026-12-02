//! Pure Vibe capacity classification tests. Synthetic inputs only: no
//! installed Vibe, no network, no real credential files are ever opened.
use super::*;

#[test]
fn provider_capacity_rejections_are_typed_and_generic_exit_two_is_not() -> Result<()> {
    let spec = ExternalAgentCommand::codex(
        "fixture-runtime",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    for (stderr, status, code) in [
        (
            r#"API error occurred: Status 429. Body: {"message":"busy"}"#,
            Some(429),
            None,
        ),
        (
            r#"{"error":{"type":"backend_out_of_capacity","code":"3505"},"raw_status_code":429}"#,
            Some(429),
            Some("3505"),
        ),
        (
            r#"API error occurred: Status 429. Body: {"type":"backend_out_of_capacity","code":"3505"}"#,
            Some(429),
            Some("3505"),
        ),
        (r#"{"type":"backend_out_of_capacity"}"#, None, None),
        (r#"{"code":"3505"}"#, None, Some("3505")),
        (
            r#"API error occurred: Status 502. Body: {"raw_status_code":429,"code":"Capacity_Exceeded"}"#,
            Some(429),
            Some("Capacity_Exceeded"),
        ),
        (
            r#"{"error":{"type":"rate_limit_exceeded"},"status_code":429}"#,
            Some(429),
            None,
        ),
        (r#"{"error":{"type":"rate_limit_error"}}"#, None, None),
    ] {
        let mut run = failed_external_run(
            &spec,
            Instant::now(),
            vec![],
            false,
            "external agent exited with status 2".into(),
        );
        run.exit_code = Some(2);
        run.stdout.target_launch_attempted = true;
        run.retain_provider_capacity_fixture_for_test(stderr.as_bytes());
        // Classification is idempotent and applies only to this runtime's failures.
        vibe::retain_capacity_failure(&mut run, ExternalAgentInvocation::Vibe);
        let failure = run
            .provider_capacity_failure()
            .expect("typed capacity failure");
        assert_eq!(failure.raw_http_status, status, "{stderr}");
        assert_eq!(failure.provider_error_code.as_deref(), code, "{stderr}");
        assert_eq!(run.environment_failures().len(), 1);
        assert!(run.environment_blocked());
        assert!(!run.succeeded());
        assert!(!run.publishable);
        assert!(run
            .error
            .as_deref()
            .unwrap()
            .contains("transient provider capacity"));
        let restored: ExternalAgentRun = serde_json::from_value(serde_json::to_value(&run)?)?;
        assert_eq!(restored.provider_capacity_failure(), Some(failure));
        assert!(restored.held_provider_capacity_failure(&spec).is_none());
    }
    for stderr in [
        "external agent exited with status 2",
        "invalid task input",
        "Status 401: unauthorized",
        "Status 500: internal error",
        "task failed its tests",
        "rate limit configuration must be positive",
        r#"{"rate_limit":3505}"#,
        "Status 429",
        "backend_out_of_capacity",
        r#"code: "3505""#,
        "RateLimitError: too many requests",
        r#"test failed: expected status 429, got status 500"#,
        r#"tool stderr: \"API error occurred: Status 429. Body: {\"code\":\"3505\"}\""#,
    ] {
        let mut run = failed_external_run(&spec, Instant::now(), vec![], false, stderr.into());
        run.exit_code = Some(2);
        run.stdout.target_launch_attempted = true;
        run.retain_provider_capacity_fixture_for_test(stderr.as_bytes());
        assert!(run.provider_capacity_failure().is_none(), "{stderr}");
        assert!(run.environment_failures().is_empty());
    }
    Ok(())
}

#[test]
fn capacity_classification_reads_runtime_errors_without_searching_task_output() {
    let spec = ExternalAgentCommand::codex(
        "fixture-runtime",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    for (kind, expected) in [
        ("runtime.failure", true),
        ("error", true),
        ("message", false),
        ("tool_result", false),
    ] {
        let mut run = failed_external_run(
            &spec,
            Instant::now(),
            vec![],
            false,
            "external agent exited with status 2".into(),
        );
        run.exit_code = Some(2);
        run.stdout.target_launch_attempted = true;
        run.stdout.bytes = serde_json::to_vec(&serde_json::json!({
            "type": kind, "error": {"raw_status_code":429,"code":"3505"},
        }))
        .unwrap();
        vibe::retain_capacity_failure(&mut run, ExternalAgentInvocation::Vibe);
        assert_eq!(
            run.provider_capacity_failure().is_some(),
            expected,
            "{kind}"
        );
    }
    let mut run = failed_external_run(
        &spec,
        Instant::now(),
        vec![],
        false,
        r#"API error occurred: Status 429. Body: {"type":"backend_out_of_capacity"}"#.into(),
    );
    run.exit_code = Some(2);
    run.stdout.target_launch_attempted = true;
    vibe::retain_capacity_failure(&mut run, ExternalAgentInvocation::CodexSupervisor);
    assert!(run.provider_capacity_failure().is_none());
    vibe::retain_capacity_failure(&mut run, ExternalAgentInvocation::Vibe);
    assert!(run.provider_capacity_failure().is_some());
}

#[test]
fn capacity_classification_rejects_quoted_task_and_test_diagnostics() {
    let spec = ExternalAgentCommand::codex(
        "fixture-runtime",
        "/workspace",
        "prompt",
        "log",
        "output",
        Duration::from_secs(1),
    );
    for kind in [
        "runtime.failure",
        "runtime.error",
        "error",
        "tool_result",
        "message",
    ] {
        for diagnostic in [
            "test failed: expected status 429, got status 500",
            "assertion failed: expected backend_out_of_capacity / code 3505",
            "test stderr: \"API error occurred: Status 429. Body: {\"code\":\"3505\"}\"",
            r#"{"status":429,"code":"3505"}"#,
        ] {
            let mut run = failed_external_run(
                &spec,
                Instant::now(),
                vec![],
                false,
                format!("test failed: {diagnostic}"),
            );
            run.exit_code = Some(2);
            run.stdout.target_launch_attempted = true;
            run.stdout.bytes = serde_json::to_vec(&serde_json::json!({
                "type":kind, "error": diagnostic, "message": diagnostic,
            }))
            .unwrap();
            run.stderr.bytes = run.stdout.bytes.clone();
            vibe::retain_capacity_failure(&mut run, ExternalAgentInvocation::Vibe);
            assert!(
                run.provider_capacity_failure().is_none(),
                "{kind}: {diagnostic}"
            );
            assert!(run.environment_failures().is_empty());
        }
    }
    for kind in [
        "tool_result",
        "tool_call",
        "message",
        "tool.stdout",
        "tool.stderr",
    ] {
        let mut run =
            failed_external_run(&spec, Instant::now(), vec![], false, "task failed".into());
        run.exit_code = Some(2);
        run.stdout.target_launch_attempted = true;
        run.retain_provider_capacity_fixture_for_test(
            &serde_json::to_vec(&serde_json::json!({
                "type": kind, "error": {"status":429,"code":"3505"},
            }))
            .unwrap(),
        );
        assert!(run.provider_capacity_failure().is_none(), "{kind}");
    }
}
