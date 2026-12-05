//! Offline protocol regressions. Every broker response here is synthetic;
//! these fixtures cannot establish provider billing or production qualification.
//!
//! Contracts checked on 2026-12-05:
//! - https://platform.claude.com/docs/en/build-with-claude/streaming
//!   message_start can report nonzero output; message_delta usage is cumulative.
//! - https://code.claude.com/docs/en/agent-sdk/typescript
//!   complete subagent messages carry parent_tool_use_id / agent_id.
//!   A single API message can emit several assistant wrappers with unique UUIDs.
//! - https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback
//!   fallback blocks and usage.iterations expose model handoffs.
//!
//! Local Windows CLI --version is 2.1.322; --help confirms stream-json, partial
//! messages, and the explicit --tools allowlist. It does not qualify or replace
//! the separately pinned Linux managed executable, version 2.1.137.

use super::tests::{broker_binding, broker_request, exact_stream, identity_stream};
use super::*;
use serde_json::json;

fn sse(events: &[Value]) -> Vec<u8> {
    events
        .iter()
        .filter_map(|event| event.get("event"))
        .map(|event| format!("data: {event}\n\n"))
        .collect::<String>()
        .into_bytes()
}

fn witnessed(events: Vec<Value>) -> ClaudeNativeEvidence {
    let mut evidence = collect_native_stream(&exact_stream(events.clone()), false);
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    broker
        .handle_http(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n", |_| {
            unreachable!("local HEAD")
        })
        .unwrap();
    broker
        .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
            Ok(ClaudeBrokerUpstreamResponse {
                status: 200,
                content_type: "text/event-stream".to_string(),
                body: sse(&events),
                truncated: false,
            })
        })
        .unwrap();
    let witness = broker.seal(ClaudeBrokerTerminalSeal {
        child_exit_observed: true,
        listener_closed: true,
        upstream_quiescent: true,
        interrupted: false,
    });
    evidence.attach_whole_call_witness(&witness, &binding);
    evidence
}

#[test]
fn cumulative_output_includes_start_and_replaces_deltas_without_double_counting() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["output_tokens"] = json!(1);
    let mut intermediate = events[1].clone();
    intermediate["event"]["usage"]["output_tokens"] = json!(3);
    events.insert(1, intermediate);
    let raw = collect_native_stream(&exact_stream(events.clone()), false);
    assert_eq!(raw.usage_lower_bound().unwrap().output_tokens, 7);
    assert!(!raw.complete());
    assert_eq!(
        raw.failures,
        BTreeSet::from([ClaudeCoverageFailure::NativeCoverageWitnessMissing])
    );

    let evidence = witnessed(events);
    assert!(evidence.complete(), "{:?}", evidence.failures);
    let usage = evidence.complete_usage().unwrap();
    assert_eq!(
        (usage.input_tokens, usage.output_tokens, usage.total_tokens),
        (18, 7, 25)
    );
    assert_eq!(evidence.observed_effort, None);
}

#[test]
fn assistant_fragments_share_raw_usage_but_require_distinct_wrapper_identities() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[3]["uuid"] = json!("00000000-0000-4000-8000-000000000001");
    events[3]["message"]["content"] = json!([{"type":"text","text":"first"}]);
    let mut fragment = events[3].clone();
    fragment["uuid"] = json!("00000000-0000-4000-8000-000000000002");
    fragment["message"]["content"] = json!([{"type":"text","text":"second"}]);
    events.insert(4, fragment);
    let evidence = witnessed(events.clone());
    assert!(evidence.complete(), "{:?}", evidence.failures);
    assert_eq!(evidence.messages.len(), 1);
    assert_eq!(evidence.complete_usage().unwrap().total_tokens, 25);

    for uuid in [events[3]["uuid"].clone(), Value::Null] {
        let mut replay = events.clone();
        replay[4]["uuid"] = uuid;
        let evidence = witnessed(replay);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateMessage));
        assert!(evidence.complete_usage().is_none());
    }
    let mut unidentifiable = events;
    unidentifiable[3].as_object_mut().unwrap().remove("uuid");
    assert!(witnessed(unidentifiable)
        .failures
        .contains(&ClaudeCoverageFailure::DuplicateMessage));
}

#[test]
fn output_regression_refuses_coverage_but_preserves_the_highest_observation() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let mut regression = events[1].clone();
    regression["event"]["usage"]["output_tokens"] = json!(6);
    events.insert(2, regression);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::AggregateCounterConflict));
    assert_eq!(evidence.usage_lower_bound().unwrap().output_tokens, 7);
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn start_only_output_is_retained_but_never_finalized_by_a_stop() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["output_tokens"] = json!(2);
    events.remove(1);
    let raw = collect_native_stream(&exact_stream(events.clone()), true);
    assert_eq!(raw.usage_lower_bound().unwrap().output_tokens, 2);
    assert!(raw.messages[0].usage.presence.output_tokens);
    assert!(raw
        .failures
        .contains(&ClaudeCoverageFailure::MissingCounter));
    let upstream = parse_broker_sse(&sse(&events));
    assert_eq!(upstream.message.unwrap().usage.output_tokens, 2);
    assert!(upstream
        .failures
        .contains(&ClaudeCoverageFailure::MessageNotStopped));
}

#[test]
fn wholly_missing_usage_never_becomes_an_observed_zero() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"] = json!({});
    events[1]["event"]["usage"] = json!({});
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::MissingCounter));
    assert!(!evidence.messages[0].usage.has_observed_tokens());
    assert!(evidence.usage_lower_bound().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut failures = BTreeSet::new();
    let result = parse_result_usage(json!({"inputTokens":0}).as_object().unwrap(), &mut failures);
    assert!(result.presence.input_tokens);
    assert!(!result.presence.output_tokens);
    assert!(!result.presence.cache_read_input_tokens);
    assert!(failures.contains(&ClaudeCoverageFailure::MissingCounter));
}

#[test]
fn malformed_output_counter_never_overwrites_an_observed_floor() {
    for malformed in [json!(-1), json!(1.5), json!("7"), Value::Null] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[0]["event"]["message"]["usage"]["output_tokens"] = json!(2);
        events[1]["event"]["usage"]["output_tokens"] = malformed;
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::InvalidCounter));
        assert_eq!(evidence.usage_lower_bound().unwrap().output_tokens, 2);
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn malformed_or_truncated_native_tail_keeps_only_partial_accounting() {
    let events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    for tail in [b"\n{\"type\":\"result\"".as_slice(), b"\n\xff"] {
        let mut bytes = exact_stream(events.clone());
        bytes.extend_from_slice(tail);
        let evidence = collect_native_stream(&bytes, true);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::MalformedJson));
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::CaptureTruncated));
        assert_eq!(evidence.usage_lower_bound().unwrap().total_tokens, 25);
        assert!(evidence.complete_usage().is_none());
    }
    let mut upstream = sse(&events);
    upstream.pop();
    let evidence = parse_broker_sse(&upstream);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::BrokerResponseCoverage));
    assert_eq!(evidence.message.unwrap().usage.output_tokens, 7);
}

#[test]
fn output_events_after_terminal_markers_cannot_complete_the_witness() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let delta = events[1].clone();
    events.remove(1);
    events.insert(2, delta);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.push(json!({"type":"rate_limit_event","session_id":"session-1"}));
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn subagent_attribution_cannot_be_laundered_through_the_parent_session() {
    for key in ["parent_tool_use_id", "agent_id"] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3][key] = json!("nested-agent");
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::DelegationObserved));
        assert!(evidence.complete_usage().is_none());
    }
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    for event in &mut events {
        event["parent_tool_use_id"] = Value::Null;
    }
    assert!(witnessed(events).complete());
}

#[test]
fn forbidden_tool_use_is_rejected_in_raw_and_complete_messages() {
    for tool in ["Agent", "Task", "Bash", "mcp__external__run"] {
        let block = json!({"type":"tool_use","id":"tool-1","name":tool,"input":{}});
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.insert(
            1,
            json!({"type":"stream_event","session_id":"session-1","event":{
                "type":"content_block_start","index":0,"content_block":block
            }}),
        );
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        assert!(evidence.complete_usage().is_none());

        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3]["message"]["content"] = json!([block]);
        assert!(witnessed(events)
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
    }
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[3]["message"]["content"] = json!([{
        "type":"tool_use","id":"tool-1","name":"Read","input":{"file_path":"bounded.txt"}
    }]);
    assert!(witnessed(events).complete());
    for kind in ["server_tool_use", "mcp_tool_use"] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3]["message"]["content"] = json!([{
            "type":kind,"id":"tool-remote","name":"Read","input":{}
        }]);
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn malformed_effective_tool_or_mcp_lists_cannot_attest_no_delegation() {
    for tools in [
        json!(["Read", "Glob", "Grep", "Edit", "Write", null]),
        json!(["Read", "Glob", "Grep", "Edit", "Write", "Read"]),
        json!(["Read", "Glob", "Grep", "Edit", null]),
    ] {
        let mut events: Vec<Value> =
            String::from_utf8(exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        events[0]["tools"] = tools;
        let bytes = events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let evidence = collect_native_stream(bytes.as_bytes(), false);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
    }
    for mcp in [Value::Null, json!({}), json!([{"name":"external"}])] {
        let mut collector = NativeCollector::default();
        collector.collect_init(
            json!({"session_id":"session-1","tools":CLAUDE_NATIVE_TOOLS,
            "mcp_servers":mcp})
            .as_object()
            .unwrap(),
        );
        assert!(collector
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveMcpConfiguration));
    }
}

#[test]
fn model_changes_and_fallback_attempts_never_inherit_the_initial_model_identity() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["delta"] = json!({"model":"claude-other"});
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::ConflictingObservedModel));
    assert!(evidence.observed_model().is_none());
    assert!(evidence
        .identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high"))
        .is_some());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["iterations"] = json!([{
        "type":"fallback_message","model":"claude-other","output_tokens":7
    }]);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::FallbackObserved));
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["iterations"] = json!([{
        "type":"fallback_message","model":"claude-other","output_tokens":1
    }]);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::FallbackObserved));
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.insert(
        1,
        json!({"type":"stream_event","session_id":"session-1","event":{
            "type":"content_block_start","index":0,"content_block":{"type":"fallback",
                "from":{"model":CLAUDE_MANAGED_PRIMARY_MODEL},"to":{"model":"claude-other"}}
        }}),
    );
    let evidence = witnessed(events);
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn native_byte_limit_stops_parsing_later_messages() {
    let mut bytes = vec![b' '; MAX_NATIVE_STREAM_BYTES];
    bytes.push(b'\n');
    bytes.extend_from_slice(&exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)));
    let evidence = collect_native_stream(&bytes, false);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::StreamTooLarge));
    assert!(evidence.messages.is_empty());
    assert!(evidence.observed_model().is_none());
    assert!(evidence.usage_lower_bound().is_none());
}

#[test]
fn immutable_worker_contract_rejects_widened_tools_directories_and_environment() {
    let config = RuntimeAdapterConfig::defaults_for(AdapterId::ClaudeCode);
    let cwd = std::env::current_dir().unwrap();
    let context = LaunchContext {
        prompt: Path::new("prompt"),
        model: Some(CLAUDE_MANAGED_PRIMARY_MODEL),
        effort: Some("high"),
        cwd: &cwd,
        output: Path::new("output"),
    };
    assert!(prove_managed_launch(&config, &context).is_some());
    for additions in [
        vec!["--add-dir", ".."],
        vec!["--agents", "{}"],
        vec!["--tools", "Read,Glob,Grep,Edit,Write,Agent"],
        vec!["--allowedTools", "Bash"],
    ] {
        let mut drifted = config.clone();
        drifted
            .argument_template
            .extend(additions.into_iter().map(str::to_string));
        assert!(prove_managed_launch(&drifted, &context).is_none());
    }
    let mut drifted = config.clone();
    drifted
        .env_passthrough
        .push("CLAUDE_CODE_AGENT_TEAMS".to_string());
    assert!(prove_managed_launch(&drifted, &context).is_none());
    let mut drifted = config;
    drifted.working_dir_flag = Some("--add-dir".to_string());
    assert!(prove_managed_launch(&drifted, &context).is_none());
}
