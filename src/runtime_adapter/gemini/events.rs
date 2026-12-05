//! Bounded observations of the native `--output-format stream-json` contract.
//!
//! Source: google-gemini/gemini-cli v0.41.2, packages/core/src/output/
//! {types,stream-json-formatter}.ts and packages/cli/src/nonInteractiveCli.ts.
//! The installed Windows 0.27.3 producer has the same aggregate counters but
//! omits `stats.models`. No version, served model, thoughts or tool-use token
//! count is reported in this format. `init.model` is config.getModel(), and
//! stats are CLI telemetry with upstream absent-to-zero defaults. Neither is
//! provider billing or execution/identity authority.

use super::{safe_integer, valid_model_key, UniqueJson, MAX_MODELS, MAX_SAFE_INTEGER};
use crate::runtime_adapter::{IdentityBasis, RuntimeIdentityObservation};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_STREAM_BYTES: usize = 1024 * 1024;
const MAX_EVENT_BYTES: usize = 256 * 1024;
const MAX_EVENTS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeminiStreamObservation {
    NotProcessObservable,
    Incomplete,
    Native(GeminiStreamUsage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiStreamUsage {
    /// Configuration echo only. It cannot confirm the served model.
    pub configured_model: String,
    pub tokens: GeminiStreamTokens,
    /// Absent in the installed 0.27.3 contract, present in 0.41.2. These keys
    /// have the same request-or-response ambiguity as terminal JSON telemetry.
    pub telemetry_models: Option<BTreeMap<String, GeminiStreamTokens>>,
}

impl GeminiStreamUsage {
    pub fn identity(&self) -> RuntimeIdentityObservation {
        RuntimeIdentityObservation {
            requested_model: Some(self.configured_model.clone()),
            requested_effort: None,
            model: None,
            effort: None,
            model_basis: Some(IdentityBasis::Requested),
            effort_basis: None,
        }
    }
}

/// Preserve the native buckets. Prompt includes cached input. Output excludes
/// thoughts, and total may include other buckets that this format omits.
/// Explicit telemetry zero is retained, without treating it as measured zero.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeminiStreamTokens {
    pub total_tokens: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached: u64,
    pub input: u64,
}

impl GeminiStreamTokens {
    fn counts(&self) -> [u64; 5] {
        [
            self.total_tokens,
            self.input_tokens,
            self.output_tokens,
            self.cached,
            self.input,
        ]
    }

    fn valid(&self) -> bool {
        self.counts().into_iter().all(|n| n <= MAX_SAFE_INTEGER)
            && self.input.checked_add(self.cached) == Some(self.input_tokens)
            && self.input_tokens <= self.total_tokens
            && self.output_tokens <= self.total_tokens
    }
}

/// Observe a single fresh, fully captured CLI process, never a resumed session
/// or a concatenation of invocations. Flags can only downgrade the observation.
/// The native producer terminates every event with a newline; a missing final
/// newline, missing result, failed process or any error event is incomplete.
pub fn observe_gemini_stream_usage(
    bytes: &[u8],
    process_succeeded: bool,
    capture_truncated: bool,
) -> GeminiStreamObservation {
    if !process_succeeded || capture_truncated || bytes.len() > MAX_STREAM_BYTES {
        return GeminiStreamObservation::Incomplete;
    }
    if bytes.is_empty() {
        return GeminiStreamObservation::NotProcessObservable;
    }
    observe_stream(bytes).unwrap_or(GeminiStreamObservation::Incomplete)
}

fn observe_stream(bytes: &[u8]) -> Option<GeminiStreamObservation> {
    if !bytes.ends_with(b"\n") {
        return None;
    }
    let stream = std::str::from_utf8(bytes).ok()?;
    let mut configured_model = None;
    let mut result = None;
    for (index, line) in stream.split_terminator('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if index >= MAX_EVENTS
            || line.is_empty()
            || line.len() > MAX_EVENT_BYTES
            || result.is_some()
        {
            return None;
        }
        let UniqueJson(value) = serde_json::from_str(line).ok()?;
        let object = value.as_object()?;
        if !object
            .get("timestamp")?
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        {
            return None;
        }
        match object.get("type")?.as_str()? {
            "init" if index == 0 => {
                let model = object.get("model")?.as_str()?;
                let session = object.get("session_id")?.as_str()?;
                if !valid_model_key(model)
                    || session.is_empty()
                    || session.len() > 256
                    || session.chars().any(char::is_control)
                {
                    return None;
                }
                configured_model = Some(model.to_owned());
            }
            _ if configured_model.is_none() => return None,
            "message" => {
                if !matches!(object.get("role")?.as_str()?, "user" | "assistant")
                    || !object.get("content")?.is_string()
                    || object.get("delta").is_some_and(|v| !v.is_boolean())
                {
                    return None;
                }
            }
            "tool_use" => {
                if object.get("tool_name")?.as_str()?.is_empty()
                    || object.get("tool_id")?.as_str()?.is_empty()
                    || !object.get("parameters")?.is_object()
                {
                    return None;
                }
            }
            "tool_result" => {
                if object.get("tool_id")?.as_str()?.is_empty()
                    || !matches!(object.get("status")?.as_str()?, "success" | "error")
                    || object.get("output").is_some_and(|v| !v.is_string())
                    || object.get("error").is_some_and(|v| {
                        !v.get("type").is_some_and(Value::is_string)
                            || !v.get("message").is_some_and(Value::is_string)
                    })
                {
                    return None;
                }
            }
            "result" => {
                if object.get("status")?.as_str()? != "success" || object.contains_key("error") {
                    return None;
                }
                result = Some(match object.get("stats") {
                    None => None,
                    Some(stats) => Some(parse_stats(stats)?),
                });
            }
            // A second init, any error (including a CLI warning), or an unknown
            // event version is conservatively incomplete, never priced usage.
            _ => return None,
        }
    }
    let configured_model = configured_model?;
    Some(match result? {
        None => GeminiStreamObservation::NotProcessObservable,
        Some((tokens, telemetry_models)) => GeminiStreamObservation::Native(GeminiStreamUsage {
            configured_model,
            tokens,
            telemetry_models,
        }),
    })
}

type ParsedStats = (
    GeminiStreamTokens,
    Option<BTreeMap<String, GeminiStreamTokens>>,
);

fn parse_stats(value: &Value) -> Option<ParsedStats> {
    let mut stats = value.as_object()?.clone();
    let duration = stats.remove("duration_ms")?.as_f64()?;
    if !duration.is_finite() || !(0.0..=MAX_SAFE_INTEGER as f64).contains(&duration) {
        return None;
    }
    safe_integer(&stats.remove("tool_calls")?)?;
    let models = stats.remove("models");
    let tokens: GeminiStreamTokens = serde_json::from_value(Value::Object(stats)).ok()?;
    if !tokens.valid() {
        return None;
    }
    let telemetry_models = if let Some(models) = models {
        let models = models.as_object()?;
        if models.len() > MAX_MODELS {
            return None;
        }
        let mut observed = BTreeMap::new();
        let mut sum = [0u64; 5];
        for (key, value) in models {
            let model: GeminiStreamTokens = serde_json::from_value(value.clone()).ok()?;
            if !valid_model_key(key) || !model.valid() {
                return None;
            }
            for (total, count) in sum.iter_mut().zip(model.counts()) {
                *total = total.checked_add(count)?;
                if *total > MAX_SAFE_INTEGER {
                    return None;
                }
            }
            observed.insert(key.clone(), model);
        }
        if sum != tokens.counts() {
            return None;
        }
        Some(observed)
    } else {
        None
    };
    Some((tokens, telemetry_models))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Vec<Value> {
        // Synthetic v0.41.2 formatter shape, never a live provider receipt.
        vec![
            json!({"type":"init","timestamp":"2026-12-05T00:00:00.000Z","session_id":"offline-fixture","model":"selected-pro"}),
            json!({"type":"message","timestamp":"2026-12-05T00:00:00.001Z","role":"assistant","content":"ok","delta":true}),
            json!({"type":"result","timestamp":"2026-12-05T00:00:00.002Z","status":"success","stats":{
                "total_tokens":125,"input_tokens":100,"output_tokens":20,"cached":30,"input":70,"duration_ms":2.5,"tool_calls":0,
                "models":{"request-or-response-key":{"total_tokens":125,"input_tokens":100,"output_tokens":20,"cached":30,"input":70}}
            }}),
        ]
    }

    fn encode(events: &[Value]) -> Vec<u8> {
        events
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>()
            .into_bytes()
    }

    fn observe(events: &[Value]) -> GeminiStreamObservation {
        observe_gemini_stream_usage(&encode(events), true, false)
    }

    #[test]
    fn stream_native_telemetry_never_confirms_served_identity_or_complete_billing() {
        let GeminiStreamObservation::Native(usage) = observe(&fixture()) else {
            panic!("native observation")
        };
        assert_eq!(usage.tokens.total_tokens, 125);
        assert_eq!(usage.tokens.input_tokens, 100);
        assert_eq!(usage.tokens.output_tokens, 20); // Five thought tokens are not reported as output.
        assert_eq!(
            usage.telemetry_models.as_ref().unwrap()["request-or-response-key"],
            usage.tokens
        );
        let identity = usage.identity();
        assert_eq!(identity.requested_model.as_deref(), Some("selected-pro"));
        assert_eq!(identity.model_basis, Some(IdentityBasis::Requested));
        assert_eq!(identity.model, None);
        assert_eq!(identity.effort, None);
    }

    #[test]
    fn stream_legacy_aggregate_keeps_unknown_model_breakdown_and_explicit_zero() {
        let mut events = fixture();
        events[2]["stats"].as_object_mut().unwrap().remove("models");
        for key in [
            "total_tokens",
            "input_tokens",
            "output_tokens",
            "cached",
            "input",
        ] {
            events[2]["stats"][key] = json!(0);
        }
        let GeminiStreamObservation::Native(usage) = observe(&events) else {
            panic!("native zero telemetry")
        };
        assert_eq!(usage.tokens.total_tokens, 0);
        assert_eq!(usage.telemetry_models, None);
        assert_eq!(usage.identity().model, None);
        events[2].as_object_mut().unwrap().remove("stats");
        assert_eq!(
            observe(&events),
            GeminiStreamObservation::NotProcessObservable
        );
        assert_eq!(
            observe_gemini_stream_usage(b"", true, false),
            GeminiStreamObservation::NotProcessObservable
        );
    }

    #[test]
    fn stream_distinct_model_breakdowns_are_checked_without_double_counting() {
        let mut events = fixture();
        events[2]["stats"]["models"]["other"] =
            json!({"total_tokens":5,"input_tokens":2,"output_tokens":3,"cached":1,"input":1});
        for (key, value) in [
            ("total_tokens", 130),
            ("input_tokens", 102),
            ("output_tokens", 23),
            ("cached", 31),
            ("input", 71),
        ] {
            events[2]["stats"][key] = json!(value);
        }
        let GeminiStreamObservation::Native(usage) = observe(&events) else {
            panic!("two native models")
        };
        assert_eq!(usage.tokens.total_tokens, 130);
        assert_eq!(usage.telemetry_models.unwrap().len(), 2);
        events[2]["stats"]["total_tokens"] = json!(131);
        assert_eq!(observe(&events), GeminiStreamObservation::Incomplete);
    }

    #[test]
    fn stream_missing_malformed_and_inexact_counters_never_become_zero() {
        for key in [
            "total_tokens",
            "input_tokens",
            "output_tokens",
            "cached",
            "input",
            "duration_ms",
            "tool_calls",
        ] {
            let mut events = fixture();
            events[2]["stats"].as_object_mut().unwrap().remove(key);
            assert_eq!(
                observe(&events),
                GeminiStreamObservation::Incomplete,
                "missing {key}"
            );
        }
        for (key, value) in [
            ("total_tokens", json!(MAX_SAFE_INTEGER + 1)),
            ("cached", json!(101)),
            ("input", json!(71)),
            ("output_tokens", json!(-1)),
            ("input_tokens", json!("100")),
            ("input", json!(70.5)),
            ("models", json!(null)),
            ("duration_ms", json!(-1)),
        ] {
            let mut events = fixture();
            events[2]["stats"][key] = value;
            assert_eq!(
                observe(&events),
                GeminiStreamObservation::Incomplete,
                "invalid {key}"
            );
        }
    }

    #[test]
    fn stream_requires_one_complete_process_and_successful_terminal_result() {
        let valid = encode(&fixture());
        for (success, truncated) in [(false, false), (true, true), (false, true)] {
            assert_eq!(
                observe_gemini_stream_usage(&valid, success, truncated),
                GeminiStreamObservation::Incomplete
            );
        }
        for bytes in [
            valid[..valid.len() - 1].to_vec(),
            b"{\n".to_vec(),
            encode(&fixture()[..2]),
            [valid.clone(), valid.clone()].concat(),
            [valid.clone(), b"{}\n".to_vec()].concat(),
            String::from_utf8(valid.clone())
                .unwrap()
                .replace(
                    "\"total_tokens\":125",
                    "\"total_tokens\":0,\"total_tokens\":125",
                )
                .into_bytes(),
            vec![b' '; MAX_STREAM_BYTES + 1],
            vec![0xff, b'\n'],
        ] {
            assert_eq!(
                observe_gemini_stream_usage(&bytes, true, false),
                GeminiStreamObservation::Incomplete
            );
        }
        let mut events = fixture();
        events[2]["status"] = json!("error");
        assert_eq!(observe(&events), GeminiStreamObservation::Incomplete);
        let mut events = fixture();
        events.insert(
            1,
            json!({"type":"error","timestamp":"now","severity":"warning","message":"loop stopped"}),
        );
        assert_eq!(observe(&events), GeminiStreamObservation::Incomplete);
        let mut events = fixture();
        events.insert(1, events[0].clone());
        assert_eq!(observe(&events), GeminiStreamObservation::Incomplete);
        for event in [
            json!({"type":"message","timestamp":"now","role":"assistant","content":null}),
            json!({"type":"tool_use","timestamp":"now","tool_name":"read_file","tool_id":"t","parameters":null}),
            json!({"type":"tool_result","timestamp":"now","tool_id":"t","status":"success","output":42}),
            json!({"type":"tool_result","timestamp":"now","tool_id":"t","status":"error","error":{"type":"failure","message":null}}),
        ] {
            let mut events = fixture();
            events.insert(1, event);
            assert_eq!(observe(&events), GeminiStreamObservation::Incomplete);
        }
    }
}
