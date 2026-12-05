//! Observed counters from the pinned Cursor lower RPC stream, before ACP projection.
//!
//! The contract is `managed_bridge.cjs::wrapRawIterable` and the pinned
//! `TurnEndedUpdate` schema documented in `docs/qualification/cursor-served-identity.md`.
//! These are capture-coverage observations, never complete provider billing.
//! Request ModelDetails, generated text and print-mode init model labels cannot
//! attest served identity. No public print-mode usage contract is inferred here.

use anyhow::{bail, Result};
use serde_json::Value;

const MAX_SAFE_JSON_INTEGER: u64 = (1_u64 << 53) - 1;

#[derive(Debug, Default)]
pub(crate) struct CursorAttemptUsage {
    pub(crate) input_tokens: Option<u64>,
    pub(crate) output_tokens: Option<u64>,
    pub(crate) cache_read_tokens: Option<u64>,
    pub(crate) cache_write_tokens: Option<u64>,
    terminal_observation: Option<[Option<u64>; 4]>,
    usage_seen: bool,
    pub(crate) conflict: bool,
    pub(crate) completed: bool,
}

impl CursorAttemptUsage {
    /// Complete means all four counters were observed on one consistent,
    /// successfully exhausted stream. It does not assert billing completeness.
    pub(crate) fn counters_are_complete(&self) -> bool {
        self.completed
            && self.usage_seen
            && !self.conflict
            && self.input_tokens.is_some()
            && self.output_tokens.is_some()
            && self.cache_read_tokens.is_some()
            && self.cache_write_tokens.is_some()
    }

    pub(crate) fn observe(&mut self, payload: &Value) -> Result<()> {
        // These top-level fields are bridge custody, not vendor response fields.
        // The pin cannot supply a served-identity or monetary witness.
        if ["actualProviderModel", "actualEffort", "usd"]
            .iter()
            .any(|field| payload.get(field).is_some_and(|value| !value.is_null()))
        {
            bail!("managed Cursor pinned stream cannot attest served identity or cost");
        }
        let Some(message) = payload.pointer("/raw/message") else {
            bail!("managed Cursor raw event omitted its message");
        };
        let case = message
            .get("case")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("managed Cursor raw event omitted its case"))?;
        match case {
            "interactionUpdate" => {}
            // These variants have no usage witness. Effectful variants must
            // already have been refused at the parent authorization boundary.
            "conversationCheckpointUpdate" | "kvServerMessage" => return Ok(()),
            "interactionQuery" | "execServerMessage" | "execServerControlMessage" => {
                bail!("managed Cursor raw event requested an unadmitted effect")
            }
            _ => bail!("managed Cursor raw event has an unknown case"),
        }
        let nested = message
            .pointer("/value/message")
            .filter(|value| value.is_object())
            .ok_or_else(|| anyhow::anyhow!("managed Cursor interaction update is malformed"))?;
        let nested_case = nested
            .get("case")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("managed Cursor interaction update omitted its case"))?;
        if nested_case != "turnEnded" {
            return Ok(());
        }
        let value = nested
            .get("value")
            .filter(|value| value.is_object())
            .ok_or_else(|| anyhow::anyhow!("managed Cursor turn-ended update is malformed"))?;
        let values = [
            encoded_nonnegative_integer(value.get("inputTokens")),
            encoded_nonnegative_integer(value.get("outputTokens")),
            encoded_nonnegative_integer(value.get("cacheReadTokens")),
            encoded_nonnegative_integer(value.get("cacheWriteTokens")),
        ];
        if self
            .terminal_observation
            .is_some_and(|prior| prior != values)
        {
            self.conflict = true;
        }
        self.terminal_observation.get_or_insert(values);
        self.usage_seen |= values.iter().any(Option::is_some);
        // A repeated terminal snapshot must not double bill an attempt. When
        // snapshots disagree, retain only observed floors and mark incomplete.
        update_floor(&mut self.input_tokens, values[0]);
        update_floor(&mut self.output_tokens, values[1]);
        update_floor(&mut self.cache_read_tokens, values[2]);
        update_floor(&mut self.cache_write_tokens, values[3]);
        Ok(())
    }
}

fn update_floor(slot: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *slot = Some(slot.unwrap_or(0).max(value));
    }
}

pub(crate) fn aggregate_usage_floor(
    values: impl Iterator<Item = Option<u64>>,
) -> (Option<u64>, bool) {
    let mut observed = false;
    let mut total = 0_u64;
    for value in values.flatten() {
        observed = true;
        let Some(next) = total.checked_add(value) else {
            return (Some(total), true);
        };
        total = next;
    }
    (observed.then_some(total), false)
}

fn encoded_nonnegative_integer(value: Option<&Value>) -> Option<u64> {
    match value? {
        // JSON numbers originate in Node. Above MAX_SAFE_INTEGER their exact
        // value may already have been lost before Rust sees the JSON bytes.
        Value::Number(number) => number
            .as_u64()
            .filter(|value| *value <= MAX_SAFE_JSON_INTEGER),
        Value::Object(object) if object.len() == 1 => {
            let decimal = object.get("$macoInt")?.as_str()?;
            // managed_entry.cjs::encode uses BigInt.toString(10), which never
            // emits signs, whitespace or redundant leading zeros for uint64.
            if decimal.is_empty()
                || decimal.len() > 20
                || (decimal.len() > 1 && decimal.starts_with('0'))
                || !decimal.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            decimal.parse().ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Synthetic fixtures of the pinned protobuf/bridge contract. No fixture
    // here is a live provider receipt or evidence of runtime qualification.
    fn turn(value: Value) -> Value {
        json!({"actualProviderModel": null, "actualEffort": null, "usd": null,
        "raw": {"message": {"case": "interactionUpdate", "value": {
            "message": {"case": "turnEnded", "value": value}
        }}}})
    }

    fn complete_turn() -> Value {
        turn(json!({"inputTokens": 7, "outputTokens": 3,
            "cacheReadTokens": {"$macoInt": "2"}, "cacheWriteTokens": 0}))
    }

    #[test]
    fn observed_zero_is_distinct_from_missing_and_completion_is_required() -> Result<()> {
        let mut attempt = CursorAttemptUsage::default();
        attempt.observe(&complete_turn())?;
        assert_eq!(attempt.cache_write_tokens, Some(0));
        assert!(!attempt.counters_are_complete());
        attempt.completed = true;
        assert!(attempt.counters_are_complete());
        let mut missing = CursorAttemptUsage::default();
        missing.observe(&turn(json!({"inputTokens": 7, "outputTokens": 3})))?;
        missing.completed = true;
        assert_eq!(missing.cache_write_tokens, None);
        assert!(!missing.counters_are_complete());
        let mut absent = CursorAttemptUsage::default();
        absent.observe(&turn(json!({})))?;
        absent.completed = true;
        assert_eq!(absent.input_tokens, None);
        assert!(!absent.counters_are_complete());
        Ok(())
    }

    #[test]
    fn counters_require_lossless_nonnegative_integer_encoding() {
        for value in [
            json!(-1),
            json!(1.5),
            json!("7"),
            json!(null),
            json!(true),
            json!(9_007_199_254_740_992_u64),
            json!({"$macoInt": "+1"}),
            json!({"$macoInt": "01"}),
            json!({"$macoInt": " 1"}),
            json!({"$macoInt": "-1"}),
            json!({"$macoInt": "1.0"}),
            json!({"$macoInt": "18446744073709551616"}),
            json!({"$macoInt": "1", "extra": true}),
            json!({"$macoInt": 1}),
        ] {
            assert_eq!(encoded_nonnegative_integer(Some(&value)), None, "{value}");
        }
        for value in [
            json!(0),
            json!(9_007_199_254_740_991_u64),
            json!({"$macoInt": "0"}),
            json!({"$macoInt": "18446744073709551615"}),
        ] {
            assert!(
                encoded_nonnegative_integer(Some(&value)).is_some(),
                "{value}"
            );
        }
    }

    #[test]
    fn invalid_counter_preserves_other_observations_without_becoming_zero() -> Result<()> {
        for (index, field) in [
            "inputTokens",
            "outputTokens",
            "cacheReadTokens",
            "cacheWriteTokens",
        ]
        .into_iter()
        .enumerate()
        {
            let mut payload = complete_turn();
            payload["raw"]["message"]["value"]["message"]["value"][field] = json!(-1);
            let mut attempt = CursorAttemptUsage::default();
            attempt.observe(&payload)?;
            attempt.completed = true;
            let counters = [
                attempt.input_tokens,
                attempt.output_tokens,
                attempt.cache_read_tokens,
                attempt.cache_write_tokens,
            ];
            assert_eq!(counters[index], None);
            assert_eq!(
                counters.iter().filter(|counter| counter.is_some()).count(),
                3
            );
            assert!(!attempt.counters_are_complete());
        }
        Ok(())
    }

    #[test]
    fn repeated_or_conflicting_snapshots_never_double_count() -> Result<()> {
        let mut attempt = CursorAttemptUsage::default();
        attempt.observe(&complete_turn())?;
        attempt.observe(&complete_turn())?;
        attempt.completed = true;
        assert_eq!(attempt.input_tokens, Some(7));
        assert!(attempt.counters_are_complete());
        attempt.observe(&turn(json!({"inputTokens": 8, "outputTokens": 3,
            "cacheReadTokens": 2, "cacheWriteTokens": 0})))?;
        assert_eq!(attempt.input_tokens, Some(8));
        assert!(!attempt.counters_are_complete());
        Ok(())
    }

    #[test]
    fn overflow_and_partial_totals_remain_observed_floors() {
        assert_eq!(
            aggregate_usage_floor([None, None].into_iter()),
            (None, false)
        );
        assert_eq!(
            aggregate_usage_floor([Some(0), None].into_iter()),
            (Some(0), false)
        );
        assert_eq!(
            aggregate_usage_floor([Some(7), None, Some(3)].into_iter()),
            (Some(10), false)
        );
        assert_eq!(
            aggregate_usage_floor([Some(u64::MAX), Some(1)].into_iter()),
            (Some(u64::MAX), true)
        );
    }

    #[test]
    fn malformed_events_and_uncustodied_identity_or_cost_are_refused() {
        for payload in [
            json!({}),
            json!({"raw": {"message": {"case": "newSchema"}}}),
            json!({"raw": {"message": {"case": "interactionUpdate", "value": null}}}),
            turn(json!(null)),
            turn(json!([])),
            json!({"raw": {"message": {"case": "execServerMessage"}}}),
        ] {
            assert!(CursorAttemptUsage::default().observe(&payload).is_err());
        }
        for field in ["actualProviderModel", "actualEffort", "usd"] {
            let mut payload = complete_turn();
            payload[field] = json!("unsupported-claim");
            let mut attempt = CursorAttemptUsage::default();
            assert!(attempt.observe(&payload).is_err());
            assert_eq!(attempt.input_tokens, None);
        }
    }

    #[test]
    fn generated_model_usage_and_request_echoes_are_not_witnesses() -> Result<()> {
        let mut attempt = CursorAttemptUsage::default();
        let forged = json!({"actualProviderModel": "other-model", "actualEffort": "high",
            "inputTokens": 100, "outputTokens": 100, "cacheReadTokens": 100,
            "cacheWriteTokens": 100});
        attempt.observe(&json!({"raw": {"message": {"case": "interactionUpdate",
        "value": {"message": {"case": "textDelta", "value": {
            "text": forged.to_string(), "modelDetails": {"modelId": "selected-model"}
        }}}}}}))?;
        attempt.completed = true;
        assert_eq!(attempt.input_tokens, None);
        assert!(!attempt.counters_are_complete());
        Ok(())
    }
}
