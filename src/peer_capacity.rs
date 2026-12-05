//! On-demand, read-only peer capacity contract (#1106).
//!
//! No daemon or host mutation is performed. Local adapters supply bounded observations;
//! incomplete evidence always fails closed. Transport,
//! peer authentication, runtime/role selection, and resource reservation belong to the caller.

use serde::{Deserialize, Serialize};

use crate::{runtime_adapter::RuntimeId, supervise::RoleCategory};

mod local;
mod remote;
pub use local::{
    probe_local_capacity, read_capacity_json, CapacityReport, CapacitySource,
    HostResourceObservation, LocalCapacityEvidence, LocalHostProbe, RuntimeRoleEvidence,
};
#[cfg(target_os = "linux")]
pub(crate) use remote::validate_authenticated_capacity_reply;
pub use remote::{
    probe_paired_ssh_capacity, LifecycleCapacityProbeConfig, PairedSshCapacityTarget,
};

/// Wire and observation bounds are independent of caller-selected admission limits.
pub const MAX_CAPACITY_BYTES: usize = 64 * 1024;
pub const MAX_CAPACITY_TTL_SECS: u64 = 300;
pub const MAX_QUALIFICATION_PAIRS: usize = 32;

/// Maximum tolerated positive clock skew; age limits also bound its magnitude.
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 5;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostActivityState {
    Idle,
    ProtectedSessionActive,
    #[default]
    ProtectedSessionUncertain,
    BusyOtherWork,
}

/// Aggregate result of every required signal for an activity class.
///
/// `Clear` requires complete, fresh affirmative evidence. A missing process in a single
/// snapshot does not establish freedom from gameplay, VR, or owner-protected activity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityProbeStatus {
    Clear,
    Active,
    #[default]
    Missing,
    Uncertain,
    Failed,
}

/// Caller-supplied clock and advertisement lifetime; no wall-clock reads are hidden here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCapacityQueryInput {
    pub now_unix_secs: u64,
    pub ttl_secs: u64,
}

/// Raw probe evidence. `None` means missing, failed, or uncertain, never zero known usage.
/// The timestamp must describe the observations, not the time a cached snapshot is queried.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerCapacitySnapshot {
    pub free_cpu_cores: Option<u32>,
    pub free_memory_bytes: Option<u64>,
    pub free_disk_bytes: Option<u64>,
    #[serde(deserialize_with = "optional_bounded_vec")]
    pub qualified_runtimes: Option<Vec<RuntimeId>>,
    #[serde(deserialize_with = "optional_bounded_vec")]
    pub qualified_role_categories: Option<Vec<RoleCategory>>,
    pub sampled_at_unix_secs: Option<u64>,
    pub activity_state: HostActivityState,
    /// Must cover all relevant gameplay, VR, and owner-designated protected sessions.
    pub protected_activity: ActivityProbeStatus,
    pub other_work: ActivityProbeStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroCapacityReason {
    ProtectedSessionActive,
    ProtectedSessionUncertain,
    BusyOtherWork,
    IncompleteProbeEvidence,
    ProbeFailed,
    NoUsableCapacity,
    StaleProbeEvidence,
    UnprovenQualification,
}

/// A probe failure is deliberately data, not permission to retry invasively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityProbeError;

/// Implementations MUST be read-only, bounded, and on demand: never mutate host state,
/// trigger GUI/prompt/focus/input actions, benchmark, or create heavy load. They must
/// report missing/failed/uncertain required evidence rather than infer that a host is idle.
/// `&self` documents the boundary; implementors remain responsible for external side effects.
pub trait CapacityProbe {
    fn snapshot(&self) -> Result<PeerCapacitySnapshot, CapacityProbeError>;
}

/// Immutable snapshot adapter for already captured observations and offline tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCapacityProbe {
    snapshot: PeerCapacitySnapshot,
}

impl SnapshotCapacityProbe {
    pub fn new(snapshot: PeerCapacitySnapshot) -> Self {
        Self { snapshot }
    }
}

impl CapacityProbe for SnapshotCapacityProbe {
    fn snapshot(&self) -> Result<PeerCapacitySnapshot, CapacityProbeError> {
        Ok(self.snapshot.clone())
    }
}

/// Measured free resources and independently qualified runtime/role sets.
/// These sets do not assert that every runtime supports every role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCapacity {
    pub free_cpu_cores: u32,
    pub free_memory_bytes: u64,
    pub free_disk_bytes: u64,
    #[serde(deserialize_with = "bounded_vec")]
    pub qualified_runtimes: Vec<RuntimeId>,
    #[serde(deserialize_with = "bounded_vec")]
    pub qualified_role_categories: Vec<RoleCategory>,
}

fn bounded_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Bounded<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("at most 32 qualification entries")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = seq.next_element()? {
                if entries.len() == MAX_QUALIFICATION_PAIRS {
                    return Err(serde::de::Error::custom("excessive qualification entries"));
                }
                entries.push(entry);
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_seq(Bounded(std::marker::PhantomData))
}

fn optional_bounded_vec<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Optional<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Optional<T> {
        type Value = Option<Vec<T>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null or at most 32 qualification entries")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            bounded_vec(d).map(Some)
        }
    }
    deserializer.deserialize_option(Optional(std::marker::PhantomData))
}

impl PeerCapacity {
    fn is_usable(&self) -> bool {
        self.free_cpu_cores > 0
            && self.free_memory_bytes > 0
            && self.free_disk_bytes > 0
            && !self.qualified_runtimes.is_empty()
            && !self.qualified_runtimes.contains(&RuntimeId::Fake)
            && !self.qualified_role_categories.is_empty()
            && self.qualified_runtimes.len() <= MAX_QUALIFICATION_PAIRS
            && self.qualified_role_categories.len() <= MAX_QUALIFICATION_PAIRS
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "AdvertisementWire")]
struct AdvertisementData {
    #[serde(flatten)]
    capacity: PeerCapacity,
    mars_version: String,
    sampled_at_unix_secs: u64,
    ttl_secs: u64,
    activity_state: HostActivityState,
    reason: Option<ZeroCapacityReason>,
}

// Explicit wire fields keep unknown/credential fields and duplicates out even
// though the public serialization retains its existing flattened layout.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvertisementWire {
    free_cpu_cores: u32,
    free_memory_bytes: u64,
    free_disk_bytes: u64,
    #[serde(deserialize_with = "bounded_vec")]
    qualified_runtimes: Vec<RuntimeId>,
    #[serde(deserialize_with = "bounded_vec")]
    qualified_role_categories: Vec<RoleCategory>,
    mars_version: String,
    sampled_at_unix_secs: u64,
    ttl_secs: u64,
    activity_state: HostActivityState,
    reason: Option<ZeroCapacityReason>,
}

impl From<AdvertisementWire> for AdvertisementData {
    fn from(w: AdvertisementWire) -> Self {
        Self {
            capacity: PeerCapacity {
                free_cpu_cores: w.free_cpu_cores,
                free_memory_bytes: w.free_memory_bytes,
                free_disk_bytes: w.free_disk_bytes,
                qualified_runtimes: w.qualified_runtimes,
                qualified_role_categories: w.qualified_role_categories,
            },
            mars_version: w.mars_version,
            sampled_at_unix_secs: w.sampled_at_unix_secs,
            ttl_secs: w.ttl_secs,
            activity_state: w.activity_state,
            reason: w.reason,
        }
    }
}

/// A normalized advertisement. Private fields preserve the busy = zero invariant;
/// deserialization passes through the same normalization as local probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "AdvertisementData")]
pub struct PeerCapacityAdvertisement {
    #[serde(flatten)]
    data: AdvertisementData,
}

fn activity_reason(state: HostActivityState) -> Option<ZeroCapacityReason> {
    match state {
        HostActivityState::Idle => None,
        HostActivityState::ProtectedSessionActive => {
            Some(ZeroCapacityReason::ProtectedSessionActive)
        }
        HostActivityState::ProtectedSessionUncertain => {
            Some(ZeroCapacityReason::ProtectedSessionUncertain)
        }
        HostActivityState::BusyOtherWork => Some(ZeroCapacityReason::BusyOtherWork),
    }
}

impl From<AdvertisementData> for PeerCapacityAdvertisement {
    fn from(mut data: AdvertisementData) -> Self {
        if let Some(reason) = activity_reason(data.activity_state) {
            data.reason = data.reason.or(Some(reason));
        } else if data.reason.is_none() && !data.capacity.is_usable() {
            data.reason = Some(ZeroCapacityReason::NoUsableCapacity);
        }
        if data.ttl_secs == 0
            || data.ttl_secs > MAX_CAPACITY_TTL_SECS
            || data.sampled_at_unix_secs == 0
            || data.mars_version.is_empty()
            || data.mars_version.len() > 64
            || !data
                .mars_version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-_".contains(&b))
        {
            data.reason = Some(ZeroCapacityReason::IncompleteProbeEvidence);
        }
        if data.reason.is_some() {
            data.capacity = PeerCapacity::default();
        }
        Self { data }
    }
}

impl PeerCapacityAdvertisement {
    pub fn capacity(&self) -> &PeerCapacity {
        &self.data.capacity
    }

    /// Available CPU slots, or zero when any prerequisite is unavailable.
    /// This is a capacity hint, not a reservation or task-specific placement approval.
    pub fn effective_capacity(&self) -> u32 {
        self.data.capacity.free_cpu_cores
    }

    pub fn mars_version(&self) -> &str {
        &self.data.mars_version
    }

    pub fn maco_version(&self) -> &str {
        self.mars_version()
    }

    /// Recheck without refreshing the original observation timestamp or lifetime.
    /// Placement must also validate paired trust and exact runtime/role qualification.
    pub fn checked_at(&self, now_unix_secs: u64, max_age_secs: u64) -> Self {
        let mut checked = self.clone();
        if !evaluate_for_dispatch(self, now_unix_secs, max_age_secs).is_admissible() {
            checked.data.reason = checked
                .data
                .reason
                .or(Some(ZeroCapacityReason::StaleProbeEvidence));
            checked.data.capacity = PeerCapacity::default();
        }
        checked
    }

    pub fn sampled_at_unix_secs(&self) -> u64 {
        self.data.sampled_at_unix_secs
    }

    pub fn ttl_secs(&self) -> u64 {
        self.data.ttl_secs
    }

    pub fn activity_state(&self) -> HostActivityState {
        self.data.activity_state
    }

    pub fn reason(&self) -> Option<ZeroCapacityReason> {
        self.data.reason
    }
}

/// Query exactly once. Call again immediately before dispatch for a fresh host observation;
/// evaluating an older advertisement cannot discover activity that began after its sample.
pub fn query_capacity(
    probe: &(impl CapacityProbe + ?Sized),
    input: PeerCapacityQueryInput,
) -> PeerCapacityAdvertisement {
    let (snapshot, probe_failed) = match probe.snapshot() {
        Ok(snapshot) => (snapshot, false),
        Err(CapacityProbeError) => (PeerCapacitySnapshot::default(), true),
    };
    let (activity_state, mut reason) = if probe_failed {
        (
            HostActivityState::ProtectedSessionUncertain,
            Some(ZeroCapacityReason::ProbeFailed),
        )
    } else if snapshot.activity_state != HostActivityState::Idle {
        (
            snapshot.activity_state,
            activity_reason(snapshot.activity_state),
        )
    } else if snapshot.protected_activity == ActivityProbeStatus::Active {
        (
            HostActivityState::ProtectedSessionActive,
            Some(ZeroCapacityReason::ProtectedSessionActive),
        )
    } else if snapshot.protected_activity != ActivityProbeStatus::Clear
        || !matches!(
            snapshot.other_work,
            ActivityProbeStatus::Clear | ActivityProbeStatus::Active
        )
    {
        (
            HostActivityState::ProtectedSessionUncertain,
            Some(ZeroCapacityReason::IncompleteProbeEvidence),
        )
    } else if snapshot.other_work == ActivityProbeStatus::Active {
        (
            HostActivityState::BusyOtherWork,
            Some(ZeroCapacityReason::BusyOtherWork),
        )
    } else {
        (HostActivityState::Idle, None)
    };
    let capacity = match (
        snapshot.free_cpu_cores,
        snapshot.free_memory_bytes,
        snapshot.free_disk_bytes,
        snapshot.qualified_runtimes,
        snapshot.qualified_role_categories,
        snapshot.sampled_at_unix_secs,
    ) {
        (Some(cpu), Some(memory), Some(disk), Some(runtimes), Some(roles), Some(_)) => {
            PeerCapacity {
                free_cpu_cores: cpu,
                free_memory_bytes: memory,
                free_disk_bytes: disk,
                qualified_runtimes: runtimes,
                qualified_role_categories: roles,
            }
        }
        _ => {
            reason = reason.or(Some(ZeroCapacityReason::IncompleteProbeEvidence));
            PeerCapacity::default()
        }
    };
    let advertisement: PeerCapacityAdvertisement = AdvertisementData {
        capacity,
        mars_version: env!("CARGO_PKG_VERSION").to_owned(),
        sampled_at_unix_secs: snapshot.sampled_at_unix_secs.unwrap_or(input.now_unix_secs),
        ttl_secs: input.ttl_secs,
        activity_state,
        reason,
    }
    .into();
    advertisement.checked_at(
        input.now_unix_secs,
        input.ttl_secs.min(MAX_CAPACITY_TTL_SECS),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchRefusalReason {
    CapacityUnavailable(ZeroCapacityReason),
    FutureTimestamp,
    TtlExpired,
    MaxAgeExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum DispatchDecision {
    Admissible { capacity: PeerCapacity },
    Refused { reason: DispatchRefusalReason },
}

impl DispatchDecision {
    pub fn is_admissible(&self) -> bool {
        matches!(self, Self::Admissible { .. })
    }

    pub fn effective_capacity(&self) -> u32 {
        match self {
            Self::Admissible { capacity } => capacity.free_cpu_cores,
            Self::Refused { .. } => 0,
        }
    }
}

/// Read-only pre-dispatch check. Equality with either age limit is accepted; zero limits
/// disable admission. Future skew must fit the tolerance AND both age limits, so a short
/// lifetime cannot be extended by clock skew. Timestamp arithmetic never wraps.
/// This evaluates a sample only; it does not reserve resources or launch work.
pub fn evaluate_for_dispatch(
    advertisement: &PeerCapacityAdvertisement,
    now_unix_secs: u64,
    max_age_secs: u64,
) -> DispatchDecision {
    let data = &advertisement.data;
    let future_skew = data.sampled_at_unix_secs.saturating_sub(now_unix_secs);
    let age = now_unix_secs.abs_diff(data.sampled_at_unix_secs);
    let refusal = if future_skew > CLOCK_SKEW_TOLERANCE_SECS {
        Some(DispatchRefusalReason::FutureTimestamp)
    } else if data.ttl_secs == 0 || age > data.ttl_secs {
        Some(DispatchRefusalReason::TtlExpired)
    } else if max_age_secs == 0 || age > max_age_secs {
        Some(DispatchRefusalReason::MaxAgeExceeded)
    } else if let Some(reason) = activity_reason(data.activity_state).or(data.reason) {
        Some(DispatchRefusalReason::CapacityUnavailable(reason))
    } else if !data.capacity.is_usable() {
        Some(DispatchRefusalReason::CapacityUnavailable(
            ZeroCapacityReason::NoUsableCapacity,
        ))
    } else {
        None
    };
    match refusal {
        Some(reason) => DispatchDecision::Refused { reason },
        None => DispatchDecision::Admissible {
            capacity: data.capacity.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn healthy_snapshot() -> PeerCapacitySnapshot {
        PeerCapacitySnapshot {
            free_cpu_cores: Some(4),
            free_memory_bytes: Some(8_000_000_000),
            free_disk_bytes: Some(100_000_000_000),
            qualified_runtimes: Some(vec![RuntimeId::Codex]),
            qualified_role_categories: Some(vec![RoleCategory::NonDelegatingTerminalWorker]),
            sampled_at_unix_secs: Some(NOW),
            activity_state: HostActivityState::Idle,
            protected_activity: ActivityProbeStatus::Clear,
            other_work: ActivityProbeStatus::Clear,
        }
    }

    fn advertise(snapshot: PeerCapacitySnapshot) -> PeerCapacityAdvertisement {
        query_capacity(
            &SnapshotCapacityProbe::new(snapshot),
            PeerCapacityQueryInput {
                now_unix_secs: NOW,
                ttl_secs: 30,
            },
        )
    }

    fn assert_zero(advertisement: &PeerCapacityAdvertisement) {
        assert_eq!(advertisement.capacity(), &PeerCapacity::default());
        assert_eq!(advertisement.effective_capacity(), 0);
        assert!(advertisement.reason().is_some());
        let decision = evaluate_for_dispatch(advertisement, NOW, 30);
        assert!(!decision.is_admissible());
        assert_eq!(decision.effective_capacity(), 0);
    }

    #[test]
    fn idle_healthy_capacity_is_advertised_and_fresh_recheck_passes() {
        let advertisement = advertise(healthy_snapshot());
        assert_eq!(advertisement.effective_capacity(), 4);
        assert_eq!(advertisement.capacity().free_memory_bytes, 8_000_000_000);
        assert_eq!(advertisement.capacity().free_disk_bytes, 100_000_000_000);
        assert_eq!(
            advertisement.capacity().qualified_runtimes,
            vec![RuntimeId::Codex]
        );
        assert_eq!(
            advertisement.capacity().qualified_role_categories,
            vec![RoleCategory::NonDelegatingTerminalWorker]
        );
        assert_eq!(advertisement.mars_version(), env!("CARGO_PKG_VERSION"));
        assert_eq!(advertisement.sampled_at_unix_secs(), NOW);
        assert_eq!(advertisement.ttl_secs(), 30);
        assert_eq!(advertisement.activity_state(), HostActivityState::Idle);
        assert_eq!(advertisement.reason(), None);
        let decision = evaluate_for_dispatch(&advertisement, NOW + 1, 10);
        assert!(decision.is_admissible());
        assert_eq!(decision.effective_capacity(), 4);
    }

    #[test]
    fn protected_uncertain_and_busy_states_clear_every_capacity_field() {
        for state in [
            HostActivityState::ProtectedSessionActive,
            HostActivityState::ProtectedSessionUncertain,
            HostActivityState::BusyOtherWork,
        ] {
            let advertisement = advertise(PeerCapacitySnapshot {
                activity_state: state,
                ..healthy_snapshot()
            });
            assert_zero(&advertisement);
            assert_eq!(advertisement.activity_state(), state);
            assert_eq!(advertisement.reason(), activity_reason(state));
        }
    }

    #[test]
    fn activity_signals_override_claimed_idle_state() {
        for status in [
            ActivityProbeStatus::Active,
            ActivityProbeStatus::Missing,
            ActivityProbeStatus::Uncertain,
            ActivityProbeStatus::Failed,
        ] {
            for protected in [true, false] {
                let mut snapshot = healthy_snapshot();
                if protected {
                    snapshot.protected_activity = status;
                } else {
                    snapshot.other_work = status;
                }
                assert_zero(&advertise(snapshot));
            }
        }
    }

    #[test]
    fn each_missing_required_observation_clears_capacity() {
        for field in 0..6 {
            let mut snapshot = healthy_snapshot();
            match field {
                0 => snapshot.free_cpu_cores = None,
                1 => snapshot.free_memory_bytes = None,
                2 => snapshot.free_disk_bytes = None,
                3 => snapshot.qualified_runtimes = None,
                4 => snapshot.qualified_role_categories = None,
                _ => snapshot.sampled_at_unix_secs = None,
            }
            let advertisement = advertise(snapshot);
            assert_zero(&advertisement);
            assert_eq!(
                advertisement.reason(),
                Some(ZeroCapacityReason::IncompleteProbeEvidence)
            );
        }
        assert_zero(&advertise(PeerCapacitySnapshot::default()));
    }

    #[test]
    fn empty_or_zero_resources_are_not_dispatchable() {
        for field in 0..5 {
            let mut snapshot = healthy_snapshot();
            match field {
                0 => snapshot.free_cpu_cores = Some(0),
                1 => snapshot.free_memory_bytes = Some(0),
                2 => snapshot.free_disk_bytes = Some(0),
                3 => snapshot.qualified_runtimes = Some(vec![]),
                _ => snapshot.qualified_role_categories = Some(vec![]),
            }
            assert_zero(&advertise(snapshot));
        }
    }

    #[test]
    fn probe_failure_is_zero_and_read_only_snapshot_does_not_mutate() {
        struct FailedProbe;
        impl CapacityProbe for FailedProbe {
            fn snapshot(&self) -> Result<PeerCapacitySnapshot, CapacityProbeError> {
                Err(CapacityProbeError)
            }
        }
        let input = PeerCapacityQueryInput {
            now_unix_secs: NOW,
            ttl_secs: 30,
        };
        let failed = query_capacity(&FailedProbe, input);
        assert_zero(&failed);
        assert_eq!(failed.reason(), Some(ZeroCapacityReason::ProbeFailed));
        let probe = SnapshotCapacityProbe::new(healthy_snapshot());
        let before = probe.clone();
        assert_eq!(query_capacity(&probe, input), query_capacity(&probe, input));
        assert_eq!(probe, before);
    }

    #[test]
    fn stale_or_excessively_future_samples_have_zero_dispatch_capacity() {
        let advertisement = advertise(healthy_snapshot());
        for (now, max_age, reason) in [
            (NOW + 31, 60, DispatchRefusalReason::TtlExpired),
            (NOW + 11, 10, DispatchRefusalReason::MaxAgeExceeded),
            (NOW - 6, 30, DispatchRefusalReason::FutureTimestamp),
            (NOW, 0, DispatchRefusalReason::MaxAgeExceeded),
            (u64::MAX, u64::MAX, DispatchRefusalReason::TtlExpired),
        ] {
            let decision = evaluate_for_dispatch(&advertisement, now, max_age);
            assert_eq!(decision, DispatchDecision::Refused { reason });
            assert_eq!(decision.effective_capacity(), 0);
        }
        assert!(evaluate_for_dispatch(&advertisement, NOW + 30, 30).is_admissible());
        assert!(evaluate_for_dispatch(&advertisement, NOW - 5, 30).is_admissible());
        assert!(!evaluate_for_dispatch(&advertisement, NOW - 5, 4).is_admissible());
        let mut zero_ttl = advertisement.clone();
        zero_ttl.data.ttl_secs = 0;
        assert!(!evaluate_for_dispatch(&zero_ttl, NOW, 30).is_admissible());
    }

    #[test]
    fn dispatch_uses_new_activity_evidence_without_refreshing_cached_sample_time() {
        let cached = advertise(healthy_snapshot());
        assert!(evaluate_for_dispatch(&cached, NOW + 1, 30).is_admissible());
        let busy = advertise(PeerCapacitySnapshot {
            other_work: ActivityProbeStatus::Active,
            ..healthy_snapshot()
        });
        assert_zero(&busy);
        // Querying at NOW must not refresh an observation captured earlier.
        let old = advertise(PeerCapacitySnapshot {
            sampled_at_unix_secs: Some(NOW - 31),
            ..healthy_snapshot()
        });
        assert_eq!(old.sampled_at_unix_secs(), NOW - 31);
        assert_eq!(evaluate_for_dispatch(&old, NOW, 30).effective_capacity(), 0);
    }

    #[test]
    fn wire_roundtrip_and_non_idle_wire_values_preserve_zero_invariant() {
        let healthy = advertise(healthy_snapshot());
        let wire = serde_json::to_value(&healthy).expect("serialize advertisement");
        assert_eq!(wire["free_cpu_cores"], 4);
        assert_eq!(
            serde_json::from_value::<PeerCapacityAdvertisement>(wire.clone())
                .expect("deserialize advertisement"),
            healthy
        );
        for state in [
            "protected_session_active",
            "protected_session_uncertain",
            "busy_other_work",
        ] {
            let mut wire = wire.clone();
            wire["activity_state"] = serde_json::json!(state);
            assert_zero(&serde_json::from_value(wire).expect("normalize received advertisement"));
        }
    }

    #[test]
    fn wire_bounds_unknown_fields_and_invalid_lifetimes_fail_closed() {
        let healthy = serde_json::to_value(advertise(healthy_snapshot())).unwrap();
        for ttl in [0, MAX_CAPACITY_TTL_SECS + 1, u64::MAX] {
            let mut wire = healthy.clone();
            wire["ttl_secs"] = serde_json::json!(ttl);
            assert_zero(&serde_json::from_value(wire).unwrap());
        }
        for field in ["qualified_runtimes", "qualified_role_categories"] {
            let mut wire = healthy.clone();
            wire[field] =
                serde_json::json!(vec![wire[field][0].clone(); MAX_QUALIFICATION_PAIRS + 1]);
            assert!(serde_json::from_value::<PeerCapacityAdvertisement>(wire).is_err());
        }
        let mut wire = healthy;
        wire["access_token"] = serde_json::json!("secret-sentinel");
        assert!(serde_json::from_value::<PeerCapacityAdvertisement>(wire).is_err());
    }
}
