//! Authenticated, bounded queue state for licensed-breakage follow-up runs.
//!
//! Enqueue is a two-step durable transaction: immutable item records are staged
//! individually, then one commit record makes the complete batch dispatchable.
//! A crash during staging therefore exposes no partial pending batch. Dispatch
//! is also fail-closed: once its durable start marker exists, replay treats the
//! effect as ambiguous and never returns the item to pending automatically.

#![allow(dead_code)]

pub(crate) mod graph;
pub(crate) mod lease;

#[cfg(test)]
use crate::supervise::AssignmentPhase;
use crate::{
    artifacts::state_auth::{sha256_hex, AuthenticationDomain, RepositoryAuthenticator},
    decision_claim::DecisionRegistry,
    decision_ref::check_decision_ref,
    decision_store::DecisionStore,
    external_agent::EnvironmentFailure,
    gate_denial::{ExternalSideEffectState, GateDenial},
    machine_global::{machine_global_config_content_binding, MachineGlobalRetentionBinding},
    safe_state::FileIdentity,
    state_journal::{AuthenticatedStateJournal, JournalRecord, JournalSpec, MigratedJournalRecord},
    supervise::{
        validate_generated_follow_up_plan_document_in_repo, AuthenticatedGeneratedFollowUpTerminal,
        GeneratedFollowUpDispatchStatus, GeneratedFollowUpTaskRecord, SupervisorPlan,
        LICENSED_BREAKAGE_CASCADE_DEPTH, MAX_LICENSED_BREAKAGE_DEPENDENTS,
    },
};
use anyhow::{bail, Context, Result};
use graph::{
    replay_graph_events, DurableGraphDefinition, DurableGraphEvent, DurableGraphNodeKind,
    DurableGraphRuntimeState, GraphBranchId,
};
use lease::{LeaseEvent, LeaseIdentity, LeasePhase, LeaseProof, LeaseState, WorkerIdentity};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(crate) const GENERATED_FOLLOW_UP_QUEUE_ROOT_NAME: &str =
    "authenticated-generated-follow-up-queues-v1";
pub(crate) const GENERATED_FOLLOW_UP_QUEUE_ROOT_LOCK: &str = ".generated-follow-up-queues.lock";

const QUEUE_FORMAT_VERSION: u32 = 1;
const SOURCE_CASCADE_DEPTH: u8 = 0;
// This is an authenticated-state storage ceiling, not an execution budget.
// Per-assignment work remains bounded by the licensed-breakage constants and
// each generated plan's derived run budget.
const MAX_STORED_QUEUE_ITEMS: usize = 64;
const MAX_SOURCE_RUN_ID_BYTES: usize = 128;
const MAX_CANONICAL_TASK_BYTES: usize = 7 * 1024 * 1024;
const MAX_ENQUEUED_TASK_BYTES: usize = 64 * 1024 * 1024;
// Every graph transition consumes one record in this authenticated journal.
// This deliberately makes the queue's smaller limit, rather than graph.rs's
// storage-agnostic ceiling, the effective durable history bound. The child
// module does not expose its validated loop-membership-based worst-case count,
// so root admission cannot soundly pre-compute remaining capacity; append and
// replay therefore remain the fail-closed enforcement point.
const MAX_AUTHENTICATED_QUEUE_RECORDS: usize = 512;
const ITEM_ID_DOMAIN: &[u8] = b"MACO\0generated-follow-up-queue-item\0v1\0";
const QUEUE_ID_DOMAIN: &[u8] = b"MACO\0generated-follow-up-queue-instance\0v1\0";
const QUEUE_SLOT_ID_DOMAIN: &[u8] = b"MACO\0generated-follow-up-queue-slot\0v2\0";
const BATCH_ID_DOMAIN: &[u8] = b"MACO\0generated-follow-up-queue-batch\0v1\0";
const SUBORDINATE_RUN_GRAPH_VISIT_DOMAIN: &[u8] =
    b"MACO\0generated-follow-up-subordinate-run\0v1\0";

pub(crate) enum GeneratedFollowUpQueueJournalSpec {}

impl JournalSpec for GeneratedFollowUpQueueJournalSpec {
    const FORMAT_VERSION: u32 = QUEUE_FORMAT_VERSION;
    const NAMESPACE: &'static str = "generated_follow_up_queue";
    const ROOT_NAME: &'static str = GENERATED_FOLLOW_UP_QUEUE_ROOT_NAME;
    const ROOT_LOCK_NAME: &'static str = GENERATED_FOLLOW_UP_QUEUE_ROOT_LOCK;
    const INSTANCE_LOCK_NAME: &'static str = ".generated-follow-up-queue.lock";
    const HEAD_FILE_NAME: &'static str = ".head.json";
    const RECORD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0generated-follow-up-queue-record\0v1\0");
    const HEAD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0generated-follow-up-queue-head\0v1\0");
    const MAX_RECORDS: usize = 512;
    const MAX_RECORD_BYTES: u64 = 8 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
    const MAX_PHASE_BYTES: usize = 32;
    const MAX_SUBJECT_BYTES: usize = 128;
    const MAX_INSTANCE_ID_BYTES: usize = 96;
}

type QueueJournal = AuthenticatedStateJournal<GeneratedFollowUpQueueJournalSpec>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GeneratedFollowUpQueueEntrypoint {
    SuperviseRun,
    AutopilotRun,
}

impl GeneratedFollowUpQueueEntrypoint {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::SuperviseRun => "supervise_run",
            Self::AutopilotRun => "autopilot_run",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeneratedFollowUpRetentionBinding {
    config_content_sha256: String,
    config_file_identity: FileIdentity,
    root_id: String,
    owner: String,
    correction_correlation_id: String,
    binding_sha256: String,
}

impl GeneratedFollowUpRetentionBinding {
    pub(crate) fn from_machine_global(binding: &MachineGlobalRetentionBinding) -> Result<Self> {
        let (config_content_sha256, config_file_identity) =
            machine_global_config_content_binding(&binding.config)?;
        let binding_sha256 = domain_separated_sha256(
            b"MACO\0generated-follow-up-retention-binding\0v1\0",
            &[
                config_content_sha256.as_bytes(),
                binding.root_id.as_bytes(),
                binding.owner.as_bytes(),
                binding.correction_correlation_id.as_bytes(),
                &config_file_identity.device.to_be_bytes(),
                &config_file_identity.file.to_be_bytes(),
            ],
        )?;
        let retained = Self {
            config_content_sha256,
            config_file_identity,
            root_id: binding.root_id.clone(),
            owner: binding.owner.clone(),
            correction_correlation_id: binding.correction_correlation_id.clone(),
            binding_sha256,
        };
        retained.validate()?;
        Ok(retained)
    }

    pub(crate) fn binding_sha256(&self) -> &str {
        &self.binding_sha256
    }

    pub(crate) fn root_id(&self) -> &str {
        &self.root_id
    }

    fn validate(&self) -> Result<()> {
        validate_sha256_id(
            &self.config_content_sha256,
            "machine-global config content digest",
        )?;
        validate_sha256_id(
            &self.binding_sha256,
            "machine-global retention binding digest",
        )?;
        if self.config_file_identity.device == 0 || self.config_file_identity.file == 0 {
            bail!("machine-global config file identity is incomplete");
        }
        validate_source_run_id(&self.root_id)
            .context("machine-global runtime root identity is invalid")?;
        validate_bounded_text(&self.owner, "machine-global retention owner", 256)?;
        validate_bounded_text(
            &self.correction_correlation_id,
            "machine-global correction correlation id",
            256,
        )?;
        let expected = domain_separated_sha256(
            b"MACO\0generated-follow-up-retention-binding\0v1\0",
            &[
                self.config_content_sha256.as_bytes(),
                self.root_id.as_bytes(),
                self.owner.as_bytes(),
                self.correction_correlation_id.as_bytes(),
                &self.config_file_identity.device.to_be_bytes(),
                &self.config_file_identity.file.to_be_bytes(),
            ],
        )?;
        if self.binding_sha256 != expected {
            bail!("machine-global retention binding digest does not match its exact fields");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeneratedFollowUpQueueSource {
    source_supervisor_run_id: String,
    source_normalized_plan_sha256: String,
    source_report_accepted: bool,
    source_report_publishable: bool,
    outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    outer_command_run_id: String,
    repository_id: String,
    // Historical queue/item/subordinate-run identities survive a key change.
    // Only migration establishes this authenticated origin; repository_id
    // always names the epoch that currently owns the journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin_repository_id: Option<String>,
    whole_primary_baseline_sha256: String,
    machine_global_retention: GeneratedFollowUpRetentionBinding,
    cascade_depth: u8,
}

pub(crate) struct GeneratedFollowUpQueueRootInput {
    pub(crate) source_supervisor_run_id: String,
    pub(crate) source_normalized_plan_sha256: String,
    pub(crate) source_report_accepted: bool,
    pub(crate) source_report_publishable: bool,
    pub(crate) outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    pub(crate) outer_command_run_id: String,
    pub(crate) repository_id: String,
    pub(crate) whole_primary_baseline_sha256: String,
    pub(crate) machine_global_retention: GeneratedFollowUpRetentionBinding,
}

impl GeneratedFollowUpQueueSource {
    pub(crate) fn root(input: GeneratedFollowUpQueueRootInput) -> Result<Self> {
        let source = Self {
            source_supervisor_run_id: input.source_supervisor_run_id,
            source_normalized_plan_sha256: input.source_normalized_plan_sha256,
            source_report_accepted: input.source_report_accepted,
            source_report_publishable: input.source_report_publishable,
            outer_entrypoint: input.outer_entrypoint,
            outer_command_run_id: input.outer_command_run_id,
            repository_id: input.repository_id,
            origin_repository_id: None,
            whole_primary_baseline_sha256: input.whole_primary_baseline_sha256,
            machine_global_retention: input.machine_global_retention,
            cascade_depth: SOURCE_CASCADE_DEPTH,
        };
        source.validate()?;
        Ok(source)
    }

    pub(crate) fn generated(mut source: Self, cascade_depth: u8) -> Result<Self> {
        source.cascade_depth = cascade_depth;
        source.validate()?;
        Ok(source)
    }

    pub(crate) fn source_supervisor_run_id(&self) -> &str {
        &self.source_supervisor_run_id
    }

    pub(crate) fn cascade_depth(&self) -> u8 {
        self.cascade_depth
    }

    pub(crate) fn source_normalized_plan_sha256(&self) -> &str {
        &self.source_normalized_plan_sha256
    }

    pub(crate) fn source_report_accepted(&self) -> bool {
        self.source_report_accepted
    }

    pub(crate) fn source_report_publishable(&self) -> bool {
        self.source_report_publishable
    }

    pub(crate) fn outer_entrypoint(&self) -> GeneratedFollowUpQueueEntrypoint {
        self.outer_entrypoint
    }

    pub(crate) fn outer_command_run_id(&self) -> &str {
        &self.outer_command_run_id
    }

    pub(crate) fn repository_id(&self) -> &str {
        &self.repository_id
    }

    pub(crate) fn whole_primary_baseline_sha256(&self) -> &str {
        &self.whole_primary_baseline_sha256
    }

    pub(crate) fn retention_binding_sha256(&self) -> &str {
        self.machine_global_retention.binding_sha256()
    }

    pub(crate) fn machine_global_runtime_root_id(&self) -> &str {
        self.machine_global_retention.root_id()
    }

    /// The outer command is provenance, not execution identity. A source
    /// supervisor run may first be entered through Autopilot and later resumed
    /// through `supervise run`; every field that can change what is dispatched
    /// must still match exactly before that resume reuses the durable queue.
    fn has_same_execution_basis(&self, other: &Self) -> bool {
        self.source_supervisor_run_id == other.source_supervisor_run_id
            && self.source_normalized_plan_sha256 == other.source_normalized_plan_sha256
            && self.source_report_accepted == other.source_report_accepted
            && self.source_report_publishable == other.source_report_publishable
            && self.repository_id == other.repository_id
            && self.whole_primary_baseline_sha256 == other.whole_primary_baseline_sha256
            && self.machine_global_retention == other.machine_global_retention
            && self.cascade_depth == other.cascade_depth
    }

    fn validate(&self) -> Result<()> {
        validate_source_run_id(&self.source_supervisor_run_id)?;
        validate_source_run_id(&self.outer_command_run_id)
            .context("generated follow-up outer command run identity is invalid")?;
        validate_sha256_id(
            &self.source_normalized_plan_sha256,
            "source normalized supervisor plan digest",
        )?;
        if !self.source_report_accepted || !self.source_report_publishable {
            bail!("generated follow-up queue source must be observed accepted and publishable");
        }
        validate_sha256_id(&self.repository_id, "repository authentication identity")?;
        if let Some(origin) = &self.origin_repository_id {
            validate_sha256_id(origin, "historical repository authentication identity")?;
        }
        validate_sha256_id(
            &self.whole_primary_baseline_sha256,
            "whole-primary baseline binding",
        )?;
        self.machine_global_retention.validate()?;
        if self.cascade_depth != SOURCE_CASCADE_DEPTH {
            bail!(
                "generated follow-up queue refuses second-generation work at cascade depth {}",
                self.cascade_depth
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeneratedFollowUpQueueBounds {
    declared_dependents: usize,
    validated_dependents: usize,
    capacity: usize,
}

impl GeneratedFollowUpQueueBounds {
    /// Derives the queue's storage capacity from the accepted source plan and
    /// the complete set of generated records that plan actually produced.
    /// The source declarations retain the established per-assignment bound;
    /// this queue adds only a fixed authenticated-storage ceiling.
    pub(crate) fn from_validated_source_plan_and_tasks(
        source_plan: &SupervisorPlan,
        tasks: &[GeneratedFollowUpTaskRecord],
    ) -> Result<Self> {
        Self::from_validated_source_plan_and_tasks_in_repo(source_plan, tasks, None)
    }

    pub(crate) fn from_validated_source_plan_and_tasks_in_repo(
        source_plan: &SupervisorPlan,
        tasks: &[GeneratedFollowUpTaskRecord],
        repo: Option<&Path>,
    ) -> Result<Self> {
        if tasks.is_empty() {
            bail!("generated follow-up queue requires at least one validated task");
        }
        let mut declared_by_assignment = BTreeMap::new();
        for assignment in &source_plan.assignments {
            let Some(declaration) = assignment.licensed_breakage.as_ref() else {
                continue;
            };
            if declaration.dependents.is_empty()
                || declaration.dependents.len() > MAX_LICENSED_BREAKAGE_DEPENDENTS
            {
                bail!(
                    "generated follow-up source assignment '{}' exceeds the established licensed-dependent bound",
                    assignment.id
                );
            }
            if declared_by_assignment
                .insert(assignment.id.clone(), declaration.dependents.clone())
                .is_some()
            {
                bail!("generated follow-up source plan repeats an assignment id");
            }
        }
        if declared_by_assignment.is_empty() {
            bail!("generated follow-up source plan has no licensed-breakage declarations");
        }

        let mut validated_by_assignment = BTreeMap::<String, usize>::new();
        let mut represented_dependents = BTreeSet::<(String, String)>::new();
        for task in tasks {
            canonical_validated_task_bytes(task, repo)?;
            let Some(dependents) = declared_by_assignment.get(&task.breaking_assignment_id) else {
                bail!(
                    "generated follow-up task names a breaking assignment absent from the validated source plan"
                );
            };
            let assignment = task
                .supervisor_plan
                .assignments
                .first()
                .filter(|_| task.supervisor_plan.assignments.len() == 1)
                .context("generated follow-up task must contain one dependent assignment")?;
            let matched = dependents
                .iter()
                .enumerate()
                .find(|(index, dependent)| {
                    let ordinal = index.saturating_add(1);
                    assignment.id
                        == format!(
                            "{}-licensed-update-{ordinal:02}",
                            task.breaking_assignment_id
                        )
                        && assignment.assigned_paths == dependent.paths
                        && assignment.semantic_symbols == dependent.interfaces
                })
                .map(|(_, dependent)| dependent)
                .context(
                    "generated follow-up assignment does not exactly match one declared dependent scope",
                )?;
            if !represented_dependents.insert((
                task.breaking_assignment_id.clone(),
                matched.dependent_id.clone(),
            )) {
                bail!("generated follow-up task set represents one declared dependent twice");
            }
            let count = validated_by_assignment
                .entry(task.breaking_assignment_id.clone())
                .or_default();
            *count = count
                .checked_add(1)
                .context("generated follow-up validated-dependent count overflowed")?;
        }

        let mut declared_counts = Vec::with_capacity(declared_by_assignment.len());
        let mut validated_counts = Vec::with_capacity(declared_by_assignment.len());
        for (assignment_id, dependents) in declared_by_assignment {
            let validated = validated_by_assignment
                .remove(&assignment_id)
                .unwrap_or_default();
            declared_counts.push(dependents.len());
            validated_counts.push(validated);
        }
        if !validated_by_assignment.is_empty() {
            bail!("generated follow-up validated tasks escaped their source declarations");
        }
        Self::from_validated_counts(&declared_counts, &validated_counts)
    }

    /// Computes one round's exact item capacity from per-source-assignment
    /// declared and validated dependent counts. Both totals use checked
    /// arithmetic; validated failures may be a subset of declarations.
    fn from_validated_counts(
        declared_per_assignment: &[usize],
        validated_per_assignment: &[usize],
    ) -> Result<Self> {
        if declared_per_assignment.is_empty()
            || declared_per_assignment.len() != validated_per_assignment.len()
            || declared_per_assignment.len() > MAX_STORED_QUEUE_ITEMS
        {
            bail!(
                "generated follow-up queue source counts must contain 1..={MAX_STORED_QUEUE_ITEMS} aligned assignment groups"
            );
        }
        let mut declared_dependents = 0_usize;
        let mut validated_dependents = 0_usize;
        for (declared, validated) in declared_per_assignment
            .iter()
            .copied()
            .zip(validated_per_assignment.iter().copied())
        {
            declared_dependents = declared_dependents
                .checked_add(declared)
                .context("generated follow-up declared-dependent count overflowed")?;
            validated_dependents = validated_dependents
                .checked_add(validated)
                .context("generated follow-up validated-dependent count overflowed")?;
        }
        for (declared, validated) in declared_per_assignment
            .iter()
            .copied()
            .zip(validated_per_assignment.iter().copied())
        {
            if declared > MAX_LICENSED_BREAKAGE_DEPENDENTS {
                bail!(
                    "generated follow-up source assignment exceeds the established licensed-dependent bound of {MAX_LICENSED_BREAKAGE_DEPENDENTS}"
                );
            }
            if validated > declared {
                bail!("generated follow-up validated dependents exceed the source declaration");
            }
        }
        if validated_dependents == 0 || validated_dependents > MAX_STORED_QUEUE_ITEMS {
            bail!(
                "generated follow-up queue storage capacity must be between 1 and {MAX_STORED_QUEUE_ITEMS}"
            );
        }
        let bounds = Self {
            declared_dependents,
            validated_dependents,
            capacity: validated_dependents,
        };
        bounds.validate()?;
        Ok(bounds)
    }

    #[cfg(test)]
    fn from_source_dependents(
        declared_per_assignment: &[usize],
        validated_per_assignment: &[usize],
    ) -> Result<Self> {
        Self::from_validated_counts(declared_per_assignment, validated_per_assignment)
    }

    pub(crate) fn declared_dependents(&self) -> usize {
        self.declared_dependents
    }

    pub(crate) fn validated_dependents(&self) -> usize {
        self.validated_dependents
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    fn validate(&self) -> Result<()> {
        if self.declared_dependents < self.validated_dependents
            || self.validated_dependents == 0
            || self.validated_dependents > MAX_STORED_QUEUE_ITEMS
            || self.capacity != self.validated_dependents
        {
            bail!("generated follow-up queue bounds are malformed or unsupported");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GeneratedFollowUpQueuePhase {
    Enqueued,
    Claimed,
    DispatchStarted,
    DispatchObserved,
    AcknowledgedTerminal,
    HeldAmbiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeneratedFollowUpDispatchObservation {
    observed_subordinate_run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gate_denial: Option<GateDenial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    environment_failures: Vec<EnvironmentFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_side_effect_state: Option<ExternalSideEffectState>,
}

impl GeneratedFollowUpDispatchObservation {
    pub(crate) fn new(
        observed_subordinate_run_id: impl Into<String>,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
        external_side_effect_state: Option<ExternalSideEffectState>,
    ) -> Result<Self> {
        let observation = Self {
            observed_subordinate_run_id: observed_subordinate_run_id.into(),
            gate_denial,
            environment_failures,
            external_side_effect_state,
        };
        observation.validate(None)?;
        Ok(observation)
    }

    pub(crate) fn observed_subordinate_run_id(&self) -> &str {
        &self.observed_subordinate_run_id
    }

    pub(crate) fn gate_denial(&self) -> Option<&GateDenial> {
        self.gate_denial.as_ref()
    }

    pub(crate) fn environment_failures(&self) -> &[EnvironmentFailure] {
        &self.environment_failures
    }

    pub(crate) fn external_side_effect_state(&self) -> Option<ExternalSideEffectState> {
        self.external_side_effect_state
    }

    fn validate(&self, expected_run_id: Option<&str>) -> Result<()> {
        validate_source_run_id(&self.observed_subordinate_run_id)
            .context("observed subordinate run identity is invalid")?;
        if expected_run_id.is_some_and(|expected| expected != self.observed_subordinate_run_id) {
            bail!("dispatch observation names a different subordinate run");
        }
        if self.external_side_effect_state == Some(ExternalSideEffectState::Ambiguous) {
            bail!("ambiguous dispatch evidence must use the held_ambiguous queue transition");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImmutableEnqueueRecord {
    item_id: String,
    task: GeneratedFollowUpTaskRecord,
}

/// Immutable, authenticated mapping between a graph task branch and its queue
/// item. Callers must not infer this relationship from equal-looking strings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableGraphQueueItemBinding {
    branch_id: GraphBranchId,
    item_id: String,
}

impl DurableGraphQueueItemBinding {
    pub(crate) fn new(branch_id: GraphBranchId, item_id: impl Into<String>) -> Result<Self> {
        let binding = Self {
            branch_id,
            item_id: item_id.into(),
        };
        validate_sha256_id(&binding.item_id, "graph-bound queue item id")?;
        Ok(binding)
    }

    pub(crate) fn branch_id(&self) -> &GraphBranchId {
        &self.branch_id
    }

    pub(crate) fn item_id(&self) -> &str {
        &self.item_id
    }
}

/// Immutable evidence of one completed graph-scheduled queue occurrence.
///
/// Per-item occurrence history length is not capped separately from the queue's
/// authenticated journal record bound and the graph module's visit bound; each
/// [`QueueJournalEvent::GraphOccurrenceOpened`] appends one archived record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompletedGraphOccurrenceSnapshot {
    graph_visit: u16,
    subordinate_run_id: String,
    observation: GeneratedFollowUpDispatchObservation,
    lease: LeaseState,
}

impl CompletedGraphOccurrenceSnapshot {
    pub(crate) fn graph_visit(&self) -> u16 {
        self.graph_visit
    }

    pub(crate) fn subordinate_run_id(&self) -> &str {
        &self.subordinate_run_id
    }

    pub(crate) fn observation(&self) -> &GeneratedFollowUpDispatchObservation {
        &self.observation
    }

    pub(crate) fn lease(&self) -> &LeaseState {
        &self.lease
    }

    fn validate(&self, item_id: &str, archive_index: usize) -> Result<()> {
        if self.graph_visit == 0 {
            bail!("completed graph occurrence visit must be nonzero");
        }
        let expected_run_id = expected_archived_occurrence_subordinate_run_id(
            item_id,
            self.graph_visit,
            archive_index,
        )?;
        if self.subordinate_run_id != expected_run_id {
            bail!("completed graph occurrence run id is not canonical for its visit");
        }
        self.observation.validate(Some(&expected_run_id))?;
        if self.lease.phase() != LeasePhase::Acknowledged {
            bail!("completed graph occurrence must retain an acknowledged lease");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
enum QueueJournalEvent {
    Created {
        source: GeneratedFollowUpQueueSource,
        bounds: GeneratedFollowUpQueueBounds,
    },
    EnqueueStaged {
        item: Box<ImmutableEnqueueRecord>,
    },
    Enqueued {
        item_ids: Vec<String>,
        batch_sha256: String,
    },
    Claimed {
        item_id: String,
    },
    ReleasedBeforeDispatch {
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    PreparationWhileEnqueued {
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    PreparationWhileClaimed {
        item_id: String,
        proof: LeaseProof,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    DispatchStarted {
        item_id: String,
        subordinate_run_id: String,
    },
    DispatchObserved {
        item_id: String,
        subordinate_run_id: String,
        observation: GeneratedFollowUpDispatchObservation,
    },
    AcknowledgedTerminal {
        item_id: String,
        subordinate_run_id: String,
    },
    HeldAmbiguous {
        item_id: String,
        subordinate_run_id: String,
        external_side_effect_state: ExternalSideEffectState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    GraphDefinedAndBound {
        graph_event: DurableGraphEvent,
        bindings: Vec<DurableGraphQueueItemBinding>,
    },
    GraphTransition {
        graph_event: DurableGraphEvent,
    },
    LeaseClaimed {
        item_id: String,
        lease_event: LeaseEvent,
        graph_event: DurableGraphEvent,
    },
    LeaseHeartbeat {
        item_id: String,
        lease_event: LeaseEvent,
    },
    LeaseReleasedBeforeDispatch {
        item_id: String,
        lease_event: LeaseEvent,
        graph_event: DurableGraphEvent,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    LeaseReclaimed {
        item_id: String,
        lease_event: LeaseEvent,
    },
    LeaseEffectStarted {
        item_id: String,
        subordinate_run_id: String,
        lease_event: LeaseEvent,
    },
    LeaseHeldAmbiguous {
        item_id: String,
        subordinate_run_id: String,
        proof: LeaseProof,
        external_side_effect_state: ExternalSideEffectState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate_denial: Option<GateDenial>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        environment_failures: Vec<EnvironmentFailure>,
    },
    LeaseTerminalAcknowledged {
        item_id: String,
        subordinate_run_id: String,
        observation: GeneratedFollowUpDispatchObservation,
        lease_event: LeaseEvent,
        graph_event: DurableGraphEvent,
    },
    GraphOccurrenceOpened {
        item_id: String,
        graph_visit: u16,
        archived: CompletedGraphOccurrenceSnapshot,
    },
}

impl QueueJournalEvent {
    fn phase(&self) -> &'static str {
        match self {
            Self::Created { .. } => "created",
            Self::EnqueueStaged { .. } => "enqueue_staged",
            Self::Enqueued { .. } => "enqueued",
            Self::Claimed { .. } => "claimed",
            Self::ReleasedBeforeDispatch { .. } => "released_before_dispatch",
            Self::PreparationWhileEnqueued { .. } => "preparation_while_enqueued",
            Self::PreparationWhileClaimed { .. } => "preparation_while_claimed",
            Self::DispatchStarted { .. } => "dispatch_started",
            Self::DispatchObserved { .. } => "dispatch_observed",
            Self::AcknowledgedTerminal { .. } => "acknowledged_terminal",
            Self::HeldAmbiguous { .. } => "held_ambiguous",
            Self::GraphDefinedAndBound { .. } => "graph_defined_bound",
            Self::GraphTransition { .. } => "graph_transition",
            Self::LeaseClaimed { .. } => "lease_claimed",
            Self::LeaseHeartbeat { .. } => "lease_heartbeat",
            Self::LeaseReleasedBeforeDispatch { .. } => "lease_released",
            Self::LeaseReclaimed { .. } => "lease_reclaimed",
            Self::LeaseEffectStarted { .. } => "lease_effect_started",
            Self::LeaseHeldAmbiguous { .. } => "lease_held_ambiguous",
            Self::LeaseTerminalAcknowledged { .. } => "lease_terminal_ack",
            Self::GraphOccurrenceOpened { .. } => "graph_occurrence_opened",
        }
    }

    fn subject(&self) -> Option<&str> {
        match self {
            Self::Created { .. } | Self::Enqueued { .. } | Self::GraphDefinedAndBound { .. } => {
                None
            }
            Self::EnqueueStaged { item } => Some(&item.item_id),
            Self::Claimed { item_id }
            | Self::ReleasedBeforeDispatch { item_id, .. }
            | Self::PreparationWhileEnqueued { item_id, .. }
            | Self::PreparationWhileClaimed { item_id, .. }
            | Self::DispatchStarted { item_id, .. }
            | Self::DispatchObserved { item_id, .. }
            | Self::AcknowledgedTerminal { item_id, .. }
            | Self::HeldAmbiguous { item_id, .. }
            | Self::LeaseClaimed { item_id, .. }
            | Self::LeaseHeartbeat { item_id, .. }
            | Self::LeaseReleasedBeforeDispatch { item_id, .. }
            | Self::LeaseReclaimed { item_id, .. }
            | Self::LeaseEffectStarted { item_id, .. }
            | Self::LeaseHeldAmbiguous { item_id, .. }
            | Self::LeaseTerminalAcknowledged { item_id, .. }
            | Self::GraphOccurrenceOpened { item_id, .. } => Some(item_id),
            Self::GraphTransition { graph_event } => graph_event.subject(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GeneratedFollowUpQueueEventData {
    pub version: u32,
    pub queue_instance_id: String,
    pub source_supervisor_run_id: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub item_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subordinate_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_denial: Option<GateDenial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment_failures: Vec<EnvironmentFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_side_effect_state: Option<ExternalSideEffectState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratedFollowUpQueueItemSnapshot {
    enqueue: ImmutableEnqueueRecord,
    phase: GeneratedFollowUpQueuePhase,
    subordinate_run_id: Option<String>,
    observation: Option<GeneratedFollowUpDispatchObservation>,
    last_gate_denial: Option<GateDenial>,
    last_environment_failures: Vec<EnvironmentFailure>,
    external_side_effect_state: Option<ExternalSideEffectState>,
    current_occurrence_graph_visit: u16,
    completed_occurrences: Vec<CompletedGraphOccurrenceSnapshot>,
}

impl GeneratedFollowUpQueueItemSnapshot {
    pub(crate) fn item_id(&self) -> &str {
        &self.enqueue.item_id
    }

    pub(crate) fn task(&self) -> &GeneratedFollowUpTaskRecord {
        &self.enqueue.task
    }

    pub(crate) fn phase(&self) -> GeneratedFollowUpQueuePhase {
        self.phase
    }

    pub(crate) fn subordinate_run_id(&self) -> Option<&str> {
        self.subordinate_run_id.as_deref()
    }

    pub(crate) fn observation(&self) -> Option<&GeneratedFollowUpDispatchObservation> {
        self.observation.as_ref()
    }

    pub(crate) fn last_gate_denial(&self) -> Option<&GateDenial> {
        self.last_gate_denial.as_ref()
    }

    pub(crate) fn last_environment_failures(&self) -> &[EnvironmentFailure] {
        &self.last_environment_failures
    }

    pub(crate) fn external_side_effect_state(&self) -> Option<ExternalSideEffectState> {
        self.external_side_effect_state
    }

    pub(crate) fn current_occurrence_graph_visit(&self) -> u16 {
        self.current_occurrence_graph_visit
    }

    pub(crate) fn completed_occurrences(&self) -> &[CompletedGraphOccurrenceSnapshot] {
        &self.completed_occurrences
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratedFollowUpQueueSnapshot {
    queue_instance_id: String,
    source: GeneratedFollowUpQueueSource,
    bounds: GeneratedFollowUpQueueBounds,
    enqueue_committed: bool,
    staged: BTreeMap<String, ImmutableEnqueueRecord>,
    items: BTreeMap<String, GeneratedFollowUpQueueItemSnapshot>,
    graph: Option<DurableGraphRuntimeState>,
    graph_events: Vec<DurableGraphEvent>,
    graph_event_count: usize,
    branch_to_item: BTreeMap<GraphBranchId, String>,
    item_to_branch: BTreeMap<String, GraphBranchId>,
    leases: BTreeMap<String, LeaseState>,
    lease_identity_items: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GeneratedFollowUpQueueSummary {
    pub version: u32,
    pub queue_instance_id: String,
    pub source_supervisor_run_id: String,
    pub outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    pub outer_command_run_id: String,
    pub cascade_depth: u8,
    pub capacity: usize,
    pub staged: usize,
    pub enqueued: usize,
    pub claimed: usize,
    pub dispatch_started: usize,
    pub dispatch_observed: usize,
    pub acknowledged_terminal: usize,
    pub held_ambiguous: usize,
}

impl GeneratedFollowUpQueueSnapshot {
    pub(crate) fn queue_instance_id(&self) -> &str {
        &self.queue_instance_id
    }

    pub(crate) fn source(&self) -> &GeneratedFollowUpQueueSource {
        &self.source
    }

    pub(crate) fn bounds(&self) -> &GeneratedFollowUpQueueBounds {
        &self.bounds
    }

    pub(crate) fn enqueue_committed(&self) -> bool {
        self.enqueue_committed
    }

    pub(crate) fn staged_count(&self) -> usize {
        self.staged.len()
    }

    pub(crate) fn items(&self) -> &BTreeMap<String, GeneratedFollowUpQueueItemSnapshot> {
        &self.items
    }

    pub(crate) fn item(&self, item_id: &str) -> Option<&GeneratedFollowUpQueueItemSnapshot> {
        self.items.get(item_id)
    }

    pub(crate) fn graph(&self) -> Option<&DurableGraphRuntimeState> {
        self.graph.as_ref()
    }

    pub(crate) fn graph_event_count(&self) -> usize {
        self.graph_event_count
    }

    pub(crate) fn branch_item_id(&self, branch_id: &GraphBranchId) -> Option<&str> {
        self.branch_to_item.get(branch_id).map(String::as_str)
    }

    pub(crate) fn item_branch_id(&self, item_id: &str) -> Option<&GraphBranchId> {
        self.item_to_branch.get(item_id)
    }

    pub(crate) fn lease(&self, item_id: &str) -> Option<&LeaseState> {
        self.leases.get(item_id)
    }

    pub(crate) fn lease_phase(&self, item_id: &str) -> Option<LeasePhase> {
        self.lease(item_id).map(LeaseState::phase)
    }

    pub(crate) fn pending_item_ids(&self) -> Vec<&str> {
        self.items
            .values()
            .filter(|item| self.item_is_pending(item))
            .map(GeneratedFollowUpQueueItemSnapshot::item_id)
            .collect()
    }

    fn item_is_pending(&self, item: &GeneratedFollowUpQueueItemSnapshot) -> bool {
        if item.phase != GeneratedFollowUpQueuePhase::Enqueued {
            return false;
        }
        let Some(branch_id) = self.item_to_branch.get(item.item_id()) else {
            return true;
        };
        let Some(graph) = self.graph.as_ref() else {
            return false;
        };
        if graph.termination().is_some() {
            return false;
        }
        let Some(task_node) = graph.definition().nodes().iter().find(|node| {
            matches!(
                node.kind(),
                DurableGraphNodeKind::Task {
                    branch_id: candidate,
                    ..
                } if candidate == branch_id
            )
        }) else {
            return false;
        };
        if !graph
            .active_node_ids()
            .any(|node_id| node_id == task_node.id())
        {
            return false;
        }
        let Some(current_visit) = graph.node_visit(task_node.id()) else {
            return false;
        };
        let Some(branch) = graph.branch(branch_id) else {
            return false;
        };
        if branch.attempt_in_progress().is_some() {
            return false;
        }
        if branch.retry_scheduled() {
            return true;
        }
        branch
            .attempts()
            .last()
            .is_none_or(|attempt| attempt.visit() < current_visit)
    }

    pub(crate) fn summary(&self) -> GeneratedFollowUpQueueSummary {
        let mut summary = GeneratedFollowUpQueueSummary {
            version: QUEUE_FORMAT_VERSION,
            queue_instance_id: self.queue_instance_id.clone(),
            source_supervisor_run_id: self.source.source_supervisor_run_id.clone(),
            outer_entrypoint: self.source.outer_entrypoint,
            outer_command_run_id: self.source.outer_command_run_id.clone(),
            cascade_depth: self.source.cascade_depth,
            capacity: self.bounds.capacity,
            staged: self.staged.len(),
            enqueued: 0,
            claimed: 0,
            dispatch_started: 0,
            dispatch_observed: 0,
            acknowledged_terminal: 0,
            held_ambiguous: 0,
        };
        for item in self.items.values() {
            match item.phase {
                GeneratedFollowUpQueuePhase::Enqueued => summary.enqueued += 1,
                GeneratedFollowUpQueuePhase::Claimed => summary.claimed += 1,
                GeneratedFollowUpQueuePhase::DispatchStarted => summary.dispatch_started += 1,
                GeneratedFollowUpQueuePhase::DispatchObserved => summary.dispatch_observed += 1,
                GeneratedFollowUpQueuePhase::AcknowledgedTerminal => {
                    summary.acknowledged_terminal += 1;
                }
                GeneratedFollowUpQueuePhase::HeldAmbiguous => summary.held_ambiguous += 1,
            }
        }
        summary
    }
}

pub(crate) struct GeneratedFollowUpQueue {
    journal: QueueJournal,
    snapshot: GeneratedFollowUpQueueSnapshot,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigratedFollowUpQueue {
    instance_id: String,
    records: Vec<MigratedJournalRecord>,
}

impl GeneratedFollowUpQueue {
    pub(crate) fn migration_export(
        mut authenticator: impl FnMut() -> Result<RepositoryAuthenticator>,
        instance_id: &str,
    ) -> Result<MigratedFollowUpQueue> {
        let auth = authenticator()?;
        let repository_id = auth.binding().repository_id.clone();
        let records = QueueJournal::migration_export(auth, instance_id)?;
        let registry = DecisionStore::migration_load_registry(authenticator()?)?;
        let history = MigratedFollowUpQueue {
            instance_id: instance_id.to_string(),
            records,
        };
        let snapshot = replay_migrated_queue(&history, registry.as_ref())?;
        if snapshot.source.repository_id != repository_id {
            bail!("follow-up migration source belongs to a different repository epoch");
        }
        Ok(history)
    }

    /// Preserve immutable execution identities while rebinding the owning
    /// repository and physical journal to the destination authentication epoch.
    pub(crate) fn migration_import(
        mut authenticator: impl FnMut() -> Result<RepositoryAuthenticator>,
        history: &MigratedFollowUpQueue,
    ) -> Result<()> {
        let registry = DecisionStore::migration_load_registry(authenticator()?)?;
        let snapshot = replay_migrated_queue(history, registry.as_ref())?;
        let auth = authenticator()?;
        let mut source = snapshot.source;
        if source.origin_repository_id.is_none() {
            source.origin_repository_id = Some(source.repository_id.clone());
        }
        source.repository_id = auth.binding().repository_id.clone();
        verify_source_repository_binding(&auth, &source)?;
        let instance_id = queue_journal_slot_id(&source)?;
        let mut migrated = history.clone();
        migrated.instance_id = instance_id.clone();
        let first = migrated
            .records
            .first_mut()
            .context("follow-up history is empty")?;
        let mut created: QueueJournalEvent = serde_json::from_value(first.payload.clone())?;
        let QueueJournalEvent::Created {
            source: current, ..
        } = &mut created
        else {
            bail!("follow-up migration must begin with creation");
        };
        *current = source;
        first.payload = serde_json::to_value(created)?;
        replay_migrated_queue(&migrated, registry.as_ref())?;
        QueueJournal::migration_import(auth, &instance_id, &migrated.records)
    }

    pub(crate) fn create(
        authenticator: RepositoryAuthenticator,
        source: GeneratedFollowUpQueueSource,
        bounds: GeneratedFollowUpQueueBounds,
    ) -> Result<Self> {
        Self::create_or_open(authenticator, source, bounds)
    }

    pub(crate) fn create_or_open(
        authenticator: RepositoryAuthenticator,
        source: GeneratedFollowUpQueueSource,
        bounds: GeneratedFollowUpQueueBounds,
    ) -> Result<Self> {
        source.validate()?;
        bounds.validate()?;
        verify_source_repository_binding(&authenticator, &source)?;
        let journal_slot_id = queue_journal_slot_id(&source)?;
        let mut journal = QueueJournal::open_or_initialize(authenticator, &journal_slot_id)?;
        if journal.records().is_empty() {
            let created = QueueJournalEvent::Created {
                source: source.clone(),
                bounds: bounds.clone(),
            };
            journal.append(created.phase(), None, &created)?;
        }
        let snapshot = replay_queue_records(
            &journal_slot_id,
            journal.records(),
            Some(journal.authenticator().common_dir()),
        )?;
        if !snapshot.source.has_same_execution_basis(&source) || snapshot.bounds != bounds {
            bail!("generated follow-up queue execution basis changed across create-or-open");
        }
        Ok(Self { journal, snapshot })
    }

    pub(crate) fn open(
        authenticator: RepositoryAuthenticator,
        source: &GeneratedFollowUpQueueSource,
    ) -> Result<Self> {
        source.validate()?;
        verify_source_repository_binding(&authenticator, source)?;
        let journal_slot_id = queue_journal_slot_id(source)?;
        let journal = QueueJournal::open_instance(authenticator, &journal_slot_id)?;
        let snapshot = replay_queue_records(
            &journal_slot_id,
            journal.records(),
            Some(journal.authenticator().common_dir()),
        )?;
        let mut expected_source = source.clone();
        // The journal's authenticated historical origin is retained metadata,
        // not a caller-selected execution namespace.
        expected_source.origin_repository_id = snapshot.source.origin_repository_id.clone();
        if snapshot.source != expected_source {
            bail!("generated follow-up queue source identity changed across reopen");
        }
        Ok(Self { journal, snapshot })
    }

    /// Opens an existing queue for authorized recovery, including interrupted
    /// journal publication. Evidence inspections must use the read-only opener.
    pub(crate) fn open_existing_for_source_execution(
        authenticator: RepositoryAuthenticator,
        source_supervisor_run_id: &str,
        source_normalized_plan_sha256: &str,
    ) -> Result<Option<Self>> {
        Self::open_existing_source_execution(
            authenticator,
            source_supervisor_run_id,
            source_normalized_plan_sha256,
            false,
        )
    }

    /// Authenticates existing queue evidence without creating locks, scavenging
    /// residue, or repairing its head. Transitional state requires recovery.
    /// Returns snapshot data only, with no journal or append capability.
    pub(crate) fn inspect_existing_for_source_execution(
        authenticator: RepositoryAuthenticator,
        source_supervisor_run_id: &str,
        source_normalized_plan_sha256: &str,
    ) -> Result<Option<GeneratedFollowUpQueueSnapshot>> {
        Self::open_existing_source_execution(
            authenticator,
            source_supervisor_run_id,
            source_normalized_plan_sha256,
            true,
        )
        .map(|queue| queue.map(|queue| queue.snapshot))
    }

    fn open_existing_source_execution(
        authenticator: RepositoryAuthenticator,
        source_supervisor_run_id: &str,
        source_normalized_plan_sha256: &str,
        read_only: bool,
    ) -> Result<Option<Self>> {
        validate_source_run_id(source_supervisor_run_id)?;
        validate_sha256_id(
            source_normalized_plan_sha256,
            "source normalized supervisor plan digest",
        )?;
        authenticator.verify_epoch()?;
        let repository_id = authenticator.binding().repository_id.clone();
        validate_sha256_id(&repository_id, "repository authentication identity")?;
        let journal_slot_id = queue_journal_slot_id_for_source_execution(
            source_supervisor_run_id,
            source_normalized_plan_sha256,
            &repository_id,
        )?;
        if !authenticator
            .state_root()
            .direct_child_exists(GENERATED_FOLLOW_UP_QUEUE_ROOT_NAME)?
        {
            return Ok(None);
        }
        let journal_root = QueueJournal::existing_root(&authenticator)?;
        if !journal_root.direct_child_exists(&journal_slot_id)? {
            return Ok(None);
        }
        let journal = if read_only {
            QueueJournal::open_instance_read_only(authenticator, &journal_slot_id)?
        } else {
            QueueJournal::open_instance(authenticator, &journal_slot_id)?
        };
        let snapshot = replay_queue_records(
            &journal_slot_id,
            journal.records(),
            Some(journal.authenticator().common_dir()),
        )?;
        if snapshot.source.source_supervisor_run_id() != source_supervisor_run_id
            || snapshot.source.source_normalized_plan_sha256() != source_normalized_plan_sha256
            || snapshot.source.repository_id() != repository_id
        {
            bail!("generated follow-up queue source execution identity changed across reopen");
        }
        Ok(Some(Self { journal, snapshot }))
    }

    pub(crate) fn snapshot(&self) -> &GeneratedFollowUpQueueSnapshot {
        &self.snapshot
    }

    pub(crate) fn replay_snapshot(&self) -> Result<GeneratedFollowUpQueueSnapshot> {
        replay_queue_records(
            self.journal.instance_id(),
            self.journal.records(),
            Some(queue_decision_repo(self)),
        )
    }

    pub(crate) fn summary(&self) -> GeneratedFollowUpQueueSummary {
        self.snapshot.summary()
    }

    /// Stages every immutable task before committing the complete batch. An
    /// interrupted call can be resumed with the exact same batch; staged
    /// records never become pending until the commit record is durable.
    pub(crate) fn enqueue_all_before_dispatch(
        &mut self,
        tasks: &[GeneratedFollowUpTaskRecord],
    ) -> Result<Vec<GeneratedFollowUpQueueEventData>> {
        let prepared = prepare_enqueue_records(
            &self.snapshot.source,
            tasks,
            Some(queue_decision_repo(self)),
        )?;
        if prepared.len() != self.snapshot.bounds.capacity {
            bail!(
                "generated follow-up enqueue count {} does not match the validated capacity {}",
                prepared.len(),
                self.snapshot.bounds.capacity
            );
        }
        let total_bytes = prepared.values().try_fold(0_usize, |total, item| {
            let bytes = serde_json::to_vec(item)
                .context("failed to size generated follow-up enqueue record")?;
            total
                .checked_add(bytes.len())
                .context("generated follow-up enqueue byte total overflowed")
        })?;
        if total_bytes > MAX_ENQUEUED_TASK_BYTES {
            bail!("generated follow-up enqueue batch exceeds its fixed byte bound");
        }

        if self.snapshot.enqueue_committed {
            if committed_items_match(&self.snapshot, &prepared) {
                return Ok(Vec::new());
            }
            bail!("generated follow-up queue already committed a different immutable batch");
        }
        for (item_id, staged) in &self.snapshot.staged {
            let Some(candidate) = prepared.get(item_id) else {
                bail!("resumed enqueue batch omits an already staged item id");
            };
            if candidate != staged {
                bail!("resumed enqueue batch conflicts with an immutable staged item id");
            }
        }

        let mut events = Vec::new();
        for (item_id, item) in &prepared {
            if self.snapshot.staged.contains_key(item_id) {
                continue;
            }
            events.push(self.append_event(QueueJournalEvent::EnqueueStaged {
                item: Box::new(item.clone()),
            })?);
        }
        let item_ids = prepared.keys().cloned().collect::<Vec<_>>();
        let batch_sha256 = batch_sha256(&item_ids)?;
        events.push(self.append_event(QueueJournalEvent::Enqueued {
            item_ids,
            batch_sha256,
        })?);
        Ok(events)
    }

    /// Completes an interrupted staged batch only when the caller presents the
    /// exact immutable task set. Existing staged records are checked before
    /// the missing suffix and single commit record are appended.
    pub(crate) fn complete_staged_batch(
        &mut self,
        tasks: &[GeneratedFollowUpTaskRecord],
    ) -> Result<Vec<GeneratedFollowUpQueueEventData>> {
        if self.snapshot.enqueue_committed || self.snapshot.staged.is_empty() {
            bail!("generated follow-up queue has no incomplete staged batch to recover");
        }
        self.enqueue_all_before_dispatch(tasks)
    }

    /// Enables typed graph/lease execution in one authenticated definition and
    /// binding record. Once this succeeds, identityless mutation APIs fail
    /// closed for every bound item.
    pub(crate) fn define_graph(
        &mut self,
        definition: DurableGraphDefinition,
        mut bindings: Vec<DurableGraphQueueItemBinding>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        bindings.sort();
        self.append_event(QueueJournalEvent::GraphDefinedAndBound {
            graph_event: DurableGraphEvent::Defined { definition },
            bindings,
        })
    }

    /// Applies a non-worker graph driver transition. Worker attempt start and
    /// completion are deliberately accepted only by the lease-bound composite
    /// APIs below.
    pub(crate) fn apply_graph_transition(
        &mut self,
        graph_event: DurableGraphEvent,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::GraphTransition { graph_event })
    }

    pub(crate) fn claim_with_lease(
        &mut self,
        item_id: &str,
        worker: WorkerIdentity,
        lease_id: LeaseIdentity,
        observed_at: u64,
        expires_at: u64,
        graph_attempt: DurableGraphEvent,
    ) -> Result<(GeneratedFollowUpQueueEventData, LeaseProof)> {
        let generation = self
            .snapshot
            .lease(item_id)
            .context("graph-bound queue item has no lease state")?
            .generation()
            .checked_add(1)
            .context("queue lease generation overflowed during claim")?;
        let proof = LeaseProof::new(worker, lease_id, generation)?;
        let lease_event = LeaseEvent::claimed(proof.clone(), observed_at, expires_at)?;
        let data = self.append_event(QueueJournalEvent::LeaseClaimed {
            item_id: item_id.to_string(),
            lease_event,
            graph_event: graph_attempt,
        })?;
        Ok((data, proof))
    }

    pub(crate) fn heartbeat_lease(
        &mut self,
        item_id: &str,
        proof: LeaseProof,
        observed_at: u64,
        expires_at: u64,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::LeaseHeartbeat {
            item_id: item_id.to_string(),
            lease_event: LeaseEvent::heartbeat(proof, observed_at, expires_at)?,
        })
    }

    pub(crate) fn release_lease_before_dispatch(
        &mut self,
        item_id: &str,
        proof: LeaseProof,
        observed_at: u64,
        graph_completion: DurableGraphEvent,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::LeaseReleasedBeforeDispatch {
            item_id: item_id.to_string(),
            lease_event: LeaseEvent::released(proof, observed_at)?,
            graph_event: graph_completion,
            gate_denial,
            environment_failures,
        })
    }

    /// Reclaim inputs contain only the new identities and trusted monotonic
    /// observation. The predecessor proof/expiry and successor generation are
    /// derived from replayed state, never accepted from the caller.
    pub(crate) fn reclaim_expired_lease(
        &mut self,
        item_id: &str,
        observed_at: u64,
        successor_worker: WorkerIdentity,
        successor_lease_id: LeaseIdentity,
        successor_expires_at: u64,
    ) -> Result<(GeneratedFollowUpQueueEventData, LeaseProof)> {
        let lease = self
            .snapshot
            .lease(item_id)
            .context("graph-bound queue item has no lease state")?;
        let predecessor = lease
            .active_proof()
            .context("queue lease reclaim has no active predecessor")?
            .clone();
        let predecessor_expires_at = lease
            .expires_at()
            .context("queue lease reclaim predecessor has no expiry")?;
        let successor_generation = predecessor
            .generation()
            .checked_add(1)
            .context("queue lease generation overflowed during reclaim")?;
        let successor =
            LeaseProof::new(successor_worker, successor_lease_id, successor_generation)?;
        let lease_event = LeaseEvent::reclaimed(
            predecessor,
            predecessor_expires_at,
            observed_at,
            successor.clone(),
            successor_expires_at,
        )?;
        let data = self.append_event(QueueJournalEvent::LeaseReclaimed {
            item_id: item_id.to_string(),
            lease_event,
        })?;
        Ok((data, successor))
    }

    pub(crate) fn mark_leased_effect_started(
        &mut self,
        item_id: &str,
        proof: LeaseProof,
        observed_at: u64,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let graph_visit = bound_graph_task_visit(&self.snapshot, item_id)?;
        let subordinate_run_id =
            expected_graph_bound_subordinate_run_id(&self.snapshot, item_id, graph_visit)?;
        self.append_event(QueueJournalEvent::LeaseEffectStarted {
            item_id: item_id.to_string(),
            subordinate_run_id,
            lease_event: LeaseEvent::effect_started(proof, observed_at)?,
        })
    }

    /// Records authenticated uncertain effect evidence after the durable
    /// leased dispatch fence. The subordinate run id is derived from replayed
    /// queue state; callers cannot supply sibling or alternate run identities.
    pub(crate) fn mark_leased_held_ambiguous(
        &mut self,
        item_id: &str,
        proof: LeaseProof,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let subordinate_run_id = self
            .snapshot
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .context("generated follow-up item has no durable leased dispatch start")?
            .to_string();
        self.append_event(QueueJournalEvent::LeaseHeldAmbiguous {
            item_id: item_id.to_string(),
            subordinate_run_id,
            proof,
            external_side_effect_state: ExternalSideEffectState::Ambiguous,
            gate_denial,
            environment_failures,
        })
    }

    /// Consumes an authenticated terminal capability and atomically installs
    /// queue acknowledgement, lease acknowledgement, and the bound graph
    /// attempt result in one journal record. Capability construction remains
    /// confined to the supervisor cascade; root queue tests exercise the same
    /// private reducer because those capability fields are intentionally
    /// opaque outside that authentication boundary.
    pub(crate) fn apply_leased_authenticated_terminal(
        &mut self,
        authenticated: AuthenticatedGeneratedFollowUpTerminal,
        proof: LeaseProof,
        observed_at: u64,
        graph_completion: DurableGraphEvent,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let (queue_instance_id, item_id, observation) = authenticated.into_parts();
        if queue_instance_id != self.snapshot.queue_instance_id {
            bail!("authenticated generated follow-up terminal belongs to a different queue");
        }
        self.append_leased_terminal_observation(
            &item_id,
            observation,
            proof,
            observed_at,
            graph_completion,
        )
    }

    fn append_leased_terminal_observation(
        &mut self,
        item_id: &str,
        observation: GeneratedFollowUpDispatchObservation,
        proof: LeaseProof,
        observed_at: u64,
        graph_completion: DurableGraphEvent,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let subordinate_run_id = self
            .snapshot
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .context("generated follow-up item has no durable leased dispatch start")?
            .to_string();
        self.append_event(QueueJournalEvent::LeaseTerminalAcknowledged {
            item_id: item_id.to_string(),
            subordinate_run_id,
            observation,
            lease_event: LeaseEvent::acknowledged(proof, observed_at)?,
            graph_event: graph_completion,
        })
    }

    pub(crate) fn claim(&mut self, item_id: &str) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::Claimed {
            item_id: item_id.to_string(),
        })
    }

    pub(crate) fn release_before_dispatch(
        &mut self,
        item_id: &str,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::ReleasedBeforeDispatch {
            item_id: item_id.to_string(),
            gate_denial,
            environment_failures,
        })
    }

    pub(crate) fn record_preparation_while_enqueued(
        &mut self,
        item_id: &str,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::PreparationWhileEnqueued {
            item_id: item_id.to_string(),
            gate_denial,
            environment_failures,
        })
    }

    /// Records admission or environment diagnostics for a crash-recovered claim
    /// that already holds an active lease and in-progress branch attempt.
    pub(crate) fn record_leased_preparation(
        &mut self,
        item_id: &str,
        proof: LeaseProof,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        self.append_event(QueueJournalEvent::PreparationWhileClaimed {
            item_id: item_id.to_string(),
            proof,
            gate_denial,
            environment_failures,
        })
    }

    /// Releases every crash-surviving claim that has no durable dispatch
    /// marker. DispatchStarted items are excluded by phase and remain
    /// ambiguous until the caller supplies stronger subordinate-run evidence.
    pub(crate) fn release_claimed_before_dispatch(
        &mut self,
    ) -> Result<Vec<GeneratedFollowUpQueueEventData>> {
        let claimed = self
            .snapshot
            .items
            .values()
            .filter(|item| item.phase == GeneratedFollowUpQueuePhase::Claimed)
            .map(|item| item.item_id().to_string())
            .collect::<Vec<_>>();
        let mut events = Vec::with_capacity(claimed.len());
        for item_id in claimed {
            events.push(self.release_before_dispatch(&item_id, None, Vec::new())?);
        }
        Ok(events)
    }

    pub(crate) fn mark_dispatch_started(
        &mut self,
        item_id: &str,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let subordinate_run_id = subordinate_run_id(item_id)?;
        self.append_event(QueueJournalEvent::DispatchStarted {
            item_id: item_id.to_string(),
            subordinate_run_id,
        })
    }

    fn mark_dispatch_observed(
        &mut self,
        item_id: &str,
        observation: GeneratedFollowUpDispatchObservation,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let subordinate_run_id = self
            .snapshot
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .context("generated follow-up item has no durable dispatch start")?
            .to_string();
        observation.validate(Some(&subordinate_run_id))?;
        self.append_event(QueueJournalEvent::DispatchObserved {
            item_id: item_id.to_string(),
            subordinate_run_id,
            observation,
        })
    }

    fn acknowledge_terminal(&mut self, item_id: &str) -> Result<GeneratedFollowUpQueueEventData> {
        let subordinate_run_id = self
            .snapshot
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .context("generated follow-up item has no observed subordinate run")?
            .to_string();
        self.append_event(QueueJournalEvent::AcknowledgedTerminal {
            item_id: item_id.to_string(),
            subordinate_run_id,
        })
    }

    /// Applies the observation and acknowledgement reducers only when the
    /// cascade has authenticated the finalized report and matched its exact
    /// normalized plan to this immutable queued item. The capability is
    /// non-cloneable, consumed here, and bound to both the queue instance and
    /// item so it cannot authorize a sibling transition.
    pub(crate) fn apply_authenticated_terminal(
        &mut self,
        authenticated: AuthenticatedGeneratedFollowUpTerminal,
    ) -> Result<Vec<GeneratedFollowUpQueueEventData>> {
        let (queue_instance_id, item_id, observation) = authenticated.into_parts();
        if queue_instance_id != self.snapshot.queue_instance_id {
            bail!("authenticated generated follow-up terminal belongs to a different queue");
        }
        let phase = self
            .snapshot
            .item(&item_id)
            .context("authenticated generated follow-up item disappeared")?
            .phase();
        let mut events = Vec::with_capacity(2);
        if matches!(
            phase,
            GeneratedFollowUpQueuePhase::DispatchStarted
                | GeneratedFollowUpQueuePhase::HeldAmbiguous
        ) {
            events.push(self.mark_dispatch_observed(&item_id, observation)?);
        } else if phase == GeneratedFollowUpQueuePhase::DispatchObserved {
            let existing = self
                .snapshot
                .item(&item_id)
                .and_then(GeneratedFollowUpQueueItemSnapshot::observation)
                .context("observed generated follow-up has no durable observation")?;
            if existing != &observation {
                bail!("authenticated generated follow-up terminal differs from its durable observation");
            }
        } else {
            bail!(
                "generated follow-up authenticated terminal transition began from a non-observable queue phase"
            );
        }
        events.push(self.acknowledge_terminal(&item_id)?);
        Ok(events)
    }

    pub(crate) fn mark_held_ambiguous(
        &mut self,
        item_id: &str,
        gate_denial: Option<GateDenial>,
        environment_failures: Vec<EnvironmentFailure>,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        if self.snapshot.leases.contains_key(item_id) {
            bail!(
                "graph/lease-enforced queue item cannot use legacy ambiguous hold; use mark_leased_held_ambiguous"
            );
        }
        let subordinate_run_id = self
            .snapshot
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .context("generated follow-up item has no durable dispatch start")?
            .to_string();
        self.append_event(QueueJournalEvent::HeldAmbiguous {
            item_id: item_id.to_string(),
            subordinate_run_id,
            external_side_effect_state: ExternalSideEffectState::Ambiguous,
            gate_denial,
            environment_failures,
        })
    }

    /// Admits the next graph-scheduled occurrence for one bound item after a
    /// completed, acknowledged prior occurrence. The target visit is derived
    /// from replayed graph state; callers cannot supply visit, run id, or
    /// substitute terminal evidence.
    pub(crate) fn open_next_graph_occurrence(
        &mut self,
        item_id: &str,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        let graph_visit = derive_next_graph_occurrence_visit(&self.snapshot, item_id)?;
        let item = queue_item(&self.snapshot, item_id)?;
        let archived_visit = item.current_occurrence_graph_visit;
        if archived_visit == 0 {
            bail!("graph occurrence reopen requires a completed current occurrence visit");
        }
        let lease = self
            .snapshot
            .lease(item_id)
            .context("graph-bound queue item has no lease state")?;
        let archived =
            build_completed_graph_occurrence_archive(item_id, item, lease, archived_visit)?;
        archived.validate(item_id, item.completed_occurrences.len())?;
        self.append_event(QueueJournalEvent::GraphOccurrenceOpened {
            item_id: item_id.to_string(),
            graph_visit,
            archived,
        })
    }

    fn append_event(
        &mut self,
        event: QueueJournalEvent,
    ) -> Result<GeneratedFollowUpQueueEventData> {
        if self.journal.records().len() >= MAX_AUTHENTICATED_QUEUE_RECORDS {
            bail!("generated follow-up queue exhausted its authenticated record bound");
        }
        let next = apply_queue_event(
            self.snapshot.clone(),
            &event,
            Some(queue_decision_repo(self)),
            None,
        )?;
        let event_data = queue_event_data(&self.snapshot, &event);
        self.journal
            .append(event.phase(), event.subject(), &event)?;
        self.snapshot = next;
        Ok(event_data)
    }
}

fn replay_migrated_queue(
    history: &MigratedFollowUpQueue,
    registry: Option<&DecisionRegistry>,
) -> Result<GeneratedFollowUpQueueSnapshot> {
    if history.records.len() > MAX_AUTHENTICATED_QUEUE_RECORDS {
        bail!("follow-up migration exceeds its authenticated record bound");
    }
    replay_queue_values(
        &history.instance_id,
        history.records.iter().map(|record| {
            (
                record.phase.as_str(),
                record.subject.as_deref(),
                &record.payload,
            )
        }),
        None,
        registry,
    )
}

fn replay_queue_records(
    journal_slot_id: &str,
    records: &[JournalRecord],
    repo: Option<&Path>,
) -> Result<GeneratedFollowUpQueueSnapshot> {
    replay_queue_values(
        journal_slot_id,
        records.iter().map(|record| {
            (
                record.phase.as_str(),
                record.subject.as_deref(),
                &record.payload,
            )
        }),
        repo,
        None,
    )
}

fn replay_queue_values<'a>(
    journal_slot_id: &str,
    records: impl IntoIterator<Item = (&'a str, Option<&'a str>, &'a serde_json::Value)>,
    repo: Option<&Path>,
    registry: Option<&DecisionRegistry>,
) -> Result<GeneratedFollowUpQueueSnapshot> {
    let mut records = records.into_iter();
    let (phase, subject, payload) = records
        .next()
        .context("generated follow-up queue has no authenticated creation record")?;
    let first_event: QueueJournalEvent = serde_json::from_value(payload.clone())
        .context("generated follow-up queue creation payload is malformed")?;
    if phase != first_event.phase() || subject != first_event.subject() {
        bail!("generated follow-up queue journal phase or subject is inconsistent");
    }
    let QueueJournalEvent::Created { source, bounds } = first_event else {
        bail!("generated follow-up queue must begin with its creation record");
    };
    source.validate()?;
    bounds.validate()?;
    if queue_journal_slot_id(&source)? != journal_slot_id {
        bail!("generated follow-up queue journal slot is not bound to its source run");
    }
    let instance_id = queue_instance_id(&source)?;
    let mut snapshot = GeneratedFollowUpQueueSnapshot {
        queue_instance_id: instance_id,
        source,
        bounds,
        enqueue_committed: false,
        staged: BTreeMap::new(),
        items: BTreeMap::new(),
        graph: None,
        graph_events: Vec::new(),
        graph_event_count: 0,
        branch_to_item: BTreeMap::new(),
        item_to_branch: BTreeMap::new(),
        leases: BTreeMap::new(),
        lease_identity_items: BTreeMap::new(),
    };
    for (phase, subject, payload) in records {
        let event: QueueJournalEvent = serde_json::from_value(payload.clone())
            .context("generated follow-up queue journal payload is malformed")?;
        if phase != event.phase() || subject != event.subject() {
            bail!("generated follow-up queue journal phase or subject is inconsistent");
        }
        snapshot = apply_queue_event(snapshot, &event, repo, registry)?;
    }
    Ok(snapshot)
}

fn apply_queue_event(
    mut snapshot: GeneratedFollowUpQueueSnapshot,
    event: &QueueJournalEvent,
    repo: Option<&Path>,
    registry: Option<&DecisionRegistry>,
) -> Result<GeneratedFollowUpQueueSnapshot> {
    match event {
        QueueJournalEvent::Created { .. } => {
            bail!("generated follow-up queue creation record cannot repeat")
        }
        QueueJournalEvent::EnqueueStaged { item } => {
            if snapshot.enqueue_committed {
                bail!("generated follow-up queue cannot stage after enqueue commit");
            }
            let expected_id = generated_follow_up_item_id_with_registry(
                &snapshot.source,
                &item.task,
                repo,
                registry,
            )?;
            if item.item_id != expected_id {
                bail!("generated follow-up item id does not match its immutable task record");
            }
            if let Some(existing) = snapshot.staged.get(&item.item_id) {
                if existing == item.as_ref() {
                    bail!("generated follow-up enqueue transition repeated");
                }
                bail!("generated follow-up item id conflicts with another immutable record");
            }
            if snapshot.staged.len() >= snapshot.bounds.capacity {
                bail!("generated follow-up queue exceeds its validated item capacity");
            }
            snapshot
                .staged
                .insert(item.item_id.clone(), item.as_ref().clone());
        }
        QueueJournalEvent::Enqueued {
            item_ids,
            batch_sha256: observed_batch_sha256,
        } => {
            if snapshot.enqueue_committed {
                bail!("generated follow-up enqueue commit repeated");
            }
            let expected_ids = snapshot.staged.keys().cloned().collect::<Vec<_>>();
            if item_ids != &expected_ids
                || item_ids.len() != snapshot.bounds.capacity
                || batch_sha256(item_ids)? != observed_batch_sha256.as_str()
            {
                bail!("generated follow-up enqueue commit is incomplete or content-mismatched");
            }
            for (item_id, enqueue) in std::mem::take(&mut snapshot.staged) {
                snapshot.items.insert(
                    item_id,
                    GeneratedFollowUpQueueItemSnapshot {
                        enqueue,
                        phase: GeneratedFollowUpQueuePhase::Enqueued,
                        subordinate_run_id: None,
                        observation: None,
                        last_gate_denial: None,
                        last_environment_failures: Vec::new(),
                        external_side_effect_state: None,
                        current_occurrence_graph_visit: 0,
                        completed_occurrences: Vec::new(),
                    },
                );
            }
            snapshot.enqueue_committed = true;
        }
        QueueJournalEvent::Claimed { item_id } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(item, GeneratedFollowUpQueuePhase::Enqueued, "claim")?;
            item.phase = GeneratedFollowUpQueuePhase::Claimed;
            item.last_gate_denial = None;
            item.last_environment_failures.clear();
            item.external_side_effect_state = None;
        }
        QueueJournalEvent::ReleasedBeforeDispatch {
            item_id,
            gate_denial,
            environment_failures,
        } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(
                item,
                GeneratedFollowUpQueuePhase::Claimed,
                "release before dispatch",
            )?;
            if item.subordinate_run_id.is_some() {
                bail!("generated follow-up item with a dispatch marker cannot be released");
            }
            item.phase = GeneratedFollowUpQueuePhase::Enqueued;
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
            item.external_side_effect_state = None;
        }
        QueueJournalEvent::PreparationWhileEnqueued {
            item_id,
            gate_denial,
            environment_failures,
        } => {
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Enqueued,
                "preparation refusal while enqueued",
            )?;
            require_bound_branch_runnable_while_enqueued(&snapshot, item_id)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            if item.subordinate_run_id.is_some() {
                bail!("generated follow-up item with a dispatch marker cannot record preparation refusal");
            }
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
        }
        QueueJournalEvent::PreparationWhileClaimed {
            item_id,
            proof,
            gate_denial,
            environment_failures,
        } => {
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Claimed,
                "preparation refusal while claimed",
            )?;
            require_bound_active_lease_proof(&snapshot, item_id, proof)?;
            if !bound_branch_attempt_in_progress(&snapshot, item_id)? {
                bail!("leased preparation refusal requires the bound graph branch attempt to be in progress");
            }
            let item = queue_item_mut(&mut snapshot, item_id)?;
            if item.subordinate_run_id.is_some() {
                bail!("generated follow-up item with a dispatch marker cannot record leased preparation refusal");
            }
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
        }
        QueueJournalEvent::DispatchStarted {
            item_id,
            subordinate_run_id: observed_run_id,
        } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            let expected_run_id = subordinate_run_id(item_id)?;
            if observed_run_id != &expected_run_id {
                bail!("generated follow-up dispatch marker has a non-deterministic run id");
            }
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(item, GeneratedFollowUpQueuePhase::Claimed, "dispatch start")?;
            item.phase = GeneratedFollowUpQueuePhase::DispatchStarted;
            item.subordinate_run_id = Some(expected_run_id);
            item.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous);
        }
        QueueJournalEvent::DispatchObserved {
            item_id,
            subordinate_run_id: observed_run_id,
            observation,
        } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            if !matches!(
                item.phase,
                GeneratedFollowUpQueuePhase::DispatchStarted
                    | GeneratedFollowUpQueuePhase::HeldAmbiguous
            ) {
                bail!("generated follow-up dispatch observation skips or repeats a transition");
            }
            let expected_run_id = item
                .subordinate_run_id
                .as_deref()
                .context("generated follow-up observation has no dispatch marker")?;
            if observed_run_id != expected_run_id {
                bail!("generated follow-up observation names a different subordinate run");
            }
            observation.validate(Some(expected_run_id))?;
            item.phase = GeneratedFollowUpQueuePhase::DispatchObserved;
            item.observation = Some(observation.clone());
            item.last_gate_denial = observation.gate_denial.clone();
            item.last_environment_failures = observation.environment_failures.clone();
            item.external_side_effect_state = observation.external_side_effect_state;
        }
        QueueJournalEvent::AcknowledgedTerminal {
            item_id,
            subordinate_run_id: observed_run_id,
        } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(
                item,
                GeneratedFollowUpQueuePhase::DispatchObserved,
                "terminal acknowledgement",
            )?;
            if item.subordinate_run_id.as_deref() != Some(observed_run_id) {
                bail!("generated follow-up acknowledgement names a different subordinate run");
            }
            item.phase = GeneratedFollowUpQueuePhase::AcknowledgedTerminal;
        }
        QueueJournalEvent::HeldAmbiguous {
            item_id,
            subordinate_run_id: observed_run_id,
            external_side_effect_state,
            gate_denial,
            environment_failures,
        } => {
            require_legacy_mutation_allowed(&snapshot, item_id)?;
            if *external_side_effect_state != ExternalSideEffectState::Ambiguous {
                bail!("held generated follow-up must use the existing ambiguous effect state");
            }
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(
                item,
                GeneratedFollowUpQueuePhase::DispatchStarted,
                "ambiguous hold",
            )?;
            if item.subordinate_run_id.as_deref() != Some(observed_run_id) {
                bail!("generated follow-up ambiguous hold names a different subordinate run");
            }
            item.phase = GeneratedFollowUpQueuePhase::HeldAmbiguous;
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
            item.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous);
        }
        QueueJournalEvent::GraphDefinedAndBound {
            graph_event,
            bindings,
        } => {
            if snapshot.graph.is_some()
                || !snapshot.graph_events.is_empty()
                || !snapshot.branch_to_item.is_empty()
                || !snapshot.item_to_branch.is_empty()
                || !snapshot.leases.is_empty()
                || !snapshot.lease_identity_items.is_empty()
            {
                bail!("durable queue graph definition or item binding cannot repeat");
            }
            if !snapshot.enqueue_committed {
                bail!("durable queue graph cannot be defined before enqueue commit");
            }
            validate_clean_graph_migration(&snapshot)?;
            let DurableGraphEvent::Defined { definition } = graph_event else {
                bail!("durable queue graph must begin with its definition event");
            };
            validate_graph_bindings(&snapshot, definition, bindings)?;
            apply_embedded_graph_event(&mut snapshot, graph_event)?;
            for binding in bindings {
                snapshot
                    .branch_to_item
                    .insert(binding.branch_id.clone(), binding.item_id.clone());
                snapshot
                    .item_to_branch
                    .insert(binding.item_id.clone(), binding.branch_id.clone());
                snapshot
                    .leases
                    .insert(binding.item_id.clone(), LeaseState::initial());
            }
        }
        QueueJournalEvent::GraphTransition { graph_event } => {
            if matches!(
                graph_event,
                DurableGraphEvent::Defined { .. }
                    | DurableGraphEvent::BranchAttemptStarted { .. }
                    | DurableGraphEvent::BranchAttemptCompleted { .. }
            ) {
                bail!(
                    "graph definition and worker attempt transitions require their typed composite queue APIs"
                );
            }
            apply_embedded_graph_event(&mut snapshot, graph_event)?;
        }
        QueueJournalEvent::LeaseClaimed {
            item_id,
            lease_event,
            graph_event,
        } => {
            if !matches!(lease_event, LeaseEvent::Claimed(_)) {
                bail!("lease claim queue record contains the wrong lease transition");
            }
            bind_lease_identity(&mut snapshot, item_id, lease_event)?;
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Enqueued,
                "lease claim",
            )?;
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
            require_bound_worker_graph_event(&snapshot, item_id, graph_event, true)?;
            apply_embedded_graph_event(&mut snapshot, graph_event)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            item.phase = GeneratedFollowUpQueuePhase::Claimed;
            item.last_gate_denial = None;
            item.last_environment_failures.clear();
            item.external_side_effect_state = None;
        }
        QueueJournalEvent::LeaseHeartbeat {
            item_id,
            lease_event,
        } => {
            if !matches!(lease_event, LeaseEvent::Heartbeat(_)) {
                bail!("lease heartbeat queue record contains the wrong lease transition");
            }
            require_bound_lease_identity(&snapshot, item_id, lease_event)?;
            let item = queue_item(&snapshot, item_id)?;
            match item.phase {
                GeneratedFollowUpQueuePhase::Claimed => {
                    let lease = snapshot
                        .lease(item_id)
                        .context("graph-bound queue item has no lease state")?;
                    if lease.phase() != LeasePhase::Active {
                        bail!("lease heartbeat during claim requires an active lease");
                    }
                }
                GeneratedFollowUpQueuePhase::DispatchStarted => {
                    let lease = snapshot
                        .lease(item_id)
                        .context("graph-bound queue item has no lease state")?;
                    if lease.phase() != LeasePhase::EffectFenced {
                        bail!("lease heartbeat during dispatch requires an effect-fenced lease");
                    }
                }
                GeneratedFollowUpQueuePhase::HeldAmbiguous
                | GeneratedFollowUpQueuePhase::DispatchObserved
                | GeneratedFollowUpQueuePhase::AcknowledgedTerminal
                | GeneratedFollowUpQueuePhase::Enqueued => {
                    bail!(
                        "lease heartbeat transition would skip or repeat from {:?}",
                        item.phase
                    );
                }
            }
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
        }
        QueueJournalEvent::LeaseReleasedBeforeDispatch {
            item_id,
            lease_event,
            graph_event,
            gate_denial,
            environment_failures,
        } => {
            if !matches!(lease_event, LeaseEvent::Released(_)) {
                bail!("lease release queue record contains the wrong lease transition");
            }
            require_bound_lease_identity(&snapshot, item_id, lease_event)?;
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Claimed,
                "lease release before dispatch",
            )?;
            if !bound_branch_attempt_in_progress(&snapshot, item_id)? {
                bail!("graph attempt completion cannot be released when no attempt is active");
            }
            require_bound_worker_graph_event(&snapshot, item_id, graph_event, false)?;
            apply_embedded_graph_event(&mut snapshot, graph_event)?;
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            if item.subordinate_run_id.is_some() {
                bail!("generated follow-up item with a dispatch marker cannot be released");
            }
            item.phase = GeneratedFollowUpQueuePhase::Enqueued;
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
            item.external_side_effect_state = None;
        }
        QueueJournalEvent::LeaseReclaimed {
            item_id,
            lease_event,
        } => {
            if !matches!(lease_event, LeaseEvent::Reclaimed(_)) {
                bail!("lease reclaim queue record contains the wrong lease transition");
            }
            bind_lease_identity(&mut snapshot, item_id, lease_event)?;
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Claimed,
                "lease reclaim",
            )?;
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
        }
        QueueJournalEvent::LeaseEffectStarted {
            item_id,
            subordinate_run_id: observed_run_id,
            lease_event,
        } => {
            if !matches!(lease_event, LeaseEvent::EffectStarted(_)) {
                bail!("lease effect-start queue record contains the wrong lease transition");
            }
            require_bound_lease_identity(&snapshot, item_id, lease_event)?;
            require_phase(
                queue_item(&snapshot, item_id)?,
                GeneratedFollowUpQueuePhase::Claimed,
                "leased dispatch start",
            )?;
            if !bound_branch_attempt_in_progress(&snapshot, item_id)? {
                bail!("leased effect start requires the bound graph attempt to be in progress");
            }
            let graph_visit = bound_graph_task_visit(&snapshot, item_id)?;
            let expected_run_id =
                expected_graph_bound_subordinate_run_id(&snapshot, item_id, graph_visit)?;
            if observed_run_id != &expected_run_id {
                bail!("leased dispatch marker has a non-deterministic run id");
            }
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            item.phase = GeneratedFollowUpQueuePhase::DispatchStarted;
            item.subordinate_run_id = Some(expected_run_id);
            item.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous);
            if item.current_occurrence_graph_visit == 0 {
                item.current_occurrence_graph_visit = graph_visit;
            } else if item.current_occurrence_graph_visit != graph_visit {
                bail!("leased dispatch start does not match the current graph occurrence visit");
            }
        }
        QueueJournalEvent::LeaseHeldAmbiguous {
            item_id,
            subordinate_run_id: observed_run_id,
            proof,
            external_side_effect_state,
            gate_denial,
            environment_failures,
        } => {
            require_matching_effect_fenced_lease_proof(&snapshot, item_id, proof)?;
            if *external_side_effect_state != ExternalSideEffectState::Ambiguous {
                bail!("held generated follow-up must use the existing ambiguous effect state");
            }
            if !bound_branch_attempt_in_progress(&snapshot, item_id)? {
                bail!(
                    "leased ambiguous hold requires the bound graph attempt to remain in progress"
                );
            }
            let item = queue_item_mut(&mut snapshot, item_id)?;
            require_phase(
                item,
                GeneratedFollowUpQueuePhase::DispatchStarted,
                "leased ambiguous hold",
            )?;
            if item.subordinate_run_id.as_deref() != Some(observed_run_id) {
                bail!("generated follow-up ambiguous hold names a different subordinate run");
            }
            item.phase = GeneratedFollowUpQueuePhase::HeldAmbiguous;
            item.last_gate_denial = gate_denial.clone();
            item.last_environment_failures = environment_failures.clone();
            item.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous);
        }
        QueueJournalEvent::LeaseTerminalAcknowledged {
            item_id,
            subordinate_run_id: observed_run_id,
            observation,
            lease_event,
            graph_event,
        } => {
            if !matches!(lease_event, LeaseEvent::Acknowledged(_)) {
                bail!("lease terminal queue record contains the wrong lease transition");
            }
            if matches!(
                graph_event,
                DurableGraphEvent::BranchAttemptCompleted {
                    outcome: graph::BranchOutcome::RetryableFailure { .. },
                    ..
                }
            ) {
                bail!(
                    "effect-fenced terminal acknowledgement cannot schedule a retry; use the pre-effect release composite"
                );
            }
            require_bound_lease_identity(&snapshot, item_id, lease_event)?;
            let item = queue_item(&snapshot, item_id)?;
            if !matches!(
                item.phase,
                GeneratedFollowUpQueuePhase::DispatchStarted
                    | GeneratedFollowUpQueuePhase::HeldAmbiguous
            ) {
                bail!("leased terminal acknowledgement skips or repeats a queue transition");
            }
            let expected_run_id = item
                .subordinate_run_id
                .as_deref()
                .context("leased terminal acknowledgement has no dispatch marker")?
                .to_string();
            require_bound_worker_graph_event(&snapshot, item_id, graph_event, false)?;
            let graph_visit = graph_event_branch_visit(graph_event)?;
            let item = queue_item(&snapshot, item_id)?;
            if item.current_occurrence_graph_visit != 0
                && item.current_occurrence_graph_visit != graph_visit
            {
                bail!("leased terminal acknowledgement does not match the current graph occurrence visit");
            }
            apply_item_lease_event(&mut snapshot, item_id, lease_event)?;
            apply_embedded_graph_event(&mut snapshot, graph_event)?;
            if observed_run_id != &expected_run_id {
                bail!("leased terminal acknowledgement names a different subordinate run");
            }
            observation.validate(Some(&expected_run_id))?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            item.phase = GeneratedFollowUpQueuePhase::AcknowledgedTerminal;
            item.observation = Some(observation.clone());
            item.last_gate_denial = observation.gate_denial.clone();
            item.last_environment_failures = observation.environment_failures.clone();
            item.external_side_effect_state = observation.external_side_effect_state;
            if item.current_occurrence_graph_visit == 0 {
                item.current_occurrence_graph_visit = graph_visit;
            }
        }
        QueueJournalEvent::GraphOccurrenceOpened {
            item_id,
            graph_visit,
            archived,
        } => {
            let expected_visit = derive_next_graph_occurrence_visit(&snapshot, item_id)?;
            if *graph_visit != expected_visit {
                bail!("graph occurrence open names a non-derived visit");
            }
            let item = queue_item(&snapshot, item_id)?;
            let expected_archive = build_completed_graph_occurrence_archive(
                item_id,
                item,
                snapshot
                    .lease(item_id)
                    .context("graph-bound queue item has no lease state")?,
                item.current_occurrence_graph_visit,
            )?;
            if archived != &expected_archive {
                bail!("graph occurrence archive does not match replayed terminal evidence");
            }
            archived.validate(item_id, item.completed_occurrences.len())?;
            let lease = snapshot
                .leases
                .get(item_id)
                .context("graph-bound queue item has no lease state")?;
            let next_lease = lease.for_next_occurrence()?;
            let item = queue_item_mut(&mut snapshot, item_id)?;
            item.completed_occurrences.push(archived.clone());
            item.phase = GeneratedFollowUpQueuePhase::Enqueued;
            item.subordinate_run_id = None;
            item.observation = None;
            item.last_gate_denial = None;
            item.last_environment_failures.clear();
            item.external_side_effect_state = None;
            item.current_occurrence_graph_visit = 0;
            snapshot.leases.insert(item_id.clone(), next_lease);
        }
    }
    Ok(snapshot)
}

fn require_legacy_mutation_allowed(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<()> {
    if snapshot.leases.contains_key(item_id) {
        bail!(
            "identityless queue mutation cannot operate on a graph/lease-enforced item; use the typed lease API"
        );
    }
    Ok(())
}

fn queue_item<'a>(
    snapshot: &'a GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<&'a GeneratedFollowUpQueueItemSnapshot> {
    if !snapshot.enqueue_committed {
        bail!("generated follow-up batch is not completely enqueued");
    }
    snapshot
        .items
        .get(item_id)
        .context("generated follow-up queue item is unknown")
}

fn validate_clean_graph_migration(snapshot: &GeneratedFollowUpQueueSnapshot) -> Result<()> {
    for item in snapshot.items.values() {
        if item.phase != GeneratedFollowUpQueuePhase::Enqueued
            || item.subordinate_run_id.is_some()
            || item.observation.is_some()
            || item.external_side_effect_state.is_some()
        {
            bail!(
                "durable graph/lease mode requires every legacy queue item to be cleanly enqueued without dispatch or effect evidence"
            );
        }
    }
    Ok(())
}

fn validate_graph_bindings(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    definition: &DurableGraphDefinition,
    bindings: &[DurableGraphQueueItemBinding],
) -> Result<()> {
    if bindings.is_empty() || bindings.len() != snapshot.items.len() {
        bail!("durable graph bindings must cover every committed queue item exactly once");
    }
    if !bindings.windows(2).all(|pair| pair[0] < pair[1]) {
        bail!("durable graph bindings are not canonical, sorted, and unique");
    }
    let task_branches = definition
        .nodes()
        .iter()
        .filter_map(|node| match node.kind() {
            DurableGraphNodeKind::Task { branch_id, .. } => Some(branch_id.clone()),
            DurableGraphNodeKind::Fork
            | DurableGraphNodeKind::Choice
            | DurableGraphNodeKind::Join { .. }
            | DurableGraphNodeKind::Loop { .. }
            | DurableGraphNodeKind::Terminate { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let bound_branches = bindings
        .iter()
        .map(|binding| binding.branch_id.clone())
        .collect::<BTreeSet<_>>();
    let bound_items = bindings
        .iter()
        .map(|binding| binding.item_id.clone())
        .collect::<BTreeSet<_>>();
    if task_branches.len() != bindings.len()
        || bound_branches.len() != bindings.len()
        || bound_items.len() != bindings.len()
        || bound_branches != task_branches
        || bound_items != snapshot.items.keys().cloned().collect()
    {
        bail!("durable graph bindings do not exactly match graph task branches and queue items");
    }
    Ok(())
}

fn apply_embedded_graph_event(
    snapshot: &mut GeneratedFollowUpQueueSnapshot,
    graph_event: &DurableGraphEvent,
) -> Result<()> {
    if snapshot.graph_event_count >= MAX_AUTHENTICATED_QUEUE_RECORDS {
        bail!("durable graph exhausted the queue's authenticated record bound");
    }
    let mut events = snapshot.graph_events.clone();
    events.push(graph_event.clone());
    let next = replay_graph_events(&events)?;
    snapshot.graph = Some(next);
    snapshot.graph_events = events;
    snapshot.graph_event_count = snapshot.graph_events.len();
    Ok(())
}

fn apply_item_lease_event(
    snapshot: &mut GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    lease_event: &LeaseEvent,
) -> Result<()> {
    queue_item(snapshot, item_id)?;
    let lease = snapshot
        .leases
        .get_mut(item_id)
        .context("queue item is not graph/lease-enforced")?;
    lease.apply(lease_event)
}

fn bind_lease_identity(
    snapshot: &mut GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    lease_event: &LeaseEvent,
) -> Result<()> {
    queue_item(snapshot, item_id)?;
    let lease_id = lease_event.resulting_proof().lease_id().as_str();
    if let Some(existing_item_id) = snapshot.lease_identity_items.get(lease_id) {
        if existing_item_id != item_id {
            bail!("lease identity is already durably bound to a different queue item");
        }
        return Ok(());
    }
    snapshot
        .lease_identity_items
        .insert(lease_id.to_string(), item_id.to_string());
    Ok(())
}

fn require_bound_lease_identity(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    lease_event: &LeaseEvent,
) -> Result<()> {
    let lease_id = lease_event.resulting_proof().lease_id().as_str();
    if snapshot
        .lease_identity_items
        .get(lease_id)
        .map(String::as_str)
        != Some(item_id)
    {
        bail!("lease proof identity is not durably bound to this queue item");
    }
    Ok(())
}

fn require_bound_active_lease_proof(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    proof: &LeaseProof,
) -> Result<()> {
    if snapshot
        .lease_identity_items
        .get(proof.lease_id().as_str())
        .map(String::as_str)
        != Some(item_id)
    {
        bail!("lease proof identity is not durably bound to this queue item");
    }
    let lease = snapshot
        .lease(item_id)
        .context("graph-bound queue item has no lease state")?;
    if lease.phase() != LeasePhase::Active {
        bail!("leased preparation refusal requires an active lease");
    }
    let active = lease
        .active_proof()
        .context("queue lease has no active proof")?;
    if active != proof {
        bail!("lease proof does not match the replayed active lease");
    }
    Ok(())
}

fn require_matching_effect_fenced_lease_proof(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    proof: &LeaseProof,
) -> Result<()> {
    if snapshot
        .lease_identity_items
        .get(proof.lease_id().as_str())
        .map(String::as_str)
        != Some(item_id)
    {
        bail!("lease proof identity is not durably bound to this queue item");
    }
    let lease = snapshot
        .lease(item_id)
        .context("graph-bound queue item has no lease state")?;
    if lease.phase() != LeasePhase::EffectFenced {
        bail!("leased ambiguous hold requires effect-fenced lease state");
    }
    let active = lease
        .active_proof()
        .context("queue lease has no active proof")?;
    if active != proof {
        bail!("lease proof does not match the replayed active lease");
    }
    Ok(())
}

fn require_bound_worker_graph_event(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    graph_event: &DurableGraphEvent,
    starting: bool,
) -> Result<()> {
    let event_branch = match (starting, graph_event) {
        (true, DurableGraphEvent::BranchAttemptStarted { branch_id, .. })
        | (false, DurableGraphEvent::BranchAttemptCompleted { branch_id, .. }) => branch_id,
        (true, _) => bail!("leased queue claim requires a graph branch-attempt start event"),
        (false, _) => {
            bail!(
                "leased terminal acknowledgement requires a graph branch-attempt completion event"
            )
        }
    };
    let expected_branch = snapshot
        .item_to_branch
        .get(item_id)
        .context("queue item has no immutable graph branch binding")?;
    if event_branch != expected_branch
        || snapshot
            .branch_to_item
            .get(event_branch)
            .map(String::as_str)
            != Some(item_id)
    {
        bail!("worker graph event does not match the queue item's immutable branch binding");
    }
    let task_visit = bound_graph_task_visit(snapshot, item_id)?;
    let event_visit = graph_event_branch_visit(graph_event)?;
    if event_visit != task_visit {
        bail!("worker graph event does not match the bound task's active visit");
    }
    Ok(())
}

fn bound_branch_attempt_in_progress(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<bool> {
    let branch_id = snapshot
        .item_to_branch
        .get(item_id)
        .context("queue item has no immutable graph branch binding")?;
    let graph = snapshot
        .graph
        .as_ref()
        .context("queue item binding has no replay-derived graph state")?;
    Ok(graph
        .branch(branch_id)
        .context("queue item binding names an unknown graph branch")?
        .attempt_in_progress()
        .is_some())
}

fn require_bound_branch_runnable_while_enqueued(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<()> {
    if !snapshot.item_to_branch.contains_key(item_id) {
        return Ok(());
    }
    if bound_branch_attempt_in_progress(snapshot, item_id)? {
        bail!("preparation refusal cannot proceed while a graph branch attempt is in progress");
    }
    let item = queue_item(snapshot, item_id)?;
    if !snapshot.item_is_pending(item) {
        bail!("preparation refusal requires the bound graph branch to be runnable");
    }
    Ok(())
}

fn queue_item_mut<'a>(
    snapshot: &'a mut GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<&'a mut GeneratedFollowUpQueueItemSnapshot> {
    if !snapshot.enqueue_committed {
        bail!("generated follow-up batch is not completely enqueued");
    }
    snapshot
        .items
        .get_mut(item_id)
        .context("generated follow-up queue item is unknown")
}

fn require_phase(
    item: &GeneratedFollowUpQueueItemSnapshot,
    expected: GeneratedFollowUpQueuePhase,
    transition: &str,
) -> Result<()> {
    if item.phase != expected {
        bail!(
            "generated follow-up {transition} transition would skip or repeat from {:?}",
            item.phase
        );
    }
    Ok(())
}

fn prepare_enqueue_records(
    source: &GeneratedFollowUpQueueSource,
    tasks: &[GeneratedFollowUpTaskRecord],
    repo: Option<&Path>,
) -> Result<BTreeMap<String, ImmutableEnqueueRecord>> {
    let mut prepared = BTreeMap::new();
    for task in tasks {
        let item_id = generated_follow_up_item_id_in_repo(source, task, repo)?;
        let item = ImmutableEnqueueRecord {
            item_id: item_id.clone(),
            task: task.clone(),
        };
        if let Some(existing) = prepared.insert(item_id.clone(), item.clone()) {
            if existing != item {
                bail!("generated follow-up item id conflicts inside the enqueue batch");
            }
            bail!("generated follow-up enqueue batch repeats an identical task");
        }
    }
    Ok(prepared)
}

fn generated_follow_up_item_id(
    source: &GeneratedFollowUpQueueSource,
    task: &GeneratedFollowUpTaskRecord,
) -> Result<String> {
    generated_follow_up_item_id_in_repo(source, task, None)
}

fn generated_follow_up_item_id_in_repo(
    source: &GeneratedFollowUpQueueSource,
    task: &GeneratedFollowUpTaskRecord,
    repo: Option<&Path>,
) -> Result<String> {
    generated_follow_up_item_id_with_registry(source, task, repo, None)
}

fn generated_follow_up_item_id_with_registry(
    source: &GeneratedFollowUpQueueSource,
    task: &GeneratedFollowUpTaskRecord,
    repo: Option<&Path>,
    registry: Option<&DecisionRegistry>,
) -> Result<String> {
    source.validate()?;
    let canonical_task = canonical_validated_task_bytes_with_registry(task, repo, registry)?;
    let queue_instance_id = queue_instance_id(source)?;
    domain_separated_sha256(
        ITEM_ID_DOMAIN,
        &[queue_instance_id.as_bytes(), canonical_task.as_slice()],
    )
}

fn canonical_validated_task_bytes(
    task: &GeneratedFollowUpTaskRecord,
    repo: Option<&Path>,
) -> Result<Vec<u8>> {
    canonical_validated_task_bytes_with_registry(task, repo, None)
}

fn canonical_validated_task_bytes_with_registry(
    task: &GeneratedFollowUpTaskRecord,
    repo: Option<&Path>,
    registry: Option<&DecisionRegistry>,
) -> Result<Vec<u8>> {
    validate_generated_follow_up_task(task, repo, registry)?;
    let canonical = serde_json::to_vec(task)
        .context("failed to serialize generated follow-up task canonically")?;
    if canonical.len() > MAX_CANONICAL_TASK_BYTES {
        bail!("generated follow-up task exceeds its fixed canonical byte bound");
    }
    let decoded: GeneratedFollowUpTaskRecord = serde_json::from_slice(&canonical)
        .context("generated follow-up task failed its canonical round trip")?;
    if &decoded != task {
        bail!("generated follow-up task changed across its canonical round trip");
    }
    let reencoded = serde_json::to_vec(&decoded)
        .context("failed to re-encode generated follow-up task canonically")?;
    if reencoded != canonical {
        bail!("generated follow-up task serialization is not canonical and stable");
    }
    Ok(canonical)
}

fn validate_generated_follow_up_task(
    task: &GeneratedFollowUpTaskRecord,
    repo: Option<&Path>,
    registry: Option<&DecisionRegistry>,
) -> Result<()> {
    let plan = &task.supervisor_plan;
    let context = &plan.generated_follow_up;
    let assignment = plan
        .assignments
        .first()
        .filter(|_| plan.assignments.len() == 1)
        .context("generated follow-up task must contain exactly one assignment")?;
    if task.breaking_assignment_id != context.breaking_assignment_id
        || task.breaking_change != context.breaking_change
        || task.declaration_sha256 != context.declaration_sha256
        || task.failure_signature != context.failure_signature
        || task.migration_rationale != context.migration_rationale
        || task.cascade_depth != context.cascade_depth
        || task.dispatch_status != context.dispatch_status
        || task.handoff != context.handoff
        || task.cascade_depth != LICENSED_BREAKAGE_CASCADE_DEPTH
        || task.dispatch_status != GeneratedFollowUpDispatchStatus::DeferredForPlannedRun
        || task.breaking_assignment_id != task.breaking_change.agent_id
        || task.handoff.trim().is_empty()
        || assignment.licensed_breakage.is_some()
    {
        bail!("generated follow-up task provenance or cascade binding is invalid");
    }

    if repo.is_none()
        && registry.is_none()
        && plan
            .assignments
            .iter()
            .any(|assignment| !assignment.decision_refs.is_empty())
    {
        bail!(
            "generated follow-up plan cites DecisionRefs but no repository path was resolved for DecisionStore admission"
        );
    }

    // DecisionRefs have stable question/resolution semantics, not epoch MACs.
    // During migration verify them against the explicitly authenticated registry
    // before invoking the full plan loader without a selector-dependent lookup.
    let mut checked_plan = plan.clone();
    if let Some(registry) = registry {
        for assignment in &mut checked_plan.assignments {
            for reference in &assignment.decision_refs {
                check_decision_ref(registry, reference)?;
            }
            assignment.decision_refs.clear();
        }
    }
    let loaded = validate_generated_follow_up_plan_document_in_repo(&checked_plan, repo)?;
    if loaded != ordinary_plan_from_generated(&checked_plan) {
        bail!("ordinary supervisor plan loader changed the generated follow-up task");
    }
    Ok(())
}

fn queue_decision_repo(queue: &GeneratedFollowUpQueue) -> &Path {
    queue.journal.authenticator().common_dir()
}

fn ordinary_plan_from_generated(
    plan: &crate::supervise::GeneratedFollowUpSupervisorPlan,
) -> SupervisorPlan {
    plan.ordinary_plan()
}

fn queue_instance_id(source: &GeneratedFollowUpQueueSource) -> Result<String> {
    source.validate()?;
    let digest = domain_separated_sha256(
        QUEUE_ID_DOMAIN,
        &[
            source.source_supervisor_run_id.as_bytes(),
            source.source_normalized_plan_sha256.as_bytes(),
            b"accepted",
            b"publishable",
            source.outer_entrypoint.as_str().as_bytes(),
            source.outer_command_run_id.as_bytes(),
            source
                .origin_repository_id
                .as_deref()
                .unwrap_or(&source.repository_id)
                .as_bytes(),
            source.whole_primary_baseline_sha256.as_bytes(),
            source.machine_global_retention.binding_sha256.as_bytes(),
            source.machine_global_retention.root_id.as_bytes(),
            &[source.cascade_depth],
        ],
    )?;
    Ok(format!("follow-up-{digest}"))
}

fn queue_journal_slot_id(source: &GeneratedFollowUpQueueSource) -> Result<String> {
    source.validate()?;
    queue_journal_slot_id_for_source_execution(
        source.source_supervisor_run_id(),
        source.source_normalized_plan_sha256(),
        source.repository_id(),
    )
}

fn queue_journal_slot_id_for_source_execution(
    source_supervisor_run_id: &str,
    source_normalized_plan_sha256: &str,
    repository_id: &str,
) -> Result<String> {
    validate_source_run_id(source_supervisor_run_id)?;
    validate_sha256_id(
        source_normalized_plan_sha256,
        "source normalized supervisor plan digest",
    )?;
    validate_sha256_id(repository_id, "repository authentication identity")?;
    let digest = domain_separated_sha256(
        QUEUE_SLOT_ID_DOMAIN,
        &[
            source_supervisor_run_id.as_bytes(),
            source_normalized_plan_sha256.as_bytes(),
            repository_id.as_bytes(),
        ],
    )?;
    Ok(format!("follow-up-{digest}"))
}

fn verify_source_repository_binding(
    authenticator: &RepositoryAuthenticator,
    source: &GeneratedFollowUpQueueSource,
) -> Result<()> {
    authenticator.verify_epoch()?;
    if authenticator.binding().repository_id != source.repository_id {
        bail!("generated follow-up source repository identity does not match the authenticator");
    }
    Ok(())
}

fn legacy_subordinate_run_id(item_id: &str) -> Result<String> {
    validate_sha256_id(item_id, "generated follow-up item id")?;
    Ok(format!("follow-up-{item_id}"))
}

fn subordinate_run_id(item_id: &str) -> Result<String> {
    legacy_subordinate_run_id(item_id)
}

fn hashed_graph_occurrence_subordinate_run_id(item_id: &str, graph_visit: u16) -> Result<String> {
    validate_sha256_id(item_id, "generated follow-up item id")?;
    if graph_visit == 0 {
        bail!("graph occurrence visit must be nonzero");
    }
    let digest = domain_separated_sha256(
        SUBORDINATE_RUN_GRAPH_VISIT_DOMAIN,
        &[item_id.as_bytes(), &graph_visit.to_be_bytes()],
    )?;
    let run_id = format!("follow-up-{digest}");
    validate_source_run_id(&run_id)?;
    Ok(run_id)
}

/// Run id for the current graph-bound dispatch occurrence before it is archived.
fn expected_graph_bound_subordinate_run_id(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    graph_visit: u16,
) -> Result<String> {
    if graph_visit == 0 {
        bail!("graph occurrence visit must be nonzero");
    }
    let item = queue_item(snapshot, item_id)?;
    if item.completed_occurrences.is_empty() {
        legacy_subordinate_run_id(item_id)
    } else {
        hashed_graph_occurrence_subordinate_run_id(item_id, graph_visit)
    }
}

/// Run id bound to one archived occurrence at its stable index in item history.
fn expected_archived_occurrence_subordinate_run_id(
    item_id: &str,
    graph_visit: u16,
    archive_index: usize,
) -> Result<String> {
    if graph_visit == 0 {
        bail!("graph occurrence visit must be nonzero");
    }
    if archive_index == 0 {
        legacy_subordinate_run_id(item_id)
    } else {
        hashed_graph_occurrence_subordinate_run_id(item_id, graph_visit)
    }
}

fn graph_event_branch_visit(graph_event: &DurableGraphEvent) -> Result<u16> {
    match graph_event {
        DurableGraphEvent::BranchAttemptStarted { visit, .. }
        | DurableGraphEvent::BranchAttemptCompleted { visit, .. } => Ok(*visit),
        _ => bail!("graph branch attempt event is required"),
    }
}

fn bound_graph_task_visit(snapshot: &GeneratedFollowUpQueueSnapshot, item_id: &str) -> Result<u16> {
    let branch_id = snapshot
        .item_to_branch
        .get(item_id)
        .context("queue item has no immutable graph branch binding")?;
    let graph = snapshot
        .graph
        .as_ref()
        .context("queue item binding has no replay-derived graph state")?;
    let task_node = graph
        .definition()
        .nodes()
        .iter()
        .find(|node| {
            matches!(
                node.kind(),
                DurableGraphNodeKind::Task {
                    branch_id: candidate,
                    ..
                } if candidate == branch_id
            )
        })
        .context("queue item binding has no graph task node")?;
    graph
        .node_visit(task_node.id())
        .filter(|visit| *visit > 0)
        .context("queue item binding has no active graph task visit")
}

fn branch_visit_has_terminal_completion(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
    visit: u16,
) -> Result<bool> {
    let branch_id = snapshot
        .item_to_branch
        .get(item_id)
        .context("queue item has no immutable graph branch binding")?;
    let graph = snapshot
        .graph
        .as_ref()
        .context("queue item binding has no replay-derived graph state")?;
    let branch = graph
        .branch(branch_id)
        .context("queue item binding names an unknown graph branch")?;
    if branch.attempt_in_progress().is_some() || branch.retry_scheduled() {
        return Ok(false);
    }
    Ok(branch.attempts().last().is_some_and(|attempt| {
        attempt.visit() == visit
            && matches!(
                attempt.outcome(),
                graph::BranchOutcome::Success { .. } | graph::BranchOutcome::Failure { .. }
            )
    }))
}

fn derive_next_graph_occurrence_visit(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    item_id: &str,
) -> Result<u16> {
    if !snapshot.item_to_branch.contains_key(item_id) {
        bail!("graph occurrence open requires an immutable graph item binding");
    }
    let graph = snapshot
        .graph
        .as_ref()
        .context("graph occurrence open requires a replay-derived graph")?;
    if graph.termination().is_some() {
        bail!("graph occurrence open is refused after global graph termination");
    }
    let item = queue_item(snapshot, item_id)?;
    require_phase(
        item,
        GeneratedFollowUpQueuePhase::AcknowledgedTerminal,
        "graph occurrence open",
    )?;
    let archived_visit = item.current_occurrence_graph_visit;
    if archived_visit == 0 {
        bail!("graph occurrence open requires a completed current occurrence visit");
    }
    let lease = snapshot
        .lease(item_id)
        .context("graph-bound queue item has no lease state")?;
    if lease.phase() != LeasePhase::Acknowledged {
        bail!("graph occurrence open requires an acknowledged lease for the prior occurrence");
    }
    if !branch_visit_has_terminal_completion(snapshot, item_id, archived_visit)? {
        bail!("graph occurrence open requires a completed graph attempt for the prior occurrence visit");
    }
    let current_visit = bound_graph_task_visit(snapshot, item_id)?;
    if current_visit <= archived_visit {
        bail!("graph occurrence open is not scheduled at a later graph visit");
    }
    let branch_id = snapshot.item_to_branch.get(item_id).expect("binding");
    let task_node = graph
        .definition()
        .nodes()
        .iter()
        .find(|node| {
            matches!(
                node.kind(),
                DurableGraphNodeKind::Task {
                    branch_id: candidate,
                    ..
                } if candidate == branch_id
            )
        })
        .expect("task node");
    if !graph
        .active_node_ids()
        .any(|node_id| node_id == task_node.id())
    {
        bail!("graph occurrence open requires the bound task node to be active");
    }
    let branch = graph.branch(branch_id).expect("branch");
    if branch.attempt_in_progress().is_some() {
        bail!("graph occurrence open cannot bypass an in-progress graph attempt");
    }
    if branch.retry_scheduled() {
        bail!("graph occurrence open cannot bypass a scheduled graph retry");
    }
    if branch
        .attempts()
        .last()
        .is_some_and(|attempt| attempt.visit() >= current_visit)
    {
        bail!("graph occurrence open cannot duplicate an already-started visit");
    }
    Ok(current_visit)
}

fn build_completed_graph_occurrence_archive(
    item_id: &str,
    item: &GeneratedFollowUpQueueItemSnapshot,
    lease: &LeaseState,
    graph_visit: u16,
) -> Result<CompletedGraphOccurrenceSnapshot> {
    if graph_visit == 0 {
        bail!("completed graph occurrence visit must be nonzero");
    }
    let observation = item
        .observation
        .clone()
        .context("completed graph occurrence has no terminal observation")?;
    let archive_index = item.completed_occurrences.len();
    let subordinate_run_id =
        expected_archived_occurrence_subordinate_run_id(item_id, graph_visit, archive_index)?;
    if item.subordinate_run_id.as_deref() != Some(subordinate_run_id.as_str()) {
        bail!("completed graph occurrence run id does not match replayed dispatch evidence");
    }
    Ok(CompletedGraphOccurrenceSnapshot {
        graph_visit,
        subordinate_run_id,
        observation,
        lease: lease.clone(),
    })
}

fn batch_sha256(item_ids: &[String]) -> Result<String> {
    if item_ids.is_empty() || item_ids.len() > MAX_STORED_QUEUE_ITEMS {
        bail!("generated follow-up enqueue batch id list is out of bounds");
    }
    let mut previous = None;
    let mut parts = Vec::with_capacity(item_ids.len());
    for item_id in item_ids {
        validate_sha256_id(item_id, "generated follow-up item id")?;
        if previous.is_some_and(|value: &String| value >= item_id) {
            bail!("generated follow-up enqueue batch item ids are not unique and sorted");
        }
        previous = Some(item_id);
        parts.push(item_id.as_bytes());
    }
    domain_separated_sha256(BATCH_ID_DOMAIN, &parts)
}

fn domain_separated_sha256(domain: &[u8], parts: &[&[u8]]) -> Result<String> {
    let mut capacity = domain.len();
    for part in parts {
        capacity = capacity
            .checked_add(std::mem::size_of::<u64>())
            .and_then(|value| value.checked_add(part.len()))
            .context("generated follow-up identity input length overflowed")?;
    }
    let mut framed = Vec::with_capacity(capacity);
    framed.extend_from_slice(domain);
    for part in parts {
        let length = u64::try_from(part.len())
            .context("generated follow-up identity field length overflowed")?;
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(part);
    }
    Ok(sha256_hex(&framed))
}

fn validate_source_run_id(run_id: &str) -> Result<()> {
    if run_id.is_empty()
        || run_id.len() > MAX_SOURCE_RUN_ID_BYTES
        || matches!(run_id, "." | "..")
        || !run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("generated follow-up source run id is not a bounded canonical identifier");
    }
    Ok(())
}

fn validate_bounded_text(value: &str, label: &str, max_bytes: usize) -> Result<()> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > max_bytes
        || value.chars().any(char::is_control)
    {
        bail!("{label} is not bounded canonical text");
    }
    Ok(())
}

fn validate_sha256_id(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} is not canonical lowercase SHA-256 hex");
    }
    Ok(())
}

fn committed_items_match(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    prepared: &BTreeMap<String, ImmutableEnqueueRecord>,
) -> bool {
    snapshot.items.len() == prepared.len()
        && snapshot.items.iter().all(|(item_id, existing)| {
            prepared
                .get(item_id)
                .is_some_and(|candidate| candidate == &existing.enqueue)
        })
}

fn queue_event_data(
    snapshot: &GeneratedFollowUpQueueSnapshot,
    event: &QueueJournalEvent,
) -> GeneratedFollowUpQueueEventData {
    let (item_ids, subordinate_run_id, gate_denial, environment_failures, effect_state) =
        match event {
            QueueJournalEvent::Created { .. } => (Vec::new(), None, None, Vec::new(), None),
            QueueJournalEvent::EnqueueStaged { item } => {
                (vec![item.item_id.clone()], None, None, Vec::new(), None)
            }
            QueueJournalEvent::Enqueued { item_ids, .. } => {
                (item_ids.clone(), None, None, Vec::new(), None)
            }
            QueueJournalEvent::Claimed { item_id } => {
                (vec![item_id.clone()], None, None, Vec::new(), None)
            }
            QueueJournalEvent::ReleasedBeforeDispatch {
                item_id,
                gate_denial,
                environment_failures,
            }
            | QueueJournalEvent::PreparationWhileEnqueued {
                item_id,
                gate_denial,
                environment_failures,
            }
            | QueueJournalEvent::PreparationWhileClaimed {
                item_id,
                gate_denial,
                environment_failures,
                ..
            } => (
                vec![item_id.clone()],
                None,
                gate_denial.clone(),
                environment_failures.clone(),
                None,
            ),
            QueueJournalEvent::DispatchStarted {
                item_id,
                subordinate_run_id,
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                None,
                Vec::new(),
                Some(ExternalSideEffectState::Ambiguous),
            ),
            QueueJournalEvent::DispatchObserved {
                item_id,
                subordinate_run_id,
                observation,
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                observation.gate_denial.clone(),
                observation.environment_failures.clone(),
                observation.external_side_effect_state,
            ),
            QueueJournalEvent::AcknowledgedTerminal {
                item_id,
                subordinate_run_id,
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                None,
                Vec::new(),
                snapshot
                    .item(item_id)
                    .and_then(GeneratedFollowUpQueueItemSnapshot::external_side_effect_state),
            ),
            QueueJournalEvent::HeldAmbiguous {
                item_id,
                subordinate_run_id,
                external_side_effect_state,
                gate_denial,
                environment_failures,
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                gate_denial.clone(),
                environment_failures.clone(),
                Some(*external_side_effect_state),
            ),
            QueueJournalEvent::GraphDefinedAndBound { .. }
            | QueueJournalEvent::GraphTransition { .. } => {
                (Vec::new(), None, None, Vec::new(), None)
            }
            QueueJournalEvent::LeaseClaimed { item_id, .. }
            | QueueJournalEvent::LeaseHeartbeat { item_id, .. }
            | QueueJournalEvent::LeaseReclaimed { item_id, .. } => {
                (vec![item_id.clone()], None, None, Vec::new(), None)
            }
            QueueJournalEvent::LeaseReleasedBeforeDispatch {
                item_id,
                gate_denial,
                environment_failures,
                ..
            } => (
                vec![item_id.clone()],
                None,
                gate_denial.clone(),
                environment_failures.clone(),
                None,
            ),
            QueueJournalEvent::LeaseEffectStarted {
                item_id,
                subordinate_run_id,
                ..
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                None,
                Vec::new(),
                Some(ExternalSideEffectState::Ambiguous),
            ),
            QueueJournalEvent::LeaseHeldAmbiguous {
                item_id,
                subordinate_run_id,
                external_side_effect_state,
                gate_denial,
                environment_failures,
                ..
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                gate_denial.clone(),
                environment_failures.clone(),
                Some(*external_side_effect_state),
            ),
            QueueJournalEvent::LeaseTerminalAcknowledged {
                item_id,
                subordinate_run_id,
                observation,
                ..
            } => (
                vec![item_id.clone()],
                Some(subordinate_run_id.clone()),
                observation.gate_denial.clone(),
                observation.environment_failures.clone(),
                observation.external_side_effect_state,
            ),
            QueueJournalEvent::GraphOccurrenceOpened {
                item_id, archived, ..
            } => (
                vec![item_id.clone()],
                Some(archived.subordinate_run_id.clone()),
                archived.observation.gate_denial.clone(),
                archived.observation.environment_failures.clone(),
                archived.observation.external_side_effect_state,
            ),
        };
    GeneratedFollowUpQueueEventData {
        version: QUEUE_FORMAT_VERSION,
        queue_instance_id: snapshot.queue_instance_id.clone(),
        source_supervisor_run_id: snapshot.source.source_supervisor_run_id.clone(),
        phase: event.phase().to_string(),
        item_ids,
        subordinate_run_id,
        gate_denial,
        environment_failures,
        external_side_effect_state: effect_state,
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn seed_migration_test_queue(repo: &Path) -> Result<(String, String)> {
    tests::seed_migration_queue(repo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        artifacts::repository_auth_writer,
        decision_claim::DecisionRegistry,
        decision_ref::{check_decision_ref, DecisionRef, DecisionRefError},
        decision_store::{DecisionStore, DECISION_STORE_STATE_NAMESPACE},
        merge::CandidateValidationBinding,
        orchestrator::SemanticCoordinationMode,
        review::{
            ReviewAggregationPolicy, ReviewInformationScope, ReviewLensBackendConfig,
            ReviewLensConfig,
        },
        supervise::{
            AgentRole, AssignmentScheduleEntry, GeneratedFollowUpOperatorDefault,
            GeneratedFollowUpPlanContext, GeneratedFollowUpSupervisorPlan,
            LicensedBreakageDeclaration, LicensedBreakageDependentScope, OrchestratorAssignment,
            RunBudgetLimits, SupervisorBudgetConfig, SupervisorConsultantPlan,
        },
    };
    use git2::Repository;
    use std::{collections::BTreeMap, fs, path::Path};
    use tempfile::TempDir;

    fn repository() -> (TempDir, std::path::PathBuf) {
        let temp = TempDir::new().expect("temporary directory");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize repository");
        (temp, repo)
    }

    fn authenticator(repo: &Path) -> RepositoryAuthenticator {
        repository_auth_writer(repo)
            .expect("repository auth writer")
            .into_authenticator()
            .expect("repository authenticator")
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seed_migration_queue(repo: &Path) -> Result<(String, String)> {
        let source = source(repo, "source-external-migration");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(repo), source, bounds(1))?;
        queue.enqueue_all_before_dispatch(&[generated_task("external-migration")])?;
        let item_id = queue.snapshot.pending_item_ids()[0].to_string();
        queue.claim(&item_id)?;
        queue.mark_dispatch_started(&item_id)?;
        Ok((queue.journal.instance_id().to_string(), item_id))
    }

    #[test]
    fn migration_rebinds_queue_epoch_preserves_execution_and_resumes_exact_prefix() {
        #[cfg(target_os = "linux")]
        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return;
        };
        #[cfg(not(target_os = "linux"))]
        let temp = TempDir::new().expect("tempdir");
        let source_repo = temp.path().join("source");
        let destination = temp.path().join("destination");
        Repository::init(&source_repo).expect("source repository");
        Repository::init(&destination).expect("destination repository");
        for repo in [&source_repo, &destination] {
            DecisionStore::open(repo)
                .expect("decision store")
                .persist_registry(&resolved_registry())
                .expect("matching authenticated decisions");
        }
        let source = source(&source_repo, "source-transfer");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&source_repo), source.clone(), bounds(1))
                .expect("source queue");
        queue
            .enqueue_all_before_dispatch(&[cited_generated_task("transfer")])
            .expect("enqueue with checked decision binding");
        let item_id = queue.snapshot.pending_item_ids()[0].to_string();
        queue.claim(&item_id).expect("claim");
        queue
            .mark_dispatch_started(&item_id)
            .expect("ambiguous dispatch");
        let instance_id = queue.journal.instance_id().to_string();
        let logical_id = queue.snapshot.queue_instance_id.clone();
        let source_record = queue
            .journal
            .root()
            .path()
            .join(&instance_id)
            .join("00000000000000000001.json");
        drop(queue);
        let history = GeneratedFollowUpQueue::migration_export(
            || Ok(authenticator(&source_repo)),
            &instance_id,
        )
        .expect("authenticated export");
        let mut partial = history.clone();
        partial.records.truncate(2);
        GeneratedFollowUpQueue::migration_import(|| Ok(authenticator(&destination)), &partial)
            .expect("interrupted transfer");
        GeneratedFollowUpQueue::migration_import(|| Ok(authenticator(&destination)), &history)
            .expect("resume transfer");
        GeneratedFollowUpQueue::migration_import(|| Ok(authenticator(&destination)), &history)
            .expect("idempotent transfer");
        let target = GeneratedFollowUpQueue::open_existing_for_source_execution(
            authenticator(&destination),
            source.source_supervisor_run_id(),
            source.source_normalized_plan_sha256(),
        )
        .expect("target lookup")
        .expect("target queue");
        assert_ne!(target.snapshot.source.repository_id, source.repository_id);
        assert_eq!(
            target.snapshot.source.origin_repository_id.as_ref(),
            Some(&source.repository_id)
        );
        assert_eq!(target.snapshot.queue_instance_id, logical_id);
        assert_eq!(
            target
                .snapshot
                .item(&item_id)
                .expect("same immutable item")
                .phase(),
            GeneratedFollowUpQueuePhase::DispatchStarted
        );
        let target_instance = target.journal.instance_id().to_string();
        let target_record = target
            .journal
            .root()
            .path()
            .join(&target_instance)
            .join("00000000000000000001.json");
        drop(target);
        let mut current_source = source.clone();
        current_source.repository_id = authenticator(&destination).binding().repository_id.clone();
        let reopened = GeneratedFollowUpQueue::open(authenticator(&destination), &current_source)
            .expect("ordinary target source reopen");
        assert_eq!(reopened.snapshot.queue_instance_id, logical_id);
        drop(reopened);
        assert!(GeneratedFollowUpQueue::migration_import(
            || Ok(authenticator(&destination)),
            &partial
        )
        .is_err());
        let mut changed = history.clone();
        changed.records[0].payload["source"]["whole_primary_baseline_sha256"] =
            serde_json::Value::from("8".repeat(64));
        assert!(GeneratedFollowUpQueue::migration_import(
            || Ok(authenticator(&destination)),
            &changed
        )
        .is_err());
        fs::write(
            &target_record,
            fs::read(&source_record).expect("source record"),
        )
        .expect("replay old epoch");
        assert!(GeneratedFollowUpQueue::migration_export(
            || Ok(authenticator(&destination)),
            &target_instance
        )
        .is_err());
        fs::write(&source_record, b"corrupt").expect("corrupt source record");
        assert!(GeneratedFollowUpQueue::migration_export(
            || Ok(authenticator(&source_repo)),
            &instance_id
        )
        .is_err());
    }

    fn retained_machine_global() -> GeneratedFollowUpRetentionBinding {
        let config_file_identity = FileIdentity {
            device: 11,
            file: 22,
        };
        let config_content_sha256 = "4".repeat(64);
        let root_id = "runtime-root".to_string();
        let owner = "supervise-run".to_string();
        let correction_correlation_id = "correction-01".to_string();
        let binding_sha256 = domain_separated_sha256(
            b"MACO\0generated-follow-up-retention-binding\0v1\0",
            &[
                config_content_sha256.as_bytes(),
                root_id.as_bytes(),
                owner.as_bytes(),
                correction_correlation_id.as_bytes(),
                &config_file_identity.device.to_be_bytes(),
                &config_file_identity.file.to_be_bytes(),
            ],
        )
        .expect("retention digest");
        GeneratedFollowUpRetentionBinding {
            config_content_sha256,
            config_file_identity,
            root_id,
            owner,
            correction_correlation_id,
            binding_sha256,
        }
    }

    fn source(repo: &Path, run_id: &str) -> GeneratedFollowUpQueueSource {
        let repository_id = authenticator(repo).binding().repository_id.clone();
        GeneratedFollowUpQueueSource::root(GeneratedFollowUpQueueRootInput {
            source_supervisor_run_id: run_id.to_string(),
            source_normalized_plan_sha256: "1".repeat(64),
            source_report_accepted: true,
            source_report_publishable: true,
            outer_entrypoint: GeneratedFollowUpQueueEntrypoint::SuperviseRun,
            outer_command_run_id: format!("outer-{run_id}"),
            repository_id,
            whole_primary_baseline_sha256: "3".repeat(64),
            machine_global_retention: retained_machine_global(),
        })
        .expect("valid queue source")
    }

    fn bounds(count: usize) -> GeneratedFollowUpQueueBounds {
        GeneratedFollowUpQueueBounds::from_source_dependents(&[count], &[count])
            .expect("valid queue bounds")
    }

    fn generated_task(suffix: &str) -> GeneratedFollowUpTaskRecord {
        let assignment_id = format!("child-a-licensed-update-{suffix}");
        let failure_signature = format!("dependent failure {suffix}");
        let handoff = "dispatch through the ordinary supervisor plan loader".to_string();
        let breaking_change = CandidateValidationBinding {
            version: 1,
            agent_id: "child-a".to_string(),
            primary_head: None,
            agent_head: None,
            merge_base: None,
            diff_oid: "1".repeat(40),
        };
        let operator_defaults = vec![
            GeneratedFollowUpOperatorDefault {
                field: "task_file".to_string(),
                value: "null".to_string(),
                rationale: "the journaled generated plan document is the authoritative inline task source"
                    .to_string(),
            },
            GeneratedFollowUpOperatorDefault {
                field: "spec_fragment_ids".to_string(),
                value: "[]".to_string(),
                rationale: "the dependent failure and breaking candidate binding provide traceability; no operator-authored spec fragment mapping exists"
                    .to_string(),
            },
        ];
        let generated_follow_up = GeneratedFollowUpPlanContext {
            breaking_assignment_id: "child-a".to_string(),
            breaking_change: breaking_change.clone(),
            declaration_sha256: "a".repeat(64),
            failure_signature: failure_signature.clone(),
            migration_rationale: "update the declared dependent".to_string(),
            cascade_depth: LICENSED_BREAKAGE_CASCADE_DEPTH,
            dispatch_status: GeneratedFollowUpDispatchStatus::DeferredForPlannedRun,
            handoff: handoff.clone(),
            operator_defaults,
        };
        let assignments = vec![OrchestratorAssignment {
            assignment_shape: None,
            id: assignment_id.clone(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![std::path::PathBuf::from(format!("src/{suffix}.rs"))],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: Some(format!("update dependent {suffix}")),
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: Some("generated follow-up".to_string()),
            decision_refs: Vec::new(),
        }];
        let review_lenses = vec![ReviewLensConfig {
            id: "parent-acceptance".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "openai".to_string(),
                model: "gpt-5.6-sol".to_string(),
                model_provider: None,
                reasoning_effort: Some("xhigh".to_string()),
            },
            information_scope: ReviewInformationScope::FullChildTranscript,
        }];
        let run_budget = SupervisorBudgetConfig {
            worker_live_token_limits: BTreeMap::new(),
            limits: RunBudgetLimits {
                soft_tokens: Some(2),
                hard_tokens: Some(2),
                soft_cost_usd: None,
                hard_cost_usd: None,
            },
            role_token_reservations: BTreeMap::from([
                (AgentRole::ChildOrchestrator, 1),
                (AgentRole::Auditor, 1),
            ]),
        };
        let supervisor_plan = GeneratedFollowUpSupervisorPlan {
            version: 1,
            task: format!("dispatch dependent update {suffix}"),
            task_file: None,
            resolved_routing_policy: None,
            task_routing_assessment: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses,
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments,
            spec_fragment_ids: Vec::new(),
            assignment_schedule: vec![AssignmentScheduleEntry {
                assignment_id,
                parent_assignment_id: None,
                depth: 2,
                flattened_index: 0,
            }],
            run_budget,
            consultant: SupervisorConsultantPlan::default(),
            generated_follow_up,
        };
        GeneratedFollowUpTaskRecord {
            supervisor_plan,
            breaking_assignment_id: "child-a".to_string(),
            breaking_change,
            declaration_sha256: "a".repeat(64),
            failure_signature,
            migration_rationale: "update the declared dependent".to_string(),
            cascade_depth: LICENSED_BREAKAGE_CASCADE_DEPTH,
            dispatch_status: GeneratedFollowUpDispatchStatus::DeferredForPlannedRun,
            handoff,
        }
    }

    fn assessed_generated_task(repo: &Path) -> GeneratedFollowUpTaskRecord {
        let mut task = generated_task("01");
        let frozen = crate::selection::routing_policy::load_routing_policy(repo)
            .expect("validated repository routing policy");
        task.supervisor_plan.task_routing_assessment = Some(
            GeneratedFollowUpSupervisorPlan::assess_task_routing_for_plan(
                &task.supervisor_plan.ordinary_plan(),
                &frozen,
            )
            .expect("assess the exact dependent declaration"),
        );
        task.supervisor_plan.resolved_routing_policy = Some(frozen);
        task
    }

    #[test]
    fn assessed_generated_task_survives_loader_and_authenticated_queue_replay() {
        let (_temp, repo) = repository();
        let task = assessed_generated_task(&repo);
        let encoded = serde_json::to_vec(&task).expect("encode assessed dependent");
        let decoded: GeneratedFollowUpTaskRecord =
            serde_json::from_slice(&encoded).expect("decode assessed dependent");
        assert_eq!(decoded, task);
        assert_eq!(
            validate_generated_follow_up_plan_document_in_repo(&task.supervisor_plan, Some(&repo))
                .expect("ordinary full-document loader accepts bound metadata"),
            task.supervisor_plan.ordinary_plan()
        );
        let source = source(&repo, "source-assessed-dependent");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(std::slice::from_ref(&task))
            .expect("enqueue assessed dependent");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        let snapshot = queue.snapshot().clone();
        assert_eq!(queue.replay_snapshot().expect("replay"), snapshot);
        drop(queue);
        let reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen authenticated queue");
        assert_eq!(reopened.snapshot(), &snapshot);
        let item = reopened.snapshot().item(&item_id).expect("queued item");
        assert_eq!(item.task(), &task);
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::Enqueued);
    }

    #[test]
    fn generated_assessment_tampering_refuses_before_queue_admission() {
        let (_temp, repo) = repository();
        let task = assessed_generated_task(&repo);
        let mut changed_task = task.clone();
        changed_task
            .supervisor_plan
            .task
            .push_str(" different task");
        let mut changed_assignment = task.clone();
        changed_assignment.supervisor_plan.assignments[0].task = Some("different update".into());
        let mut changed_scope = task.clone();
        changed_scope.supervisor_plan.assignments[0].assigned_paths =
            vec![std::path::PathBuf::from("src/other.rs")];
        let mut substituted_scope = task.clone();
        substituted_scope.supervisor_plan.task_routing_assessment = Some(
            GeneratedFollowUpSupervisorPlan::assess_task_routing_for_plan(
                &changed_scope.supervisor_plan.ordinary_plan(),
                task.supervisor_plan
                    .resolved_routing_policy
                    .as_ref()
                    .unwrap(),
            )
            .expect("valid assessment for a different exact scope"),
        );
        let mut source_plan = task.supervisor_plan.ordinary_plan();
        source_plan.task = "Update README.md".into();
        source_plan.assignments[0].task = Some("Update README.md".into());
        source_plan.assignments[0].assigned_paths = vec![std::path::PathBuf::from("README.md")];
        let mut copied_source_assessment = task.clone();
        copied_source_assessment
            .supervisor_plan
            .task_routing_assessment = Some(
            GeneratedFollowUpSupervisorPlan::assess_task_routing_for_plan(
                &source_plan,
                task.supervisor_plan
                    .resolved_routing_policy
                    .as_ref()
                    .unwrap(),
            )
            .expect("valid assessment for the separate README source task"),
        );
        let mut changed_score = task.clone();
        changed_score
            .supervisor_plan
            .task_routing_assessment
            .as_mut()
            .unwrap()
            .features
            .risk += 1;
        let mut changed_policy = task.clone();
        changed_policy
            .supervisor_plan
            .resolved_routing_policy
            .as_mut()
            .unwrap()
            .sha256 = "0".repeat(64);
        let mut missing_policy = task.clone();
        missing_policy.supervisor_plan.resolved_routing_policy = None;
        let mut queue = GeneratedFollowUpQueue::create(
            authenticator(&repo),
            source(&repo, "source-assessment-tamper"),
            bounds(1),
        )
        .expect("create queue");
        for (label, altered) in [
            ("canonical task", changed_task),
            ("assignment task", changed_assignment),
            ("assigned scope", changed_scope),
            ("valid assessment for another scope", substituted_scope),
            ("copied README source assessment", copied_source_assessment),
            ("estimated score", changed_score),
            ("frozen policy digest", changed_policy),
            ("assessment without policy", missing_policy),
        ] {
            assert!(
                validate_generated_follow_up_plan_document_in_repo(
                    &altered.supervisor_plan,
                    Some(&repo)
                )
                .is_err(),
                "ordinary loader admitted altered {label}"
            );
            assert!(
                queue.enqueue_all_before_dispatch(&[altered]).is_err(),
                "queue admitted altered {label}"
            );
            assert_eq!(queue.journal.records().len(), 1);
        }
        assert!(queue.snapshot().items().is_empty());
        assert!(!queue.snapshot().enqueue_committed());
    }

    #[test]
    fn legacy_generated_task_does_not_acquire_an_assessment() {
        let task = generated_task("01");
        let value = serde_json::to_value(&task.supervisor_plan).expect("encode legacy plan");
        assert!(value.get("resolved_routing_policy").is_none());
        assert!(value.get("task_routing_assessment").is_none());
        let plan = validate_generated_follow_up_plan_document_in_repo(&task.supervisor_plan, None)
            .expect("legacy structural loading remains supported");
        assert!(
            crate::supervise::task_routing_assessment_from_plan_document(&plan, &value)
                .expect("read legacy metadata without synthesizing risk")
                .is_none()
        );
    }

    fn cited_generated_task(suffix: &str) -> GeneratedFollowUpTaskRecord {
        let mut task = generated_task(suffix);
        task.supervisor_plan.assignments[0].decision_refs = vec![DecisionRef::new("api.transport")
            .expect("valid key")
            .with_expected_resolution("Use HTTP")
            .expect("valid resolution")];
        task
    }

    fn resolved_registry() -> DecisionRegistry {
        let registry = DecisionRegistry::new();
        registry
            .claim_open(
                "api.transport",
                "Which transport should the API use?",
                "planner-a",
            )
            .expect("open claim");
        registry
            .resolve_claim(
                "api.transport",
                "planner-a",
                "Use HTTP",
                crate::decision_claim::DecisionScope::new(
                    ["api".to_string()],
                    Vec::<String>::new(),
                    Vec::<String>::new(),
                )
                .expect("scope"),
            )
            .expect("resolve claim");
        registry
    }

    fn is_store_missing(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<DecisionRefError>()
                .is_some_and(|error| *error == DecisionRefError::StoreMissing)
                || cause.to_string().contains("decision store is missing")
        })
    }

    fn is_store_query_failed(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<DecisionRefError>()
                .is_some_and(|error| matches!(error, DecisionRefError::StoreQueryFailed { .. }))
                || cause.to_string().contains("decision store query failed")
        })
    }

    #[test]
    fn cited_generated_follow_up_without_repo_path_is_explicit_error() {
        let plan = licensed_source_plan(1);
        let error = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks(
            &plan,
            &[cited_generated_task("01")],
        )
        .expect_err("cited generated plan without a repo path must not look like StoreMissing");
        let message = format!("{error:#}");
        assert!(
            message.contains("no repository path was resolved"),
            "queue layer must refuse cited plans without a resolved repo path: {message}"
        );
        assert!(
            !is_store_missing(&error),
            "unresolved queue repo path must not surface as StoreMissing: {message}"
        );
    }

    #[test]
    fn empty_ref_generated_follow_up_validates_without_creating_a_store() {
        let (_temp, repo) = repository();
        let plan = licensed_source_plan(1);
        GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks_in_repo(
            &plan,
            &[generated_task("01")],
            Some(&repo),
        )
        .expect("empty refs must validate");
        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
        assert!(
            !repo.join(".git").join("maco").exists(),
            "empty-ref generated follow-up validation must not create decision-store state"
        );
    }

    #[test]
    fn cited_generated_follow_up_in_repo_is_store_missing_without_store() {
        let (_temp, repo) = repository();
        let plan = licensed_source_plan(1);
        let error = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks_in_repo(
            &plan,
            &[cited_generated_task("01")],
            Some(&repo),
        )
        .expect_err("cited generated plan + repo without a store must fail closed");
        assert!(
            is_store_missing(&error),
            "missing store must be StoreMissing: {error:#}"
        );
        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
    }

    #[test]
    fn cited_generated_follow_up_in_repo_queries_open_existing() {
        let (_temp, repo) = repository();
        fs::create_dir_all(
            repo.join(".git")
                .join("maco")
                .join("state")
                .join(DECISION_STORE_STATE_NAMESPACE),
        )
        .expect("create malformed decision-store namespace");
        let plan = licensed_source_plan(1);
        let error = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks_in_repo(
            &plan,
            &[cited_generated_task("01")],
            Some(&repo),
        )
        .expect_err("malformed store must fail closed through the supplied repo");
        assert!(
            is_store_query_failed(&error),
            "live queue validate must query open_existing on the supplied repo: {error:#}"
        );
    }

    #[test]
    fn cited_generated_follow_up_refs_match_in_memory_resolved_record() {
        let task = cited_generated_task("01");
        for reference in &task.supervisor_plan.assignments[0].decision_refs {
            check_decision_ref(&resolved_registry(), reference)
                .expect("matching resolved record must admit the cited generated follow-up refs");
        }
    }

    fn licensed_source_plan(dependent_count: usize) -> SupervisorPlan {
        let template = generated_task("01").supervisor_plan;
        let dependents = (1..=dependent_count)
            .map(|ordinal| LicensedBreakageDependentScope {
                dependent_id: format!("dependent-{ordinal:02}"),
                paths: vec![std::path::PathBuf::from(format!("src/{ordinal:02}.rs"))],
                interfaces: Vec::new(),
            })
            .collect();
        SupervisorPlan {
            version: template.version,
            task: "licensed breaking source".to_string(),
            task_file: None,
            max_depth: template.max_depth,
            max_child_assignments: 1,
            max_child_retries: template.max_child_retries,
            max_gate_corrections: template.max_gate_corrections,
            child_timeout_seconds: template.child_timeout_seconds,
            semantic_coordination: template.semantic_coordination,
            role_models: template.role_models,
            model_pricing: template.model_pricing,
            review_lenses: template.review_lenses,
            review_lens_correlation: Default::default(),
            review_aggregation_policy: template.review_aggregation_policy,
            assignments: vec![OrchestratorAssignment {
                assignment_shape: None,
                id: "child-a".to_string(),
                phase: AssignmentPhase::Execution,
                runtime: None,
                role: AgentRole::ChildOrchestrator,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![std::path::PathBuf::from("src/breaking.rs")],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: Some("make licensed breaking change".to_string()),
                worker_assignments: Vec::new(),
                environment_requirements: Vec::new(),
                licensed_breakage: Some(LicensedBreakageDeclaration {
                    migration_rationale: "migrate declared dependents".to_string(),
                    dependents,
                }),
                notes: None,
                decision_refs: Vec::new(),
            }],
        }
    }

    #[test]
    fn legal_lifecycle_exposes_queue_state_before_during_and_after_dispatch() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-legal");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(1))
            .expect("create queue");
        assert!(!queue.snapshot().enqueue_committed());
        assert!(queue.snapshot().items().is_empty());

        queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue complete batch");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        queue.claim(&item_id).expect("claim");
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::Claimed
        );
        let started = queue
            .mark_dispatch_started(&item_id)
            .expect("dispatch started");
        let subordinate_run_id = started.subordinate_run_id.expect("subordinate run id");
        assert_eq!(
            queue
                .snapshot()
                .item(&item_id)
                .expect("item")
                .external_side_effect_state(),
            Some(ExternalSideEffectState::Ambiguous)
        );
        queue
            .mark_dispatch_observed(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    subordinate_run_id,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation"),
            )
            .expect("dispatch observed");
        queue
            .acknowledge_terminal(&item_id)
            .expect("terminal acknowledgement");
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );
        assert!(queue.snapshot().pending_item_ids().is_empty());
    }

    #[test]
    fn exact_duplicate_enqueue_is_idempotent_after_commit() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-idempotent");
        let task = generated_task("01");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(1))
            .expect("create queue");
        queue
            .enqueue_all_before_dispatch(std::slice::from_ref(&task))
            .expect("first enqueue");
        let record_count = queue.journal.records().len();
        let events = queue
            .enqueue_all_before_dispatch(std::slice::from_ref(&task))
            .expect("idempotent enqueue");
        assert!(events.is_empty());
        assert_eq!(queue.journal.records().len(), record_count);
    }

    #[test]
    fn source_plan_bounds_bind_each_generated_task_to_one_declared_dependent() {
        let plan = licensed_source_plan(2);
        let first = generated_task("01");
        let second = generated_task("02");
        let bounds = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks(
            &plan,
            &[first.clone(), second],
        )
        .expect("derive exact bounds");
        assert_eq!(bounds.declared_dependents(), 2);
        assert_eq!(bounds.validated_dependents(), 2);

        let mut duplicate = first;
        duplicate.failure_signature = "different failure signature".to_string();
        duplicate
            .supervisor_plan
            .generated_follow_up
            .failure_signature = duplicate.failure_signature.clone();
        let error = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks(
            &plan,
            &[generated_task("01"), duplicate],
        )
        .expect_err("one dependent cannot be represented twice");
        assert!(format!("{error:#}").contains("represents one declared dependent twice"));
    }

    #[test]
    fn altered_generated_budget_and_metadata_refuse_before_enqueue_record() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-noncanonical");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(1))
            .expect("create queue");
        let mut altered_budget = generated_task("01");
        altered_budget.supervisor_plan.run_budget.limits.soft_tokens = Some(3);
        altered_budget.supervisor_plan.run_budget.limits.hard_tokens = Some(3);
        assert!(queue
            .enqueue_all_before_dispatch(&[altered_budget])
            .is_err());

        let mut altered_metadata = generated_task("01");
        altered_metadata
            .supervisor_plan
            .generated_follow_up
            .operator_defaults
            .reverse();
        assert!(queue
            .enqueue_all_before_dispatch(&[altered_metadata])
            .is_err());
        assert_eq!(queue.journal.records().len(), 1);
    }

    #[test]
    fn create_or_open_recovers_empty_reservation_and_initializes_once() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-create-gap");
        let slot = queue_journal_slot_id(&source).expect("queue slot");
        let empty = QueueJournal::open_or_initialize(authenticator(&repo), &slot)
            .expect("reserve empty deterministic journal");
        assert!(empty.records().is_empty());
        drop(empty);

        let queue =
            GeneratedFollowUpQueue::create_or_open(authenticator(&repo), source.clone(), bounds(1))
                .expect("recover and initialize queue");
        assert_eq!(queue.journal.records().len(), 1);
        drop(queue);
        let reopened =
            GeneratedFollowUpQueue::create_or_open(authenticator(&repo), source, bounds(1))
                .expect("open existing initialized queue");
        assert_eq!(reopened.journal.records().len(), 1);
    }

    #[test]
    fn source_execution_lookup_observes_only_an_existing_authenticated_queue() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-observation");
        let source_run_id = source.source_supervisor_run_id().to_string();
        let source_plan_sha256 = source.source_normalized_plan_sha256().to_string();

        assert!(GeneratedFollowUpQueue::open_existing_for_source_execution(
            authenticator(&repo),
            &source_run_id,
            &source_plan_sha256,
        )
        .expect("observe absent queue without creating it")
        .is_none());

        let created =
            GeneratedFollowUpQueue::create_or_open(authenticator(&repo), source, bounds(1))
                .expect("create authenticated queue");
        let expected_instance_id = created.snapshot().queue_instance_id().to_string();
        drop(created);

        let observed = GeneratedFollowUpQueue::open_existing_for_source_execution(
            authenticator(&repo),
            &source_run_id,
            &source_plan_sha256,
        )
        .expect("observe authenticated queue")
        .expect("existing queue");
        assert_eq!(
            observed.snapshot().queue_instance_id(),
            expected_instance_id
        );
    }

    #[test]
    fn create_or_open_reuses_original_queue_across_outer_entrypoints() {
        let (_temp, repo) = repository();
        let mut autopilot_source = source(&repo, "source-cross-entrypoint");
        autopilot_source.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::AutopilotRun;
        autopilot_source.outer_command_run_id = "autopilot-outer-run".to_string();
        let mut created = GeneratedFollowUpQueue::create_or_open(
            authenticator(&repo),
            autopilot_source.clone(),
            bounds(1),
        )
        .expect("create Autopilot-origin queue");
        created
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue one Autopilot-origin task");
        let original_queue_id = created.snapshot().queue_instance_id().to_string();
        let original_item_id = created.snapshot().pending_item_ids()[0].to_string();
        drop(created);

        let mut direct_source = autopilot_source.clone();
        direct_source.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::SuperviseRun;
        direct_source.outer_command_run_id = direct_source.source_supervisor_run_id.clone();
        let reopened =
            GeneratedFollowUpQueue::create_or_open(authenticator(&repo), direct_source, bounds(1))
                .expect("resume Autopilot-origin queue through supervise run");

        assert_eq!(reopened.snapshot().queue_instance_id(), original_queue_id);
        assert_eq!(
            reopened.snapshot().pending_item_ids(),
            vec![original_item_id.as_str()]
        );
        assert_eq!(
            reopened.snapshot().source().outer_entrypoint(),
            GeneratedFollowUpQueueEntrypoint::AutopilotRun
        );
        assert_eq!(
            reopened.snapshot().source().outer_command_run_id(),
            "autopilot-outer-run"
        );
    }

    #[test]
    fn cross_entrypoint_reopen_refuses_primary_or_retention_basis_drift() {
        let (_temp, repo) = repository();
        let mut autopilot_source = source(&repo, "source-cross-entrypoint-drift");
        autopilot_source.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::AutopilotRun;
        autopilot_source.outer_command_run_id = "autopilot-outer-drift".to_string();
        let created = GeneratedFollowUpQueue::create_or_open(
            authenticator(&repo),
            autopilot_source.clone(),
            bounds(1),
        )
        .expect("create queue before cross-entrypoint drift");
        drop(created);

        let mut primary_drift = autopilot_source.clone();
        primary_drift.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::SuperviseRun;
        primary_drift.outer_command_run_id = primary_drift.source_supervisor_run_id.clone();
        primary_drift.whole_primary_baseline_sha256 = "5".repeat(64);
        let primary_error =
            GeneratedFollowUpQueue::create_or_open(authenticator(&repo), primary_drift, bounds(1))
                .err()
                .expect("whole-primary drift must not fork or reopen the queue");
        assert!(format!("{primary_error:#}").contains("execution basis changed"));

        let mut retention_drift = autopilot_source;
        retention_drift.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::SuperviseRun;
        retention_drift.outer_command_run_id = retention_drift.source_supervisor_run_id.clone();
        retention_drift.machine_global_retention.owner = "different-owner".to_string();
        retention_drift.machine_global_retention.binding_sha256 = domain_separated_sha256(
            b"MACO\0generated-follow-up-retention-binding\0v1\0",
            &[
                retention_drift
                    .machine_global_retention
                    .config_content_sha256
                    .as_bytes(),
                retention_drift.machine_global_retention.root_id.as_bytes(),
                retention_drift.machine_global_retention.owner.as_bytes(),
                retention_drift
                    .machine_global_retention
                    .correction_correlation_id
                    .as_bytes(),
                &retention_drift
                    .machine_global_retention
                    .config_file_identity
                    .device
                    .to_be_bytes(),
                &retention_drift
                    .machine_global_retention
                    .config_file_identity
                    .file
                    .to_be_bytes(),
            ],
        )
        .expect("recompute alternate valid retention binding");
        let retention_error = GeneratedFollowUpQueue::create_or_open(
            authenticator(&repo),
            retention_drift,
            bounds(1),
        )
        .err()
        .expect("retention drift must not fork or reopen the queue");
        assert!(format!("{retention_error:#}").contains("execution basis changed"));
    }

    #[test]
    fn incomplete_staging_and_claimed_items_have_explicit_recovery() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-recovery");
        let tasks = vec![generated_task("01"), generated_task("02")];
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(2))
                .expect("create queue");
        let prepared =
            prepare_enqueue_records(&source, &tasks, Some(&repo)).expect("prepare batch");
        let first = prepared.values().next().expect("first staged item").clone();
        queue
            .append_event(QueueJournalEvent::EnqueueStaged {
                item: Box::new(first),
            })
            .expect("stage one item");
        drop(queue);

        let mut reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen staged queue");
        assert_eq!(reopened.snapshot().staged_count(), 1);
        reopened
            .complete_staged_batch(&tasks)
            .expect("complete exact staged batch");
        let first_id = reopened.snapshot().pending_item_ids()[0].to_string();
        reopened.claim(&first_id).expect("claim item");
        drop(reopened);

        let mut recovered = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen claimed queue");
        assert_eq!(
            recovered
                .release_claimed_before_dispatch()
                .expect("release")
                .len(),
            1
        );
        assert_eq!(
            recovered.snapshot().item(&first_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::Enqueued
        );
        recovered.claim(&first_id).expect("reclaim released item");
    }

    #[test]
    fn recorded_queue_reopens_without_repository_local_identity() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-no-identity-reopen");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue without repository-local identity");
        drop(queue);
        let reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen recorded queue without repository-local identity");
        assert_eq!(reopened.snapshot().pending_item_ids().len(), 1);
    }

    #[test]
    fn conflicting_duplicate_item_id_is_refused_during_replay() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-conflict");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        let first_task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &first_task).expect("item id");
        let first = QueueJournalEvent::EnqueueStaged {
            item: Box::new(ImmutableEnqueueRecord {
                item_id: item_id.clone(),
                task: first_task,
            }),
        };
        queue
            .journal
            .append(first.phase(), first.subject(), &first)
            .expect("append first staged record");
        let conflicting = QueueJournalEvent::EnqueueStaged {
            item: Box::new(ImmutableEnqueueRecord {
                item_id,
                task: generated_task("02"),
            }),
        };
        queue
            .journal
            .append(conflicting.phase(), conflicting.subject(), &conflicting)
            .expect("append authenticated conflicting record");
        let error = queue
            .replay_snapshot()
            .expect_err("conflicting item id must fail replay");
        assert!(format!("{error:#}").contains("item id does not match"));
    }

    #[test]
    fn skipped_and_repeated_transitions_are_refused() {
        let (_temp, repo) = repository();
        let skip_source = source(&repo, "source-transition-skip");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), skip_source, bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        let skipped = QueueJournalEvent::DispatchStarted {
            subordinate_run_id: subordinate_run_id(&item_id).expect("run id"),
            item_id,
        };
        queue
            .journal
            .append(skipped.phase(), skipped.subject(), &skipped)
            .expect("append authenticated skipped transition");
        assert!(queue.replay_snapshot().is_err());

        let (_temp, repo) = repository();
        let repeat_source = source(&repo, "source-transition-repeat");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), repeat_source, bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("02")])
            .expect("enqueue");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        queue.claim(&item_id).expect("first claim");
        let repeated = QueueJournalEvent::Claimed { item_id };
        queue
            .journal
            .append(repeated.phase(), repeated.subject(), &repeated)
            .expect("append authenticated repeated transition");
        assert!(queue.replay_snapshot().is_err());
    }

    #[test]
    fn cascade_and_second_generation_refuse_before_any_dispatch_marker() {
        let (_temp, repo) = repository();
        let generated_source =
            GeneratedFollowUpQueueSource::generated(source(&repo, "source-second"), 1)
                .expect_err("second generation must be refused");
        assert!(format!("{generated_source:#}").contains("second-generation"));

        let source = source(&repo, "source-cascade");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(1))
            .expect("create queue");
        let mut task = generated_task("01");
        task.cascade_depth = 2;
        task.supervisor_plan.generated_follow_up.cascade_depth = 2;
        assert!(queue.enqueue_all_before_dispatch(&[task]).is_err());
        assert!(queue
            .journal
            .records()
            .iter()
            .all(|record| record.phase != "dispatch_started"));
        assert_eq!(queue.journal.records().len(), 1);
    }

    #[test]
    fn capacity_and_checked_overflow_refuse_before_dispatch() {
        let overflow =
            GeneratedFollowUpQueueBounds::from_source_dependents(&[usize::MAX, 1], &[0, 0])
                .expect_err("declared total overflow must fail");
        assert!(format!("{overflow:#}").contains("overflowed"));
        assert!(GeneratedFollowUpQueueBounds::from_source_dependents(
            &[MAX_STORED_QUEUE_ITEMS + 1],
            &[MAX_STORED_QUEUE_ITEMS + 1],
        )
        .is_err());

        let (_temp, repo) = repository();
        let source = source(&repo, "source-capacity");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(2))
            .expect("create queue");
        assert!(queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .is_err());
        assert!(queue
            .journal
            .records()
            .iter()
            .all(|record| record.phase != "dispatch_started"));
    }

    #[test]
    fn authenticated_reopen_replays_committed_queue() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-reopen");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        drop(queue);

        let reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("authenticated reopen");
        assert!(reopened.snapshot().enqueue_committed());
        assert_eq!(
            reopened.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::Enqueued
        );
    }

    #[test]
    fn authenticated_record_tampering_is_refused() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-tamper");
        let queue = GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
            .expect("create queue");
        let first_record = queue
            .journal
            .root()
            .path()
            .join(queue.journal.instance_id())
            .join("00000000000000000001.json");
        drop(queue);
        let mut bytes = fs::read(&first_record).expect("read authenticated record");
        let position = bytes
            .windows(b"source-tamper".len())
            .position(|window| window == b"source-tamper")
            .expect("source id in record");
        bytes[position] = b'S';
        fs::write(&first_record, bytes).expect("tamper record");
        assert!(GeneratedFollowUpQueue::open(authenticator(&repo), &source).is_err());
    }

    #[test]
    fn pending_and_claimed_items_survive_crash_replay_without_loss() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-claimed-replay");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(2))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("01"), generated_task("02")])
            .expect("enqueue");
        let ids = queue.snapshot().items().keys().cloned().collect::<Vec<_>>();
        queue.claim(&ids[0]).expect("claim first item");
        drop(queue);

        let reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen claimed queue");
        assert_eq!(
            reopened.snapshot().item(&ids[0]).expect("claimed").phase(),
            GeneratedFollowUpQueuePhase::Claimed
        );
        assert_eq!(
            reopened.snapshot().item(&ids[1]).expect("pending").phase(),
            GeneratedFollowUpQueuePhase::Enqueued
        );
    }

    #[test]
    fn post_cascade_error_evidence_inspection_preserves_queue_state() {
        use crate::artifacts::{
            ArtifactFileDisposition, ArtifactRunReader, ArtifactRunWriter, RunArtifactFamily,
        };
        use crate::supervise::{
            generated_follow_up_dispatch_evidence_after_cascade_error,
            GeneratedFollowUpDispatchEvidence,
        };

        fn inventory(root: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
            fn visit(root: &Path, path: &Path, files: &mut BTreeMap<std::path::PathBuf, Vec<u8>>) {
                let bytes = if path.is_dir() {
                    for entry in fs::read_dir(path).unwrap() {
                        visit(root, &entry.unwrap().path(), files);
                    }
                    Vec::new()
                } else {
                    fs::read(path).unwrap()
                };
                files.insert(path.strip_prefix(root).unwrap().to_path_buf(), bytes);
            }
            let mut files = BTreeMap::new();
            visit(root, root, &mut files);
            files
        }

        for case in [
            "stable",
            "started",
            "missing-lock",
            "lagging-head",
            "head-temp",
            "record-temp",
        ] {
            let (_temp, repo) = repository();
            let mut source = source(&repo, &format!("error-evidence-{case}"));
            source.outer_entrypoint = GeneratedFollowUpQueueEntrypoint::AutopilotRun;
            let mut queue =
                GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                    .unwrap();
            queue
                .enqueue_all_before_dispatch(&[generated_task("01")])
                .unwrap();
            let journal = queue
                .journal
                .root()
                .path()
                .join(queue.journal.instance_id());
            let item_id = queue.snapshot().pending_item_ids()[0].to_string();
            let prior_head = fs::read(journal.join(".head.json")).unwrap();
            queue.claim(&item_id).unwrap();
            if case == "started" {
                queue.mark_dispatch_started(&item_id).unwrap();
            }
            let next_sequence = queue.journal.records().len() + 1;
            drop(queue);
            match case {
                "missing-lock" => {
                    fs::remove_file(journal.join(".generated-follow-up-queue.lock")).unwrap();
                }
                "lagging-head" => fs::write(journal.join(".head.json"), prior_head).unwrap(),
                "head-temp" | "record-temp" => {
                    let name = if case == "head-temp" {
                        format!(".head-{}.tmp", "a".repeat(64))
                    } else {
                        format!(".record-{next_sequence:020}-{}.tmp", "a".repeat(64))
                    };
                    let path = journal.join(name);
                    fs::write(&path, b"partial publication\n").unwrap();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                }
                _ => {}
            }
            // A safely finalized artifact from an unsupported runtime cannot be
            // decoded as a supervisor report. Exercise the queue fallback without
            // obstructing artifact directories or breaking writer authentication.
            let source_run_id =
                crate::orchestrator::RunId::new(source.source_supervisor_run_id()).unwrap();
            let mut report: serde_json::Value = serde_json::from_str(include_str!(
                "../fixtures/schemas/supervisor-final-report-v1.valid.json"
            ))
            .unwrap();
            report["run_id"] = serde_json::json!(source_run_id.as_str());
            report["run_dir"] = serde_json::json!(RunArtifactFamily::Supervise
                .run_root()
                .join(source_run_id.as_str()));
            report["runtime"] = serde_json::json!("future-runtime");
            let mut writer = ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                source_run_id.clone(),
                "queue-evidence-test",
            )
            .unwrap();
            let report_path = RunArtifactFamily::Supervise.final_report_relative_path();
            writer
                .write_json(
                    &report_path,
                    &report,
                    ArtifactFileDisposition::PrivateEvidence,
                )
                .unwrap();
            writer.finalize(&report_path, false).unwrap();
            ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &source_run_id)
                .expect("source artifact must remain authenticated");
            let status_error =
                crate::supervise::supervisor_status(&repo, source_run_id.clone()).unwrap_err();
            let status_error = format!("{status_error:#}");
            assert!(
                status_error.contains("unknown variant `future-runtime`"),
                "{status_error}"
            );
            let before = inventory(&repo);
            // The inspection API returns data only, even for a healthy queue.
            let inspection: Result<Option<GeneratedFollowUpQueueSnapshot>> =
                GeneratedFollowUpQueue::inspect_existing_for_source_execution(
                    crate::artifacts::repository_authenticator_key_only(&repo)
                        .expect("read-only repository authenticator"),
                    source.source_supervisor_run_id(),
                    source.source_normalized_plan_sha256(),
                );
            if matches!(case, "stable" | "started") {
                let snapshot = inspection.unwrap().unwrap();
                assert_eq!(
                    snapshot.item(&item_id).unwrap().phase(),
                    if case == "started" {
                        GeneratedFollowUpQueuePhase::DispatchStarted
                    } else {
                        GeneratedFollowUpQueuePhase::Claimed
                    }
                );
            } else {
                assert!(inspection.is_err(), "{case} must require recovery");
            }
            assert_eq!(inventory(&repo), before, "inspection: {case}");
            let evidence = generated_follow_up_dispatch_evidence_after_cascade_error(
                &repo,
                source.source_normalized_plan_sha256(),
                &source_run_id,
                &crate::orchestrator::RunId::new(source.outer_command_run_id()).unwrap(),
            );
            if case == "stable" {
                assert_eq!(
                    evidence.unwrap(),
                    GeneratedFollowUpDispatchEvidence::NoDurableDispatchStart
                );
            } else if case == "started" {
                assert!(matches!(
                    evidence.unwrap(),
                    GeneratedFollowUpDispatchEvidence::DurableDispatchStart { .. }
                ));
            } else {
                assert!(evidence.is_err(), "{case} must require recovery");
            }
            assert_eq!(inventory(&repo), before, "{case}");

            // Explicit resume still recovers interrupted publication.
            let mut recovered = GeneratedFollowUpQueue::open_existing_for_source_execution(
                authenticator(&repo),
                source.source_supervisor_run_id(),
                source.source_normalized_plan_sha256(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                recovered.snapshot().item(&item_id).unwrap().phase(),
                if case == "started" {
                    GeneratedFollowUpQueuePhase::DispatchStarted
                } else {
                    GeneratedFollowUpQueuePhase::Claimed
                }
            );
            if case != "started" {
                recovered.mark_dispatch_started(&item_id).unwrap();
                assert_eq!(
                    recovered
                        .replay_snapshot()
                        .unwrap()
                        .item(&item_id)
                        .unwrap()
                        .phase(),
                    GeneratedFollowUpQueuePhase::DispatchStarted
                );
            }
        }
    }

    #[test]
    fn dispatch_started_replay_remains_ambiguous_and_never_pending() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-started-replay");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[generated_task("01")])
            .expect("enqueue");
        let item_id = queue.snapshot().pending_item_ids()[0].to_string();
        queue.claim(&item_id).expect("claim");
        queue
            .mark_dispatch_started(&item_id)
            .expect("dispatch start");
        drop(queue);

        let mut reopened = GeneratedFollowUpQueue::open(authenticator(&repo), &source)
            .expect("reopen started queue");
        let item = reopened.snapshot().item(&item_id).expect("item");
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::DispatchStarted);
        assert_eq!(
            item.external_side_effect_state(),
            Some(ExternalSideEffectState::Ambiguous)
        );
        assert!(reopened.snapshot().pending_item_ids().is_empty());
        assert!(reopened.claim(&item_id).is_err());
        assert!(reopened
            .release_before_dispatch(&item_id, None, Vec::new())
            .is_err());
        reopened
            .mark_held_ambiguous(&item_id, None, Vec::new())
            .expect("hold ambiguous dispatch");
        assert_eq!(
            reopened.snapshot().item(&item_id).expect("held").phase(),
            GeneratedFollowUpQueuePhase::HeldAmbiguous
        );
    }

    #[test]
    fn preparation_refusal_while_enqueued_preserves_graph_branch_and_allows_claim() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-prep-refusal-enqueued");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let branch = branch_id("branch-main");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch.clone(), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let graph_events_before = queue.snapshot().graph_event_count();
        let attempts_before = queue
            .snapshot()
            .graph()
            .and_then(|graph| graph.branch(&branch))
            .map(|branch| branch.attempts().len())
            .expect("branch attempts");
        queue
            .record_preparation_while_enqueued(&item_id, None, Vec::new())
            .expect("record preparation refusal");
        queue = reopen_typed_queue(&repo, &source, queue);
        let item = queue.snapshot().item(&item_id).expect("item");
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::Enqueued);
        assert!(item.subordinate_run_id().is_none());
        assert!(item.external_side_effect_state().is_none());
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Available)
        );
        assert_eq!(queue.snapshot().graph_event_count(), graph_events_before);
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(|graph| graph.branch(&branch))
                .map(|branch| branch.attempts().len()),
            Some(attempts_before)
        );
        queue
            .claim_with_lease(
                &item_id,
                worker("worker-prep"),
                lease_id("lease-prep"),
                1,
                5,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch.clone(),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim after preparation refusal");
    }

    #[test]
    fn preparation_refusal_while_enqueued_rejects_non_enqueued_phase_without_mutation() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-prep-refusal-phase");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue.claim(&item_id).expect("claim");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .record_preparation_while_enqueued(&item_id, None, Vec::new())
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn post_effect_lease_heartbeat_queue_replay_preserves_fence_and_rejects_invalid() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-post-effect-heartbeat");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-post"),
                lease_id("lease-post"),
                10,
                30,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 13)
            .expect("effect fence");
        queue
            .heartbeat_lease(&item_id, proof.clone(), 14, 40)
            .expect("first post-effect heartbeat");
        queue
            .heartbeat_lease(&item_id, proof.clone(), 15, 45)
            .expect("second post-effect heartbeat");
        queue = reopen_typed_queue(&repo, &source, queue);
        let lease = queue.snapshot().lease(&item_id).expect("lease");
        assert_eq!(lease.phase(), LeasePhase::EffectFenced);
        assert_eq!(lease.expires_at(), Some(45));
        let LeaseState::EffectFenced(fenced) = lease else {
            panic!("expected fenced lease");
        };
        let encoded_fence = serde_json::to_value(fenced).expect("serialize fenced lease");
        assert_eq!(encoded_fence["effect_started_at"], serde_json::json!(13));
        assert_eq!(encoded_fence["active"]["expires_at"], serde_json::json!(30));
        assert_eq!(
            encoded_fence["active"]["last_heartbeat_at"],
            serde_json::json!(10)
        );

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .heartbeat_lease(
                &item_id,
                LeaseProof::new(worker("worker-x"), lease_id("lease-x"), 1).expect("wrong proof"),
                16,
                50,
            )
            .is_err());
        assert!(queue
            .heartbeat_lease(&item_id, proof.clone(), 15, 50)
            .is_err());
        assert!(queue
            .heartbeat_lease(&item_id, proof.clone(), 16, 44)
            .is_err());
        assert!(queue
            .heartbeat_lease(&item_id, proof.clone(), 50, 55)
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let run_id = queue
            .snapshot()
            .item(&item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("subordinate run")
            .to_string();
        queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_id,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation"),
                proof,
                50,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("post-effect", &[]),
                },
            )
            .expect("late ack after post-effect expiry");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Acknowledged)
        );
    }

    #[test]
    fn record_leased_preparation_while_claimed_updates_diagnostics_and_preserves_attempt() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-prep");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let branch = branch_id("branch-main");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch.clone(), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-prep-leased"),
                lease_id("lease-prep-leased"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch.clone(),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");
        let graph_events_before = queue.snapshot().graph_event_count();
        queue
            .record_leased_preparation(&item_id, proof.clone(), None, Vec::new())
            .expect("record leased preparation");
        queue = reopen_typed_queue(&repo, &source, queue);
        let item = queue.snapshot().item(&item_id).expect("item");
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::Claimed);
        assert!(item.subordinate_run_id().is_none());
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Active)
        );
        assert_eq!(queue.snapshot().graph_event_count(), graph_events_before);
        assert!(queue
            .snapshot()
            .graph()
            .and_then(|graph| graph.branch(&branch))
            .and_then(|branch| branch.attempt_in_progress())
            .is_some());

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        let wrong_proof =
            LeaseProof::new(worker("worker-wrong"), lease_id("lease-wrong"), 1).expect("wrong");
        assert!(queue
            .record_leased_preparation(&item_id, wrong_proof, None, Vec::new())
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn record_leased_preparation_rejects_non_claimed_phase_without_mutation() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-prep-phase");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        let proof = LeaseProof::new(worker("worker-a"), lease_id("lease-a"), 1).expect("proof");
        assert!(queue
            .record_leased_preparation(&item_id, proof, None, Vec::new())
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    fn graph_id(value: &str) -> graph::DurableGraphId {
        graph::DurableGraphId::new(value).expect("graph id")
    }

    fn node_id(value: &str) -> graph::GraphNodeId {
        graph::GraphNodeId::new(value).expect("node id")
    }

    fn edge_id(value: &str) -> graph::GraphEdgeId {
        graph::GraphEdgeId::new(value).expect("edge id")
    }

    fn branch_id(value: &str) -> GraphBranchId {
        GraphBranchId::new(value).expect("branch id")
    }

    fn durable_text(value: &str) -> graph::DurableText {
        graph::DurableText::new(value).expect("durable text")
    }

    fn graph_node(value: &str, kind: graph::DurableGraphNodeKind) -> graph::DurableGraphNode {
        graph::DurableGraphNode::new(node_id(value), kind)
    }

    fn graph_edge(
        value: &str,
        from: &str,
        to: &str,
        kind: graph::DurableGraphEdgeKind,
        condition: graph::DurableEdgeCondition,
    ) -> graph::DurableGraphEdge {
        graph::DurableGraphEdge::new(edge_id(value), node_id(from), node_id(to), kind, condition)
    }

    fn graph_success(result_ref: &str, write_refs: &[&str]) -> graph::BranchOutcome {
        graph::BranchOutcome::Success {
            success: graph::BranchSuccess::new(
                durable_text(result_ref),
                write_refs.iter().map(|value| durable_text(value)).collect(),
            )
            .expect("branch success"),
        }
    }

    fn graph_retryable(error: &str) -> graph::BranchOutcome {
        graph::BranchOutcome::RetryableFailure {
            error: durable_text(error),
        }
    }

    fn graph_failure(error: &str) -> graph::BranchOutcome {
        graph::BranchOutcome::Failure {
            error: durable_text(error),
        }
    }

    fn conditional_graph_definition() -> DurableGraphDefinition {
        let branch = branch_id("branch-main");
        DurableGraphDefinition::new(
            graph_id("queue-conditional"),
            node_id("n00-task"),
            vec![
                graph_node(
                    "n00-task",
                    DurableGraphNodeKind::Task {
                        branch_id: branch.clone(),
                        max_attempts: 3,
                    },
                ),
                graph_node(
                    "n10-success",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::Success,
                    },
                ),
                graph_node(
                    "n20-failure",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::Failure,
                    },
                ),
            ],
            vec![
                graph_edge(
                    "e00-success",
                    "n00-task",
                    "n10-success",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::BranchLatestOutcome {
                        branch_id: branch.clone(),
                        outcome: graph::BranchOutcomeClass::Success,
                    },
                ),
                graph_edge(
                    "e10-failure",
                    "n00-task",
                    "n20-failure",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::BranchLatestOutcome {
                        branch_id: branch,
                        outcome: graph::BranchOutcomeClass::Failure,
                    },
                ),
            ],
        )
        .expect("conditional graph")
    }

    fn fan_in_graph_definition(graph_name: &str) -> DurableGraphDefinition {
        let branch_a = branch_id("branch-a");
        let branch_b = branch_id("branch-b");
        let join = node_id("n30-join");
        DurableGraphDefinition::new(
            graph_id(graph_name),
            node_id("n00-fork"),
            vec![
                graph_node("n00-fork", DurableGraphNodeKind::Fork),
                graph_node(
                    "n10-a",
                    DurableGraphNodeKind::Task {
                        branch_id: branch_a.clone(),
                        max_attempts: 3,
                    },
                ),
                graph_node(
                    "n20-b",
                    DurableGraphNodeKind::Task {
                        branch_id: branch_b.clone(),
                        max_attempts: 3,
                    },
                ),
                graph_node(
                    "n30-join",
                    DurableGraphNodeKind::Join {
                        branches: vec![branch_a.clone(), branch_b.clone()],
                    },
                ),
                graph_node(
                    "n40-all",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::Success,
                    },
                ),
                graph_node(
                    "n50-partial",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::PartialSuccess,
                    },
                ),
                graph_node(
                    "n60-failure",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::Failure,
                    },
                ),
            ],
            vec![
                graph_edge(
                    "e00-a",
                    "n00-fork",
                    "n10-a",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::Always,
                ),
                graph_edge(
                    "e01-b",
                    "n00-fork",
                    "n20-b",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::Always,
                ),
                graph_edge(
                    "e10-join",
                    "n10-a",
                    "n30-join",
                    graph::DurableGraphEdgeKind::JoinArrival {
                        branch_id: branch_a,
                    },
                    graph::DurableEdgeCondition::Always,
                ),
                graph_edge(
                    "e20-join",
                    "n20-b",
                    "n30-join",
                    graph::DurableGraphEdgeKind::JoinArrival {
                        branch_id: branch_b,
                    },
                    graph::DurableEdgeCondition::Always,
                ),
                graph_edge(
                    "e30-all",
                    "n30-join",
                    "n40-all",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::JoinResult {
                        join_node_id: join.clone(),
                        result: graph::FanInResult::AllSuccess,
                    },
                ),
                graph_edge(
                    "e31-partial",
                    "n30-join",
                    "n50-partial",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::JoinResult {
                        join_node_id: join.clone(),
                        result: graph::FanInResult::PartialSuccess,
                    },
                ),
                graph_edge(
                    "e32-failure",
                    "n30-join",
                    "n60-failure",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::JoinResult {
                        join_node_id: join,
                        result: graph::FanInResult::Failure,
                    },
                ),
            ],
        )
        .expect("fan-in graph")
    }

    fn loop_graph_definition() -> DurableGraphDefinition {
        loop_graph_definition_with_max_iterations(3)
    }

    /// `max_iterations` is the loop node's hard Continue bound: exactly
    /// `max_iterations - 1` Continue decisions may enter the body; the final
    /// decision must Exit at iteration `max_iterations`. Task branch visit N
    /// matches Continue iteration N on the loop node.
    fn loop_graph_definition_with_max_iterations(max_iterations: u16) -> DurableGraphDefinition {
        let loop_node = node_id("n00-loop");
        DurableGraphDefinition::new(
            graph_id("queue-loop"),
            loop_node.clone(),
            vec![
                graph_node("n00-loop", DurableGraphNodeKind::Loop { max_iterations }),
                graph_node(
                    "n10-task",
                    DurableGraphNodeKind::Task {
                        branch_id: branch_id("branch-loop"),
                        max_attempts: 2,
                    },
                ),
                graph_node(
                    "n20-exit",
                    DurableGraphNodeKind::Terminate {
                        outcome: graph::GraphTermination::Success,
                    },
                ),
            ],
            vec![
                graph_edge(
                    "e00-body",
                    "n00-loop",
                    "n10-task",
                    graph::DurableGraphEdgeKind::LoopBody {
                        loop_node_id: loop_node.clone(),
                    },
                    graph::DurableEdgeCondition::LoopDecision {
                        loop_node_id: loop_node.clone(),
                        decision: graph::LoopDecision::Continue,
                    },
                ),
                graph_edge(
                    "e10-back",
                    "n10-task",
                    "n00-loop",
                    graph::DurableGraphEdgeKind::LoopBack {
                        loop_node_id: loop_node.clone(),
                    },
                    graph::DurableEdgeCondition::Always,
                ),
                graph_edge(
                    "e20-exit",
                    "n00-loop",
                    "n20-exit",
                    graph::DurableGraphEdgeKind::Forward,
                    graph::DurableEdgeCondition::LoopDecision {
                        loop_node_id: loop_node,
                        decision: graph::LoopDecision::Exit,
                    },
                ),
            ],
        )
        .expect("loop graph")
    }

    fn reopen_typed_queue(
        repo: &Path,
        source: &GeneratedFollowUpQueueSource,
        queue: GeneratedFollowUpQueue,
    ) -> GeneratedFollowUpQueue {
        drop(queue);
        GeneratedFollowUpQueue::open(authenticator(repo), source).expect("reopen typed queue")
    }

    fn worker(value: &str) -> WorkerIdentity {
        WorkerIdentity::new(value).expect("worker identity")
    }

    fn lease_id(value: &str) -> LeaseIdentity {
        LeaseIdentity::new(value).expect("lease identity")
    }

    #[test]
    fn leased_graph_lifecycle_replays_reclaim_lineage_and_effect_fence() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-lifecycle");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[task])
            .expect("enqueue task");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define and bind graph");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(queue.snapshot().graph_event_count(), 1);
        assert_eq!(
            queue.snapshot().branch_item_id(&branch_id("branch-main")),
            Some(item_id.as_str())
        );
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Available)
        );

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.claim(&item_id).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let (_, predecessor) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-a"),
                lease_id("lease-a"),
                1,
                5,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim lease and start attempt");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Active)
        );
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::Claimed
        );

        queue
            .heartbeat_lease(&item_id, predecessor.clone(), 2, 6)
            .expect("heartbeat");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue
                .snapshot()
                .lease(&item_id)
                .and_then(LeaseState::expires_at),
            Some(6)
        );

        let (_, successor) = queue
            .reclaim_expired_lease(&item_id, 6, worker("worker-b"), lease_id("lease-b"), 12)
            .expect("reclaim expired predecessor");
        queue = reopen_typed_queue(&repo, &source, queue);
        let lineage = queue
            .snapshot()
            .lease(&item_id)
            .and_then(LeaseState::last_reclaim)
            .expect("reclaim lineage");
        assert_eq!(lineage.predecessor(), &predecessor);
        assert_eq!(lineage.successor(), &successor);
        assert_eq!(lineage.predecessor_expires_at(), 6);
        assert_eq!(lineage.reclaimed_at(), 6);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .heartbeat_lease(&item_id, predecessor.clone(), 7, 12)
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .mark_leased_effect_started(&item_id, successor.clone(), 7)
            .expect("durable effect fence");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::EffectFenced)
        );
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::DispatchStarted
        );

        queue
            .heartbeat_lease(&item_id, successor.clone(), 8, 20)
            .expect("post-effect heartbeat");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue
                .snapshot()
                .lease(&item_id)
                .and_then(LeaseState::expires_at),
            Some(20)
        );
        let LeaseState::EffectFenced(fenced) = queue.snapshot().lease(&item_id).expect("lease")
        else {
            panic!("expected effect-fenced lease");
        };
        let encoded_fence = serde_json::to_value(fenced).expect("serialize fenced lease");
        assert_eq!(encoded_fence["active"]["expires_at"], serde_json::json!(12));

        for rejected in ["release", "reclaim", "second-effect"] {
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            let result = match rejected {
                "release" => queue
                    .release_lease_before_dispatch(
                        &item_id,
                        successor.clone(),
                        8,
                        DurableGraphEvent::BranchAttemptCompleted {
                            branch_id: branch_id("branch-main"),
                            visit: 1,
                            attempt: 1,
                            outcome: graph_failure("must-not-release"),
                        },
                        None,
                        Vec::new(),
                    )
                    .map(|_| ()),
                "reclaim" => queue
                    .reclaim_expired_lease(
                        &item_id,
                        12,
                        worker("worker-c"),
                        lease_id("lease-c"),
                        20,
                    )
                    .map(|_| ()),
                "second-effect" => queue
                    .mark_leased_effect_started(&item_id, successor.clone(), 8)
                    .map(|_| ()),
                _ => unreachable!(),
            };
            assert!(result.is_err(), "{rejected} crossed the effect fence");
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }

        let run_id = queue
            .snapshot()
            .item(&item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("subordinate run")
            .to_string();
        queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_id,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation"),
                successor.clone(),
                8,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("result-main", &["write-main"]),
                },
            )
            .expect("atomic terminal acknowledgement");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Acknowledged)
        );
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .mark_leased_effect_started(&item_id, successor, 9)
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-task"),
                visit: 1,
                edge_ids: vec![edge_id("e00-success")],
            })
            .expect("conditional success route");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert!(queue
            .snapshot()
            .graph()
            .expect("graph")
            .reached(&node_id("n10-success")));
        queue
            .apply_graph_transition(DurableGraphEvent::Terminated {
                node_id: node_id("n10-success"),
                outcome: graph::GraphTermination::Success,
            })
            .expect("explicit termination");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(|graph| graph.termination()),
            Some(graph::GraphTermination::Success)
        );
    }

    #[test]
    fn effect_fenced_terminal_retry_is_rejected_without_consuming_the_attempt() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-terminal-retry-fence");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-terminal"),
                lease_id("lease-terminal"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim attempt");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 2)
            .expect("effect fence");
        let run_id = queue
            .snapshot()
            .item(&item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("subordinate run")
            .to_string();

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_id.clone(),
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("retryable observation"),
                proof.clone(),
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_retryable("cannot retry after the effect fence"),
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(queue.journal.records().len(), records);
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::DispatchStarted
        );
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::EffectFenced)
        );
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(|state| state.branch(&branch_id("branch-main")))
                .and_then(graph::BranchRuntimeState::attempt_in_progress),
            Some(1)
        );

        queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_id,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("terminal failure observation"),
                proof,
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_failure("terminal failure after effect"),
                },
            )
            .expect("terminal failure acknowledgement");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Acknowledged)
        );
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(|state| state.branch(&branch_id("branch-main")))
                .and_then(|branch| branch.attempts().last())
                .map(|attempt| attempt.outcome().class()),
            Some(graph::BranchOutcomeClass::Failure)
        );
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-failure")],
            })
            .expect("route terminal failure");
        queue
            .apply_graph_transition(DurableGraphEvent::Terminated {
                node_id: node_id("n20-failure"),
                outcome: graph::GraphTermination::Failure,
            })
            .expect("terminate failed graph");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(DurableGraphRuntimeState::termination),
            Some(graph::GraphTermination::Failure)
        );
        assert!(queue.snapshot().pending_item_ids().is_empty());
    }

    #[test]
    fn composite_rejections_leave_snapshot_and_journal_unchanged() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-composite-atomic");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .claim_with_lease(
                &item_id,
                worker("worker-a"),
                lease_id("lease-a"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("wrong-branch"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-a"),
                lease_id("lease-a"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("valid claim");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        let wrong_proof =
            LeaseProof::new(worker("worker-x"), lease_id("lease-x"), 1).expect("wrong proof");
        assert!(queue.heartbeat_lease(&item_id, wrong_proof, 2, 10).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 2)
            .expect("effect fence");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    "wrong-subordinate-run",
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("well-formed wrong observation"),
                proof,
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("would-be-result", &[]),
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-task"),
                visit: 1,
                edge_ids: vec![edge_id("e00-success")],
            })
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn authenticated_fan_in_covers_all_outcomes_and_reuses_successful_sibling() {
        let cases = [
            (
                "all",
                graph_success("result-a", &["write-a"]),
                graph_success("result-b", &["write-b"]),
                graph::FanInResult::AllSuccess,
                "e30-all",
                "n40-all",
                graph::GraphTermination::Success,
            ),
            (
                "partial",
                graph_success("result-a", &["write-a-1", "write-a-2"]),
                graph_failure("terminal-b"),
                graph::FanInResult::PartialSuccess,
                "e31-partial",
                "n50-partial",
                graph::GraphTermination::PartialSuccess,
            ),
            (
                "failure",
                graph_failure("terminal-a"),
                graph_failure("terminal-b"),
                graph::FanInResult::Failure,
                "e32-failure",
                "n60-failure",
                graph::GraphTermination::Failure,
            ),
        ];

        for (suffix, outcome_a, outcome_b, fan_in, join_edge, terminal_node, termination) in cases {
            let (_temp, repo) = repository();
            let source = source(&repo, &format!("source-fan-{suffix}"));
            let task_a = generated_task("01");
            let task_b = generated_task("02");
            let item_a = generated_follow_up_item_id(&source, &task_a).expect("item a");
            let item_b = generated_follow_up_item_id(&source, &task_b).expect("item b");
            let mut queue =
                GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(2))
                    .expect("create fan queue");
            queue
                .enqueue_all_before_dispatch(&[task_a, task_b])
                .expect("enqueue fan tasks");
            queue
                .define_graph(
                    fan_in_graph_definition(&format!("queue-fan-{suffix}")),
                    vec![
                        DurableGraphQueueItemBinding::new(branch_id("branch-a"), item_a.clone())
                            .expect("bind a"),
                        DurableGraphQueueItemBinding::new(branch_id("branch-b"), item_b.clone())
                            .expect("bind b"),
                    ],
                )
                .expect("define fan graph");
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n00-fork"),
                    visit: 1,
                    edge_ids: vec![edge_id("e00-a"), edge_id("e01-b")],
                })
                .expect("fork");
            queue = reopen_typed_queue(&repo, &source, queue);

            let (_, proof_a) = queue
                .claim_with_lease(
                    &item_a,
                    worker("worker-a"),
                    lease_id("lease-a1"),
                    1,
                    10,
                    DurableGraphEvent::BranchAttemptStarted {
                        branch_id: branch_id("branch-a"),
                        visit: 1,
                        attempt: 1,
                    },
                )
                .expect("claim a");
            queue
                .release_lease_before_dispatch(
                    &item_a,
                    proof_a,
                    2,
                    DurableGraphEvent::BranchAttemptCompleted {
                        branch_id: branch_id("branch-a"),
                        visit: 1,
                        attempt: 1,
                        outcome: outcome_a,
                    },
                    None,
                    Vec::new(),
                )
                .expect("complete a without effect");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert_eq!(
                queue.snapshot().lease_phase(&item_a),
                Some(LeasePhase::Available)
            );
            assert!(!queue
                .snapshot()
                .pending_item_ids()
                .contains(&item_a.as_str()));
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n10-a"),
                    visit: 1,
                    edge_ids: vec![edge_id("e10-join")],
                })
                .expect("route a to join");
            queue = reopen_typed_queue(&repo, &source, queue);

            if suffix == "partial" {
                let preserved = queue
                    .snapshot()
                    .graph()
                    .and_then(|state| state.branch(&branch_id("branch-a")))
                    .and_then(graph::BranchRuntimeState::successful_outcome)
                    .cloned()
                    .expect("preserved a success");
                let (_, first_b) = queue
                    .claim_with_lease(
                        &item_b,
                        worker("worker-b1"),
                        lease_id("lease-b1"),
                        1,
                        10,
                        DurableGraphEvent::BranchAttemptStarted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 1,
                        },
                    )
                    .expect("claim first b attempt");
                queue
                    .release_lease_before_dispatch(
                        &item_b,
                        first_b,
                        2,
                        DurableGraphEvent::BranchAttemptCompleted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 1,
                            outcome: graph_retryable("transient-b"),
                        },
                        None,
                        Vec::new(),
                    )
                    .expect("release retryable b");
                queue = reopen_typed_queue(&repo, &source, queue);
                assert!(!queue
                    .snapshot()
                    .pending_item_ids()
                    .contains(&item_b.as_str()));
                queue
                    .apply_graph_transition(DurableGraphEvent::BranchRetryScheduled {
                        branch_id: branch_id("branch-b"),
                        visit: 1,
                        next_attempt: 2,
                    })
                    .expect("schedule b retry");
                queue = reopen_typed_queue(&repo, &source, queue);
                assert_eq!(queue.snapshot().pending_item_ids(), vec![item_b.as_str()]);
                assert_eq!(
                    queue
                        .snapshot()
                        .graph()
                        .and_then(|state| state.branch(&branch_id("branch-a")))
                        .and_then(graph::BranchRuntimeState::successful_outcome),
                    Some(&preserved)
                );
                assert_eq!(preserved.result_ref().as_str(), "result-a");
                assert_eq!(
                    preserved
                        .write_refs()
                        .iter()
                        .map(graph::DurableText::as_str)
                        .collect::<Vec<_>>(),
                    vec!["write-a-1", "write-a-2"]
                );
                let (_, second_b) = queue
                    .claim_with_lease(
                        &item_b,
                        worker("worker-b2"),
                        lease_id("lease-b2"),
                        3,
                        10,
                        DurableGraphEvent::BranchAttemptStarted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 2,
                        },
                    )
                    .expect("claim second b attempt");
                assert!(queue.snapshot().pending_item_ids().is_empty());
                queue
                    .release_lease_before_dispatch(
                        &item_b,
                        second_b,
                        4,
                        DurableGraphEvent::BranchAttemptCompleted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 2,
                            outcome: outcome_b,
                        },
                        None,
                        Vec::new(),
                    )
                    .expect("complete second b attempt");
                queue = reopen_typed_queue(&repo, &source, queue);
                assert!(queue.snapshot().pending_item_ids().is_empty());
            } else {
                let (_, proof_b) = queue
                    .claim_with_lease(
                        &item_b,
                        worker("worker-b"),
                        lease_id("lease-b1"),
                        1,
                        10,
                        DurableGraphEvent::BranchAttemptStarted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 1,
                        },
                    )
                    .expect("claim b");
                queue
                    .release_lease_before_dispatch(
                        &item_b,
                        proof_b,
                        2,
                        DurableGraphEvent::BranchAttemptCompleted {
                            branch_id: branch_id("branch-b"),
                            visit: 1,
                            attempt: 1,
                            outcome: outcome_b,
                        },
                        None,
                        Vec::new(),
                    )
                    .expect("complete b without effect");
                queue = reopen_typed_queue(&repo, &source, queue);
                assert!(queue.snapshot().pending_item_ids().is_empty());
            }
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n20-b"),
                    visit: 1,
                    edge_ids: vec![edge_id("e20-join")],
                })
                .expect("route b to join");
            queue
                .apply_graph_transition(DurableGraphEvent::JoinResolved {
                    join_node_id: node_id("n30-join"),
                    result: fan_in,
                })
                .expect("resolve fan-in");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert_eq!(
                queue
                    .snapshot()
                    .graph()
                    .and_then(|state| state.join_result(&node_id("n30-join"))),
                Some(fan_in)
            );
            let graph = queue.snapshot().graph().expect("graph");
            assert_eq!(
                graph
                    .branch(&branch_id("branch-a"))
                    .and_then(|branch| branch.attempts().last())
                    .map(|attempt| attempt.outcome().class()),
                Some(match fan_in {
                    graph::FanInResult::AllSuccess | graph::FanInResult::PartialSuccess => {
                        graph::BranchOutcomeClass::Success
                    }
                    graph::FanInResult::Failure => graph::BranchOutcomeClass::Failure,
                })
            );
            assert_eq!(
                graph
                    .branch(&branch_id("branch-b"))
                    .and_then(|branch| branch.attempts().last())
                    .map(|attempt| attempt.outcome().class()),
                Some(match fan_in {
                    graph::FanInResult::AllSuccess => graph::BranchOutcomeClass::Success,
                    graph::FanInResult::PartialSuccess | graph::FanInResult::Failure => {
                        graph::BranchOutcomeClass::Failure
                    }
                })
            );
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n30-join"),
                    visit: 1,
                    edge_ids: vec![edge_id(join_edge)],
                })
                .expect("route fan-in result");
            queue
                .apply_graph_transition(DurableGraphEvent::Terminated {
                    node_id: node_id(terminal_node),
                    outcome: termination,
                })
                .expect("terminate fan graph");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert_eq!(
                queue
                    .snapshot()
                    .graph()
                    .and_then(|state| state.termination()),
                Some(termination)
            );
            assert!(queue.snapshot().pending_item_ids().is_empty());
        }
    }

    #[test]
    fn bounded_loop_transitions_and_attempt_leases_survive_each_reopen() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-loop-replay");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create loop queue");
        queue
            .enqueue_all_before_dispatch(&[task])
            .expect("enqueue loop task");
        queue
            .define_graph(
                loop_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("loop binding"),
                ],
            )
            .expect("define loop graph");

        for iteration in [1_u16, 2] {
            queue
                .apply_graph_transition(DurableGraphEvent::LoopIterationCompleted {
                    loop_node_id: node_id("n00-loop"),
                    iteration,
                    decision: graph::LoopDecision::Continue,
                })
                .expect("continue loop");
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n00-loop"),
                    visit: iteration,
                    edge_ids: vec![edge_id("e00-body")],
                })
                .expect("enter loop body");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert_eq!(queue.snapshot().pending_item_ids(), vec![item_id.as_str()]);
            let (_, proof) = queue
                .claim_with_lease(
                    &item_id,
                    worker(&format!("worker-loop-{iteration}")),
                    lease_id(&format!("lease-loop-{iteration}")),
                    u64::from(iteration) * 10,
                    u64::from(iteration) * 10 + 8,
                    DurableGraphEvent::BranchAttemptStarted {
                        branch_id: branch_id("branch-loop"),
                        visit: iteration,
                        attempt: 1,
                    },
                )
                .expect("claim loop attempt");
            assert!(queue.snapshot().pending_item_ids().is_empty());
            queue
                .release_lease_before_dispatch(
                    &item_id,
                    proof,
                    u64::from(iteration) * 10 + 1,
                    DurableGraphEvent::BranchAttemptCompleted {
                        branch_id: branch_id("branch-loop"),
                        visit: iteration,
                        attempt: 1,
                        outcome: graph_success(&format!("loop-result-{iteration}"), &[]),
                    },
                    None,
                    Vec::new(),
                )
                .expect("complete loop attempt");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert!(queue.snapshot().pending_item_ids().is_empty());
            queue
                .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                    source_node_id: node_id("n10-task"),
                    visit: iteration,
                    edge_ids: vec![edge_id("e10-back")],
                })
                .expect("loop back");
            queue = reopen_typed_queue(&repo, &source, queue);
            assert!(queue.snapshot().pending_item_ids().is_empty());
        }

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .apply_graph_transition(DurableGraphEvent::LoopIterationCompleted {
                loop_node_id: node_id("n00-loop"),
                iteration: 3,
                decision: graph::LoopDecision::Continue,
            })
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .apply_graph_transition(DurableGraphEvent::LoopIterationCompleted {
                loop_node_id: node_id("n00-loop"),
                iteration: 3,
                decision: graph::LoopDecision::Exit,
            })
            .expect("exit loop");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-loop"),
                visit: 3,
                edge_ids: vec![edge_id("e20-exit")],
            })
            .expect("route loop exit");
        queue
            .apply_graph_transition(DurableGraphEvent::Terminated {
                node_id: node_id("n20-exit"),
                outcome: graph::GraphTermination::Success,
            })
            .expect("terminate loop graph");
        queue = reopen_typed_queue(&repo, &source, queue);
        let graph = queue.snapshot().graph().expect("loop graph");
        assert_eq!(graph.loop_iterations(&node_id("n00-loop")), Some(3));
        assert_eq!(graph.termination(), Some(graph::GraphTermination::Success));
        assert!(queue.snapshot().pending_item_ids().is_empty());
        assert_eq!(
            graph
                .branch(&branch_id("branch-loop"))
                .expect("loop branch")
                .attempts()
                .iter()
                .map(|attempt| (attempt.visit(), attempt.attempt()))
                .collect::<Vec<_>>(),
            vec![(1, 1), (2, 1)]
        );
    }

    #[test]
    fn graph_migration_rejects_legacy_progress_and_accepts_clean_release() {
        for legacy_state in [
            "claimed",
            "dispatch_started",
            "dispatch_observed",
            "acknowledged_terminal",
            "held_ambiguous",
        ] {
            let (_temp, repo) = repository();
            let source = source(&repo, &format!("source-migration-{legacy_state}"));
            let task = generated_task("01");
            let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
            let mut queue =
                GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                    .expect("create migration queue");
            queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
            queue.claim(&item_id).expect("legacy claim");
            if legacy_state != "claimed" {
                let started = queue
                    .mark_dispatch_started(&item_id)
                    .expect("legacy dispatch start");
                if legacy_state == "held_ambiguous" {
                    queue
                        .mark_held_ambiguous(&item_id, None, Vec::new())
                        .expect("legacy ambiguous hold");
                } else if matches!(legacy_state, "dispatch_observed" | "acknowledged_terminal") {
                    queue
                        .mark_dispatch_observed(
                            &item_id,
                            GeneratedFollowUpDispatchObservation::new(
                                started
                                    .subordinate_run_id
                                    .expect("legacy subordinate run id"),
                                None,
                                Vec::new(),
                                Some(ExternalSideEffectState::Completed),
                            )
                            .expect("legacy observation"),
                        )
                        .expect("legacy dispatch observation");
                    if legacy_state == "acknowledged_terminal" {
                        queue
                            .acknowledge_terminal(&item_id)
                            .expect("legacy terminal acknowledgement");
                    }
                }
            }

            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            assert!(queue
                .define_graph(
                    conditional_graph_definition(),
                    vec![DurableGraphQueueItemBinding::new(
                        branch_id("branch-main"),
                        item_id.clone(),
                    )
                    .expect("migration binding")],
                )
                .is_err());
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);

            queue = reopen_typed_queue(&repo, &source, queue);
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            assert!(queue
                .define_graph(
                    conditional_graph_definition(),
                    vec![
                        DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id,)
                            .expect("reopened migration binding")
                    ],
                )
                .is_err());
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }

        let (_temp, repo) = repository();
        let source = source(&repo, "source-migration-clean-release");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create clean migration queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue.claim(&item_id).expect("legacy claim");
        queue
            .release_before_dispatch(&item_id, None, Vec::new())
            .expect("clean legacy release");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id)
                        .expect("clean migration binding"),
                ],
            )
            .expect("clean release migrates");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert!(queue.snapshot().graph().is_some());
    }

    #[test]
    fn lease_identity_capabilities_are_item_bound_across_reopen() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-cross-item-lease");
        let task_a = generated_task("01");
        let task_b = generated_task("02");
        let item_a = generated_follow_up_item_id(&source, &task_a).expect("item a");
        let item_b = generated_follow_up_item_id(&source, &task_b).expect("item b");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(2))
                .expect("create cross-item queue");
        queue
            .enqueue_all_before_dispatch(&[task_a, task_b])
            .expect("enqueue cross-item tasks");
        queue
            .define_graph(
                fan_in_graph_definition("queue-cross-item"),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-a"), item_a.clone())
                        .expect("bind a"),
                    DurableGraphQueueItemBinding::new(branch_id("branch-b"), item_b.clone())
                        .expect("bind b"),
                ],
            )
            .expect("define cross-item graph");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-fork"),
                visit: 1,
                edge_ids: vec![edge_id("e00-a"), edge_id("e01-b")],
            })
            .expect("activate both tasks");

        let shared_worker = worker("worker-shared");
        let shared_lease = lease_id("lease-shared");
        let (_, proof_a) = queue
            .claim_with_lease(
                &item_a,
                shared_worker.clone(),
                shared_lease.clone(),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-a"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim a with shared capability");

        for reopened in [false, true] {
            if reopened {
                queue = reopen_typed_queue(&repo, &source, queue);
            }
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            assert!(queue
                .claim_with_lease(
                    &item_b,
                    shared_worker.clone(),
                    shared_lease.clone(),
                    1,
                    10,
                    DurableGraphEvent::BranchAttemptStarted {
                        branch_id: branch_id("branch-b"),
                        visit: 1,
                        attempt: 1,
                    },
                )
                .is_err());
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }

        let (_, successor_a) = queue
            .reclaim_expired_lease(
                &item_a,
                10,
                worker("worker-a-successor"),
                lease_id("lease-a-successor"),
                20,
            )
            .expect("reclaim a capability");
        queue
            .release_lease_before_dispatch(
                &item_a,
                successor_a,
                11,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-a"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_retryable("a awaits an explicit retry schedule"),
                },
                None,
                Vec::new(),
            )
            .expect("release reclaimed a capability");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert!(!queue
            .snapshot()
            .pending_item_ids()
            .contains(&item_a.as_str()));
        for (cross_worker, cross_lease) in [
            (shared_worker.clone(), shared_lease.clone()),
            (worker("worker-a-successor"), lease_id("lease-a-successor")),
        ] {
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            assert!(queue
                .claim_with_lease(
                    &item_b,
                    cross_worker,
                    cross_lease,
                    1,
                    10,
                    DurableGraphEvent::BranchAttemptStarted {
                        branch_id: branch_id("branch-b"),
                        visit: 1,
                        attempt: 1,
                    },
                )
                .is_err());
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }

        let (_, proof_b) = queue
            .claim_with_lease(
                &item_b,
                worker("worker-b"),
                lease_id("lease-b-distinct"),
                2,
                12,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-b"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim b with distinct capability");
        queue = reopen_typed_queue(&repo, &source, queue);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .heartbeat_lease(&item_b, proof_a.clone(), 3, 11)
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .release_lease_before_dispatch(
                &item_b,
                proof_a.clone(),
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-b"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_failure("wrong item release"),
                },
                None,
                Vec::new(),
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .mark_leased_effect_started(&item_b, proof_a.clone(), 3)
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .mark_leased_effect_started(&item_b, proof_b.clone(), 3)
            .expect("valid b effect fence");
        queue = reopen_typed_queue(&repo, &source, queue);
        let run_id = queue
            .snapshot()
            .item(&item_b)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("b subordinate run")
            .to_string();
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .append_leased_terminal_observation(
                &item_b,
                GeneratedFollowUpDispatchObservation::new(
                    run_id,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("b observation"),
                proof_a,
                4,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-b"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("must-not-ack", &[]),
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn semantically_invalid_authenticated_events_refuse_reopen_without_live_mutation() {
        let (_temp, repo) = repository();
        let heartbeat_source = source(&repo, "source-raw-heartbeat-before-claim");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&heartbeat_source, &task).expect("item id");
        let mut queue = GeneratedFollowUpQueue::create(
            authenticator(&repo),
            heartbeat_source.clone(),
            bounds(1),
        )
        .expect("create heartbeat queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("heartbeat binding"),
                ],
            )
            .expect("define heartbeat graph");
        let heartbeat = QueueJournalEvent::LeaseHeartbeat {
            item_id: item_id.clone(),
            lease_event: LeaseEvent::heartbeat(
                LeaseProof::new(worker("worker-raw"), lease_id("lease-raw"), 1).expect("raw proof"),
                1,
                10,
            )
            .expect("raw heartbeat"),
        };
        let accepted = queue.snapshot().clone();
        queue
            .journal
            .append(heartbeat.phase(), heartbeat.subject(), &heartbeat)
            .expect("append correctly described invalid heartbeat");
        assert_eq!(queue.snapshot(), &accepted);
        drop(queue);
        assert!(GeneratedFollowUpQueue::open(authenticator(&repo), &heartbeat_source).is_err());

        let (_temp, repo) = repository();
        let retry_source = source(&repo, "source-raw-retry-before-attempt");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&retry_source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), retry_source.clone(), bounds(1))
                .expect("create retry queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id)
                        .expect("retry binding"),
                ],
            )
            .expect("define retry graph");
        let retry = QueueJournalEvent::GraphTransition {
            graph_event: DurableGraphEvent::BranchRetryScheduled {
                branch_id: branch_id("branch-main"),
                visit: 1,
                next_attempt: 2,
            },
        };
        let accepted = queue.snapshot().clone();
        queue
            .journal
            .append(retry.phase(), retry.subject(), &retry)
            .expect("append correctly described invalid retry");
        assert_eq!(queue.snapshot(), &accepted);
        drop(queue);
        assert!(GeneratedFollowUpQueue::open(authenticator(&repo), &retry_source).is_err());
    }

    #[test]
    fn graph_binding_and_event_order_fail_closed_before_append() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-binding-order");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue = GeneratedFollowUpQueue::create(authenticator(&repo), source, bounds(1))
            .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[task])
            .expect("enqueue task");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .define_graph(
                conditional_graph_definition(),
                vec![DurableGraphQueueItemBinding::new(
                    branch_id("unrelated-branch"),
                    item_id.clone(),
                )
                .expect("well-formed wrong binding")],
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");

        let invalid_events = [
            DurableGraphEvent::Defined {
                definition: conditional_graph_definition(),
            },
            DurableGraphEvent::BranchAttemptCompleted {
                branch_id: branch_id("branch-main"),
                visit: 1,
                attempt: 1,
                outcome: graph_failure("completion-before-start"),
            },
            DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-failure")],
            },
        ];
        for invalid in invalid_events {
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            assert!(queue.apply_graph_transition(invalid).is_err());
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }

        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-order"),
                lease_id("lease-order"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("valid claim");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .claim_with_lease(
                &item_id,
                worker("worker-duplicate"),
                lease_id("lease-duplicate"),
                2,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .release_lease_before_dispatch(
                &item_id,
                proof,
                2,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 2,
                    outcome: graph_failure("skipped-attempt"),
                },
                None,
                Vec::new(),
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn authenticated_outer_metadata_and_nested_graph_or_lease_tampering_refuses_reopen() {
        for (run_suffix, wrong_phase, wrong_subject) in
            [("phase", true, false), ("subject", false, true)]
        {
            let (_temp, repo) = repository();
            let source = source(&repo, &format!("source-outer-{run_suffix}"));
            let task = generated_task("01");
            let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
            let mut queue =
                GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                    .expect("create queue");
            queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
            queue
                .define_graph(
                    conditional_graph_definition(),
                    vec![DurableGraphQueueItemBinding::new(
                        branch_id("branch-main"),
                        item_id.clone(),
                    )
                    .expect("binding")],
                )
                .expect("define graph");
            let event = QueueJournalEvent::LeaseClaimed {
                item_id: item_id.clone(),
                lease_event: LeaseEvent::claimed(
                    LeaseProof::new(worker("worker-meta"), lease_id("lease-meta"), 1)
                        .expect("proof"),
                    1,
                    10,
                )
                .expect("lease event"),
                graph_event: DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            };
            let phase = if wrong_phase {
                "wrong_phase"
            } else {
                event.phase()
            };
            let subject = if wrong_subject {
                Some("f".repeat(64))
            } else {
                event.subject().map(str::to_string)
            };
            queue
                .journal
                .append(phase, subject.as_deref(), &event)
                .expect("append authenticated inconsistent metadata");
            let accepted = queue.snapshot().clone();
            assert!(queue.replay_snapshot().is_err());
            assert_eq!(queue.snapshot(), &accepted);
        }

        let (_temp, repo) = repository();
        let graph_source = source(&repo, "source-nested-tamper");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&graph_source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), graph_source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id)
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let record_ordinal = queue.journal.records().len();
        let record = queue
            .journal
            .root()
            .path()
            .join(queue.journal.instance_id())
            .join(format!("{record_ordinal:020}.json"));
        drop(queue);
        let mut bytes = fs::read(&record).expect("read graph record");
        let needle = b"queue-conditional";
        let position = bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("nested graph id in record");
        bytes[position] = b'Q';
        fs::write(&record, bytes).expect("tamper nested graph payload");
        assert!(GeneratedFollowUpQueue::open(authenticator(&repo), &graph_source).is_err());

        let (_temp, repo) = repository();
        let lease_source = source(&repo, "source-nested-lease-tamper");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&lease_source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), lease_source.clone(), bounds(1))
                .expect("create lease tamper queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("lease tamper binding"),
                ],
            )
            .expect("define lease tamper graph");
        queue
            .claim_with_lease(
                &item_id,
                worker("worker-nested"),
                lease_id("lease-nested"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim nested lease");
        let record_ordinal = queue.journal.records().len();
        let record = queue
            .journal
            .root()
            .path()
            .join(queue.journal.instance_id())
            .join(format!("{record_ordinal:020}.json"));
        drop(queue);
        let mut bytes = fs::read(&record).expect("read lease record");
        let needle = b"lease-nested";
        let position = bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("nested lease id in record");
        bytes[position] = b'L';
        fs::write(&record, bytes).expect("tamper nested lease payload");
        assert!(GeneratedFollowUpQueue::open(authenticator(&repo), &lease_source).is_err());
    }

    #[test]
    fn leased_ambiguous_hold_survives_reopen_with_unchanged_fence_and_attempt() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-hold-replay");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-hold"),
                lease_id("lease-hold"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 2)
            .expect("effect fence");
        let run_id = queue
            .snapshot()
            .item(&item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("run id")
            .to_string();
        queue
            .mark_leased_held_ambiguous(&item_id, proof.clone(), None, Vec::new())
            .expect("leased hold");
        queue = reopen_typed_queue(&repo, &source, queue);
        let item = queue.snapshot().item(&item_id).expect("item");
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::HeldAmbiguous);
        assert_eq!(item.subordinate_run_id(), Some(run_id.as_str()));
        assert_eq!(
            item.external_side_effect_state(),
            Some(ExternalSideEffectState::Ambiguous)
        );
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::EffectFenced)
        );
        assert_eq!(
            queue
                .snapshot()
                .graph()
                .and_then(|state| state.branch(&branch_id("branch-main")))
                .and_then(graph::BranchRuntimeState::attempt_in_progress),
            Some(1)
        );
    }

    #[test]
    fn leased_ambiguous_hold_rejects_wrong_or_pre_effect_proof_without_journal_mutation() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-hold-reject");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-hold"),
                lease_id("lease-hold"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .mark_leased_held_ambiguous(&item_id, proof.clone(), None, Vec::new())
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 2)
            .expect("effect fence");
        assert!(queue
            .mark_held_ambiguous(&item_id, None, Vec::new())
            .is_err());

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        let wrong_proof =
            LeaseProof::new(worker("worker-y"), lease_id("lease-y"), 2).expect("stale proof");
        assert!(queue
            .mark_leased_held_ambiguous(&item_id, wrong_proof, None, Vec::new())
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .mark_leased_held_ambiguous(&item_id, proof, None, Vec::new())
            .expect("valid hold");
    }

    #[test]
    fn leased_held_ambiguous_items_stay_fenced_against_release_reclaim_and_redispatch() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-hold-fence");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                conditional_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-main"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-hold"),
                lease_id("lease-hold"),
                1,
                5,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-main"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 2)
            .expect("effect fence");
        queue
            .mark_leased_held_ambiguous(&item_id, proof.clone(), None, Vec::new())
            .expect("hold");
        queue = reopen_typed_queue(&repo, &source, queue);

        for rejected in [
            "heartbeat",
            "release",
            "reclaim",
            "second-effect",
            "second-hold",
        ] {
            let before = queue.snapshot().clone();
            let records = queue.journal.records().len();
            let result = match rejected {
                "heartbeat" => queue
                    .heartbeat_lease(&item_id, proof.clone(), 20, 25)
                    .map(|_| ()),
                "release" => queue
                    .release_lease_before_dispatch(
                        &item_id,
                        proof.clone(),
                        20,
                        DurableGraphEvent::BranchAttemptCompleted {
                            branch_id: branch_id("branch-main"),
                            visit: 1,
                            attempt: 1,
                            outcome: graph_failure("must-not-release-held"),
                        },
                        None,
                        Vec::new(),
                    )
                    .map(|_| ()),
                "reclaim" => queue
                    .reclaim_expired_lease(
                        &item_id,
                        20,
                        worker("worker-successor"),
                        lease_id("lease-successor"),
                        30,
                    )
                    .map(|_| ()),
                "second-effect" => queue
                    .mark_leased_effect_started(&item_id, proof.clone(), 20)
                    .map(|_| ()),
                "second-hold" => queue
                    .mark_leased_held_ambiguous(&item_id, proof.clone(), None, Vec::new())
                    .map(|_| ()),
                _ => unreachable!(),
            };
            assert!(result.is_err(), "{rejected} crossed the held effect fence");
            assert_eq!(queue.snapshot(), &before);
            assert_eq!(queue.journal.records().len(), records);
        }
    }

    #[test]
    fn leased_authenticated_terminal_finalizes_held_ambiguous_and_rejects_wrong_sibling() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-leased-hold-terminal");
        let task_a = generated_task("01");
        let task_b = generated_task("02");
        let item_a = generated_follow_up_item_id(&source, &task_a).expect("item a");
        let item_b = generated_follow_up_item_id(&source, &task_b).expect("item b");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(2))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[task_a, task_b])
            .expect("enqueue");
        queue
            .define_graph(
                fan_in_graph_definition("queue-held-terminal"),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-a"), item_a.clone())
                        .expect("bind a"),
                    DurableGraphQueueItemBinding::new(branch_id("branch-b"), item_b.clone())
                        .expect("bind b"),
                ],
            )
            .expect("define graph");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-fork"),
                visit: 1,
                edge_ids: vec![edge_id("e00-a"), edge_id("e01-b")],
            })
            .expect("fork");

        let (_, proof_a) = queue
            .claim_with_lease(
                &item_a,
                worker("worker-a"),
                lease_id("lease-a"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-a"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim a");
        let (_, proof_b) = queue
            .claim_with_lease(
                &item_b,
                worker("worker-b"),
                lease_id("lease-b"),
                1,
                10,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-b"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim b");
        queue
            .mark_leased_effect_started(&item_a, proof_a.clone(), 2)
            .expect("effect a");
        queue
            .mark_leased_effect_started(&item_b, proof_b.clone(), 2)
            .expect("effect b");
        let run_a = queue
            .snapshot()
            .item(&item_a)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("run a")
            .to_string();
        let run_b = queue
            .snapshot()
            .item(&item_b)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("run b")
            .to_string();
        queue
            .mark_leased_held_ambiguous(&item_a, proof_a.clone(), None, Vec::new())
            .expect("hold a");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .append_leased_terminal_observation(
                &item_b,
                GeneratedFollowUpDispatchObservation::new(
                    run_b.clone(),
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation b"),
                proof_a.clone(),
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-b"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("wrong-proof", &[]),
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        queue
            .append_leased_terminal_observation(
                &item_a,
                GeneratedFollowUpDispatchObservation::new(
                    run_a,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation a"),
                proof_a,
                3,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-a"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("held-terminal", &["write-held"]),
                },
            )
            .expect("terminal a");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().item(&item_a).expect("item a").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );
        assert_eq!(
            queue.snapshot().item(&item_b).expect("item b").phase(),
            GeneratedFollowUpQueuePhase::DispatchStarted
        );
    }

    fn schedule_loop_body_visit(queue: &mut GeneratedFollowUpQueue, iteration: u16) {
        queue
            .apply_graph_transition(DurableGraphEvent::LoopIterationCompleted {
                loop_node_id: node_id("n00-loop"),
                iteration,
                decision: graph::LoopDecision::Continue,
            })
            .expect("continue loop");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-loop"),
                visit: iteration,
                edge_ids: vec![edge_id("e00-body")],
            })
            .expect("enter loop body");
    }

    fn loop_back_from_task_visit(queue: &mut GeneratedFollowUpQueue, visit: u16) {
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back");
    }

    fn leased_effect_terminal_at_visit(
        queue: &mut GeneratedFollowUpQueue,
        item_id: &str,
        visit: u16,
        worker_name: &str,
        lease_name: &str,
        result_ref: &str,
    ) -> String {
        let (_, proof) = queue
            .claim_with_lease(
                item_id,
                worker(worker_name),
                lease_id(lease_name),
                u64::from(visit) * 10,
                u64::from(visit) * 10 + 8,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit,
                    attempt: 1,
                },
            )
            .expect("claim loop visit");
        queue
            .mark_leased_effect_started(item_id, proof.clone(), u64::from(visit) * 10 + 1)
            .expect("effect start");
        let run_id = queue
            .snapshot()
            .item(item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("subordinate run id")
            .to_string();
        queue
            .append_leased_terminal_observation(
                item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_id.clone(),
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("terminal observation"),
                proof,
                u64::from(visit) * 10 + 2,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit,
                    attempt: 1,
                    outcome: graph_success(result_ref, &["write-loop"]),
                },
            )
            .expect("leased terminal");
        run_id
    }

    /// Exercises the private queue reducer path because production terminal
    /// capability construction remains supervisor-authenticated.
    #[test]
    fn graph_loop_effect_terminal_reopens_with_distinct_run_ids_and_history() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-graph-loop-effect");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(&[task])
            .expect("enqueue loop task");
        queue
            .define_graph(
                loop_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("loop binding"),
                ],
            )
            .expect("define loop graph");

        schedule_loop_body_visit(&mut queue, 1);
        let run_visit_1 =
            leased_effect_terminal_at_visit(&mut queue, &item_id, 1, "worker-v1", "lease-v1", "r1");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );
        assert!(queue.snapshot().pending_item_ids().is_empty());

        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back after visit 1");
        schedule_loop_body_visit(&mut queue, 2);
        queue = reopen_typed_queue(&repo, &source, queue);
        queue
            .open_next_graph_occurrence(&item_id)
            .expect("open visit 2");
        queue = reopen_typed_queue(&repo, &source, queue);
        let item = queue.snapshot().item(&item_id).expect("item");
        assert_eq!(item.phase(), GeneratedFollowUpQueuePhase::Enqueued);
        assert_eq!(item.completed_occurrences().len(), 1);
        assert_eq!(item.completed_occurrences()[0].graph_visit(), 1);
        assert_eq!(
            item.completed_occurrences()[0].subordinate_run_id(),
            run_visit_1.as_str()
        );
        assert_eq!(
            item.completed_occurrences()[0].lease().phase(),
            LeasePhase::Acknowledged
        );
        assert_eq!(
            queue.snapshot().lease_phase(&item_id),
            Some(LeasePhase::Available)
        );
        assert_eq!(queue.snapshot().pending_item_ids(), vec![item_id.as_str()]);

        let run_visit_2 =
            leased_effect_terminal_at_visit(&mut queue, &item_id, 2, "worker-v2", "lease-v2", "r2");
        assert_ne!(run_visit_1, run_visit_2);
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );
        assert_eq!(
            queue
                .snapshot()
                .item(&item_id)
                .expect("item")
                .current_occurrence_graph_visit(),
            2
        );
    }

    #[test]
    fn graph_occurrence_open_rejects_same_incomplete_ambiguous_and_unscheduled_without_mutation() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-graph-open-reject");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&item_id).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        schedule_loop_body_visit(&mut queue, 1);
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-pre"),
                lease_id("lease-pre"),
                10,
                18,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim");
        queue
            .release_lease_before_dispatch(
                &item_id,
                proof,
                11,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("pre-effect", &[]),
                },
                None,
                Vec::new(),
            )
            .expect("pre-effect release");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&item_id).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        loop_back_from_task_visit(&mut queue, 1);
        schedule_loop_body_visit(&mut queue, 2);
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-ambig"),
                lease_id("lease-ambig"),
                20,
                28,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                },
            )
            .expect("claim ambiguous");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 21)
            .expect("effect");
        queue
            .mark_leased_held_ambiguous(&item_id, proof, None, Vec::new())
            .expect("hold");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&item_id).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        let unscheduled_source = self::source(&repo, "source-graph-open-unscheduled");
        let unscheduled_task = generated_task("02");
        let unscheduled_item =
            generated_follow_up_item_id(&unscheduled_source, &unscheduled_task).expect("item id");
        let mut queue = GeneratedFollowUpQueue::create(
            authenticator(&repo),
            unscheduled_source.clone(),
            bounds(1),
        )
        .expect("create terminal queue");
        queue
            .enqueue_all_before_dispatch(&[unscheduled_task])
            .expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition(),
                vec![DurableGraphQueueItemBinding::new(
                    branch_id("branch-loop"),
                    unscheduled_item.clone(),
                )
                .expect("binding")],
            )
            .expect("define graph");
        schedule_loop_body_visit(&mut queue, 1);
        leased_effect_terminal_at_visit(
            &mut queue,
            &unscheduled_item,
            1,
            "worker-done",
            "lease-done",
            "done",
        );
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&unscheduled_item).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        loop_back_from_task_visit(&mut queue, 1);
        schedule_loop_body_visit(&mut queue, 2);
        queue
            .open_next_graph_occurrence(&unscheduled_item)
            .expect("first open");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&unscheduled_item).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
    }

    #[test]
    fn stale_prior_visit_terminal_cannot_close_current_graph_occurrence() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-stale-terminal");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition(),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        schedule_loop_body_visit(&mut queue, 1);
        let run_visit_1 =
            leased_effect_terminal_at_visit(&mut queue, &item_id, 1, "worker-v1", "lease-v1", "r1");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back after visit 1");
        schedule_loop_body_visit(&mut queue, 2);
        queue
            .open_next_graph_occurrence(&item_id)
            .expect("open visit 2");
        let (_, proof) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-v2"),
                lease_id("lease-v2"),
                30,
                38,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                },
            )
            .expect("claim visit 2");
        queue
            .mark_leased_effect_started(&item_id, proof.clone(), 31)
            .expect("effect visit 2");

        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    run_visit_1,
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("stale observation"),
                proof.clone(),
                32,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("stale", &[]),
                },
            )
            .is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);

        assert!(queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    queue
                        .snapshot()
                        .item(&item_id)
                        .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
                        .expect("visit 2 run"),
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("current observation"),
                proof,
                33,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                    outcome: graph_success("visit-2", &["write-v2"]),
                },
            )
            .is_ok());
    }

    #[test]
    fn graph_occurrence_open_refuses_after_loop_termination_without_bypassing_bound() {
        let (_temp, repo) = repository();
        let source = source(&repo, "source-loop-bound-open");
        let task = generated_task("01");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition_with_max_iterations(4),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");

        schedule_loop_body_visit(&mut queue, 1);
        leased_effect_terminal_at_visit(&mut queue, &item_id, 1, "worker-1", "lease-1", "result-1");
        loop_back_from_task_visit(&mut queue, 1);
        schedule_loop_body_visit(&mut queue, 2);
        queue
            .open_next_graph_occurrence(&item_id)
            .expect("open after visit 1");
        leased_effect_terminal_at_visit(&mut queue, &item_id, 2, "worker-2", "lease-2", "result-2");
        loop_back_from_task_visit(&mut queue, 2);
        schedule_loop_body_visit(&mut queue, 3);
        queue
            .open_next_graph_occurrence(&item_id)
            .expect("open after visit 2");
        leased_effect_terminal_at_visit(&mut queue, &item_id, 3, "worker-3", "lease-3", "result-3");
        loop_back_from_task_visit(&mut queue, 3);

        queue
            .apply_graph_transition(DurableGraphEvent::LoopIterationCompleted {
                loop_node_id: node_id("n00-loop"),
                iteration: 4,
                decision: graph::LoopDecision::Exit,
            })
            .expect("exit loop");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n00-loop"),
                visit: 4,
                edge_ids: vec![edge_id("e20-exit")],
            })
            .expect("route loop exit");
        queue
            .apply_graph_transition(DurableGraphEvent::Terminated {
                node_id: node_id("n20-exit"),
                outcome: graph::GraphTermination::Success,
            })
            .expect("terminate");
        let before = queue.snapshot().clone();
        let records = queue.journal.records().len();
        assert!(queue.open_next_graph_occurrence(&item_id).is_err());
        assert_eq!(queue.snapshot(), &before);
        assert_eq!(queue.journal.records().len(), records);
        assert_eq!(
            queue
                .snapshot()
                .item(&item_id)
                .expect("item")
                .completed_occurrences()
                .len(),
            2
        );
    }

    /// Pre-effect visit-1 release, first effect at visit 2 with the historical
    /// legacy run id (including raw journal replay), then post-open hashed ids.
    #[test]
    fn legacy_first_actual_effect_run_id_replays_pre_effect_visit_one_and_hashes_after_open() {
        let (_temp, repo) = repository();
        let reject_source = source(&repo, "source-legacy-effect-bad-run-id");
        let task = generated_task("01");
        let reject_item = generated_follow_up_item_id(&reject_source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), reject_source.clone(), bounds(1))
                .expect("create queue");
        queue
            .enqueue_all_before_dispatch(std::slice::from_ref(&task))
            .expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition_with_max_iterations(4),
                vec![DurableGraphQueueItemBinding::new(
                    branch_id("branch-loop"),
                    reject_item.clone(),
                )
                .expect("binding")],
            )
            .expect("define graph");
        schedule_loop_body_visit(&mut queue, 1);
        let (_, proof) = queue
            .claim_with_lease(
                &reject_item,
                worker("worker-bad"),
                lease_id("lease-bad"),
                10,
                18,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim visit 1");
        queue
            .release_lease_before_dispatch(
                &reject_item,
                proof,
                11,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("pre-effect", &[]),
                },
                None,
                Vec::new(),
            )
            .expect("pre-effect release");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back visit 1");
        schedule_loop_body_visit(&mut queue, 2);
        let (_, proof_v2) = queue
            .claim_with_lease(
                &reject_item,
                worker("worker-bad-v2"),
                lease_id("lease-bad-v2"),
                20,
                28,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                },
            )
            .expect("claim visit 2");
        let legacy_run_id = subordinate_run_id(&reject_item).expect("legacy run id");
        let noncanonical =
            hashed_graph_occurrence_subordinate_run_id(&reject_item, 2).expect("hashed run id");
        assert_ne!(legacy_run_id, noncanonical);
        let bad_effect = QueueJournalEvent::LeaseEffectStarted {
            item_id: reject_item.clone(),
            subordinate_run_id: noncanonical,
            lease_event: LeaseEvent::effect_started(proof_v2, 21).expect("effect event"),
        };
        queue
            .journal
            .append(bad_effect.phase(), bad_effect.subject(), &bad_effect)
            .expect("append authenticated bad effect run id");
        assert!(queue.replay_snapshot().is_err());

        let source = source(&repo, "source-legacy-effect-replay");
        let item_id = generated_follow_up_item_id(&source, &task).expect("item id");
        let mut queue =
            GeneratedFollowUpQueue::create(authenticator(&repo), source.clone(), bounds(1))
                .expect("create queue");
        queue.enqueue_all_before_dispatch(&[task]).expect("enqueue");
        queue
            .define_graph(
                loop_graph_definition_with_max_iterations(4),
                vec![
                    DurableGraphQueueItemBinding::new(branch_id("branch-loop"), item_id.clone())
                        .expect("binding"),
                ],
            )
            .expect("define graph");
        schedule_loop_body_visit(&mut queue, 1);
        let (_, proof_v1) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-v1-pre"),
                lease_id("lease-v1-pre"),
                10,
                18,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                },
            )
            .expect("claim visit 1");
        queue
            .release_lease_before_dispatch(
                &item_id,
                proof_v1,
                11,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 1,
                    attempt: 1,
                    outcome: graph_success("visit-1-pre-effect", &[]),
                },
                None,
                Vec::new(),
            )
            .expect("pre-effect visit 1");
        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit: 1,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back after pre-effect");
        schedule_loop_body_visit(&mut queue, 2);
        let (_, proof_v2) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-v2"),
                lease_id("lease-v2"),
                20,
                28,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                },
            )
            .expect("claim visit 2");
        let legacy_run_id = subordinate_run_id(&item_id).expect("legacy run id");
        let legacy_effect = QueueJournalEvent::LeaseEffectStarted {
            item_id: item_id.clone(),
            subordinate_run_id: legacy_run_id.clone(),
            lease_event: LeaseEvent::effect_started(proof_v2.clone(), 21).expect("effect event"),
        };
        queue
            .journal
            .append(
                legacy_effect.phase(),
                legacy_effect.subject(),
                &legacy_effect,
            )
            .expect("append authenticated legacy effect");
        queue.snapshot = queue.replay_snapshot().expect("replay legacy effect");
        assert_eq!(
            queue
                .snapshot()
                .item(&item_id)
                .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id),
            Some(legacy_run_id.as_str())
        );
        queue
            .append_leased_terminal_observation(
                &item_id,
                GeneratedFollowUpDispatchObservation::new(
                    legacy_run_id.clone(),
                    None,
                    Vec::new(),
                    Some(ExternalSideEffectState::Completed),
                )
                .expect("observation"),
                proof_v2,
                22,
                DurableGraphEvent::BranchAttemptCompleted {
                    branch_id: branch_id("branch-loop"),
                    visit: 2,
                    attempt: 1,
                    outcome: graph_success("visit-2-legacy", &["write-legacy"]),
                },
            )
            .expect("terminal visit 2");
        queue = reopen_typed_queue(&repo, &source, queue);
        assert_eq!(
            queue.snapshot().item(&item_id).expect("item").phase(),
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal
        );

        queue
            .apply_graph_transition(DurableGraphEvent::EdgesSelected {
                source_node_id: node_id("n10-task"),
                visit: 2,
                edge_ids: vec![edge_id("e10-back")],
            })
            .expect("loop back visit 2");
        schedule_loop_body_visit(&mut queue, 3);
        queue
            .open_next_graph_occurrence(&item_id)
            .expect("open visit 3");
        queue = reopen_typed_queue(&repo, &source, queue);
        let archived = queue
            .snapshot()
            .item(&item_id)
            .expect("item")
            .completed_occurrences();
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0].graph_visit(), 2);
        assert_eq!(archived[0].subordinate_run_id(), legacy_run_id.as_str());
        assert_eq!(archived[0].lease().phase(), LeasePhase::Acknowledged);

        let (_, proof_v3) = queue
            .claim_with_lease(
                &item_id,
                worker("worker-v3"),
                lease_id("lease-v3"),
                30,
                38,
                DurableGraphEvent::BranchAttemptStarted {
                    branch_id: branch_id("branch-loop"),
                    visit: 3,
                    attempt: 1,
                },
            )
            .expect("claim visit 3");
        queue
            .mark_leased_effect_started(&item_id, proof_v3.clone(), 31)
            .expect("effect visit 3");
        let visit_3_run_id = queue
            .snapshot()
            .item(&item_id)
            .and_then(GeneratedFollowUpQueueItemSnapshot::subordinate_run_id)
            .expect("visit 3 run id")
            .to_string();
        let expected_visit_3 =
            hashed_graph_occurrence_subordinate_run_id(&item_id, 3).expect("hashed visit 3");
        assert_eq!(visit_3_run_id, expected_visit_3);
        assert_ne!(visit_3_run_id, legacy_run_id);
    }
}
