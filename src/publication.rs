pub mod coordination_admission;
pub mod coordination_effect;
pub mod coordination_github;
pub mod coordination_journal;
mod coordination_provider;
mod coordination_publication;
use self::coordination_publication::{
    PublicationCoordinationAdmission, PublicationCoordinationBundle, PublicationCoordinationGuard,
};
pub mod coordination_mode;
pub mod forge_coordination;
pub mod forge_transport;
mod github_review_observation;
pub mod pr_original_update;

use self::forge_transport::{
    decide_pull_request_merge, AuthenticatedPullRequestMergeEvidence, ForgeActor, ForgeCheck,
    ForgeCheckConclusion, ForgeCheckStatus, ForgeItem, ForgeItemKind, ForgeRepository, ForgeReview,
    ForgeReviewState, ForgeTimestamp, ProviderObjectId, ProviderObjectKind,
    PullRequestAuditorEvidence, PullRequestFreshnessEvidence, PullRequestFreshnessStatus,
    PullRequestMergeAtomicAxis, PullRequestMergeAtomicBinding, PullRequestMergeAtomicSupport,
    PullRequestMergeAuthorityBlocker, PullRequestMergeAuthorityDecision,
    PullRequestMergeAuthorityInput, PullRequestMergeEffect, PullRequestMergeReceipt,
    PullRequestMergeSimulationEvidence, PullRequestMergeTransport, PullRequestReviewSnapshot,
    ReportedActorKind,
};
use crate::{
    artifacts::{repository_auth_writer, state_auth::sha256_hex},
    effect_wal::{EffectPhase, EffectWal},
    llm::{RedactionSummary, Redactor},
    merge::{
        self, ApplyBlocker, ApplyBlockerDetail, ApplyBlockerDisposition, ApplyReadinessStatus,
        BoundValidationEvidenceBundle, ChangeKind, ChangedPath, DiffOutput, MergeApplyPreview,
        MergeCandidate, MergeCollectOptions, MergeForceOptions, MergePreviewOptions, OutputSummary,
        RepoCommonLock, SafetyCheckStatus, ValidationEvidenceBundle, ValidationReport,
        WorktreeMergeMetadata,
    },
    optimizer::{ids::TimestampMillis, merge_authority::ProducerFingerprint},
    process_runner::{StdinMode, TrustedFixedNetworkProfile},
    safe_state::SafeRoot,
    sync::normalize_repo_relative_path,
    worktree::{ManagedWorktreeWriteLease, WorktreeManager},
};
use anyhow::{bail, Context, Result};
use git2::{
    BranchType, Delta, DiffFormat, DiffOptions, ObjectType, Oid, Repository, Signature, Time, Tree,
};
use serde::{Deserialize, Serialize, Serializer};
#[cfg(unix)]
use std::io::{Seek, SeekFrom};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SUMMARY_LIMIT: usize = 12 * 1024;
const PUBLICATION_JOURNAL_VERSION: u32 = 3;
#[cfg(test)]
const REMOTE_BINDING_SECRET_FILE: &str = "publication-remote-binding.key";
#[cfg(test)]
const REMOTE_BINDING_SECRET_BYTES: usize = 32;
const GH_CAPTURE_LIMIT_BYTES: usize = 1024 * 1024;
const GH_STDIN_LIMIT_BYTES: usize = 1024 * 1024;
const APPROVED_GITHUB_LOGIN_CONFIG_KEY: &str = "agentFiles.approvedGitHubLogin";
const PUBLICATION_JOURNAL_MAX_DIRECTORY_ENTRIES: usize = 96;
const PUBLICATION_JOURNAL_MAX_RECORDS: usize = 64;
const PUBLICATION_JOURNAL_MAX_RECORD_BYTES: u64 = 2 * 1024 * 1024;
const MAX_NETWORK_TOKEN_BYTES: usize = 64 * 1024;
const MAX_PUBLICATION_REMOTE_URL_BYTES: usize = 8 * 1024;
const MAX_PUBLICATION_HOST_BYTES: usize = 253;
const MAX_PUBLICATION_PATH_BYTES: usize = 2 * 1024;
const MAX_PUBLICATION_PATH_COMPONENTS: usize = 32;
const MAX_GITHUB_SLUG_BYTES: usize = 100;
const MAX_PUBLICATION_REF_BYTES: usize = 1024;
const MAX_PUBLICATION_REF_COMPONENTS: usize = 64;
const MAX_GITHUB_RECEIPT_URL_BYTES: usize = 8 * 1024;
const MAX_GITHUB_RECEIPT_STRING_BYTES: usize = 1024;
const MAX_GITHUB_PR_LIST_RECEIPTS: usize = 32;
const GITHUB_PR_EFFECT_LOOKUP_LIMIT: &str = "33";
#[cfg(test)]
const PUBLICATION_PR_MARKER_BYTES: usize = 32;
const MAX_GITHUB_RECEIPT_BODY_BYTES: usize = 512 * 1024;
const MAX_PUBLICATION_SOURCE_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_PUBLICATION_OBJECT_ENTRIES: usize = 262_144;
const MAX_PUBLICATION_OBJECT_DEPTH: usize = 8;
const MAX_PUBLICATION_CLOSURE_OBJECTS: usize = 262_144;
const MAX_PUBLICATION_CLOSURE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PUBLICATION_TREE_DEPTH: usize = 256;
const MAX_PUBLICATION_COMMIT_DEPTH: usize = 262_144;
const MAX_EXCLUSION_REFERENCE_FILE_BYTES: usize = 1024 * 1024;
const GITHUB_PR_RECEIPT_FIELDS: &str = "url,headRefOid,baseRefOid,number,baseRefName,state,isDraft,title,body,headRefName,headRepository,headRepositoryOwner,isCrossRepository,author";
const GITHUB_ISSUE_SOURCE_FIELDS: &str = "number,title,body,labels,author,url,updatedAt,state";
const GITHUB_PR_SOURCE_FIELDS: &str = "number,title,body,labels,author,url,updatedAt,state,headRefName,baseRefName,headRefOid,baseRefOid,isDraft,headRepository,isCrossRepository,files,reviewDecision,latestReviews,statusCheckRollup";
const GITHUB_ISSUE_EFFECT_FIELDS: &str = "number,url,title,body,labels,author,state";
const EXTERNAL_EFFECT_VERSION: u32 = 2;
const EXTERNAL_SOURCE_GUARD_VERSION: u32 = 2;
const EXTERNAL_EFFECT_MARKER_PREFIX: &str = "maco-external-effect";
const MAX_EXTERNAL_SOURCE_SERIALIZED_BYTES: usize = 512 * 1024;
const MAX_EXTERNAL_SOURCE_LABELS: usize = 100;
const MAX_EXTERNAL_SOURCE_FILES: usize = 512;
const MAX_EXTERNAL_SOURCE_CHECKS: usize = 512;
const MAX_EXTERNAL_SOURCE_REVIEWS: usize = 512;
const MAX_GITHUB_EFFECT_CANDIDATES: usize = 100;
const GITHUB_ISSUE_EFFECT_LOOKUP_LIMIT: &str = "101";
const MAX_GITHUB_COMMENT_PAGES: usize = 100;
const MAX_GITHUB_COMMENT_CANDIDATES: usize = 10_000;
const MAX_GITHUB_SOURCE_LIST_ITEMS: usize = 100;
const MAX_GITHUB_SOURCE_LIST_LABELS: usize = 32;

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static FAKE_PR_URL_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublicationRemoteTransport {
    Https {
        host: String,
        path: String,
        command_url: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeKind {
    Fake,
    Git,
    Github,
}

impl ForgeKind {
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        match value {
            "fake" => Ok(Self::Fake),
            "git" => Ok(Self::Git),
            "github" => Ok(Self::Github),
            _ => Err("expected one of: fake, git, github".to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSourceObjectKind {
    Issue,
    PullRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalSourceGuard {
    pub version: u32,
    pub provider: String,
    pub repository_host: String,
    pub repository_selector: String,
    pub repository_identity: String,
    pub object_kind: ExternalSourceObjectKind,
    pub number: u64,
    pub updated_at: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_oid: Option<String>,
    pub content_digest: String,
    pub action_revision_digest: String,
    pub provenance_digest: String,
}

impl ExternalSourceGuard {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider: impl Into<String>,
        repository_host: impl Into<String>,
        repository_selector: impl Into<String>,
        repository_identity: impl Into<String>,
        object_kind: ExternalSourceObjectKind,
        number: u64,
        updated_at: impl Into<String>,
        state: impl Into<String>,
        head_oid: Option<String>,
        base_oid: Option<String>,
        content_digest: impl Into<String>,
        action_revision_digest: impl Into<String>,
    ) -> Result<Self> {
        let mut guard = Self {
            version: EXTERNAL_SOURCE_GUARD_VERSION,
            provider: provider.into(),
            repository_host: repository_host.into(),
            repository_selector: repository_selector.into(),
            repository_identity: repository_identity.into(),
            object_kind,
            number,
            updated_at: updated_at.into(),
            state: state.into(),
            head_oid,
            base_oid,
            content_digest: content_digest.into(),
            action_revision_digest: action_revision_digest.into(),
            provenance_digest: String::new(),
        };
        guard.provenance_digest = guard.expected_provenance_digest()?;
        guard.validate()?;
        Ok(guard)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != EXTERNAL_SOURCE_GUARD_VERSION
            || self.provider != "github"
            || self.repository_host.is_empty()
            || self.number == 0
            || self.repository_selector.is_empty()
            || self.repository_identity.is_empty()
            || self.updated_at.is_empty()
            || self.state.is_empty()
        {
            bail!("external source guard is malformed or unsupported");
        }
        validate_external_digest(
            &self.repository_identity,
            "external source repository identity",
        )?;
        validate_external_source_field(
            &self.repository_selector,
            "external source repository selector",
            MAX_PUBLICATION_PATH_BYTES,
        )?;
        let repository = github_repository_identity_from_selector(&self.repository_selector)?;
        if repository.host != self.repository_host {
            bail!("external source repository host did not match its canonical selector");
        }
        validate_external_source_field(
            &self.updated_at,
            "external source updatedAt",
            MAX_GITHUB_RECEIPT_STRING_BYTES,
        )?;
        validate_external_source_field(
            &self.state,
            "external source state",
            MAX_GITHUB_RECEIPT_STRING_BYTES,
        )?;
        let valid_state = match self.object_kind {
            ExternalSourceObjectKind::Issue => matches!(self.state.as_str(), "OPEN" | "CLOSED"),
            ExternalSourceObjectKind::PullRequest => {
                matches!(self.state.as_str(), "OPEN" | "CLOSED" | "MERGED")
            }
        };
        if !valid_state {
            bail!("external source state was not canonical for its object kind");
        }
        for digest in [
            &self.content_digest,
            &self.action_revision_digest,
            &self.provenance_digest,
        ] {
            validate_external_digest(digest, "external source guard digest")?;
        }
        match self.object_kind {
            ExternalSourceObjectKind::Issue => {
                if self.head_oid.is_some() || self.base_oid.is_some() {
                    bail!("external issue source guard contains pull-request revisions");
                }
            }
            ExternalSourceObjectKind::PullRequest => {
                validate_external_git_oid(
                    self.head_oid
                        .as_deref()
                        .context("external pull-request guard omitted head OID")?,
                    "external source head OID",
                )?;
                validate_external_git_oid(
                    self.base_oid
                        .as_deref()
                        .context("external pull-request guard omitted base OID")?,
                    "external source base OID",
                )?;
            }
        }
        if self.provenance_digest != self.expected_provenance_digest()? {
            bail!("external source guard provenance digest does not match its canonical fields");
        }
        Ok(())
    }

    fn expected_provenance_digest(&self) -> Result<String> {
        stable_json_digest(&(
            "maco_external_source_guard_v2",
            self.version,
            &self.provider,
            &self.repository_host,
            &self.repository_selector,
            &self.repository_identity,
            self.object_kind,
            self.number,
            &self.updated_at,
            &self.state,
            &self.head_oid,
            &self.base_oid,
            &self.content_digest,
            &self.action_revision_digest,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExternalEffectOperation {
    GitPush,
    GithubPullRequest,
    GithubIssue,
    GithubIssueComment,
    GithubPullRequestComment,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalEffectRequest {
    version: u32,
    transport_provider: String,
    repository_selector: String,
    repository_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<ExternalSourceGuard>,
    operation: ExternalEffectOperation,
    target: serde_json::Value,
    payload: serde_json::Value,
    target_digest: String,
    payload_digest: String,
    effect_id: String,
    logical_id: String,
    marker: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalEffectReceipt {
    version: u32,
    transport_provider: String,
    repository_identity: String,
    repository_selector: String,
    effect_id: String,
    operation: ExternalEffectOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_provenance_digest: Option<String>,
    provider_id: String,
    url: String,
    repository: String,
    marker: String,
    target: serde_json::Value,
    payload: serde_json::Value,
    target_digest: String,
    payload_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalEffectRecord {
    version: u32,
    request: ExternalEffectRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<ExternalEffectReceipt>,
}

impl ExternalEffectRequest {
    fn new(
        transport_provider: &str,
        repository_selector: &str,
        repository_identity: &str,
        source: Option<ExternalSourceGuard>,
        operation: ExternalEffectOperation,
        target: serde_json::Value,
        payload: serde_json::Value,
    ) -> Result<Self> {
        if let Some(source) = &source {
            source.validate()?;
        }
        let target_digest = stable_json_digest(&target)?;
        let payload_digest = stable_json_digest(&payload)?;
        let logical_binding = match &source {
            Some(source) => stable_json_digest(&(
                "maco_external_effect_logical_v2",
                transport_provider,
                repository_selector,
                repository_identity,
                &source.provider,
                &source.repository_host,
                &source.repository_selector,
                &source.repository_identity,
                source.object_kind,
                source.number,
                &source.action_revision_digest,
            ))?,
            None => stable_json_digest(&(
                "maco_external_effect_logical_v2",
                transport_provider,
                repository_selector,
                repository_identity,
                operation,
                &target_digest,
                &payload_digest,
            ))?,
        };
        let effect_binding = match &source {
            Some(_) => {
                stable_json_digest(&("maco_external_effect_id_v2", &logical_binding, operation))?
            }
            None => stable_json_digest(&(
                "maco_external_effect_id_v2",
                &logical_binding,
                operation,
                &target_digest,
                &payload_digest,
            ))?,
        };
        let marker = format!("<!-- {EXTERNAL_EFFECT_MARKER_PREFIX}:v2:{effect_binding} -->");
        let request = Self {
            version: EXTERNAL_EFFECT_VERSION,
            transport_provider: transport_provider.to_string(),
            repository_selector: repository_selector.to_string(),
            repository_identity: repository_identity.to_string(),
            source,
            operation,
            target,
            payload,
            target_digest,
            payload_digest,
            effect_id: effect_binding,
            logical_id: format!("external-{logical_binding}"),
            marker,
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<()> {
        if self.version != EXTERNAL_EFFECT_VERSION
            || self.repository_selector.is_empty()
            || self.repository_identity.is_empty()
        {
            bail!("external effect request is malformed or unsupported");
        }
        let expected_transport_provider = match self.operation {
            ExternalEffectOperation::GitPush => "git",
            ExternalEffectOperation::GithubPullRequest
            | ExternalEffectOperation::GithubIssue
            | ExternalEffectOperation::GithubIssueComment
            | ExternalEffectOperation::GithubPullRequestComment => "github",
        };
        if self.transport_provider != expected_transport_provider {
            bail!("external effect operation used the wrong transport provider");
        }
        validate_external_digest(&self.effect_id, "external effect id")?;
        let logical_digest = self
            .logical_id
            .strip_prefix("external-")
            .context("external effect logical id is malformed")?;
        validate_external_digest(logical_digest, "external effect logical id")?;
        if self.marker
            != format!(
                "<!-- {EXTERNAL_EFFECT_MARKER_PREFIX}:v2:{} -->",
                self.effect_id
            )
        {
            bail!("external effect marker is not derived from its stable identity");
        }
        if let Some(source) = &self.source {
            source.validate()?;
            if source.repository_selector != self.repository_selector {
                bail!("external effect source does not match its repository binding");
            }
        }
        if self.target_digest != stable_json_digest(&self.target)?
            || self.payload_digest != stable_json_digest(&self.payload)?
        {
            bail!(
                "external effect target or payload digest does not match its exact planned value"
            );
        }
        validate_external_digest(&self.target_digest, "external effect target digest")?;
        validate_external_digest(&self.payload_digest, "external effect payload digest")
    }
}

trait ExternalEffectProvider {
    fn preflight_before_start(&mut self, request: &ExternalEffectRequest) -> Result<()>;
    fn lookup(&mut self, request: &ExternalEffectRequest) -> Result<Vec<ExternalEffectReceipt>>;
    fn invoke(&mut self, request: &ExternalEffectRequest) -> Result<ExternalEffectReceipt>;
    fn verify(
        &mut self,
        request: &ExternalEffectRequest,
        receipt: &ExternalEffectReceipt,
    ) -> Result<ExternalEffectReceipt>;
}

fn execute_external_effect_exactly_once(
    repo: &Path,
    request: ExternalEffectRequest,
    provider: &mut impl ExternalEffectProvider,
) -> Result<ExternalEffectReceipt> {
    request.validate()?;
    let planned = ExternalEffectRecord {
        version: EXTERNAL_EFFECT_VERSION,
        request: request.clone(),
        receipt: None,
    };
    let mut wal = EffectWal::open_or_create_planned(
        || {
            repository_auth_writer(repo)?
                .into_authenticator()
                .context("failed to bind authenticated external-effect ledger")
        },
        &request.logical_id,
        &request.effect_id,
        &planned,
    )?;
    execute_external_effect_with_wal(&mut wal, request, provider)
}

fn execute_external_effect_with_wal(
    wal: &mut EffectWal,
    request: ExternalEffectRequest,
    provider: &mut impl ExternalEffectProvider,
) -> Result<ExternalEffectReceipt> {
    request.validate()?;
    if wal.logical_id() != request.logical_id {
        bail!("external effect was presented to a different authenticated logical ledger");
    }
    if wal.phase(&request.effect_id).is_none() {
        let planned = ExternalEffectRecord {
            version: EXTERNAL_EFFECT_VERSION,
            request: request.clone(),
            receipt: None,
        };
        wal.planned(&request.effect_id, &planned)?;
    }
    let (phase, current) = latest_external_effect_record(wal, &request.effect_id)?;
    if !same_external_effect_contract(&current.request, &request) {
        bail!("existing external effect planned payload does not exactly match this request");
    }
    let durable_request = current.request;
    match phase {
        EffectPhase::Completed => {
            let receipt = current
                .receipt
                .context("completed external effect omitted its durable receipt")?;
            provider.verify(&durable_request, &receipt).context(
                "completed external effect remote receipt changed or disappeared; provider call must not be retried and manual reconciliation is required",
            )
        }
        EffectPhase::Observed => {
            let receipt = current
                .receipt
                .context("observed external effect omitted its durable receipt")?;
            let verified = provider.verify(&durable_request, &receipt).context(
                "observed external effect could not be reverified; manual reconciliation required",
            )?;
            let completed = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request.clone(),
                receipt: Some(verified.clone()),
            };
            wal.completed(&request.effect_id, &completed)?;
            Ok(verified)
        }
        EffectPhase::Started => {
            let receipt = reconcile_started_external_effect(provider, &durable_request)?;
            let observed = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request.clone(),
                receipt: Some(receipt.clone()),
            };
            wal.observed(&request.effect_id, &observed)?;
            let verified = provider.verify(&durable_request, &receipt).context(
                "reconciled external effect could not be reverified; manual reconciliation required",
            )?;
            let completed = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request.clone(),
                receipt: Some(verified.clone()),
            };
            wal.completed(&request.effect_id, &completed)?;
            Ok(verified)
        }
        EffectPhase::Planned => {
            provider
                .preflight_before_start(&durable_request)
                .context("external effect source changed before start")?;
            match provider.lookup(&durable_request) {
                Ok(matches) if matches.is_empty() => {}
                Ok(_) => bail!(
                    "planned external effect already has a remote marker match; refusing possible front-run and requiring manual reconciliation"
                ),
                Err(error) => bail!(
                    "planned external effect lookup failed before start; refusing provider call: {error:#}"
                ),
            }
            provider
                .preflight_before_start(&durable_request)
                .context("external effect source changed immediately before durable start")?;
            let started = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request.clone(),
                receipt: None,
            };
            wal.started(&request.effect_id, &started)?;
            let receipt = match provider.invoke(&durable_request) {
                Ok(receipt) => provider.verify(&durable_request, &receipt).context(
                    "provider returned a receipt that could not be verified; manual reconciliation required",
                )?,
                Err(invoke_error) => reconcile_started_external_effect(provider, &durable_request)
                    .with_context(|| {
                        format!(
                            "provider call failed or lost its response ({invoke_error:#}); blind retry is forbidden"
                        )
                    })?,
            };
            let observed = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request.clone(),
                receipt: Some(receipt.clone()),
            };
            wal.observed(&request.effect_id, &observed)?;
            let verified = provider.verify(&durable_request, &receipt).context(
                "observed external effect could not be reverified; manual reconciliation required",
            )?;
            let completed = ExternalEffectRecord {
                version: EXTERNAL_EFFECT_VERSION,
                request: durable_request,
                receipt: Some(verified.clone()),
            };
            wal.completed(&completed.request.effect_id, &completed)?;
            Ok(verified)
        }
    }
}

fn same_external_effect_contract(
    stored: &ExternalEffectRequest,
    current: &ExternalEffectRequest,
) -> bool {
    let same_source_action = match (&stored.source, &current.source) {
        (None, None) => true,
        (Some(stored), Some(current)) => {
            stored.provider == current.provider
                && stored.repository_host == current.repository_host
                && stored.repository_selector == current.repository_selector
                && stored.repository_identity == current.repository_identity
                && stored.object_kind == current.object_kind
                && stored.number == current.number
                && stored.action_revision_digest == current.action_revision_digest
        }
        _ => false,
    };
    same_source_action
        && stored.version == current.version
        && stored.transport_provider == current.transport_provider
        && stored.repository_selector == current.repository_selector
        && stored.repository_identity == current.repository_identity
        && stored.operation == current.operation
        && stored.target == current.target
        && stored.payload == current.payload
        && stored.target_digest == current.target_digest
        && stored.payload_digest == current.payload_digest
        && stored.effect_id == current.effect_id
        && stored.logical_id == current.logical_id
        && stored.marker == current.marker
}

fn reconcile_started_external_effect(
    provider: &mut impl ExternalEffectProvider,
    request: &ExternalEffectRequest,
) -> Result<ExternalEffectReceipt> {
    let matches = provider.lookup(request).context(
        "started external effect lookup failed; provider call must not be retried and manual reconciliation is required",
    )?;
    if matches.len() != 1 {
        bail!(
            "started external effect lookup found {} exact matches; provider call must not be retried and manual reconciliation is required",
            matches.len()
        );
    }
    provider.verify(request, &matches[0])
}

fn latest_external_effect_record(
    wal: &EffectWal,
    effect_id: &str,
) -> Result<(EffectPhase, ExternalEffectRecord)> {
    let phase = wal
        .phase(effect_id)
        .context("authenticated external-effect ledger omitted its claimed effect")?;
    let event = wal
        .events()
        .iter()
        .rev()
        .find(|event| event.effect_id == effect_id)
        .context("authenticated external-effect ledger omitted its latest event")?;
    let record: ExternalEffectRecord = serde_json::from_value(event.data.clone())
        .context("authenticated external-effect payload is malformed")?;
    if record.version != EXTERNAL_EFFECT_VERSION || event.phase != phase {
        bail!("authenticated external-effect phase or payload version is inconsistent");
    }
    record.request.validate()?;
    if let Some(receipt) = &record.receipt {
        validate_external_effect_receipt(&record.request, receipt)?;
    }
    Ok((phase, record))
}

fn validate_external_effect_receipt(
    request: &ExternalEffectRequest,
    receipt: &ExternalEffectReceipt,
) -> Result<()> {
    if receipt.version != EXTERNAL_EFFECT_VERSION
        || receipt.transport_provider != request.transport_provider
        || receipt.repository_identity != request.repository_identity
        || receipt.repository_selector != request.repository_selector
        || receipt.repository != request.repository_selector
        || receipt.effect_id != request.effect_id
        || receipt.operation != request.operation
        || receipt.source_provenance_digest.as_deref()
            != request
                .source
                .as_ref()
                .map(|source| source.provenance_digest.as_str())
        || receipt.provider_id.is_empty()
        || receipt.url.is_empty()
        || receipt.repository.is_empty()
        || receipt.marker != request.marker
        || receipt.target != request.target
        || receipt.payload != request.payload
        || receipt.target_digest != request.target_digest
        || receipt.payload_digest != request.payload_digest
    {
        bail!("external effect receipt does not match its exact request binding");
    }
    validate_external_digest(&receipt.effect_id, "external effect receipt id")?;
    if let Some(digest) = &receipt.source_provenance_digest {
        validate_external_digest(digest, "external effect receipt source provenance")?;
    }
    if receipt.url.len() > MAX_GITHUB_RECEIPT_URL_BYTES
        || receipt.url.as_bytes().contains(&0)
        || receipt.provider_id.len() > MAX_GITHUB_RECEIPT_STRING_BYTES
        || receipt.repository_selector.len() > MAX_PUBLICATION_PATH_BYTES
    {
        bail!("external effect receipt object identity is malformed or oversized");
    }
    Ok(())
}

fn validate_external_digest(value: &str, label: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("{label} is not canonical lowercase SHA-256 hexadecimal");
    }
    Ok(())
}

fn validate_external_git_oid(value: &str, label: &str) -> Result<()> {
    if !matches!(value.len(), 40 | 64)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("{label} is not a canonical lowercase 40- or 64-hex Git OID");
    }
    Ok(())
}

fn stable_json_digest(value: &impl Serialize) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(value).context(
        "failed to encode stable external-effect binding",
    )?))
}

const AUTHENTICATED_PR_MERGE_VERSION: u32 = 1;

/// Typed reasons why the authenticated merge executor performed no effect.
/// Provider failures after the durable `Started` transition are intentionally
/// returned as errors instead: at that point claiming "not merged" would be
/// unsafe without successful reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "blocker", content = "details", rename_all = "snake_case")]
pub enum AuthenticatedPullRequestMergeBlocker {
    MissingAuthenticatedAuditorEvidence,
    CurrentGroundTruthUnavailable {
        message: String,
    },
    AuthenticatedEvidenceCandidateMismatch,
    CurrentPullRequestIdentityMismatch,
    StaleCandidateHead {
        candidate_head_oid: String,
        current_head_oid: String,
    },
    CurrentCheckSetMismatch,
    MissingApprovedAuditorReview,
    AuditorReviewNotApproved {
        state: ForgeReviewState,
    },
    ApprovedActorMismatch {
        expected_actor_id: String,
        observed_actor_id: String,
    },
    ProviderAtomicPreconditionUnsupported {
        supported_axes: Vec<PullRequestMergeAtomicAxis>,
        unsupported_required_axes: Vec<PullRequestMergeAtomicAxis>,
    },
    Authority(PullRequestMergeAuthorityBlocker),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum AuthenticatedPullRequestMergeOutcome {
    NotMerged {
        blockers: Vec<AuthenticatedPullRequestMergeBlocker>,
        authority: Option<PullRequestMergeAuthorityDecision>,
    },
    Merged {
        authority: PullRequestMergeAuthorityDecision,
        receipt: Box<PullRequestMergeReceipt>,
    },
}

#[cfg(test)]
impl AuthenticatedPullRequestMergeOutcome {
    pub(crate) fn is_merged(&self) -> bool {
        matches!(self, Self::Merged { .. })
    }

    pub(crate) fn blockers(&self) -> &[AuthenticatedPullRequestMergeBlocker] {
        match self {
            Self::NotMerged { blockers, .. } => blockers,
            Self::Merged { .. } => &[],
        }
    }

    pub(crate) fn receipt(&self) -> Option<&PullRequestMergeReceipt> {
        match self {
            Self::NotMerged { .. } => None,
            Self::Merged { receipt, .. } => Some(receipt.as_ref()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedPullRequestMergeRecord {
    version: u32,
    plan_digest: String,
    candidate: ForgeItem,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effect: Option<PullRequestMergeEffect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<PullRequestMergeAuthorityDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<PullRequestMergeReceipt>,
}

struct AuthorizedPullRequestMerge {
    snapshot: forge_transport::PullRequestReviewSnapshot,
    approved_actor: ForgeActor,
    authority: PullRequestMergeAuthorityDecision,
}

enum PullRequestMergePreflight {
    Allowed(Box<AuthorizedPullRequestMerge>),
    Blocked(Box<AuthenticatedPullRequestMergeOutcome>),
}

/// Execute one authenticated, head-bound pull-request merge exactly once.
///
/// The evidence capability cannot be deserialized or publicly constructed.
/// On the first attempt this function opens an authenticated effect WAL,
/// observes and authorizes current forge state, proves no pre-existing remote
/// effect, then repeats the complete observation immediately before the
/// durable start and provider compare-and-swap merge. Retries reconcile the
/// exact stored effect and receipt without issuing a blind second merge.
pub(crate) fn execute_authenticated_pull_request_merge(
    repo: &Path,
    candidate: &ForgeItem,
    evidence: Option<&AuthenticatedPullRequestMergeEvidence>,
    transport: &impl PullRequestMergeTransport,
) -> Result<AuthenticatedPullRequestMergeOutcome> {
    let Some(evidence) = evidence else {
        return Ok(AuthenticatedPullRequestMergeOutcome::NotMerged {
            blockers: vec![
                AuthenticatedPullRequestMergeBlocker::MissingAuthenticatedAuditorEvidence,
            ],
            authority: None,
        });
    };

    let plan_digest = stable_json_digest(&(
        "maco_authenticated_pull_request_merge_plan_v1",
        candidate,
        evidence,
    ))?;
    validate_external_digest(&plan_digest, "authenticated PR merge plan digest")?;
    let effect_id = format!("merge:{plan_digest}");
    let logical_id = format!("pr-merge-{plan_digest}");
    let planned = AuthenticatedPullRequestMergeRecord {
        version: AUTHENTICATED_PR_MERGE_VERSION,
        plan_digest: plan_digest.clone(),
        candidate: candidate.clone(),
        effect: None,
        authority: None,
        receipt: None,
    };
    let mut wal = EffectWal::open_or_create_planned(
        || {
            repository_auth_writer(repo)?
                .into_authenticator()
                .context("failed to bind authenticated pull-request merge ledger")
        },
        &logical_id,
        &effect_id,
        &planned,
    )?;
    execute_authenticated_pull_request_merge_with_wal(
        &mut wal,
        candidate,
        evidence,
        &plan_digest,
        &effect_id,
        transport,
    )
}

fn execute_authenticated_pull_request_merge_with_wal(
    wal: &mut EffectWal,
    candidate: &ForgeItem,
    evidence: &AuthenticatedPullRequestMergeEvidence,
    plan_digest: &str,
    effect_id: &str,
    transport: &impl PullRequestMergeTransport,
) -> Result<AuthenticatedPullRequestMergeOutcome> {
    let (phase, current) = latest_authenticated_pull_request_merge_record(wal, effect_id)?;
    if current.plan_digest != plan_digest || current.candidate != *candidate {
        bail!("authenticated pull-request merge ledger belongs to a different exact plan");
    }

    match phase {
        EffectPhase::Completed => {
            let effect = current
                .effect
                .context("completed pull-request merge omitted its durable effect")?;
            let authority = current
                .authority
                .context("completed pull-request merge omitted its authority decision")?;
            let receipt = current
                .receipt
                .context("completed pull-request merge omitted its durable receipt")?;
            let verified = transport
                .verify_pull_request_merge(&effect, &receipt)
                .context("completed pull-request merge receipt changed or disappeared")?;
            Ok(AuthenticatedPullRequestMergeOutcome::Merged {
                authority,
                receipt: Box::new(verified),
            })
        }
        EffectPhase::Observed => {
            let effect = current
                .effect
                .context("observed pull-request merge omitted its durable effect")?;
            let authority = current
                .authority
                .context("observed pull-request merge omitted its authority decision")?;
            let receipt = current
                .receipt
                .context("observed pull-request merge omitted its durable receipt")?;
            let verified = transport
                .verify_pull_request_merge(&effect, &receipt)
                .context("observed pull-request merge receipt could not be reverified")?;
            complete_authenticated_pull_request_merge(
                wal,
                plan_digest,
                candidate,
                effect_id,
                effect,
                authority,
                verified,
                transport,
                false,
            )
        }
        EffectPhase::Started => {
            let effect = current
                .effect
                .context("started pull-request merge omitted its durable effect")?;
            let authority = current
                .authority
                .context("started pull-request merge omitted its authority decision")?;
            let receipt = reconcile_authenticated_pull_request_merge(transport, &effect)?;
            complete_authenticated_pull_request_merge(
                wal,
                plan_digest,
                candidate,
                effect_id,
                effect,
                authority,
                receipt,
                transport,
                true,
            )
        }
        EffectPhase::Planned => {
            let first = match authorize_current_pull_request_merge(candidate, evidence, transport)?
            {
                PullRequestMergePreflight::Allowed(authorized) => authorized,
                PullRequestMergePreflight::Blocked(outcome) => return Ok(*outcome),
            };
            let probe = pull_request_merge_effect(effect_id, plan_digest, evidence, &first)?;
            match transport.lookup_pull_request_merge(&probe) {
                Ok(matches) if matches.is_empty() => {}
                Ok(_) => bail!(
                    "planned pull-request merge already has a remote effect; refusing a possible front-run"
                ),
                Err(error) => bail!(
                    "planned pull-request merge lookup failed before durable start: {error:#}"
                ),
            }

            let authorized =
                match authorize_current_pull_request_merge(candidate, evidence, transport)? {
                    PullRequestMergePreflight::Allowed(authorized) => authorized,
                    PullRequestMergePreflight::Blocked(outcome) => return Ok(*outcome),
                };
            let effect = pull_request_merge_effect(effect_id, plan_digest, evidence, &authorized)?;
            let support = transport.pull_request_merge_atomic_support();
            let unsupported_required_axes = support.unsupported_required_axes();
            if !unsupported_required_axes.is_empty() {
                return Ok(AuthenticatedPullRequestMergeOutcome::NotMerged {
                    blockers: vec![
                        AuthenticatedPullRequestMergeBlocker::ProviderAtomicPreconditionUnsupported {
                            supported_axes: support.supported_axes(),
                            unsupported_required_axes,
                        },
                    ],
                    authority: Some(authorized.authority),
                });
            }
            let started = AuthenticatedPullRequestMergeRecord {
                version: AUTHENTICATED_PR_MERGE_VERSION,
                plan_digest: plan_digest.to_string(),
                candidate: candidate.clone(),
                effect: Some(effect.clone()),
                authority: Some(authorized.authority.clone()),
                receipt: None,
            };
            wal.started(effect_id, &started)?;

            let receipt = match transport.execute_pull_request_merge(&effect) {
                Ok(receipt) => transport
                    .verify_pull_request_merge(&effect, &receipt)
                    .context("forge returned an unverifiable pull-request merge receipt")?,
                Err(invoke_error) => {
                    reconcile_authenticated_pull_request_merge(transport, &effect).with_context(
                        || {
                            format!(
                                "forge merge failed or lost its response ({invoke_error:#}); blind retry is forbidden"
                            )
                        },
                    )?
                }
            };
            complete_authenticated_pull_request_merge(
                wal,
                plan_digest,
                candidate,
                effect_id,
                effect,
                authorized.authority,
                receipt,
                transport,
                true,
            )
        }
    }
}

fn authorize_current_pull_request_merge(
    candidate: &ForgeItem,
    evidence: &AuthenticatedPullRequestMergeEvidence,
    transport: &impl PullRequestMergeTransport,
) -> Result<PullRequestMergePreflight> {
    let snapshot = match transport.observe_pull_request_for_merge(candidate) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            return Ok(PullRequestMergePreflight::Blocked(Box::new(
                AuthenticatedPullRequestMergeOutcome::NotMerged {
                    blockers: vec![
                        AuthenticatedPullRequestMergeBlocker::CurrentGroundTruthUnavailable {
                            message: format!("{error:#}"),
                        },
                    ],
                    authority: None,
                },
            )));
        }
    };
    let current = snapshot.item();
    let mut blockers = Vec::new();
    if evidence.candidate != *candidate {
        blockers.push(AuthenticatedPullRequestMergeBlocker::AuthenticatedEvidenceCandidateMismatch);
    }
    if candidate.kind() != current.kind()
        || candidate.repository() != current.repository()
        || candidate.number() != current.number()
        || candidate.provider_item_id() != current.provider_item_id()
    {
        blockers.push(AuthenticatedPullRequestMergeBlocker::CurrentPullRequestIdentityMismatch);
    }
    let candidate_head = candidate.head_oid().unwrap_or_default();
    let current_head = current.head_oid().unwrap_or_default();
    if candidate_head != current_head {
        blockers.push(AuthenticatedPullRequestMergeBlocker::StaleCandidateHead {
            candidate_head_oid: candidate_head.to_string(),
            current_head_oid: current_head.to_string(),
        });
    }
    let mut expected_checks = evidence.required_checks.clone();
    expected_checks.sort();
    let mut current_checks = snapshot
        .checks()
        .iter()
        .map(|check| check.name().to_string())
        .collect::<Vec<_>>();
    current_checks.sort();
    if expected_checks.is_empty()
        || expected_checks.windows(2).any(|pair| pair[0] == pair[1])
        || current_checks != expected_checks
    {
        blockers.push(AuthenticatedPullRequestMergeBlocker::CurrentCheckSetMismatch);
    }

    let approved_review = snapshot
        .reviews()
        .iter()
        .find(|review| review.provider_review_id() == &evidence.approved_review_id);
    let approved_actor = match approved_review {
        None => {
            blockers.push(AuthenticatedPullRequestMergeBlocker::MissingApprovedAuditorReview);
            None
        }
        Some(review) if review.state() != ForgeReviewState::Approved => {
            blockers.push(
                AuthenticatedPullRequestMergeBlocker::AuditorReviewNotApproved {
                    state: review.state(),
                },
            );
            None
        }
        Some(review) => {
            let expected = evidence.approved_reviewer.provider_actor_id().stable_id();
            let observed = review.author().provider_actor_id().stable_id();
            if evidence.approved_reviewer != *review.author() {
                blockers.push(
                    AuthenticatedPullRequestMergeBlocker::ApprovedActorMismatch {
                        expected_actor_id: expected.to_string(),
                        observed_actor_id: observed.to_string(),
                    },
                );
                None
            } else {
                Some(review.author().clone())
            }
        }
    };

    if !blockers.is_empty() {
        return Ok(PullRequestMergePreflight::Blocked(Box::new(
            AuthenticatedPullRequestMergeOutcome::NotMerged {
                blockers,
                authority: None,
            },
        )));
    }

    let decided_at = current_timestamp_millis()?;
    let input = PullRequestMergeAuthorityInput {
        freshness: Some(PullRequestFreshnessEvidence {
            current_item: current.clone(),
            snapshot_observed_at: snapshot.observed_at().clone(),
            status: PullRequestFreshnessStatus::Fresh,
            decided_at,
        }),
        required_checks: Some(evidence.required_checks.clone()),
        producer: Some(evidence.producer.clone()),
        auditor: Some(PullRequestAuditorEvidence {
            head_oid: evidence.auditor.head_oid.clone(),
            snapshot_observed_at: snapshot.observed_at().clone(),
            auditor: evidence.auditor.auditor.clone(),
            lenses: evidence.auditor.lenses.clone(),
        }),
        merge_simulation: Some(PullRequestMergeSimulationEvidence {
            head_oid: evidence.merge_simulation.head_oid.clone(),
            base_oid: evidence.merge_simulation.base_oid.clone(),
            snapshot_observed_at: snapshot.observed_at().clone(),
            merges_cleanly: evidence.merge_simulation.merges_cleanly,
        }),
        completion_mode: Some(evidence.completion_mode),
        changed_paths: Some(evidence.changed_paths.clone()),
    };
    let authority = decide_pull_request_merge(&snapshot, &input);
    if !authority.is_allowed() {
        let blockers = authority
            .blockers()
            .iter()
            .cloned()
            .map(AuthenticatedPullRequestMergeBlocker::Authority)
            .collect();
        return Ok(PullRequestMergePreflight::Blocked(Box::new(
            AuthenticatedPullRequestMergeOutcome::NotMerged {
                blockers,
                authority: Some(authority),
            },
        )));
    }

    Ok(PullRequestMergePreflight::Allowed(Box::new(
        AuthorizedPullRequestMerge {
            snapshot,
            approved_actor: approved_actor.expect("unblocked approval contains an actor"),
            authority,
        },
    )))
}

fn pull_request_merge_effect(
    effect_id: &str,
    plan_digest: &str,
    evidence: &AuthenticatedPullRequestMergeEvidence,
    authorized: &AuthorizedPullRequestMerge,
) -> Result<PullRequestMergeEffect> {
    let ground_truth_digest = stable_json_digest(&(
        "maco_authenticated_pull_request_merge_ground_truth_v1",
        &authorized.snapshot,
        &authorized.approved_actor,
        &authorized.authority,
        plan_digest,
    ))?;
    PullRequestMergeEffect::new(
        effect_id,
        authorized.snapshot.item().clone(),
        authorized.approved_actor.clone(),
        format!("sha256:{plan_digest}"),
        format!("sha256:{ground_truth_digest}"),
        evidence.completion_mode,
        PullRequestMergeAtomicBinding::from_snapshot(&authorized.snapshot),
    )
}

#[allow(clippy::too_many_arguments)]
fn complete_authenticated_pull_request_merge(
    wal: &mut EffectWal,
    plan_digest: &str,
    candidate: &ForgeItem,
    effect_id: &str,
    effect: PullRequestMergeEffect,
    authority: PullRequestMergeAuthorityDecision,
    receipt: PullRequestMergeReceipt,
    transport: &impl PullRequestMergeTransport,
    write_observed: bool,
) -> Result<AuthenticatedPullRequestMergeOutcome> {
    let verified = transport.verify_pull_request_merge(&effect, &receipt)?;
    let record = AuthenticatedPullRequestMergeRecord {
        version: AUTHENTICATED_PR_MERGE_VERSION,
        plan_digest: plan_digest.to_string(),
        candidate: candidate.clone(),
        effect: Some(effect.clone()),
        authority: Some(authority.clone()),
        receipt: Some(verified.clone()),
    };
    if write_observed {
        wal.observed(effect_id, &record)?;
    }
    let completed_receipt = transport
        .verify_pull_request_merge(&effect, &verified)
        .context("authenticated merge receipt changed before completion")?;
    let completed = AuthenticatedPullRequestMergeRecord {
        receipt: Some(completed_receipt.clone()),
        ..record
    };
    wal.completed(effect_id, &completed)?;
    Ok(AuthenticatedPullRequestMergeOutcome::Merged {
        authority,
        receipt: Box::new(completed_receipt),
    })
}

fn reconcile_authenticated_pull_request_merge(
    transport: &impl PullRequestMergeTransport,
    effect: &PullRequestMergeEffect,
) -> Result<PullRequestMergeReceipt> {
    let matches = transport
        .lookup_pull_request_merge(effect)
        .context("started pull-request merge lookup failed; blind provider retry is forbidden")?;
    if matches.len() != 1 {
        bail!(
            "started pull-request merge lookup found {} exact receipts; blind provider retry is forbidden",
            matches.len()
        );
    }
    transport.verify_pull_request_merge(effect, &matches[0])
}

fn latest_authenticated_pull_request_merge_record(
    wal: &EffectWal,
    effect_id: &str,
) -> Result<(EffectPhase, AuthenticatedPullRequestMergeRecord)> {
    let phase = wal
        .phase(effect_id)
        .context("authenticated pull-request merge ledger omitted its effect")?;
    let event = wal
        .events()
        .iter()
        .rev()
        .find(|event| event.effect_id == effect_id)
        .context("authenticated pull-request merge ledger omitted its latest event")?;
    let record: AuthenticatedPullRequestMergeRecord = serde_json::from_value(event.data.clone())
        .context("authenticated pull-request merge record is malformed")?;
    if event.phase != phase || record.version != AUTHENTICATED_PR_MERGE_VERSION {
        bail!("authenticated pull-request merge phase or version is inconsistent");
    }
    validate_external_digest(&record.plan_digest, "authenticated PR merge record digest")?;
    match phase {
        EffectPhase::Planned
            if record.effect.is_none()
                && record.authority.is_none()
                && record.receipt.is_none() => {}
        EffectPhase::Started
            if record.effect.is_some()
                && record
                    .authority
                    .as_ref()
                    .is_some_and(|value| value.is_allowed())
                && record.receipt.is_none() => {}
        EffectPhase::Observed | EffectPhase::Completed
            if record.effect.is_some()
                && record
                    .authority
                    .as_ref()
                    .is_some_and(|value| value.is_allowed())
                && record.receipt.is_some() =>
        {
            record
                .receipt
                .as_ref()
                .expect("checked receipt")
                .validate_for_effect(record.effect.as_ref().expect("checked effect"))?;
        }
        _ => bail!("authenticated pull-request merge record does not match its durable phase"),
    }
    Ok((phase, record))
}

fn current_timestamp_millis() -> Result<TimestampMillis> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_millis();
    Ok(TimestampMillis::from_millis(
        u64::try_from(millis).context("system clock milliseconds exceed u64")?,
    ))
}

const AUTHENTICATED_GITHUB_PAGE_SIZE: usize = 100;
const AUTHENTICATED_GITHUB_MAX_PAGES: usize = 64;
const GITHUB_REVIEW_THREADS_QUERY: &str = "query($owner:String!,$name:String!,$number:Int!,$after:String){repository(owner:$owner,name:$name){id nameWithOwner url pullRequest(number:$number){id number headRefOid baseRefOid reviewThreads(first:100,after:$after){nodes{id isResolved isOutdated comments(first:100){nodes{id fullDatabaseId url body createdAt author{login __typename ... on Node{id}}} pageInfo{hasNextPage endCursor}}} pageInfo{hasNextPage endCursor}}}}}";
const GITHUB_REVIEW_THREAD_COMMENTS_QUERY: &str = "query($threadId:ID!,$after:String){node(id:$threadId){... on PullRequestReviewThread{id isResolved isOutdated pullRequest{id number headRefOid baseRefOid repository{id nameWithOwner url}} comments(first:100,after:$after){nodes{id fullDatabaseId url body createdAt author{login __typename ... on Node{id}}} pageInfo{hasNextPage endCursor}}}}}";

/// Exact provider observation used by the inbox to mint the private merge
/// evidence capability. Every field comes from authenticated GitHub API
/// responses collected after the independent audit completed.
pub(crate) struct GithubPullRequestMergeGroundTruth {
    pub(crate) snapshot: PullRequestReviewSnapshot,
    pub(crate) source_updated_at: String,
    pub(crate) producer: ProducerFingerprint,
    pub(crate) producer_login: String,
    pub(crate) changed_paths: Vec<PathBuf>,
    pub(crate) merges_cleanly: bool,
    pub(crate) is_draft: bool,
    pub(crate) is_open: bool,
    pub(crate) same_repository_head: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct GithubApiActor {
    node_id: String,
    login: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GithubApiRepository {
    node_id: String,
    full_name: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GithubApiPullRef {
    sha: String,
    repo: Option<GithubApiRepository>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GithubApiPullRequest {
    node_id: String,
    number: u64,
    state: String,
    draft: bool,
    merged: bool,
    mergeable: Option<bool>,
    mergeable_state: String,
    changed_files: usize,
    commits: usize,
    merge_commit_sha: Option<String>,
    merged_at: Option<String>,
    merged_by: Option<GithubApiActor>,
    html_url: String,
    updated_at: String,
    user: GithubApiActor,
    head: GithubApiPullRef,
    base: GithubApiPullRef,
}

#[derive(Debug, Deserialize)]
struct GithubApiReview {
    id: u64,
    node_id: String,
    user: Option<GithubApiActor>,
    body: String,
    state: String,
    submitted_at: Option<String>,
    commit_id: String,
}

#[derive(Debug, Deserialize)]
struct GithubApiFile {
    filename: String,
}

#[derive(Debug, Deserialize)]
struct GithubApiCommitActor {
    node_id: String,
}

#[derive(Debug, Deserialize)]
struct GithubApiPullCommit {
    author: Option<GithubApiCommitActor>,
    committer: Option<GithubApiCommitActor>,
}

#[derive(Debug, Deserialize)]
struct GithubApiCheckApp {
    node_id: String,
    slug: String,
}

#[derive(Debug, Deserialize)]
struct GithubApiCheckRun {
    node_id: String,
    name: String,
    status: String,
    conclusion: Option<String>,
    head_sha: String,
    started_at: Option<String>,
    completed_at: Option<String>,
    app: Option<GithubApiCheckApp>,
}

#[derive(Debug, Deserialize)]
struct GithubApiCheckRunsPage {
    total_count: usize,
    check_runs: Vec<GithubApiCheckRun>,
}

#[derive(Debug, Deserialize)]
struct GithubApiStatus {
    node_id: String,
    context: String,
    state: String,
    updated_at: String,
    creator: Option<GithubApiActor>,
}

#[derive(Debug, Deserialize)]
struct GithubApiCommitReceipt {
    node_id: String,
    html_url: String,
    sha: String,
    commit: GithubApiCommitMessage,
}

#[derive(Debug, Deserialize)]
struct GithubApiCommitMessage {
    message: String,
}

#[derive(Debug, Deserialize)]
struct GithubApiMergeResponse {
    sha: Option<String>,
    merged: bool,
    message: String,
}

enum AuthenticatedGithubOperation {
    AuthenticatedActor,
    Repository,
    Issue {
        number: u64,
    },
    PullRequest {
        number: u64,
    },
    ItemComments {
        number: u64,
        page: usize,
    },
    ReviewThreads {
        number: u64,
        after: Option<String>,
    },
    ReviewThreadComments {
        thread_id: String,
        after: Option<String>,
    },
    Reviews {
        number: u64,
        page: usize,
    },
    Files {
        number: u64,
        page: usize,
    },
    Commits {
        number: u64,
        page: usize,
    },
    CheckRuns {
        head_oid: String,
        page: usize,
    },
    Statuses {
        head_oid: String,
        page: usize,
    },
    Commit {
        oid: String,
    },
    Merge {
        number: u64,
        expected_head_oid: String,
        effect_id: String,
        evidence_digest: String,
        ground_truth_digest: String,
    },
}

impl AuthenticatedGithubOperation {
    fn is_mutation(&self) -> bool {
        matches!(self, Self::Merge { .. })
    }

    fn command(&self, repository: &GithubRepositoryIdentity) -> Result<(Vec<OsString>, StdinMode)> {
        let base = format!("repos/{}/{}", repository.owner, repository.name);
        let get = |endpoint: String| {
            (
                ["api", "--method", "GET", endpoint.as_str()]
                    .into_iter()
                    .map(OsString::from)
                    .collect(),
                StdinMode::Null,
            )
        };
        Ok(match self {
            Self::AuthenticatedActor => get("user".to_string()),
            Self::Repository => get(base),
            Self::Issue { number } => {
                validate_authenticated_github_number(*number)?;
                get(format!("{base}/issues/{number}"))
            }
            Self::PullRequest { number } => {
                validate_authenticated_github_number(*number)?;
                get(format!("{base}/pulls/{number}"))
            }
            Self::ItemComments { number, page } => {
                validate_authenticated_github_number(*number)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/issues/{number}/comments?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&page={page}"
                ))
            }
            Self::ReviewThreads { number, after } => {
                validate_authenticated_github_number(*number)?;
                authenticated_github_graphql_command(
                    repository,
                    GITHUB_REVIEW_THREADS_QUERY,
                    Some(*number),
                    None,
                    after.as_deref(),
                )?
            }
            Self::ReviewThreadComments { thread_id, after } => {
                validate_authenticated_github_graphql_value(thread_id, "review thread id")?;
                authenticated_github_graphql_command(
                    repository,
                    GITHUB_REVIEW_THREAD_COMMENTS_QUERY,
                    None,
                    Some(thread_id),
                    after.as_deref(),
                )?
            }
            Self::Reviews { number, page } => {
                validate_authenticated_github_number(*number)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/pulls/{number}/reviews?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&page={page}"
                ))
            }
            Self::Files { number, page } => {
                validate_authenticated_github_number(*number)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/pulls/{number}/files?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&page={page}"
                ))
            }
            Self::Commits { number, page } => {
                validate_authenticated_github_number(*number)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/pulls/{number}/commits?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&page={page}"
                ))
            }
            Self::CheckRuns { head_oid, page } => {
                validate_authenticated_github_oid(head_oid)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/commits/{head_oid}/check-runs?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&filter=latest&page={page}"
                ))
            }
            Self::Statuses { head_oid, page } => {
                validate_authenticated_github_oid(head_oid)?;
                validate_authenticated_github_page(*page)?;
                get(format!(
                    "{base}/commits/{head_oid}/statuses?per_page={AUTHENTICATED_GITHUB_PAGE_SIZE}&page={page}"
                ))
            }
            Self::Commit { oid } => {
                validate_authenticated_github_oid(oid)?;
                get(format!("{base}/commits/{oid}"))
            }
            Self::Merge {
                number,
                expected_head_oid,
                effect_id,
                evidence_digest,
                ground_truth_digest,
            } => {
                validate_authenticated_github_number(*number)?;
                validate_authenticated_github_oid(expected_head_oid)?;
                validate_external_digest(
                    effect_id
                        .strip_prefix("merge:")
                        .context("authenticated merge effect id omitted its fixed prefix")?,
                    "authenticated GitHub merge effect id",
                )?;
                validate_external_digest(
                    evidence_digest
                        .strip_prefix("sha256:")
                        .context("authenticated merge evidence digest omitted its prefix")?,
                    "authenticated GitHub merge evidence digest",
                )?;
                validate_external_digest(
                    ground_truth_digest
                        .strip_prefix("sha256:")
                        .context("authenticated merge ground-truth digest omitted its prefix")?,
                    "authenticated GitHub merge ground-truth digest",
                )?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "sha": expected_head_oid,
                    "merge_method": "merge",
                    "commit_title": "maco authenticated merge",
                    "commit_message": authenticated_github_merge_marker(
                        effect_id,
                        evidence_digest,
                        ground_truth_digest,
                    ),
                }))
                .context("serialize authenticated GitHub compare-and-swap merge")?;
                let endpoint = format!("{base}/pulls/{number}/merge");
                (
                    vec![
                        OsString::from("api"),
                        OsString::from("--method"),
                        OsString::from("PUT"),
                        OsString::from(endpoint),
                        OsString::from("--input"),
                        OsString::from("-"),
                    ],
                    StdinMode::Bytes(body),
                )
            }
        })
    }
}

fn validate_authenticated_github_graphql_value(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 1024
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'/' | b'+' | b'=')
        })
    {
        bail!("{label} was not a bounded GitHub GraphQL identity or cursor");
    }
    Ok(())
}

fn authenticated_github_graphql_command(
    repository: &GithubRepositoryIdentity,
    query: &'static str,
    number: Option<u64>,
    thread_id: Option<&str>,
    after: Option<&str>,
) -> Result<(Vec<OsString>, StdinMode)> {
    if query != GITHUB_REVIEW_THREADS_QUERY && query != GITHUB_REVIEW_THREAD_COMMENTS_QUERY {
        bail!("GitHub GraphQL document was outside the fixed observation set");
    }
    let mut args = vec![
        OsString::from("api"),
        OsString::from("graphql"),
        OsString::from("-f"),
        OsString::from(format!("query={query}")),
    ];
    if let Some(number) = number {
        validate_authenticated_github_number(number)?;
        args.extend([
            OsString::from("-f"),
            OsString::from(format!("owner={}", repository.owner)),
        ]);
        args.extend([
            OsString::from("-f"),
            OsString::from(format!("name={}", repository.name)),
        ]);
        args.extend([
            OsString::from("-F"),
            OsString::from(format!("number={number}")),
        ]);
    }
    if let Some(thread_id) = thread_id {
        validate_authenticated_github_graphql_value(thread_id, "review thread id")?;
        args.extend([
            OsString::from("-f"),
            OsString::from(format!("threadId={thread_id}")),
        ]);
    }
    if let Some(after) = after {
        validate_authenticated_github_graphql_value(after, "review cursor")?;
        args.extend([
            OsString::from("-f"),
            OsString::from(format!("after={after}")),
        ]);
    }
    Ok((args, StdinMode::Null))
}

fn validate_authenticated_github_number(number: u64) -> Result<()> {
    if number == 0 {
        bail!("authenticated GitHub pull-request number must be positive");
    }
    Ok(())
}

fn validate_authenticated_github_page(page: usize) -> Result<()> {
    if !(1..=AUTHENTICATED_GITHUB_MAX_PAGES).contains(&page) {
        bail!("authenticated GitHub page was outside its finite bound");
    }
    Ok(())
}

fn validate_authenticated_github_oid(oid: &str) -> Result<()> {
    if !matches!(oid.len(), 40 | 64)
        || !oid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("authenticated GitHub operation requires an exact lowercase Git OID");
    }
    Ok(())
}

fn authenticated_github_merge_marker(
    effect_id: &str,
    evidence_digest: &str,
    ground_truth_digest: &str,
) -> String {
    format!(
        "MACO authenticated effect: {effect_id}\nEvidence: {evidence_digest}\nGround truth: {ground_truth_digest}"
    )
}

impl GhCommandContext {
    fn run_authenticated_pull_request_operation(
        mut self,
        label: &str,
        operation: AuthenticatedGithubOperation,
    ) -> Result<merge::RequiredCommandOutput> {
        let execution = (|| {
            let actor_binding = if operation.is_mutation() {
                let binding = capture_approved_github_actor_binding(&self.source_config_path)?;
                let actual = self.authenticated_github_actor()?;
                if actual != binding.login {
                    bail!(
                        "authenticated GitHub actor does not exactly match the approved repository login"
                    );
                }
                verify_private_config_files(std::slice::from_ref(&binding.source_config)).context(
                    "repository-local approved GitHub login changed after actor verification",
                )?;
                Some(binding)
            } else {
                None
            };
            let output = self.run_authenticated_pull_request_operation_inner(label, &operation)?;
            if let Some(binding) = &actor_binding {
                verify_private_config_files(std::slice::from_ref(&binding.source_config)).context(
                    "repository-local approved GitHub login changed during the merge operation",
                )?;
            }
            Ok(output)
        })();
        self.finish(execution)
    }

    fn authenticated_approved_github_actor(mut self) -> Result<ForgeActor> {
        let execution = (|| {
            let binding = capture_approved_github_actor_binding(&self.source_config_path)?;
            let output = self.run_authenticated_pull_request_operation_inner(
                "gh authenticated merge actor",
                &AuthenticatedGithubOperation::AuthenticatedActor,
            )?;
            let stdout = required_command_stdout(output, "gh authenticated merge actor")?;
            let actual: GithubApiActor =
                parse_authenticated_github_json(&stdout, "GitHub authenticated merge actor")?;
            if actual.login != binding.login {
                bail!(
                    "authenticated GitHub actor does not exactly match the approved repository login"
                );
            }
            let actual = github_api_actor(&actual)?;
            verify_private_config_files(std::slice::from_ref(&binding.source_config)).context(
                "repository-local approved GitHub login changed after actor verification",
            )?;
            Ok(actual)
        })();
        let cleanup = self.close();
        match (execution, cleanup) {
            (Ok(actor), Ok(())) => Ok(actor),
            (Err(error), Ok(())) => Err(error),
            (Ok(_), Err(error)) => Err(error
                .context("GitHub actor guard succeeded but private token runtime cleanup failed")),
            (Err(error), Err(cleanup)) => Err(anyhow::anyhow!(
                "{error:#}; gh private token runtime cleanup also failed: {cleanup:#}"
            )),
        }
    }

    fn run_authenticated_pull_request_operation_inner(
        &self,
        label: &str,
        operation: &AuthenticatedGithubOperation,
    ) -> Result<merge::RequiredCommandOutput> {
        self.state_binding.verify()?;
        self.runtime_directory
            .verify_identity()
            .context("private gh runtime changed before authenticated PR operation")?;
        verify_private_config_files(&self.config_files)?;
        validate_gh_environment(&self.environment, self.runtime_directory.path())?;
        let (args, stdin) = operation.command(&self.repository)?;
        let output = merge::run_required_network_direct(
            label,
            merge::resolve_trusted_executable("gh")?,
            args,
            self.runtime_directory.path(),
            self.environment.clone(),
            stdin,
            merge::NETWORK_PROCESS_TIMEOUT,
            GH_CAPTURE_LIMIT_BYTES,
            GH_STDIN_LIMIT_BYTES,
            self.profile.clone(),
        )
        .map_err(|error| {
            let mut message = format!("{error:#}");
            for private in [self.token.as_str(), self.token.basic_str()]
                .into_iter()
                .flatten()
            {
                message = message.replace(private, "<redacted:network-token>");
            }
            anyhow::anyhow!(message)
        })?;
        self.runtime_directory
            .verify_identity()
            .context("private gh runtime changed during authenticated PR operation")?;
        self.state_binding.verify()?;
        verify_private_config_files(&self.config_files)?;
        let mut output = output;
        redact_private_bytes(&mut output.stdout, &self.token.bytes);
        redact_private_bytes(&mut output.stderr, &self.token.bytes);
        redact_private_bytes(&mut output.stdout, &self.token.basic);
        redact_private_bytes(&mut output.stderr, &self.token.basic);
        Ok(output)
    }

    /// Run one finite coordination-journal GitHub operation with the same
    /// authenticated capture/redaction path as other publication gh effects.
    pub(crate) fn run_coordination_github(
        mut self,
        label: &str,
        args: Vec<OsString>,
        stdin: StdinMode,
        approved_mutation: bool,
    ) -> Result<merge::RequiredCommandOutput> {
        let execution = (|| {
            let actor_binding = if approved_mutation {
                let binding = capture_approved_github_actor_binding(&self.source_config_path)?;
                let actual = self.authenticated_github_actor()?;
                if actual != binding.login {
                    bail!(
                        "authenticated GitHub actor does not exactly match the approved repository login"
                    );
                }
                verify_private_config_files(std::slice::from_ref(&binding.source_config)).context(
                    "repository-local approved GitHub login changed after actor verification",
                )?;
                Some(binding)
            } else {
                None
            };
            self.runtime_directory
                .verify_identity()
                .context("private gh runtime changed before coordination journal operation")?;
            self.state_binding.verify()?;
            verify_private_config_files(&self.config_files)?;
            validate_gh_environment(&self.environment, self.runtime_directory.path())?;
            let output = merge::run_required_network_direct(
                label,
                merge::resolve_trusted_executable("gh")?,
                args,
                self.runtime_directory.path(),
                self.environment.clone(),
                stdin,
                merge::NETWORK_PROCESS_TIMEOUT,
                GH_CAPTURE_LIMIT_BYTES,
                GH_STDIN_LIMIT_BYTES,
                self.profile.clone(),
            )
            .map_err(|error| {
                let mut message = format!("{error:#}");
                for private in [self.token.as_str(), self.token.basic_str()]
                    .into_iter()
                    .flatten()
                {
                    message = message.replace(private, "<redacted:network-token>");
                }
                anyhow::anyhow!(message)
            })?;
            self.runtime_directory
                .verify_identity()
                .context("private gh runtime changed during coordination journal operation")?;
            self.state_binding.verify()?;
            verify_private_config_files(&self.config_files)?;
            if let Some(binding) = &actor_binding {
                verify_private_config_files(std::slice::from_ref(&binding.source_config)).context(
                    "repository-local approved GitHub login changed during coordination journal operation",
                )?;
            }
            let mut output = output;
            redact_private_bytes(&mut output.stdout, &self.token.bytes);
            redact_private_bytes(&mut output.stderr, &self.token.bytes);
            redact_private_bytes(&mut output.stdout, &self.token.basic);
            redact_private_bytes(&mut output.stderr, &self.token.basic);
            Ok(output)
        })();
        self.finish(execution)
    }
}

struct GithubPullRequestMergeTransport {
    repo: PathBuf,
    repository: GithubRepositoryIdentity,
}

impl GithubPullRequestMergeTransport {
    fn new(repo: &Path, repository_selector: &str) -> Result<Self> {
        Ok(Self {
            repo: repo.to_path_buf(),
            repository: github_repository_identity_from_selector(repository_selector)?,
        })
    }

    /// Static GitHub merge-mutation capability. The compare-and-swap body binds
    /// HEAD only; review, thread, and required-check sets cannot join that
    /// mutation. This method performs no I/O.
    fn pull_request_merge_atomic_support(&self) -> PullRequestMergeAtomicSupport {
        let _host = self.repository.host.as_str();
        PullRequestMergeAtomicSupport::github_head_oid_only()
    }

    fn json(&self, label: &str, operation: AuthenticatedGithubOperation) -> Result<String> {
        let context = GhCommandContext::create(&self.repo, &self.repository)?;
        let output = context.run_authenticated_pull_request_operation(label, operation)?;
        required_command_stdout(output, label)
    }

    fn approved_merge_actor(&self) -> Result<ForgeActor> {
        GhCommandContext::create(&self.repo, &self.repository)?
            .authenticated_approved_github_actor()
    }

    fn collect_array_pages<T: serde::de::DeserializeOwned>(
        &self,
        label: &str,
        expected_count: Option<usize>,
        mut operation: impl FnMut(usize) -> AuthenticatedGithubOperation,
    ) -> Result<Vec<T>> {
        let maximum = AUTHENTICATED_GITHUB_PAGE_SIZE
            .checked_mul(AUTHENTICATED_GITHUB_MAX_PAGES)
            .context("authenticated GitHub pagination capacity overflowed")?;
        if expected_count.is_some_and(|count| count > maximum) {
            bail!("{label} provider total exceeded its finite pagination bound");
        }
        let mut result = Vec::new();
        let mut page_lengths = Vec::new();
        for page in 1..=AUTHENTICATED_GITHUB_MAX_PAGES {
            let page_items: Vec<T> = parse_authenticated_github_json(
                &self.json(&format!("{label} page {page}"), operation(page))?,
                label,
            )?;
            let page_len = page_items.len();
            if page_len > AUTHENTICATED_GITHUB_PAGE_SIZE {
                bail!("{label} returned an oversized provider page");
            }
            page_lengths.push(page_len);
            result.extend(page_items);
            match expected_count {
                Some(expected) if result.len() == expected => {
                    validate_authenticated_github_page_shape(page_lengths, label)?;
                    return Ok(result);
                }
                Some(expected) if result.len() > expected => {
                    bail!("{label} returned more entries than its provider total");
                }
                Some(_) if page_len < AUTHENTICATED_GITHUB_PAGE_SIZE => {
                    bail!("{label} pagination ended before its provider total");
                }
                None if page_len < AUTHENTICATED_GITHUB_PAGE_SIZE => {
                    validate_authenticated_github_page_shape(page_lengths, label)?;
                    return Ok(result);
                }
                _ => {}
            }
        }
        bail!("{label} pagination exceeded its finite page bound")
    }

    fn collect_check_run_pages(&self, head_oid: &str) -> Result<Vec<GithubApiCheckRun>> {
        let label = "GitHub pull-request check runs";
        let maximum = AUTHENTICATED_GITHUB_PAGE_SIZE
            .checked_mul(AUTHENTICATED_GITHUB_MAX_PAGES)
            .context("authenticated GitHub check-run pagination capacity overflowed")?;
        let mut total = None;
        let mut result = Vec::new();
        let mut page_lengths = Vec::new();
        for page in 1..=AUTHENTICATED_GITHUB_MAX_PAGES {
            let response: GithubApiCheckRunsPage = parse_authenticated_github_json(
                &self.json(
                    &format!("{label} page {page}"),
                    AuthenticatedGithubOperation::CheckRuns {
                        head_oid: head_oid.to_string(),
                        page,
                    },
                )?,
                label,
            )?;
            if response.total_count > maximum {
                bail!("{label} provider total exceeded its finite pagination bound");
            }
            if total
                .replace(response.total_count)
                .is_some_and(|observed| observed != response.total_count)
            {
                bail!("{label} provider total changed during pagination");
            }
            let page_len = response.check_runs.len();
            if page_len > AUTHENTICATED_GITHUB_PAGE_SIZE {
                bail!("{label} returned an oversized provider page");
            }
            page_lengths.push(page_len);
            result.extend(response.check_runs);
            let expected = response.total_count;
            if result.len() == expected {
                validate_authenticated_github_page_shape(page_lengths, label)?;
                return Ok(result);
            }
            if result.len() > expected || page_len < AUTHENTICATED_GITHUB_PAGE_SIZE {
                bail!("{label} pagination was incomplete or exceeded its provider total");
            }
        }
        bail!("{label} pagination exceeded its finite page bound")
    }

    fn observe_number(&self, number: u64) -> Result<GithubPullRequestMergeGroundTruth> {
        let pull: GithubApiPullRequest = parse_authenticated_github_json(
            &self.json(
                "gh authenticated pull-request observation",
                AuthenticatedGithubOperation::PullRequest { number },
            )?,
            "GitHub pull-request observation",
        )?;
        self.validate_pull_request_repository(&pull, number)?;
        validate_authenticated_github_oid(&pull.head.sha)?;
        validate_authenticated_github_oid(&pull.base.sha)?;

        let reviews: Vec<GithubApiReview> =
            self.collect_array_pages("GitHub pull-request reviews", None, |page| {
                AuthenticatedGithubOperation::Reviews { number, page }
            })?;
        let files: Vec<GithubApiFile> = self.collect_array_pages(
            "GitHub pull-request files",
            Some(pull.changed_files),
            |page| AuthenticatedGithubOperation::Files { number, page },
        )?;
        let commits: Vec<GithubApiPullCommit> =
            self.collect_array_pages("GitHub pull-request commits", Some(pull.commits), |page| {
                AuthenticatedGithubOperation::Commits { number, page }
            })?;
        let check_runs = self.collect_check_run_pages(&pull.head.sha)?;
        let statuses: Vec<GithubApiStatus> =
            self.collect_array_pages("GitHub pull-request commit statuses", None, |page| {
                AuthenticatedGithubOperation::Statuses {
                    head_oid: pull.head.sha.clone(),
                    page,
                }
            })?;

        let confirmed: GithubApiPullRequest = parse_authenticated_github_json(
            &self.json(
                "gh authenticated pull-request confirmation",
                AuthenticatedGithubOperation::PullRequest { number },
            )?,
            "GitHub pull-request confirmation",
        )?;
        self.validate_pull_request_repository(&confirmed, number)?;
        if confirmed != pull {
            bail!("GitHub pull-request identity or merge state changed during observation");
        }

        self.ground_truth_from_api(pull, reviews, files, commits, check_runs, statuses)
    }

    fn validate_pull_request_repository(
        &self,
        pull: &GithubApiPullRequest,
        expected_number: u64,
    ) -> Result<()> {
        if pull.number != expected_number {
            bail!("GitHub returned a different pull-request number");
        }
        validate_github_receipt_url(&pull.html_url, &self.repository, expected_number)?;
        let expected = format!("{}/{}", self.repository.owner, self.repository.name);
        let base = pull
            .base
            .repo
            .as_ref()
            .context("GitHub pull request omitted its base repository")?;
        if base.full_name.to_ascii_lowercase() != expected {
            bail!("GitHub pull request base repository changed or was untrusted");
        }
        Ok(())
    }

    fn ground_truth_from_api(
        &self,
        pull: GithubApiPullRequest,
        reviews: Vec<GithubApiReview>,
        files: Vec<GithubApiFile>,
        commits: Vec<GithubApiPullCommit>,
        check_runs: Vec<GithubApiCheckRun>,
        statuses: Vec<GithubApiStatus>,
    ) -> Result<GithubPullRequestMergeGroundTruth> {
        if files.len() != pull.changed_files {
            bail!(
                "GitHub changed-file pagination was incomplete: observed {}, provider reported {}",
                files.len(),
                pull.changed_files
            );
        }
        if commits.len() != pull.commits {
            bail!(
                "GitHub pull-request commit pagination was incomplete: observed {}, provider reported {}",
                commits.len(),
                pull.commits
            );
        }
        if files.is_empty() {
            bail!("GitHub pull request has no provider-observed changed paths");
        }
        if commits.is_empty() {
            bail!("GitHub pull request has no provider-observed commits");
        }
        let base_repository = pull
            .base
            .repo
            .as_ref()
            .context("GitHub pull request omitted its base repository")?;
        let locator = format!(
            "{}/{}",
            self.repository.host,
            base_repository.full_name.to_ascii_lowercase()
        );
        let repository = ForgeRepository::new(
            "github",
            locator,
            github_node_object_id(ProviderObjectKind::Repository, &base_repository.node_id)?,
        )?;
        let item = ForgeItem::new(
            repository,
            ForgeItemKind::PullRequest,
            pull.number,
            github_node_object_id(ProviderObjectKind::Item, &pull.node_id)?,
            format!("github-pr-{}-{}", pull.number, pull.head.sha),
            Some(pull.head.sha.clone()),
            Some(pull.base.sha.clone()),
        )?;
        let producer_actor = github_api_actor(&pull.user)?;

        let mut observed_at = ForgeTimestamp::new(&pull.updated_at)?;
        let mut forge_reviews = Vec::new();
        let mut review_ids = BTreeSet::new();
        let mut review_sequences = BTreeSet::new();
        for review in reviews {
            if review.commit_id != pull.head.sha {
                continue;
            }
            if review.id == 0
                || !review_ids.insert(review.node_id.clone())
                || !review_sequences.insert(review.id)
            {
                bail!("GitHub returned a zero or duplicate pull-request review identity");
            }
            let submitted_at = review.submitted_at.context(
                "GitHub returned an unsubmitted review for the current pull-request head",
            )?;
            let timestamp = ForgeTimestamp::new(submitted_at)?;
            observed_at = observed_at.max(timestamp.clone());
            let actor = github_api_actor(
                review
                    .user
                    .as_ref()
                    .context("GitHub pull-request review omitted its author")?,
            )?;
            forge_reviews.push(SequencedGithubReview {
                sequence: review.id,
                review: ForgeReview::new(
                    github_node_object_id(ProviderObjectKind::Review, &review.node_id)?,
                    actor,
                    github_review_state(&review.state)?,
                    review.body,
                    timestamp,
                    &review.commit_id,
                )?,
            });
        }
        let forge_reviews = latest_effective_github_reviews(forge_reviews);

        let mut forge_checks = Vec::new();
        for check in check_runs {
            if check.head_sha != pull.head.sha {
                bail!("GitHub returned a check run for a different pull-request head");
            }
            let timestamp_text = check
                .completed_at
                .as_deref()
                .or(check.started_at.as_deref())
                .unwrap_or(&pull.updated_at);
            let timestamp = ForgeTimestamp::new(timestamp_text)?;
            observed_at = observed_at.max(timestamp.clone());
            let app = check
                .app
                .as_ref()
                .context("GitHub check run omitted its authenticated application actor")?;
            let actor = ForgeActor::new(
                "github",
                github_node_object_id(ProviderObjectKind::Actor, &app.node_id)?,
                app.slug.to_ascii_lowercase(),
                ReportedActorKind::Bot,
            )?;
            let (status, conclusion) =
                github_check_state(&check.status, check.conclusion.as_deref())?;
            forge_checks.push(ForgeCheck::new(
                github_node_object_id(ProviderObjectKind::Check, &check.node_id)?,
                actor,
                check.name,
                status,
                conclusion,
                &pull.head.sha,
                timestamp,
            )?);
        }

        // The statuses endpoint returns newest first. Retain exactly the newest
        // provider status for each context and reject contradictory timestamps.
        for status in latest_github_statuses(statuses)? {
            let timestamp = ForgeTimestamp::new(&status.updated_at)?;
            observed_at = observed_at.max(timestamp.clone());
            let creator = status
                .creator
                .as_ref()
                .context("GitHub commit status omitted its authenticated creator")?;
            let actor = github_api_actor(creator)?;
            let (check_status, conclusion) = github_commit_status_state(&status.state)?;
            forge_checks.push(ForgeCheck::new(
                github_node_object_id(ProviderObjectKind::Check, &status.node_id)?,
                actor,
                status.context,
                check_status,
                conclusion,
                &pull.head.sha,
                timestamp,
            )?);
        }
        forge_checks.sort_by(|left, right| {
            left.name().cmp(right.name()).then_with(|| {
                left.provider_check_id()
                    .stable_id()
                    .cmp(right.provider_check_id().stable_id())
            })
        });

        let snapshot = PullRequestReviewSnapshot::new(
            item,
            observed_at,
            forge_reviews,
            Vec::new(),
            forge_checks,
        )?;
        let mut changed_paths = files
            .into_iter()
            .map(|file| {
                normalize_repo_relative_path(Path::new(&file.filename)).with_context(|| {
                    format!("GitHub returned an invalid changed path {}", file.filename)
                })
            })
            .collect::<Result<Vec<_>>>()?;
        changed_paths.sort();
        if changed_paths.windows(2).any(|pair| pair[0] == pair[1]) {
            bail!("GitHub returned duplicate changed paths");
        }

        let mut commit_authors = Vec::with_capacity(commits.len().saturating_add(1));
        let mut commit_committers = Vec::with_capacity(commits.len().saturating_add(1));
        for commit in commits {
            let author = commit
                .author
                .context("GitHub PR commit omitted its authenticated author identity")?
                .node_id;
            let committer = commit
                .committer
                .context("GitHub PR commit omitted its authenticated committer identity")?
                .node_id;
            commit_authors.push(
                github_node_object_id(ProviderObjectKind::Actor, &author)?
                    .stable_id()
                    .to_string(),
            );
            commit_committers.push(
                github_node_object_id(ProviderObjectKind::Actor, &committer)?
                    .stable_id()
                    .to_string(),
            );
        }
        commit_authors.push(producer_actor.provider_actor_id().stable_id().to_string());
        commit_committers.push(producer_actor.provider_actor_id().stable_id().to_string());
        commit_authors.sort();
        commit_authors.dedup();
        commit_committers.sort();
        commit_committers.dedup();
        let producer = ProducerFingerprint {
            actor: crate::optimizer::merge_authority::MergeActor {
                agent: crate::optimizer::merge_authority::AgentIdentity {
                    stable_id: producer_actor.provider_actor_id().stable_id().to_string(),
                },
                session: crate::optimizer::merge_authority::SessionId {
                    id: format!("github-pr-head:{}", pull.head.sha),
                },
                model_label: "github-pr-producer".to_string(),
            },
            commit_authors,
            commit_committers,
        };
        let expected_repository = format!("{}/{}", self.repository.owner, self.repository.name);
        let same_repository_head = github_same_repository_head(
            pull.head.repo.as_ref(),
            base_repository,
            &expected_repository,
        );
        Ok(GithubPullRequestMergeGroundTruth {
            snapshot,
            source_updated_at: pull.updated_at,
            producer,
            producer_login: pull.user.login.to_ascii_lowercase(),
            changed_paths,
            merges_cleanly: pull.mergeable == Some(true)
                && pull.mergeable_state.eq_ignore_ascii_case("clean"),
            is_draft: pull.draft,
            is_open: pull.state.eq_ignore_ascii_case("open") && !pull.merged,
            same_repository_head,
        })
    }

    fn lookup_receipt(
        &self,
        effect: &PullRequestMergeEffect,
    ) -> Result<Vec<PullRequestMergeReceipt>> {
        let pull: GithubApiPullRequest = parse_authenticated_github_json(
            &self.json(
                "gh authenticated merge reconciliation",
                AuthenticatedGithubOperation::PullRequest {
                    number: effect.item().number(),
                },
            )?,
            "GitHub merge reconciliation",
        )?;
        self.validate_pull_request_repository(&pull, effect.item().number())?;
        let base_repository = pull
            .base
            .repo
            .as_ref()
            .context("GitHub merge reconciliation omitted its base repository")?;
        if github_node_object_id(ProviderObjectKind::Repository, &base_repository.node_id)?
            != *effect.item().repository().provider_repository_id()
            || github_node_object_id(ProviderObjectKind::Item, &pull.node_id)?
                != *effect.item().provider_item_id()
        {
            bail!("GitHub merge reconciliation returned a different provider PR identity");
        }
        if !pull.merged {
            return Ok(Vec::new());
        }
        if pull.head.sha != effect.item().head_oid().unwrap_or_default() {
            bail!("merged GitHub pull request no longer binds the authorized head");
        }
        let actual_actor = self.approved_merge_actor()?;
        let merged_by = pull
            .merged_by
            .as_ref()
            .context("merged GitHub pull request omitted its authenticated merge actor")?;
        let merged_by = github_api_actor(merged_by)?;
        if merged_by != actual_actor {
            bail!("merged GitHub pull request was completed by a different actor");
        }
        let merged_oid = pull
            .merge_commit_sha
            .as_deref()
            .context("merged GitHub pull request omitted its merge commit")?;
        validate_authenticated_github_oid(merged_oid)?;
        let commit: GithubApiCommitReceipt = parse_authenticated_github_json(
            &self.json(
                "gh authenticated merge commit receipt",
                AuthenticatedGithubOperation::Commit {
                    oid: merged_oid.to_string(),
                },
            )?,
            "GitHub merge commit receipt",
        )?;
        if commit.sha != merged_oid {
            bail!("GitHub returned a different merge commit during receipt verification");
        }
        let expected_message = format!(
            "maco authenticated merge\n\n{}",
            authenticated_github_merge_marker(
                effect.effect_id(),
                effect.evidence_digest(),
                effect.ground_truth_digest(),
            )
        );
        if commit.commit.message != expected_message {
            bail!("merged GitHub commit did not contain the exact authenticated effect marker");
        }
        let expected_commit_url = format!(
            "https://{}/{}/{}/commit/{merged_oid}",
            self.repository.host, self.repository.owner, self.repository.name
        );
        if commit.html_url != expected_commit_url {
            bail!("GitHub merge commit receipt URL did not match the bound repository and OID");
        }
        let receipt = PullRequestMergeReceipt::new(
            effect.effect_id().to_string(),
            effect.item().clone(),
            effect.approved_actor().clone(),
            effect.evidence_digest().to_string(),
            effect.ground_truth_digest().to_string(),
            effect.completion_mode(),
            github_node_object_id(ProviderObjectKind::Merge, &commit.node_id)?,
            merged_oid,
            commit.html_url,
            ForgeTimestamp::new(
                pull.merged_at
                    .context("merged GitHub pull request omitted merged_at")?,
            )?,
        )?;
        Ok(vec![receipt])
    }
}

impl PullRequestMergeTransport for GithubPullRequestMergeTransport {
    fn pull_request_merge_atomic_support(&self) -> PullRequestMergeAtomicSupport {
        GithubPullRequestMergeTransport::pull_request_merge_atomic_support(self)
    }

    fn observe_pull_request_for_merge(
        &self,
        candidate: &ForgeItem,
    ) -> Result<PullRequestReviewSnapshot> {
        let truth = self.observe_number(candidate.number())?;
        if truth.is_draft || !truth.is_open || !truth.same_repository_head || !truth.merges_cleanly
        {
            bail!(
                "GitHub pull request is draft, closed, forked, protected, conflicted, or not cleanly mergeable"
            );
        }
        if truth.snapshot.item() != candidate {
            bail!("GitHub returned a different exact pull-request candidate");
        }
        Ok(truth.snapshot)
    }

    fn lookup_pull_request_merge(
        &self,
        effect: &PullRequestMergeEffect,
    ) -> Result<Vec<PullRequestMergeReceipt>> {
        effect.validate()?;
        self.lookup_receipt(effect)
    }

    fn execute_pull_request_merge(
        &self,
        effect: &PullRequestMergeEffect,
    ) -> Result<PullRequestMergeReceipt> {
        effect.validate()?;
        if effect.completion_mode()
            != crate::optimizer::merge_authority::CompletionMode::MergeCommit
        {
            bail!("production GitHub transport permits only a merge-commit completion mode");
        }
        let response: GithubApiMergeResponse = parse_authenticated_github_json(
            &self.json(
                "gh authenticated compare-and-swap merge",
                AuthenticatedGithubOperation::Merge {
                    number: effect.item().number(),
                    expected_head_oid: effect
                        .item()
                        .head_oid()
                        .context("authenticated merge effect omitted its expected head")?
                        .to_string(),
                    effect_id: effect.effect_id().to_string(),
                    evidence_digest: effect.evidence_digest().to_string(),
                    ground_truth_digest: effect.ground_truth_digest().to_string(),
                },
            )?,
            "GitHub compare-and-swap merge response",
        )?;
        if !response.merged {
            bail!(
                "GitHub refused the compare-and-swap merge: {}",
                response.message
            );
        }
        let response_oid = response
            .sha
            .as_deref()
            .context("GitHub merge response omitted its merge commit")?;
        validate_authenticated_github_oid(response_oid)?;
        let receipts = self.lookup_receipt(effect)?;
        if receipts.len() != 1 || receipts[0].merged_oid() != response_oid {
            bail!("GitHub merge response could not be reconciled to one verified provider receipt");
        }
        Ok(receipts.into_iter().next().expect("checked one receipt"))
    }

    fn verify_pull_request_merge(
        &self,
        effect: &PullRequestMergeEffect,
        receipt: &PullRequestMergeReceipt,
    ) -> Result<PullRequestMergeReceipt> {
        receipt.validate_for_effect(effect)?;
        let receipts = self.lookup_receipt(effect)?;
        if receipts.as_slice() != [receipt.clone()] {
            bail!("GitHub merge receipt was missing, duplicated, or changed");
        }
        Ok(receipt.clone())
    }
}

fn parse_authenticated_github_json<T: serde::de::DeserializeOwned>(
    stdout: &str,
    label: &str,
) -> Result<T> {
    if stdout.len() > GH_CAPTURE_LIMIT_BYTES {
        bail!("{label} exceeded its authenticated response bound");
    }
    serde_json::from_str(stdout).with_context(|| format!("{label} was not strict JSON"))
}

fn validate_authenticated_github_page_shape(
    page_lengths: impl IntoIterator<Item = usize>,
    label: &str,
) -> Result<()> {
    let page_lengths = page_lengths.into_iter().collect::<Vec<_>>();
    if page_lengths.is_empty() || page_lengths.len() > AUTHENTICATED_GITHUB_MAX_PAGES {
        bail!("{label} pagination was empty, incomplete, or exceeded its finite bound");
    }
    if page_lengths
        .iter()
        .any(|length| *length > AUTHENTICATED_GITHUB_PAGE_SIZE)
    {
        bail!("{label} returned an oversized provider page");
    }
    if page_lengths.len() > 1
        && (page_lengths.last() == Some(&0)
            || page_lengths[..page_lengths.len() - 1]
                .iter()
                .any(|length| *length != AUTHENTICATED_GITHUB_PAGE_SIZE))
    {
        bail!("{label} pagination contained an incomplete non-final or empty final page");
    }
    Ok(())
}

struct SequencedGithubReview {
    sequence: u64,
    review: ForgeReview,
}

fn latest_effective_github_reviews(reviews: Vec<SequencedGithubReview>) -> Vec<ForgeReview> {
    let mut latest = BTreeMap::<ProviderObjectId, SequencedGithubReview>::new();
    for candidate in reviews {
        let actor = candidate.review.author().provider_actor_id().clone();
        match latest.entry(actor) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let current = entry.get();
                let candidate_decisive = github_review_state_is_decisive(candidate.review.state());
                let current_decisive = github_review_state_is_decisive(current.review.state());
                let candidate_is_later = (candidate.review.submitted_at(), candidate.sequence)
                    > (current.review.submitted_at(), current.sequence);
                if (candidate_decisive && !current_decisive)
                    || (candidate_decisive == current_decisive && candidate_is_later)
                {
                    entry.insert(candidate);
                }
            }
        }
    }
    let mut reviews = latest
        .into_values()
        .map(|entry| entry.review)
        .collect::<Vec<_>>();
    reviews.sort_by(|left, right| {
        left.author()
            .provider_actor_id()
            .cmp(right.author().provider_actor_id())
            .then_with(|| left.provider_review_id().cmp(right.provider_review_id()))
    });
    reviews
}

fn github_review_state_is_decisive(state: ForgeReviewState) -> bool {
    matches!(
        state,
        ForgeReviewState::Approved
            | ForgeReviewState::ChangesRequested
            | ForgeReviewState::Dismissed
    )
}

fn latest_github_statuses(statuses: Vec<GithubApiStatus>) -> Result<Vec<GithubApiStatus>> {
    let mut latest = BTreeMap::<String, GithubApiStatus>::new();
    for status in statuses {
        match latest.entry(status.context.clone()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(status);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if status.updated_at == entry.get().updated_at {
                    bail!(
                        "GitHub returned ambiguous or duplicate commit statuses for one context and timestamp"
                    );
                }
                if status.updated_at > entry.get().updated_at {
                    entry.insert(status);
                }
            }
        }
    }
    Ok(latest.into_values().collect())
}

fn github_same_repository_head(
    head: Option<&GithubApiRepository>,
    base: &GithubApiRepository,
    expected_owner_name: &str,
) -> bool {
    head.is_some_and(|head| {
        head.full_name.to_ascii_lowercase() == expected_owner_name && head.node_id == base.node_id
    })
}

fn github_api_actor(actor: &GithubApiActor) -> Result<ForgeActor> {
    let reported = match actor.kind.to_ascii_lowercase().as_str() {
        "user" => ReportedActorKind::Human,
        "bot" => ReportedActorKind::Bot,
        "organization" => ReportedActorKind::Organization,
        _ => ReportedActorKind::Unknown,
    };
    ForgeActor::new(
        "github",
        github_node_object_id(ProviderObjectKind::Actor, &actor.node_id)?,
        actor.login.to_ascii_lowercase(),
        reported,
    )
}

fn github_node_object_id(kind: ProviderObjectKind, raw: &str) -> Result<ProviderObjectId> {
    if raw.is_empty()
        || raw.len() > 1024
        || raw
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("GitHub provider node id was empty, malformed, or oversized");
    }
    ProviderObjectId::new(
        "github",
        kind,
        format!("node:sha256:{}", sha256_hex(raw.as_bytes())),
    )
}

fn github_review_state(state: &str) -> Result<ForgeReviewState> {
    Ok(match state.to_ascii_uppercase().as_str() {
        "APPROVED" => ForgeReviewState::Approved,
        "CHANGES_REQUESTED" => ForgeReviewState::ChangesRequested,
        "COMMENTED" => ForgeReviewState::Commented,
        "DISMISSED" => ForgeReviewState::Dismissed,
        "PENDING" => ForgeReviewState::Pending,
        _ => bail!("GitHub returned an unknown review state"),
    })
}

fn github_check_state(
    status: &str,
    conclusion: Option<&str>,
) -> Result<(ForgeCheckStatus, Option<ForgeCheckConclusion>)> {
    let status = match status.to_ascii_lowercase().as_str() {
        "queued" | "waiting" | "requested" => ForgeCheckStatus::Queued,
        "in_progress" | "pending" => ForgeCheckStatus::InProgress,
        "completed" => ForgeCheckStatus::Completed,
        _ => bail!("GitHub returned an unknown check-run status"),
    };
    if status != ForgeCheckStatus::Completed {
        if conclusion.is_some() {
            bail!("GitHub returned a conclusion for an incomplete check run");
        }
        return Ok((status, None));
    }
    let conclusion = match conclusion
        .context("completed GitHub check run omitted its conclusion")?
        .to_ascii_lowercase()
        .as_str()
    {
        "success" => ForgeCheckConclusion::Success,
        "failure" => ForgeCheckConclusion::Failure,
        "neutral" => ForgeCheckConclusion::Neutral,
        "cancelled" => ForgeCheckConclusion::Cancelled,
        "skipped" => ForgeCheckConclusion::Skipped,
        "timed_out" => ForgeCheckConclusion::TimedOut,
        "action_required" => ForgeCheckConclusion::ActionRequired,
        "startup_failure" => ForgeCheckConclusion::StartupFailure,
        "stale" => ForgeCheckConclusion::Stale,
        _ => bail!("GitHub returned an unknown check-run conclusion"),
    };
    Ok((status, Some(conclusion)))
}

fn github_commit_status_state(
    state: &str,
) -> Result<(ForgeCheckStatus, Option<ForgeCheckConclusion>)> {
    Ok(match state.to_ascii_lowercase().as_str() {
        "pending" => (ForgeCheckStatus::InProgress, None),
        "success" => (
            ForgeCheckStatus::Completed,
            Some(ForgeCheckConclusion::Success),
        ),
        "failure" | "error" => (
            ForgeCheckStatus::Completed,
            Some(ForgeCheckConclusion::Failure),
        ),
        _ => bail!("GitHub returned an unknown commit-status state"),
    })
}

pub(crate) fn observe_github_pull_request_merge_ground_truth(
    repo: &Path,
    repository_selector: &str,
    number: u64,
) -> Result<GithubPullRequestMergeGroundTruth> {
    GithubPullRequestMergeTransport::new(repo, repository_selector)?.observe_number(number)
}

pub(crate) fn resolve_github_forge_item(
    repo: &Path,
    repository_selector: &str,
    kind: ForgeItemKind,
    number: u64,
) -> Result<ForgeItem> {
    github_review_observation::resolve_item(repo, repository_selector, kind, number)
}

pub(crate) fn resolve_github_forge_repository(
    repo: &Path,
    repository_selector: &str,
) -> Result<ForgeRepository> {
    github_review_observation::resolve_repository(repo, repository_selector)
}

pub(crate) fn execute_authenticated_github_pull_request_merge(
    repo: &Path,
    repository_selector: &str,
    candidate: &ForgeItem,
    evidence: Option<&AuthenticatedPullRequestMergeEvidence>,
) -> Result<AuthenticatedPullRequestMergeOutcome> {
    let transport = GithubPullRequestMergeTransport::new(repo, repository_selector)?;
    execute_authenticated_pull_request_merge(repo, candidate, evidence, &transport)
}

pub(crate) fn external_source_repository_identity(device: u64, file: u64) -> String {
    let mut payload = b"MACO\0external-source-repository\0v2\0".to_vec();
    payload.extend_from_slice(&device.to_be_bytes());
    payload.extend_from_slice(&file.to_be_bytes());
    sha256_hex(&payload)
}

pub(crate) fn stable_external_digest(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

pub(crate) fn github_source_guard_from_value(
    repository_host: &str,
    repository_selector: &str,
    repository_identity: &str,
    kind: ExternalSourceObjectKind,
    value: &serde_json::Value,
) -> Result<ExternalSourceGuard> {
    let serialized =
        serde_json::to_vec(value).context("failed to bound GitHub source observation")?;
    if serialized.len() > MAX_EXTERNAL_SOURCE_SERIALIZED_BYTES {
        bail!("GitHub source observation exceeded its serialized byte limit");
    }
    let object = value
        .as_object()
        .context("GitHub source observation was not an object")?;
    let number = object
        .get("number")
        .and_then(serde_json::Value::as_u64)
        .filter(|number| *number > 0)
        .context("GitHub source observation omitted its positive number")?;
    let updated_at = external_source_string(object, "updatedAt")?;
    let state = external_source_string(object, "state")?.to_ascii_uppercase();
    let title = external_source_string(object, "title")?;
    let body = required_external_source_string_allow_empty(object, "body")?;
    let url = external_source_string(object, "url")?;
    let author = nullable_external_source_author(object, "author")?;
    let label_values = required_bounded_external_source_array(
        object.get("labels"),
        "GitHub source labels",
        MAX_EXTERNAL_SOURCE_LABELS,
    )?;
    let mut labels = Vec::with_capacity(label_values.len());
    for label in label_values {
        let name = label
            .as_object()
            .and_then(|label| label.get("name"))
            .and_then(serde_json::Value::as_str)
            .context("GitHub source label omitted name")?;
        validate_external_source_field(name, "GitHub source label", MAX_GITHUB_SLUG_BYTES)?;
        labels.push(name.to_string());
    }
    labels.sort();
    labels.dedup();
    let (head_oid, base_oid, content_digest, action_revision_digest) = match kind {
        ExternalSourceObjectKind::Issue => {
            let action = stable_json_digest(&(
                "maco_github_issue_action_revision_v1",
                repository_selector,
                kind,
                number,
                title,
                body,
                url,
                author,
                &labels,
                &state,
            ))?;
            let full = stable_json_digest(&(
                "maco_github_issue_content_v1",
                number,
                title,
                body,
                url,
                author,
                &labels,
                &state,
                &updated_at,
            ))?;
            (None, None, full, action)
        }
        ExternalSourceObjectKind::PullRequest => {
            let head_oid = external_source_string(object, "headRefOid")?.to_string();
            let base_oid = external_source_string(object, "baseRefOid")?.to_string();
            validate_external_git_oid(&head_oid, "GitHub source head OID")?;
            validate_external_git_oid(&base_oid, "GitHub source base OID")?;
            let head_ref = external_source_string(object, "headRefName")?;
            let base_ref = external_source_string(object, "baseRefName")?;
            let is_draft = object
                .get("isDraft")
                .and_then(serde_json::Value::as_bool)
                .context("GitHub source observation omitted boolean isDraft")?;
            let is_cross_repository = object
                .get("isCrossRepository")
                .and_then(serde_json::Value::as_bool)
                .context("GitHub source observation omitted boolean isCrossRepository")?;
            let head_repository =
                canonical_external_source_head_repository(object.get("headRepository"))?;
            let file_values = required_bounded_external_source_array(
                object.get("files"),
                "GitHub source files",
                MAX_EXTERNAL_SOURCE_FILES,
            )?;
            let mut files = Vec::with_capacity(file_values.len());
            for file in file_values {
                let path = file
                    .as_object()
                    .and_then(|file| file.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .context("GitHub source file omitted path")?;
                validate_external_source_field(
                    path,
                    "GitHub source file path",
                    MAX_PUBLICATION_PATH_BYTES,
                )?;
                files.push(path.to_string());
            }
            files.sort();
            files.dedup();
            let checks = canonical_required_external_source_items(
                object.get("statusCheckRollup"),
                "GitHub source checks",
                MAX_EXTERNAL_SOURCE_CHECKS,
            )?;
            let reviews = canonical_required_external_source_items(
                object.get("latestReviews"),
                "GitHub source reviews",
                MAX_EXTERNAL_SOURCE_REVIEWS,
            )?;
            let review_decision = nullable_external_source_string(object, "reviewDecision")?;
            let action = stable_json_digest(&(
                "maco_github_pull_request_action_revision_v2",
                (
                    repository_selector,
                    kind,
                    number,
                    title,
                    body,
                    url,
                    author,
                    &labels,
                    &state,
                ),
                (
                    head_ref,
                    base_ref,
                    &head_oid,
                    &base_oid,
                    is_draft,
                    is_cross_repository,
                    &head_repository,
                    &files,
                ),
            ))?;
            let full = stable_json_digest(&(
                "maco_github_pull_request_content_v2",
                (
                    number,
                    title,
                    body,
                    url,
                    author,
                    &labels,
                    &state,
                    &updated_at,
                ),
                (
                    head_ref,
                    base_ref,
                    &head_oid,
                    &base_oid,
                    is_draft,
                    is_cross_repository,
                    &head_repository,
                    &files,
                ),
                (&checks, &reviews, review_decision),
            ))?;
            (Some(head_oid), Some(base_oid), full, action)
        }
    };
    ExternalSourceGuard::new(
        "github",
        repository_host,
        repository_selector,
        repository_identity,
        kind,
        number,
        updated_at,
        state,
        head_oid,
        base_oid,
        content_digest,
        action_revision_digest,
    )
}

fn canonical_external_source_head_repository(
    value: Option<&serde_json::Value>,
) -> Result<Option<String>> {
    let value = value.context("GitHub source observation omitted headRepository")?;
    if value.is_null() {
        return Ok(None);
    }
    let name_with_owner = value
        .as_object()
        .and_then(|repository| repository.get("nameWithOwner"))
        .and_then(serde_json::Value::as_str)
        .context("GitHub source headRepository omitted nameWithOwner")?;
    validate_external_source_field(
        name_with_owner,
        "GitHub source head repository",
        MAX_PUBLICATION_PATH_BYTES,
    )?;
    let mut components = name_with_owner.split('/');
    let owner = components
        .next()
        .context("GitHub source head repository omitted owner")?;
    let name = components
        .next()
        .context("GitHub source head repository omitted name")?;
    if components.next().is_some() {
        bail!("GitHub source head repository was not canonical owner/name");
    }
    validate_github_slug(owner, "GitHub source head repository owner")?;
    validate_github_slug(name, "GitHub source head repository name")?;
    Ok(Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        name.to_ascii_lowercase()
    )))
}

fn required_bounded_external_source_array<'a>(
    value: Option<&'a serde_json::Value>,
    label: &str,
    max: usize,
) -> Result<&'a [serde_json::Value]> {
    let values = value
        .context(format!("{label} was missing"))?
        .as_array()
        .with_context(|| format!("{label} was not an array"))?;
    if values.len() > max {
        bail!("{label} exceeded its entry limit");
    }
    Ok(values)
}

fn canonical_required_external_source_items(
    value: Option<&serde_json::Value>,
    label: &str,
    max: usize,
) -> Result<Vec<String>> {
    let values = required_bounded_external_source_array(value, label, max)?;
    let mut canonical = Vec::with_capacity(values.len());
    for item in values {
        if !item.is_object() {
            bail!("{label} entry was not an object");
        }
        let bytes =
            serde_json::to_vec(item).with_context(|| format!("failed to encode {label}"))?;
        if bytes.len() > MAX_GITHUB_RECEIPT_BODY_BYTES {
            bail!("{label} entry exceeded its byte limit");
        }
        canonical.push(String::from_utf8(bytes).context("canonical JSON was not UTF-8")?);
    }
    canonical.sort();
    canonical.dedup();
    Ok(canonical)
}

fn required_external_source_string_allow_empty<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str> {
    let value = object
        .get(field)
        .with_context(|| format!("GitHub source observation omitted {field}"))?
        .as_str()
        .with_context(|| format!("GitHub source observation {field} was not a string"))?;
    if value.len() > MAX_GITHUB_RECEIPT_BODY_BYTES || value.contains('\0') {
        bail!("GitHub source observation {field} was malformed or oversized");
    }
    Ok(value)
}

fn nullable_external_source_author<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str> {
    match object
        .get(field)
        .with_context(|| format!("GitHub source observation omitted {field}"))?
    {
        serde_json::Value::Null => Ok("<unknown>"),
        serde_json::Value::Object(author) => {
            let login = author
                .get("login")
                .and_then(serde_json::Value::as_str)
                .with_context(|| format!("GitHub source observation {field}.login was missing"))?;
            validate_external_source_field(
                login,
                "GitHub source author login",
                MAX_GITHUB_SLUG_BYTES,
            )?;
            Ok(login)
        }
        _ => bail!("GitHub source observation {field} was neither null nor an object"),
    }
}

fn nullable_external_source_string<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str> {
    match object
        .get(field)
        .with_context(|| format!("GitHub source observation omitted {field}"))?
    {
        serde_json::Value::Null => Ok(""),
        serde_json::Value::String(value) => {
            if value.len() > MAX_GITHUB_RECEIPT_STRING_BYTES || value.contains('\0') {
                bail!("GitHub source observation {field} was malformed or oversized");
            }
            Ok(value)
        }
        _ => bail!("GitHub source observation {field} was neither null nor a string"),
    }
}

fn validate_external_source_field(value: &str, label: &str, max: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max
        || value.as_bytes().iter().any(|byte| byte.is_ascii_control())
    {
        bail!("{label} was empty, malformed, or oversized");
    }
    Ok(())
}

fn external_source_string<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str> {
    let value = object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .with_context(|| format!("GitHub source observation omitted {field}"))?;
    if value.is_empty() || value.len() > MAX_GITHUB_RECEIPT_BODY_BYTES || value.contains('\0') {
        bail!("GitHub source observation {field} was empty, malformed, or oversized");
    }
    Ok(value)
}

pub(crate) fn revalidate_external_source(
    repo: &Path,
    expected: &ExternalSourceGuard,
) -> Result<()> {
    revalidate_external_source_with(repo, expected, true, false)
}

pub(crate) fn revalidate_same_repository_pr_source(
    repo: &Path,
    expected: &ExternalSourceGuard,
) -> Result<()> {
    if expected.object_kind != ExternalSourceObjectKind::PullRequest {
        bail!("same-repository PR source admission requires a pull request");
    }
    revalidate_external_source_with(repo, expected, true, true)
}

fn revalidate_external_source_action_revision(
    repo: &Path,
    expected: &ExternalSourceGuard,
) -> Result<()> {
    revalidate_external_source_with(repo, expected, false, false)
}

fn revalidate_external_source_with(
    repo: &Path,
    expected: &ExternalSourceGuard,
    require_full_freshness: bool,
    require_same_repository_pr: bool,
) -> Result<()> {
    expected.validate()?;
    let repository =
        crate::git_repository::discover(repo).context("failed to discover guarded source repo")?;
    let remote_url = remote_url(&repository, "origin")
        .context("external source revalidation requires canonical origin")?;
    let github_repository = github_repository_identity(&remote_url)?;
    let selector = github_repository.selector();
    if github_repository.host != expected.repository_host
        || selector != expected.repository_selector
    {
        bail!("external source guard repository selector changed");
    }
    let common = SafeRoot::open_existing(repository.commondir())
        .context("failed to bind external source repository common directory")?;
    if external_source_repository_identity(common.identity().device, common.identity().file)
        != expected.repository_identity
    {
        bail!("external source guard belongs to a different local repository identity");
    }
    let value = cli_github_source_view(
        repo,
        expected.number,
        expected.object_kind,
        &github_repository,
    )?;
    let observed = github_source_guard_from_value(
        &github_repository.host,
        &expected.repository_selector,
        &expected.repository_identity,
        expected.object_kind,
        &value,
    )?;
    if require_same_repository_pr {
        require_same_repository_pr_observation(
            &value,
            &format!("{}/{}", github_repository.owner, github_repository.name),
        )?;
    }
    if require_full_freshness {
        if &observed != expected {
            bail!("external source changed from its exact freshness snapshot");
        }
    } else if observed.provider != expected.provider
        || observed.repository_host != expected.repository_host
        || observed.repository_selector != expected.repository_selector
        || observed.repository_identity != expected.repository_identity
        || observed.object_kind != expected.object_kind
        || observed.number != expected.number
        || observed.action_revision_digest != expected.action_revision_digest
    {
        bail!("external source action revision changed during effect reconciliation");
    }
    common.verify()
}

fn require_same_repository_pr_observation(
    value: &serde_json::Value,
    expected_owner_name: &str,
) -> Result<()> {
    let object = value
        .as_object()
        .context("GitHub PR source observation was not an object")?;
    if object.get("isCrossRepository") != Some(&serde_json::Value::Bool(false))
        || object
            .get("headRepository")
            .and_then(serde_json::Value::as_object)
            .and_then(|repository| repository.get("nameWithOwner"))
            .and_then(serde_json::Value::as_str)
            .is_none_or(|name| !name.eq_ignore_ascii_case(expected_owner_name))
    {
        bail!("authenticated GitHub PR source is a fork or has an unbound head repository");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn revalidate_external_source_value(
    expected: &ExternalSourceGuard,
    value: &serde_json::Value,
) -> Result<()> {
    expected.validate()?;
    let observed = github_source_guard_from_value(
        &expected.repository_host,
        &expected.repository_selector,
        &expected.repository_identity,
        expected.object_kind,
        value,
    )?;
    if &observed != expected {
        bail!("external source changed from its exact freshness snapshot");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PrPublicationOptions {
    pub repo: PathBuf,
    pub agent_id: String,
    pub claimed_paths: Vec<PathBuf>,
    pub validations: Vec<ValidationReport>,
    pub forge: ForgeKind,
    pub draft: bool,
    pub from_branch: Option<String>,
    pub squash_onto: Option<String>,
    pub exclude_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct IssuePublicationOptions {
    pub repo: PathBuf,
    pub title: String,
    pub body: String,
    pub labels: Vec<String>,
    pub forge: ForgeKind,
}

fn validate_publication_branch_name(branch: &str, label: &str) -> Result<()> {
    if branch.is_empty() {
        bail!("{label} cannot be empty");
    }
    validate_publication_ref(&format!("refs/heads/{branch}"))
        .with_context(|| format!("{label} is not a safe local branch name"))
}

pub fn branch_publication_agent_id(branch: &str) -> Result<String> {
    validate_publication_branch_name(branch, "from-branch")?;
    let mut segment = sanitize_url_segment(branch);
    if segment.len() > 38 {
        segment.truncate(38);
        segment = segment.trim_matches('-').to_string();
    }
    if segment.is_empty() {
        segment = "branch".to_string();
    }
    let id = format!("branch-{segment}-{:016x}", stable_hash(branch.as_bytes()));
    crate::worktree::normalize_agent_id(&id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrPublicationStatus {
    Preview,
    Blocked,
    Published,
}

#[derive(Debug, Serialize)]
pub struct PrPublicationReport {
    pub status: PrPublicationStatus,
    pub agent_id: String,
    pub branch: String,
    pub base: String,
    pub base_head: Option<String>,
    pub remote: Option<String>,
    pub forge: ForgeKind,
    pub draft: bool,
    pub title: String,
    pub body_summary: OutputSummary,
    #[serde(serialize_with = "serialize_paths")]
    pub changed_paths: Vec<PathBuf>,
    pub validation_status: SafetyCheckStatus,
    pub validation_required: bool,
    pub readiness: ApplyReadinessStatus,
    pub blockers: Vec<ApplyBlocker>,
    pub commit_id: Option<String>,
    pub head_id: Option<String>,
    pub pr_url: Option<String>,
    pub pushed: bool,
    pub created: bool,
    pub publication_receipt: Option<PrPublicationReceipt>,
    pub next_action: String,
    pub preview: MergeApplyPreview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrPublicationReceipt {
    pub version: u32,
    pub transaction_id: String,
    pub sequence: u64,
    pub phase: PublicationTransactionPhase,
    pub expected_oid: String,
    pub expected_base_oid: Option<String>,
    pub remote_ref: String,
    pub github_repository: Option<String>,
    pub push_observed_oid: Option<String>,
    pub pr_url: Option<String>,
    pub pr_head_oid: Option<String>,
    pub pr_base: Option<String>,
    pub pr_state: Option<String>,
    pub pr_is_draft: Option<bool>,
    pub create_attempted: bool,
    pub created_by_transaction: bool,
    pub observed_existing_pr: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationTransactionPhase {
    Prepared,
    PushObserved,
    PrObserved,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicationTransactionJournal {
    version: u32,
    transaction_id: String,
    sequence: u64,
    agent_id: String,
    forge: ForgeKind,
    expected_oid: String,
    expected_base_oid: Option<String>,
    remote_name: String,
    remote_binding_digest: String,
    remote_display: String,
    remote_ref: String,
    remote_branch: String,
    github_repository: Option<GithubRepositoryIdentity>,
    pr_marker_nonce: Option<String>,
    expected_pr_title: Option<String>,
    expected_pr_body: Option<String>,
    expected_pr_author: Option<String>,
    base: String,
    draft: bool,
    phase: PublicationTransactionPhase,
    push_observed_oid: Option<String>,
    pr_url: Option<String>,
    pr_head_oid: Option<String>,
    pr_base: Option<String>,
    pr_state: Option<String>,
    pr_is_draft: Option<bool>,
    pr_number: Option<u64>,
    pr_title: Option<String>,
    pr_body: Option<String>,
    pr_head_ref_name: Option<String>,
    pr_head_repository_owner: Option<String>,
    pr_head_repository_name: Option<String>,
    pr_is_cross_repository: Option<bool>,
    pr_author: Option<String>,
    create_attempted: bool,
    created_by_transaction: bool,
    observed_existing_pr: bool,
    last_error: Option<String>,
    updated_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GithubRepositoryIdentity {
    host: String,
    owner: String,
    name: String,
}

impl GithubRepositoryIdentity {
    fn selector(&self) -> String {
        format!("{}/{}/{}", self.host, self.owner, self.name)
    }
}

fn github_repository_identity_from_selector(selector: &str) -> Result<GithubRepositoryIdentity> {
    if selector.len() > MAX_PUBLICATION_PATH_BYTES || selector.contains(['\\', '@', '?', '#']) {
        bail!("GitHub repository selector was malformed or oversized");
    }
    let components = selector.split('/').collect::<Vec<_>>();
    if components.len() != 3 {
        bail!("GitHub repository selector must be canonical host/owner/name");
    }
    let host = normalize_github_host(components[0])?;
    if host != components[0] {
        bail!("GitHub repository selector host was not canonical");
    }
    validate_github_slug(components[1], "GitHub repository owner")?;
    validate_github_slug(components[2], "GitHub repository name")?;
    Ok(GithubRepositoryIdentity {
        host,
        owner: components[1].to_ascii_lowercase(),
        name: components[2].to_ascii_lowercase(),
    })
}

pub(crate) fn canonical_github_source_repository(remote_url: &str) -> Result<(String, String)> {
    let repository = github_repository_identity(remote_url)?;
    Ok((repository.host.clone(), repository.selector()))
}

pub(crate) fn validate_github_source_repository_binding(host: &str, selector: &str) -> Result<()> {
    let repository = github_repository_identity_from_selector(selector)?;
    if repository.host != host {
        bail!("GitHub source repository host did not match its canonical selector");
    }
    Ok(())
}

pub(crate) struct PublicationTransaction {
    directory: PathBuf,
    journal: PublicationTransactionJournal,
    remote_url: String,
    push_effect_request: Option<ExternalEffectRequest>,
    pr_effect_request: Option<ExternalEffectRequest>,
}

struct PublicationGitContext {
    directory: PathBuf,
    runtime_directory: merge::PrivateRuntimeDirectory,
    environment: BTreeMap<String, String>,
    boundary: PublicationGitBoundary,
    config_files: Vec<PrivateConfigFileIdentity>,
    token: Option<PrivateNetworkToken>,
    operation: PublicationGitOperation,
    object_seal: Option<PrivateObjectClosureSeal>,
    state_binding: crate::repository_state::ConfinementStateBinding,
}

struct GhCommandContext {
    runtime_directory: merge::PrivateRuntimeDirectory,
    environment: BTreeMap<String, String>,
    profile: TrustedFixedNetworkProfile,
    config_files: Vec<PrivateConfigFileIdentity>,
    repository: GithubRepositoryIdentity,
    token: PrivateNetworkToken,
    source_config_path: PathBuf,
    state_binding: crate::repository_state::ConfinementStateBinding,
}

type PublicationGitContextSetup = (
    BTreeMap<String, String>,
    PublicationGitBoundary,
    Vec<PrivateConfigFileIdentity>,
    Option<PrivateNetworkToken>,
    Option<PrivateObjectClosureSeal>,
    crate::repository_state::ConfinementStateBinding,
);

type GhCommandContextSetup = (
    BTreeMap<String, String>,
    TrustedFixedNetworkProfile,
    Vec<PrivateConfigFileIdentity>,
    PrivateNetworkToken,
    PathBuf,
    crate::repository_state::ConfinementStateBinding,
);

struct ApprovedGithubActorBinding {
    login: String,
    source_config: PrivateConfigFileIdentity,
}

#[derive(Clone)]
enum PublicationGitBoundary {
    Https(TrustedFixedNetworkProfile),
}

#[derive(Clone)]
enum PublicationGitOperation {
    ObserveRemoteRef {
        remote_ref: String,
    },
    PushCreateOnly {
        expected_oid: String,
        remote_ref: String,
    },
    PushUpdateExact {
        old_oid: String,
        new_oid: String,
        remote_ref: String,
    },
}

impl PublicationGitOperation {
    fn observe(remote_ref: &str) -> Result<Self> {
        validate_publication_ref(remote_ref)?;
        Ok(Self::ObserveRemoteRef {
            remote_ref: remote_ref.to_string(),
        })
    }

    fn push_create_only(expected_oid: &str, remote_ref: &str) -> Result<Self> {
        validate_publication_ref(remote_ref)?;
        let oid = Oid::from_str(expected_oid).context("publication push OID was invalid")?;
        if oid.to_string() != expected_oid {
            bail!("publication push OID was not canonical lowercase hexadecimal");
        }
        Ok(Self::PushCreateOnly {
            expected_oid: expected_oid.to_string(),
            remote_ref: remote_ref.to_string(),
        })
    }

    fn push_update_exact(old_oid: &str, new_oid: &str, remote_ref: &str) -> Result<Self> {
        validate_publication_ref(remote_ref)?;
        if old_oid.len() != 40
            || new_oid.len() != 40
            || Oid::from_str(old_oid)?.to_string() != old_oid
            || Oid::from_str(new_oid)?.to_string() != new_oid
        {
            bail!("original PR update requires canonical 40-character old and new OIDs");
        }
        if old_oid == new_oid {
            bail!("original PR update requires a new commit");
        }
        Ok(Self::PushUpdateExact {
            old_oid: old_oid.to_string(),
            new_oid: new_oid.to_string(),
            remote_ref: remote_ref.to_string(),
        })
    }

    fn requires_object_closure(&self) -> Option<&str> {
        match self {
            Self::ObserveRemoteRef { .. } => None,
            Self::PushCreateOnly { expected_oid, .. } => Some(expected_oid),
            Self::PushUpdateExact { new_oid, .. } => Some(new_oid),
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::ObserveRemoteRef { .. } => "observe publication remote ref",
            Self::PushCreateOnly { .. } => "create publication remote ref",
            Self::PushUpdateExact { .. } => "update exact original PR remote ref",
        }
    }

    fn arguments(&self) -> Vec<OsString> {
        match self {
            Self::ObserveRemoteRef { remote_ref } => vec![
                OsString::from("ls-remote"),
                OsString::from("--refs"),
                OsString::from("mars-publication"),
                OsString::from(remote_ref),
            ],
            Self::PushCreateOnly {
                expected_oid,
                remote_ref,
            } => vec![
                OsString::from("push"),
                OsString::from("--no-verify"),
                OsString::from(format!("--force-with-lease={remote_ref}:")),
                OsString::from("mars-publication"),
                OsString::from(format!("{expected_oid}:{remote_ref}")),
            ],
            Self::PushUpdateExact {
                old_oid,
                new_oid,
                remote_ref,
            } => vec![
                OsString::from("push"),
                OsString::from("--no-verify"),
                OsString::from(format!("--force-with-lease={remote_ref}:{old_oid}")),
                OsString::from("mars-publication"),
                OsString::from(format!("{new_oid}:{remote_ref}")),
            ],
        }
    }
}

struct PrivateObjectClosureSeal {
    expected_oid: Oid,
    object_ids: BTreeSet<Oid>,
    total_bytes: u64,
}

enum ClosureObject {
    Commit(Oid),
    Tree { oid: Oid, depth: usize },
    Blob(Oid),
}

struct PrivateNetworkToken {
    bytes: Vec<u8>,
    basic: Vec<u8>,
}

struct ZeroizingString(String);

#[derive(PartialEq, Eq)]
#[cfg(test)]
struct ZeroizingBytes(Vec<u8>);

#[cfg(test)]
impl ZeroizingBytes {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
impl std::fmt::Debug for ZeroizingBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted:zeroizing-bytes>")
    }
}

#[cfg(test)]
impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
        self.0.clear();
    }
}

impl ZeroizingString {
    fn as_str(&self) -> &str {
        &self.0
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn zeroize(&mut self) {
        // SAFETY: replacing every UTF-8 byte with NUL preserves UTF-8 validity; the string is
        // cleared immediately after the overwrite and is not observed during mutation.
        zeroize_bytes(unsafe { self.0.as_bytes_mut() });
        self.0.clear();
    }
}

impl std::fmt::Debug for ZeroizingString {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted:zeroizing-string>")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for PrivateNetworkToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("<redacted:network-token>")
    }
}

impl Drop for PrivateNetworkToken {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PrivateNetworkToken {
    fn zeroize(&mut self) {
        zeroize_bytes(&mut self.bytes);
        self.bytes.clear();
        zeroize_bytes(&mut self.basic);
        self.basic.clear();
    }
}

struct PrivateConfigFileIdentity {
    path: PathBuf,
    private_owner_only: bool,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for PrivateConfigFileIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PrivateConfigFileIdentity")
            .field("path", &self.path)
            .field("private_owner_only", &self.private_owner_only)
            .field(
                "bytes",
                &format_args!("<redacted:{} bytes>", self.bytes.len()),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for PrivateConfigFileIdentity {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
        self.bytes.clear();
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[derive(Debug, Serialize)]
pub struct IssuePublicationReport {
    pub title: String,
    pub redacted_body: String,
    pub redactions: RedactionSummary,
    pub labels: Vec<String>,
    pub forge: ForgeKind,
    pub url: Option<String>,
    pub created: bool,
    pub next_action: String,
}

#[derive(Debug, Clone)]
pub(crate) struct GithubPrResult {
    url: String,
    head_oid: String,
    base_oid: String,
    number: u64,
    base_ref_name: String,
    state: String,
    is_draft: bool,
    title: String,
    body: String,
    head_ref_name: String,
    head_repository_owner: String,
    head_repository_name: String,
    is_cross_repository: bool,
    author: String,
    created: bool,
}

struct GithubCreateOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

trait GithubApi {
    fn list(
        &mut self,
        worktree_path: &Path,
        branch: &str,
        repository: &GithubRepositoryIdentity,
    ) -> Result<Vec<GithubPrResult>>;

    fn view(
        &mut self,
        worktree_path: &Path,
        selector: &str,
        repository: &GithubRepositoryIdentity,
    ) -> Result<GithubPrResult>;

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        worktree_path: &Path,
        branch: &str,
        base: &str,
        title: &str,
        body: &str,
        draft: bool,
        repository: &GithubRepositoryIdentity,
        process_cancellation: Option<&crate::process_runner::ProcessCancellation>,
    ) -> Result<GithubCreateOutput>;
}

struct CliGithubApi;

impl GithubApi for CliGithubApi {
    fn list(
        &mut self,
        worktree_path: &Path,
        branch: &str,
        repository: &GithubRepositoryIdentity,
    ) -> Result<Vec<GithubPrResult>> {
        cli_github_pr_list(worktree_path, branch, repository)
    }

    fn view(
        &mut self,
        worktree_path: &Path,
        selector: &str,
        repository: &GithubRepositoryIdentity,
    ) -> Result<GithubPrResult> {
        cli_github_pr_view(worktree_path, selector, repository)
    }

    fn create(
        &mut self,
        worktree_path: &Path,
        branch: &str,
        base: &str,
        title: &str,
        body: &str,
        draft: bool,
        repository: &GithubRepositoryIdentity,
        process_cancellation: Option<&crate::process_runner::ProcessCancellation>,
    ) -> Result<GithubCreateOutput> {
        cli_github_pr_create(CliGithubPrCreateRequest {
            worktree_path,
            branch,
            base,
            title,
            body,
            draft,
            repository,
            process_cancellation,
        })
    }
}

pub fn preview_pr(options: PrPublicationOptions) -> Result<PrPublicationReport> {
    preview_pr_with_validation_requirement(options, false)
}

pub fn preview_pr_with_validation_requirement(
    options: PrPublicationOptions,
    require_validation: bool,
) -> Result<PrPublicationReport> {
    let evidence = ValidationEvidenceBundle::legacy(options.validations.clone());
    preview_pr_with_validation_evidence(options, require_validation, evidence)
}

pub fn preview_pr_with_validation_evidence(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<PrPublicationReport> {
    if options.from_branch.is_some() {
        return preview_branch_pr_with_validation_evidence(
            options,
            require_validation,
            validation_evidence,
        );
    }
    ensure_worktree_publication_options(&options)?;
    let preview = build_merge_preview(&options, require_validation, validation_evidence)?;
    publication_report_from_preview(options, preview)
}

/// Previews publication under an already-held managed-worktree write lease.
///
/// Autopilot uses this entrypoint while retaining its mutation authority. The
/// merge collector validates the lease's durable repository and agent binding
/// and snapshots directly under it, so no nested shared lease is acquired.
pub(crate) fn preview_pr_with_validation_evidence_and_write_lease(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<PrPublicationReport> {
    ensure_worktree_publication_options(&options)?;
    let preview = build_merge_preview_with_write_lease(
        &options,
        require_validation,
        validation_evidence,
        write_lease,
    )?;
    publication_report_from_preview(options, preview)
}

/// Stabilizes an agent candidate for validation without any push, forge, or PR
/// side effect.
///
/// A dirty candidate is committed locally under the caller's existing write
/// lease and one repository mutation lock. The pre-commit, commit-tree, and
/// post-commit snapshots must describe identical candidate content; only the
/// expected agent HEAD transition may differ.
pub(crate) fn prepare_pr_candidate_with_write_lease(
    options: PrPublicationOptions,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<PrPublicationReport> {
    prepare_pr_candidate_with_write_lease_after_preview(options, write_lease, |_| {})
}

fn prepare_pr_candidate_with_write_lease_after_preview<F>(
    options: PrPublicationOptions,
    write_lease: &ManagedWorktreeWriteLease,
    after_preview: F,
) -> Result<PrPublicationReport>
where
    F: FnOnce(&PrPublicationReport),
{
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo_root);
    manager.verify_write_execution_lease(&options.agent_id, write_lease)?;
    let _lock = RepoCommonLock::acquire(&repo_root, "pr-publish")?;
    let initial = preview_pr_with_validation_evidence_and_write_lease(
        options.clone(),
        false,
        ValidationEvidenceBundle::default(),
        write_lease,
    )?;
    after_preview(&initial);
    prepare_pr_candidate_with_verified_authority(options, write_lease, initial)
}

fn prepare_pr_candidate_with_verified_authority(
    options: PrPublicationOptions,
    write_lease: &ManagedWorktreeWriteLease,
    initial: PrPublicationReport,
) -> Result<PrPublicationReport> {
    if initial.readiness == ApplyReadinessStatus::Blocked {
        return Ok(initial);
    }
    let worktree_path = initial.preview.candidate.metadata.worktree_path.clone();
    let initially_dirty = has_uncommitted_changes(&worktree_path)?;
    let stable = preview_pr_with_validation_evidence_and_write_lease(
        options.clone(),
        false,
        ValidationEvidenceBundle::default(),
        write_lease,
    )?;
    if stable.readiness == ApplyReadinessStatus::Blocked {
        return Ok(stable);
    }
    ensure_same_candidate_snapshot(
        &initial.preview.candidate,
        &stable.preview.candidate,
        "before candidate preparation",
    )?;
    if has_uncommitted_changes(&worktree_path)? != initially_dirty {
        bail!("agent worktree dirty state changed before candidate preparation");
    }

    let prepared_commit = if initially_dirty {
        let previous_head = stable
            .preview
            .candidate
            .metadata
            .agent_head
            .as_deref()
            .context("dirty publication candidate has no agent HEAD")?;
        let commit_id = commit_agent_changes(
            &worktree_path,
            &stable.agent_id,
            &stable.changed_paths,
            &stable.preview,
        )?;
        if commit_id.to_string() == previous_head {
            bail!("dirty publication candidate produced an empty local commit capture");
        }
        verify_prepared_commit(
            &worktree_path,
            previous_head,
            commit_id,
            stable.preview.candidate.snapshot_tree,
        )?;
        commit_id
    } else {
        stable
            .preview
            .candidate
            .metadata
            .agent_head
            .as_deref()
            .context("clean publication candidate has no agent HEAD")?
            .parse::<Oid>()
            .context("clean publication candidate agent HEAD is malformed")?
    };

    if has_uncommitted_changes(&worktree_path)? {
        bail!("agent worktree remained dirty after candidate preparation");
    }
    let mut prepared = preview_pr_with_validation_evidence_and_write_lease(
        options,
        false,
        ValidationEvidenceBundle::default(),
        write_lease,
    )?;
    if prepared.readiness == ApplyReadinessStatus::Blocked {
        prepared.commit_id = Some(prepared_commit.to_string());
        prepared.head_id = prepared.preview.candidate.metadata.agent_head.clone();
        return Ok(prepared);
    }
    if initially_dirty {
        ensure_candidate_commit_transition(
            &stable.preview.candidate,
            &prepared.preview.candidate,
            prepared_commit,
        )?;
    } else {
        ensure_same_candidate_snapshot(
            &stable.preview.candidate,
            &prepared.preview.candidate,
            "while confirming an already-clean candidate",
        )?;
    }
    let prepared_commit = prepared_commit.to_string();
    if prepared.preview.candidate.metadata.agent_head.as_deref() != Some(&prepared_commit)
        || prepared
            .preview
            .candidate
            .validation_binding
            .agent_head
            .as_deref()
            != Some(&prepared_commit)
    {
        bail!("prepared candidate HEAD did not match its exact validation binding");
    }
    prepared.status = PrPublicationStatus::Preview;
    prepared.commit_id = Some(prepared_commit.clone());
    prepared.head_id = Some(prepared_commit);
    prepared.pushed = false;
    prepared.created = false;
    prepared.pr_url = None;
    prepared.publication_receipt = None;
    prepared.next_action =
        "validate and review this exact candidate.validation_binding, then call strict prepared publication"
            .to_string();
    Ok(prepared)
}

fn ensure_same_candidate_snapshot(
    before: &MergeCandidate,
    after: &MergeCandidate,
    phase: &str,
) -> Result<()> {
    if before.raw_diff != after.raw_diff
        || before.snapshot_tree != after.snapshot_tree
        || before.claimed_paths != after.claimed_paths
        || before.changed_paths != after.changed_paths
        || before.changes != after.changes
        || before.unclaimed_changed_paths != after.unclaimed_changed_paths
        || before.diff != after.diff
        || before.validations != after.validations
        || before.validation_evidence != after.validation_evidence
        || before.metadata != after.metadata
        || before.validation_binding != after.validation_binding
    {
        bail!("publication candidate changed {phase}; refusing preparation");
    }
    Ok(())
}

fn ensure_candidate_commit_transition(
    before: &MergeCandidate,
    after: &MergeCandidate,
    expected_commit: Oid,
) -> Result<()> {
    if before.raw_diff != after.raw_diff
        || before.snapshot_tree != after.snapshot_tree
        || before.claimed_paths != after.claimed_paths
        || before.changed_paths != after.changed_paths
        || !prepared_change_kinds_match(&before.changes, &after.changes)
        || before.unclaimed_changed_paths != after.unclaimed_changed_paths
        || before.diff != after.diff
        || before.validations != after.validations
        || before.validation_evidence != after.validation_evidence
        || before.metadata.agent_id != after.metadata.agent_id
        || before.metadata.worktree_path != after.metadata.worktree_path
        || before.metadata.branch != after.metadata.branch
        || before.metadata.primary_repo_root != after.metadata.primary_repo_root
        || before.metadata.primary_head != after.metadata.primary_head
        || before.metadata.merge_base != after.metadata.merge_base
        || before.metadata.base_matches_primary != after.metadata.base_matches_primary
        || before.validation_binding.version != after.validation_binding.version
        || before.validation_binding.agent_id != after.validation_binding.agent_id
        || before.validation_binding.primary_head != after.validation_binding.primary_head
        || before.validation_binding.merge_base != after.validation_binding.merge_base
        || before.validation_binding.diff_oid != after.validation_binding.diff_oid
    {
        bail!("publication candidate content or base changed across its local preparation commit");
    }
    let expected_commit = expected_commit.to_string();
    if after.metadata.agent_head.as_deref() != Some(&expected_commit)
        || after.validation_binding.agent_head.as_deref() != Some(&expected_commit)
    {
        bail!("publication candidate did not make the expected preparation HEAD transition");
    }
    Ok(())
}

fn prepared_change_kinds_match(
    before: &[merge::ChangedPath],
    after: &[merge::ChangedPath],
) -> bool {
    before.len() == after.len()
        && before.iter().zip(after).all(|(before, after)| {
            before.path == after.path
                && (before.kind == after.kind
                    || (before.kind == merge::ChangeKind::Untracked
                        && after.kind == merge::ChangeKind::Added))
        })
}

fn verify_prepared_commit(
    worktree_path: &Path,
    expected_parent: &str,
    commit_id: Oid,
    expected_tree: Oid,
) -> Result<()> {
    let repo = crate::git_repository::open(worktree_path).with_context(|| {
        format!(
            "failed to verify prepared worktree {}",
            worktree_path.display()
        )
    })?;
    let commit = repo
        .find_commit(commit_id)
        .context("failed to find prepared publication commit")?;
    let expected_parent =
        Oid::from_str(expected_parent).context("reviewed publication parent HEAD is malformed")?;
    if commit.parent_count() != 1
        || commit.parent_id(0).ok() != Some(expected_parent)
        || commit.tree_id() != expected_tree
        || repo.head().ok().and_then(|head| head.target()) != Some(commit_id)
    {
        bail!("prepared publication commit did not match the reviewed parent, tree, and HEAD");
    }
    Ok(())
}

fn publication_report_from_preview(
    options: PrPublicationOptions,
    preview: MergeApplyPreview,
) -> Result<PrPublicationReport> {
    let primary_repo = crate::git_repository::open(&preview.candidate.metadata.primary_repo_root)
        .context("failed to open primary repository")?;
    let base = options.squash_onto.clone().map(Ok).unwrap_or_else(|| {
        current_branch_name(&primary_repo).map(|name| name.unwrap_or_else(|| "HEAD".to_string()))
    })?;
    let body = pr_body(&preview);
    let status = if preview.safety.readiness.status == ApplyReadinessStatus::Blocked {
        PrPublicationStatus::Blocked
    } else {
        PrPublicationStatus::Preview
    };
    let next_action = match status {
        PrPublicationStatus::Blocked => "resolve merge-preview blockers before publishing",
        PrPublicationStatus::Preview => "run pr publish with an explicit forge when ready",
        PrPublicationStatus::Published => "review the created pull request",
    }
    .to_string();

    Ok(PrPublicationReport {
        status,
        agent_id: options.agent_id,
        branch: preview.candidate.metadata.branch.clone(),
        base,
        base_head: preview.candidate.metadata.primary_head.clone(),
        remote: remote_url(&primary_repo, "origin")
            .ok()
            .map(|url| redact_remote_url(&url)),
        forge: options.forge,
        draft: options.draft,
        title: pr_title(&preview),
        body_summary: summarize_text(&body, SUMMARY_LIMIT),
        changed_paths: preview.candidate.changed_paths.clone(),
        validation_status: preview.safety.validation.status,
        validation_required: preview.safety.validation_required,
        readiness: preview.safety.readiness.status,
        blockers: preview.safety.readiness.blockers.clone(),
        commit_id: None,
        head_id: preview.candidate.metadata.agent_head.clone(),
        pr_url: None,
        pushed: false,
        created: false,
        publication_receipt: None,
        next_action,
        preview,
    })
}

pub fn publish_pr(options: PrPublicationOptions) -> Result<PrPublicationReport> {
    ensure_worktree_publication_options(&options)?;
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo_root);
    let write_lease = manager
        .acquire_write_execution_lease(&options.agent_id)
        .with_context(|| {
            format!(
                "failed to acquire publication write authority for agent '{}'",
                options.agent_id
            )
        })?;
    publish_pr_with_write_lease(options, &write_lease)
}

fn ensure_worktree_publication_options(options: &PrPublicationOptions) -> Result<()> {
    if options.from_branch.is_some() {
        bail!("worktree publication entrypoint cannot be used with --from-branch");
    }
    if options.squash_onto.is_some() {
        bail!("--squash-onto requires --from-branch");
    }
    if !options.exclude_paths.is_empty() {
        bail!("--exclude requires --from-branch");
    }
    Ok(())
}

pub fn publish_pr_with_validation_requirement(
    options: PrPublicationOptions,
    require_validation: bool,
) -> Result<PrPublicationReport> {
    let evidence = ValidationEvidenceBundle::legacy(options.validations.clone());
    publish_pr_with_validation_evidence(options, require_validation, evidence)
}

pub fn publish_pr_with_validation_evidence(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<PrPublicationReport> {
    if options.from_branch.is_some() {
        return publish_branch_pr_with_validation_evidence(
            options,
            require_validation,
            validation_evidence,
        );
    }
    ensure_worktree_publication_options(&options)?;
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo_root);
    let write_lease = manager
        .acquire_write_execution_lease(&options.agent_id)
        .with_context(|| {
            format!(
                "failed to acquire publication write authority for agent '{}'",
                options.agent_id
            )
        })?;
    publish_pr_with_validation_evidence_and_write_lease(
        options,
        require_validation,
        validation_evidence,
        &write_lease,
    )
}

#[cfg(all(test, target_os = "linux"))]
fn publish_pr_with_validation_evidence_after_lock<F>(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    after_lock: F,
) -> Result<PrPublicationReport>
where
    F: FnOnce(),
{
    ensure_worktree_publication_options(&options)?;
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo_root);
    let write_lease = manager
        .acquire_write_execution_lease(&options.agent_id)
        .with_context(|| {
            format!(
                "failed to acquire publication write authority for agent '{}'",
                options.agent_id
            )
        })?;
    publish_pr_with_validation_evidence_and_write_lease_after_lock(
        options,
        require_validation,
        validation_evidence,
        &write_lease,
        after_lock,
        None,
    )
}

/// Publishes under a borrowed managed-worktree write lease.
///
/// Callers such as Autopilot retain the lease across validation, publication,
/// and subsequent review. This function verifies the lease binding, then
/// acquires the repository mutation lock without reacquiring either lock. Both
/// locks use nonblocking acquisition, and standalone publication takes them in
/// write-lease then repository-lock order to match this borrowed path.
pub(crate) fn publish_pr_with_validation_evidence_and_write_lease(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<PrPublicationReport> {
    publish_pr_with_validation_evidence_and_write_lease_after_lock(
        options,
        require_validation,
        validation_evidence,
        write_lease,
        || {},
        None,
    )
}

pub(crate) fn publish_pr_with_write_lease(
    options: PrPublicationOptions,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<PrPublicationReport> {
    let evidence = ValidationEvidenceBundle::legacy(options.validations.clone());
    publish_pr_with_validation_evidence_and_write_lease(options, false, evidence, write_lease)
}

/// Publishes a previously prepared candidate with mandatory exact validation
/// evidence. There is intentionally no `require_validation` argument: callers
/// cannot downgrade this strict bridge to legacy or unbound validation.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn publish_prepared_pr_with_write_lease(
    options: PrPublicationOptions,
    bound_evidence: &BoundValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<PrPublicationReport> {
    if bound_evidence.binding().agent_id != options.agent_id {
        bail!("strict publication evidence belongs to a different agent");
    }
    publish_pr_with_validation_evidence_and_write_lease(
        options,
        true,
        bound_evidence.evidence().clone(),
        write_lease,
    )
}

pub(crate) fn publish_prepared_pr_with_source_guard(
    options: PrPublicationOptions,
    bound_evidence: &BoundValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
    source_guard: Option<ExternalSourceGuard>,
) -> Result<PrPublicationReport> {
    if bound_evidence.binding().agent_id != options.agent_id {
        bail!("strict publication evidence belongs to a different agent");
    }
    publish_pr_with_validation_evidence_and_write_lease_after_lock(
        options,
        true,
        bound_evidence.evidence().clone(),
        write_lease,
        || {},
        source_guard,
    )
}

fn publish_pr_with_validation_evidence_and_write_lease_after_lock<F>(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
    after_lock: F,
    source_guard: Option<ExternalSourceGuard>,
) -> Result<PrPublicationReport>
where
    F: FnOnce(),
{
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo_root);
    manager.verify_write_execution_lease(&options.agent_id, write_lease)?;
    let _lock = RepoCommonLock::acquire(&repo_root, "pr-publish")?;
    after_lock();
    publish_pr_with_verified_authority(
        options,
        require_validation,
        validation_evidence,
        write_lease,
        repo_root,
        source_guard,
    )
}

fn publish_pr_with_verified_authority(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
    repo_root: PathBuf,
    source_guard: Option<ExternalSourceGuard>,
) -> Result<PrPublicationReport> {
    let mut report = preview_pr_with_validation_evidence_and_write_lease(
        options.clone(),
        require_validation,
        validation_evidence.clone(),
        write_lease,
    )?;
    if report.readiness == ApplyReadinessStatus::Blocked {
        return Ok(report);
    }

    let worktree_path = report.preview.candidate.metadata.worktree_path.clone();
    let needs_commit = has_uncommitted_changes(&worktree_path)?;
    if require_validation && needs_commit {
        return Ok(block_publication(
            report,
            ApplyBlocker::ValidationMissing,
            "candidate-bound publication requires a clean, committed agent candidate",
            "commit the candidate, rerun pr preview, validate that exact binding, create a bound envelope, then rerun pr publish",
        ));
    }

    let originally_reviewed = report.preview.candidate.validation_binding.clone();
    let mut local_commit = None;
    if needs_commit {
        report = preview_pr_with_validation_evidence_and_write_lease(
            options.clone(),
            false,
            validation_evidence.clone(),
            write_lease,
        )?;
        if report.readiness == ApplyReadinessStatus::Blocked {
            return Ok(report);
        }
        if has_uncommitted_changes(&worktree_path)? {
            let commit_id = commit_agent_changes(
                &worktree_path,
                &report.agent_id,
                &report.changed_paths,
                &report.preview,
            )?;
            local_commit = Some(commit_id.to_string());
            if has_uncommitted_changes(&worktree_path)? {
                let mut changed_during_commit =
                    preview_pr_with_validation_evidence_and_write_lease(
                        options.clone(),
                        false,
                        validation_evidence.clone(),
                        write_lease,
                    )?;
                changed_during_commit.commit_id = local_commit.clone();
                changed_during_commit.head_id = changed_during_commit
                    .preview
                    .candidate
                    .metadata
                    .agent_head
                    .clone();
                return Ok(block_publication(
                    changed_during_commit,
                    ApplyBlocker::StaleBase,
                    "agent worktree changed while the local publication commit was being created",
                    "review and commit the remaining worktree changes, then rerun pr preview before publishing",
                ));
            }
        }
    }

    let mut after_local = preview_pr_with_validation_evidence_and_write_lease(
        options.clone(),
        require_validation,
        validation_evidence.clone(),
        write_lease,
    )?;
    if after_local.readiness == ApplyReadinessStatus::Blocked {
        after_local.commit_id = local_commit.clone();
        after_local.head_id = after_local.preview.candidate.metadata.agent_head.clone();
        return Ok(after_local);
    }
    if !needs_commit && after_local.preview.candidate.validation_binding != originally_reviewed {
        return Ok(block_publication(
            after_local,
            ApplyBlocker::StaleBase,
            "agent or primary candidate changed after the publication preview",
            "rerun pr preview and validation for the current committed candidate before publishing",
        ));
    }
    let reviewed_binding = after_local.preview.candidate.validation_binding.clone();
    let published_commit = if require_validation {
        reviewed_binding.agent_head.clone()
    } else {
        local_commit.clone()
    };
    after_local.commit_id = published_commit.clone();
    after_local.head_id = after_local.preview.candidate.metadata.agent_head.clone();

    let primary_repo =
        crate::git_repository::open(&repo_root).context("failed to open primary repository")?;
    let raw_remote_url = match after_local.forge {
        ForgeKind::Fake => None,
        ForgeKind::Git => Some(
            remote_url(&primary_repo, "origin")
                .context("Git publication requires an 'origin' remote")?,
        ),
        ForgeKind::Github => Some(
            remote_url(&primary_repo, "origin")
                .context("GitHub PR publication requires an 'origin' remote")?,
        ),
    };

    let mut final_report = preview_pr_with_validation_evidence_and_write_lease(
        options,
        require_validation,
        validation_evidence,
        write_lease,
    )?;
    final_report.commit_id = published_commit;
    final_report.head_id = final_report.preview.candidate.metadata.agent_head.clone();
    final_report.remote = raw_remote_url.as_deref().map(redact_remote_url);
    if final_report.readiness == ApplyReadinessStatus::Blocked {
        return Ok(final_report);
    }
    if final_report.preview.candidate.validation_binding != reviewed_binding {
        return Ok(block_publication(
            final_report,
            ApplyBlocker::StaleBase,
            "agent or primary candidate changed before external publication",
            "rerun pr preview and validation for the current committed candidate before publishing",
        ));
    }
    complete_pr_publication_effects(
        final_report,
        &repo_root,
        &worktree_path,
        raw_remote_url,
        source_guard,
    )
}

fn preview_branch_pr_with_validation_evidence(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<PrPublicationReport> {
    ensure_branch_publication_options(&options)?;
    let (preview, excluded_reference) =
        build_branch_publication_preview(&options, require_validation, validation_evidence)?;
    let report = publication_report_from_preview(options, preview)?;
    Ok(block_excluded_reference_if_needed(
        report,
        excluded_reference,
    ))
}

fn publish_branch_pr_with_validation_evidence(
    options: PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<PrPublicationReport> {
    ensure_branch_publication_options(&options)?;
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let _lock = RepoCommonLock::acquire(&repo_root, "pr-publish")?;
    let mut report = preview_branch_pr_with_validation_evidence(
        options.clone(),
        require_validation,
        validation_evidence.clone(),
    )?;
    if report.readiness == ApplyReadinessStatus::Blocked {
        return Ok(report);
    }
    let reviewed_binding = report.preview.candidate.validation_binding.clone();
    let published_commit = reviewed_binding.agent_head.clone();
    report.commit_id = published_commit.clone();
    report.head_id = report.preview.candidate.metadata.agent_head.clone();

    let primary_repo =
        crate::git_repository::open(&repo_root).context("failed to open primary repository")?;
    let raw_remote_url = publication_remote_url_for_forge(report.forge, &primary_repo)?;
    if options.squash_onto.is_some() || !options.exclude_paths.is_empty() {
        let materialized = materialize_branch_publication_import_commit(&options)?;
        if Some(materialized.to_string()) != reviewed_binding.agent_head {
            return Ok(block_publication(
                report,
                ApplyBlocker::StaleBase,
                "branch publication import commit changed before external publication",
                "rerun pr preview and validation for the current branch candidate before publishing",
            ));
        }
    }

    let mut final_report = preview_branch_pr_with_validation_evidence(
        options,
        require_validation,
        validation_evidence,
    )?;
    final_report.commit_id = published_commit;
    final_report.head_id = final_report.preview.candidate.metadata.agent_head.clone();
    final_report.remote = raw_remote_url.as_deref().map(redact_remote_url);
    if final_report.readiness == ApplyReadinessStatus::Blocked {
        return Ok(final_report);
    }
    if final_report.preview.candidate.validation_binding != reviewed_binding {
        return Ok(block_publication(
            final_report,
            ApplyBlocker::StaleBase,
            "branch publication candidate changed before external publication",
            "rerun pr preview and validation for the current branch candidate before publishing",
        ));
    }
    complete_pr_publication_effects(final_report, &repo_root, &repo_root, raw_remote_url, None)
}

fn ensure_branch_publication_options(options: &PrPublicationOptions) -> Result<()> {
    let branch = options
        .from_branch
        .as_deref()
        .context("--from-branch is required for branch publication")?;
    validate_publication_branch_name(branch, "from-branch")?;
    if let Some(base) = options.squash_onto.as_deref() {
        validate_publication_branch_name(base, "squash-onto")?;
    }
    Ok(())
}

fn publication_remote_url_for_forge(forge: ForgeKind, repo: &Repository) -> Result<Option<String>> {
    match forge {
        ForgeKind::Fake => Ok(None),
        ForgeKind::Git => Ok(Some(
            remote_url(repo, "origin").context("Git publication requires an 'origin' remote")?,
        )),
        ForgeKind::Github => Ok(Some(
            remote_url(repo, "origin")
                .context("GitHub PR publication requires an 'origin' remote")?,
        )),
    }
}

fn build_branch_publication_preview(
    options: &PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<(MergeApplyPreview, Option<ExcludedReference>)> {
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let repo = crate::git_repository::open(&repo_root)
        .with_context(|| format!("failed to open primary repository {}", repo_root.display()))?;
    let source_branch = options
        .from_branch
        .as_deref()
        .context("--from-branch is required for branch publication")?;
    let base_branch = branch_publication_base(&repo, options.squash_onto.as_deref())?;
    if source_branch == base_branch {
        bail!("--from-branch must differ from the publication base branch");
    }

    let excluded_paths = normalize_exclude_paths(&options.exclude_paths)?;
    let source_oid = branch_head_oid(&repo, source_branch, "from-branch")?;
    let base_oid = branch_head_oid(&repo, &base_branch, "publication base")?;
    let current_head = repo.head().ok().and_then(|head| head.target());
    let source_commit = repo
        .find_commit(source_oid)
        .with_context(|| format!("failed to read from-branch commit {source_oid}"))?;
    let base_commit = repo
        .find_commit(base_oid)
        .with_context(|| format!("failed to read publication base commit {base_oid}"))?;
    let source_tree = source_commit
        .tree()
        .context("failed to read from-branch tree")?;
    let publish_tree_id = filtered_tree_id(&repo, &source_tree, &excluded_paths)?;
    let needs_import = options.squash_onto.is_some() || !excluded_paths.is_empty();
    let (publish_head, merge_base) = if needs_import {
        (
            planned_squashed_import_commit_oid(
                &repo,
                &base_commit,
                publish_tree_id,
                source_branch,
                source_oid,
                &base_branch,
                &excluded_paths,
            )?,
            Some(base_oid),
        )
    } else {
        (source_oid, merge_base_or_none(&repo, base_oid, source_oid)?)
    };

    let base_tree = base_commit
        .tree()
        .context("failed to read publication base tree")?;
    let publish_tree = repo
        .find_tree(publish_tree_id)
        .context("failed to read branch publication tree")?;
    let (changes, raw_diff) = diff_trees(&repo, &base_tree, &publish_tree)?;
    let changed_paths = changes
        .iter()
        .map(|change| change.path.clone())
        .collect::<Vec<_>>();
    let claimed_paths = if options.claimed_paths.is_empty() {
        changed_paths.clone()
    } else {
        merge::normalize_claim_paths(options.claimed_paths.clone())?
    };
    let unclaimed_changed_paths = merge::unclaimed_paths(&changed_paths, &claimed_paths);
    let presented_diff = merge::patch_text_for_json(&raw_diff);
    let metadata = WorktreeMergeMetadata {
        agent_id: options.agent_id.clone(),
        worktree_path: repo_root.clone(),
        branch: branch_publication_report_branch(source_branch, needs_import),
        primary_repo_root: repo_root,
        primary_head: Some(base_oid.to_string()),
        agent_head: Some(publish_head.to_string()),
        merge_base: merge_base.map(|oid| oid.to_string()),
        base_matches_primary: Some(current_head == Some(base_oid) && merge_base == Some(base_oid)),
    };
    let validation_binding = merge::candidate_validation_binding(&metadata, &raw_diff)?;
    let validations = validation_evidence.reports();
    let diff = DiffOutput {
        summary: summarize_text(&presented_diff, options_diff_summary_limit()),
        full: Some(presented_diff),
    };
    let candidate = MergeCandidate {
        metadata,
        claimed_paths,
        changed_paths: changed_paths.clone(),
        changes,
        unclaimed_changed_paths,
        diff,
        validations,
        validation_binding,
        validation_evidence,
        raw_diff,
        snapshot_tree: publish_tree_id,
    };
    let excluded_reference = find_excluded_reference(&repo, &publish_tree, &excluded_paths)?;
    let preview = merge::build_merge_apply_preview(
        candidate,
        MergeForceOptions::default(),
        require_validation,
        merge::MergeApplyReviewIntent {
            require_validation_after_candidate: require_validation,
            ..Default::default()
        },
    )?;
    Ok((preview, excluded_reference))
}

fn options_diff_summary_limit() -> usize {
    merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT
}

fn branch_publication_base(repo: &Repository, squash_onto: Option<&str>) -> Result<String> {
    if let Some(base) = squash_onto {
        validate_publication_branch_name(base, "squash-onto")?;
        return Ok(base.to_string());
    }
    current_branch_name(repo)?
        .filter(|branch| branch != "HEAD")
        .context("branch publication requires a checked-out base branch or --squash-onto")
}

fn branch_head_oid(repo: &Repository, branch: &str, label: &str) -> Result<Oid> {
    validate_publication_branch_name(branch, label)?;
    let branch = repo
        .find_branch(branch, BranchType::Local)
        .with_context(|| format!("{label} branch '{branch}' was not found locally"))?;
    branch
        .get()
        .target()
        .with_context(|| format!("{label} branch did not point at a commit"))
}

fn normalize_exclude_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    paths
        .iter()
        .map(|path| normalize_repo_relative_path(path).map_err(anyhow::Error::from))
        .collect::<Result<BTreeSet<_>>>()
        .map(|paths| paths.into_iter().collect())
}

fn merge_base_or_none(repo: &Repository, base: Oid, head: Oid) -> Result<Option<Oid>> {
    match repo.merge_base(base, head) {
        Ok(oid) => Ok(Some(oid)),
        Err(error) if error.code() == git2::ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error).context("failed to compute branch publication merge base"),
    }
}

fn branch_publication_report_branch(source_branch: &str, import_commit: bool) -> String {
    if import_commit {
        format!(
            "maco/branch-publish/{}-{:016x}",
            sanitize_url_segment(source_branch),
            stable_hash(source_branch.as_bytes())
        )
    } else {
        source_branch.to_string()
    }
}

fn planned_squashed_import_commit_oid(
    repo: &Repository,
    base_commit: &git2::Commit<'_>,
    tree_id: Oid,
    source_branch: &str,
    source_oid: Oid,
    base_branch: &str,
    excluded_paths: &[PathBuf],
) -> Result<Oid> {
    let bytes = squashed_import_commit_bytes(
        repo,
        base_commit,
        tree_id,
        source_branch,
        source_oid,
        base_branch,
        excluded_paths,
    )?;
    Oid::hash_object(ObjectType::Commit, &bytes)
        .context("failed to hash deterministic branch publication import commit")
}

fn materialize_branch_publication_import_commit(options: &PrPublicationOptions) -> Result<Oid> {
    let repo_root = discover_primary_repo_root(&options.repo)?;
    let repo = crate::git_repository::open(&repo_root)
        .with_context(|| format!("failed to open primary repository {}", repo_root.display()))?;
    let source_branch = options
        .from_branch
        .as_deref()
        .context("--from-branch is required for branch publication")?;
    let base_branch = branch_publication_base(&repo, options.squash_onto.as_deref())?;
    let excluded_paths = normalize_exclude_paths(&options.exclude_paths)?;
    let source_oid = branch_head_oid(&repo, source_branch, "from-branch")?;
    let base_oid = branch_head_oid(&repo, &base_branch, "publication base")?;
    let source_commit = repo
        .find_commit(source_oid)
        .with_context(|| format!("failed to read from-branch commit {source_oid}"))?;
    let base_commit = repo
        .find_commit(base_oid)
        .with_context(|| format!("failed to read publication base commit {base_oid}"))?;
    let source_tree = source_commit
        .tree()
        .context("failed to read from-branch tree")?;
    let publish_tree_id = filtered_tree_id(&repo, &source_tree, &excluded_paths)?;
    let bytes = squashed_import_commit_bytes(
        &repo,
        &base_commit,
        publish_tree_id,
        source_branch,
        source_oid,
        &base_branch,
        &excluded_paths,
    )?;
    let oid = Oid::hash_object(ObjectType::Commit, &bytes)
        .context("failed to hash deterministic branch publication import commit")?;
    let written = repo
        .odb()
        .context("failed to open publication object database")?
        .write(ObjectType::Commit, &bytes)
        .context("failed to write deterministic branch publication import commit")?;
    if written != oid {
        bail!("written branch publication import commit did not match its planned OID");
    }
    Ok(written)
}

fn squashed_import_commit_bytes(
    repo: &Repository,
    base_commit: &git2::Commit<'_>,
    tree_id: Oid,
    source_branch: &str,
    source_oid: Oid,
    base_branch: &str,
    excluded_paths: &[PathBuf],
) -> Result<Vec<u8>> {
    let tree = repo
        .find_tree(tree_id)
        .context("failed to read filtered branch tree for squash import")?;
    let signature = deterministic_publication_signature()?;
    let message =
        squashed_import_commit_message(source_branch, source_oid, base_branch, excluded_paths);
    let buffer = repo
        .commit_create_buffer(&signature, &signature, &message, &tree, &[base_commit])
        .context("failed to build deterministic branch publication import commit")?;
    Ok(buffer.as_ref().to_vec())
}

fn deterministic_publication_signature() -> Result<Signature<'static>> {
    Signature::new(
        "maco publication",
        "maco-publication@example.invalid",
        &Time::new(0, 0),
    )
    .context("failed to build deterministic publication signature")
}

fn squashed_import_commit_message(
    source_branch: &str,
    source_oid: Oid,
    base_branch: &str,
    excluded_paths: &[PathBuf],
) -> String {
    let mut message = format!(
        "maco: import {source_branch} snapshot\n\nSource branch: {source_branch}\nSource commit: {source_oid}\nBase branch: {base_branch}\n"
    );
    if !excluded_paths.is_empty() {
        message.push_str("\nExcluded paths:\n");
        for path in excluded_paths {
            message.push_str("- ");
            message.push_str(&merge::path_json_text(path));
            message.push('\n');
        }
    }
    message
}

fn filtered_tree_id(
    repo: &Repository,
    source_tree: &Tree<'_>,
    excluded_paths: &[PathBuf],
) -> Result<Oid> {
    if excluded_paths.is_empty() {
        return Ok(source_tree.id());
    }
    let mut tree_id = source_tree.id();
    for path in excluded_paths {
        let tree = repo
            .find_tree(tree_id)
            .context("failed to read tree while applying publication exclusions")?;
        tree_id = remove_path_from_tree(repo, &tree, path)?;
    }
    Ok(tree_id)
}

fn remove_path_from_tree(repo: &Repository, tree: &Tree<'_>, path: &Path) -> Result<Oid> {
    let components = repo_path_components(path)?;
    remove_components_from_tree(repo, tree, &components)
}

fn remove_components_from_tree(
    repo: &Repository,
    tree: &Tree<'_>,
    components: &[String],
) -> Result<Oid> {
    let name = components
        .first()
        .context("publication exclusion path was empty")?;
    let mut builder = repo
        .treebuilder(Some(tree))
        .context("failed to create tree filter builder")?;
    if components.len() == 1 {
        match builder.remove(name.as_str()) {
            Ok(()) => {}
            Err(error) if error.code() == git2::ErrorCode::NotFound => {}
            Err(error) => return Err(error).context("failed to remove excluded path from tree"),
        }
        return builder.write().context("failed to write filtered tree");
    }
    if let Some(entry) = tree.get_name(name) {
        if entry.kind() == Some(ObjectType::Tree) {
            let child = entry
                .to_object(repo)
                .context("failed to read tree entry for exclusion")?
                .peel_to_tree()
                .context("failed to peel exclusion entry to tree")?;
            let child_id = remove_components_from_tree(repo, &child, &components[1..])?;
            builder
                .insert(name.as_str(), child_id, 0o040000)
                .context("failed to insert filtered subtree")?;
        }
    }
    builder.write().context("failed to write filtered tree")
}

fn repo_path_components(path: &Path) -> Result<Vec<String>> {
    path.components()
        .map(|component| match component {
            std::path::Component::Normal(segment) => segment
                .to_str()
                .map(|segment| segment.to_string())
                .context("publication path component was not UTF-8"),
            _ => bail!("publication path was not normalized"),
        })
        .collect()
}

fn diff_trees(
    repo: &Repository,
    base_tree: &Tree<'_>,
    publish_tree: &Tree<'_>,
) -> Result<(Vec<ChangedPath>, Vec<u8>)> {
    let mut options = DiffOptions::new();
    let diff = repo
        .diff_tree_to_tree(Some(base_tree), Some(publish_tree), Some(&mut options))
        .context("failed to diff branch publication trees")?;
    let changes = diff
        .deltas()
        .map(|delta| {
            let path = delta
                .new_file()
                .path()
                .or_else(|| delta.old_file().path())
                .context("branch publication diff omitted path")?
                .to_path_buf();
            Ok(ChangedPath {
                path,
                kind: change_kind_from_delta(delta.status()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut raw_diff = Vec::new();
    diff.print(DiffFormat::Patch, |_delta, _hunk, line| {
        if matches!(line.origin(), ' ' | '+' | '-') {
            raw_diff.push(line.origin() as u8);
        }
        raw_diff.extend_from_slice(line.content());
        true
    })
    .context("failed to render branch publication diff")?;
    Ok((changes, raw_diff))
}

fn change_kind_from_delta(delta: Delta) -> ChangeKind {
    match delta {
        Delta::Added => ChangeKind::Added,
        Delta::Deleted => ChangeKind::Deleted,
        Delta::Modified => ChangeKind::Modified,
        Delta::Renamed => ChangeKind::Renamed,
        Delta::Typechange => ChangeKind::Typechange,
        Delta::Untracked => ChangeKind::Untracked,
        Delta::Conflicted => ChangeKind::Conflicted,
        _ => ChangeKind::Unknown,
    }
}

#[derive(Debug)]
struct ExcludedReference {
    excluded_path: PathBuf,
    referencing_path: PathBuf,
    pattern: String,
}

fn find_excluded_reference(
    repo: &Repository,
    tree: &Tree<'_>,
    excluded_paths: &[PathBuf],
) -> Result<Option<ExcludedReference>> {
    if excluded_paths.is_empty() {
        return Ok(None);
    }
    let patterns = excluded_paths
        .iter()
        .map(|path| (path.clone(), excluded_reference_patterns(path)))
        .collect::<Vec<_>>();
    find_excluded_reference_in_tree(repo, tree, PathBuf::new(), &patterns)
}

fn find_excluded_reference_in_tree(
    repo: &Repository,
    tree: &Tree<'_>,
    prefix: PathBuf,
    patterns: &[(PathBuf, Vec<String>)],
) -> Result<Option<ExcludedReference>> {
    for entry in tree {
        let name = entry
            .name()
            .context("publication tree entry name was not UTF-8")?;
        let path = prefix.join(name);
        match entry.kind() {
            Some(ObjectType::Tree) => {
                let child = entry
                    .to_object(repo)
                    .context("failed to read publication subtree")?
                    .peel_to_tree()
                    .context("failed to peel publication subtree")?;
                if let Some(reference) =
                    find_excluded_reference_in_tree(repo, &child, path, patterns)?
                {
                    return Ok(Some(reference));
                }
            }
            Some(ObjectType::Blob) => {
                let blob = entry
                    .to_object(repo)
                    .context("failed to read publication blob")?
                    .peel_to_blob()
                    .context("failed to peel publication blob")?;
                if blob.size() > MAX_EXCLUSION_REFERENCE_FILE_BYTES {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(blob.content()) else {
                    continue;
                };
                for (excluded_path, excluded_patterns) in patterns {
                    if let Some(pattern) = excluded_patterns
                        .iter()
                        .find(|pattern| text.contains(pattern.as_str()))
                    {
                        return Ok(Some(ExcludedReference {
                            excluded_path: excluded_path.clone(),
                            referencing_path: path,
                            pattern: pattern.clone(),
                        }));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

fn excluded_reference_patterns(path: &Path) -> Vec<String> {
    let mut patterns = vec![merge::path_json_text(path)];
    if let Some(file_name) = path.file_name().and_then(|name| name.to_str()) {
        patterns.push(format!("\"{file_name}\""));
        patterns.push(format!("r#\"{file_name}\"#"));
    }
    if let Some(module) = rust_module_name(path) {
        patterns.push(format!("mod {module};"));
        patterns.push(format!("pub mod {module};"));
        patterns.push(format!("mod {module} {{"));
    }
    patterns.sort();
    patterns.dedup();
    patterns
}

fn rust_module_name(path: &Path) -> Option<String> {
    if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    if stem == "mod" {
        path.parent()?
            .file_name()?
            .to_str()
            .map(ToString::to_string)
    } else {
        Some(stem.to_string())
    }
}

fn block_excluded_reference_if_needed(
    report: PrPublicationReport,
    reference: Option<ExcludedReference>,
) -> PrPublicationReport {
    let Some(reference) = reference else {
        return report;
    };
    let message = format!(
        "published tree still references excluded path {} from {} using '{}'",
        merge::path_json_text(&reference.excluded_path),
        merge::path_json_text(&reference.referencing_path),
        reference.pattern
    );
    block_publication(
        report,
        ApplyBlocker::ExcludedReference,
        &message,
        "remove the reference to the excluded path or publish without that exclusion",
    )
}

fn block_publication_coordination_admission(
    report: PrPublicationReport,
    error: anyhow::Error,
) -> PrPublicationReport {
    block_publication(
        report,
        ApplyBlocker::PrimaryStateChanged,
        &format!("remote coordination publication admission failed: {error:#}"),
        "resolve remote coordination admission, then rerun the same pr publish command",
    )
}

fn complete_pr_publication_effects(
    mut report: PrPublicationReport,
    repo_root: &Path,
    worktree_path: &Path,
    raw_remote_url: Option<String>,
    source_guard: Option<ExternalSourceGuard>,
) -> Result<PrPublicationReport> {
    let coordination = if matches!(report.forge, ForgeKind::Fake) {
        PublicationCoordinationAdmission::LocalOnly
    } else {
        match PublicationCoordinationAdmission::establish(
            repo_root,
            &report.agent_id,
            &report.changed_paths,
            None,
        ) {
            Ok(admission) => admission,
            Err(error) => {
                return Ok(block_publication_coordination_admission(report, error));
            }
        }
    };
    let mut coordination_guard = PublicationCoordinationGuard::new(coordination);
    match report.forge {
        ForgeKind::Fake => {
            report.pr_url = Some(fake_pr_url(
                &report.agent_id,
                &report.branch,
                &report.changed_paths,
            ));
            report.created = true;
            report.next_action = "review the fake pull request report locally".to_string();
        }
        ForgeKind::Git => {
            let expected_head = report
                .head_id
                .as_deref()
                .context("validated publication candidate has no HEAD commit")?
                .to_string();
            let remote_url = raw_remote_url
                .as_deref()
                .context("Git publication report has no origin URL")?;
            let mut bundle = PublicationCoordinationBundle::open(
                coordination_guard.take_admission(),
                repo_root,
                &report,
                "origin",
                remote_url,
                &expected_head,
                source_guard.clone(),
            )?;
            report.publication_receipt = Some(bundle.transaction.receipt());
            if let Err(error) = ensure_remote_expected_commit_for_bundle(worktree_path, &mut bundle)
            {
                let report =
                    publication_transaction_failure(report, &mut bundle.transaction, error);
                coordination_guard.restore_admission(bundle.coordination);
                return Ok(report);
            }
            report.pushed = true;
            report.created = false;
            report.pr_url = None;
            report.next_action = "open a pull request on your Git host manually".to_string();
            let previous = bundle.transaction.journal.clone();
            bundle
                .transaction
                .advance_phase(PublicationTransactionPhase::Completed);
            bundle.transaction.journal.last_error = None;
            if let Err(error) = bundle.transaction.persist_if_changed(&previous) {
                let report =
                    publication_transaction_failure(report, &mut bundle.transaction, error);
                coordination_guard.restore_admission(bundle.coordination);
                return Ok(report);
            }
            report.publication_receipt = Some(bundle.transaction.receipt());
            coordination_guard.restore_admission(bundle.coordination);
        }
        ForgeKind::Github => {
            let expected_head = report
                .head_id
                .as_deref()
                .context("validated publication candidate has no HEAD commit")?
                .to_string();
            let remote_url = raw_remote_url
                .as_deref()
                .context("GitHub publication report has no origin URL")?;
            publication_remote_transport(remote_url)?;
            merge::resolve_trusted_executable("gh")
                .context("GitHub publication requires a trusted gh executable")?;
            let mut bundle = PublicationCoordinationBundle::open(
                coordination_guard.take_admission(),
                repo_root,
                &report,
                "origin",
                remote_url,
                &expected_head,
                source_guard.clone(),
            )?;
            report.publication_receipt = Some(bundle.transaction.receipt());
            if let Err(error) =
                ensure_github_remote_expected_commit_for_bundle(worktree_path, &mut bundle)
            {
                let report =
                    publication_transaction_failure(report, &mut bundle.transaction, error);
                coordination_guard.restore_admission(bundle.coordination);
                return Ok(report);
            }
            report.pushed = true;
            report.publication_receipt = Some(bundle.transaction.receipt());
            let github = match reconcile_github_pr_for_bundle(worktree_path, &mut bundle) {
                Ok(github) => github,
                Err(error) => {
                    let report =
                        publication_transaction_failure(report, &mut bundle.transaction, error);
                    coordination_guard.restore_admission(bundle.coordination);
                    return Ok(report);
                }
            };
            report.pr_url = Some(github.url);
            report.pushed = true;
            report.created = github.created;
            report.next_action = "review the draft pull request on GitHub".to_string();
            let previous = bundle.transaction.journal.clone();
            bundle
                .transaction
                .advance_phase(PublicationTransactionPhase::Completed);
            bundle.transaction.journal.last_error = None;
            if let Err(error) = bundle.transaction.persist_if_changed(&previous) {
                let report =
                    publication_transaction_failure(report, &mut bundle.transaction, error);
                coordination_guard.restore_admission(bundle.coordination);
                return Ok(report);
            }
            report.publication_receipt = Some(bundle.transaction.receipt());
            coordination_guard.restore_admission(bundle.coordination);
        }
    }

    report.status = PrPublicationStatus::Published;
    coordination_guard.finish_success()?;
    Ok(report)
}

fn block_publication(
    mut report: PrPublicationReport,
    blocker: ApplyBlocker,
    message: &str,
    next_action: &str,
) -> PrPublicationReport {
    let paths = report.preview.candidate.changed_paths.clone();
    report.preview.safety.readiness.blockers.push(blocker);
    report.preview.safety.readiness.blockers.sort();
    report.preview.safety.readiness.blockers.dedup();
    report
        .preview
        .safety
        .readiness
        .details
        .push(ApplyBlockerDetail {
            kind: blocker,
            disposition: ApplyBlockerDisposition::Blocked,
            check_status: SafetyCheckStatus::Failed,
            paths,
            message: Some(message.to_string()),
            validation_reports: report.preview.candidate.validations.clone(),
            validation_commands: report.preview.safety.candidate_validation_commands.clone(),
            next_safe_operation: Some(next_action.to_string()),
        });
    report.preview.safety.readiness.status = ApplyReadinessStatus::Blocked;
    report.status = PrPublicationStatus::Blocked;
    report.readiness = ApplyReadinessStatus::Blocked;
    report.blockers = report.preview.safety.readiness.blockers.clone();
    report.pushed = false;
    report.created = false;
    report.pr_url = None;
    report.next_action = next_action.to_string();
    report
}

fn publication_transaction_failure(
    mut report: PrPublicationReport,
    transaction: &mut PublicationTransaction,
    error: anyhow::Error,
) -> PrPublicationReport {
    let mut message = format!("{error:#}");
    transaction.journal.last_error = Some(message.clone());
    if let Err(journal_error) = transaction.persist() {
        message.push_str(&format!(
            "; additionally failed to persist the latest transaction error: {journal_error:#}"
        ));
        transaction.journal.last_error = Some(message.clone());
    }
    report.status = PrPublicationStatus::Blocked;
    // A failing attempt has no current end-to-end observation. The durable receipt retains the
    // last verified push OID, but the report must not present that historical observation as the
    // current attempt's success.
    report.pushed = false;
    report.pr_url = transaction.journal.pr_url.clone();
    report.created = transaction.journal.created_by_transaction;
    report.publication_receipt = Some(transaction.receipt());
    report.next_action = format!(
        "publication transaction is incomplete: {message}; rerun the same pr publish command to reconcile the durable receipt"
    );
    report
}

fn discover_primary_repo_root(repo_path: &Path) -> Result<PathBuf> {
    let repo = crate::git_repository::discover(repo_path)
        .with_context(|| format!("failed to discover repository from {}", repo_path.display()))?;
    repo.workdir()
        .map(Path::to_path_buf)
        .context("PR publication requires a non-bare primary repository")
}

pub fn preview_issue(options: IssuePublicationOptions) -> Result<IssuePublicationReport> {
    let (redacted_body, redactions) = redacted_body(&options.body);
    Ok(IssuePublicationReport {
        title: normalize_title(&options.title)?,
        redacted_body,
        redactions,
        labels: normalized_labels(options.labels),
        forge: options.forge,
        url: None,
        created: false,
        next_action: "run issue create with an explicit forge when ready".to_string(),
    })
}

pub fn create_issue(options: IssuePublicationOptions) -> Result<IssuePublicationReport> {
    let repo = options.repo.clone();
    let mut report = preview_issue(options)?;
    let url = match report.forge {
        ForgeKind::Fake => fake_issue_url(&report.title, &report.redacted_body, &report.labels),
        ForgeKind::Git => bail!("git forge does not create issues; use fake or github"),
        ForgeKind::Github => {
            create_github_issue(&repo, &report.title, &report.redacted_body, &report.labels)?
        }
    };
    report.url = Some(url);
    report.created = true;
    report.next_action = match report.forge {
        ForgeKind::Fake => "review the fake issue report locally",
        ForgeKind::Git => "use fake or github issue publication",
        ForgeKind::Github => "review the created GitHub issue",
    }
    .to_string();
    Ok(report)
}

fn build_merge_preview(
    options: &PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
) -> Result<MergeApplyPreview> {
    merge::preview_merge_apply_with_evidence(
        MergePreviewOptions {
            collect: MergeCollectOptions {
                repo: options.repo.clone(),
                agent_id: options.agent_id.clone(),
                claimed_paths: options.claimed_paths.clone(),
                include_full_diff: true,
                diff_summary_char_limit: merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                validations: Vec::new(),
            },
            forces: MergeForceOptions::default(),
            require_validation,
            review_intent: merge::MergeApplyReviewIntent {
                require_validation_after_candidate: require_validation,
                ..merge::MergeApplyReviewIntent::default()
            },
        },
        validation_evidence,
    )
}

fn build_merge_preview_with_write_lease(
    options: &PrPublicationOptions,
    require_validation: bool,
    validation_evidence: ValidationEvidenceBundle,
    write_lease: &ManagedWorktreeWriteLease,
) -> Result<MergeApplyPreview> {
    merge::preview_merge_apply_with_evidence_and_write_lease(
        MergePreviewOptions {
            collect: MergeCollectOptions {
                repo: options.repo.clone(),
                agent_id: options.agent_id.clone(),
                claimed_paths: options.claimed_paths.clone(),
                include_full_diff: true,
                diff_summary_char_limit: merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                validations: Vec::new(),
            },
            forces: MergeForceOptions::default(),
            require_validation,
            review_intent: merge::MergeApplyReviewIntent {
                require_validation_after_candidate: require_validation,
                ..merge::MergeApplyReviewIntent::default()
            },
        },
        validation_evidence,
        write_lease,
    )
}

fn pr_title(preview: &MergeApplyPreview) -> String {
    format!("Agent {} changes", preview.candidate.metadata.agent_id)
}

fn pr_body(preview: &MergeApplyPreview) -> String {
    let changed = preview
        .candidate
        .changed_paths
        .iter()
        .map(|path| format!("- {}", merge::path_json_text(path)))
        .collect::<Vec<_>>()
        .join("\n");
    let changed = if changed.is_empty() {
        "- no changed paths".to_string()
    } else {
        changed
    };
    format!(
        "Agent: {}\nBranch: {}\nBase: {}\nReadiness: {:?}\n\nChanged paths:\n{}\n",
        preview.candidate.metadata.agent_id,
        preview.candidate.metadata.branch,
        preview
            .candidate
            .metadata
            .primary_head
            .as_deref()
            .unwrap_or("unknown"),
        preview.safety.readiness.status,
        changed
    )
}

#[cfg(test)]
fn generate_publication_pr_marker_nonce() -> Result<String> {
    let mut bytes = ZeroizingBytes(vec![0_u8; PUBLICATION_PR_MARKER_BYTES]);
    fill_os_random(bytes.as_mut_slice())?;
    Ok(bytes
        .as_slice()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
fn validate_publication_pr_marker_nonce(value: &str) -> Result<()> {
    if value.len() != PUBLICATION_PR_MARKER_BYTES * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("GitHub publication marker nonce was not canonical");
    }
    Ok(())
}

#[cfg(test)]
fn pr_body_with_publication_marker(body: &str, nonce: &str) -> Result<String> {
    validate_publication_pr_marker_nonce(nonce)?;
    if body.len() > MAX_GITHUB_RECEIPT_BODY_BYTES.saturating_sub(128) {
        bail!("GitHub publication body exceeds its marker-bound safety limit");
    }
    Ok(format!(
        "{body}\n<!-- maco-publication-marker:{nonce} -->\n"
    ))
}

fn has_uncommitted_changes(worktree_path: &Path) -> Result<bool> {
    let repo = crate::git_repository::open(worktree_path)
        .with_context(|| format!("failed to open agent worktree {}", worktree_path.display()))?;
    let mut options = git2::StatusOptions::new();
    options.include_untracked(true).recurse_untracked_dirs(true);
    let statuses = repo
        .statuses(Some(&mut options))
        .context("failed to inspect agent worktree status")?;
    Ok(!statuses.is_empty())
}

fn commit_agent_changes(
    worktree_path: &Path,
    agent_id: &str,
    changed_paths: &[PathBuf],
    preview: &MergeApplyPreview,
) -> Result<Oid> {
    if changed_paths.is_empty() {
        bail!("agent worktree has local changes but merge preview found no changed paths");
    }

    let repo = crate::git_repository::open(worktree_path)
        .with_context(|| format!("failed to open agent worktree {}", worktree_path.display()))?;
    let signature = repo.signature().context(
        "git identity missing; configure user.name and user.email before publishing uncommitted agent changes",
    )?;
    let parent = repo
        .head()
        .context("agent worktree has no HEAD commit")?
        .peel_to_commit()
        .context("failed to read agent HEAD commit")?;
    let (captured_paths, raw_diff) =
        merge::capture_worktree_diff_from_commit(&repo, worktree_path, parent.id())?;
    let allowed = changed_paths.iter().collect::<BTreeSet<_>>();
    let unexpected = captured_paths
        .iter()
        .filter(|path| !allowed.contains(path))
        .cloned()
        .collect::<Vec<_>>();
    if !unexpected.is_empty() {
        bail!(
            "agent worktree changed outside the reviewed publication paths during commit capture: {:?}",
            unexpected
        );
    }
    let diff = git2::Diff::from_buffer(&raw_diff)
        .context("failed to parse isolated publication commit diff")?;
    let parent_tree = parent.tree().context("failed to read agent parent tree")?;
    let mut index = repo
        .apply_to_tree(&parent_tree, &diff, None)
        .context("failed to apply isolated publication diff to parent tree")?;
    let tree_id = index
        .write_tree_to(&repo)
        .context("failed to write publication commit tree")?;
    let tree = repo
        .find_tree(tree_id)
        .context("failed to read publication commit tree")?;
    if tree_id != preview.candidate.snapshot_tree {
        bail!("agent worktree changed before the exact reviewed publication tree was committed");
    }
    if parent.tree_id() == tree_id {
        return Ok(parent.id());
    }
    let parents = [&parent];
    let message = commit_message(agent_id, preview);
    let commit_id = repo
        .commit(
            Some("HEAD"),
            &signature,
            &signature,
            &message,
            &tree,
            &parents,
        )
        .context("failed to commit agent worktree changes")?;
    let mut worktree_index = repo
        .index()
        .context("failed to reopen publication worktree index")?;
    worktree_index
        .read_tree(&tree)
        .context("failed to align publication worktree index with committed tree")?;
    worktree_index
        .write()
        .context("failed to persist publication worktree index")?;
    Ok(commit_id)
}

fn commit_message(agent_id: &str, preview: &MergeApplyPreview) -> String {
    let paths = preview
        .candidate
        .changed_paths
        .iter()
        .map(|path| format!("- {}", merge::path_json_text(path)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "mars: publish {agent_id} changes\n\nGenerated by mars pr publish after merge-preview gates passed.\n\nChanged paths:\n{paths}\n"
    )
}

fn current_branch_name(repo: &Repository) -> Result<Option<String>> {
    repo.find_reference("HEAD")
        .context("failed to inspect current HEAD backlink")?
        .symbolic_target()
        .context("current HEAD symbolic target is not valid UTF-8")?;
    match repo.head() {
        Ok(head) => head
            .shorthand()
            .map(|name| Some(name.to_owned()))
            .context("current branch shorthand is not valid UTF-8"),
        Err(error) if error.code() == git2::ErrorCode::UnbornBranch => Ok(None),
        Err(error) => Err(error).context("failed to inspect current branch"),
    }
}

fn remote_url(repo: &Repository, name: &str) -> Result<String> {
    let remote = repo
        .find_remote(name)
        .with_context(|| format!("remote '{name}' is not configured"))?;
    remote
        .url()
        .map(ToOwned::to_owned)
        .with_context(|| format!("remote '{name}' URL is not valid UTF-8"))
}

fn redact_remote_url(url: &str) -> String {
    let query = url.find('?');
    let fragment = url.find('#');
    let identity_end = query.into_iter().chain(fragment).min().unwrap_or(url.len());
    let identity = &url[..identity_end];
    let mut redacted = if let Some(scheme_end) = identity.find("://") {
        let authority_start = scheme_end + 3;
        let authority_end = identity[authority_start..]
            .find('/')
            .map(|offset| authority_start + offset)
            .unwrap_or(identity.len());
        let authority = &identity[authority_start..authority_end];
        if let Some(at) = authority.rfind('@') {
            let host = &authority[at + 1..];
            format!(
                "{}<redacted>@{}{}",
                &identity[..authority_start],
                host,
                &identity[authority_end..]
            )
        } else {
            identity.to_string()
        }
    } else if let Some(at) = identity.find('@') {
        if identity[at + 1..].contains(':') {
            format!("<redacted>@{}", &identity[at + 1..])
        } else {
            identity.to_string()
        }
    } else {
        identity.to_string()
    };
    if query.is_some_and(|index| fragment.is_none_or(|fragment| index < fragment)) {
        redacted.push_str("?<redacted>");
    }
    if fragment.is_some() {
        redacted.push_str("#<redacted>");
    }
    redacted
}

include!("publication/part2.rs");
include!("publication/part3.rs");

#[cfg(test)]
mod tests;
