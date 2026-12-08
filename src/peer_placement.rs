//! Explicit peer placement contracts over the existing SSH executor selection.
//!
//! This module performs no network I/O and grants no merge/publication authority.
//! Pairing and advertisement authentication are coordinator inputs; transports
//! must use the exact selected SSH executor, never ambient discovery or fallback.
//! Runtime/role qualification is separate, coordinator-owned evidence.
//! All remote artifacts are untrusted until a separate coordinator verifier
//! inspects them. CLI dispatch and the local-first default are unchanged.

use crate::external_agent::executor::ExecutorSelection;
use crate::supervise::RoleCategory;
use serde::{Deserialize, Serialize};

/// A task must name its peer explicitly. There is no automatic peer scheduling.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PlacementMode {
    #[default]
    LocalDefault,
    ExplicitPeer {
        peer_id: String,
    },
}

/// Coordinator-verified pairing key, not a key supplied by remote execution.
/// Private fields prevent unchecked construction and receipt serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerKeyIdentity {
    fingerprint: String,
    generation: u64,
}

impl PeerKeyIdentity {
    /// Accept the canonical OpenSSH SHA256 fingerprint spelling only.
    pub fn new(fingerprint: String, generation: u64) -> Result<Self, PlacementRefusal> {
        let digest = fingerprint.strip_prefix("SHA256:").unwrap_or_default();
        if generation == 0
            || digest.len() != 43
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            // A 32-byte digest has two unused low bits in its final base64 digit.
            || !digest.ends_with(['A', 'E', 'I', 'M', 'Q', 'U', 'Y', 'c', 'g', 'k', 'o', 's', 'w', '0', '4', '8'])
        {
            return Err(PlacementRefusal::InvalidReceiptIdentity);
        }
        Ok(Self {
            fingerprint,
            generation,
        })
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// An advertisement authenticated by the pairing layer. Times use the same
/// injected coordinator clock; the coordinator also bounds its maximum age.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCapacityAdvertisement {
    pub authenticated: bool,
    pub key: PeerKeyIdentity,
    pub advertised_at: u64,
    pub expires_at: u64,
    pub effective_capacity: u32,
    pub runtimes: Vec<String>,
    pub role_categories: Vec<RoleCategory>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPlacementCandidate {
    pub peer_id: String,
    pub paired: bool,
    /// Read from the coordinator's verified pairing store, never the advertisement.
    pub verified_fingerprint: Option<PeerKeyIdentity>,
    pub advertisement: Option<PeerCapacityAdvertisement>,
}

/// One runtime/role pair qualified by the coordinator for this peer.
/// Populate from coordinator-trusted qualification records, never from peer
/// advertisements or peer-returned evidence. Separate records authorize only
/// their exact pairs, not the Cartesian product of runtimes and roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorPeerQualification {
    pub peer_id: String,
    pub runtime: String,
    pub role_category: RoleCategory,
    /// Coordinator verification state; false also represents revocation.
    pub verified: bool,
    /// Times use the same injected coordinator clock as advertisements.
    pub qualified_at: u64,
    pub expires_at: u64,
}

impl CoordinatorPeerQualification {
    pub fn is_valid_at(&self, now: u64, max_qualification_age: u64) -> bool {
        self.verified
            && qualification_is_current(
                self.qualified_at,
                self.expires_at,
                now,
                max_qualification_age,
            )
    }
}

fn qualification_is_current(qualified_at: u64, expires_at: u64, now: u64, max_age: u64) -> bool {
    max_age > 0 && qualified_at <= now && now - qualified_at <= max_age && expires_at > now
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryTransfer {
    GitFetch,
    GitBundle,
    /// Represented so unsupported incoming plans can be explicitly refused.
    HardLinks,
    SharedWorkingTree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPlan {
    pub method: RepositoryTransfer,
    /// Exact coordinator-selected base object, not a mutable branch name.
    pub base_commit: String,
}

impl TransferPlan {
    pub fn validate(&self) -> Result<(), PlacementRefusal> {
        if !matches!(
            self.method,
            RepositoryTransfer::GitFetch | RepositoryTransfer::GitBundle
        ) || !valid_commit(&self.base_commit)
        {
            return Err(PlacementRefusal::UnsafeTransfer);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationPolicy {
    /// Each entry is an exact file or a directory prefix on component boundaries.
    pub allowed_paths: Vec<String>,
    /// Denials take precedence over allowed paths.
    pub forbidden_paths: Vec<String>,
    /// Nonempty required checks; names are matched exactly, with no missing passes.
    pub required_tests: Vec<String>,
}

impl VerificationPolicy {
    fn validate(&self) -> Result<(), PlacementRefusal> {
        if self.allowed_paths.is_empty()
            || self.required_tests.is_empty()
            || self
                .allowed_paths
                .iter()
                .chain(&self.forbidden_paths)
                .any(|path| !valid_repo_path(path))
            || self
                .required_tests
                .iter()
                .any(|test| test.trim().is_empty())
        {
            return Err(PlacementRefusal::InvalidVerificationPolicy);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAssignment {
    pub assignment_id: String,
    /// Must be unique for each attempt; transports atomically refuse reuse.
    pub attempt_id: String,
    pub mode: PlacementMode,
    pub required_runtime: String,
    pub required_role: RoleCategory,
    pub transfer: TransferPlan,
    pub verification: VerificationPolicy,
}

/// A selected identity contains no endpoint or credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPeer {
    peer_id: String,
    key: PeerKeyIdentity,
}

impl SelectedPeer {
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn key(&self) -> &PeerKeyIdentity {
        &self.key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementSelection {
    LocalDefault,
    ExplicitPeer(SelectedPeer),
}

/// Error variants carry no untrusted diagnostic strings or endpoint material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementRefusal {
    NoEligiblePeer,
    QualificationExpired,
    FallbackRefused,
    InvalidReceiptIdentity,
    InvalidAssignmentIdentity,
    UnsafeTransfer,
    UnsafeWorkspace,
    InvalidVerificationPolicy,
    ReturnedArtifactMismatch,
    DiffScopeRejected,
    TestEvidenceRejected,
    IndependentReviewRequired,
    CoordinatorVerificationIncomplete,
}

/// Coordinator time and freshness limits shared by placement and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementClock {
    pub now: u64,
    pub max_advertisement_age: u64,
    pub max_qualification_age: u64,
}

/// Coordinator-authored facts loaded only from the private operator trust
/// capability. Never deserialize this from a plan or from remote stdout.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPeerAdmission {
    pub host_key: String,
    pub key_generation: u64,
    pub advertised_at: u64,
    pub expires_at: u64,
    pub effective_capacity: u32,
    pub runtimes: Vec<String>,
    pub role_categories: Vec<RoleCategory>,
    pub qualifications: Vec<OperatorPeerQualification>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorPeerQualification {
    pub runtime: String,
    pub role_category: RoleCategory,
    pub qualified_at: u64,
    pub expires_at: u64,
}

impl OperatorPeerAdmission {
    pub(crate) const MAX_ADVERTISEMENT_AGE: u64 = 30;

    /// Select against the operator-supplied snapshot when a live probe is not installed.
    pub fn select(
        &self,
        peer_id: &str,
        runtime: &str,
        role: RoleCategory,
        now: u64,
    ) -> Result<SelectedPeer, PlacementRefusal> {
        let selected = self.select_qualified_pair(peer_id, runtime, role, now)?;
        if !self.runtimes.iter().any(|candidate| candidate == runtime)
            || !self.role_categories.contains(&role)
            || self.effective_capacity == 0
            || self.advertised_at > now
            || now - self.advertised_at > Self::MAX_ADVERTISEMENT_AGE
            || self.expires_at <= now
        {
            return Err(PlacementRefusal::NoEligiblePeer);
        }
        Ok(selected)
    }

    /// Select against coordinator qualification independently of capacity. Live
    /// callers must also require a fresh authenticated report for this exact pair.
    pub(crate) fn select_qualified_pair(
        &self,
        peer_id: &str,
        runtime: &str,
        role: RoleCategory,
        now: u64,
    ) -> Result<SelectedPeer, PlacementRefusal> {
        let selected = self.select_configured_pair(peer_id, runtime, role)?;
        if !self.qualifications.iter().any(|qualification| {
            qualification.runtime == runtime
                && qualification.role_category == role
                && qualification_is_current(
                    qualification.qualified_at,
                    qualification.expires_at,
                    now,
                    3600,
                )
        }) {
            return Err(PlacementRefusal::QualificationExpired);
        }
        Ok(selected)
    }

    /// Bind the identity and exact pair independently of launch admission time.
    pub(crate) fn select_configured_pair(
        &self,
        peer_id: &str,
        runtime: &str,
        role: RoleCategory,
    ) -> Result<SelectedPeer, PlacementRefusal> {
        if !valid_opaque_id(peer_id) {
            return Err(PlacementRefusal::InvalidReceiptIdentity);
        }
        if runtime.trim().is_empty()
            || !self.qualifications.iter().any(|qualification| {
                qualification.runtime == runtime && qualification.role_category == role
            })
        {
            return Err(PlacementRefusal::NoEligiblePeer);
        }
        let public = crate::peer_registry::SshPublicKey::parse(&self.host_key)
            .map_err(|_| PlacementRefusal::NoEligiblePeer)?;
        let key = PeerKeyIdentity::new(public.fingerprint().into(), self.key_generation)?;
        Ok(SelectedPeer {
            peer_id: peer_id.into(),
            key,
        })
    }
}

/// Select only the named peer. An ineligible or ambiguous target is an error,
/// even when other peers have capacity. No caller should interpret an error as
/// permission to reroute the assignment.
/// The coordinator must supply independently established qualification records.
pub fn select_peer_for_assignment(
    assignment: &PeerAssignment,
    candidates: &[PeerPlacementCandidate],
    qualifications: &[CoordinatorPeerQualification],
    clock: PlacementClock,
) -> Result<PlacementSelection, PlacementRefusal> {
    let PlacementMode::ExplicitPeer { peer_id } = &assignment.mode else {
        return Ok(PlacementSelection::LocalDefault);
    };
    select_named_peer(
        peer_id,
        &assignment.required_runtime,
        assignment.required_role,
        candidates,
        qualifications,
        clock,
    )
    .map(PlacementSelection::ExplicitPeer)
}

fn select_named_peer(
    peer_id: &str,
    runtime: &str,
    role: RoleCategory,
    candidates: &[PeerPlacementCandidate],
    qualifications: &[CoordinatorPeerQualification],
    clock: PlacementClock,
) -> Result<SelectedPeer, PlacementRefusal> {
    if !valid_opaque_id(peer_id) {
        return Err(PlacementRefusal::InvalidReceiptIdentity);
    }
    let mut matches = candidates.iter().filter(|peer| peer.peer_id == peer_id);
    let peer = matches.next().ok_or(PlacementRefusal::NoEligiblePeer)?;
    if matches.next().is_some() || !peer.paired || runtime.trim().is_empty() {
        return Err(PlacementRefusal::NoEligiblePeer);
    }
    if !qualifications.iter().any(|qualification| {
        qualification.peer_id == peer_id
            && qualification.runtime == runtime
            && qualification.role_category == role
            && qualification.is_valid_at(clock.now, clock.max_qualification_age)
    }) {
        return Err(PlacementRefusal::NoEligiblePeer);
    }
    let key = peer
        .verified_fingerprint
        .as_ref()
        .ok_or(PlacementRefusal::NoEligiblePeer)?;
    let advertisement = peer
        .advertisement
        .as_ref()
        .ok_or(PlacementRefusal::NoEligiblePeer)?;
    if !advertisement.authenticated
        || &advertisement.key != key
        || advertisement.effective_capacity == 0
        || clock.max_advertisement_age == 0
        || advertisement.advertised_at > clock.now
        || clock.now - advertisement.advertised_at > clock.max_advertisement_age
        || advertisement.expires_at <= clock.now
        || !advertisement
            .runtimes
            .iter()
            .any(|candidate| candidate == runtime)
        || !advertisement.role_categories.contains(&role)
    {
        return Err(PlacementRefusal::NoEligiblePeer);
    }
    Ok(SelectedPeer {
        peer_id: peer_id.into(),
        key: key.clone(),
    })
}

/// A fresh directory relative to the explicit SSH target's private root.
/// This is a remote POSIX contract on every coordinator OS, including Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAssignmentWorkspace {
    relative_directory: String,
    assignment_id: String,
    attempt_id: String,
}

impl RemoteAssignmentWorkspace {
    pub fn new(assignment_id: &str, attempt_id: &str) -> Result<Self, PlacementRefusal> {
        if !valid_opaque_id(assignment_id) || !valid_opaque_id(attempt_id) {
            return Err(PlacementRefusal::InvalidAssignmentIdentity);
        }
        Ok(Self {
            // Length framing keeps (a-b, c) distinct from (a, b-c).
            relative_directory: format!(
                "assignment-{}-{assignment_id}-{attempt_id}",
                assignment_id.len()
            ),
            assignment_id: assignment_id.into(),
            attempt_id: attempt_id.into(),
        })
    }

    pub fn relative_directory(&self) -> &str {
        &self.relative_directory
    }

    pub fn assignment_id(&self) -> &str {
        &self.assignment_id
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }

    pub fn mode(&self) -> u32 {
        0o700
    }
}

/// Transport-side post-transfer attestation, checked before remote execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAttestation {
    pub workspace: RemoteAssignmentWorkspace,
    pub mode: u32,
    pub freshly_created: bool,
    /// No hard links, object alternates, shared worktree, or symlink escape.
    pub isolated_repository: bool,
    pub transfer: TransferPlan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupOutcome {
    /// No owned directory was created (including preflight refusals).
    NotCreated,
    Removed,
    /// Residue may remain. Acceptance is blocked, never reported as clean.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnedChanges {
    Commits(Vec<String>),
    Patch(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnedPatchArtifact {
    pub assignment_id: String,
    pub attempt_id: String,
    pub peer_id: String,
    pub base_commit: String,
    pub changes: ReturnedChanges,
    pub claimed_success: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestPassEvidence {
    pub test: String,
    pub passed: bool,
}

/// Evidence produced by the coordinator, never deserialized from the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorEvidence {
    /// All changed paths, including both sides of renames/copies and deletions.
    pub changed_paths: Vec<String>,
    /// Inspection covers the entire patch or every commit from the pinned base.
    pub diff_complete: bool,
    /// Verifier rejects symlinks, gitlinks, and other entries that escape scope.
    pub unsafe_entries: bool,
    pub tests: Vec<TestPassEvidence>,
    pub review_approved: bool,
    /// Reviewer is independent of the remote author/executor.
    pub review_independent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteClaimDisposition {
    RemoteSelfClaimIgnored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorVerificationResult {
    pub decision: Result<(), PlacementRefusal>,
    pub remote_claim: RemoteClaimDisposition,
}

/// Trusted coordinator hook. Implementations must import/parse the exact
/// artifact against the pinned base in coordinator isolation, derive the full
/// diff themselves, obtain test evidence for that exact result, and obtain an
/// independent review of it. Forwarding peer-supplied checks is not verification.
/// Missing checks/import failures must return an error. This hook has no
/// publication authority and must not execute code with coordinator credentials.
pub trait CoordinatorVerifier {
    fn inspect(
        &mut self,
        artifact: &ReturnedPatchArtifact,
        policy: &VerificationPolicy,
    ) -> Result<CoordinatorEvidence, PlacementRefusal>;
}

/// The remote success claim is deliberately never consulted, even when true.
pub fn verify_returned_result(
    assignment: &PeerAssignment,
    selected: &SelectedPeer,
    artifact: &ReturnedPatchArtifact,
    verifier: &mut impl CoordinatorVerifier,
) -> CoordinatorVerificationResult {
    let decision = (|| {
        assignment.verification.validate()?;
        assignment.transfer.validate()?;
        if !matches!(
            &assignment.mode,
            PlacementMode::ExplicitPeer { peer_id } if peer_id == &selected.peer_id
        ) || artifact.assignment_id != assignment.assignment_id
            || artifact.attempt_id != assignment.attempt_id
            || artifact.peer_id != selected.peer_id
            || artifact.base_commit != assignment.transfer.base_commit
            || match &artifact.changes {
                ReturnedChanges::Commits(commits) => {
                    commits.is_empty() || commits.iter().any(|commit| !valid_commit(commit))
                }
                ReturnedChanges::Patch(patch) => patch.is_empty(),
            }
        {
            return Err(PlacementRefusal::ReturnedArtifactMismatch);
        }
        let evidence = verifier.inspect(artifact, &assignment.verification)?;
        if !evidence.diff_complete {
            return Err(PlacementRefusal::CoordinatorVerificationIncomplete);
        }
        if evidence.unsafe_entries
            || evidence.changed_paths.is_empty()
            || evidence.changed_paths.iter().any(|path| {
                !valid_repo_path(path)
                    || !assignment
                        .verification
                        .allowed_paths
                        .iter()
                        .any(|allowed| within(path, allowed))
                    || assignment
                        .verification
                        .forbidden_paths
                        .iter()
                        .any(|forbidden| {
                            within(&path.to_ascii_lowercase(), &forbidden.to_ascii_lowercase())
                        })
            })
        {
            return Err(PlacementRefusal::DiffScopeRejected);
        }
        if evidence.tests.iter().any(|test| !test.passed)
            || assignment
                .verification
                .required_tests
                .iter()
                .any(|required| {
                    evidence
                        .tests
                        .iter()
                        .filter(|test| &test.test == required)
                        .count()
                        != 1
                })
        {
            return Err(PlacementRefusal::TestEvidenceRejected);
        }
        if !evidence.review_approved || !evidence.review_independent {
            return Err(PlacementRefusal::IndependentReviewRequired);
        }
        Ok(())
    })();
    CoordinatorVerificationResult {
        decision,
        remote_claim: RemoteClaimDisposition::RemoteSelfClaimIgnored,
    }
}

/// The receipt contains only the validated opaque peer_id, with no network
/// address, key, fingerprint, path, secret, or arbitrary diagnostic text.
/// No Deserialize implementation can bypass construction-time validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerPlacementReceipt {
    peer_id: String,
}

impl PeerPlacementReceipt {
    pub fn new(peer_id: &str) -> Result<Self, PlacementRefusal> {
        if !valid_opaque_id(peer_id) {
            return Err(PlacementRefusal::InvalidReceiptIdentity);
        }
        Ok(Self {
            peer_id: peer_id.into(),
        })
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementFailure {
    Transfer,
    Execution,
    Cleanup,
}

/// An injected adapter over an explicitly configured SSH executor. It must not
/// switch targets or fall back to Local. The key comes from authenticated SSH
/// host-key verification, not an untrusted reply or endpoint string.
pub trait PeerAssignmentTransport {
    fn executor_selection(&self) -> &ExecutorSelection;
    fn verified_key(&self) -> &PeerKeyIdentity;

    /// Atomically create the exact fresh directory at 0700 under the configured
    /// private SSH root, then git init + fetch or bundle import at the pinned
    /// base. Refuse collisions without modifying existing data. Never use local
    /// clone hard links, alternates, symlinks, or shared working trees. Track
    /// ownership before side effects so cleanup also handles partial failure.
    fn transfer(
        &mut self,
        workspace: &RemoteAssignmentWorkspace,
        plan: &TransferPlan,
    ) -> Result<WorkspaceAttestation, PlacementFailure>;

    fn execute(
        &mut self,
        workspace: &RemoteAssignmentWorkspace,
        assignment: &PeerAssignment,
    ) -> Result<ReturnedPatchArtifact, PlacementFailure>;

    /// Idempotently remove only this attempt's owned directory. Never remove a
    /// pre-existing directory after a collision. Called after every transfer
    /// attempt, including errors and verification refusals. Catch transport
    /// failures as Failed; do not claim that unreachable residue was removed.
    fn cleanup(&mut self, workspace: &RemoteAssignmentWorkspace) -> CleanupOutcome;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPlacementStatus {
    LocalDefault,
    Accepted,
    Refused(PlacementRefusal),
    Failed(PlacementFailure),
}

/// Every returned path carries a cleanup record. Accepted requires both
/// coordinator verification and confirmed removal. Persistence is caller-owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPlacementOutcome {
    pub status: PeerPlacementStatus,
    pub cleanup: CleanupOutcome,
    pub receipt: Option<PeerPlacementReceipt>,
    pub verification: Option<CoordinatorVerificationResult>,
}

/// Offline-testable round trip. Preflight never creates directories; once
/// transfer is attempted, all normal success/error paths converge on cleanup.
/// Hooks must return errors rather than panic; process-crash recovery remains
/// the embedding executor's responsibility. There is no local runner parameter.
pub fn run_peer_assignment(
    assignment: &PeerAssignment,
    candidates: &[PeerPlacementCandidate],
    qualifications: &[CoordinatorPeerQualification],
    clock: PlacementClock,
    transport: &mut impl PeerAssignmentTransport,
    verifier: &mut impl CoordinatorVerifier,
) -> PeerPlacementOutcome {
    let mut outcome = PeerPlacementOutcome {
        status: PeerPlacementStatus::LocalDefault,
        cleanup: CleanupOutcome::NotCreated,
        receipt: None,
        verification: None,
    };
    let selected = match select_peer_for_assignment(assignment, candidates, qualifications, clock) {
        Ok(PlacementSelection::LocalDefault) => return outcome,
        Ok(PlacementSelection::ExplicitPeer(peer)) => peer,
        Err(reason) => {
            outcome.status = PeerPlacementStatus::Refused(reason);
            return outcome;
        }
    };
    let preflight = (|| {
        outcome.receipt = Some(PeerPlacementReceipt::new(&selected.peer_id)?);
        let target = transport
            .executor_selection()
            .ssh_target()
            .ok_or(PlacementRefusal::FallbackRefused)?;
        if target.host_id.as_str() != selected.peer_id || transport.verified_key() != &selected.key
        {
            return Err(PlacementRefusal::FallbackRefused);
        }
        assignment.transfer.validate()?;
        assignment.verification.validate()?;
        RemoteAssignmentWorkspace::new(&assignment.assignment_id, &assignment.attempt_id)
    })();
    let workspace = match preflight {
        Ok(workspace) => workspace,
        Err(reason) => {
            outcome.status = PeerPlacementStatus::Refused(reason);
            return outcome;
        }
    };
    outcome.status = match transport.transfer(&workspace, &assignment.transfer) {
        Err(_) => PeerPlacementStatus::Failed(PlacementFailure::Transfer),
        Ok(attestation)
            if attestation.workspace != workspace
                || attestation.mode != workspace.mode()
                || !attestation.freshly_created
                || !attestation.isolated_repository
                || attestation.transfer != assignment.transfer =>
        {
            PeerPlacementStatus::Refused(PlacementRefusal::UnsafeWorkspace)
        }
        Ok(_) => match transport.execute(&workspace, assignment) {
            Err(_) => PeerPlacementStatus::Failed(PlacementFailure::Execution),
            Ok(artifact) => {
                let verification =
                    verify_returned_result(assignment, &selected, &artifact, verifier);
                let status = match verification.decision {
                    Ok(()) => PeerPlacementStatus::Accepted,
                    Err(reason) => PeerPlacementStatus::Refused(reason),
                };
                outcome.verification = Some(verification);
                status
            }
        },
    };
    outcome.cleanup = transport.cleanup(&workspace);
    if outcome.cleanup == CleanupOutcome::Failed
        || (outcome.status == PeerPlacementStatus::Accepted
            && outcome.cleanup != CleanupOutcome::Removed)
    {
        outcome.status = PeerPlacementStatus::Failed(PlacementFailure::Cleanup);
    }
    outcome
}

fn valid_opaque_id(value: &str) -> bool {
    // Deliberately excludes dots, colons, slashes, @, numeric-only IPs and URLs.
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_commit(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte != b'0')
}

fn within(path: &str, scope: &str) -> bool {
    path == scope
        || path
            .strip_prefix(scope)
            .is_some_and(|tail| tail.starts_with('/'))
}

pub(crate) fn valid_repo_path(path: &str) -> bool {
    // Identical conservative spelling on Linux, macOS and Windows. No path
    // normalization that could hide traversal, drive prefixes or NTFS streams.
    !path.is_empty()
        && path.split('/').all(|part| {
            let lower = part.to_ascii_lowercase();
            let stem = lower.split('.').next().unwrap_or_default();
            !part.is_empty()
                && !matches!(part, "." | "..")
                && !part.ends_with('.')
                && !matches!(lower.as_str(), ".git" | ".agents" | ".maco")
                && !matches!(stem, "con" | "prn" | "aux" | "nul")
                && !(stem.len() == 4
                    && (stem.starts_with("com") || stem.starts_with("lpt"))
                    && matches!(stem.as_bytes()[3], b'1'..=b'9'))
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "1111111111111111111111111111111111111111";
    const COMMIT: &str = "2222222222222222222222222222222222222222";

    fn clock() -> PlacementClock {
        PlacementClock {
            now: 100,
            max_advertisement_age: 20,
            max_qualification_age: 20,
        }
    }

    fn key() -> PeerKeyIdentity {
        PeerKeyIdentity::new(format!("SHA256:{}", "A".repeat(43)), 1).unwrap()
    }

    fn candidate() -> PeerPlacementCandidate {
        PeerPlacementCandidate {
            peer_id: "peer-one".into(),
            paired: true,
            verified_fingerprint: Some(key()),
            advertisement: Some(PeerCapacityAdvertisement {
                authenticated: true,
                key: key(),
                advertised_at: 90,
                expires_at: 120,
                effective_capacity: 1,
                runtimes: vec!["runtime-one".into()],
                role_categories: vec![RoleCategory::NonDelegatingTerminalWorker],
            }),
        }
    }

    fn qualification() -> CoordinatorPeerQualification {
        CoordinatorPeerQualification {
            peer_id: "peer-one".into(),
            runtime: "runtime-one".into(),
            role_category: RoleCategory::NonDelegatingTerminalWorker,
            verified: true,
            qualified_at: 90,
            expires_at: 120,
        }
    }

    fn assignment() -> PeerAssignment {
        PeerAssignment {
            assignment_id: "task-one".into(),
            attempt_id: "attempt-one".into(),
            mode: PlacementMode::ExplicitPeer {
                peer_id: "peer-one".into(),
            },
            required_runtime: "runtime-one".into(),
            required_role: RoleCategory::NonDelegatingTerminalWorker,
            transfer: TransferPlan {
                method: RepositoryTransfer::GitBundle,
                base_commit: BASE.into(),
            },
            verification: VerificationPolicy {
                allowed_paths: vec!["src".into()],
                forbidden_paths: vec!["src/private".into()],
                required_tests: vec!["offline-check".into()],
            },
        }
    }

    fn artifact() -> ReturnedPatchArtifact {
        ReturnedPatchArtifact {
            assignment_id: "task-one".into(),
            attempt_id: "attempt-one".into(),
            peer_id: "peer-one".into(),
            base_commit: BASE.into(),
            changes: ReturnedChanges::Patch(b"coordinator inspects these exact bytes".to_vec()),
            claimed_success: true,
        }
    }

    struct FakeVerifier {
        evidence: Result<CoordinatorEvidence, PlacementRefusal>,
        inspected: Vec<ReturnedPatchArtifact>,
    }

    impl FakeVerifier {
        fn passing() -> Self {
            Self {
                evidence: Ok(CoordinatorEvidence {
                    changed_paths: vec!["src/feature.rs".into()],
                    diff_complete: true,
                    unsafe_entries: false,
                    tests: vec![TestPassEvidence {
                        test: "offline-check".into(),
                        passed: true,
                    }],
                    review_approved: true,
                    review_independent: true,
                }),
                inspected: Vec::new(),
            }
        }
    }

    impl CoordinatorVerifier for FakeVerifier {
        fn inspect(
            &mut self,
            artifact: &ReturnedPatchArtifact,
            _policy: &VerificationPolicy,
        ) -> Result<CoordinatorEvidence, PlacementRefusal> {
            self.inspected.push(artifact.clone());
            self.evidence.clone()
        }
    }

    struct FakeTransport {
        selection: ExecutorSelection,
        key: PeerKeyIdentity,
        calls: Vec<&'static str>,
        owned: Option<RemoteAssignmentWorkspace>,
        returned: ReturnedPatchArtifact,
        transfer_fails: bool,
        execution_fails: bool,
        cleanup_fails: bool,
        mode: u32,
        fresh: bool,
        isolated: bool,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                selection: serde_json::from_value(serde_json::json!({
                    "kind": "ssh",
                    "target": {
                        "host_id": "peer-one",
                        "endpoint": "192.0.2.1",
                        "user": "worker",
                        "port": 22,
                        "helper": "/opt/helper",
                        "root": "/private/work"
                    }
                }))
                .unwrap(),
                key: key(),
                calls: Vec::new(),
                owned: None,
                returned: artifact(),
                transfer_fails: false,
                execution_fails: false,
                cleanup_fails: false,
                mode: 0o700,
                fresh: true,
                isolated: true,
            }
        }
    }

    impl PeerAssignmentTransport for FakeTransport {
        fn executor_selection(&self) -> &ExecutorSelection {
            &self.selection
        }

        fn verified_key(&self) -> &PeerKeyIdentity {
            &self.key
        }

        fn transfer(
            &mut self,
            workspace: &RemoteAssignmentWorkspace,
            plan: &TransferPlan,
        ) -> Result<WorkspaceAttestation, PlacementFailure> {
            self.calls.push("transfer");
            assert_eq!(workspace.mode(), 0o700);
            assert!(matches!(
                plan.method,
                RepositoryTransfer::GitFetch | RepositoryTransfer::GitBundle
            ));
            if self.fresh {
                self.owned = Some(workspace.clone());
            }
            if self.transfer_fails {
                return Err(PlacementFailure::Transfer);
            }
            Ok(WorkspaceAttestation {
                workspace: workspace.clone(),
                mode: self.mode,
                freshly_created: self.fresh,
                isolated_repository: self.isolated,
                transfer: plan.clone(),
            })
        }

        fn execute(
            &mut self,
            workspace: &RemoteAssignmentWorkspace,
            _assignment: &PeerAssignment,
        ) -> Result<ReturnedPatchArtifact, PlacementFailure> {
            self.calls.push("execute");
            assert_eq!(self.owned.as_ref(), Some(workspace));
            if self.execution_fails {
                Err(PlacementFailure::Execution)
            } else {
                Ok(self.returned.clone())
            }
        }

        fn cleanup(&mut self, workspace: &RemoteAssignmentWorkspace) -> CleanupOutcome {
            self.calls.push("cleanup");
            if self.cleanup_fails {
                return CleanupOutcome::Failed;
            }
            if self.owned.as_ref() == Some(workspace) {
                self.owned = None;
                CleanupOutcome::Removed
            } else {
                CleanupOutcome::NotCreated
            }
        }
    }

    fn run(
        assignment: &PeerAssignment,
        transport: &mut FakeTransport,
        verifier: &mut FakeVerifier,
    ) -> PeerPlacementOutcome {
        run_peer_assignment(
            assignment,
            &[candidate()],
            &[qualification()],
            clock(),
            transport,
            verifier,
        )
    }

    #[test]
    fn local_default_never_touches_transport_or_verifier() {
        let mut assignment = assignment();
        assignment.mode = PlacementMode::default();
        let mut transport = FakeTransport::new();
        let mut verifier = FakeVerifier::passing();
        let outcome = run(&assignment, &mut transport, &mut verifier);
        assert_eq!(outcome.status, PeerPlacementStatus::LocalDefault);
        assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
        assert!(outcome.receipt.is_none());
        assert!(transport.calls.is_empty());
        assert!(verifier.inspected.is_empty());
    }

    #[test]
    fn missing_peer_never_falls_back_to_another_peer_or_local() {
        let mut other = candidate();
        other.peer_id = "peer-other".into();
        let mut transport = FakeTransport::new();
        let mut verifier = FakeVerifier::passing();
        for candidates in [vec![], vec![other]] {
            let outcome = run_peer_assignment(
                &assignment(),
                &candidates,
                &[qualification()],
                clock(),
                &mut transport,
                &mut verifier,
            );
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::NoEligiblePeer)
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
        }
        assert!(transport.calls.is_empty());
        assert!(verifier.inspected.is_empty());
    }

    #[test]
    fn only_paired_verified_fresh_capable_matching_peers_are_eligible() {
        for case in 0..13 {
            let mut peer = candidate();
            match case {
                0 => peer.paired = false,
                1 => peer.verified_fingerprint = None,
                2 => peer.advertisement = None,
                _ => {
                    let ad = peer.advertisement.as_mut().unwrap();
                    match case {
                        3 => ad.authenticated = false,
                        4 => ad.key.generation += 1,
                        5 => ad.key.fingerprint = format!("SHA256:{}", "E".repeat(43)),
                        6 => ad.effective_capacity = 0,
                        7 => ad.advertised_at = 79,
                        8 => ad.advertised_at = 101,
                        9 => ad.expires_at = 100,
                        10 => ad.runtimes.clear(),
                        11 => ad.role_categories = vec![RoleCategory::ReadOnlyReviewAuditor],
                        12 => ad.expires_at = 89,
                        _ => unreachable!(),
                    }
                }
            }
            assert_eq!(
                select_peer_for_assignment(&assignment(), &[peer], &[qualification()], clock()),
                Err(PlacementRefusal::NoEligiblePeer),
                "case {case}"
            );
        }
        assert_eq!(
            select_peer_for_assignment(
                &assignment(),
                &[candidate(), candidate()],
                &[qualification()],
                clock(),
            ),
            Err(PlacementRefusal::NoEligiblePeer)
        );
        assert_eq!(
            select_peer_for_assignment(
                &assignment(),
                &[candidate()],
                &[qualification()],
                PlacementClock {
                    max_advertisement_age: 0,
                    ..clock()
                }
            ),
            Err(PlacementRefusal::NoEligiblePeer)
        );
    }

    #[test]
    fn advertised_capabilities_require_exact_coordinator_qualification_without_fallback() {
        let mut other = candidate();
        other.peer_id = "peer-other".into();
        let candidates = [candidate(), other];
        let mut other_qualification = qualification();
        other_qualification.peer_id = "peer-other".into();
        let mut wrong_runtime = qualification();
        wrong_runtime.runtime = "runtime-other".into();
        let mut wrong_role = qualification();
        wrong_role.role_category = RoleCategory::ReadOnlyReviewAuditor;

        assert_eq!(
            select_peer_for_assignment(&assignment(), &candidates, &[], clock()),
            Err(PlacementRefusal::NoEligiblePeer)
        );
        for mut qualifications in [
            vec![],
            vec![wrong_runtime.clone()],
            vec![wrong_role.clone()],
            // Each required component exists, but never together in one record.
            vec![wrong_runtime, wrong_role],
        ] {
            // Another eligible peer must never become an implicit fallback.
            qualifications.push(other_qualification.clone());
            assert_eq!(
                select_peer_for_assignment(&assignment(), &candidates, &qualifications, clock()),
                Err(PlacementRefusal::NoEligiblePeer)
            );
            let mut transport = FakeTransport::new();
            let mut verifier = FakeVerifier::passing();
            let outcome = run_peer_assignment(
                &assignment(),
                &candidates,
                &qualifications,
                clock(),
                &mut transport,
                &mut verifier,
            );
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::NoEligiblePeer)
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
            assert!(outcome.receipt.is_none());
            assert!(transport.calls.is_empty());
            assert!(verifier.inspected.is_empty());
        }
        assert!(matches!(
            select_peer_for_assignment(&assignment(), &candidates, &[qualification()], clock()),
            Ok(PlacementSelection::ExplicitPeer(peer)) if peer.peer_id() == "peer-one"
        ));
    }

    #[test]
    fn stale_or_invalid_qualifications_refuse_without_transport_or_fallback() {
        let mut other = candidate();
        other.peer_id = "peer-other".into();
        let candidates = [candidate(), other];
        let mut other_qualification = qualification();
        other_qualification.peer_id = "peer-other".into();

        for case in 0..8 {
            let mut qualification = qualification();
            let mut max_qualification_age = 20;
            match case {
                0 => qualification.expires_at = 100,
                1 => qualification.expires_at = 99,
                2 => qualification.qualified_at = 79,
                3 => qualification.verified = false,
                4 => qualification.qualified_at = 101,
                5 => qualification.expires_at = qualification.qualified_at,
                6 => qualification.expires_at = qualification.qualified_at - 1,
                7 => max_qualification_age = 0,
                _ => unreachable!(),
            }
            // A fresh advertisement and another qualified peer cannot authorize
            // execution or fallback when the requested peer's record is invalid.
            let qualifications = [qualification, other_qualification.clone()];
            let mut transport = FakeTransport::new();
            let mut verifier = FakeVerifier::passing();
            let outcome = run_peer_assignment(
                &assignment(),
                &candidates,
                &qualifications,
                PlacementClock {
                    max_qualification_age,
                    ..clock()
                },
                &mut transport,
                &mut verifier,
            );
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::NoEligiblePeer),
                "case {case}"
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
            assert!(outcome.receipt.is_none());
            assert!(outcome.verification.is_none());
            assert!(transport.calls.is_empty());
            assert!(verifier.inspected.is_empty());
        }
    }

    #[test]
    fn current_qualifications_allow_execution_through_the_maximum_age() {
        for qualified_at in [80, 90, 100] {
            let mut qualification = qualification();
            qualification.qualified_at = qualified_at;
            qualification.expires_at = 101;
            let mut transport = FakeTransport::new();
            let mut verifier = FakeVerifier::passing();
            let outcome = run_peer_assignment(
                &assignment(),
                &[candidate()],
                &[qualification],
                clock(),
                &mut transport,
                &mut verifier,
            );
            assert_eq!(outcome.status, PeerPlacementStatus::Accepted);
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
            assert_eq!(transport.calls, ["transfer", "execute", "cleanup"]);
            assert_eq!(verifier.inspected.len(), 1);
            assert_eq!(
                serde_json::to_value(outcome.receipt.unwrap()).unwrap(),
                serde_json::json!({ "peer_id": "peer-one" })
            );
        }
    }

    #[test]
    fn bundle_and_fetch_round_trips_verify_exact_artifact_then_cleanup() {
        for method in [RepositoryTransfer::GitBundle, RepositoryTransfer::GitFetch] {
            for changes in [
                ReturnedChanges::Patch(b"patch".to_vec()),
                ReturnedChanges::Commits(vec![COMMIT.into()]),
            ] {
                let mut assignment = assignment();
                assignment.transfer.method = method;
                let mut transport = FakeTransport::new();
                transport.returned.changes = changes;
                // Acceptance depends on the coordinator even when the peer claims failure.
                transport.returned.claimed_success = false;
                let mut verifier = FakeVerifier::passing();
                let outcome = run(&assignment, &mut transport, &mut verifier);
                assert_eq!(outcome.status, PeerPlacementStatus::Accepted);
                assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
                assert_eq!(transport.calls, ["transfer", "execute", "cleanup"]);
                assert!(transport.owned.is_none());
                assert_eq!(
                    verifier.inspected.as_slice(),
                    std::slice::from_ref(&transport.returned)
                );
                assert_eq!(
                    outcome.verification.unwrap().remote_claim,
                    RemoteClaimDisposition::RemoteSelfClaimIgnored
                );
                let receipt = outcome.receipt.unwrap();
                assert_eq!(receipt.peer_id(), "peer-one");
                let value = serde_json::to_value(receipt).unwrap();
                assert_eq!(value, serde_json::json!({ "peer_id": "peer-one" }));
                let serialized = value.to_string();
                for excluded in ["192.0.2.1", "key_fingerprint", "key_generation", "SHA256:"] {
                    assert!(!serialized.contains(excluded));
                }
            }
        }
    }

    #[test]
    fn remote_success_cannot_override_scope_tests_review_or_incomplete_verification() {
        for case in 0..9 {
            let mut transport = FakeTransport::new();
            let mut verifier = FakeVerifier::passing();
            let evidence = verifier.evidence.as_mut().unwrap();
            let reason = match case {
                0 => {
                    evidence.changed_paths = vec!["other/file.rs".into()];
                    PlacementRefusal::DiffScopeRejected
                }
                1 => {
                    evidence.changed_paths = vec!["src/private/key.rs".into()];
                    PlacementRefusal::DiffScopeRejected
                }
                2 => {
                    evidence.tests.clear();
                    PlacementRefusal::TestEvidenceRejected
                }
                3 => {
                    evidence.tests[0].passed = false;
                    PlacementRefusal::TestEvidenceRejected
                }
                4 => {
                    evidence.review_approved = false;
                    PlacementRefusal::IndependentReviewRequired
                }
                5 => {
                    evidence.review_independent = false;
                    PlacementRefusal::IndependentReviewRequired
                }
                6 => {
                    evidence.diff_complete = false;
                    PlacementRefusal::CoordinatorVerificationIncomplete
                }
                7 => {
                    evidence.unsafe_entries = true;
                    PlacementRefusal::DiffScopeRejected
                }
                8 => {
                    verifier.evidence = Err(PlacementRefusal::CoordinatorVerificationIncomplete);
                    PlacementRefusal::CoordinatorVerificationIncomplete
                }
                _ => unreachable!(),
            };
            assert!(transport.returned.claimed_success);
            let outcome = run(&assignment(), &mut transport, &mut verifier);
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(reason),
                "case {case}"
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
            assert!(transport.owned.is_none());
            assert_eq!(transport.calls, ["transfer", "execute", "cleanup"]);
            assert_eq!(
                outcome.verification.unwrap().remote_claim,
                RemoteClaimDisposition::RemoteSelfClaimIgnored
            );
        }
    }

    #[test]
    fn paths_are_component_scoped_and_reject_escapes_and_rename_sources() {
        for path in [
            "src-other/file",
            "src/../outside",
            "/src/file",
            "src\\file",
            "C:/src/file",
            "src/file:stream",
            "src//file",
            "src/.git/config",
            "src/.AgEnTs/token",
            "src/file.",
            "outside/renamed-source",
            "src/PRIVATE/key.rs",
            "src/aux.rs",
            "src/COM1.txt",
        ] {
            let mut verifier = FakeVerifier::passing();
            verifier
                .evidence
                .as_mut()
                .unwrap()
                .changed_paths
                .push(path.into());
            let outcome = run(&assignment(), &mut FakeTransport::new(), &mut verifier);
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::DiffScopeRejected),
                "{path}"
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
        }
    }

    #[test]
    fn incomplete_or_replayed_artifacts_never_reach_verifier() {
        for case in 0..8 {
            let mut transport = FakeTransport::new();
            match case {
                0 => transport.returned.assignment_id = "other".into(),
                1 => transport.returned.attempt_id = "other".into(),
                2 => transport.returned.peer_id = "other".into(),
                3 => transport.returned.base_commit = COMMIT.into(),
                4 => transport.returned.changes = ReturnedChanges::Patch(Vec::new()),
                5 => transport.returned.changes = ReturnedChanges::Commits(Vec::new()),
                6 => transport.returned.changes = ReturnedChanges::Commits(vec!["HEAD".into()]),
                7 => transport.returned.changes = ReturnedChanges::Commits(vec!["0".repeat(40)]),
                _ => unreachable!(),
            }
            let mut verifier = FakeVerifier::passing();
            let outcome = run(&assignment(), &mut transport, &mut verifier);
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::ReturnedArtifactMismatch)
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
            assert!(verifier.inspected.is_empty());
        }
    }

    #[test]
    fn transfer_and_execution_failures_always_cleanup_partial_directories() {
        for transfer_fails in [true, false] {
            let mut transport = FakeTransport::new();
            transport.transfer_fails = transfer_fails;
            transport.execution_fails = !transfer_fails;
            let outcome = run(&assignment(), &mut transport, &mut FakeVerifier::passing());
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Failed(if transfer_fails {
                    PlacementFailure::Transfer
                } else {
                    PlacementFailure::Execution
                })
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
            assert_eq!(transport.calls.last(), Some(&"cleanup"));
            assert!(transport.owned.is_none());
        }
    }

    #[test]
    fn nonprivate_nonfresh_or_shared_workspaces_are_refused_before_execution() {
        for case in 0..3 {
            let mut transport = FakeTransport::new();
            match case {
                0 => transport.mode = 0o755,
                1 => transport.fresh = false,
                2 => transport.isolated = false,
                _ => unreachable!(),
            }
            let outcome = run(&assignment(), &mut transport, &mut FakeVerifier::passing());
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::UnsafeWorkspace)
            );
            assert_eq!(transport.calls, ["transfer", "cleanup"]);
            assert_eq!(
                outcome.cleanup,
                if case == 1 {
                    CleanupOutcome::NotCreated
                } else {
                    CleanupOutcome::Removed
                }
            );
            assert!(transport.owned.is_none());
        }
    }

    #[test]
    fn cleanup_failure_blocks_acceptance_and_preserves_residue_record() {
        let mut transport = FakeTransport::new();
        transport.cleanup_fails = true;
        let outcome = run(&assignment(), &mut transport, &mut FakeVerifier::passing());
        assert_eq!(
            outcome.status,
            PeerPlacementStatus::Failed(PlacementFailure::Cleanup)
        );
        assert_eq!(outcome.cleanup, CleanupOutcome::Failed);
        assert!(outcome.verification.unwrap().decision.is_ok());
        assert!(transport.owned.is_some());
    }

    #[test]
    fn local_different_target_and_rotated_key_bindings_refuse_fallback() {
        for case in 0..3 {
            let mut transport = FakeTransport::new();
            match case {
                0 => transport.selection = ExecutorSelection::local(),
                1 => {
                    let ExecutorSelection::Ssh { target } = &mut transport.selection else {
                        unreachable!()
                    };
                    target.host_id =
                        crate::external_agent::executor::HostId::new("peer-other").unwrap();
                }
                2 => transport.key.generation += 1,
                _ => unreachable!(),
            }
            let outcome = run(&assignment(), &mut transport, &mut FakeVerifier::passing());
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(PlacementRefusal::FallbackRefused)
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
            assert!(transport.calls.is_empty());
        }
    }

    #[test]
    fn unsafe_plans_and_invalid_policies_have_no_remote_side_effects() {
        for case in 0..7 {
            let mut assignment = assignment();
            match case {
                0 => assignment.transfer.method = RepositoryTransfer::HardLinks,
                1 => assignment.transfer.method = RepositoryTransfer::SharedWorkingTree,
                2 => assignment.transfer.base_commit = "main".into(),
                3 => assignment.verification.allowed_paths.clear(),
                4 => assignment.verification.required_tests.clear(),
                5 => assignment.assignment_id = "../other".into(),
                6 => assignment.verification.forbidden_paths = vec!["/etc".into()],
                _ => unreachable!(),
            }
            let mut transport = FakeTransport::new();
            let outcome = run(&assignment, &mut transport, &mut FakeVerifier::passing());
            assert!(matches!(outcome.status, PeerPlacementStatus::Refused(_)));
            assert_eq!(outcome.cleanup, CleanupOutcome::NotCreated);
            assert!(transport.calls.is_empty());
        }
    }

    #[test]
    fn receipts_reject_network_addresses_and_credentials_in_identity_fields() {
        for value in [
            "host:22",
            "192.0.2.1",
            "::1",
            "[::1]:22",
            "https://host",
            "ssh://user@host",
            "user@host",
            "host.example",
            "secret=value",
            "peer\nsecret",
        ] {
            assert_eq!(
                PeerPlacementReceipt::new(value),
                Err(PlacementRefusal::InvalidReceiptIdentity)
            );
            assert_eq!(
                PeerKeyIdentity::new(value.into(), 1),
                Err(PlacementRefusal::InvalidReceiptIdentity)
            );
        }
        assert!(PeerKeyIdentity::new(format!("SHA256:{}", "A".repeat(43)), 0).is_err());
    }

    #[test]
    fn workspace_names_are_unambiguous_and_traversal_is_rejected() {
        let left = RemoteAssignmentWorkspace::new("a-b", "c").unwrap();
        let right = RemoteAssignmentWorkspace::new("a", "b-c").unwrap();
        assert_ne!(left.relative_directory(), right.relative_directory());
        assert_eq!(left.assignment_id(), "a-b");
        assert_eq!(left.attempt_id(), "c");
        assert_eq!(left.mode(), 0o700);
        for value in ["", "../other", "/root", "a/b", "C:\\root", "a.b", "a b"] {
            assert!(RemoteAssignmentWorkspace::new(value, "attempt").is_err());
            assert!(RemoteAssignmentWorkspace::new("task", value).is_err());
        }
    }

    #[test]
    fn duplicate_test_evidence_and_empty_diffs_are_incomplete_results() {
        for empty_diff in [true, false] {
            let mut verifier = FakeVerifier::passing();
            let evidence = verifier.evidence.as_mut().unwrap();
            if empty_diff {
                evidence.changed_paths.clear();
            } else {
                evidence.tests.push(evidence.tests[0].clone());
            }
            let outcome = run(&assignment(), &mut FakeTransport::new(), &mut verifier);
            assert_eq!(
                outcome.status,
                PeerPlacementStatus::Refused(if empty_diff {
                    PlacementRefusal::DiffScopeRejected
                } else {
                    PlacementRefusal::TestEvidenceRejected
                })
            );
            assert_eq!(outcome.cleanup, CleanupOutcome::Removed);
        }
    }
}
