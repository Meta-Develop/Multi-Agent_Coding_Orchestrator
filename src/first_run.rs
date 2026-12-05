//! Offline first-run planning. Callers perform diagnostics, obtain approvals and persist JSON.
//! Nothing here installs software, starts processes, authenticates, or removes files.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostPlatform {
    WindowsWsl2,
    Linux,
    MacOsInterim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetupStep {
    DetectPrerequisites,
    PrepareExecutionBackend,
    ConnectProvider,
    SelectRepository,
    RunDoctorCheck,
    FirstReviewedTask,
}

impl SetupStep {
    pub const ORDER: [Self; 6] = [
        Self::DetectPrerequisites,
        Self::PrepareExecutionBackend,
        Self::ConnectProvider,
        Self::SelectRepository,
        Self::RunDoctorCheck,
        Self::FirstReviewedTask,
    ];

    fn guidance(self, platform: HostPlatform) -> &'static str {
        match (self, platform) {
            (Self::DetectPrerequisites, HostPlatform::WindowsWsl2) => {
                "Detect WSL2 and a headless Linux backend without changing user WSL distros; identify missing OS approvals or a required restart."
            }
            (Self::PrepareExecutionBackend, HostPlatform::WindowsWsl2) => {
                "Prepare an explicitly approved headless WSL2 backend with systemd/cgroup v2; preserve user distros and use owner-private temporary storage, separate from persistent control state."
            }
            (Self::DetectPrerequisites, HostPlatform::Linux) => {
                "Diagnose systemd user-session availability, cgroup v2, provider CLI identity and filesystem permissions before setup."
            }
            (Self::PrepareExecutionBackend, HostPlatform::Linux) => {
                "Verify systemd/cgroup v2 containment and owner-private persistent state and temporary filesystem roots."
            }
            (Self::DetectPrerequisites, HostPlatform::MacOsInterim) => {
                "Run the coordinator inside a Linux VM or on a Linux host; native macOS coordinators cannot use --ssh-trust and native macOS execution is not qualified."
            }
            (Self::PrepareExecutionBackend, HostPlatform::MacOsInterim) => {
                "Prepare the Linux VM or host running the coordinator; use --ssh-trust only from a Linux coordinator to target explicitly trusted remote Linux workers, and verify systemd/cgroup v2 and private storage prerequisites."
            }
            (Self::ConnectProvider, _) => {
                "Verify a supported provider CLI and complete its sign-in; store no credentials or tokens in the checkpoint."
            }
            (Self::SelectRepository, _) => {
                "Select an absolute repository path in the execution backend's namespace and preserve that repository as user-owned data."
            }
            (Self::RunDoctorCheck, _) => {
                "Run mars doctor --repo PATH on the selected backend; resolve failures and review filesystem and storage warnings before execution."
            }
            (Self::FirstReviewedTask, _) => {
                "Run a bounded task using the operator quickstart, obtain independent review, and record the reviewed result before declaring setup complete."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserActionKind {
    OsApproval,
    SystemRestart,
    ProviderSignIn,
    RepositorySelection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", deny_unknown_fields)]
pub enum StepStatus {
    Pending,
    NeedsUserAction {
        action_kind: UserActionKind,
        instructions: String,
    },
    Completed {
        summary: String,
    },
    Blocked {
        reason: String,
    },
}

impl<'de> Deserialize<'de> for StepStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "status", deny_unknown_fields)]
        enum Fields {
            // An empty struct variant enforces unknown-field rejection; a unit
            // variant silently ignores extra fields in an internally tagged enum.
            Pending {},
            NeedsUserAction {
                action_kind: UserActionKind,
                instructions: String,
            },
            Completed {
                summary: String,
            },
            Blocked {
                reason: String,
            },
        }

        Ok(match deserialize_object(deserializer)? {
            Fields::Pending {} => Self::Pending,
            Fields::NeedsUserAction {
                action_kind,
                instructions,
            } => Self::NeedsUserAction {
                action_kind,
                instructions,
            },
            Fields::Completed { summary } => Self::Completed { summary },
            Fields::Blocked { reason } => Self::Blocked { reason },
        })
    }
}

impl StepStatus {
    fn validate(&self, step: SetupStep) -> Result<(), FirstRunError> {
        match self {
            Self::NeedsUserAction {
                action_kind,
                instructions,
            } => {
                require_text(instructions)?;
                let allowed = matches!(
                    (step, action_kind),
                    (
                        SetupStep::DetectPrerequisites | SetupStep::PrepareExecutionBackend,
                        UserActionKind::OsApproval | UserActionKind::SystemRestart
                    ) | (SetupStep::ConnectProvider, UserActionKind::ProviderSignIn)
                        | (
                            SetupStep::SelectRepository,
                            UserActionKind::RepositorySelection
                        )
                );
                if !allowed {
                    return Err(FirstRunError::InvalidUserAction);
                }
            }
            Self::Completed { summary } => require_text(summary)?,
            Self::Blocked { reason } => require_text(reason)?,
            Self::Pending => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCheckpoint {
    pub step: SetupStep,
    pub guidance: String,
    pub outcome: StepStatus,
}

impl<'de> Deserialize<'de> for StepCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            step: SetupStep,
            guidance: String,
            outcome: StepStatus,
        }

        let fields: Fields = deserialize_object(deserializer)?;
        Ok(Self {
            step: fields.step,
            guidance: fields.guidance,
            outcome: fields.outcome,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirstRunCheckpoint {
    pub schema_version: u32,
    pub platform: HostPlatform,
    pub steps: Vec<StepCheckpoint>,
    /// Absolute path in the selected backend's namespace, retained verbatim on resume.
    pub selected_repository: Option<String>,
}

impl<'de> Deserialize<'de> for FirstRunCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            schema_version: u32,
            platform: HostPlatform,
            steps: Vec<StepCheckpoint>,
            selected_repository: Option<String>,
        }

        let fields: Fields = deserialize_object(deserializer)?;
        Ok(Self {
            schema_version: fields.schema_version,
            platform: fields.platform,
            steps: fields.steps,
            selected_repository: fields.selected_repository,
        })
    }
}

#[derive(Debug, Error)]
pub enum FirstRunError {
    #[error("invalid checkpoint JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported first-run schema version: {0}; use a compatible reader")]
    UnknownSchema(u32),
    #[error("steps must appear exactly once in setup order, with only a completed prefix and one active step")]
    InvalidOrder,
    #[error("guidance, instructions, summaries and reasons must contain non-whitespace text")]
    EmptyText,
    #[error("use an unambiguous absolute POSIX or drive-qualified Windows path without UNC/double-slash prefixes, control characters or dot components")]
    InvalidPath,
    #[error("only the first unfinished step may change; completed steps are immutable")]
    NotCurrentStep,
    #[error("complete the matching user action explicitly before continuing")]
    InvalidUserAction,
    #[error(
        "setup is blocked: {0}; resolve the cause and explicitly clear this step before retrying"
    )]
    Blocked(String),
    #[error("select a repository at SelectRepository before completing it; an existing selection cannot be replaced")]
    InvalidRepositorySelection,
    #[error(
        "managed removal roots must not be filesystem roots or overlap any preserved user asset"
    )]
    UnsafeRemoval,
}

impl FirstRunCheckpoint {
    pub fn new(platform: HostPlatform) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            platform,
            steps: SetupStep::ORDER
                .into_iter()
                .map(|step| StepCheckpoint {
                    step,
                    guidance: step.guidance(platform).into(),
                    outcome: StepStatus::Pending,
                })
                .collect(),
            selected_repository: None,
        }
    }

    /// Deserialize untrusted input and validate before offering any resumed work.
    pub fn from_json(json: &str) -> Result<Self, FirstRunError> {
        // Reject non-object encodings before inspecting keys. Typed
        // deserialization enforces the same boundary for direct callers.
        let value: serde_json::Value = serde_json::from_str(json)?;
        reject_unknown_keys(
            &value,
            &["schema_version", "platform", "steps", "selected_repository"],
        )?;
        if let Some(steps) = value.get("steps").and_then(serde_json::Value::as_array) {
            for step in steps {
                reject_unknown_keys(step, &["step", "guidance", "outcome"])?;
                if let Some(outcome) = step.get("outcome") {
                    let allowed: &[&str] =
                        match outcome.get("status").and_then(serde_json::Value::as_str) {
                            Some("NeedsUserAction") => &["status", "action_kind", "instructions"],
                            Some("Completed") => &["status", "summary"],
                            Some("Blocked") => &["status", "reason"],
                            _ => &["status"],
                        };
                    reject_unknown_keys(outcome, allowed)?;
                }
            }
        }
        let checkpoint: Self = serde_json::from_str(json)?;
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    /// Returns bytes for caller-owned private, atomic persistence; performs no file I/O.
    pub fn to_json(&self) -> Result<String, FirstRunError> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Also required after constructing or deserializing public fields directly.
    pub fn validate(&self) -> Result<(), FirstRunError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(FirstRunError::UnknownSchema(self.schema_version));
        }
        if self.steps.len() != SetupStep::ORDER.len() {
            return Err(FirstRunError::InvalidOrder);
        }
        let mut unfinished = false;
        for (entry, expected) in self.steps.iter().zip(SetupStep::ORDER) {
            if entry.step != expected || (unfinished && entry.outcome != StepStatus::Pending) {
                return Err(FirstRunError::InvalidOrder);
            }
            require_text(&entry.guidance)?;
            entry.outcome.validate(entry.step)?;
            unfinished |= !matches!(entry.outcome, StepStatus::Completed { .. });
        }
        let selection = &self.steps[3].outcome;
        if let Some(path) = &self.selected_repository {
            lexical_path(path)?;
            if self.steps[..3]
                .iter()
                .any(|entry| !matches!(entry.outcome, StepStatus::Completed { .. }))
            {
                return Err(FirstRunError::InvalidRepositorySelection);
            }
        } else if matches!(selection, StepStatus::Completed { .. }) {
            return Err(FirstRunError::InvalidRepositorySelection);
        }
        Ok(())
    }

    /// On a validated checkpoint, paused and blocked steps remain the next step.
    /// The caller must inspect the outcome rather than automatically executing it.
    pub fn next_resumable_step(&self) -> Option<&StepCheckpoint> {
        self.steps
            .iter()
            .find(|entry| !matches!(entry.outcome, StepStatus::Completed { .. }))
    }

    fn current_index(&self, step: SetupStep) -> Result<usize, FirstRunError> {
        self.validate()?;
        self.steps
            .iter()
            .position(|entry| !matches!(entry.outcome, StepStatus::Completed { .. }))
            .filter(|&index| self.steps[index].step == step)
            .ok_or(FirstRunError::NotCurrentStep)
    }

    /// Records an observed result, never executing the requested operation itself.
    /// A blocked step must be cleared, and a user action explicitly completed.
    pub fn record_step_outcome(
        &mut self,
        step: SetupStep,
        outcome: StepStatus,
    ) -> Result<(), FirstRunError> {
        let index = self.current_index(step)?;
        match &self.steps[index].outcome {
            StepStatus::Blocked { reason } => return Err(FirstRunError::Blocked(reason.clone())),
            StepStatus::NeedsUserAction { .. } => return Err(FirstRunError::InvalidUserAction),
            _ => {}
        }
        self.replace_outcome(index, outcome)
    }

    /// Confirms that the caller observed the requested approval/restart/sign-in/selection.
    pub fn complete_user_action(
        &mut self,
        step: SetupStep,
        action_kind: UserActionKind,
        summary: String,
    ) -> Result<(), FirstRunError> {
        let index = self.current_index(step)?;
        if !matches!(
            &self.steps[index].outcome,
            StepStatus::NeedsUserAction { action_kind: expected, .. } if *expected == action_kind
        ) {
            return Err(FirstRunError::InvalidUserAction);
        }
        self.replace_outcome(index, StepStatus::Completed { summary })
    }

    /// Explicitly permits retry after the caller has addressed the recorded cause.
    pub fn clear_blocked_step(&mut self, step: SetupStep) -> Result<(), FirstRunError> {
        let index = self.current_index(step)?;
        if !matches!(self.steps[index].outcome, StepStatus::Blocked { .. }) {
            return Err(FirstRunError::NotCurrentStep);
        }
        self.replace_outcome(index, StepStatus::Pending)
    }

    pub fn select_repository(&mut self, path: String) -> Result<(), FirstRunError> {
        let index = self.current_index(SetupStep::SelectRepository)?;
        if let StepStatus::Blocked { reason } = &self.steps[index].outcome {
            return Err(FirstRunError::Blocked(reason.clone()));
        }
        lexical_path(&path)?;
        if self
            .selected_repository
            .as_ref()
            .is_some_and(|existing| existing != &path)
        {
            return Err(FirstRunError::InvalidRepositorySelection);
        }
        self.selected_repository = Some(path);
        Ok(())
    }

    fn replace_outcome(&mut self, index: usize, outcome: StepStatus) -> Result<(), FirstRunError> {
        // Validate a candidate first so every rejected transition leaves self unchanged.
        let mut candidate = self.clone();
        candidate.steps[index].outcome = outcome;
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManagedPathKind {
    Runtime,
    Cache,
    Temporary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPath {
    pub kind: ManagedPathKind,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserAssetKind {
    Repository,
    /// The distribution's storage root (not its display name).
    WslDistribution,
    SystemConfiguration,
    HomeConfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreservedUserAsset {
    pub kind: UserAssetKind,
    pub path: String,
}

/// Declarative upgrade/uninstall boundary; this type grants no deletion authority.
/// Callers must verify ownership, resolve symlinks/mount aliases and declare all user
/// assets in the same namespace before acting. Lexical checks cannot prove OS identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UninstallPlan {
    pub managed_paths: Vec<ManagedPath>,
    pub preserved_user_assets: Vec<PreservedUserAsset>,
}

impl UninstallPlan {
    /// Rejects both ancestors and descendants of preserved assets, on component
    /// boundaries, conservatively folding case even when evaluated on Linux.
    pub fn validate(&self) -> Result<(), FirstRunError> {
        let preserved = self
            .preserved_user_assets
            .iter()
            .map(|asset| lexical_path(&asset.path))
            .collect::<Result<Vec<_>, _>>()?;
        for managed in &self.managed_paths {
            let candidate = lexical_path(&managed.path)?;
            if candidate.components.is_empty()
                || preserved.iter().any(|asset| {
                    candidate.root == asset.root
                        && (candidate.components.starts_with(&asset.components)
                            || asset.components.starts_with(&candidate.components))
                })
            {
                return Err(FirstRunError::UnsafeRemoval);
            }
        }
        Ok(())
    }
}

fn reject_unknown_keys(
    value: &serde_json::Value,
    allowed: &[&str],
) -> Result<(), serde_json::Error> {
    let object = value
        .as_object()
        .ok_or_else(|| <serde_json::Error as serde::de::Error>::custom("expected a JSON object"))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(<serde_json::Error as serde::de::Error>::custom(format!(
            "unknown field `{key}`"
        )));
    }
    Ok(())
}

/// Struct derives also accept sequences. Only expose their map visitors here.
fn deserialize_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct ObjectVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(ObjectVisitor(std::marker::PhantomData))
}

fn require_text(text: &str) -> Result<(), FirstRunError> {
    if text.trim().is_empty() {
        Err(FirstRunError::EmptyText)
    } else {
        Ok(())
    }
}

struct LexicalPath {
    root: String,
    components: Vec<String>,
}

/// Host-independent parsing: std::path alone would interpret Windows paths as
/// relative on Linux. Refuse ambiguous spellings instead of resolving against a host.
fn lexical_path(path: &str) -> Result<LexicalPath, FirstRunError> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err(FirstRunError::InvalidPath);
    }
    let normalized = path.replace('\\', "/");
    // A leading // can alias the POSIX root or spell a Windows UNC path.
    // Reject both interpretations rather than giving it a separate overlap root.
    if normalized.starts_with("//") {
        return Err(FirstRunError::InvalidPath);
    }
    let drive = normalized.as_bytes().get(1) == Some(&b':')
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes().get(2) == Some(&b'/');
    let (root, rest) = if drive {
        (normalized[..2].to_ascii_lowercase(), &normalized[3..])
    } else if let Some(posix_path) = normalized.strip_prefix('/') {
        if path.contains('\\') {
            return Err(FirstRunError::InvalidPath);
        }
        ("/".into(), posix_path)
    } else {
        return Err(FirstRunError::InvalidPath);
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let mut components = Vec::new();
    if !rest.is_empty() {
        for component in rest.split('/') {
            if !valid_component(component, drive) {
                return Err(FirstRunError::InvalidPath);
            }
            components.push(component.to_lowercase());
        }
    }
    Ok(LexicalPath { root, components })
}

fn valid_component(component: &str, windows: bool) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && (!windows
            || (!component.ends_with(['.', ' '])
                && !component.contains(['<', '>', ':', '"', '|', '?', '*'])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn complete(checkpoint: &mut FirstRunCheckpoint, step: SetupStep) {
        checkpoint
            .record_step_outcome(
                step,
                StepStatus::Completed {
                    summary: "Observed and verified".into(),
                },
            )
            .unwrap();
    }

    fn reach_selection() -> FirstRunCheckpoint {
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        for step in SetupStep::ORDER.into_iter().take(3) {
            complete(&mut checkpoint, step);
        }
        checkpoint
    }

    #[test]
    fn ordered_platform_plans() {
        for (platform, prerequisite, backend) in [
            (
                HostPlatform::WindowsWsl2,
                "headless",
                "preserve user distros",
            ),
            (HostPlatform::Linux, "provider CLI", "systemd/cgroup v2"),
            (
                HostPlatform::MacOsInterim,
                "Run the coordinator inside a Linux VM or on a Linux host",
                "--ssh-trust only from a Linux coordinator",
            ),
        ] {
            let checkpoint = FirstRunCheckpoint::new(platform);
            checkpoint.validate().unwrap();
            assert_eq!(
                checkpoint
                    .steps
                    .iter()
                    .map(|entry| entry.step)
                    .collect::<Vec<_>>(),
                SetupStep::ORDER
            );
            assert!(checkpoint
                .steps
                .iter()
                .all(|entry| entry.outcome == StepStatus::Pending));
            assert!(checkpoint.steps[0].guidance.contains(prerequisite));
            assert!(checkpoint.steps[1].guidance.contains(backend));
        }
    }

    #[test]
    fn interrupted_actions_round_trip_and_resume_exactly() {
        for (step, action_kind) in [
            (
                SetupStep::PrepareExecutionBackend,
                UserActionKind::OsApproval,
            ),
            (
                SetupStep::PrepareExecutionBackend,
                UserActionKind::SystemRestart,
            ),
            (SetupStep::ConnectProvider, UserActionKind::ProviderSignIn),
        ] {
            let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
            for previous in SetupStep::ORDER
                .into_iter()
                .take_while(|value| *value != step)
            {
                complete(&mut checkpoint, previous);
            }
            checkpoint
                .record_step_outcome(
                    step,
                    StepStatus::NeedsUserAction {
                        action_kind,
                        instructions: "Complete the requested action, then resume this checkpoint"
                            .into(),
                    },
                )
                .unwrap();
            let mut resumed =
                FirstRunCheckpoint::from_json(&checkpoint.to_json().unwrap()).unwrap();
            assert_eq!(resumed, checkpoint);
            assert_eq!(resumed.next_resumable_step().unwrap().step, step);
            assert!(resumed
                .record_step_outcome(step, StepStatus::Pending)
                .is_err());
            assert!(resumed
                .complete_user_action(
                    step,
                    UserActionKind::RepositorySelection,
                    "Wrong action".into()
                )
                .is_err());
            resumed
                .complete_user_action(step, action_kind, "Action verified".into())
                .unwrap();
            let prefix = checkpoint
                .steps
                .iter()
                .take_while(|entry| entry.step != step)
                .count();
            assert_eq!(resumed.steps[..prefix], checkpoint.steps[..prefix]);
            assert_ne!(resumed.next_resumable_step().unwrap().step, step);
            let unchanged = resumed.clone();
            assert!(resumed
                .record_step_outcome(step, StepStatus::Pending)
                .is_err());
            assert_eq!(resumed, unchanged);
        }
    }

    #[test]
    fn blocked_step_requires_explicit_clear_and_preserves_repository() {
        let mut checkpoint = reach_selection();
        checkpoint
            .select_repository("/workspace/project".into())
            .unwrap();
        complete(&mut checkpoint, SetupStep::SelectRepository);
        checkpoint
            .record_step_outcome(
                SetupStep::RunDoctorCheck,
                StepStatus::Blocked {
                    reason: "Enable a systemd user session before retrying doctor".into(),
                },
            )
            .unwrap();
        let mut checkpoint = FirstRunCheckpoint::from_json(&checkpoint.to_json().unwrap()).unwrap();
        let unchanged = checkpoint.clone();
        let error = checkpoint
            .record_step_outcome(SetupStep::RunDoctorCheck, StepStatus::Pending)
            .unwrap_err();
        assert!(error.to_string().contains("systemd user session"));
        assert!(checkpoint
            .record_step_outcome(SetupStep::FirstReviewedTask, StepStatus::Pending)
            .is_err());
        assert_eq!(checkpoint, unchanged);
        assert_eq!(
            checkpoint.next_resumable_step().unwrap().step,
            SetupStep::RunDoctorCheck
        );
        checkpoint
            .clear_blocked_step(SetupStep::RunDoctorCheck)
            .unwrap();
        complete(&mut checkpoint, SetupStep::RunDoctorCheck);
        complete(&mut checkpoint, SetupStep::FirstReviewedTask);
        assert!(checkpoint.next_resumable_step().is_none());
        assert_eq!(
            checkpoint.selected_repository.as_deref(),
            Some("/workspace/project")
        );
    }

    #[test]
    fn repository_selection_is_validated_and_retained() {
        let mut checkpoint = reach_selection();
        checkpoint
            .record_step_outcome(
                SetupStep::SelectRepository,
                StepStatus::NeedsUserAction {
                    action_kind: UserActionKind::RepositorySelection,
                    instructions: "Choose the repository in the Linux backend".into(),
                },
            )
            .unwrap();
        let unchanged = checkpoint.clone();
        assert!(checkpoint
            .complete_user_action(
                SetupStep::SelectRepository,
                UserActionKind::RepositorySelection,
                "Selected".into()
            )
            .is_err());
        for path in [
            "relative/project",
            "R:project",
            "\\project",
            "//repo/subdir/cache",
            "\\\\server\\share\\project",
            "/workspace/../project",
            "/workspace/\nproject",
            "",
        ] {
            assert!(
                checkpoint.select_repository(path.into()).is_err(),
                "{path:?}"
            );
            assert_eq!(checkpoint, unchanged);
        }
        checkpoint
            .select_repository("/workspace/project".into())
            .unwrap();
        let mut checkpoint = FirstRunCheckpoint::from_json(&checkpoint.to_json().unwrap()).unwrap();
        assert!(checkpoint
            .select_repository("/workspace/other".into())
            .is_err());
        checkpoint
            .complete_user_action(
                SetupStep::SelectRepository,
                UserActionKind::RepositorySelection,
                "Selected".into(),
            )
            .unwrap();
        assert_eq!(
            checkpoint.selected_repository.as_deref(),
            Some("/workspace/project")
        );
    }

    #[test]
    fn corrupt_checkpoints_fail_closed() {
        let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        let original = serde_json::to_value(&checkpoint).unwrap();
        assert!(FirstRunCheckpoint::from_json("{").is_err());
        for case in 0..17 {
            let mut value = original.clone();
            match case {
                0 => value["schema_version"] = 2.into(),
                1 => value["unknown"] = true.into(),
                2 => value["steps"][0]["step"] = "ConnectProvider".into(),
                3 => value["steps"][1] = value["steps"][0].clone(),
                4 => {
                    value["steps"].as_array_mut().unwrap().swap(0, 1);
                }
                5 => {
                    value["steps"].as_array_mut().unwrap().pop();
                }
                6 => {
                    value["steps"][0]["outcome"] = serde_json::json!({"status": "NeedsUserAction", "action_kind": "OsApproval", "instructions": "  "})
                }
                7 => {
                    value["steps"][0]["outcome"] =
                        serde_json::json!({"status": "Blocked", "reason": ""})
                }
                8 => value["steps"][0]["outcome"]["unknown"] = true.into(),
                9 => {
                    value["steps"][1]["outcome"] = serde_json::json!({"status": "Completed", "summary": "Skipped prerequisites"})
                }
                10 => value["selected_repository"] = "relative/path".into(),
                11 => {
                    value["steps"][0]["outcome"] =
                        serde_json::json!({"status": "Completed", "summary": "  "})
                }
                12 => value["steps"][0]["guidance"] = "  ".into(),
                13 => {
                    value["steps"][0]["outcome"] = serde_json::json!({"status": "NeedsUserAction", "action_kind": "ProviderSignIn", "instructions": "Sign in"})
                }
                14 => value["selected_repository"] = "/workspace/\nproject".into(),
                15 => {
                    value.as_object_mut().unwrap().remove("schema_version");
                }
                _ => value["steps"][0]["unknown"] = true.into(),
            }
            assert!(
                FirstRunCheckpoint::from_json(&value.to_string()).is_err(),
                "case {case}"
            );
        }
    }

    #[test]
    fn checkpoint_rejects_unknown_fields_for_every_status() {
        let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        for outcome in [
            serde_json::json!({"status": "Pending"}),
            serde_json::json!({"status": "Completed", "summary": "Verified"}),
            serde_json::json!({"status": "NeedsUserAction", "action_kind": "OsApproval", "instructions": "Approve setup"}),
            serde_json::json!({"status": "Blocked", "reason": "Missing prerequisite"}),
        ] {
            serde_json::from_str::<StepStatus>(&outcome.to_string()).unwrap();
            let mut value = serde_json::to_value(&checkpoint).unwrap();
            value["steps"][0]["outcome"] = outcome.clone();
            FirstRunCheckpoint::from_json(&value.to_string()).unwrap();
            for key in [
                "unknown",
                "action_kind",
                "instructions",
                "summary",
                "reason",
            ] {
                if outcome.get(key).is_some() {
                    continue;
                }
                value["steps"][0]["outcome"] = outcome.clone();
                value["steps"][0]["outcome"][key] = true.into();
                assert!(serde_json::from_str::<StepStatus>(
                    &value["steps"][0]["outcome"].to_string()
                )
                .is_err());
                assert!(
                    matches!(
                        FirstRunCheckpoint::from_json(&value.to_string()),
                        Err(FirstRunError::Json(_))
                    ),
                    "status {} accepted field {key}",
                    outcome["status"]
                );
            }
        }
    }

    #[test]
    fn tuple_encoded_steps_are_rejected() {
        let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        for outcome in [
            serde_json::json!({"status": "Pending", "unknown": true}),
            serde_json::json!({"status": "Pending"}),
        ] {
            let tuple = serde_json::json!(["DetectPrerequisites", "x", outcome]);
            assert!(serde_json::from_str::<StepCheckpoint>(&tuple.to_string()).is_err());
            let mut value = serde_json::to_value(&checkpoint).unwrap();
            value["steps"][0] = tuple;
            let json = value.to_string();
            assert!(matches!(
                FirstRunCheckpoint::from_json(&json),
                Err(FirstRunError::Json(_))
            ));
            assert!(serde_json::from_str::<FirstRunCheckpoint>(&json).is_err());
        }
    }

    #[test]
    fn array_encoded_checkpoints_are_rejected() {
        let checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        let json = serde_json::json!([
            checkpoint.schema_version,
            checkpoint.platform,
            checkpoint.steps,
            checkpoint.selected_repository
        ])
        .to_string();
        assert!(matches!(
            FirstRunCheckpoint::from_json(&json),
            Err(FirstRunError::Json(_))
        ));
        assert!(serde_json::from_str::<FirstRunCheckpoint>(&json).is_err());
    }

    #[test]
    fn direct_pending_deserialization_rejects_unknown_fields() {
        let error = serde_json::from_str::<StepStatus>(r#"{"status":"Pending","unknown":true}"#)
            .unwrap_err();
        assert!(error.to_string().contains("unknown field `unknown`"));
        assert_eq!(
            serde_json::from_str::<StepStatus>(r#"{"status":"Pending"}"#).unwrap(),
            StepStatus::Pending
        );
    }

    #[test]
    fn array_encoded_outcomes_are_rejected() {
        let outcome = serde_json::json!(["Pending"]);
        assert!(serde_json::from_str::<StepStatus>(&outcome.to_string()).is_err());
        let mut value = serde_json::to_value(FirstRunCheckpoint::new(HostPlatform::Linux)).unwrap();
        value["steps"][0]["outcome"] = outcome;
        let json = value.to_string();
        assert!(matches!(
            FirstRunCheckpoint::from_json(&json),
            Err(FirstRunError::Json(_))
        ));
        assert!(serde_json::from_str::<FirstRunCheckpoint>(&json).is_err());
    }

    fn uninstall(managed: &str, preserved: &str, kind: UserAssetKind) -> UninstallPlan {
        UninstallPlan {
            managed_paths: vec![ManagedPath {
                kind: ManagedPathKind::Cache,
                path: managed.into(),
            }],
            preserved_user_assets: vec![PreservedUserAsset {
                kind,
                path: preserved.into(),
            }],
        }
    }

    #[test]
    fn uninstall_preserves_every_user_asset_kind() {
        for kind in [
            UserAssetKind::Repository,
            UserAssetKind::WslDistribution,
            UserAssetKind::SystemConfiguration,
            UserAssetKind::HomeConfiguration,
        ] {
            uninstall("/runtime/mars-cache", "/workspace/project", kind)
                .validate()
                .unwrap();
            uninstall("/workspace/project-cache", "/workspace/project", kind)
                .validate()
                .unwrap();
            for managed in [
                "/workspace",
                "/workspace/project",
                "/workspace/project/cache",
                "/",
            ] {
                assert!(uninstall(managed, "/workspace/project", kind)
                    .validate()
                    .is_err());
            }
        }
    }

    #[test]
    fn uninstall_rejects_double_separator_aliases_of_preserved_paths() {
        for path in [
            "//repo/subdir/cache",
            "///repo/subdir/cache",
            "\\\\repo\\subdir\\cache",
            "/\\repo/subdir/cache",
            "//server/share/cache",
        ] {
            assert!(matches!(
                uninstall(path, "/repo", UserAssetKind::Repository).validate(),
                Err(FirstRunError::InvalidPath)
            ));
            assert!(matches!(
                uninstall("/runtime/cache", path, UserAssetKind::Repository).validate(),
                Err(FirstRunError::InvalidPath)
            ));
        }
        for path in ["C:\\mars\\cache", "C:/mars/cache"] {
            uninstall(path, "C:/repo", UserAssetKind::Repository)
                .validate()
                .unwrap();
        }
    }

    #[test]
    fn uninstall_checks_windows_paths_offline_and_refuses_ambiguous_paths() {
        for (managed, preserved) in [
            ("R:\\Data", "r:/data/Project"),
            ("r:/data/project/cache", "R:\\DATA\\Project"),
            (
                "//server/share/distro",
                "\\\\SERVER\\SHARE\\distro\\disk.vhdx",
            ),
        ] {
            assert!(
                uninstall(managed, preserved, UserAssetKind::WslDistribution)
                    .validate()
                    .is_err()
            );
        }
        uninstall(
            "R:/mars/cache",
            "R:/distros/user-linux",
            UserAssetKind::WslDistribution,
        )
        .validate()
        .unwrap();
        for path in [
            "relative",
            "R:cache",
            "R:/",
            "//server/share",
            "R:/mars/../data",
            "R:/mars./cache",
            "R:/mars:stream",
            "\\\\?\\R:\\mars",
            "/mars/\0cache",
        ] {
            assert!(
                uninstall(path, "/workspace/project", UserAssetKind::Repository)
                    .validate()
                    .is_err(),
                "{path:?}"
            );
        }
        assert!(
            uninstall("/runtime/cache", "relative", UserAssetKind::Repository)
                .validate()
                .is_err()
        );
    }
}
