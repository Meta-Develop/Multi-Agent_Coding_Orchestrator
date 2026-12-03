//! Bounded native WSL invocation of trusted legacy or prepared user Sessions.
//! Distribution is resolved by session_routes; no renderer executable/flags.
use std::process::Command;

const DISPATCH: &str = include_str!("../../../scripts/workbench-wsl.py");

pub(crate) fn wsl_command(command: &mut Command, distribution: &str) {
    command.args([
        "--distribution",
        distribution,
        "--exec",
        "/usr/bin/python3",
        "-I",
        "-c",
        DISPATCH,
    ]);
}

use crate::session_client::{capture, failure, SessionError};
use crate::session_routes::{Execution, Identity, RouteHandle, SessionBinding, SessionState};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    pub repo: String,
    pub github_repo: String,
    pub confirm: Option<String>,
    pub maco: Option<String>,
    pub validation_policy: Option<String>,
    pub apply_branch: Option<String>,
    pub inbox_project_root: Option<String>,
}
fn token(value: &str) -> bool {
    value.strip_prefix("prepare-").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn linux_path(value: &str) -> bool {
    value.starts_with('/') && value.len() <= 4096 && !value.chars().any(char::is_control)
}
fn apply_branch(value: &str) -> bool {
    value.strip_prefix("workbench/").is_some_and(|branch| {
        !branch.is_empty()
            && branch.len() <= 100
            && branch.as_bytes()[0].is_ascii_alphanumeric()
            && branch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    })
}
fn inbox_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 4
        && bytes.len() <= 4096
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && b"/\\".contains(&bytes[2])
        && bytes[3..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_ .\\/-".contains(b))
        && value[3..]
            .split(['/', '\\'])
            .all(|p| !["", ".", ".."].contains(&p))
}
impl SetupRequest {
    fn valid(&self) -> bool {
        let scope: Vec<_> = self.github_repo.split('/').collect();
        crate::wsl_path::parse_declared_repo_input(&self.repo).is_ok()
            && self.maco.as_deref().is_none_or(linux_path)
            && self.validation_policy.as_deref().is_none_or(linux_path)
            && self.apply_branch.as_deref().is_none_or(apply_branch)
            && self.inbox_project_root.as_deref().is_none_or(inbox_path)
            && scope.len() == 2
            && scope.iter().all(|s| {
                !s.is_empty()
                    && s.len() <= 100
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            && self.confirm.as_ref().is_none_or(|s| token(s))
    }
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetupResult {
    pub preview_id: String,
    pub repo: String,
    #[serde(skip_deserializing, default, skip_serializing_if = "Option::is_none")]
    pub windows_repo: Option<String>,
    pub github_repo: String,
    pub maco: String,
    pub validation_policy: Option<String>,
    pub apply_branch: Option<String>,
    pub inbox_project_root: Option<String>,
    pub user_entry: String,
    pub config: String,
    pub data: String,
    pub runtime: String,
    pub claims: String,
    pub writes: bool,
    #[serde(default)]
    pub prepared: bool,
    #[serde(default, skip_serializing)]
    service_id: Option<String>,
    #[serde(skip_deserializing)]
    pub binding: Option<SessionBinding>,
    #[serde(skip_deserializing)]
    pub route: Option<Identity>,
}
#[derive(Deserialize)]
struct Wire {
    version: u8,
    ok: bool,
    result: Option<SetupResult>,
    error: Option<SetupError>,
}
#[derive(Deserialize)]
struct SetupError {
    code: String,
}
fn invalid() -> SessionError {
    failure("invalid_setup", "Setup returned invalid or unconfirmed evidence. Preserve existing data and repeat the same preview and confirmation before reconnecting.", true)
}
fn input(request: &SetupRequest) -> Result<Vec<u8>, SessionError> {
    if !request.valid() || !linux_path(&request.repo) {
        return Err(failure("invalid_setup", "Enter an absolute Linux project path, exact GitHub owner/repository and valid optional installed paths, workbench branch or Windows Inbox coordinate, then preview setup.", false));
    }
    // Renderer input can supply only SetupRequest. All executable sources and
    // provenance are compiled into the portable application, outside its control.
    serde_json::to_vec(&serde_json::json!({"request": request, "sources": {
        "workbench-package.py": include_str!("../../../scripts/workbench-package.py"),
        "workbench-prepare.py": include_str!("../../../scripts/workbench-prepare.py"),
        "workbench-session.py": include_str!("../../../scripts/workbench-session.py"),
        "workbench-SOURCE.json": include_str!("../../../scripts/workbench-SOURCE.json")
    }}))
    .map_err(|_| invalid())
}
fn decode(
    bytes: &[u8],
    exit: Option<i32>,
    request: &SetupRequest,
    route: Identity,
) -> Result<SetupResult, SessionError> {
    let wire: Wire = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if wire.version != 1 || wire.ok != wire.result.is_some() || wire.ok != wire.error.is_none() {
        return Err(invalid());
    }
    if let Some(error) = wire.error {
        if exit != Some(1) {
            return Err(invalid());
        }
        let (code, message) = match error.code.as_str() {
            "repository_mismatch" | "repository_root_required" => ("repository_mismatch", "Select the exact existing Git worktree root. Every origin URL must match the GitHub owner/repository you entered."),
            "already_bound" | "setup_conflict" => ("already_bound", "This Linux user already has different preparation. Its private installation and data were retained; reconnect the original project or reconcile with operator tools."),
            "legacy_route_active" => ("legacy_route_active", "This WSL route already uses a legacy Sessions wrapper. Connect that route; its installation was retained."),
            "stale_preview" | "stale_identity" => ("stale_preview", "The verified setup changed. Preserve existing data, preview the same project again, and review before confirming."),
            "installed_maco_required" => ("installed_maco_required", "Select an existing absolute physical executable named mars or maco, for example /nix/store/.../bin/mars, or use an existing supported fixed location. Setup does not install, relink or search PATH."),
            "symlink_refused" | "unsafe_executable" => ("installed_path_required", "Select the absolute physical installed mars or maco executable (for example /nix/store/.../bin/mars). Symlink paths and ancestors are refused; setup does not resolve or relink them."),
            "native_unsupported" => ("native_unsupported", "The selected installation does not advertise the required supervise run and machine-global contract in its live help. Select a compatible existing physical mars or maco executable; setup cannot install or upgrade it."),
            "invalid_config" => ("invalid_config", "Review the existing trusted validation JSON policy, explicit workbench/<branch> target and absolute Windows Inbox coordinate. Setup executes no validation commands."),
            "existing_config_requires_selection" => ("existing_config_requires_selection", "The installed configuration needs explicit operator selection. Preserve it and use the documented first-party package preparation command."),
            "operator_required" => ("operator_required", "Use the existing non-root Linux operator in the chosen WSL distribution."),
            "persistence_unavailable" | "user_manager_unavailable" | "prerequisite_failed" | "prerequisite_unavailable" | "path_missing" => ("setup_prerequisite", "Setup needs an existing compatible mars or maco executable, fixed distro tools, private runtime directory, systemd user manager and Linger=yes. No prerequisite was installed or changed."),
            _ => ("setup_refused", "Setup could not verify safe existing paths, configuration or private state. Preserve existing data and inspect the documented operator prerequisites."),
        };
        return Err(failure(code, message, request.confirm.is_some()));
    }
    let mut result = wire.result.ok_or_else(invalid)?;
    if exit != Some(0)
        || !token(&result.preview_id)
        || result.repo != request.repo
        || request.maco.as_ref().is_some_and(|v| v != &result.maco)
        || request
            .validation_policy
            .as_ref()
            .is_some_and(|v| Some(v) != result.validation_policy.as_ref())
        || request
            .apply_branch
            .as_ref()
            .is_some_and(|v| Some(v) != result.apply_branch.as_ref())
        || request
            .inbox_project_root
            .as_ref()
            .is_some_and(|v| Some(v) != result.inbox_project_root.as_ref())
        || result
            .validation_policy
            .as_deref()
            .is_some_and(|v| !linux_path(v))
        || result
            .apply_branch
            .as_deref()
            .is_some_and(|v| !apply_branch(v))
        || result
            .inbox_project_root
            .as_deref()
            .is_some_and(|v| !inbox_path(v))
        || !result
            .github_repo
            .eq_ignore_ascii_case(&request.github_repo)
        || [
            &result.maco,
            &result.user_entry,
            &result.config,
            &result.data,
            &result.runtime,
            &result.claims,
        ]
        .iter()
        .any(|s| !s.starts_with('/') || s.len() > 4096 || s.chars().any(char::is_control))
        || result.prepared != request.confirm.is_some()
        || (request.confirm.is_none() && (result.writes || result.service_id.is_some()))
        || request
            .confirm
            .as_ref()
            .is_some_and(|id| id != &result.preview_id)
    {
        return Err(invalid());
    }
    if result.prepared {
        let id = result
            .service_id
            .take()
            .filter(|s| crate::session_client::service_id(s))
            .ok_or_else(invalid)?;
        result.binding = Some(SessionBinding {
            route: route.clone(),
            service_id: id,
        });
    }
    result.route = Some(route);
    Ok(result)
}
pub(crate) fn exchange(
    request: SetupRequest,
    route: RouteHandle,
    state: &SessionState,
) -> Result<SetupResult, SessionError> {
    if let Err(error) = crate::wsl_path::parse_declared_repo_input(&request.repo) {
        if error.code == "unsupported_network_path" {
            return Err(error);
        }
    }
    if !request.valid() {
        return Err(failure("invalid_setup", "Enter an absolute Linux or local Windows drive project path, exact GitHub owner/repository and valid optional installed paths, workbench branch or Windows Inbox coordinate, then preview setup.", false));
    }
    let execution = state.resolve(Some(&route))?;
    let coord = crate::wsl_path::resolve_repo_path_in_wsl(&execution, &request.repo)?;
    let mut translated_request = request;
    translated_request.repo = coord.linux_path;
    let bytes = input(&translated_request)?;
    let command = execution.setup_command()?;
    let output = capture(command, bytes, Duration::from_secs(90))?;
    // Setup never changes or remembers the active route. The first real list
    // verifies the confirmed service domain through normal session exchange.
    let mut result = decode(
        &output.stdout,
        output.exit,
        &translated_request,
        execution.identity,
    )?;
    result.windows_repo = coord.windows_path;
    Ok(result)
}
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_setup(
    request: SetupRequest,
    route: RouteHandle,
    state: tauri::State<'_, SessionState>,
) -> Result<SetupResult, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || exchange(request, route, &state))
        .await.map_err(|_| failure("setup_transport", "Setup transport failed. Preserve the exact project and preview identity before retrying confirmation.", true))?
}

// Read-only readiness probe. It writes, installs and contacts nothing; the
// renderer supplies only an opaque route handle, never source, flags or paths.
const READINESS_PROBE: &str = include_str!("../../../scripts/workbench-wsl-readiness.py");
const MAX_CANDIDATES: usize = 64;
const MAX_MISSING: usize = 32;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WslToolsStatus {
    pub python3: bool,
    pub git: bool,
    pub bwrap: bool,
    pub systemctl: bool,
    pub systemd_run: bool,
    pub loginctl: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WslMacoCandidate {
    pub path: String,
    pub physical_path: Option<String>,
    pub is_symlink: bool,
    pub trusted: bool,
    pub version: Option<String>,
    pub source_revision: Option<String>,
    pub has_supervise: bool,
    pub has_machine_global: bool,
    pub has_steer: bool,
    pub has_merge_preview: bool,
    pub compatible: bool,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WslReadinessResult {
    pub ready: bool,
    pub user: String,
    pub uid: u32,
    pub wsl_conf_systemd: bool,
    pub systemd_user_manager: bool,
    pub linger: bool,
    pub runtime_dir_private: bool,
    pub tools: WslToolsStatus,
    pub recommended_maco: Option<String>,
    pub maco_candidates: Vec<WslMacoCandidate>,
    pub machine_global_tmpfs_warning: bool,
    pub workbench_prepared: bool,
    pub missing: Vec<String>,
    pub storage: Option<StorageReport>,
    pub storage_repo: Option<String>,
    #[serde(skip_deserializing, default, skip_serializing_if = "Option::is_none")]
    pub storage_repo_windows: Option<String>,
    pub doctor_checks: Option<Vec<DoctorCheck>>,
    #[serde(default)]
    pub live_execution: LiveExecution,
    #[serde(skip_deserializing)]
    pub wsl_vhd_footprint: Option<VhdFootprint>,
    /// An immediate running-state check reduces the race but holds no attach lock.
    #[serde(skip_deserializing)]
    pub running_state_guard: Option<String>,
    #[serde(skip_deserializing)]
    pub route: Option<Identity>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: DoctorStatus,
    pub reason: String,
    pub remedy: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct StorageReport {
    pub has_failures: bool,
    pub checks: Vec<DoctorCheck>,
    pub observations: StorageObservations,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct StorageObservations {
    pub wsl_detected: Option<bool>,
    pub repository_mount: Option<RepositoryMount>,
    pub worktree_mount: Option<WorktreeMount>,
    pub drvfs_permissions: Option<DrvfsPermissions>,
    pub repo_state_location: Option<StateLocation>,
    pub root_budget: Option<RootBudget>,
    pub lingering_footprints: Option<Footprints>,
    pub worktree_interop: Option<WorktreeInterop>,
    pub build_output_location: Option<BuildOutput>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct StorageMount {
    mount_id: u64,
    parent_id: u64,
    device: String,
    root: String,
    mount_point: String,
    filesystem: String,
    mount_options: Vec<String>,
    superblock_options: Vec<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct StorageLocation {
    path: String,
    exists: Option<bool>,
    mount: Option<StorageMount>,
    error: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct RepositoryMount {
    repository: StorageLocation,
    common_dir: StorageLocation,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct WorktreeMount {
    location: StorageLocation,
    same_mount: Option<bool>,
    same_device: Option<bool>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct StateLocation {
    #[serde(flatten)]
    location: StorageLocation,
    selection: String,
    external_state_path: Option<String>,
    authoritative_on_drvfs: Option<bool>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct DrvfsOptions {
    mount_id: u64,
    metadata: bool,
    uid: Option<String>,
    gid: Option<String>,
    umask: Option<String>,
    fmask: Option<String>,
    dmask: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct ModeObservation {
    path: String,
    mode: Option<u32>,
    error: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct DrvfsPermissions {
    mounts: Vec<DrvfsOptions>,
    modes: Vec<ModeObservation>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct RootBudget {
    budget_bytes: u64,
    total_bytes: Option<u64>,
    used_bytes: Option<u64>,
    available_bytes: Option<u64>,
    exceeds_budget: Option<bool>,
    error: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Truncated,
    PermissionDenied,
    Error,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct FootprintEntry {
    location: StorageLocation,
    count: u64,
    total_bytes: Option<u64>,
    observed_bytes_lower_bound: u64,
    completeness: Completeness,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct Footprints {
    entries: Vec<FootprintEntry>,
    count: u64,
    total_bytes: Option<u64>,
    observed_bytes_lower_bound: u64,
    completeness: Completeness,
    max_depth: usize,
    max_entries: usize,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Relative,
    AbsoluteLinux,
    ForeignPlatform,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct LinkObservation {
    file: String,
    target: String,
    kind: LinkKind,
    resolved: Option<String>,
    exists: bool,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct WorktreeInterop {
    linked: bool,
    links: Vec<LinkObservation>,
    errors: Vec<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct BuildOutput {
    location: StorageLocation,
    source: String,
    consumes_root_budget: Option<bool>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct LiveExecution {
    status: UnknownStatus,
    reason: String,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownStatus {
    Unknown,
}
impl Default for LiveExecution {
    fn default() -> Self {
        Self {
            status: UnknownStatus::Unknown,
            reason: "not tested by read-only readiness".into(),
        }
    }
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VhdStatus {
    Complete,
    Unknown,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct VhdFootprint {
    distribution: String,
    status: VhdStatus,
    file_bytes: Option<u64>,
    allocated_bytes: Option<u64>,
    sparse: Option<bool>,
    reason: String,
}
impl VhdFootprint {
    fn unknown(distribution: &str) -> Self {
        Self {
            distribution: distribution.into(),
            status: VhdStatus::Unknown,
            file_bytes: None,
            allocated_bytes: None,
            sparse: None,
            reason: "registered VHD unavailable".into(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadinessWire {
    version: u8,
    ok: bool,
    result: Option<WslReadinessResult>,
    error: Option<ReadinessError>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadinessError {
    code: String,
}
fn text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}
fn revision(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn missing_item(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
impl WslMacoCandidate {
    fn valid(&self) -> bool {
        linux_path(&self.path)
            && self.physical_path.as_deref().is_none_or(linux_path)
            && (!self.trusted || self.physical_path.is_some())
            && self.version.as_deref().is_none_or(|v| text(v, 128))
            && self.source_revision.as_deref().is_none_or(revision)
            && self.compatible
                == (self.trusted
                    && self.has_supervise
                    && self.has_machine_global
                    && self.has_steer
                    && self.has_merge_preview)
    }
}
impl WslReadinessResult {
    fn valid(&self) -> bool {
        let compatible = |path: &str| {
            self.maco_candidates
                .iter()
                .any(|c| c.compatible && c.physical_path.as_deref() == Some(path))
        };
        text(&self.user, 256)
            && self.uid != 0
            && self.maco_candidates.len() <= MAX_CANDIDATES
            && self.missing.len() <= MAX_MISSING
            && self.maco_candidates.iter().all(WslMacoCandidate::valid)
            && self.missing.iter().all(|m| missing_item(m))
            && self.ready == self.missing.is_empty()
            && self
                .recommended_maco
                .as_deref()
                .is_none_or(|p| linux_path(p) && compatible(p))
            && self.recommended_maco.is_some() == self.maco_candidates.iter().any(|c| c.compatible)
            && (self.recommended_maco.is_some() || self.missing.iter().any(|m| m == "maco"))
    }
}
fn readiness_invalid() -> SessionError {
    failure("invalid_readiness", "The WSL readiness check returned invalid evidence. Nothing was changed; retry the read-only check.", false)
}
fn decode_readiness(
    bytes: &[u8],
    exit: Option<i32>,
    route: Identity,
) -> Result<WslReadinessResult, SessionError> {
    let wire: ReadinessWire = serde_json::from_slice(bytes).map_err(|_| readiness_invalid())?;
    if wire.version != 1 || wire.ok != wire.result.is_some() || wire.ok != wire.error.is_none() {
        return Err(readiness_invalid());
    }
    if let Some(error) = wire.error {
        if exit != Some(1) {
            return Err(readiness_invalid());
        }
        // Guest text is never rendered; only fixed first-party guidance is.
        let (code, message) = match error.code.as_str() {
            "operator_required" => ("operator_required", "Check readiness as the existing non-root Linux user of the chosen WSL distribution."),
            _ => ("readiness_unavailable", "The read-only readiness check could not inspect this distribution. Nothing was changed; verify /usr/bin/python3 exists and retry."),
        };
        return Err(failure(code, message, false));
    }
    let mut result = wire.result.ok_or_else(readiness_invalid)?;
    if exit != Some(0) || !result.valid() {
        return Err(readiness_invalid());
    }
    result.route = Some(route);
    Ok(result)
}
pub(crate) fn readiness_command(command: &mut Command, distribution: &str) {
    command.args([
        "--distribution",
        distribution,
        "--exec",
        "/usr/bin/python3",
        "-I",
        "-c",
        READINESS_PROBE,
    ]);
}
/// Local WSL only: the same verified system executable and distribution as
/// the resolved route, with the fixed embedded probe and no shell.
pub(crate) fn wsl_readiness_command(execution: &Execution) -> Result<Command, SessionError> {
    match &execution.identity {
        Identity::Wsl { distribution } => {
            let mut command = Command::new(execution.command().get_program());
            readiness_command(&mut command, distribution);
            Ok(command)
        }
        Identity::Ssh => Err(failure(
            "setup_route_required",
            "Choose an installed local WSL distribution to check readiness.",
            false,
        )),
    }
}
fn running_distribution(bytes: &[u8], distribution: &str) -> bool {
    // Listing is Windows-side only and must never cause a guest launch.
    crate::session_routes::parse_distributions(bytes)
        .is_ok_and(|names| names.iter().any(|name| name == distribution))
}
#[cfg(any(windows, test))]
const VHD_PROBE: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($request.source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { exit 1 }
$names = @('Get-WslVhdFileInfo', 'Get-WslVhdFootprint')
foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    if ($names -ccontains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
Get-WslVhdFootprint $request.distribution | ConvertTo-Json -Compress
"#;
#[cfg(windows)]
fn vhd_footprint(distribution: &str) -> VhdFootprint {
    fn inspect(distribution: &str) -> Option<VhdFootprint> {
        let wsl = crate::authority_client::system_wsl_path().ok()?;
        let shell = wsl.parent()?.join("WindowsPowerShell/v1.0/powershell.exe");
        // Load only the two read-only function definitions. The setup script's
        // parameter block and Apply body are never evaluated by this transport.
        let mut command = Command::new(shell);
        command.args(["-NoProfile", "-NonInteractive", "-Command", VHD_PROBE]);
        let input = serde_json::to_vec(&serde_json::json!({
            "distribution": distribution, "source": include_str!("../../../scripts/mars-wsl-setup.ps1")
        })).ok()?;
        let output = capture(command, input, Duration::from_secs(10)).ok()?;
        if output.exit != Some(0) {
            return None;
        }
        decode_vhd(&output.stdout, distribution)
    }
    inspect(distribution).unwrap_or_else(|| VhdFootprint::unknown(distribution))
}
#[cfg(not(windows))]
fn vhd_footprint(distribution: &str) -> VhdFootprint {
    VhdFootprint::unknown(distribution)
}
#[cfg(any(windows, test))]
fn decode_vhd(bytes: &[u8], distribution: &str) -> Option<VhdFootprint> {
    let value: VhdFootprint = serde_json::from_slice(bytes).ok()?;
    if value.distribution != distribution
        || (matches!(value.status, VhdStatus::Complete)
            && (value.file_bytes.is_none()
                || value.allocated_bytes.is_none()
                || value.sparse.is_none()))
    {
        return None;
    }
    Some(value)
}
pub(crate) fn readiness(
    route: RouteHandle,
    state: &SessionState,
    repo: Option<String>,
) -> Result<WslReadinessResult, SessionError> {
    let execution = state.resolve(Some(&route))?;
    let distribution = match &execution.identity {
        Identity::Wsl { distribution } => distribution,
        Identity::Ssh => {
            return Err(failure(
                "setup_route_required",
                "Choose an installed local WSL distribution to check readiness.",
                false,
            ))
        }
    };
    if let Some(raw) = repo.as_deref() {
        crate::wsl_path::parse_declared_repo_input(raw).map_err(|error| {
            if error.code == "unsupported_network_path" {
                error
            } else {
                readiness_invalid()
            }
        })?;
    }
    let mut listing = Command::new(execution.command().get_program());
    listing.args(["--list", "--running", "--quiet"]);
    let running = capture(listing, Vec::new(), Duration::from_secs(5))?;
    if running.exit != Some(0) || !running_distribution(&running.stdout, distribution) {
        return Err(failure("distribution_not_running", "The selected WSL distribution is stopped or its running state is unknown. Nothing was started; start it explicitly before checking guest readiness.", false));
    }
    // This single guard precedes both the optional translator and readiness exec.
    let coord = repo
        .as_deref()
        .map(|raw| crate::wsl_path::resolve_repo_path_in_wsl(&execution, raw))
        .transpose()?;
    let input = serde_json::to_vec(&serde_json::json!({
        "repo": coord.as_ref().map(|coordinate| &coordinate.linux_path)
    }))
    .map_err(|_| readiness_invalid())?;
    let command = wsl_readiness_command(&execution)?;
    // wsl.exe has no kernel attach-only flag. This immediate pre-exec guard
    // holds no attach lock: a concurrent stop can still race the guest launch.
    // Keep the slow, independent registry/disk probe after the guest check.
    let output = capture(command, input, Duration::from_secs(25)).map_err(|error| {
        if error.code == "timeout" {
            failure("readiness_timeout", "The read-only readiness check timed out. Nothing was changed; retry after the distribution has started.", false)
        } else {
            error
        }
    })?;
    let footprint = vhd_footprint(distribution);
    let mut result = decode_readiness(&output.stdout, output.exit, execution.identity)?;
    result.storage_repo_windows = coord.and_then(|coordinate| coordinate.windows_path);
    result.wsl_vhd_footprint = Some(footprint);
    result.running_state_guard = Some("Immediate pre-exec --list --running guard; wsl.exe has no kernel attach-only flag and no attach lock is held; a concurrent stop can still race guest launch.".into());
    Ok(result)
}
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_wsl_readiness(
    route: RouteHandle,
    repo: Option<String>,
    state: tauri::State<'_, SessionState>,
) -> Result<WslReadinessResult, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || readiness(route, &state, repo))
        .await
        .map_err(|_| {
            failure(
                "readiness_transport",
                "The read-only readiness check transport failed. Nothing was changed; retry the check.",
                false,
            )
        })?
}

#[cfg(test)]
mod setup_tests {
    use super::*;
    use serde_json::json;
    fn request() -> SetupRequest {
        SetupRequest {
            repo: "/home/operator/project with spaces".into(),
            github_repo: "Example/Project".into(),
            confirm: None,
            maco: None,
            validation_policy: None,
            apply_branch: None,
            inbox_project_root: None,
        }
    }
    fn result() -> serde_json::Value {
        json!({"version": 1, "ok": true, "result": {
            "preview_id": format!("prepare-{}", "a".repeat(64)),
            "repo": request().repo, "github_repo": request().github_repo,
            "maco": "/usr/local/bin/maco", "user_entry": "/home/operator/.local/share/maco/workbench/entry.pyz",
            "config": "/home/operator/.local/share/maco/workbench/machine-global.json",
            "data": "/home/operator/.local/share/maco/workbench", "runtime": "/home/operator/runtime", "claims": "/home/operator/claims", "writes": false
        }})
    }
    fn route() -> Identity {
        Identity::Wsl {
            distribution: "Chosen Guest".into(),
        }
    }
    #[test]
    fn renderer_cannot_supply_executable_args_sources_or_install_location() {
        let envelope: serde_json::Value =
            serde_json::from_slice(&input(&request()).unwrap()).unwrap();
        assert_eq!(envelope["sources"].as_object().unwrap().len(), 4);
        assert!(envelope["sources"]["workbench-session.py"]
            .as_str()
            .unwrap()
            .contains("def service_identity(self):"));
        for field in ["executable", "args", "sources", "data", "distribution"] {
            let mut value = serde_json::to_value(request()).unwrap();
            value[field] = "arbitrary".into();
            assert!(serde_json::from_value::<SetupRequest>(value).is_err());
        }
        let mut invalid = request();
        invalid.confirm = Some("not a preview".into());
        assert!(!invalid.valid());
        invalid = request();
        invalid.repo = "relative/project".into();
        assert!(!invalid.valid());
    }
    #[test]
    fn windows_repo_is_valid_declared_input_but_never_a_guest_setup_path() {
        for path in [r"I:\projects\project", r"\\?\I:\projects\project"] {
            let mut request = request();
            request.repo = path.into();
            assert!(request.valid());
            assert_eq!(input(&request).unwrap_err().code, "invalid_setup");
        }
        let mut request = request();
        request.repo = r"\\server\share\repo".into();
        assert!(!request.valid());
        assert!(input(&request).is_err());
    }
    #[test]
    fn setup_windows_coordinate_is_native_only_and_serializes_when_present() {
        let mut value = result();
        let mut decoded = decode(
            &serde_json::to_vec(&value).unwrap(),
            Some(0),
            &request(),
            route(),
        )
        .unwrap();
        assert!(decoded.windows_repo.is_none());
        assert!(serde_json::to_value(&decoded)
            .unwrap()
            .get("windows_repo")
            .is_none());
        decoded.windows_repo = Some(r"I:\projects\project".into());
        assert_eq!(
            serde_json::to_value(decoded).unwrap()["windows_repo"],
            r"I:\projects\project"
        );
        // deny_unknown_fields also refuses guest attempts to supply host fields.
        value["result"]["windows_repo"] = json!(r"I:\spoofed");
        assert!(decode(
            &serde_json::to_vec(&value).unwrap(),
            Some(0),
            &request(),
            route()
        )
        .is_err());
    }
    #[test]
    fn preview_and_confirmation_project_only_verified_domain_and_retain_identity_on_repeat() {
        let value = result();
        let preview = decode(
            &serde_json::to_vec(&value).unwrap(),
            Some(0),
            &request(),
            route(),
        )
        .unwrap();
        assert!(preview.binding.is_none());
        assert!(!preview.writes);
        let mut confirmed = value.clone();
        confirmed["result"]["prepared"] = true.into();
        confirmed["result"]["service_id"] = format!("s-{}", "b".repeat(64)).into();
        let mut req = request();
        req.confirm = Some(preview.preview_id);
        for writes in [true, false] {
            confirmed["result"]["writes"] = writes.into();
            let response = decode(
                &serde_json::to_vec(&confirmed).unwrap(),
                Some(0),
                &req,
                route(),
            )
            .unwrap();
            assert_eq!(
                response.binding.unwrap(),
                SessionBinding {
                    route: route(),
                    service_id: format!("s-{}", "b".repeat(64))
                }
            );
        }
        confirmed["result"]["repo"] = "/different/workspace".into();
        assert!(decode(
            &serde_json::to_vec(&confirmed).unwrap(),
            Some(0),
            &req,
            route()
        )
        .is_err());
        assert!(decode(&serde_json::to_vec(&value).unwrap(), Some(0), &req, route()).is_err());
    }
    #[test]
    fn setup_errors_never_render_arbitrary_guest_text() {
        let raw =
            br#"{"version":1,"ok":false,"error":{"code":"already_bound","message":"SECRET"}}"#;
        let error = decode(raw, Some(1), &request(), route()).unwrap_err();
        assert_eq!(error.code, "already_bound");
        assert!(!error.message.contains("SECRET"));
        assert!(!error.ambiguous);
    }
    #[test]
    fn explicit_choices_are_bounded_and_must_match_returned_preview() {
        let mut req = request();
        req.maco = Some("/nix/store/existing/bin/maco".into());
        req.validation_policy = Some("/home/operator/policies/validation.json".into());
        req.apply_branch = Some("workbench/integration".into());
        req.inbox_project_root = Some(r"C:\Projects\Project".into());
        assert!(req.valid());
        let envelope: serde_json::Value = serde_json::from_slice(&input(&req).unwrap()).unwrap();
        assert_eq!(envelope["request"]["maco"], req.maco.as_deref().unwrap());
        let mut value = result();
        value["result"]["maco"] = req.maco.clone().unwrap().into();
        value["result"]["validation_policy"] = req.validation_policy.clone().unwrap().into();
        value["result"]["apply_branch"] = req.apply_branch.clone().unwrap().into();
        value["result"]["inbox_project_root"] = req.inbox_project_root.clone().unwrap().into();
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(decode(&bytes, Some(0), &req, route()).is_ok());
        // An omitted choice can return a previously reviewed binding in preview.
        assert!(decode(&bytes, Some(0), &request(), route()).is_ok());
        for (field, different) in [
            ("maco", "/usr/bin/maco"),
            ("validation_policy", "/home/operator/other.json"),
            ("apply_branch", "workbench/other"),
            ("inbox_project_root", r"D:\Other"),
        ] {
            let mut changed = value.clone();
            changed["result"][field] = different.into();
            assert!(decode(
                &serde_json::to_vec(&changed).unwrap(),
                Some(0),
                &req,
                route()
            )
            .is_err());
        }
        req.maco = Some("relative/maco".into());
        assert!(!req.valid());
        req.maco = None;
        req.apply_branch = Some("main".into());
        assert!(!req.valid());
        req.apply_branch = None;
        for coordinate in [
            r"C:relative",
            r"C:\Projects\..\Other",
            "relative",
            "/mnt/c/Project",
        ] {
            req.inbox_project_root = Some(coordinate.into());
            assert!(!req.valid());
        }
    }
    #[test]
    fn unsupported_and_symlink_installations_give_actionable_selection_errors() {
        for (code, expected, text) in [
            (
                "installed_maco_required",
                "installed_maco_required",
                "/nix/store/",
            ),
            ("symlink_refused", "installed_path_required", "physical"),
            ("native_unsupported", "native_unsupported", "live help"),
        ] {
            let value = json!({"version": 1, "ok": false, "error": {"code": code}});
            let error = decode(
                &serde_json::to_vec(&value).unwrap(),
                Some(1),
                &request(),
                route(),
            )
            .unwrap_err();
            assert_eq!(error.code, expected);
            assert!(error.message.contains(text));
        }
    }
    #[test]
    fn exact_native_dispatch_has_no_shell_or_webview_flags() {
        let mut command = Command::new("/fixture/system/wsl.exe");
        wsl_command(&mut command, "研究 Linux; $literal");
        assert_eq!(command.get_program(), "/fixture/system/wsl.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--distribution",
                "研究 Linux; $literal",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                DISPATCH
            ]
        );
    }

    const STORE: &str = "/nix/store/0m52cdh04q0gaihym0h26bmr6c6b7lqm-maco-0.3.0/bin/maco";
    fn candidate(path: &str, physical: &str, symlink: bool) -> serde_json::Value {
        json!({
            "path": path, "physical_path": physical, "is_symlink": symlink, "trusted": true,
            "version": "maco 0.3.0", "source_revision": "e026d157".to_string() + &"0".repeat(32),
            "has_supervise": true, "has_machine_global": true, "has_steer": true,
            "has_merge_preview": true, "compatible": true
        })
    }
    fn readiness_value() -> serde_json::Value {
        json!({"version": 1, "ok": true, "result": {
            "ready": true, "user": "testuser", "uid": 1000, "wsl_conf_systemd": true,
            "systemd_user_manager": true, "linger": true, "runtime_dir_private": true,
            "tools": {"python3": true, "git": true, "bwrap": true, "systemctl": true,
                      "systemd_run": true, "loginctl": true},
            "recommended_maco": STORE,
            "maco_candidates": [candidate(STORE, STORE, false)],
            "machine_global_tmpfs_warning": false, "workbench_prepared": false, "missing": []
        }})
    }
    fn decode_value(
        value: &serde_json::Value,
        exit: Option<i32>,
    ) -> Result<WslReadinessResult, SessionError> {
        decode_readiness(&serde_json::to_vec(value).unwrap(), exit, route())
    }
    #[test]
    fn readiness_windows_coordinate_is_native_only_and_serializes_when_present() {
        let mut value = readiness_value();
        let mut result = decode_value(&value, Some(0)).unwrap();
        assert!(result.storage_repo_windows.is_none());
        assert!(serde_json::to_value(&result)
            .unwrap()
            .get("storage_repo_windows")
            .is_none());
        result.storage_repo_windows = Some(r"I:\projects\project".into());
        assert_eq!(
            serde_json::to_value(result).unwrap()["storage_repo_windows"],
            r"I:\projects\project"
        );
        value["result"]["storage_repo_windows"] = json!(r"I:\spoofed");
        assert!(decode_value(&value, Some(0)).is_err());
    }
    #[test]
    fn readiness_decodes_valid_payload_and_projects_only_native_route() {
        let result = decode_value(&readiness_value(), Some(0)).unwrap();
        assert!(result.ready && result.tools.bwrap && result.missing.is_empty());
        assert_eq!((result.user.as_str(), result.uid), ("testuser", 1000));
        assert_eq!(result.recommended_maco.as_deref(), Some(STORE));
        assert_eq!(result.route, Some(route()));
        let projected = serde_json::to_value(&result).unwrap();
        assert_eq!(
            projected["route"],
            json!({"kind": "wsl", "distribution": "Chosen Guest"})
        );
        assert_eq!(projected["maco_candidates"][0]["physical_path"], STORE);
        // Not ready is still valid evidence when every gap is named.
        let mut value = readiness_value();
        value["result"]["ready"] = false.into();
        value["result"]["tools"]["bwrap"] = false.into();
        value["result"]["machine_global_tmpfs_warning"] = true.into();
        value["result"]["missing"] = json!(["bwrap"]);
        let result = decode_value(&value, Some(0)).unwrap();
        assert!(!result.ready && result.machine_global_tmpfs_warning);
        assert_eq!(result.missing, ["bwrap"]);
    }
    #[test]
    fn readiness_symlink_candidates_and_recommendation_must_agree() {
        let link = "/home/testuser/.local/bin/maco";
        let mut value = readiness_value();
        let mut incompatible = candidate(
            "/usr/local/bin/maco",
            "/nix/store/old-maco-0.2.0/bin/maco",
            true,
        );
        incompatible["has_steer"] = false.into();
        incompatible["compatible"] = false.into();
        incompatible["source_revision"] = serde_json::Value::Null;
        let mut dangling = candidate("/usr/bin/maco", STORE, true);
        for field in ["physical_path", "version", "source_revision"] {
            dangling[field] = serde_json::Value::Null;
        }
        for field in [
            "trusted",
            "has_supervise",
            "has_machine_global",
            "has_steer",
            "has_merge_preview",
            "compatible",
        ] {
            dangling[field] = false.into();
        }
        value["result"]["maco_candidates"] =
            json!([candidate(link, STORE, true), incompatible, dangling]);
        let result = decode_value(&value, Some(0)).unwrap();
        let first = &result.maco_candidates[0];
        assert!(first.is_symlink && first.compatible);
        assert_eq!(
            (first.path.as_str(), first.physical_path.as_deref()),
            (link, Some(STORE))
        );
        assert!(result.maco_candidates[2].physical_path.is_none());
        // The recommendation must be the physical path of a compatible candidate.
        for recommended in [
            json!(link),
            json!("/nix/store/old-maco-0.2.0/bin/maco"),
            json!("/elsewhere/maco"),
            json!(null),
        ] {
            let mut changed = value.clone();
            changed["result"]["recommended_maco"] = recommended;
            assert!(decode_value(&changed, Some(0)).is_err());
        }
        // No compatible candidate: no recommendation and an explicit maco gap.
        let mut none = value.clone();
        none["result"]["maco_candidates"] = json!([value["result"]["maco_candidates"][1].clone()]);
        none["result"]["recommended_maco"] = serde_json::Value::Null;
        none["result"]["ready"] = false.into();
        assert!(decode_value(&none, Some(0)).is_err());
        none["result"]["missing"] = json!(["maco"]);
        assert!(decode_value(&none, Some(0))
            .unwrap()
            .recommended_maco
            .is_none());
        // A trusted entry needs a physical path; claimed compatibility must match facts.
        let mut inconsistent = value.clone();
        inconsistent["result"]["maco_candidates"][1]["compatible"] = true.into();
        assert!(decode_value(&inconsistent, Some(0)).is_err());
        let mut unresolved = value.clone();
        unresolved["result"]["maco_candidates"][2]["trusted"] = true.into();
        assert!(decode_value(&unresolved, Some(0)).is_err());
    }
    #[test]
    fn readiness_rejects_malformed_unknown_or_inconsistent_evidence() {
        assert!(decode_readiness(b"not json", Some(0), route()).is_err());
        assert!(decode_readiness(b"", Some(0), route()).is_err());
        type Change = Box<dyn Fn(&mut serde_json::Value)>;
        let changes: Vec<(&str, Change)> = vec![
            ("top-level field", Box::new(|v| v["extra"] = true.into())),
            (
                "result field",
                Box::new(|v| v["result"]["extra"] = true.into()),
            ),
            (
                "injected route",
                Box::new(|v| v["result"]["route"] = json!({"kind": "ssh"})),
            ),
            (
                "tools field",
                Box::new(|v| v["result"]["tools"]["curl"] = true.into()),
            ),
            (
                "candidate field",
                Box::new(|v| v["result"]["maco_candidates"][0]["args"] = json!(["--x"])),
            ),
            (
                "missing tool",
                Box::new(|v| {
                    v["result"]["tools"]
                        .as_object_mut()
                        .unwrap()
                        .remove("bwrap");
                }),
            ),
            ("version", Box::new(|v| v["version"] = 2.into())),
            (
                "ok with error",
                Box::new(|v| v["error"] = json!({"code": "x"})),
            ),
            (
                "ready with gaps",
                Box::new(|v| v["result"]["missing"] = json!(["linger"])),
            ),
            (
                "not ready without gaps",
                Box::new(|v| v["result"]["ready"] = false.into()),
            ),
            ("root", Box::new(|v| v["result"]["uid"] = 0.into())),
            (
                "negative uid",
                Box::new(|v| v["result"]["uid"] = (-1).into()),
            ),
            (
                "control user",
                Box::new(|v| v["result"]["user"] = "a\nb".into()),
            ),
            ("empty user", Box::new(|v| v["result"]["user"] = "".into())),
            (
                "bad missing",
                Box::new(|v| {
                    v["result"]["ready"] = false.into();
                    v["result"]["missing"] = json!(["Bwrap!"]);
                }),
            ),
            (
                "relative path",
                Box::new(|v| v["result"]["maco_candidates"][0]["path"] = "maco".into()),
            ),
            (
                "control path",
                Box::new(|v| {
                    v["result"]["maco_candidates"][0]["path"] = "/usr/bin/\u{7}maco".into()
                }),
            ),
            (
                "revision",
                Box::new(|v| {
                    v["result"]["maco_candidates"][0]["source_revision"] = "E026D157".into()
                }),
            ),
            (
                "version text",
                Box::new(|v| v["result"]["maco_candidates"][0]["version"] = "x".repeat(129).into()),
            ),
            (
                "bool type",
                Box::new(|v| v["result"]["linger"] = "yes".into()),
            ),
        ];
        for (name, change) in changes {
            let mut value = readiness_value();
            change(&mut value);
            assert!(decode_value(&value, Some(0)).is_err(), "{name}");
        }
        for exit in [None, Some(1), Some(2)] {
            assert!(decode_value(&readiness_value(), exit).is_err());
        }
    }
    #[test]
    fn readiness_rejects_oversized_candidate_or_missing_lists() {
        let mut value = readiness_value();
        let many: Vec<_> = (0..MAX_CANDIDATES)
            .map(|i| candidate(&format!("/nix/store/{i}-maco-0.3.0/bin/maco"), STORE, false))
            .collect();
        value["result"]["maco_candidates"] = many.clone().into();
        assert_eq!(
            decode_value(&value, Some(0)).unwrap().maco_candidates.len(),
            MAX_CANDIDATES
        );
        let mut oversized = many;
        oversized.push(candidate(STORE, STORE, false));
        value["result"]["maco_candidates"] = oversized.into();
        assert!(decode_value(&value, Some(0)).is_err());
        let mut value = readiness_value();
        value["result"]["ready"] = false.into();
        value["result"]["missing"] = vec!["bwrap"; MAX_MISSING].into();
        assert!(decode_value(&value, Some(0)).is_ok());
        value["result"]["missing"] = vec!["bwrap"; MAX_MISSING + 1].into();
        assert!(decode_value(&value, Some(0)).is_err());
    }
    #[test]
    fn readiness_errors_render_only_fixed_guidance() {
        let raw = br#"{"version":1,"ok":false,"error":{"code":"operator_required"}}"#;
        let error = decode_readiness(raw, Some(1), route()).unwrap_err();
        assert_eq!(error.code, "operator_required");
        assert!(!error.ambiguous);
        let raw = br#"{"version":1,"ok":false,"error":{"code":"SECRET guest text"}}"#;
        let error = decode_readiness(raw, Some(1), route()).unwrap_err();
        assert_eq!(error.code, "readiness_unavailable");
        assert!(!error.message.contains("SECRET"));
        assert!(decode_readiness(raw, Some(0), route()).is_err());
        let raw = br#"{"version":1,"ok":false,"error":{"code":"x","message":"SECRET"}}"#;
        assert_eq!(
            decode_readiness(raw, Some(1), route()).unwrap_err().code,
            "invalid_readiness"
        );
    }
    #[test]
    fn readiness_dispatch_is_exact_fixed_probe_without_shell_or_renderer_input() {
        let mut command = Command::new("/fixture/system/wsl.exe");
        readiness_command(&mut command, "研究 Linux; $literal");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--distribution",
                "研究 Linux; $literal",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                READINESS_PROBE
            ]
        );
        assert!(READINESS_PROBE.contains("def probe(host, repo=None):"));
        assert_ne!(READINESS_PROBE, DISPATCH);
        // One CreateProcess argument must fit with quoting headroom.
        assert!(READINESS_PROBE.len() < 24_000);
    }

    #[test]
    fn readiness_v1_storage_is_unknown_and_live_execution_is_not_inferred() {
        let result = decode_value(&readiness_value(), Some(0)).unwrap();
        assert!(result.ready && result.systemd_user_manager);
        assert!(result.storage.is_none() && result.doctor_checks.is_none());
        assert!(matches!(
            result.live_execution.status,
            UnknownStatus::Unknown
        ));
        assert!(result.wsl_vhd_footprint.is_none());
    }

    #[test]
    fn readiness_v2_storage_is_typed_and_separate_from_host_prerequisites() {
        let mut value = readiness_value();
        let mount = json!({"mount_id": 1, "parent_id": 0, "device": "0:1", "root": "/",
            "mount_point": "/mnt/project", "filesystem": "9p", "mount_options": ["rw"],
            "superblock_options": ["aname=drvfs"]});
        let location =
            json!({"path": "/mnt/project", "exists": true, "mount": mount, "error": null});
        value["result"]["storage"] = json!({"has_failures": true,
        "checks": [{"id": "drvfs_permissions", "status": "FAIL", "reason": "metadata missing", "remedy": "verify separately"}],
        "observations": {
            "wsl_detected": true,
            "repository_mount": {"repository": location, "common_dir": location},
            "worktree_mount": {"location": location, "same_mount": true, "same_device": true},
            "drvfs_permissions": {"mounts": [{"mount_id": 1, "metadata": false, "uid": null,
                "gid": null, "umask": null, "fmask": null, "dmask": null}],
                "modes": [{"path": "/mnt/project", "mode": 511, "error": null}]},
            "repo_state_location": {"path": "/mnt/project/.git/maco", "exists": true,
                "mount": mount, "error": null, "selection": "repository_local",
                "external_state_path": null, "authoritative_on_drvfs": true},
            "root_budget": {"budget_bytes": 5368709120u64, "used_bytes": 6000000000u64,
                "total_bytes": null, "available_bytes": null, "exceeds_budget": true, "error": null},
            "lingering_footprints": {"entries": [{"location": location, "count": 1,
                "total_bytes": null, "observed_bytes_lower_bound": 10, "completeness": "permission_denied"}],
                "count": 1, "total_bytes": null, "observed_bytes_lower_bound": 10,
                "completeness": "permission_denied", "max_depth": 6, "max_entries": 4096},
            "worktree_interop": {"linked": true, "links": [{"file": "/mnt/project/.git",
                "target": "../main/.git/worktrees/project", "kind": "relative", "resolved": null,
                "exists": false}], "errors": ["link unavailable"]},
            "build_output_location": {"location": location, "source": "default", "consumes_root_budget": false}
        }});
        value["result"]["doctor_checks"] = json!([{"id": "delegated_cgroup", "status": "FAIL",
            "reason": "not delegated", "remedy": "verify separately"}]);
        value["result"]["storage_repo"] = "/mnt/project".into();
        let result = decode_value(&value, Some(0)).unwrap();
        assert!(result.ready);
        assert!(matches!(
            result.live_execution.status,
            UnknownStatus::Unknown
        ));
        let storage = result.storage.unwrap();
        assert!(storage.has_failures);
        assert_eq!(
            storage.observations.root_budget.unwrap().used_bytes,
            Some(6000000000)
        );
        assert!(matches!(storage.checks[0].status, DoctorStatus::Fail));
        assert!(matches!(
            result.doctor_checks.unwrap()[0].status,
            DoctorStatus::Fail
        ));
        value["result"]["storage"]["observations"]["root_budget"]["used_bytes"] = "invalid".into();
        assert!(decode_value(&value, Some(0)).is_err());
    }

    #[test]
    fn vhd_evidence_is_selected_distribution_only_and_partial_is_unknown() {
        let value = json!({"distribution": "Chosen Guest", "status": "complete", "file_bytes": 100,
            "allocated_bytes": 64, "sparse": true, "reason": "host file query"});
        assert!(decode_vhd(&serde_json::to_vec(&value).unwrap(), "Other Guest").is_none());
        assert!(decode_vhd(&serde_json::to_vec(&value).unwrap(), "Chosen Guest").is_some());
        let mut partial = value;
        partial["allocated_bytes"] = serde_json::Value::Null;
        assert!(decode_vhd(&serde_json::to_vec(&partial).unwrap(), "Chosen Guest").is_none());
        partial["status"] = "unknown".into();
        let result = decode_vhd(&serde_json::to_vec(&partial).unwrap(), "Chosen Guest").unwrap();
        assert_eq!(result.file_bytes, Some(100));
        assert!(result.allocated_bytes.is_none());
        let absent = VhdFootprint::unknown("Chosen Guest");
        assert!(absent.file_bytes.is_none() && absent.allocated_bytes.is_none());
        assert!(decode_vhd(b"denied", "Chosen Guest").is_none());
    }

    #[test]
    fn running_guard_never_matches_another_or_stopped_distribution() {
        assert!(running_distribution(b"Chosen Guest\r\n", "Chosen Guest"));
        assert!(!running_distribution(b"Other Guest\r\n", "Chosen Guest"));
        assert!(!running_distribution(b"", "Chosen Guest"));
        let bytes: Vec<_> = "Chosen Guest\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(running_distribution(&bytes, "Chosen Guest"));
        assert!(!running_distribution(&[255, 254, 1], "Chosen Guest"));
        // The probe has no preparation input or mutation dispatch surface.
        assert!(!READINESS_PROBE.contains("--apply-root"));
        assert!(!READINESS_PROBE.contains("os.chmod("));
        assert!(!READINESS_PROBE.contains("os.mkdir("));
    }

    #[test]
    fn running_guard_uses_strict_shared_parser_for_the_entire_list() {
        let distribution = "Distro-日本";
        let text = format!("{distribution}\r\nOther\r\n");
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let big_endian: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for bytes in [
            text.as_bytes().to_vec(),
            utf16.clone(),
            [vec![255, 254], utf16].concat(),
            [vec![254, 255], big_endian].concat(),
        ] {
            assert!(running_distribution(&bytes, distribution));
        }
        for bytes in [
            format!("{distribution}\n{distribution}\n").into_bytes(),
            format!("{distribution}\n-invalid\n").into_bytes(),
            [text.as_bytes(), &[255]].concat(),
            [text.as_bytes(), &[0]].concat(),
            vec![255, 254, 0, 216],
            vec![b'x'; 64 * 1024 + 1],
        ] {
            assert!(!running_distribution(&bytes, distribution));
        }
    }

    #[test]
    fn vhd_probe_sets_strict_utf8_before_reading_unicode_request() {
        let input_encoding = VHD_PROBE.find("[Console]::InputEncoding").unwrap();
        let read = VHD_PROBE.find("[Console]::In.ReadToEnd()").unwrap();
        assert!(input_encoding < read);
        assert!(VHD_PROBE.contains("[Text.UTF8Encoding]::new($false, $true)"));
        let value = json!({"distribution": "Distro-日本", "status": "complete",
            "file_bytes": 100, "allocated_bytes": 64, "sparse": true, "reason": "証拠"});
        let result = decode_vhd(&serde_json::to_vec(&value).unwrap(), "Distro-日本").unwrap();
        assert_eq!(result.distribution, "Distro-日本");
        assert_eq!(result.reason, "証拠");
    }

    #[cfg(windows)]
    #[test]
    fn vhd_powershell_transport_round_trips_unicode_under_legacy_input_encoding() {
        let wsl = crate::authority_client::system_wsl_path().unwrap();
        let shell = wsl
            .parent()
            .unwrap()
            .join("WindowsPowerShell/v1.0/powershell.exe");
        let mut command = Command::new(shell);
        let probe =
            format!("[Console]::InputEncoding = [Text.Encoding]::GetEncoding(932)\n{VHD_PROBE}");
        command.args(["-NoProfile", "-NonInteractive", "-Command", &probe]);
        let input = serde_json::to_vec(&json!({
            "distribution": "Distro-日本",
            "source": "function Get-WslVhdFootprint($Distribution) { @{ distribution = $Distribution; status = 'complete'; file_bytes = 100; allocated_bytes = 64; sparse = $true; reason = '証拠' } }"
        })).unwrap();
        let output = capture(command, input, Duration::from_secs(60)).unwrap();
        assert_eq!(output.exit, Some(0));
        let result = decode_vhd(&output.stdout, "Distro-日本").unwrap();
        assert_eq!(result.distribution, "Distro-日本");
        assert_eq!(result.reason, "証拠");
    }
}
