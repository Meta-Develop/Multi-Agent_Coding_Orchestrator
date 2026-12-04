//! Bounded Orca 1.4.282 adapter. No account authority or generic execution API.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[path = "workbench_inbox.rs"]
mod inbox;
pub use inbox::ProjectInbox;

#[path = "workbench_daily.rs"]
mod daily;
#[path = "workbench_process.rs"]
mod process;
pub use daily::{DailyAction, DailyResult, DailySnapshot};

const VERSION: &str = "1.4.282";
const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;
const ROW_LIMIT: usize = 2000;
type Result<T> = std::result::Result<T, WorkbenchError>;

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkbenchError {
    code: &'static str,
    message: &'static str,
}

pub(super) fn error(code: &'static str, message: &'static str) -> WorkbenchError {
    WorkbenchError { code, message }
}
fn invalid() -> WorkbenchError {
    error(
        "invalidResponse",
        "Orca returned unsupported metadata. Refresh or reconnect.",
    )
}
fn stale() -> WorkbenchError {
    error(
        "staleSelection",
        "This selection is no longer current. Refresh and select it again.",
    )
}
fn desktop_blocked() -> WorkbenchError {
    error(
        "desktopBlocked",
        "Orca desktop activation is blocked. Manage the running server in Orca; Workbench will not stop or replace it.",
    )
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeChoice {
    pub id: String,
    pub label: String,
}

#[derive(Clone)]
pub(crate) struct Runtime {
    pub(crate) choice: RuntimeChoice,
    pub(crate) executable: PathBuf,
}

// The webview selects an opaque installation ID, never an executable, remote
// environment, user-data profile, argument vector, URL, or command string.
pub(crate) fn installed_runtimes() -> Vec<Runtime> {
    #[cfg(windows)]
    {
        let Some(base) = std::env::var_os("LOCALAPPDATA") else {
            return vec![];
        };
        let executable = PathBuf::from(base).join("Programs/orca/resources/bin/orca.exe");
        if let Some(executable) = executable.canonicalize().ok().filter(|path| path.is_file()) {
            return vec![Runtime {
                choice: RuntimeChoice {
                    id: "windows-user-install".into(),
                    label: "Installed Orca · this Windows user".into(),
                },
                executable,
            }];
        }
    }
    vec![]
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub handle: String,
    pub name: String,
    pub path: String,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Worktree {
    pub handle: String,
    pub name: String,
    pub path: String,
    pub branch: Option<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub version: &'static str,
    pub projects: Vec<Project>,
    pub desktop: DesktopStatus,
}

#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DesktopWindow {
    Available,
    Openable,
    Blocked,
    Initializing,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DesktopStatus {
    pub running: bool,
    pub reachable: bool,
    pub window: DesktopWindow,
}

#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum EnterAction {
    #[default]
    Activate,
    OpenOrca,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Handoff {
    pub activated: bool,
    pub desktop: DesktopStatus,
}

/// These destinations are manual first-party panels in 1.4.282. Opening the
/// verified workspace is the entire native action; no bot/automation RPC runs.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ManagementDestination {
    Bots,
    Automations,
    Notifications,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagementHandoff {
    destination: ManagementDestination,
    #[serde(flatten)]
    handoff: Handoff,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppStatus {
    running: bool,
    #[serde(default)]
    desktop_window_status: Option<String>,
}
#[derive(Deserialize)]
struct RuntimeStatus {
    reachable: bool,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct NativeStatus {
    app: AppStatus,
    runtime: RuntimeStatus,
}
impl From<NativeStatus> for DesktopStatus {
    fn from(status: NativeStatus) -> Self {
        Self {
            running: status.app.running,
            reachable: status.runtime.reachable,
            window: match status.app.desktop_window_status.as_deref() {
                Some("available") if status.app.running && status.runtime.reachable => {
                    DesktopWindow::Available
                }
                Some("openable") => DesktopWindow::Openable,
                Some("blocked") => DesktopWindow::Blocked,
                Some("initializing") => DesktopWindow::Initializing,
                _ => DesktopWindow::Unknown,
            },
        }
    }
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: T,
    #[serde(default)]
    ok: Option<bool>,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct RepoRow {
    id: String,
    display_name: String,
    path: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    execution_host_id: Option<String>,
    #[serde(default)]
    connection_id: Option<String>,
}
impl RepoRow {
    fn is_catalog_local(&self) -> bool {
        // Orca shared/execution-host/execution-host.js:isRepoOnCatalogHost.
        // Blank stored host parts are absent. Unknown and contradictory owner
        // stamps cannot prove locality, even for a Windows drive path.
        let host = normalize_host_part(self.execution_host_id.as_deref());
        (host.is_empty() || host == "local")
            && normalize_host_part(self.connection_id.as_deref()).is_empty()
            && self
                .host_id
                .as_deref()
                .is_none_or(|host| normalize_host_part(Some(host)) == "local")
    }
}
fn normalize_host_part(value: Option<&str>) -> &str {
    // Match JavaScript String.trim(): BOM is whitespace, U+0085 is not.
    value
        .unwrap_or("")
        .trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}
#[derive(Deserialize)]
struct Repos {
    repos: Vec<RepoRow>,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct TreeIdentity {
    key: String,
    execution_host_id: String,
    instance_id: String,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct TreeRow {
    id: String,
    #[serde(default)]
    identity: Option<TreeIdentity>,
    repo_id: String,
    path: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    host_id: Option<String>,
}
#[derive(Deserialize)]
struct Trees {
    worktrees: Vec<TreeRow>,
    #[serde(default)]
    truncated: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Activated {
    worktree_id: String,
    activated: bool,
}

fn text_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
}
fn local_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    text_ok(value)
        && bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}
// Canonical stored drive-path comparison, independent of the adapter host.
// No filesystem access to user repositories is needed to validate the catalog.
fn canonical_repo_path(value: &str) -> String {
    let value = value.replace('\\', "/").to_lowercase();
    let mut parts = Vec::new();
    for part in value.split('/') {
        if !part.is_empty() {
            parts.push(part);
        }
    }
    parts.join("/")
}
fn local_identity_ok(identity: &TreeIdentity) -> bool {
    if identity.execution_host_id != "local" || !text_ok(&identity.instance_id) {
        return false;
    }
    // Match Orca's encodeURIComponent-based canonicalWorktreeIdentity exactly.
    let mut key = String::from("wt2:local:");
    for byte in identity.instance_id.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            key.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(key, "%{byte:02X}");
        }
    }
    identity.key == key
}
fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > OUTPUT_LIMIT {
        return Err(invalid());
    }
    let response: Envelope<T> = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if response.ok == Some(false) {
        return Err(invalid());
    }
    Ok(response.result)
}

// Private, typed operations are the entire execution vocabulary.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Version,
    Status,
    OpenOrca,
    Projects,
    Worktrees(String),
    Enter(String),
    Accounts(crate::orca_accounts::Operation),
    DailyList(daily::Kind, String),
    DailyCreate(DailyAction, String),
    TerminalSwitch(String),
    TabSwitch(String, String),
}
impl Operation {
    fn args(&self) -> Vec<String> {
        let mut args: Vec<String> = match self {
            Self::DailyList(kind, identity) => {
                let mut args = kind.list_args();
                args.extend(["--worktree".into(), format!("identity:{identity}")]);
                args
            }
            Self::DailyCreate(action, identity) => {
                let mut args = action.create_args();
                args.extend(["--worktree".into(), format!("identity:{identity}")]);
                args
            }
            Self::TerminalSwitch(handle) => vec![
                "terminal".into(),
                "switch".into(),
                "--terminal".into(),
                handle.clone(),
            ],
            Self::TabSwitch(identity, page) => vec![
                "tab".into(),
                "switch".into(),
                "--worktree".into(),
                format!("identity:{identity}"),
                "--page".into(),
                page.clone(),
                "--focus".into(),
            ],
            Self::Version => return vec!["--version".into()],
            Self::Accounts(operation) => return operation.args(),
            Self::Status => vec!["status".into()],
            Self::OpenOrca => unreachable!("operator desktop handoff has no CLI argv"),
            Self::Projects => vec!["repo".into(), "list".into()],
            Self::Worktrees(id) => vec![
                "worktree".into(),
                "list".into(),
                "--repo".into(),
                format!("id:{id}"),
            ],
            Self::Enter(identity) => vec![
                "worktree".into(),
                "activate".into(),
                "--worktree".into(),
                format!("identity:{identity}"),
            ],
        };
        args.extend(["--environment".into(), "local".into(), "--json".into()]);
        args
    }
}
pub(crate) trait Cli: Send {
    fn run(&mut self, executable: &Path, operation: Operation) -> Result<Vec<u8>>;
}
pub(crate) struct NativeCli;
impl Cli for NativeCli {
    fn run(&mut self, executable: &Path, operation: Operation) -> Result<Vec<u8>> {
        process::run(executable, &operation)
    }
}

pub struct Service {
    cli: Box<dyn Cli>,
    runtimes: Vec<Runtime>,
    connected: Option<PathBuf>,
    projects: Vec<(Project, RepoRow)>,
    trees: Vec<(Worktree, TreeRow)>,
    sequence: u64,
    surfaces: Vec<daily::RetainedSurface>,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            cli: Box::new(NativeCli),
            runtimes: installed_runtimes(),
            connected: None,
            projects: vec![],
            trees: vec![],
            sequence: 0,
            surfaces: vec![],
        }
    }
}
impl Service {
    pub fn management(
        &mut self,
        worktree_handle: &str,
        destination: ManagementDestination,
    ) -> Result<ManagementHandoff> {
        // Reuse exact instance validation and the explicit desktop gate. The
        // pinned CLI has no scoped bot list or external settings-panel opener.
        let handoff = self.enter_action(worktree_handle, EnterAction::OpenOrca)?;
        Ok(ManagementHandoff {
            destination,
            handoff,
        })
    }

    pub fn runtimes(&mut self) -> Vec<RuntimeChoice> {
        self.runtimes = installed_runtimes();
        self.runtimes.iter().map(|r| r.choice.clone()).collect()
    }
    fn handle(&mut self) -> String {
        self.sequence += 1;
        format!("orca-{}", self.sequence)
    }
    fn call(&mut self, operation: Operation) -> Result<Vec<u8>> {
        let executable = self
            .connected
            .as_ref()
            .ok_or_else(|| error("disconnected", "Connect an installed Orca runtime first."))?;
        self.cli.run(executable, operation)
    }
    pub fn connect(&mut self, runtime_id: &str) -> Result<Connection> {
        self.connect_action(runtime_id, EnterAction::Activate)
    }
    pub fn connect_action(&mut self, runtime_id: &str, action: EnterAction) -> Result<Connection> {
        self.connected = None;
        self.projects.clear();
        self.trees.clear();
        self.surfaces.clear();
        let executable = self
            .runtimes
            .iter()
            .find(|r| r.choice.id == runtime_id)
            .map(|r| r.executable.clone())
            .ok_or_else(|| error("invalidRuntime", "Select an installed local Orca runtime."))?;
        let version = self.cli.run(&executable, Operation::Version)?;
        if version != format!("{VERSION}\n").as_bytes()
            && version != format!("{VERSION}\r\n").as_bytes()
        {
            return Err(error(
                "unsupportedVersion",
                "This Workbench requires Orca 1.4.282.",
            ));
        }
        self.connected = Some(executable);
        let result = (|| {
            if action == EnterAction::OpenOrca {
                self.open_desktop(true)?;
            }
            let projects = self.projects()?;
            let desktop = self.desktop_status()?;
            Ok(Connection {
                version: VERSION,
                projects,
                desktop,
            })
        })();
        if result.is_err() {
            self.connected = None;
            self.projects.clear();
        }
        result
    }
    fn open_desktop(&mut self, allow_cold_start: bool) -> Result<bool> {
        let status = self.desktop_status()?;
        match status.window {
            DesktopWindow::Available => return Ok(false),
            DesktopWindow::Blocked => return Err(desktop_blocked()),
            DesktopWindow::Openable if status.running && status.reachable => {},
            _ if allow_cold_start && !status.running => {},
            _ => return Err(error("desktopUnavailable", "This runtime cannot verify a desktop opening action. Open Orca manually and reconnect.")),
        }
        // Explicit operator action: launch the fixed installed GUI normally.
        // It owns its lifecycle. No CLI Open, forced profile or server stop.
        let opened: NativeStatus = match self.call(Operation::OpenOrca) {
            Ok(bytes) => decode(&bytes)?,
            Err(failure) => {
                // In particular, never replace an unverified-cleanup timeout
                // with a blocked-window classification from a later probe.
                if failure.code != "timeout" {
                    match self.desktop_status() {
                        Ok(status) if status.window == DesktopWindow::Blocked => {
                            return Err(desktop_blocked())
                        }
                        Err(probe_failure) if probe_failure.code == "timeout" => {
                            return Err(probe_failure)
                        }
                        _ => {}
                    }
                }
                return Err(failure);
            }
        };
        let verified = self.desktop_status()?;
        if verified.window == DesktopWindow::Blocked {
            return Err(desktop_blocked());
        }
        if DesktopStatus::from(opened).window != DesktopWindow::Available
            || verified.window != DesktopWindow::Available
        {
            return Err(error(
                "desktopUnavailable",
                "No Orca desktop window was verified. Check Orca before retrying.",
            ));
        }
        Ok(true)
    }
    fn desktop_status(&mut self) -> Result<DesktopStatus> {
        let status: NativeStatus = decode(&self.call(Operation::Status)?)?;
        Ok(status.into())
    }
    fn desktop_status_after_action(&mut self) -> Result<DesktopStatus> {
        match self.desktop_status() {
            Ok(status) => Ok(status),
            Err(failure) if failure.code == "timeout" => Err(failure),
            Err(_) => Ok(DesktopStatus::default()),
        }
    }
    fn read_repos(&mut self) -> Result<Vec<RepoRow>> {
        let rows: Repos = decode(&self.call(Operation::Projects)?)?;
        if rows.repos.len() > ROW_LIMIT {
            return Err(invalid());
        }
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        let mut local = Vec::new();
        for row in rows.repos {
            if row.kind.as_deref().is_some_and(|kind| kind != "git")
                || !row.is_catalog_local()
                || !local_path(&row.path)
            {
                continue;
            }
            if !text_ok(&row.id) || !text_ok(&row.display_name) {
                return Err(invalid());
            }
            // Refuse contradictory local registrations even with ID selectors.
            if !ids.insert(row.id.clone()) || !paths.insert(canonical_repo_path(&row.path)) {
                return Err(invalid());
            }
            local.push(row);
        }
        Ok(local)
    }
    pub fn projects(&mut self) -> Result<Vec<Project>> {
        self.projects.clear();
        self.trees.clear();
        self.surfaces.clear();
        for row in self.read_repos()? {
            let dto = Project {
                handle: self.handle(),
                name: row.display_name.clone(),
                path: row.path.clone(),
            };
            self.projects.push((dto, row));
        }
        Ok(self.projects.iter().map(|(dto, _)| dto.clone()).collect())
    }
    fn read_trees(&mut self, repo: &RepoRow) -> Result<Vec<TreeRow>> {
        // Registration IDs are opaque and native-held. Re-read the catalog so
        // an ID moved to another owner/path cannot reuse an old UI selection.
        let rows: Repos = decode(&self.call(Operation::Projects)?)?;
        if rows.repos.len() > ROW_LIMIT {
            return Err(invalid());
        }
        let matches: Vec<_> = rows.repos.iter().filter(|row| row.id == repo.id).collect();
        if matches.len() != 1
            || !matches[0].is_catalog_local()
            || matches[0].kind.as_deref().is_some_and(|kind| kind != "git")
            || !local_path(&matches[0].path)
            || canonical_repo_path(&matches[0].path) != canonical_repo_path(&repo.path)
        {
            self.trees.clear();
            self.surfaces.clear();
            return Err(stale());
        }
        let rows: Trees = decode(&self.call(Operation::Worktrees(repo.id.clone()))?)?;
        if rows.truncated || rows.worktrees.len() > ROW_LIMIT {
            return Err(invalid());
        }
        let mut identities = HashSet::new();
        let mut local = Vec::new();
        for mut row in rows.worktrees {
            // Local routing can still list SSH worktrees. Never activate them.
            if row.host_id.as_deref() != Some("local") {
                continue;
            }
            // Orca's Git porcelain parser leaves branch empty for detached HEAD.
            // Normalize before validation for both listing and revalidation.
            if row.branch.as_deref() == Some("") {
                row.branch = None;
            }
            let identity = row.identity.as_ref().ok_or_else(invalid)?;
            if row.repo_id != repo.id
                || !text_ok(&row.id)
                || !local_identity_ok(identity)
                || !local_path(&row.path)
                || !identities.insert(identity.key.clone())
                || row.display_name.as_deref().is_some_and(|s| !text_ok(s))
                || row.branch.as_deref().is_some_and(|s| !text_ok(s))
            {
                return Err(invalid());
            }
            local.push(row);
        }
        Ok(local)
    }
    pub fn worktrees(&mut self, project_handle: &str) -> Result<Vec<Worktree>> {
        self.trees.clear();
        self.surfaces.clear();
        let repo = self
            .projects
            .iter()
            .find(|(dto, _)| dto.handle == project_handle)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        for row in self.read_trees(&repo)? {
            let dto = Worktree {
                handle: self.handle(),
                name: row.display_name.clone().unwrap_or_else(|| row.path.clone()),
                path: row.path.clone(),
                branch: row.branch.clone(),
            };
            self.trees.push((dto, row));
        }
        Ok(self.trees.iter().map(|(dto, _)| dto.clone()).collect())
    }
    pub fn enter(&mut self, worktree_handle: &str) -> Result<Handoff> {
        self.enter_action(worktree_handle, EnterAction::Activate)
    }
    pub fn enter_action(&mut self, worktree_handle: &str, action: EnterAction) -> Result<Handoff> {
        let tree = self
            .trees
            .iter()
            .find(|(dto, _)| dto.handle == worktree_handle)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        let repo = self
            .projects
            .iter()
            .find(|(_, row)| row.id == tree.repo_id)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        // Validate the retained instance again; do not retarget a deleted or
        // recreated worktree, or trust a selector supplied by the webview.
        if !self
            .read_trees(&repo)?
            .iter()
            .any(|row| row.id == tree.id && row.identity == tree.identity && row.path == tree.path)
        {
            self.trees.clear();
            self.surfaces.clear();
            return Err(stale());
        }
        if action == EnterAction::OpenOrca && self.open_desktop(false)? {
            // Launching may move graph ownership. Revalidate before activation.
            if !self.read_trees(&repo)?.iter().any(|row| {
                row.id == tree.id && row.identity == tree.identity && row.path == tree.path
            }) {
                self.trees.clear();
                self.surfaces.clear();
                return Err(stale());
            }
        }
        let identity = tree.identity.ok_or_else(invalid)?;
        let activated: Activated = decode(&self.call(Operation::Enter(identity.key))?)?;
        if !activated.activated || activated.worktree_id != tree.id {
            return Err(invalid());
        }
        // Selection already succeeded. Unavailable status cannot imply a window;
        // an execution/cleanup timeout must remain visible even after activation.
        let desktop = self.desktop_status_after_action()?;
        Ok(Handoff {
            activated: true,
            desktop,
        })
    }
}

#[derive(Clone, Default)]
pub struct WorkbenchState(pub Arc<Mutex<Service>>);

#[cfg(test)]
#[path = "workbench_tests.rs"]
mod tests;
