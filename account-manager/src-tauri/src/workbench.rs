//! Bounded Orca 1.4.282 adapter. No account authority or generic execution API.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::HashSet,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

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
        if executable.is_file() {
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
    Projects,
    Worktrees(String),
    Enter(String),
    Accounts(crate::orca_accounts::Operation),
}
impl Operation {
    fn args(&self) -> Vec<String> {
        let mut args: Vec<String> = match self {
            Self::Version => return vec!["--version".into()],
            Self::Accounts(operation) => return operation.args(),
            Self::Projects => vec!["repo".into(), "list".into()],
            Self::Worktrees(path) => vec![
                "worktree".into(),
                "list".into(),
                "--repo".into(),
                format!("path:{path}"),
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
        let mut command = Command::new(executable);
        command.args(operation.args()).env_clear();
        // Only OS location variables, never account credentials, Orca routing,
        // executable overrides, Node injection, or another session's context.
        for key in [
            "SystemRoot",
            "WINDIR",
            "LOCALAPPDATA",
            "APPDATA",
            "USERPROFILE",
            "TEMP",
            "TMP",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command.current_dir(executable.parent().ok_or_else(invalid)?);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let mut child = command.spawn().map_err(|_| {
            error(
                "unavailable",
                "Unable to start the installed native Orca CLI.",
            )
        })?;
        let stdout = child.stdout.take().ok_or_else(invalid)?;
        let reader = thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout
                .take((OUTPUT_LIMIT + 1) as u64)
                .read_to_end(&mut bytes)
                .map(|_| bytes)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error("timeout", "Orca did not finish. An open request may have taken effect; check Orca before retrying."));
                }
            }
        };
        // Do not wait on a pipe inherited by another process indefinitely.
        while !reader.is_finished() {
            if Instant::now() >= deadline {
                return Err(error(
                    "timeout",
                    "Orca output did not finish. Check Orca before retrying.",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
        let bytes = reader
            .join()
            .map_err(|_| invalid())?
            .map_err(|_| invalid())?;
        if !status.success() {
            return Err(error(
                "cliFailed",
                "Orca could not complete the request. Check that Orca is running and refresh.",
            ));
        }
        if bytes.len() > OUTPUT_LIMIT {
            return Err(invalid());
        }
        Ok(bytes)
    }
}

pub struct Service {
    cli: Box<dyn Cli>,
    runtimes: Vec<Runtime>,
    connected: Option<PathBuf>,
    projects: Vec<(Project, RepoRow)>,
    trees: Vec<(Worktree, TreeRow)>,
    sequence: u64,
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
        }
    }
}
impl Service {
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
        self.connected = None;
        self.projects.clear();
        self.trees.clear();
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
        match self.projects() {
            Ok(projects) => Ok(Connection {
                version: VERSION,
                projects,
            }),
            Err(e) => {
                self.connected = None;
                Err(e)
            }
        }
    }
    pub fn projects(&mut self) -> Result<Vec<Project>> {
        self.projects.clear();
        self.trees.clear();
        let rows: Repos = decode(&self.call(Operation::Projects)?)?;
        if rows.repos.len() > ROW_LIMIT {
            return Err(invalid());
        }
        let mut paths = HashSet::new();
        for row in rows.repos {
            if row.kind.as_deref().is_some_and(|kind| kind != "git")
                || row.host_id.as_deref().is_some_and(|host| host != "local")
                || !local_path(&row.path)
            {
                continue;
            }
            if !text_ok(&row.id) || !text_ok(&row.display_name) {
                return Err(invalid());
            }
            // A path selector must identify exactly one registration.
            if !paths.insert(row.path.replace('\\', "/").to_lowercase()) {
                return Err(invalid());
            }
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
        let rows: Trees = decode(&self.call(Operation::Worktrees(repo.path.clone()))?)?;
        if rows.truncated || rows.worktrees.len() > ROW_LIMIT {
            return Err(invalid());
        }
        let mut identities = HashSet::new();
        let mut local = Vec::new();
        for row in rows.worktrees {
            // Local routing can still list SSH worktrees. Never activate them.
            if row.host_id.as_deref() != Some("local") {
                continue;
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
    pub fn enter(&mut self, worktree_handle: &str) -> Result<()> {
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
            return Err(stale());
        }
        let identity = tree.identity.ok_or_else(invalid)?;
        let activated: Activated = decode(&self.call(Operation::Enter(identity.key))?)?;
        if activated.worktree_id != tree.id {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct WorkbenchState(pub Arc<Mutex<Service>>);

#[cfg(test)]
#[path = "workbench_tests.rs"]
mod tests;
