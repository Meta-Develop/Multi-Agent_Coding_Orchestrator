//! Local provider selection through Orca's official CLI, separate from MACO custody.
use crate::workbench::{self, Cli, NativeCli, Runtime, RuntimeChoice, WorkbenchError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
};

type Result<T> = std::result::Result<T, WorkbenchError>;
const VERSION: &str = "1.4.282";
const ROW_LIMIT: usize = 2000;

#[path = "orca_accounts_sign_in.rs"]
mod sign_in;
pub use sign_in::{Destination as SignInDestination, Opened as SignInOpened};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Claude,
    Codex,
    Opencode,
    Devin,
    Antigravity,
}
impl Provider {
    fn argument(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Devin => "devin",
            Self::Antigravity => "antigravity",
        }
    }
    fn has_system(self) -> bool {
        self != Self::Antigravity
    }
}

// No generic arguments, account import, remove, login answers, URLs or shell.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    List(Provider),
    Select(Provider, String),
}
impl Operation {
    pub(crate) fn args(&self) -> Vec<String> {
        let (verb, provider) = match self {
            Self::List(p) => ("list", p),
            Self::Select(p, _) => ("select", p),
        };
        let mut args = vec![
            "account".into(),
            verb.into(),
            "--agent".into(),
            provider.argument().into(),
        ];
        if let Self::Select(_, id) = self {
            args.extend(["--account".into(), id.clone()]);
        }
        args.push("--json".into()); // Account operations explicitly reject --environment.
        args
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountChoice {
    pub handle: String,
    pub label: String,
    pub detail: Option<String>,
    pub is_system: bool,
    pub needs_sign_in: bool,
    pub is_current_login: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    pub provider: Provider,
    pub choices: Vec<AccountChoice>,
    pub selected_handle: Option<String>,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Row {
    id: String,
    display_name: Option<String>,
    email: Option<String>,
    label: Option<String>,
    workspace_label: Option<String>,
    #[serde(default)]
    needs_sign_in: bool,
}
#[derive(Clone, PartialEq, Eq)]
struct Snapshot {
    rows: Vec<Row>,
    selected: Option<String>,
    current: Option<String>,
}
struct Retained {
    provider: Provider,
    executable: std::path::PathBuf,
    snapshot: Snapshot,
    choices: Vec<(String, Option<String>)>,
}
fn invalid() -> WorkbenchError {
    workbench::error(
        "invalidResponse",
        "Orca returned unsupported account metadata. Refresh accounts.",
    )
}
fn stale() -> WorkbenchError {
    workbench::error(
        "staleSelection",
        "The Orca account selection changed. Refresh and select it again.",
    )
}
fn text_ok(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= 512
        && !s.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}
fn id_at(value: &Value, key: &str) -> Result<Option<String>> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if text_ok(s) => Ok(Some(s.clone())),
        _ => Err(invalid()),
    }
}
fn result(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(invalid());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if value.get("ok").is_some_and(|ok| ok != true) {
        return Err(invalid());
    }
    value
        .get("result")
        .filter(|r| r.is_object())
        .cloned()
        .ok_or_else(invalid)
}
fn decode(bytes: &[u8], provider: Provider) -> Result<Snapshot> {
    let root = result(bytes)?;
    // listData returns the whole data snapshot; the other targeted lists return a block.
    let block = if matches!(provider, Provider::Opencode | Provider::Devin) {
        root.get(provider.argument()).ok_or_else(invalid)?
    } else {
        &root
    };
    if block.get("truncated").is_some_and(|v| v != false) {
        return Err(invalid());
    }
    let rows: Vec<Row> =
        serde_json::from_value(block.get("accounts").cloned().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    if rows.len() > ROW_LIMIT {
        return Err(invalid());
    }
    let mut ids = HashSet::new();
    for row in &rows {
        if !text_ok(&row.id)
            || row.id.starts_with('-')
            || row.id.trim() != row.id
            || row.id == "system"
            || !ids.insert(&row.id)
        {
            return Err(invalid());
        }
        for text in [
            &row.display_name,
            &row.email,
            &row.label,
            &row.workspace_label,
        ]
        .into_iter()
        .flatten()
        {
            if !text_ok(text) {
                return Err(invalid());
            }
        }
    }
    let current = id_at(block, "activeAccountId")?;
    let selected = if provider == Provider::Antigravity {
        id_at(block, "selectedAccountId")?.or_else(|| current.clone())
    } else if matches!(provider, Provider::Claude | Provider::Codex) {
        match block.get("activeAccountIdsByRuntime") {
            Some(value) if !value.is_null() => id_at(value, "host")?,
            _ => current.clone(),
        }
    } else {
        current.clone()
    };
    if selected.as_ref().is_some_and(|id| !ids.contains(id)) {
        return Err(invalid());
    }
    Ok(Snapshot {
        rows,
        selected,
        current,
    })
}

pub struct Service {
    cli: Box<dyn Cli>,
    sign_in: Box<dyn sign_in::Launcher>,
    runtimes: Vec<Runtime>,
    retained: Vec<Retained>,
    sequence: u64,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            cli: Box::new(NativeCli),
            sign_in: Box::<sign_in::NativeLauncher>::default(),
            runtimes: workbench::installed_runtimes(),
            retained: vec![],
            sequence: 0,
        }
    }
}
impl Service {
    pub fn runtimes(&mut self) -> Vec<RuntimeChoice> {
        self.retained.clear();
        self.runtimes = workbench::installed_runtimes();
        self.runtimes.iter().map(|r| r.choice.clone()).collect()
    }
    fn handle(&mut self) -> String {
        self.sequence += 1;
        format!("orca-account-{}", self.sequence)
    }
    fn call(&mut self, executable: &Path, operation: Operation) -> Result<Vec<u8>> {
        self.cli
            .run(executable, workbench::Operation::Accounts(operation))
    }
    fn snapshot(&mut self, executable: &Path, provider: Provider) -> Result<Snapshot> {
        decode(&self.call(executable, Operation::List(provider))?, provider)
    }
    fn project(
        &mut self,
        provider: Provider,
        executable: std::path::PathBuf,
        snapshot: Snapshot,
    ) -> Listing {
        let mut choices = vec![];
        let mut retained = vec![];
        let mut selected_handle = None;
        if provider.has_system() {
            let handle = self.handle();
            if snapshot.selected.is_none() {
                selected_handle = Some(handle.clone());
            }
            retained.push((handle.clone(), None));
            choices.push(AccountChoice {
                handle,
                label: "System default".into(),
                detail: Some("Provider’s own sign-in outside Orca".into()),
                is_system: true,
                needs_sign_in: false,
                is_current_login: false,
            });
        }
        for (index, row) in snapshot.rows.iter().enumerate() {
            let handle = self.handle();
            if snapshot.selected.as_ref() == Some(&row.id) {
                selected_handle = Some(handle.clone());
            }
            retained.push((handle.clone(), Some(row.id.clone())));
            let label = row
                .display_name
                .as_ref()
                .or(row.label.as_ref())
                .or(row.email.as_ref())
                .cloned()
                .unwrap_or_else(|| format!("Managed account {}", index + 1));
            let detail = [
                row.email.as_deref().filter(|email| *email != label),
                row.workspace_label.as_deref(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
            choices.push(AccountChoice {
                handle,
                label,
                detail: if detail.is_empty() {
                    None
                } else {
                    Some(detail)
                },
                is_system: false,
                needs_sign_in: row.needs_sign_in,
                is_current_login: provider == Provider::Antigravity
                    && snapshot.current.as_ref() == Some(&row.id),
            });
        }
        self.retained.push(Retained {
            provider,
            executable,
            snapshot,
            choices: retained,
        });
        Listing {
            provider,
            choices,
            selected_handle,
        }
    }
    pub fn list(&mut self, runtime_id: &str, provider: Provider) -> Result<Listing> {
        self.retained.retain(|r| r.provider != provider);
        let executable = self.verified_executable(runtime_id)?;
        let snapshot = self.snapshot(&executable, provider)?;
        Ok(self.project(provider, executable, snapshot))
    }
    fn verified_executable(&mut self, runtime_id: &str) -> Result<std::path::PathBuf> {
        let executable = self
            .runtimes
            .iter()
            .find(|r| r.choice.id == runtime_id)
            .map(|r| r.executable.clone())
            .ok_or_else(|| {
                workbench::error("invalidRuntime", "Select an installed local Orca runtime.")
            })?;
        let version = self.cli.run(&executable, workbench::Operation::Version)?;
        if version != format!("{VERSION}\n").as_bytes()
            && version != format!("{VERSION}\r\n").as_bytes()
        {
            return Err(workbench::error(
                "unsupportedVersion",
                "Orca accounts require version 1.4.282.",
            ));
        }
        Ok(executable)
    }
    /// A handoff is never an authenticated/saved account or an agent session.
    pub fn open_sign_in(&mut self, runtime_id: &str, provider: Provider) -> Result<SignInOpened> {
        // Sign-in can change Orca's inventory/selection. Even failed handoffs
        // invalidate all old choices, and never trigger an automatic list/retry.
        self.retained.clear();
        let cli = self.verified_executable(runtime_id)?;
        let action = sign_in::Action::for_provider(provider);
        self.sign_in.open(&action.executable(&cli)?, action)?;
        Ok(SignInOpened {
            provider,
            destination: if matches!(action, sign_in::Action::Console(_)) {
                SignInDestination::NativeConsole
            } else {
                SignInDestination::OrcaApp
            },
        })
    }
    pub fn select(&mut self, account_handle: &str) -> Result<Listing> {
        let index = self
            .retained
            .iter()
            .position(|r| r.choices.iter().any(|(h, _)| h == account_handle))
            .ok_or_else(stale)?;
        // Single-use handles, including failures. The caller must explicitly refresh.
        let retained = self.retained.remove(index);
        let id = retained
            .choices
            .iter()
            .find(|(h, _)| h == account_handle)
            .ok_or_else(stale)?
            .1
            .clone();
        let fresh = self.snapshot(&retained.executable, retained.provider)?;
        if fresh != retained.snapshot
            || id
                .as_ref()
                .is_some_and(|id| fresh.rows.iter().any(|r| &r.id == id && r.needs_sign_in))
        {
            return Err(stale());
        }
        // The webview cannot choose a provider or pass an ID, email, label or selector here.
        let bytes = self.call(
            &retained.executable,
            Operation::Select(
                retained.provider,
                id.clone().unwrap_or_else(|| "system".into()),
            ),
        )?;
        result(&bytes)?;
        let after = self.snapshot(&retained.executable, retained.provider)?;
        if after.selected != id {
            return Err(workbench::error(
                "selectionUnconfirmed",
                "Orca selection could not be confirmed. Refresh accounts before retrying.",
            ));
        }
        Ok(self.project(retained.provider, retained.executable, after))
    }
}
#[derive(Clone, Default)]
pub struct OrcaAccountsState(pub Arc<Mutex<Service>>);

#[cfg(test)]
#[path = "orca_accounts_tests.rs"]
mod tests;
