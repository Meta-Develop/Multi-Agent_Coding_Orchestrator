//! Local provider selection through Orca's official CLI, separate from MARS custody.
use crate::workbench::{self, Cli, NativeCli, Runtime, RuntimeChoice, WorkbenchError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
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

// No generic arguments, account import, login answers, URLs or shell.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    List(Provider),
    Select(Provider, String),
    Remove(Provider, String),
}
impl Operation {
    pub(crate) fn args(&self) -> Vec<String> {
        let (verb, provider) = match self {
            Self::List(p) => ("list", p),
            Self::Select(p, _) => ("select", p),
            Self::Remove(p, _) => ("rm", p),
        };
        let mut args = vec![
            "account".into(),
            verb.into(),
            "--agent".into(),
            provider.argument().into(),
        ];
        if let Self::Select(_, id) | Self::Remove(_, id) = self {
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
    pub scope_label: String,
    pub unavailable_reason: Option<String>,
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
    managed_auth_runtime: Option<String>,
    managed_home_runtime: Option<String>,
    wsl_distro: Option<String>,
    // Identity/revision metadata stays native. Reusing an ID for another saved
    // profile must invalidate the review even if its display label is identical.
    created_at: Option<Value>,
    account_revision: Option<Value>,
    subject: Option<String>,
    organization_uuid: Option<String>,
    organization_name: Option<String>,
    account_id: Option<String>,
    user_id: Option<String>,
    auth_method: Option<String>,
    last_authenticated_at: Option<Value>,
}
impl Row {
    fn scope(&self, provider: Provider) -> Result<Scope> {
        // Installed Settings qD: Claude uses managedAuthRuntime; Codex uses
        // managedHomeRuntime. Missing/null legacy runtime means host.
        let runtime = match provider {
            Provider::Claude => self.managed_auth_runtime.as_deref(),
            Provider::Codex => self.managed_home_runtime.as_deref(),
            _ => None,
        };
        match (runtime.unwrap_or("host"), self.wsl_distro.as_deref()) {
            ("host", None) => Ok(Scope::Host),
            ("wsl", None) => Ok(Scope::Wsl(None)),
            ("wsl", Some(distro)) if text_ok(distro) && distro.trim() == distro => {
                Ok(Scope::Wsl(Some(distro.to_owned())))
            }
            _ => Err(invalid()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    Host,
    Wsl(Option<String>),
}
impl Scope {
    fn label(&self) -> String {
        match self {
            Self::Host => "Windows host".into(),
            Self::Wsl(Some(distro)) => format!("WSL · {distro}"),
            Self::Wsl(None) => "WSL · default distro".into(),
        }
    }
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
struct RuntimeSelections {
    host: Option<String>,
    wsl: BTreeMap<String, Option<String>>,
}
#[derive(Clone, PartialEq, Eq)]
struct Snapshot {
    rows: Vec<Row>,
    selected: Option<String>,
    current: Option<String>,
    runtime_selections: Option<RuntimeSelections>,
    current_identity: Option<CurrentIdentity>,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct CurrentIdentity {
    email: Option<String>,
    subject: Option<String>,
    auth_method: Option<String>,
    identity_known: Option<bool>,
    unread: Option<bool>,
}
struct Retained {
    runtime_id: String,
    provider: Provider,
    executable: std::path::PathBuf,
    snapshot: Snapshot,
    choices: Vec<(String, Option<String>)>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemovalReview {
    pub confirmation_handle: String,
    pub provider: Provider,
    pub runtime_id: String,
    pub runtime_label: String,
    pub target: AccountChoice,
    pub position: usize,
}
struct PendingRemoval {
    token: String,
    runtime_id: String,
    retained: Retained,
    id: String,
}
fn removal_uncertain() -> WorkbenchError {
    workbench::error("removalUncertain", "Removal could not be confirmed. Check Orca and explicitly refresh before another review. Do not retry automatically.")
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
        row.scope(provider)?;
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
    let runtime_selections = if matches!(provider, Provider::Claude | Provider::Codex) {
        match block.get("activeAccountIdsByRuntime") {
            None | Some(Value::Null) => None,
            Some(value) => {
                id_at(value, "host")?;
                let slots: RuntimeSelections =
                    serde_json::from_value(value.clone()).map_err(|_| invalid())?;
                if slots.wsl.len() > ROW_LIMIT {
                    return Err(invalid());
                }
                for (distro, id) in &slots.wsl {
                    if !text_ok(distro) || distro.trim() != distro {
                        return Err(invalid());
                    }
                    if let Some(id) = id {
                        let scope = Scope::Wsl(if distro == "__default__" {
                            None
                        } else {
                            Some(distro.clone())
                        });
                        if !rows
                            .iter()
                            .any(|r| r.id == *id && r.scope(provider) == Ok(scope.clone()))
                        {
                            return Err(invalid());
                        }
                    }
                }
                Some(slots)
            }
        }
    } else {
        None
    };
    let selected = if provider == Provider::Antigravity {
        id_at(block, "selectedAccountId")?
    } else if matches!(provider, Provider::Claude | Provider::Codex) {
        runtime_selections
            .as_ref()
            .map_or_else(|| current.clone(), |slots| slots.host.clone())
    } else {
        current.clone()
    };
    if current.as_ref().is_some_and(|id| !ids.contains(id))
        || selected.as_ref().is_some_and(|id| {
            !rows
                .iter()
                .any(|r| r.id == *id && r.scope(provider) == Ok(Scope::Host))
        })
    {
        return Err(invalid());
    }
    Ok(Snapshot {
        rows,
        selected,
        current,
        runtime_selections,
        current_identity: if provider == Provider::Antigravity {
            serde_json::from_value(block.get("currentAccount").cloned().unwrap_or(Value::Null))
                .map_err(|_| invalid())?
        } else {
            None
        },
    })
}

pub struct Service {
    cli: Box<dyn Cli>,
    sign_in: Box<dyn sign_in::Launcher>,
    runtimes: Vec<Runtime>,
    retained: Vec<Retained>,
    sequence: u64,
    pending_removal: Option<PendingRemoval>,
}
impl Default for Service {
    fn default() -> Self {
        Self {
            cli: Box::new(NativeCli),
            sign_in: Box::<sign_in::NativeLauncher>::default(),
            runtimes: workbench::installed_runtimes(),
            retained: vec![],
            sequence: 0,
            pending_removal: None,
        }
    }
}
impl Service {
    pub fn runtimes(&mut self) -> Vec<RuntimeChoice> {
        self.invalidate();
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
        runtime_id: String,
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
                scope_label: Scope::Host.label(),
                unavailable_reason: None,
            });
        }
        for (index, row) in snapshot.rows.iter().enumerate() {
            // decode has validated every row's exact runtime/distro ownership.
            let scope = row.scope(provider).expect("validated account scope");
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
                scope_label: scope.label(),
                unavailable_reason: (scope != Scope::Host).then(|| {
                    "Out of scope: select this distro account in Orca Settings → AI Provider Accounts. Orca 1.4.282 has no explicit distro selector in this Windows CLI.".into()
                }),
            });
        }
        self.retained.push(Retained {
            runtime_id,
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
        self.invalidate();
        let executable = self.verified_executable(runtime_id)?;
        let snapshot = self.snapshot(&executable, provider)?;
        Ok(self.project(runtime_id.to_owned(), provider, executable, snapshot))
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
        self.invalidate();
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
        self.pending_removal = None;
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
        // The Windows CLI runs from its drive-path binary directory with a
        // cleared environment. No WSL bridge/cwd inference is allowed. In this
        // installed version only host selection is supported here.
        if id.as_ref().is_some_and(|id| {
            !retained
                .snapshot
                .rows
                .iter()
                .any(|r| r.id == *id && r.scope(retained.provider) == Ok(Scope::Host))
        }) {
            return Err(stale());
        }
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
        if after.selected != id
            || (retained.provider == Provider::Antigravity && after.current != id)
            || id.as_ref().is_some_and(|id| {
                !after
                    .rows
                    .iter()
                    .any(|r| r.id == *id && r.scope(retained.provider) == Ok(Scope::Host))
            })
            || after.runtime_selections.as_ref().map(|s| &s.wsl)
                != fresh.runtime_selections.as_ref().map(|s| &s.wsl)
        {
            return Err(workbench::error(
                "selectionUnconfirmed",
                "Orca selection could not be confirmed. Refresh accounts before retrying.",
            ));
        }
        Ok(self.project(
            retained.runtime_id,
            retained.provider,
            retained.executable,
            after,
        ))
    }

    pub fn invalidate(&mut self) {
        self.retained.clear();
        self.pending_removal = None;
    }

    /// Read-only review: the webview supplies only an opaque native list handle.
    pub fn review_removal(&mut self, account_handle: &str) -> Result<RemovalReview> {
        self.pending_removal = None;
        let retained = std::mem::take(&mut self.retained)
            .into_iter()
            .find(|r| r.choices.iter().any(|(h, _)| h == account_handle))
            .ok_or_else(stale)?;
        let id = retained
            .choices
            .iter()
            .find(|(h, _)| h == account_handle)
            .and_then(|(_, id)| id.clone())
            .ok_or_else(stale)?;
        let runtime = self
            .runtimes
            .iter()
            .find(|r| r.choice.id == retained.runtime_id && r.executable == retained.executable)
            .map(|r| r.choice.clone())
            .ok_or_else(stale)?;
        self.verified_executable(&runtime.id)?;
        let fresh = self.snapshot(&retained.executable, retained.provider)?;
        if fresh != retained.snapshot || !Self::removable(&fresh, retained.provider, &id) {
            return Err(stale());
        }
        let position = fresh
            .rows
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(stale)?
            + 1;
        // Reuse the exact native display projection, without retaining its new handles.
        let projected = self.project(
            retained.runtime_id.clone(),
            retained.provider,
            retained.executable.clone(),
            fresh,
        );
        let mut target = projected
            .choices
            .into_iter()
            .filter(|r| !r.is_system)
            .nth(position - 1)
            .ok_or_else(stale)?;
        target.handle = account_handle.to_owned();
        self.retained.clear();
        let token = self.handle();
        let review = RemovalReview {
            confirmation_handle: token.clone(),
            provider: retained.provider,
            runtime_id: runtime.id.clone(),
            runtime_label: runtime.label,
            target,
            position,
        };
        self.pending_removal = Some(PendingRemoval {
            token,
            runtime_id: runtime.id,
            retained,
            id,
        });
        Ok(review)
    }

    fn removable(snapshot: &Snapshot, provider: Provider, id: &str) -> bool {
        snapshot
            .rows
            .iter()
            .any(|r| r.id == id && r.scope(provider) == Ok(Scope::Host))
            && !(provider == Provider::Antigravity && snapshot.current.as_deref() == Some(id))
            && !snapshot.current_identity.as_ref().is_some_and(|current| {
                current.unread == Some(true) || current.identity_known == Some(false)
            })
    }

    /// A single-use confirmation, bound to native identity and the reviewed runtime.
    pub fn remove(&mut self, token: &str, runtime_id: &str, provider: Provider) -> Result<Listing> {
        let pending = self.pending_removal.take().ok_or_else(stale)?;
        self.retained.clear();
        if pending.token != token
            || pending.runtime_id != runtime_id
            || pending.retained.provider != provider
        {
            return Err(stale());
        }
        let executable = self.verified_executable(runtime_id)?;
        if executable != pending.retained.executable {
            return Err(stale());
        }
        let fresh = self.snapshot(&executable, provider)?;
        if fresh != pending.retained.snapshot || !Self::removable(&fresh, provider, &pending.id) {
            return Err(stale());
        }
        // Orca owns removal and any upstream refusals; its documented running-
        // agent prerequisite is acknowledged in the GUI. Never stop/restart an
        // agent or fall back to filesystem deletion. Any post-dispatch failure
        // is uncertain and cannot replay this token.
        let response = self
            .call(&executable, Operation::Remove(provider, pending.id.clone()))
            .map_err(|_| removal_uncertain())?;
        result(&response).map_err(|_| removal_uncertain())?;
        let after = self
            .snapshot(&executable, provider)
            .map_err(|_| removal_uncertain())?;
        let expected_rows: Vec<_> = fresh
            .rows
            .iter()
            .filter(|r| r.id != pending.id)
            .cloned()
            .collect();
        let expected_selected = fresh.selected.clone().filter(|id| id != &pending.id);
        let mut expected_slots = fresh.runtime_selections.clone();
        if let Some(slots) = &mut expected_slots {
            if slots.host.as_ref() == Some(&pending.id) {
                slots.host = None;
            }
        }
        if after.rows != expected_rows
            || after.selected != expected_selected
            || after.runtime_selections != expected_slots
            || (provider == Provider::Antigravity && after.current != fresh.current)
            || after.current_identity != fresh.current_identity
        {
            return Err(removal_uncertain());
        }
        let empty_selection = after.selected.is_none();
        let mut listing = self.project(pending.runtime_id, provider, executable, after);
        // No implicit replacement selection after removal, including system.
        if empty_selection {
            listing.selected_handle = None;
        }
        Ok(listing)
    }
}
#[derive(Clone, Default)]
pub struct OrcaAccountsState(pub Arc<Mutex<Service>>);

#[cfg(test)]
#[path = "orca_accounts_tests.rs"]
mod tests;
