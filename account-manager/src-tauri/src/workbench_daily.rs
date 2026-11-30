//! Source-derived projections of scoped 1.4.282 listings. Never read transcripts.
use super::*;
use serde_json::Value;

fn stale_surface() -> WorkbenchError {
    error(
        "staleSurface",
        "This surface is no longer current. Refresh activity and choose it again.",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Kind {
    Terminal,
    Agent,
    Browser,
    Reference,
}
impl Kind {
    pub(super) fn list_args(self) -> Vec<String> {
        match self {
            Self::Terminal => vec!["terminal", "list", "--include-visual-layouts"],
            Self::Agent => vec!["agent", "list"],
            Self::Browser => vec!["tab", "list"],
            Self::Reference => vec!["reference", "list"],
        }
        .into_iter()
        .map(String::from)
        .collect()
    }
    fn field(self) -> &'static str {
        match self {
            Self::Terminal => "terminals",
            Self::Agent => "agents",
            Self::Browser => "tabs",
            Self::Reference => "references",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DailyAction {
    CreateTerminal,
    OpenBrowser,
    OpenFiles,
    OpenDiff,
    ReturnSurface,
}
impl DailyAction {
    pub(super) fn create_args(self) -> Vec<String> {
        match self {
            Self::CreateTerminal => vec!["terminal", "create"],
            Self::OpenBrowser => vec!["tab", "create", "--focus"],
            Self::OpenFiles => vec!["file", "open-changed", "--mode", "edit", "--focus"],
            Self::OpenDiff => vec!["file", "open-changed", "--mode", "diff", "--focus"],
            Self::ReturnSurface => unreachable!("return uses a retained official selector"),
        }
        .into_iter()
        .map(String::from)
        .collect()
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Surface {
    handle: String,
    label: String,
    state: String,
    active: Option<bool>,
    // A workspace handoff is explicit when no official CLI tab selector exists.
    target: &'static str,
    can_return: bool,
}
#[derive(Clone)]
pub(super) struct RetainedSurface {
    worktree: String,
    kind: Kind,
    native: String,
    binding: Vec<String>,
    dto: Surface,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Section {
    rows: Vec<Surface>,
    error: Option<&'static str>,
    tab_count: Option<usize>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailySnapshot {
    desktop: DesktopStatus,
    structured_chat: Option<bool>,
    terminal_progress: Option<bool>,
    terminals: Section,
    agents: Section,
    tabs: Section,
    references: Section,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyResult {
    pub outcome: &'static str,
    pub desktop: DesktopStatus,
    pub opened: Option<usize>,
    pub skipped: Option<usize>,
}

fn string<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| text_ok(s))
        .ok_or_else(invalid)
}
fn label(row: &Value, keys: &[&str], fallback: &str) -> String {
    keys.iter()
        .find_map(|key| row.get(key).and_then(Value::as_str))
        .filter(|s| text_ok(s) && s.len() <= 160)
        .unwrap_or(fallback)
        .to_string()
}
fn flag(row: &Value, key: &str) -> Result<bool> {
    row.get(key).and_then(Value::as_bool).ok_or_else(invalid)
}
fn complete_rows<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    if value.get("truncated").is_some_and(|v| v != false) {
        return Err(invalid());
    }
    let rows = value
        .get(field)
        .and_then(Value::as_array)
        .filter(|rows| rows.len() <= ROW_LIMIT)
        .ok_or_else(invalid)?;
    if value
        .get("totalCount")
        .is_some_and(|total| total.as_u64() != Some(rows.len() as u64))
    {
        return Err(invalid());
    }
    Ok(rows)
}

// terminal.list's opt-in visualLayouts is a recursive split/group/tab/pane
// topology. `active` identifies the active pane in its tab, not foreground focus.
fn topology(
    value: &Value,
    tree: &TreeRow,
) -> Result<(std::collections::HashMap<String, bool>, Option<usize>)> {
    fn walk(
        node: &Value,
        depth: usize,
        panes: &mut std::collections::HashMap<String, bool>,
        tabs: &mut HashSet<String>,
    ) -> Result<()> {
        if depth > 32 || tabs.len() > ROW_LIMIT || panes.len() > ROW_LIMIT {
            return Err(invalid());
        }
        match string(node, "type")? {
            "split" | "pane-split" => {
                walk(&node["first"], depth + 1, panes, tabs)?;
                walk(&node["second"], depth + 1, panes, tabs)?;
            }
            "group" => {
                for tab in node["tabs"]
                    .as_array()
                    .filter(|tabs| tabs.len() <= ROW_LIMIT)
                    .ok_or_else(invalid)?
                {
                    if !tabs.insert(string(tab, "tabId")?.to_string()) {
                        return Err(invalid());
                    }
                    walk(&tab["panes"], depth + 1, panes, tabs)?;
                }
            }
            "terminal" => {
                if panes
                    .insert(string(node, "handle")?.to_string(), flag(node, "active")?)
                    .is_some()
                {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
    let mut panes = std::collections::HashMap::new();
    let Some(layouts) = value.get("visualLayouts") else {
        return Ok((panes, None));
    };
    let layouts = layouts
        .as_array()
        .filter(|rows| rows.len() <= ROW_LIMIT)
        .ok_or_else(invalid)?;
    let mut tabs = HashSet::new();
    for layout in layouts {
        if string(layout, "worktreeId")? != tree.id {
            return Err(invalid());
        }
        walk(&layout["root"], 0, &mut panes, &mut tabs)?;
    }
    Ok((panes, Some(tabs.len())))
}

impl Service {
    fn selected_tree(&mut self, handle: &str) -> Result<TreeRow> {
        let tree = self
            .trees
            .iter()
            .find(|(dto, _)| dto.handle == handle)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        let repo = self
            .projects
            .iter()
            .find(|(_, row)| row.id == tree.repo_id)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        if !self
            .read_trees(&repo)?
            .iter()
            .any(|row| row.id == tree.id && row.identity == tree.identity && row.path == tree.path)
        {
            self.surfaces.clear();
            return Err(stale());
        }
        Ok(tree)
    }

    fn inventory(
        &mut self,
        handle: &str,
        tree: &TreeRow,
        kind: Kind,
    ) -> Result<(Vec<RetainedSurface>, Option<usize>)> {
        let identity = tree.identity.as_ref().ok_or_else(invalid)?;
        let value: Value = decode(&self.call(Operation::DailyList(kind, identity.key.clone()))?)?;
        let rows = complete_rows(&value, kind.field())?;
        if kind == Kind::Reference && string(&value["worktree"], "id")? != tree.id {
            return Err(invalid());
        }
        let (panes, tab_count) = if kind == Kind::Terminal {
            topology(&value, tree)?
        } else {
            (Default::default(), None)
        };
        let mut ids = HashSet::new();
        let mut retained = Vec::new();
        for row in rows {
            // Scoped command outputs still must prove ownership before a native
            // selector is retained. Never accept foreign/unknown owner metadata.
            if kind != Kind::Reference && string(row, "worktreeId")? != tree.id {
                return Err(invalid());
            }
            let (native, title, state, active, target) = match kind {
                Kind::Terminal => {
                    if string(row, "executionHostId")? != "local"
                        || canonical_repo_path(string(row, "worktreePath")?)
                            != canonical_repo_path(&tree.path)
                    {
                        return Err(invalid());
                    }
                    let connected = flag(row, "connected")?;
                    let state = if row.get("orphaned") == Some(&Value::Bool(true)) {
                        "orphaned"
                    } else if connected {
                        "connected"
                    } else {
                        "disconnected"
                    };
                    (
                        string(row, "handle")?.to_string(),
                        label(row, &["paneTitle", "title"], "Terminal"),
                        state.to_string(),
                        panes.get(string(row, "handle")?).copied(),
                        "terminal",
                    )
                }
                Kind::Agent => {
                    if string(row, "hostId")? != "local" {
                        return Err(invalid());
                    }
                    let kind = string(row, "kind")?;
                    let state = string(row, "state")?;
                    if !["chat", "terminal"].contains(&kind)
                        || !["working", "blocked", "waiting", "done"].contains(&state)
                    {
                        return Err(invalid());
                    }
                    // Upstream title falls back to taskTitle; omit it and the
                    // lastAssistantMessage entirely to avoid prompt/reply text.
                    (
                        string(row, "paneKey")?.to_string(),
                        format!("{} · {}", label(row, &["agent"], "Agent"), kind),
                        state.to_string(),
                        None,
                        "workspace",
                    )
                }
                Kind::Browser => (
                    string(row, "browserPageId")?.to_string(),
                    label(row, &["title"], "Browser tab"),
                    if row.get("loaded") == Some(&Value::Bool(false)) {
                        "not loaded"
                    } else {
                        "open"
                    }
                    .into(),
                    Some(flag(row, "active")?),
                    "browser",
                ),
                Kind::Reference => {
                    // The reference.list envelope proves the worktree; a link
                    // has no independent worktreeId. Never project URLs or keys.
                    (
                        string(row, "key")?.to_string(),
                        format!(
                            "{} · {}{}",
                            label(row, &["provider"], "Reference"),
                            label(row, &["type"], "link"),
                            row.get("number")
                                .and_then(Value::as_u64)
                                .map(|number| format!(" #{number}"))
                                .unwrap_or_default()
                        ),
                        "linked".into(),
                        None,
                        "workspace",
                    )
                }
            };
            if !ids.insert(native.clone()) {
                return Err(invalid());
            }
            let binding = if kind == Kind::Terminal {
                vec![
                    string(row, "tabId")?.into(),
                    string(row, "leafId")?.into(),
                    row["ptyId"].as_str().unwrap_or_default().into(),
                    row["incarnationId"].as_str().unwrap_or_default().into(),
                ]
            } else {
                vec![native.clone()]
            };
            let opaque = self
                .surfaces
                .iter()
                .find(|old| {
                    old.worktree == handle
                        && old.kind == kind
                        && old.native == native
                        && old.binding == binding
                })
                .map(|old| old.dto.handle.clone())
                .unwrap_or_else(|| self.handle());
            retained.push(RetainedSurface {
                worktree: handle.into(),
                kind,
                native,
                binding,
                dto: Surface {
                    handle: opaque,
                    label: title,
                    state,
                    active,
                    target,
                    // Slept agent summaries can say connected=true. A direct
                    // return must address a live incarnation, never wake one.
                    can_return: kind != Kind::Terminal
                        || (flag(row, "connected")?
                            && row["ptyId"].as_str().is_some_and(text_ok)
                            && row["incarnationId"].as_str().is_some_and(text_ok)),
                },
            });
        }
        if kind == Kind::Terminal && panes.keys().any(|handle| !ids.contains(handle)) {
            return Err(invalid());
        }
        Ok((retained, tab_count))
    }

    fn section(&mut self, handle: &str, tree: &TreeRow, kind: Kind) -> Section {
        let result = self.inventory(handle, tree, kind);
        self.surfaces
            .retain(|old| old.worktree == handle && old.kind != kind);
        match result {
            Ok((rows, tab_count)) => {
                let dtos = rows.iter().map(|row| row.dto.clone()).collect();
                self.surfaces.extend(rows);
                Section {
                    rows: dtos,
                    error: None,
                    tab_count,
                }
            }
            Err(failure) => Section {
                rows: vec![],
                error: Some(failure.code),
                tab_count: None,
            },
        }
    }

    pub fn daily(&mut self, handle: &str) -> Result<DailySnapshot> {
        let tree = self.selected_tree(handle)?;
        let status: NativeStatus = decode(&self.call(Operation::Status)?)?;
        let capability = |name: &str| {
            status
                .runtime
                .capabilities
                .as_ref()
                .map(|items| items.iter().any(|item| item == name))
        };
        let structured_chat = capability("agent-session.structured.v1");
        let terminal_progress = capability("terminal.program-status.v1");
        Ok(DailySnapshot {
            desktop: status.into(),
            structured_chat,
            terminal_progress,
            terminals: self.section(handle, &tree, Kind::Terminal),
            agents: self.section(handle, &tree, Kind::Agent),
            tabs: self.section(handle, &tree, Kind::Browser),
            references: self.section(handle, &tree, Kind::Reference),
        })
    }

    pub fn daily_action(
        &mut self,
        handle: &str,
        action: DailyAction,
        surface: Option<&str>,
    ) -> Result<DailyResult> {
        let tree = self.selected_tree(handle)?;
        let identity = tree.identity.as_ref().ok_or_else(invalid)?.key.clone();
        let selected = if action == DailyAction::ReturnSurface {
            let retained = self
                .surfaces
                .iter()
                .find(|row| row.worktree == handle && Some(row.dto.handle.as_str()) == surface)
                .cloned()
                .ok_or_else(stale_surface)?;
            if !retained.dto.can_return {
                return Err(stale_surface());
            }
            // Re-list before navigation so a closed/reassigned tab is never
            // replaced by an index or the runtime's current active surface.
            let (rows, _) = self.inventory(handle, &tree, retained.kind)?;
            if !rows.iter().any(|row| {
                row.native == retained.native
                    && row.binding == retained.binding
                    && row.dto.can_return
            }) {
                return Err(stale_surface());
            }
            Some(retained)
        } else {
            if surface.is_some() {
                return Err(stale());
            }
            None
        };
        // Creation of a plain shell may produce a background handle. All view
        // actions require the same verified explicit desktop gate as Enter.
        if action != DailyAction::CreateTerminal {
            let handoff = self.enter_action(handle, EnterAction::OpenOrca)?;
            if handoff.desktop.window != DesktopWindow::Available {
                return Err(error(
                    "desktopUnavailable",
                    "No Orca desktop window was verified.",
                ));
            }
            self.selected_tree(handle)?;
            if let Some(row) = selected.as_ref() {
                let (rows, _) = self.inventory(handle, &tree, row.kind)?;
                if !rows.iter().any(|current| {
                    current.native == row.native
                        && current.binding == row.binding
                        && current.dto.can_return
                }) {
                    return Err(stale_surface());
                }
            }
        }
        let value: Value = if let Some(row) = selected.as_ref() {
            match row.kind {
                Kind::Terminal => {
                    decode(&self.call(Operation::TerminalSwitch(row.native.clone()))?)?
                }
                Kind::Browser => {
                    decode(&self.call(Operation::TabSwitch(identity.clone(), row.native.clone()))?)?
                }
                Kind::Agent | Kind::Reference => {
                    return Ok(DailyResult {
                        outcome: "workspaceHandoff",
                        desktop: self.desktop_status().unwrap_or_default(),
                        opened: None,
                        skipped: None,
                    })
                }
            }
        } else {
            decode(&self.call(Operation::DailyCreate(action, identity.clone()))?)?
        };
        let mut opened = None;
        let mut skipped = None;
        let outcome = match action {
            DailyAction::CreateTerminal => {
                string(&value["terminal"], "handle")?;
                if string(&value["terminal"], "worktreeId")? != tree.id
                    || string(&value["terminal"], "executionHostId")? != "local"
                {
                    return Err(invalid());
                }
                // Even `surface: visible` proves adoption, never that it was shown.
                match value["terminal"]["surface"].as_str() {
                    Some("visible") => "terminalTabCreated",
                    Some("background") => "terminalBackgroundCreated",
                    _ => "terminalCreated",
                }
            }
            DailyAction::OpenBrowser => {
                string(&value, "browserPageId")?;
                "browserRequested"
            }
            DailyAction::OpenFiles | DailyAction::OpenDiff => {
                if string(&value, "worktree")? != format!("identity:{identity}") {
                    return Err(invalid());
                }
                let mode = if action == DailyAction::OpenFiles {
                    "edit"
                } else {
                    "diff"
                };
                if string(&value, "mode")? != mode {
                    return Err(invalid());
                }
                let opened_rows = complete_rows(&value, "opened")?;
                let skipped_rows = complete_rows(&value, "skipped")?;
                if opened_rows.iter().any(|row| row["opened"] != true)
                    || skipped_rows
                        .iter()
                        .any(|row| row["opened"] != false || row["skipped"] != true)
                {
                    return Err(invalid());
                }
                opened = Some(opened_rows.len());
                skipped = Some(skipped_rows.len());
                "filesRequested"
            }
            DailyAction::ReturnSurface => {
                let row = selected.as_ref().ok_or_else(stale)?;
                match row.kind {
                    Kind::Terminal => {
                        if string(&value["focus"], "handle")? != row.native
                            || string(&value["focus"], "worktreeId")? != tree.id
                        {
                            return Err(invalid());
                        }
                        // Returning a live background PTY can adopt it into a
                        // new tab. Its native handle/incarnation remains exact.
                        string(&value["focus"], "tabId")?;
                        if value["focus"]["navigated"] == true {
                            "terminalRequested"
                        } else {
                            "navigationSkipped"
                        }
                    }
                    Kind::Browser => {
                        if string(&value, "browserPageId")? != row.native {
                            return Err(invalid());
                        }
                        "browserRequested"
                    }
                    _ => unreachable!(),
                }
            }
        };
        Ok(DailyResult {
            outcome,
            desktop: self.desktop_status().unwrap_or_default(),
            opened,
            skipped,
        })
    }
}
