//! Project-scoped stored references from the pinned native CLI.
//! Attachment and agent presence confer no MARS assignment or provider authority.
use super::*;
use serde_json::Value;

const MAX_TREES: usize = 100;
const MAX_LINKS: usize = 200;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxLink {
    worktree: String,
    provider: &'static str,
    kind: &'static str,
    label: String,
    url: String,
    state: &'static str,
}
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorCounts {
    working: usize,
    blocked: usize,
    waiting: usize,
    done: usize,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectInbox {
    links: Vec<InboxLink>,
    links_unavailable: usize,
    actors: ActorCounts,
    actors_unavailable: usize,
    worktrees: usize,
}

fn rows<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>> {
    let rows = value[field]
        .as_array()
        .filter(|r| r.len() <= MAX_LINKS)
        .ok_or_else(invalid)?;
    if value.get("truncated").is_some_and(|v| v != false)
        || value
            .get("totalCount")
            .is_some_and(|v| v.as_u64() != Some(rows.len() as u64))
    {
        return Err(invalid());
    }
    Ok(rows)
}
fn part(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
// Project only canonical public provider routes from native records. No titles,
// queries, fragments, credentials, arbitrary hosts, or connector state escape.
fn link(row: &Value, worktree: &str) -> Result<InboxLink> {
    let url = row["url"]
        .as_str()
        .filter(|s| s.len() <= 512)
        .ok_or_else(invalid)?;
    let (provider, kind, label) = match row["provider"].as_str() {
        Some("github") => {
            let path = url
                .strip_prefix("https://github.com/")
                .ok_or_else(invalid)?;
            let p: Vec<_> = path.split('/').collect();
            if p.len() != 4
                || !part(p[0], 39)
                || p[1].is_empty()
                || p[1].len() > 100
                || !p[1]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || [".", ".."].contains(&p[1])
            {
                return Err(invalid());
            }
            let number = row["number"]
                .as_u64()
                .filter(|n| *n > 0 && *n <= 2147483647)
                .ok_or_else(invalid)?;
            if p[3] != number.to_string() {
                return Err(invalid());
            }
            let kind = match (p[2], row["type"].as_str()) {
                ("pull", Some("pr")) => "pull request",
                ("issues", Some("issue")) => "issue",
                _ => return Err(invalid()),
            };
            ("github", kind, format!("{}/{} #{number}", p[0], p[1]))
        }
        Some("linear") => {
            let path = url
                .strip_prefix("https://linear.app/")
                .ok_or_else(invalid)?;
            let p: Vec<_> = path.split('/').collect();
            if p.len() != 3
                || !part(p[0], 80)
                || p[1] != "issue"
                || row["type"] != "issue"
                || row["number"] != 0
            {
                return Err(invalid());
            }
            let (team, number) = p[2].rsplit_once('-').ok_or_else(invalid)?;
            if !part(team, 32)
                || !team.as_bytes()[0].is_ascii_alphabetic()
                || number.is_empty()
                || number.len() > 12
                || !number.bytes().all(|b| b.is_ascii_digit())
                || row
                    .get("identifier")
                    .or_else(|| row.get("linearIdentifier"))
                    .and_then(Value::as_str)
                    != Some(p[2])
            {
                return Err(invalid());
            }
            ("linear", "issue", format!("{} · {}", p[0], p[2]))
        }
        _ => return Err(invalid()),
    };
    Ok(InboxLink {
        worktree: worktree.into(),
        provider,
        kind,
        label,
        url: url.into(),
        state: "linkOnly",
    })
}
fn links(value: &Value, tree: &TreeRow) -> Result<Vec<InboxLink>> {
    if value["worktree"]["id"] != tree.id {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    let mut result = vec![];
    for row in rows(value, "references")? {
        // Other provider types are outside this surface, not GitHub/Linear data.
        if !matches!(row["provider"].as_str(), Some("github" | "linear")) {
            continue;
        }
        let item = link(row, tree.display_name.as_deref().unwrap_or("Worktree"))?;
        if !seen.insert(item.url.clone()) {
            return Err(invalid());
        }
        result.push(item);
    }
    Ok(result)
}
fn actors(value: &Value, tree: &TreeRow) -> Result<ActorCounts> {
    let mut counts = ActorCounts::default();
    let mut seen = HashSet::new();
    for row in rows(value, "agents")? {
        let key = row["paneKey"]
            .as_str()
            .filter(|s| text_ok(s))
            .ok_or_else(invalid)?;
        if row["worktreeId"] != tree.id
            || row["hostId"] != "local"
            || !seen.insert(key)
            || !matches!(row["kind"].as_str(), Some("chat" | "terminal"))
        {
            return Err(invalid());
        }
        match row["state"].as_str() {
            Some("working") => counts.working += 1,
            Some("blocked") => counts.blocked += 1,
            Some("waiting") => counts.waiting += 1,
            Some("done") => counts.done += 1,
            _ => return Err(invalid()),
        }
    }
    Ok(counts)
}
impl Service {
    pub fn inbox_project_path(&mut self, handle: &str) -> Result<String> {
        let repo = self
            .projects
            .iter()
            .find(|(p, _)| p.handle == handle)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        self.read_trees(&repo)?; // Revalidate retained native registration before transport.
        Ok(repo.path)
    }

    pub fn project_inbox(&mut self, handle: &str) -> Result<ProjectInbox> {
        let repo = self
            .projects
            .iter()
            .find(|(p, _)| p.handle == handle)
            .map(|(_, row)| row.clone())
            .ok_or_else(stale)?;
        let trees = self.read_trees(&repo)?;
        if trees.len() > MAX_TREES {
            return Err(invalid());
        }
        let mut snapshot = ProjectInbox {
            links: vec![],
            links_unavailable: 0,
            actors: ActorCounts::default(),
            actors_unavailable: 0,
            worktrees: trees.len(),
        };
        for tree in trees {
            let identity = tree.identity.as_ref().ok_or_else(invalid)?.key.clone();
            match self
                .call(Operation::DailyList(
                    daily::Kind::Reference,
                    identity.clone(),
                ))
                .and_then(|b| decode::<Value>(&b))
                .and_then(|v| links(&v, &tree))
            {
                Ok(items) => snapshot.links.extend(items),
                Err(_) => snapshot.links_unavailable += 1,
            }
            if snapshot.links.len() > MAX_LINKS {
                return Err(invalid());
            }
            match self
                .call(Operation::DailyList(daily::Kind::Agent, identity))
                .and_then(|b| decode::<Value>(&b))
                .and_then(|v| actors(&v, &tree))
            {
                Ok(c) => {
                    snapshot.actors.working += c.working;
                    snapshot.actors.blocked += c.blocked;
                    snapshot.actors.waiting += c.waiting;
                    snapshot.actors.done += c.done;
                }
                Err(_) => snapshot.actors_unavailable += 1,
            }
        }
        Ok(snapshot)
    }
}
