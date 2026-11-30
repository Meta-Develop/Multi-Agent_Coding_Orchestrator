//! Native custody of session routes. Discovery never executes a guest command.
#[cfg(any(windows, test))]
use crate::session_client::capture;
use crate::session_client::{failure, ssh_program, SessionError, SSH_ARGS};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
#[cfg(any(windows, test))]
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
#[cfg(any(windows, test))]
use std::time::Duration;

#[cfg(any(windows, test))]
const WSL_LIST: &[&str] = &["--list", "--quiet"];
#[cfg(any(windows, test))]
const MAX_LIST: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Identity {
    Ssh,
    Wsl { distribution: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Execution {
    pub(crate) identity: Identity,
    executable: PathBuf,
}
impl Execution {
    pub(crate) fn is_ssh(&self) -> bool {
        matches!(self.identity, Identity::Ssh)
    }
    pub(crate) fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        match &self.identity {
            Identity::Ssh => {
                command.args(SSH_ARGS);
            }
            Identity::Wsl { distribution } => {
                crate::session_prepared::wsl_command(&mut command, distribution);
            }
        }
        command
    }
    pub(crate) fn setup_command(&self) -> Result<Command, SessionError> {
        if self.is_ssh() {
            return Err(failure(
                "setup_route_required",
                "Choose an installed WSL distribution for setup.",
                false,
            ));
        }
        let mut command = self.command();
        command.arg("prepare");
        Ok(command)
    }
    fn label(&self) -> String {
        match &self.identity {
            Identity::Ssh => "Remote SSH · maco-workbench".into(),
            Identity::Wsl { distribution } => format!("Local WSL · {distribution}"),
        }
    }
}
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionBinding {
    pub route: Identity,
    pub service_id: String,
}
impl SessionBinding {
    pub(crate) fn valid(&self) -> bool {
        crate::session_client::service_id(&self.service_id)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteHandle {
    pub handle: String,
}
#[derive(Serialize)]
pub struct RouteChoice {
    pub route: RouteHandle,
    pub label: String,
    pub setup_available: bool,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Available,
    Unavailable,
    NotConfigured,
}
#[derive(Serialize)]
pub struct RouteDiscovery {
    pub routes: Vec<RouteChoice>,
    pub selected: Option<RouteHandle>,
    pub local: Availability,
    pub remote: Availability,
}
struct Snapshot {
    executions: Vec<Execution>,
    local: Availability,
    remote: Availability,
}
trait Discovery: Send + Sync {
    fn snapshot(&self) -> Snapshot;
}
struct SystemDiscovery;
impl Discovery for SystemDiscovery {
    fn snapshot(&self) -> Snapshot {
        let mut executions = Vec::new();
        let remote = match ssh_program() {
            Ok(executable) if executable.is_file() => {
                executions.push(Execution {
                    identity: Identity::Ssh,
                    executable,
                });
                Availability::Available
            }
            _ => Availability::Unavailable,
        };
        let local = match registered_distributions() {
            Ok((executable, names)) => {
                let availability = if names.is_empty() {
                    Availability::NotConfigured
                } else {
                    Availability::Available
                };
                executions.extend(names.into_iter().map(|distribution| Execution {
                    identity: Identity::Wsl { distribution },
                    executable: executable.clone(),
                }));
                availability
            }
            Err(_) => Availability::Unavailable,
        };
        Snapshot {
            executions,
            local,
            remote,
        }
    }
}

#[cfg(windows)]
fn registered_distributions() -> Result<(PathBuf, Vec<String>), SessionError> {
    // Reuse the existing account transport's Win32 system-directory resolver.
    // Never consult PATH, renderer paths, registry guesses, or the online catalog.
    let path = crate::authority_client::system_wsl_path().map_err(|_| unavailable())?;
    if !path.is_file() {
        return Err(unavailable());
    }
    let output = capture(list_command(&path), Vec::new(), Duration::from_secs(5))?;
    Ok((path, parse_listing(output)?))
}
#[cfg(not(windows))]
fn registered_distributions() -> Result<(PathBuf, Vec<String>), SessionError> {
    Err(unavailable())
}
fn unavailable() -> SessionError {
    failure(
        "route_unavailable",
        "This session route is unavailable. Check the existing operator setup.",
        false,
    )
}
#[cfg(any(windows, test))]
fn list_command(path: &std::path::Path) -> Command {
    let mut command = Command::new(path);
    command.args(WSL_LIST);
    command
}
#[cfg(any(windows, test))]
fn parse_listing(output: crate::session_client::Captured) -> Result<Vec<String>, SessionError> {
    if output.exit != Some(0) {
        return Err(unavailable());
    }
    parse_distributions(&output.stdout)
}
#[cfg(any(windows, test))]
fn valid_distribution(name: &str) -> bool {
    !name.is_empty()
        && name.encode_utf16().count() <= 256
        && !name.starts_with('-')
        && name.trim() == name
        && name
            .chars()
            .all(|c| !c.is_control() && !"\\/:*?\"<>|".contains(c))
}
#[cfg(any(windows, test))]
fn parse_distributions(bytes: &[u8]) -> Result<Vec<String>, SessionError> {
    if bytes.len() > MAX_LIST {
        return Err(unavailable());
    }
    // wsl.exe normally emits UTF-16LE to a pipe, including on localized Windows.
    // Accept strict UTF-8 too; never strip NULs or decode lossy/truncated output.
    let big_endian = bytes.starts_with(&[0xfe, 0xff]);
    let text = if big_endian || bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
        let bytes = bytes
            .strip_prefix(&[0xff, 0xfe])
            .or_else(|| bytes.strip_prefix(&[0xfe, 0xff]))
            .unwrap_or(bytes);
        if !bytes.len().is_multiple_of(2) {
            return Err(unavailable());
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|b| {
                if big_endian {
                    u16::from_be_bytes([b[0], b[1]])
                } else {
                    u16::from_le_bytes([b[0], b[1]])
                }
            })
            .collect();
        String::from_utf16(&units).map_err(|_| unavailable())?
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| unavailable())?
            .trim_start_matches('\u{feff}')
            .to_owned()
    };
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if !valid_distribution(line) || !seen.insert(line.to_owned()) || names.len() >= 256 {
            return Err(unavailable());
        }
        names.push(line.to_owned());
    }
    Ok(names)
}

struct Registry {
    entries: Vec<(RouteHandle, Execution)>,
    remembered: Option<Identity>,
    preference_loaded: bool,
    sequence: u64,
    nonce: RandomState,
}
#[derive(Clone)]
pub struct SessionState {
    registry: Arc<Mutex<Registry>>,
    discovery: Arc<dyn Discovery>,
    preference: Option<PathBuf>,
}
impl Default for SessionState {
    fn default() -> Self {
        let preference =
            crate::paths::project_dirs().map(|dirs| dirs.data_dir().join("sessions-route.json"));
        Self::new(Arc::new(SystemDiscovery), preference)
    }
}
impl SessionState {
    fn new(discovery: Arc<dyn Discovery>, preference: Option<PathBuf>) -> Self {
        Self {
            registry: Arc::new(Mutex::new(Registry {
                entries: Vec::new(),
                remembered: None,
                preference_loaded: false,
                sequence: 0,
                nonce: RandomState::new(),
            })),
            discovery,
            preference,
        }
    }
}
fn stale() -> SessionError {
    failure("stale_route", "Choose an available session route and connect again. The previous route is unavailable or expired.", false)
}
impl SessionState {
    pub fn discover(&self) -> Result<RouteDiscovery, SessionError> {
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        if !registry.preference_loaded {
            registry.remembered = self.preference.as_ref().and_then(|path| {
                let metadata = std::fs::symlink_metadata(path).ok()?;
                if !metadata.is_file() || metadata.len() > 4096 {
                    return None;
                }
                let file = std::fs::File::open(path).ok()?;
                let bytes = crate::session_client::read_capped(file, 4096).ok()?;
                serde_json::from_slice(&bytes).ok()
            });
            registry.preference_loaded = true;
        }
        let snapshot = self.discovery.snapshot();
        let previous = std::mem::take(&mut registry.entries);
        let mut routes = Vec::new();
        let mut selected = None;
        for execution in snapshot.executions {
            // Preserve handles for unchanged choices across overlapping discovery
            // effects; a removed/replaced execution never retains its old handle.
            let route = if let Some((route, _)) = previous.iter().find(|(_, e)| e == &execution) {
                route.clone()
            } else {
                registry.sequence += 1;
                let mut hash = registry.nonce.build_hasher();
                hash.write_u64(registry.sequence);
                RouteHandle {
                    handle: format!("session-{:016x}", hash.finish()),
                }
            };
            if registry.remembered.as_ref() == Some(&execution.identity) {
                selected = Some(route.clone());
            }
            routes.push(RouteChoice {
                route: route.clone(),
                label: execution.label(),
                setup_available: !execution.is_ssh(),
            });
            registry.entries.push((route, execution));
        }
        if selected.is_none() {
            registry.remembered = None;
        }
        Ok(RouteDiscovery {
            routes,
            selected,
            local: snapshot.local,
            remote: snapshot.remote,
        })
    }
    pub(crate) fn resolve(&self, route: Option<&RouteHandle>) -> Result<Execution, SessionError> {
        let registry = self.registry.lock().map_err(|_| unavailable())?;
        let route = route.ok_or_else(stale)?;
        let execution = registry
            .entries
            .iter()
            .find(|(r, _)| r.handle == route.handle)
            .map(|(_, e)| e)
            .ok_or_else(stale)?;
        // Re-list before execution. Removed distributions and changed system paths
        // cannot fall back to the default guest or another executable.
        if !self.discovery.snapshot().executions.contains(execution) {
            return Err(stale());
        }
        Ok(execution.clone())
    }
    pub(crate) fn remember(&self, route: &RouteHandle) -> Result<(), SessionError> {
        let mut registry = self.registry.lock().map_err(|_| unavailable())?;
        let identity = registry
            .entries
            .iter()
            .find(|(r, _)| r.handle == route.handle)
            .map(|(_, e)| e.identity.clone())
            .ok_or_else(|| failure("route_storage", "The route changed during the completed exchange. Preserve the original request and reconnect to the same installation.", true))?;
        if let Some(path) = &self.preference {
            let save = || -> Result<(), crate::error::Error> {
                crate::fsx::create_dir_all_private(path.parent().expect("preference parent"))?;
                let bytes = serde_json::to_vec(&identity).expect("serializable route identity");
                crate::fsx::write_atomic(path, &bytes)
            };
            save().map_err(|_| failure("route_storage", "The exchange completed but its route could not be remembered. Preserve the original request and restore app storage.", true))?;
        }
        registry.remembered = Some(identity);
        Ok(())
    }
}
#[cfg(feature = "desktop")]
#[tauri::command]
pub async fn session_routes(
    state: tauri::State<'_, SessionState>,
) -> Result<RouteDiscovery, SessionError> {
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || state.discover())
        .await
        .map_err(|_| unavailable())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn inbox_scan_binds_and_revision_checks_original_domain_before_dispatch() {
        use crate::session_client::{exchange, SessionRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("fixture-client");
        let marker = temp.path().join("requests");
        let dispatches = temp.path().join("dispatches");
        let identity = temp.path().join("identity");
        let service = format!("s-{}", "a".repeat(64));
        std::fs::write(&identity, &service).unwrap();
        // Only this bounded local fixture is executable. No SSH, GitHub or
        // provider process runs. The service identity gate precedes dispatch.
        std::fs::write(&executable, format!(r#"#!/usr/bin/python3
import json,sys
r=json.load(sys.stdin)
with open({marker:?}, 'a') as f: f.write(json.dumps(r)+'\n')
with open({identity:?}) as f: service=f.read()
body={{'version':1,'ok':True,'service_id':service,'capabilities':{{}}}}
if r.get('expected_service_id',service)!=service:
    body.update(ok=False,error={{'code':'service_mismatch','message':'fixture mismatch'}})
    print(json.dumps(body))
    sys.exit(1)
if r['command']=='inbox_scan':
    body['result']={{'project_path':r['project_path'],'repository':'example/project','items':[]}}
else:
    assert r['command']=='inbox_revision'
    assert r['request_id']==r['observation_id']== 'ci-'+'1'*64
    with open({dispatches:?}, 'a') as f: f.write(r['request_id']+'\n')
    body['result']={{'project_path':r['project_path'],'observation_id':r['observation_id'],'state':'submitted_unconfirmed',
        'run':{{'run_id':'wb-'+'2'*32,'kind':'task','attempt':1,'state':'running','terminal':False,'maco':{{'available':False}}}}}}
print(json.dumps(body))
"#, marker = marker, identity = identity, dispatches = dispatches)).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = SessionState::new(
            Arc::new(FakeDiscovery(Mutex::new(vec![
                Execution {
                    identity: Identity::Ssh,
                    executable: executable.clone(),
                },
                Execution {
                    identity: Identity::Wsl {
                        distribution: "Foreign Guest".into(),
                    },
                    executable,
                },
            ]))),
            None,
        );
        let routes = state.discover().unwrap();
        let route = Some(routes.routes[0].route.clone());
        let scan = exchange(
            SessionRequest::InboxScan {
                project_path: "/repo".into(),
            },
            route.clone(),
            None,
            &state,
        )
        .unwrap();
        let binding = scan.binding.unwrap();
        assert_eq!(binding.service_id, service);
        let request = || SessionRequest::InboxRevision {
            project_path: "/repo".into(),
            observation_id: format!("ci-{}", "1".repeat(64)),
            request_id: format!("ci-{}", "1".repeat(64)),
        };
        let before = std::fs::read(&marker).unwrap();
        assert_eq!(
            exchange(request(), route.clone(), None, &state)
                .unwrap_err()
                .code,
            "unbound_request"
        );
        assert_eq!(
            exchange(
                request(),
                Some(routes.routes[1].route.clone()),
                Some(binding.clone()),
                &state
            )
            .unwrap_err()
            .code,
            "route_mismatch"
        );
        let mut invalid = binding.clone();
        invalid.service_id = "unsafe".into();
        assert_eq!(
            exchange(request(), route.clone(), Some(invalid), &state)
                .unwrap_err()
                .code,
            "route_mismatch"
        );
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            before,
            "identity refusals must not spawn a client"
        );
        let result = exchange(request(), route.clone(), Some(binding.clone()), &state).unwrap();
        assert_eq!(result.binding, Some(binding.clone()));
        assert_eq!(
            result.inbox_revision.unwrap().state,
            "submitted_unconfirmed"
        );
        let dispatched = std::fs::read(&dispatches).unwrap();
        std::fs::write(&identity, format!("s-{}", "b".repeat(64))).unwrap();
        let error = exchange(request(), route, Some(binding), &state).unwrap_err();
        assert_eq!(error.code, "service_mismatch");
        assert!(!error.ambiguous);
        assert_eq!(
            std::fs::read(dispatches).unwrap(),
            dispatched,
            "a changed service must not dispatch the revision"
        );
        let requests = std::fs::read_to_string(marker).unwrap();
        let requests: Vec<serde_json::Value> = requests
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(requests[0].get("expected_service_id").is_none());
        assert_eq!(requests[1]["expected_service_id"], service);
        assert_eq!(
            requests[1], requests[2],
            "reconciliation preserves every original request field"
        );
    }

    #[cfg(unix)]
    #[test]
    fn actual_exchange_checks_original_route_and_keeps_service_result_on_preference_refusal() {
        use crate::session_client::{exchange, SessionRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("client");
        let marker = temp.path().join("requests");
        let id = "wb-0123456789abcdef0123456789abcdef";
        let service = format!("s-{}", "a".repeat(64));
        let body = serde_json::json!({"version":1,"ok":true,"service_id":service,"capabilities":{},
            "result":{"run_id":id,"kind":"task","attempt":1,"state":"running","terminal":false,
                "maco":{"available":false}, "persistence":{"saved":false,"stage":"enrichment","error":"disk_full","execution_saved":true}}});
        std::fs::write(&executable, format!("#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\nopen({:?},'a').write(json.dumps(r)+'\\n')\nbody=json.loads({:?})\nif r['command']=='list': body['result']={{'runs':[],'next_after':None}}\nelse: assert r['expected_service_id']==body['service_id']\nprint(json.dumps(body))\n", marker.to_str().unwrap(), body.to_string())).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let discovery = Arc::new(FakeDiscovery(Mutex::new(vec![
            Execution {
                identity: Identity::Ssh,
                executable: executable.clone(),
            },
            Execution {
                identity: Identity::Wsl {
                    distribution: "Different Guest".into(),
                },
                executable,
            },
        ])));
        // A regular file used as a parent reliably refuses preference writes.
        let blocker = temp.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let state = SessionState::new(discovery, Some(blocker.join("preference")));
        let routes = state.discover().unwrap();
        let route = Some(routes.routes[0].route.clone());
        let list = exchange(
            SessionRequest::List {
                after: None,
                limit: Some(1),
            },
            route.clone(),
            None,
            &state,
        )
        .unwrap();
        let binding = list.binding.unwrap();
        let request = || SessionRequest::Start {
            request_id: "uncertain".into(),
            task: Some("exact goal".into()),
            scope: None,
            issue: None,
        };
        let result = exchange(request(), route.clone(), Some(binding.clone()), &state).unwrap();
        assert!(!result.route_preference_saved);
        assert_eq!(result.runs[0].run_id, id);
        assert!(result.runs[0].persistence.is_some());
        let before = std::fs::read(&marker).unwrap();
        assert_eq!(
            exchange(
                request(),
                Some(routes.routes[1].route.clone()),
                Some(binding),
                &state
            )
            .unwrap_err()
            .code,
            "route_mismatch"
        );
        assert_eq!(
            exchange(request(), route, None, &state).unwrap_err().code,
            "unbound_request"
        );
        assert_eq!(
            std::fs::read(marker).unwrap(),
            before,
            "no client spawned for an unbound or different route replay"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_route_previews_confirms_and_lists_real_prepared_service_without_accounts() {
        use crate::session_client::{exchange, SessionRequest};
        use crate::session_prepared::{exchange as setup, SetupRequest};
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("project with spaces");
        let home = temp.path().join("home");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let maco = bin.join("maco");
        std::fs::write(&maco, b"#!/bin/sh\nexit 91\n").unwrap();
        std::fs::set_permissions(&maco, std::fs::Permissions::from_mode(0o700)).unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/Example/Project.git",
            ],
        ] {
            let mut git = Command::new("/usr/bin/git");
            if repo.exists() {
                git.arg("-C").arg(&repo);
            }
            git.args(args);
            if !repo.exists() {
                git.arg(&repo);
            }
            assert!(git.status().unwrap().success());
        }
        let executable = temp.path().join("wsl-fixture");
        std::fs::write(
            &executable,
            include_str!("../../../scripts/tests/fixtures/prepared_route.py"),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let discovery = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Fixture Linux".into(),
            },
            executable,
        }])));
        let state = SessionState::new(discovery.clone(), Some(temp.path().join("route.json")));
        let choices = state.discover().unwrap();
        let route = choices.routes[0].route.clone();
        let policy = temp.path().join("validation.json");
        std::fs::write(&policy, br#"{"version":1,"commands":["false"]}"#).unwrap();
        std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut request = SetupRequest {
            repo: repo.to_str().unwrap().into(),
            github_repo: "Example/Project".into(),
            confirm: None,
            maco: Some(maco.to_str().unwrap().into()),
            validation_policy: Some(policy.to_str().unwrap().into()),
            apply_branch: Some("workbench/integration".into()),
            inbox_project_root: Some(r"C:\Projects\Project".into()),
        };
        let preview = setup(request.clone(), route.clone(), &state).unwrap();
        assert_eq!(preview.maco, request.maco.clone().unwrap());
        assert_eq!(preview.validation_policy, request.validation_policy);
        assert_eq!(preview.apply_branch, request.apply_branch);
        assert_eq!(preview.inbox_project_root, request.inbox_project_root);
        let prepared_root = home.join(".local/share/maco/workbench");
        assert!(!prepared_root.exists(), "preview must not install");
        assert!(
            !temp.path().join("route.json").exists(),
            "setup cannot change the active preference"
        );
        request.confirm = Some(preview.preview_id.clone());
        let confirmed = setup(request.clone(), route.clone(), &state).unwrap();
        assert!(confirmed.writes);
        let binding = confirmed.binding.unwrap();
        let repeated = setup(request.clone(), route.clone(), &state).unwrap();
        assert!(!repeated.writes);
        assert_eq!(repeated.binding.as_ref(), Some(&binding));
        let nonce = std::fs::read(prepared_root.join("state/service-identity.json")).unwrap();
        let list = exchange(
            SessionRequest::List {
                after: None,
                limit: Some(100),
            },
            Some(route.clone()),
            Some(binding.clone()),
            &state,
        )
        .unwrap();
        assert!(list.runs.is_empty());
        assert_eq!(list.binding, Some(binding));
        assert!(list.capabilities.start);
        assert_eq!(
            nonce,
            std::fs::read(prepared_root.join("state/service-identity.json")).unwrap()
        );
        request.confirm = None;
        request.github_repo = "Other/Project".into();
        assert_eq!(
            setup(request.clone(), route.clone(), &state)
                .unwrap_err()
                .code,
            "repository_mismatch"
        );
        let before = std::fs::read(temp.path().join("transport-calls")).unwrap();
        discovery.0.lock().unwrap().clear();
        assert_eq!(
            setup(request, route, &state).unwrap_err().code,
            "stale_route"
        );
        assert_eq!(
            before,
            std::fs::read(temp.path().join("transport-calls")).unwrap()
        );
    }

    #[test]
    fn quiet_list_encoding_is_strict_and_preserves_exact_names() {
        let text = "Guest-Test\r\n研究 Linux (Test); $literal\r\n";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for bytes in [
            text.as_bytes().to_vec(),
            utf16.clone(),
            [vec![255, 254], utf16].concat(),
            [
                vec![254, 255],
                text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            ]
            .concat(),
        ] {
            assert_eq!(
                parse_distributions(&bytes).unwrap(),
                ["Guest-Test", "研究 Linux (Test); $literal"]
            );
        }
        assert!(parse_distributions(b"").unwrap().is_empty());
        for exit in [None, Some(1), Some(255)] {
            assert!(parse_listing(crate::session_client::Captured {
                stdout: b"Localized diagnostic".to_vec(),
                exit
            })
            .is_err());
        }
        for bytes in [
            b"--exec\n".to_vec(),
            b"Guest/other".to_vec(),
            b"Guest\nGuest".to_vec(),
            b"* Guest (Default)".to_vec(),
            vec![255, 254, 0],
            vec![0, 216],
            vec![0; MAX_LIST + 1],
            b" Guest".to_vec(),
            b"Guest\0other".to_vec(),
        ] {
            assert!(parse_distributions(&bytes).is_err(), "{bytes:?}");
        }
    }
    #[test]
    fn exact_list_and_exec_argv_have_no_shell_or_renderer_commands() {
        let execution = Execution {
            identity: Identity::Wsl {
                distribution: "研究 Linux (Test); $literal".into(),
            },
            executable: PathBuf::from("/fixture/system/wsl.exe"),
        };
        let command = execution.command();
        assert_eq!(command.get_program(), "/fixture/system/wsl.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "--distribution",
                "研究 Linux (Test); $literal",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                include_str!("../../../scripts/workbench-wsl.py")
            ]
        );
        assert_eq!(
            list_command(&execution.executable)
                .get_args()
                .collect::<Vec<_>>(),
            WSL_LIST
        );
        assert!(
            serde_json::from_str::<RouteHandle>(r#"{"handle":"x","executable":"other"}"#).is_err()
        );
        assert!(serde_json::from_str::<Identity>(r#"{"kind":"exec","command":"other"}"#).is_err());
    }
    struct FakeDiscovery(Mutex<Vec<Execution>>);
    impl Discovery for FakeDiscovery {
        fn snapshot(&self) -> Snapshot {
            Snapshot {
                executions: self.0.lock().unwrap().clone(),
                local: Availability::NotConfigured,
                remote: Availability::Unavailable,
            }
        }
    }
    #[test]
    fn handles_reject_unknown_stale_removed_and_changed_paths_and_restore_only_resolved_choice() {
        let fake = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        }])));
        let state = SessionState::new(fake.clone(), None);
        assert!(state.resolve(None).is_err());
        assert!(state
            .resolve(Some(&RouteHandle {
                handle: "--exec other".into()
            }))
            .is_err());
        let first = state.discover().unwrap();
        assert!(first.selected.is_none());
        let route = &first.routes[0].route;
        assert!(state.resolve(Some(route)).is_ok());
        state.remember(route).unwrap();
        let second = state.discover().unwrap();
        assert!(second.selected.is_some());
        assert!(state.resolve(Some(route)).is_ok());
        let current = &second.routes[0].route;
        fake.0.lock().unwrap()[0].executable = PathBuf::from("/fixture/changed.exe");
        assert!(state.resolve(Some(current)).is_err());
        fake.0.lock().unwrap().clear();
        assert!(state.resolve(Some(current)).is_err());
        let empty = state.discover().unwrap();
        assert!(empty.routes.is_empty());
        assert!(empty.selected.is_none());
        assert_eq!(empty.local, Availability::NotConfigured);
        assert_eq!(empty.remote, Availability::Unavailable);
        assert!(state.resolve(Some(current)).is_err());
        fake.0.lock().unwrap().push(Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        });
        let replacement = state.discover().unwrap();
        assert_ne!(replacement.routes[0].route.handle, current.handle);
        assert!(state.resolve(Some(current)).is_err());
    }
    #[test]
    fn native_preference_reopens_only_when_it_resolves_and_never_restores_old_handles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("selection.json");
        let fake = Arc::new(FakeDiscovery(Mutex::new(vec![Execution {
            identity: Identity::Wsl {
                distribution: "Guest-Test".into(),
            },
            executable: PathBuf::from("/fixture/wsl.exe"),
        }])));
        let state = SessionState::new(fake.clone(), Some(path.clone()));
        let first = state.discover().unwrap();
        let old = first.routes[0].route.clone();
        state.remember(&old).unwrap();
        let reopened = SessionState::new(fake.clone(), Some(path.clone()));
        assert!(reopened.resolve(Some(&old)).is_err());
        assert!(reopened.discover().unwrap().selected.is_some());
        fake.0.lock().unwrap().clear();
        assert!(SessionState::new(fake.clone(), Some(path.clone()))
            .discover()
            .unwrap()
            .selected
            .is_none());
        std::fs::write(&path, br#"{"kind":"exec","executable":"other"}"#).unwrap();
        fake.0.lock().unwrap().push(Execution {
            identity: Identity::Ssh,
            executable: PathBuf::from("/fixture/ssh"),
        });
        assert!(SessionState::new(fake, Some(path))
            .discover()
            .unwrap()
            .selected
            .is_none());
    }
    #[cfg(unix)]
    #[test]
    fn unavailable_and_malformed_discovery_are_bounded_without_guest_execution() {
        assert!(capture(
            Command::new("/nonexistent/session-fixture"),
            vec![],
            Duration::from_millis(100)
        )
        .is_err());
        let mut command = Command::new("/usr/bin/python3");
        command.args(["-I", "-c", "import time; time.sleep(10)"]);
        assert_eq!(
            capture(command, vec![], Duration::from_millis(100))
                .unwrap_err()
                .code,
            "timeout"
        );
    }
}
