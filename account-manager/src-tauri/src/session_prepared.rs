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
use crate::session_routes::{Identity, RouteHandle, SessionBinding, SessionState};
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
        linux_path(&self.repo)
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
    if !request.valid() {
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
            "installed_maco_required" => ("installed_maco_required", "Select an existing absolute physical executable named maco, for example /nix/store/.../bin/maco, or use an existing supported fixed location. Setup does not install, relink or search PATH."),
            "symlink_refused" | "unsafe_executable" => ("installed_path_required", "Select the absolute physical installed maco executable (for example /nix/store/.../bin/maco). Symlink paths and ancestors are refused; setup does not resolve or relink them."),
            "native_unsupported" => ("native_unsupported", "The selected installation does not advertise the required supervise run and machine-global contract in its live help. Select a compatible existing physical maco executable; setup cannot install or upgrade it."),
            "invalid_config" => ("invalid_config", "Review the existing trusted validation JSON policy, explicit workbench/<branch> target and absolute Windows Inbox coordinate. Setup executes no validation commands."),
            "existing_config_requires_selection" => ("existing_config_requires_selection", "The installed configuration needs explicit operator selection. Preserve it and use the documented first-party package preparation command."),
            "operator_required" => ("operator_required", "Use the existing non-root Linux operator in the chosen WSL distribution."),
            "persistence_unavailable" | "user_manager_unavailable" | "prerequisite_failed" | "prerequisite_unavailable" | "path_missing" => ("setup_prerequisite", "Setup needs an existing compatible MACO, fixed distro tools, private runtime directory, systemd user manager and Linger=yes. No prerequisite was installed or changed."),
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
    let bytes = input(&request)?;
    let execution = state.resolve(Some(&route))?;
    let command = execution.setup_command()?;
    let output = capture(command, bytes, Duration::from_secs(90))?;
    // Setup never changes or remembers the active route. The first real list
    // verifies the confirmed service domain through normal session exchange.
    decode(&output.stdout, output.exit, &request, execution.identity)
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
}
