//! Typed native entrypoints. Blocking CLI work stays off the webview thread.
use crate::workbench::{
    Connection, DailyAction, DailyResult, DailySnapshot, EnterAction, Handoff,
    ManagementDestination, ManagementHandoff, Project, ProjectInbox, RuntimeChoice, Service,
    WorkbenchError, WorkbenchState, Worktree,
};

async fn perform<T: Send + 'static>(
    state: WorkbenchState,
    action: impl FnOnce(&mut Service) -> Result<T, WorkbenchError> + Send + 'static,
) -> Result<T, WorkbenchError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut service = state.0.lock().map_err(|_| {
            super::workbench::error("unavailable", "Workbench is unavailable. Restart MARS.")
        })?;
        action(&mut service)
    })
    .await
    .map_err(|_| {
        super::workbench::error("unavailable", "Workbench could not complete this request.")
    })?
}

#[tauri::command]
pub async fn workbench_management(
    state: tauri::State<'_, WorkbenchState>,
    worktree_handle: String,
    destination: ManagementDestination,
) -> Result<ManagementHandoff, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.management(&worktree_handle, destination)
    })
    .await
}

#[tauri::command]
pub async fn workbench_daily(
    state: tauri::State<'_, WorkbenchState>,
    worktree_handle: String,
) -> Result<DailySnapshot, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.daily(&worktree_handle)
    })
    .await
}

#[tauri::command]
pub async fn workbench_daily_action(
    state: tauri::State<'_, WorkbenchState>,
    worktree_handle: String,
    action: DailyAction,
    surface_handle: Option<String>,
) -> Result<DailyResult, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.daily_action(&worktree_handle, action, surface_handle.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn workbench_runtimes(
    state: tauri::State<'_, WorkbenchState>,
) -> Result<Vec<RuntimeChoice>, WorkbenchError> {
    perform(state.inner().clone(), |service| Ok(service.runtimes())).await
}
#[tauri::command]
pub async fn workbench_connect(
    state: tauri::State<'_, WorkbenchState>,
    runtime_id: String,
    action: Option<EnterAction>,
) -> Result<Connection, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        match action.unwrap_or_default() {
            EnterAction::Activate => service.connect(&runtime_id),
            action => service.connect_action(&runtime_id, action),
        }
    })
    .await
}
#[tauri::command]
pub async fn workbench_projects(
    state: tauri::State<'_, WorkbenchState>,
) -> Result<Vec<Project>, WorkbenchError> {
    perform(state.inner().clone(), Service::projects).await
}
#[tauri::command]
pub async fn workbench_worktrees(
    state: tauri::State<'_, WorkbenchState>,
    project_handle: String,
) -> Result<Vec<Worktree>, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.worktrees(&project_handle)
    })
    .await
}
#[tauri::command]
pub async fn workbench_enter(
    state: tauri::State<'_, WorkbenchState>,
    worktree_handle: String,
    action: Option<EnterAction>,
) -> Result<Handoff, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        match action.unwrap_or_default() {
            EnterAction::Activate => service.enter(&worktree_handle),
            action => service.enter_action(&worktree_handle, action),
        }
    })
    .await
}

#[tauri::command]
pub async fn workbench_inbox(
    state: tauri::State<'_, WorkbenchState>,
    project_handle: String,
) -> Result<ProjectInbox, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.project_inbox(&project_handle)
    })
    .await
}

#[derive(serde::Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum InboxAction {
    Scan {},
    Revision {
        observation_id: String,
        request_id: String,
        binding: crate::session_routes::SessionBinding,
    },
}

#[tauri::command]
pub async fn workbench_inbox_workflow(
    state: tauri::State<'_, WorkbenchState>,
    sessions: tauri::State<'_, crate::session_routes::SessionState>,
    project_handle: String,
    route: crate::session_routes::RouteHandle,
    action: InboxAction,
) -> Result<crate::session_client::SessionResponse, crate::session_client::SessionError> {
    let project_path = perform(state.inner().clone(), move |service| {
        service.inbox_project_path(&project_handle)
    })
    .await
    .map_err(|_| {
        crate::session_client::failure(
            "stale_project",
            "Project registration changed; refresh Workbench.",
            false,
        )
    })?;
    use crate::session_client::SessionRequest;
    let (request, binding) = match action {
        InboxAction::Scan {} => (SessionRequest::InboxScan { project_path }, None),
        InboxAction::Revision {
            observation_id,
            request_id,
            binding,
        } => (
            SessionRequest::InboxRevision {
                project_path,
                observation_id,
                request_id,
            },
            Some(binding),
        ),
    };
    let sessions = sessions.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        crate::session_client::exchange(request, Some(route), binding, &sessions)
    })
    .await
    .map_err(|_| {
        crate::session_client::failure(
            "transport_failed",
            "Inbox transport failed; reconnect with the original request.",
            true,
        )
    })?
}
