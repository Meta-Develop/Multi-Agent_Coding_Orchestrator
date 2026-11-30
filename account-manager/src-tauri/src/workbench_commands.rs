//! Typed native entrypoints. Blocking CLI work stays off the webview thread.
use crate::workbench::{
    Connection, EnterAction, Handoff, Project, RuntimeChoice, Service, WorkbenchError,
    WorkbenchState, Worktree,
};

async fn perform<T: Send + 'static>(
    state: WorkbenchState,
    action: impl FnOnce(&mut Service) -> Result<T, WorkbenchError> + Send + 'static,
) -> Result<T, WorkbenchError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut service = state.0.lock().map_err(|_| {
            super::workbench::error("unavailable", "Workbench is unavailable. Restart MACO.")
        })?;
        action(&mut service)
    })
    .await
    .map_err(|_| {
        super::workbench::error("unavailable", "Workbench could not complete this request.")
    })?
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
) -> Result<Connection, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.connect(&runtime_id)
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
