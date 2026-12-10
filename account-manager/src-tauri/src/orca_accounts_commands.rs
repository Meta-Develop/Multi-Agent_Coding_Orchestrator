//! Fixed account IPC; all CLI calls run on the blocking pool under one mutex.
use crate::{
    orca_accounts::{Listing, OrcaAccountsState, Provider, RemovalReview, Service, SignInOpened},
    workbench::{error, RuntimeChoice, WorkbenchError},
};

async fn perform<T: Send + 'static>(
    state: OrcaAccountsState,
    action: impl FnOnce(&mut Service) -> Result<T, WorkbenchError> + Send + 'static,
) -> Result<T, WorkbenchError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut service = state.0.lock().map_err(|_| {
            error(
                "unavailable",
                "Orca accounts are unavailable. Restart MARS.",
            )
        })?;
        action(&mut service)
    })
    .await
    .map_err(|_| {
        error(
            "unavailable",
            "Orca accounts could not complete this request.",
        )
    })?
}
#[tauri::command]
pub async fn orca_accounts_runtimes(
    state: tauri::State<'_, OrcaAccountsState>,
) -> Result<Vec<RuntimeChoice>, WorkbenchError> {
    perform(state.inner().clone(), |service| Ok(service.runtimes())).await
}
#[tauri::command]
pub async fn orca_accounts_list(
    state: tauri::State<'_, OrcaAccountsState>,
    runtime_id: String,
    provider: Provider,
) -> Result<Listing, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.list(&runtime_id, provider)
    })
    .await
}
#[tauri::command]
pub async fn orca_accounts_select(
    state: tauri::State<'_, OrcaAccountsState>,
    account_handle: String,
) -> Result<Listing, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.select(&account_handle)
    })
    .await
}

#[tauri::command]
pub async fn orca_accounts_invalidate(
    state: tauri::State<'_, OrcaAccountsState>,
) -> Result<(), WorkbenchError> {
    perform(state.inner().clone(), |service| {
        service.invalidate();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn orca_accounts_review_removal(
    state: tauri::State<'_, OrcaAccountsState>,
    account_handle: String,
) -> Result<RemovalReview, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.review_removal(&account_handle)
    })
    .await
}

#[tauri::command]
pub async fn orca_accounts_remove(
    state: tauri::State<'_, OrcaAccountsState>,
    confirmation_handle: String,
    runtime_id: String,
    provider: Provider,
) -> Result<Listing, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.remove(&confirmation_handle, &runtime_id, provider)
    })
    .await
}

/// Opens only a fixed provider's vendor-owned UI after an explicit user click.
#[tauri::command]
pub async fn orca_accounts_open_sign_in(
    state: tauri::State<'_, OrcaAccountsState>,
    runtime_id: String,
    provider: Provider,
) -> Result<SignInOpened, WorkbenchError> {
    perform(state.inner().clone(), move |service| {
        service.open_sign_in(&runtime_id, provider)
    })
    .await
}
