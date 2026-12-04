//! App-owned login lifetime, independent of the GUI and credential transport.

use std::sync::{Arc, Mutex};

use crate::account_authority::LoginPort;
use crate::authority_client::AuthorityClient;
use crate::error::Result;
use crate::login::{
    LoginAccountBinding, LoginBrowserMode, LoginHandle, LoginStartRequest, LoginStatus,
};
use crate::login_ipc::LoginIpcStatus;

fn in_process_status(service: &dyn LoginPort, status: LoginStatus) -> Result<LoginIpcStatus> {
    let authorization = service.authorization(&status.handle, &status.binding)?;
    Ok(LoginIpcStatus {
        status,
        authorization,
    })
}

#[derive(Clone)]
pub(crate) enum LoginBackend {
    InProcess(Arc<dyn LoginPort>),
    Remote(AuthorityClient),
}

/// One app-owned login service for the desktop process lifetime.
#[derive(Clone)]
pub(crate) struct ManagedLoginService {
    backend: Arc<Mutex<Option<LoginBackend>>>,
    load: Arc<dyn Fn() -> Result<LoginBackend> + Send + Sync>,
}

impl ManagedLoginService {
    #[cfg(test)]
    pub(crate) fn new(backend: LoginBackend) -> Self {
        Self {
            backend: Arc::new(Mutex::new(Some(backend))),
            load: Arc::new(|| unreachable!("fixed login backend")),
        }
    }

    pub(crate) fn with_loader(
        load: impl Fn() -> Result<LoginBackend> + Send + Sync + 'static,
    ) -> Self {
        Self {
            backend: Arc::new(Mutex::new(None)),
            load: Arc::new(load),
        }
    }

    fn backend(&self) -> Result<LoginBackend> {
        let mut backend = self.backend.lock().map_err(|_| {
            crate::authority_client::unavailable("unavailable", "login service lock unavailable")
        })?;
        if backend.is_none() {
            // Failed resolution leaves the same app-owned service recoverable.
            // Once selected this backend is retained, including for lost start
            // replies, idempotency keys, status, cancel and browser actions.
            *backend = Some((self.load)()?);
        }
        Ok(backend.as_ref().expect("login backend").clone())
    }

    pub(crate) fn start(&self, request: LoginStartRequest) -> Result<LoginIpcStatus> {
        match &self.backend()? {
            LoginBackend::InProcess(service) => {
                let mode = if matches!(
                    request.provider_id.as_str(),
                    "gemini-cli" | "codex-cli" | "grok-cli" | "cursor"
                ) {
                    LoginBrowserMode::CallerManaged
                } else {
                    LoginBrowserMode::Automatic
                };
                let status = service.start_with_browser_mode(request, mode)?;
                in_process_status(service.as_ref(), status)
            }
            LoginBackend::Remote(client) => client.login_start(request),
        }
    }

    pub(crate) fn status(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> Result<LoginIpcStatus> {
        match &self.backend()? {
            LoginBackend::InProcess(service) => {
                in_process_status(service.as_ref(), service.status(handle, binding)?)
            }
            LoginBackend::Remote(client) => client.login_status(handle, binding),
        }
    }

    pub(crate) fn cancel(
        &self,
        handle: &LoginHandle,
        binding: &LoginAccountBinding,
    ) -> Result<LoginIpcStatus> {
        match &self.backend()? {
            LoginBackend::InProcess(service) => {
                in_process_status(service.as_ref(), service.cancel(handle, binding)?)
            }
            LoginBackend::Remote(client) => client.login_cancel(handle, binding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::LoginState;
    use crate::model::AuthKind;

    #[test]
    fn lazy_login_recovers_without_rebinding_pending_start_or_known_handles() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct InertLogin {
            calls: Mutex<Vec<&'static str>>,
            status: LoginStatus,
        }
        impl LoginPort for InertLogin {
            fn start_with_browser_mode(
                &self,
                request: LoginStartRequest,
                _: LoginBrowserMode,
            ) -> Result<LoginStatus> {
                self.start(request)
            }
            fn start(&self, request: LoginStartRequest) -> Result<LoginStatus> {
                assert_eq!(request.idempotency_key, "retained-key");
                let mut calls = self.calls.lock().unwrap();
                calls.push("start");
                if calls.len() == 1 {
                    return Err(crate::authority_client::unavailable(
                        "unavailable",
                        "reply lost",
                    ));
                }
                Ok(self.status.clone())
            }
            fn status(
                &self,
                handle: &LoginHandle,
                binding: &LoginAccountBinding,
            ) -> Result<LoginStatus> {
                assert_eq!(handle, &self.status.handle);
                assert_eq!(binding, &self.status.binding);
                self.calls.lock().unwrap().push("status");
                Ok(self.status.clone())
            }
            fn cancel(
                &self,
                handle: &LoginHandle,
                binding: &LoginAccountBinding,
            ) -> Result<LoginStatus> {
                self.status(handle, binding)
            }
        }
        let port = Arc::new(InertLogin {
            calls: Mutex::new(Vec::new()),
            status: LoginStatus {
                handle: serde_json::from_value(serde_json::json!("original-handle")).unwrap(),
                binding: LoginAccountBinding {
                    provider_id: "gemini-cli".into(),
                    account_id: "work".into(),
                    account_incarnation: "original-incarnation".into(),
                },
                state: LoginState::WaitingForUser,
                failure_reason: None,
            },
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let original = port.clone();
        let service = ManagedLoginService::with_loader(move || {
            match observed.fetch_add(1, Ordering::SeqCst) {
                0 => Err(crate::authority_client::unavailable(
                    "setup-required",
                    "missing record",
                )),
                1 => Ok(LoginBackend::InProcess(original.clone())),
                _ => panic!("must never bind pending login to replacement backend"),
            }
        });
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let request = LoginStartRequest {
            provider_id: "gemini-cli".into(),
            account_id: "work".into(),
            label: "Work".into(),
            auth_kind: AuthKind::OAuth,
            idempotency_key: "retained-key".into(),
        };
        assert!(service.start(request.clone()).is_err());
        assert!(service.start(request.clone()).is_err());
        let status = service.clone().start(request).unwrap();
        service.status(&status.handle, &status.binding).unwrap();
        service
            .clone()
            .cancel(&status.handle, &status.binding)
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            *port.calls.lock().unwrap(),
            vec!["start", "start", "status", "status"]
        );
    }
}
