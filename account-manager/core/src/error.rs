use serde::Serialize;

/// Every error that can cross the Tauri IPC boundary.
///
/// Error values are shown to the user, so a variant must never carry a secret.
/// When wrapping an underlying failure, include the *kind* of thing that failed
/// and a path when it is safe to show, never a credential value.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no adapter is registered for provider `{0}`")]
    UnknownProvider(String),

    #[error("no account is registered with id `{0}`")]
    UnknownAccount(String),

    #[error("no complete account is selected for provider `{0}`")]
    NoSelectedAccount(String),

    #[error("selection for provider `{provider}` is stale")]
    StaleSelection { provider: String },

    #[error("account `{account_id}` no longer matches the requested incarnation")]
    StaleAccount { account_id: String },

    #[error("Account authority {state}: {reason}. Open Settings and retry account authority after the operator configures the genuine managed authority. Dashboard, Workbench and other independent pages remain available.")]
    AccountAuthorityUnavailable { state: &'static str, reason: String },

    #[error("account authority is busy: {reason}")]
    AccountAuthorityBusy { reason: String },

    #[error("`{provider}` is not installed on this machine")]
    ProviderNotInstalled { provider: String },

    #[error("credential store is unavailable: {0}")]
    CredentialStoreUnavailable(String),

    #[error("configuration for `{provider}` could not be read: {reason}")]
    ConfigRead { provider: String, reason: String },

    #[error("configuration for `{provider}` could not be written: {reason}")]
    ConfigWrite { provider: String, reason: String },

    #[error("this adapter does not implement `{0}` yet")]
    NotImplemented(&'static str),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Serialize for Error {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if let Self::AccountAuthorityUnavailable { state, .. } = self {
            use serde::ser::SerializeStruct;
            let mut value = serializer.serialize_struct("AccountAuthorityUnavailable", 3)?;
            value.serialize_field("code", "account-authority-unavailable")?;
            value.serialize_field("state", state)?;
            value.serialize_field("message", &self.to_string())?;
            value.end()
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}
