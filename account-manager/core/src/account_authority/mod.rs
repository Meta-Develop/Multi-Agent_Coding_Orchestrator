//! Account authority foundation: incarnation identity, selection revisions,
//! cross-process registry locking, and active-use leases.

mod binding;
#[cfg(target_os = "linux")]
pub(crate) mod catalog_fence;
mod catalog_lease;
mod document;
mod incarnation;
mod launch_operation;
mod lock;
mod observe;
mod operation;
mod protocol;
mod registry;
mod server;
mod socket_path;
mod use_lease;

#[cfg(unix)]
mod peer;

pub mod test_worker;

pub use binding::SelectedAccountBinding;
pub use catalog_lease::ModelCatalogLease;
pub use incarnation::new_account_incarnation;
pub use launch_operation::{LaunchOperationState, LaunchOperationStatus};
pub(crate) use observe::model_has_selectable_efforts;
pub use observe::{
    validate_observed_models, validate_observed_models_for_binding, AccountObserveRequest,
    AccountObserveResult, AuthObservation, CategoryObservation, ModelAccessBasis,
    ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind, ModelsObservation,
    ObservationError, ObservationErrorKind, ObservationOutcome, ObserveCategory, ObservedModel,
    QuotaObservation,
};
pub use operation::{
    canonical_binding_digest, OperationHandle, OperationPrepareIdentity, OperationPrepareRequest,
    PreparedOperation, PreparedOperationState, PreparedOperationStore,
};
pub use protocol::{
    authority_id_for, decode_request, dispatch, map_core_error, AuthorityContext,
    AuthorityResponse, DecodedRequest, ErrorCode, LoginPort, ProtocolBounds, ProtocolFailure,
    ResponseValidationError, ADVERTISED_OPERATIONS, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION, REQUEST_IO_DEADLINE,
};
pub use registry::StoredAccountRegistry;
pub use server::{
    listen, AuthorityListener, AuthorityServerConfig, GeminiLoginPort, ListenError, PeerPolicy,
};
#[cfg(unix)]
pub(crate) use socket_path::reject_owner_and_mode;
pub use socket_path::{resolve_socket_path, SafeSocketPath, SocketPathError};
pub use use_lease::{PendingLoginBinding, PendingLoginLease, SelectedUseLease};
