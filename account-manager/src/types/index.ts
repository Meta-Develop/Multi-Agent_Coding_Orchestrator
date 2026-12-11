/**
 * Shared domain types.
 *
 * These mirror the Rust types in `src-tauri/src/model.rs`. Any change here must
 * be made on both sides; see `docs/ARCHITECTURE.md` for the contract.
 */

/** Stable identifier for a managed agent tool, e.g. `claude-code`. */
export type ProviderId = string

/** How an account authenticates against its vendor. */
export type AuthKind = 'oauth' | 'api-key' | 'unknown'

/** Whether the local tool for a provider was detected on this machine. */
export type InstallState = 'installed' | 'not-installed' | 'unknown'

/** An account/tool operation an adapter actually implements. */
export type ProviderCapability =
  'add-account' | 'switch-account' | 'delete-account' | 'launch-tool'

export interface ProviderDescriptor {
  id: ProviderId
  displayName: string
  vendor: string
  authKinds: AuthKind[]
  /** Human-readable adapter maturity, surfaced in the Providers page. */
  maturity: 'planned' | 'experimental' | 'supported'
  installState: InstallState
  /**
   * Account/tool operations this adapter will honour. The Accounts page must not offer a
   * button that is missing here (NFR-8). `maturity` does not answer that.
   */
  capabilities: ProviderCapability[]
}

export interface Account {
  /** Stable id assigned by this application, not by the vendor. */
  id: string
  providerId: ProviderId
  /** User-chosen label. Never contains a secret. */
  label: string
  /** Vendor-side identity, redacted for display (e.g. `a***@example.com`). */
  maskedIdentity: string | null
  authKind: AuthKind
  isActive: boolean
  /** Selected only for the next app-owned launch, not globally active. */
  isSelectedForLaunch: boolean
  /**
   * Whether this application owns durable account metadata or material that
   * its core/adapter lifecycle can select or forget. Not a claim that the
   * account is valid, current, or accepted by the vendor. An incomplete row
   * may be forgotten but cannot be selected.
   */
  isStored: boolean
  /**
   * True when provisioning left a structurally incomplete stored account.
   *
   * It is listed so the user can recover or forget it. It is never active or
   * selected for launch. Completeness is structural: not a claim that complete
   * material is current or accepted by the vendor.
   */
  isIncomplete: boolean
  expiresAt: string | null
}

/** Durable lifecycle of application-owned, non-secret account metadata. */
export type StoredAccountState = 'pending' | 'complete' | 'deleting'

/** Non-secret kind of external material owned by a stored account. */
export type StoredAccountMaterial = 'credential-store' | 'vendor-home'

/**
 * Non-secret metadata persisted by the Rust core. Credential references and
 * values and derived paths never cross IPC.
 */
export interface StoredAccountMetadata {
  id: string
  providerId: ProviderId
  label: string
  authKind: AuthKind
  state: StoredAccountState
  material: StoredAccountMaterial
  isSelected: boolean
}

/** Non-secret result of launching a selected provider account. */
export interface LocalLaunchedProcess {
  providerId: ProviderId
  accountId: string
  processId: number
}

/** Closed authority launch response; contains no command, output, or material. */
export interface LaunchOperationStatus {
  handle: string
  state:
    | 'starting'
    | 'running'
    | 'cancelling'
    | 'exited'
    | 'cancelled'
    | 'failed'
    | 'outcome-unknown'
  processId: number | null
  exitCode: number | null
  failureCode: string | null
}

export type LaunchedProcess = LocalLaunchedProcess | LaunchOperationStatus

/** One user-authored routing rule, evaluated in list order (FR-7). */
export interface RouteRule {
  /** Exact model name or one case-sensitive trailing-* prefix. */
  matchModel: string
  /** Provider whose configured account may serve the request. */
  providerId: ProviderId
  /** Model name sent to the selected upstream. */
  targetModel: string
  /** Optional inclusive maximum consumed fraction, in 0..1. */
  maxUtilization: number | null
}

export interface QuotaSnapshot {
  accountId: string
  model: string | null
  /** Fraction of the published window consumed, 0..1. */
  utilization: number
  /** Provider-published rate-limit window, when available. */
  windowLabel: string | null
  resetsAt: string | null
  capturedAt: string
  source: 'local-file' | 'api' | 'header'
}

export type QuotaListOutcome =
  | { kind: 'available' }
  | { kind: 'no-signal' }
  | { kind: 'failed'; error: QuotaListError }

export type QuotaListErrorKind =
  'account-authority-unavailable' | 'config-read' | 'invalid-snapshot' | 'other'

/** Secret-free quota collection error surfaced to the dashboard. */
export interface QuotaListError {
  kind: QuotaListErrorKind
  path: string | null
  message: string
}

/** One honest quota collection outcome for every registered provider. */
export interface ProviderQuotaList {
  providerId: ProviderId
  planLabel: string | null
  snapshots: QuotaSnapshot[]
  outcome: QuotaListOutcome
}

/** Secret-free state for the local relay listener. */
export interface RelayStatus {
  running: boolean
  bindAddress: string
  port: number
  /** Inbound dialect paths configured by the Rust relay core. */
  prefixes: string[]
}

/** How `list_accounts` finished for one provider. */
export type AccountListOutcome =
  | { kind: 'listed' }
  | { kind: 'listed-api-key-only' }
  /**
   * The adapter enumerated; `accounts` may be empty. Something is wrong
   * that the user needs to see — typically a damaged live document —
   * and is described by `error`. This is not a failed look: stored
   * copies are still listed. The error never contains a credential
   * value.
   */
  | { kind: 'listed-with-error'; error: AccountListError }
  | { kind: 'not-implemented' }
  | { kind: 'failed'; error: AccountListError }

export type AccountListErrorKind =
  | 'account-authority-unavailable'
  | 'config-read'
  | 'credential-store-unavailable'
  | 'other'

/** Kind and, where safe, path of a failed look. Never a credential value. */
export interface AccountListError {
  kind: AccountListErrorKind
  path: string | null
  message: string
}

/** Per-provider result of `list_accounts`. */
export interface ProviderAccountList {
  providerId: ProviderId
  accounts: Account[]
  outcome: AccountListOutcome
}

/** Closed login lifecycle states from the Rust login service (MARS §5). */
export type LoginState =
  | 'waiting-for-user'
  | 'in-progress'
  | 'ready'
  | 'cancelled'
  | 'failed'
  | 'unknown'

/** Account binding returned with every login handle; required on status/cancel. */
export interface LoginAccountBinding {
  providerId: ProviderId
  accountId: string
  accountIncarnation: string
}

/** Sanitized login status from `login_start` / `login_status` / `login_cancel`. */
export interface LoginStatus {
  handle: string
  binding: LoginAccountBinding
  state: LoginState
  /** Present only for terminal failure; never contains secrets or raw vendor output. */
  failureReason?: string
  /** Public owner action bound to this live login; never a code, token or verifier. */
  authorization?: LoginAuthorization
}

export interface LoginAuthorization {
  authorizationUrl: string
  expiresAtUnixMs?: number
}

/** Exact frozen selection binding for `observe_account` (MARS account.observe). */
export interface SelectedAccountBinding {
  providerId: ProviderId
  accountId: string
  accountIncarnation: string
  selectionRevision: number
}

export type ObserveCategory = 'auth' | 'models' | 'quota'

/** Closed observe request: binding plus explicit categories only. */
export interface AccountObserveRequest {
  binding: SelectedAccountBinding
  categories: ObserveCategory[]
}

/** Account-scoped observation result; quota unknown omits utilization fields. */
export interface AccountObserveResult {
  binding: SelectedAccountBinding
  observedAt: string
  auth?: CategoryObservation<AuthObservation>
  models?: CategoryObservation<ModelsObservation>
  quota?: CategoryObservation<QuotaObservation>
}

export type ObservationOutcome =
  | { kind: 'unknown' }
  | { kind: 'stale' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; error: ObservationError }
  | { kind: 'observed' }

export interface ObservationError {
  kind: 'config-read' | 'credential-store-unavailable' | 'other'
  message: string
}

export interface CategoryObservation<T> {
  outcome: ObservationOutcome
  content?: T
}

export interface AuthObservation {
  authKind: AuthKind
  maskedIdentity?: string
  expiresAt?: string
}

export interface ObservedModel {
  modelId: string
  supportedEfforts?: string[]
  defaultEffort?: string
  /** Older producers omit access; omission means unknown, never available. */
  access?: 'unknown-access' | 'available' | 'unavailable'
}

export interface ModelsObservation {
  models: ObservedModel[]
  provenance?: ModelCatalogProvenance
}

export interface ModelCatalogProvenance {
  sourceKind:
    'managed-home-cache' | 'authenticated-catalog' | 'productive-execution'
  fetchedAt: string | null
  stale: boolean
  principalBinding: SelectedAccountBinding | null
  accessBasis:
    'confirmed-model-entitlement' | 'accepted-productive-execution' | null
}

export interface QuotaObservation {
  snapshots: QuotaSnapshot[]
  planLabel?: string
}
