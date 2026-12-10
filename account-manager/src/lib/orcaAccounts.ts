import { invoke } from '@tauri-apps/api/core'

export const orcaProviders = [
  { id: 'claude', label: 'Claude' },
  { id: 'codex', label: 'Codex' },
  { id: 'opencode', label: 'OpenCode' },
  { id: 'devin', label: 'Devin' },
  { id: 'antigravity', label: 'Antigravity' },
] as const
export type OrcaProvider = (typeof orcaProviders)[number]['id']
export interface OrcaRuntime {
  id: string
  label: string
}
export interface OrcaAccountChoice {
  handle: string
  label: string
  detail: string | null
  isSystem: boolean
  needsSignIn: boolean
  isCurrentLogin: boolean
  scopeLabel: string
  unavailableReason: string | null
}
export interface OrcaAccountListing {
  provider: OrcaProvider
  choices: OrcaAccountChoice[]
  selectedHandle: string | null
}
export function orcaAccountsRuntimes(): Promise<OrcaRuntime[]> {
  return invoke('orca_accounts_runtimes')
}
export function orcaAccountsList(
  runtimeId: string,
  provider: OrcaProvider,
): Promise<OrcaAccountListing> {
  return invoke('orca_accounts_list', { runtimeId, provider })
}
export function orcaAccountsSelect(
  accountHandle: string,
): Promise<OrcaAccountListing> {
  return invoke('orca_accounts_select', { accountHandle })
}
export interface OrcaRemovalReview {
  confirmationHandle: string
  provider: OrcaProvider
  runtimeId: string
  runtimeLabel: string
  target: OrcaAccountChoice
  position: number
}
export function orcaAccountsInvalidate(): Promise<void> {
  return invoke('orca_accounts_invalidate')
}
export function orcaAccountsReviewRemoval(
  accountHandle: string,
): Promise<OrcaRemovalReview> {
  return invoke('orca_accounts_review_removal', { accountHandle })
}
export function orcaAccountsRemove(
  review: OrcaRemovalReview,
): Promise<OrcaAccountListing> {
  return invoke('orca_accounts_remove', {
    confirmationHandle: review.confirmationHandle,
    runtimeId: review.runtimeId,
    provider: review.provider,
  })
}
export interface OrcaSignInOpened {
  provider: OrcaProvider
  destination: 'nativeConsole' | 'orcaApp'
}
export function orcaAccountsOpenSignIn(
  runtimeId: string,
  provider: OrcaProvider,
): Promise<OrcaSignInOpened> {
  return invoke('orca_accounts_open_sign_in', { runtimeId, provider })
}
const errors: Record<string, string> = {
  invalidRuntime: 'Select an installed local Orca runtime.',
  unsupportedVersion: 'Local account management requires Orca 1.4.282.',
  invalidResponse:
    'Orca returned unsupported account metadata. Refresh accounts.',
  unavailable: 'The native Orca CLI is unavailable. Start Orca and try again.',
  cliFailed:
    'Orca could not complete this request. Start Orca, check provider support, and refresh accounts.',
  timeout:
    'Orca did not finish. A selection may have taken effect. Check Orca and refresh before retrying.',
  staleSelection:
    'The account list or selection changed. Refresh accounts and choose again.',
  selectionUnconfirmed:
    'Orca selection could not be confirmed. Refresh accounts before retrying.',
  removalUncertain:
    'Removal could not be confirmed. It may have taken effect or Orca may have refused it, including while agents use the profile. Check Orca and explicitly refresh before another review. MARS never stops agents or retries removal automatically.',
  signInUnavailable:
    'Unable to open the official Orca sign-in UI. Check the local installation and try again.',
  signInActive:
    'An Orca sign-in console is already open. Complete or close it, then refresh accounts.',
}
export function orcaAccountsError(cause: unknown): string {
  const code =
    typeof cause === 'object' && cause !== null && 'code' in cause
      ? cause.code
      : null
  return typeof code === 'string' && Object.hasOwn(errors, code)
    ? (errors[code] ?? 'Local Orca accounts could not complete this request.')
    : 'Local Orca accounts could not complete this request. Refresh to try again.'
}
