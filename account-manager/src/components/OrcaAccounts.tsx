import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { Confirmation } from '@/components/AccountActions'
import {
  orcaAccountsError,
  orcaAccountsList,
  orcaAccountsInvalidate,
  orcaAccountsReviewRemoval,
  orcaAccountsRemove,
  orcaAccountsOpenSignIn,
  orcaAccountsRuntimes,
  orcaAccountsSelect,
  orcaProviders,
  type OrcaAccountChoice,
  type OrcaAccountListing,
  type OrcaProvider,
  type OrcaRuntime,
  type OrcaRemovalReview,
} from '@/lib/orcaAccounts'

function OfficialSignIn({
  provider,
  disabled,
  onOpen,
}: {
  provider: OrcaProvider
  disabled: boolean
  onOpen: () => void
}) {
  const providerName = orcaProviders.find((p) => p.id === provider)?.label
  return (
    <details className="rounded border border-border-subtle p-3 text-sm">
      <summary className="cursor-pointer font-medium">
        Official Orca sign-in
      </summary>
      <div className="mt-3 space-y-2 text-ink-muted">
        {provider === 'antigravity' ? (
          <p>
            Open Orca, then choose Settings → AI Provider Accounts to save the
            current Antigravity login. Antigravity has no system-default choice
            or CLI account-add flow. Orca 1.4.282 has no external link to this
            settings section; this button opens the official app. Sign in with
            agy first if needed, using its own UI.
          </p>
        ) : (
          <>
            <p>
              Open the official interactive sign-in in a dedicated native
              console on this Windows host. Orca must already be running, and
              the provider CLI must be installed. The button runs:
            </p>
            <code className="block select-all text-ink">
              orca account add --agent {provider}
            </code>
            <p>
              {provider === 'codex'
                ? 'Codex uses device authorization in the official terminal and browser.'
                : provider === 'claude'
                  ? 'Claude uses its official interactive sign-in.'
                  : provider === 'opencode'
                    ? 'OpenCode 2 uses standalone sign-in with its integration and login-method picker in the console.'
                    : 'Devin uses its official manual token flow; enter the token only in the native console.'}
            </p>
            {(provider === 'opencode' || provider === 'devin') && (
              <p>
                Profiles apply to new explicit host launches. Direct SSH relay
                and Windows-hosted WSL profiles are unsupported here.
              </p>
            )}
          </>
        )}
        <p>
          Complete sign-in outside MACO, then refresh accounts here. Orca owns
          the sign-in UI, accounts, and credentials. Never paste codes, keys, or
          tokens into this page. Opening a flow does not confirm a saved
          account. Adding an account may also change Orca’s selection; refresh
          to check it.
        </p>
        <button
          type="button"
          className="btn"
          disabled={disabled}
          onClick={onOpen}
        >
          {provider === 'antigravity'
            ? 'Open Orca for Antigravity settings'
            : `Sign in to ${providerName} in Orca console`}
        </button>
      </div>
    </details>
  )
}

/** Independent of MACO's account store, native adapters, and launch selection. */
export default function OrcaAccounts() {
  const id = useId()
  const [runtimes, setRuntimes] = useState<OrcaRuntime[] | null>(null)
  const [runtimeId, setRuntimeId] = useState('')
  const [provider, setProvider] = useState<OrcaProvider>('claude')
  const [listing, setListing] = useState<OrcaAccountListing | null>(null)
  const [choiceHandle, setChoiceHandle] = useState('')
  const [pending, setPending] = useState<OrcaAccountChoice | null>(null)
  const [removal, setRemoval] = useState<OrcaRemovalReview | null>(null)
  const [removalAcknowledged, setRemovalAcknowledged] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [refreshNeeded, setRefreshNeeded] = useState(false)
  const locked = useRef(false)
  const mounted = useRef(true)
  const epoch = useRef(0)
  const nativeActive = useRef(false)
  const invalidate = useCallback(() => {
    // Cleanup is read-only and never retries a mutation. Native operations also
    // invalidate before refresh, discovery and sign-in.
    if (nativeActive.current)
      void orcaAccountsInvalidate().catch(() => undefined)
  }, [])
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      epoch.current += 1
      invalidate()
    }
  }, [invalidate])

  async function perform(message: string, action: () => Promise<void>) {
    if (locked.current) return
    locked.current = true
    setBusy(true)
    setError(null)
    setNotice(message)
    try {
      await action()
    } catch (cause) {
      if (mounted.current) {
        setError(orcaAccountsError(cause))
        setNotice(null)
        setListing(null)
        setChoiceHandle('')
        setRemoval(null)
      }
    } finally {
      locked.current = false
      if (mounted.current) setBusy(false)
    }
  }
  function clearSelection(clearNotice = true) {
    epoch.current += 1
    setRefreshNeeded(false)
    setListing(null)
    setChoiceHandle('')
    setPending(null)
    setRemoval(null)
    setRemovalAcknowledged(false)
    if (clearNotice) setNotice(null)
    setError(null)
  }
  async function discover() {
    clearSelection(false)
    setRuntimes(null)
    setRuntimeId('')
    const generation = epoch.current
    nativeActive.current = true
    const found = await orcaAccountsRuntimes()
    if (!mounted.current || epoch.current !== generation) return
    setRuntimes(found)
    setRuntimeId(found[0]?.id ?? '')
    setNotice(
      found.length
        ? 'Local Orca installation found. Choose a provider and list its accounts.'
        : null,
    )
  }
  function accept(next: OrcaAccountListing) {
    // An IPC response must belong to the visible provider before it can be acted on.
    if (next.provider !== provider) throw new Error('Unexpected provider')
    setListing(next)
    setChoiceHandle(next.selectedHandle ?? '')
  }
  async function refresh() {
    clearSelection(false)
    const generation = epoch.current
    const next = await orcaAccountsList(runtimeId, provider)
    if (!mounted.current || epoch.current !== generation) return
    accept(next)
    setNotice('Orca account list refreshed.')
  }
  async function select() {
    if (!pending) return
    const handle = pending.handle
    setPending(null)
    setListing(null)
    setChoiceHandle('')
    const next = await orcaAccountsSelect(handle)
    if (!mounted.current) return
    if (
      provider === 'antigravity' &&
      !next.choices.find((row) => row.handle === next.selectedHandle)
        ?.isCurrentLogin
    ) {
      throw Object.assign(new Error('Unconfirmed Antigravity readback'), {
        code: 'selectionUnconfirmed',
      })
    }
    accept(next)
    setNotice(
      provider === 'antigravity'
        ? 'Saved Orca selection and current Antigravity login confirmed.'
        : 'Selection confirmed for future local Orca launches.',
    )
  }
  async function openSignIn() {
    clearSelection(false)
    setRefreshNeeded(true)
    const opened = await orcaAccountsOpenSignIn(runtimeId, provider)
    if (!mounted.current) return
    const expected = provider === 'antigravity' ? 'orcaApp' : 'nativeConsole'
    if (opened.provider !== provider || opened.destination !== expected)
      throw new Error('Unexpected sign-in handoff')
    setNotice(
      opened.destination === 'orcaApp'
        ? 'Orca app open requested. Choose Settings → AI Provider Accounts to save the current Antigravity login, then refresh accounts. No saved account is confirmed yet.'
        : 'Orca sign-in console opened. Complete sign-in there, then refresh accounts. No saved account is confirmed yet.',
    )
  }
  async function reviewRemoval() {
    if (
      !choice ||
      choice.isSystem ||
      choice.isCurrentLogin ||
      choice.unavailableReason
    )
      return
    const target = choice
    setRemovalAcknowledged(false)
    const position =
      (listing?.choices
        .filter((row) => !row.isSystem)
        .findIndex((row) => row.handle === target.handle) ?? -1) + 1
    const generation = ++epoch.current
    setPending(null)
    setListing(null)
    setChoiceHandle('')
    setRefreshNeeded(true)
    const review = await orcaAccountsReviewRemoval(target.handle)
    if (!mounted.current || epoch.current !== generation) return
    if (
      review.provider !== provider ||
      review.runtimeId !== runtimeId ||
      review.runtimeLabel !==
        runtimes?.find((r) => r.id === runtimeId)?.label ||
      review.target.label !== target.label ||
      review.target.handle !== target.handle ||
      review.target.detail !== target.detail ||
      review.target.scopeLabel !== target.scopeLabel ||
      review.target.isSystem ||
      review.target.isCurrentLogin ||
      review.target.unavailableReason ||
      review.position !== position ||
      position < 1
    ) {
      invalidate()
      throw new Error('Unexpected removal review')
    }
    setRemoval(review)
    setNotice(null)
  }
  async function remove() {
    if (
      !removal ||
      !removalAcknowledged ||
      removal.runtimeId !== runtimeId ||
      removal.provider !== provider
    )
      return
    const reviewed = removal
    const generation = ++epoch.current
    setRemoval(null)
    const next = await orcaAccountsRemove(reviewed)
    if (!mounted.current || epoch.current !== generation) return
    accept(next)
    setRefreshNeeded(false)
    setNotice(
      `Orca confirmed removal of the saved ${providerName} profile “${reviewed.target.label}” from ${reviewed.runtimeLabel} · ${reviewed.target.scopeLabel}. This does not confirm removal of any credentials outside that Orca profile.`,
    )
  }
  const choice = listing?.choices.find((row) => row.handle === choiceHandle)
  const selected = listing?.choices.find(
    (row) => row.handle === listing.selectedHandle,
  )
  const providerName = orcaProviders.find((p) => p.id === provider)?.label
  const reapply =
    provider === 'antigravity' &&
    choice?.handle === listing?.selectedHandle &&
    !choice?.isCurrentLogin

  return (
    <section
      role="group"
      className="account-window my-8 space-y-4 rounded border border-border-subtle bg-surface-raised p-5"
      aria-labelledby={`${id}-heading`}
      aria-busy={busy}
    >
      <h2 id={`${id}-heading`} className="text-lg font-semibold">
        Local Orca provider accounts
      </h2>
      <p className="text-sm text-ink-muted">
        Choose the account future LOCAL ORCA launches use on this computer. Orca
        owns these accounts and this selection. MACO’s accounts, MACO launch
        selection, and native provider usage are separate. This is not the Orca
        app subscription account.
      </p>
      <p className="text-sm text-ink-muted">
        Start Orca 1.4.282 first. Check Orca for existing session behavior.
        Antigravity also changes its native login when selected.
      </p>
      <button
        type="button"
        className="btn"
        disabled={busy}
        onClick={() => void perform('Finding local Orca…', discover)}
      >
        {runtimes === null
          ? 'Find local Orca'
          : 'Check Orca installation again'}
      </button>
      {runtimes?.length === 0 && (
        <p>
          No supported local Orca installation found. This section requires the
          native Windows user installation. Install or start Orca on Windows,
          then check again.
        </p>
      )}
      {runtimes !== null && runtimes.length > 0 && (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1" htmlFor={`${id}-runtime`}>
              <span className="block text-sm font-medium">
                Local Orca installation
              </span>
              <select
                id={`${id}-runtime`}
                className="field"
                value={runtimeId}
                disabled={busy}
                onChange={(event) => {
                  clearSelection()
                  invalidate()
                  setRuntimeId(event.target.value)
                }}
              >
                {runtimes.map((runtime) => (
                  <option key={runtime.id} value={runtime.id}>
                    {runtime.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1" htmlFor={`${id}-provider`}>
              <span className="block text-sm font-medium">Orca provider</span>
              <select
                id={`${id}-provider`}
                className="field"
                disabled={busy}
                value={provider}
                onChange={(event) => {
                  clearSelection()
                  invalidate()
                  setProvider(event.target.value as OrcaProvider)
                }}
              >
                {orcaProviders.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="btn"
              disabled={busy || !runtimeId}
              onClick={() => void perform('Loading Orca accounts…', refresh)}
            >
              {listing || refreshNeeded
                ? 'Refresh Orca accounts'
                : 'List Orca accounts'}
            </button>
          </div>
          {listing && (
            <div className="space-y-3">
              <p className="text-sm font-medium">
                Selected for future local Orca {providerName} launches:{' '}
                {selected?.label ?? 'No saved account selected'}
                {selected?.detail && ` · ${selected.detail}`}
              </p>
              {provider === 'antigravity' &&
                selected &&
                !selected.isCurrentLogin && (
                  <p className="text-sm text-ink-muted">
                    The current Antigravity login differs from the saved Orca
                    selection. Explicitly reapply the saved account to change
                    the native login. Launching does not confirm or restore this
                    selection here.
                  </p>
                )}
              {!listing.choices.some((row) => !row.isSystem) && (
                <p className="text-sm text-ink-muted">
                  No managed {providerName} accounts saved in Orca.{' '}
                  {provider === 'antigravity'
                    ? 'Save an account in Orca Settings to select it here.'
                    : 'The system default uses the provider’s own sign-in; sign-in status is not established here.'}
                </p>
              )}
              {listing.choices.length > 0 && (
                <>
                  <label
                    className="block text-sm font-medium"
                    htmlFor={`${id}-choice`}
                  >
                    {providerName} account for Orca
                  </label>
                  <select
                    id={`${id}-choice`}
                    className="field w-full"
                    disabled={busy || pending !== null}
                    value={choiceHandle}
                    onChange={(event) => {
                      setChoiceHandle(event.target.value)
                      setNotice(null)
                    }}
                  >
                    <option value="">Choose an Orca account</option>
                    {listing.choices.map((row, index) => (
                      <option
                        key={row.handle}
                        value={row.handle}
                        disabled={row.unavailableReason !== null}
                      >
                        {row.isSystem
                          ? row.label
                          : `Managed ${index + (listing.choices[0]?.isSystem ? 0 : 1)}: ${row.label}`}
                        {row.detail ? ` · ${row.detail}` : ''}
                        {` · ${row.scopeLabel}`}
                        {row.unavailableReason
                          ? ` · ${row.unavailableReason}`
                          : ''}
                        {row.handle === listing.selectedHandle
                          ? ' · Selected for Orca'
                          : ''}
                        {row.needsSignIn ? ' · Sign in again in Orca' : ''}
                        {row.isCurrentLogin
                          ? ' · Current Antigravity login'
                          : ''}
                      </option>
                    ))}
                  </select>
                  <p className="text-sm text-ink-muted">
                    {provider === 'antigravity'
                      ? 'Antigravity has no system default. Its current native login and saved selection are checked separately; launching is not a selection confirmation.'
                      : 'System default uses the provider’s own sign-in outside Orca.'}{' '}
                    Managed accounts use sign-ins saved by Orca. Selection does
                    not verify credentials, quota, or model access.
                  </p>
                  {listing.choices.some(
                    (row) => row.unavailableReason !== null,
                  ) && (
                    <p className="text-sm text-ink-muted">
                      WSL accounts are out of scope for this Windows CLI. Use
                      Orca Settings → AI Provider Accounts to select the exact
                      distro. Supported Windows host accounts remain available
                      here.
                    </p>
                  )}
                  {listing.choices.some((row) => row.needsSignIn) && (
                    <p className="text-sm text-ink-muted">
                      Some managed accounts need sign-in again in Orca Settings
                      → AI Provider Accounts before selection.
                    </p>
                  )}
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={
                      busy ||
                      pending !== null ||
                      !choice ||
                      choice.needsSignIn ||
                      choice.unavailableReason !== null ||
                      (choice.handle === listing.selectedHandle && !reapply)
                    }
                    onClick={() => {
                      if (choice) setPending(choice)
                    }}
                  >
                    {reapply
                      ? 'Reapply saved Antigravity account'
                      : 'Select for Orca'}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={
                      busy ||
                      pending !== null ||
                      !choice ||
                      choice.isSystem ||
                      choice.isCurrentLogin ||
                      choice.unavailableReason !== null
                    }
                    onClick={() =>
                      void perform(
                        'Reviewing saved Orca profile…',
                        reviewRemoval,
                      )
                    }
                  >
                    Review removal of saved profile
                  </button>
                  {choice?.isCurrentLogin && (
                    <p className="text-sm text-ink-muted">
                      The current agy login is protected and cannot be removed.
                      Its native login is separate from Orca’s saved selection.
                    </p>
                  )}
                </>
              )}
            </div>
          )}
          {pending && (
            <Confirmation
              label="Confirm Orca account selection"
              confirmLabel="Confirm selection for Orca"
              cancelLabel="Cancel Orca selection"
              disabled={busy}
              onCancel={() => setPending(null)}
              onConfirm={() =>
                void perform('Confirming Orca selection…', select)
              }
            >
              Select {pending.label}
              {pending.detail && ` · ${pending.detail}`} · {pending.scopeLabel}{' '}
              for future local Orca {providerName} launches on this computer?
              MACO’s own launch selection is separate.{' '}
              {provider === 'antigravity'
                ? 'Orca will also change Antigravity’s native login.'
                : 'This does not change the provider’s own sign-in outside Orca.'}
            </Confirmation>
          )}
          {removal && (
            <Confirmation
              label="Confirm saved Orca profile removal"
              confirmLabel="Remove this saved Orca profile"
              cancelLabel="Cancel Orca removal"
              disabled={busy || !removalAcknowledged}
              confirmDanger
              onCancel={() => {
                clearSelection()
                setRefreshNeeded(true)
                invalidate()
              }}
              onConfirm={() =>
                void perform('Removing reviewed Orca profile…', remove)
              }
            >
              <span className="block">
                Remove {providerName} · {removal.runtimeLabel} ·{' '}
                {removal.target.scopeLabel} · Managed {removal.position}:{' '}
                {removal.target.label}
                {removal.target.detail && ` · ${removal.target.detail}`}?
              </span>
              <span className="block">
                Orca deletes the credentials saved for this profile.
                {(removal.provider === 'opencode' ||
                  removal.provider === 'devin') &&
                  ' All conversation data in this profile is also deleted and lost.'}{' '}
                If selected, its saved selection is cleared. System credentials
                and the provider’s own sign-in outside Orca are never removed.
                {removal.provider === 'antigravity' &&
                  ' The current agy login cannot be removed; clearing a saved selection leaves agy using its own login.'}
              </span>
              <span className="block">
                Orca requires this profile to have no running agents before
                removal. Check in Orca first; MACO does not verify agent
                liveness and never stops agents. This action cannot be undone
                here. The exact target is checked again when you confirm.
              </span>
              <label className="block">
                <input
                  type="checkbox"
                  checked={removalAcknowledged}
                  disabled={busy}
                  onChange={(event) =>
                    setRemovalAcknowledged(event.target.checked)
                  }
                />{' '}
                I checked in Orca that no running agent uses this profile.
              </label>
            </Confirmation>
          )}
          <OfficialSignIn
            key={provider}
            provider={provider}
            disabled={
              busy || !runtimeId || pending !== null || removal !== null
            }
            onOpen={() =>
              void perform('Opening official Orca sign-in…', openSignIn)
            }
          />
        </>
      )}
      {notice && (
        <p role="status" className="text-sm text-ink-muted">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="notice notice-danger">
          {error}
        </p>
      )}
    </section>
  )
}
