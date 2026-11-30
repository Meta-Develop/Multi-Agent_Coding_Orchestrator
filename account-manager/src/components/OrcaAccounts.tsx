import { useEffect, useId, useRef, useState } from 'react'
import { Confirmation } from '@/components/AccountActions'
import {
  orcaAccountsError,
  orcaAccountsList,
  orcaAccountsRuntimes,
  orcaAccountsSelect,
  orcaProviders,
  type OrcaAccountChoice,
  type OrcaAccountListing,
  type OrcaProvider,
  type OrcaRuntime,
} from '@/lib/orcaAccounts'

function OfficialSignIn({ provider }: { provider: OrcaProvider }) {
  return (
    <details className="rounded border border-border-subtle p-3 text-sm">
      <summary className="cursor-pointer font-medium">
        Official Orca sign-in
      </summary>
      <div className="mt-3 space-y-2 text-ink-muted">
        {provider === 'antigravity' ? (
          <p>
            Save the current Antigravity login in Orca Settings → AI Provider
            Accounts. Antigravity has no system-default choice or CLI
            account-add flow.
          </p>
        ) : (
          <>
            <p>
              Use Orca Settings → AI Provider Accounts, or run the official
              interactive command in a local terminal on the same Windows host:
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
                    ? 'OpenCode uses its official integration and login-method picker in the terminal.'
                    : 'Devin uses its official manual token flow in the terminal.'}
            </p>
          </>
        )}
        <p>
          Complete sign-in outside MACO, then refresh accounts here. The GUI
          runner cannot drive interactive sign-in. Never paste codes, keys, or
          tokens into this page. Adding an account may also change Orca’s
          selection; refresh to check it.
        </p>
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
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const locked = useRef(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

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
      }
    } finally {
      locked.current = false
      if (mounted.current) setBusy(false)
    }
  }
  function clearSelection(clearNotice = true) {
    setListing(null)
    setChoiceHandle('')
    setPending(null)
    if (clearNotice) setNotice(null)
    setError(null)
  }
  async function discover() {
    clearSelection(false)
    setRuntimes(null)
    setRuntimeId('')
    const found = await orcaAccountsRuntimes()
    if (!mounted.current) return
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
    const next = await orcaAccountsList(runtimeId, provider)
    if (!mounted.current) return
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
    accept(next)
    setNotice('Selection confirmed for future local Orca launches.')
  }
  const choice = listing?.choices.find((row) => row.handle === choiceHandle)
  const selected = listing?.choices.find(
    (row) => row.handle === listing.selectedHandle,
  )
  const providerName = orcaProviders.find((p) => p.id === provider)?.label

  return (
    <section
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
              {listing ? 'Refresh Orca accounts' : 'List Orca accounts'}
            </button>
          </div>
          {listing && (
            <div className="space-y-3">
              <p className="text-sm font-medium">
                Selected for future local Orca {providerName} launches:{' '}
                {selected?.label ?? 'No saved selection known'}
                {selected?.detail && ` · ${selected.detail}`}
              </p>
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
                        disabled={row.needsSignIn}
                      >
                        {row.isSystem
                          ? row.label
                          : `Managed ${index + (listing.choices[0]?.isSystem ? 0 : 1)}: ${row.label}`}
                        {row.detail ? ` · ${row.detail}` : ''}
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
                      ? 'Antigravity has no system default. Its current native login may differ from the saved selection until launch.'
                      : 'System default uses the provider’s own sign-in outside Orca.'}{' '}
                    Managed accounts use sign-ins saved by Orca. Selection does
                    not verify credentials, quota, or model access.
                  </p>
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
                      choice.handle === listing.selectedHandle
                    }
                    onClick={() => {
                      if (choice) setPending(choice)
                    }}
                  >
                    Select for Orca
                  </button>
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
              {pending.detail && ` · ${pending.detail}`} for future local Orca{' '}
              {providerName} launches on this computer? MACO’s own launch
              selection is separate.{' '}
              {provider === 'antigravity'
                ? 'Orca will also change Antigravity’s native login.'
                : 'This does not change the provider’s own sign-in outside Orca.'}
            </Confirmation>
          )}
          <OfficialSignIn key={provider} provider={provider} />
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
