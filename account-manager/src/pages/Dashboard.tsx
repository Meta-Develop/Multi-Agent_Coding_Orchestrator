import { useContext, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { OverviewContext } from '@/App'
import { rememberedRun, runOutcome } from '@/lib/sessions'
import { accountDisplayName } from '@/components/AccountActions'
import AccountQuotaCard, { type QuotaView } from '@/components/AccountQuotaCard'
import PageHeader from '@/components/PageHeader'
import {
  accountAuthorityState,
  listAccounts,
  listProviders,
  listQuota,
  type AccountAuthorityError,
  type AccountAuthorityState,
} from '@/lib/tauri'
import type {
  ProviderAccountList,
  ProviderDescriptor,
  ProviderQuotaList,
} from '@/types'

/** Per-account quota rows in list and grid views (`FR-5`, `NFR-8`). */
export default function Dashboard() {
  const [retryVersion, setRetryVersion] = useState(0)
  const [providers, setProviders] = useState<ProviderDescriptor[]>([])
  const [listings, setListings] = useState<ProviderAccountList[]>([])
  const [summaryErrors, setSummaryErrors] = useState<
    { source: string; cause: unknown }[]
  >([])
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [quota, setQuota] = useState<ProviderQuotaList[]>([])
  const [quotaError, setQuotaError] = useState<unknown>(null)
  const [quotaLoading, setQuotaLoading] = useState(true)
  const [quotaView, setQuotaView] = useState<QuotaView>('grid')
  const [authority, setAuthority] = useState<AccountAuthorityState | null>(null)
  const [authorityLoading, setAuthorityLoading] = useState(true)
  const [authorityFailed, setAuthorityFailed] = useState(false)

  useEffect(() => {
    let cancelled = false
    setSummaryLoading(true)
    setQuotaLoading(true)
    setQuotaError(null)
    setAuthorityLoading(true)
    setAuthorityFailed(false)

    Promise.resolve()
      .then(accountAuthorityState)
      .then((value) => {
        if (!cancelled) setAuthority(value)
      })
      .catch(() => {
        if (!cancelled) setAuthorityFailed(true)
      })
      .finally(() => {
        if (!cancelled) setAuthorityLoading(false)
      })

    Promise.allSettled([
      Promise.resolve().then(listProviders),
      Promise.resolve().then(() => listAccounts()),
    ]).then(([providerResult, listingResult]) => {
      if (cancelled) return

      const failures: { source: string; cause: unknown }[] = []
      if (providerResult.status === 'fulfilled') {
        setProviders(providerResult.value)
      } else {
        failures.push({ source: 'providers', cause: providerResult.reason })
      }
      if (listingResult.status === 'fulfilled') {
        setListings(listingResult.value)
      } else {
        failures.push({ source: 'accounts', cause: listingResult.reason })
      }
      setSummaryErrors(failures)
      setSummaryLoading(false)
    })

    Promise.resolve()
      .then(listQuota)
      .then((nextQuota) => {
        if (cancelled) return
        setQuota(nextQuota)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setQuotaError(cause)
      })
      .finally(() => {
        if (cancelled) return
        setQuotaLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [retryVersion])

  const rows = accountQuotaRows(providers, listings)
  const currentListings = summaryErrors.some(
    ({ source }) => source === 'accounts',
  )
    ? []
    : listings
  const currentQuota = quotaError === null ? quota : []
  const statusNotes = adapterStatusNotes(
    providers,
    currentListings,
    currentQuota,
  )
  if (
    !summaryLoading &&
    !summaryErrors.some(({ source }) => source === 'accounts')
  ) {
    for (const provider of providers) {
      if (!listings.some((item) => item.providerId === provider.id)) {
        statusNotes.push(
          `${provider.displayName}: account listing result missing; account availability is unverified.`,
        )
      }
    }
  }
  const authorityIssues = accountAuthorityIssues(
    currentListings,
    currentQuota,
    [
      ...summaryErrors,
      ...(quotaError === null ? [] : [{ source: 'quota', cause: quotaError }]),
    ],
  )
  const affectedProviders = [
    ...new Set(authorityIssues.flatMap((issue) => issue.providerIds)),
  ]
  const ordinarySummaryErrors = summaryErrors.filter(
    ({ cause }) => !isAuthorityError(cause),
  )
  const busy = summaryLoading || quotaLoading || authorityLoading
  const accountsVerified =
    providers.every((provider) => {
      const listing = listings.find((item) => item.providerId === provider.id)
      return (
        listing?.outcome.kind === 'listed' ||
        listing?.outcome.kind === 'listed-api-key-only'
      )
    }) && !summaryErrors.some(({ source }) => source === 'accounts')

  return (
    <>
      <PageHeader
        compact
        title="Overview"
        description="Workspace, account quota and the last observed session."
      />
      <div className="mb-5 flex flex-wrap gap-2">
        <Link className="btn" to="/accounts">
          Open Accounts
        </Link>
        <Link className="btn" to="/workbench">
          Open Workbench
        </Link>
        <button
          type="button"
          className="btn"
          disabled={busy}
          onClick={() => setRetryVersion((value) => value + 1)}
        >
          Refresh account summary
        </button>
      </div>
      <WorkOverview />
      <section
        className="panel mb-4 p-4"
        aria-labelledby="account-authority-heading"
      >
        <h2 id="account-authority-heading" className="text-base font-semibold">
          Account authority
        </h2>
        <p className="mt-2 text-sm" role="status">
          {authorityLoading
            ? 'Checking account authority…'
            : authorityFailed
              ? 'Account authority state could not be checked. Open Settings and retry.'
              : authorityIssues.length > 0 && authority?.state === 'ready'
                ? 'Account authority unavailable for some account operations.'
                : (authority?.message ?? 'Account authority unavailable.')}
        </p>
        {affectedProviders.length > 0 && (
          <p className="mt-2 text-sm">
            Affected providers ({affectedProviders.length}):{' '}
            {affectedProviders
              .map((id) => providerName(providers, id))
              .join(', ')}
            . Account and quota availability may be unverified.
          </p>
        )}
        {(authorityFailed ||
          authority?.state !== 'ready' ||
          authorityIssues.length > 0) && (
          <p className="mt-2 text-sm">
            Open{' '}
            <Link className="text-accent underline" to="/settings">
              Settings → Account authority
            </Link>
            . Ask the operator to configure or restore the genuine managed
            authority, then retry.
          </p>
        )}
        {(authority !== null || authorityIssues.length > 0) && (
          <details className="mt-3 text-sm">
            <summary className="cursor-pointer">
              Account authority technical details
            </summary>
            {authority !== null && (
              <p className="mt-2">
                Last completed check {authority.checkGeneration}:{' '}
                {authority.state}.
              </p>
            )}
            <ul className="mt-2 space-y-2">
              {authorityIssues.map((issue) => (
                <li className="break-words" key={issue.key}>
                  {issue.sources.join(', ')}
                  {issue.providerIds.length > 0 &&
                    ` — ${issue.providerIds.map((id) => providerName(providers, id)).join(', ')}`}
                  : account-authority-unavailable
                  {issue.state && ` (${issue.state})`}. {issue.message}
                  {issue.path !== null && (
                    <span className="fs-path"> {issue.path}</span>
                  )}
                </li>
              ))}
            </ul>
          </details>
        )}
        <button
          type="button"
          className="btn mt-3"
          disabled={busy}
          onClick={() => setRetryVersion((value) => value + 1)}
        >
          Retry account authority
        </button>
      </section>
      {summaryLoading && (
        <p className="text-sm text-ink-muted" role="status">
          Loading summary…
        </p>
      )}
      {ordinarySummaryErrors.length > 0 && (
        <p className="notice notice-danger mb-4" role="alert">
          Failed to load dashboard summary:{' '}
          {ordinarySummaryErrors
            .map(({ source, cause }) => `${source}: ${String(cause)}`)
            .join('; ')}
        </p>
      )}
      {statusNotes.length > 0 && (
        <ul
          className="notice notice-warn mb-4 space-y-1"
          aria-label="Adapter status"
        >
          {statusNotes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      {!summaryLoading &&
        providers.length === 0 &&
        !summaryErrors.some(({ source }) => source === 'providers') && (
          <p className="notice mb-4">
            No providers were returned. Retry the account summary or open
            Accounts to check setup.
          </p>
        )}

      <section className="mt-2" aria-labelledby="quota-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2
              id="quota-heading"
              className="text-lg font-semibold tracking-tight"
            >
              Account quota
            </h2>
            <p className="mt-1 text-sm text-ink-muted">
              Provider selections below are independent of the workspace and
              session. Quota is a recorded observation, not a live balance.
            </p>
          </div>
          <div
            className="flex rounded-md border border-border-subtle bg-surface p-1"
            role="group"
            aria-label="Quota view"
          >
            <ViewButton
              selected={quotaView === 'list'}
              onClick={() => setQuotaView('list')}
            >
              List
            </ViewButton>
            <ViewButton
              selected={quotaView === 'grid'}
              onClick={() => setQuotaView('grid')}
            >
              Grid
            </ViewButton>
          </div>
        </div>

        {quotaLoading && (
          <p className="mt-4 text-sm text-ink-muted" role="status">
            Loading quota…
          </p>
        )}
        {!quotaLoading &&
          quotaError !== null &&
          !isAuthorityError(quotaError) &&
          rows.length === 0 && (
            <p className="notice notice-danger mt-4" role="alert">
              Quota collection failed: {String(quotaError)}
            </p>
          )}
        {!summaryLoading && providers.length > 0 && rows.length === 0 && (
          <p className="mt-4 text-sm text-ink-muted">
            {accountsVerified
              ? 'No accounts are listed. Open Accounts to add or inspect an account, then refresh this summary.'
              : 'Account availability is unverified. Open Accounts to inspect provider results, then refresh this summary.'}
          </p>
        )}
        {!summaryLoading && rows.length > 0 && (
          <ul
            className={
              quotaView === 'grid'
                ? 'mt-4 grid gap-4 md:grid-cols-2'
                : 'mt-4 space-y-3'
            }
            aria-label={quotaView === 'grid' ? 'Quota grid' : 'Quota list'}
          >
            {rows.map((row) => {
              const result = quota.find(
                (candidate) => candidate.providerId === row.provider.id,
              )
              return (
                <li key={row.key}>
                  <AccountQuotaCard
                    provider={row.provider}
                    accountId={row.accountId}
                    displayName={row.displayName}
                    isSelectedForLaunch={row.isSelectedForLaunch}
                    isActive={row.isActive}
                    planLabel={result?.planLabel ?? null}
                    snapshots={snapshotsFor(result, row.accountId)}
                    result={result}
                    requestError={
                      quotaError === null
                        ? null
                        : isAuthorityError(quotaError)
                          ? quotaError.message
                          : String(quotaError)
                    }
                    authorityFailureGrouped={
                      isAuthorityError(quotaError) ||
                      (quotaError === null &&
                        result?.outcome.kind === 'failed' &&
                        result.outcome.error.kind ===
                          'account-authority-unavailable')
                    }
                    loading={quotaLoading}
                    view={quotaView}
                  />
                </li>
              )
            })}
          </ul>
        )}
      </section>
    </>
  )
}

function WorkOverview() {
  const { workspace, session, evidence } = useContext(OverviewContext)
  const [saved] = useState(() => {
    try {
      return { run: rememberedRun(), failed: false }
    } catch {
      return { run: null, failed: true }
    }
  })
  const offeredRun = session?.run.run_id ?? saved.run
  const boundEvidence =
    session &&
    evidence &&
    evidence.runId === session.run.run_id &&
    evidence.attempt === session.run.attempt &&
    evidence.nativeRunId === (session.run.native_run_id ?? null)
      ? evidence
      : null
  const questions = boundEvidence?.questions
  const eligible =
    questions?.run_id === session?.run.run_id && questions?.available
      ? questions.questions?.filter(
          (question) => question.native_run_id === session?.run.native_run_id,
        )
      : undefined
  return (
    <div className="mb-5 grid min-w-0 gap-4 lg:grid-cols-2">
      <section
        className="panel min-w-0 p-4"
        aria-labelledby="workspace-heading"
      >
        <h2 id="workspace-heading" className="font-semibold">
          Selected workspace
        </h2>
        {workspace ? (
          <dl className="mt-3 space-y-2 text-sm">
            <div>
              <dt className="text-ink-muted">Project</dt>
              <dd>{workspace.project.name}</dd>
            </div>
            <div>
              <dt className="text-ink-muted">Worktree</dt>
              <dd>
                {workspace.tree.name} ·{' '}
                {workspace.tree.branch ?? 'Detached HEAD'}
              </dd>
              <dd className="fs-path">{workspace.tree.path}</dd>
            </div>
          </dl>
        ) : (
          <p className="mt-3 text-sm text-ink-muted">
            No workspace selected in this window. Open Workbench, connect to
            local Orca, and choose a project and worktree.
          </p>
        )}
        {workspace && (
          <p className="mt-3 text-xs text-ink-muted">
            Last selected in Workbench. Runtime activation is a separate action.
          </p>
        )}
        <Link
          className="mt-3 inline-block text-sm text-accent underline"
          to="/workbench"
        >
          Choose workspace in Workbench
        </Link>
      </section>
      <section className="panel min-w-0 p-4" aria-labelledby="session-heading">
        <h2 id="session-heading" className="font-semibold">
          Session progress
        </h2>
        {session ? (
          <>
            <p className="mt-3 break-all font-mono text-xs">
              {session.run.run_id}
            </p>
            <p className="mt-2 text-sm font-medium">
              {runOutcome(session.run)}
            </p>
            <p className="mt-2 text-sm">
              Attempt {session.run.attempt} ·{' '}
              {session.run.mars.lifecycle ?? session.run.state}. Assignment
              progress is not reported.
            </p>
            <p className="mt-2 text-xs text-ink-muted">
              {session.route} ·{' '}
              {session.run.freshness === 'saved_snapshot'
                ? 'Saved service snapshot'
                : session.run.freshness === 'refreshed'
                  ? 'Refreshed by service'
                  : 'Service freshness unknown'}
              . Last read in this window:{' '}
              <time dateTime={session.observedAt}>
                {new Date(session.observedAt).toLocaleString()}
              </time>
              .{' '}
              {session.disconnected
                ? 'Connection unavailable; reconnect to update.'
                : 'Not refreshed on this page; open this run to update.'}
            </p>
            {session.run.observed_at != null && (
              <p className="mt-2 text-xs text-ink-muted">
                Execution observed by service:{' '}
                <time
                  dateTime={new Date(
                    session.run.observed_at * 1000,
                  ).toISOString()}
                >
                  {new Date(session.run.observed_at * 1000).toLocaleString()}
                </time>
              </p>
            )}
          </>
        ) : (
          <p className="mt-3 text-sm text-ink-muted">
            {offeredRun
              ? 'A run ID is saved; current progress has not been observed in this window.'
              : 'No session observed in this window. Open Sessions and connect a prepared route to inspect or start work.'}
          </p>
        )}
        <div className="mt-3 border-t border-border-subtle pt-3 text-sm">
          <h3 className="font-medium">Outstanding questions</h3>
          {eligible && eligible.length > 0 ? (
            <ul className="mt-1 space-y-1">
              {eligible.map((question) => (
                <li
                  className="break-words whitespace-pre-wrap"
                  key={question.question_id}
                >
                  {question.prompt}
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-1 text-ink-muted">
              {eligible
                ? 'No eligible planning clarification reported for this attempt. Native agent questions remain unknown.'
                : 'Unknown — load planning questions in this run’s Sessions view.'}
            </p>
          )}
          <h3 className="mt-3 font-medium">Validation</h3>
          {boundEvidence?.preview ? (
            <p className="mt-1 break-words">
              Assignment {boundEvidence.preview.assignment_id}: candidate{' '}
              {boundEvidence.preview.candidate_validation_status}; native{' '}
              {boundEvidence.preview.native_validation_status ?? 'not reported'}
              .
            </p>
          ) : (
            <p className="mt-1 text-ink-muted">
              Not reported — load an assignment preview in Sessions. Service
              completion does not establish validation.
            </p>
          )}
          {boundEvidence && (
            <p className="mt-2 text-xs text-ink-muted">
              Latest evidence read:{' '}
              <time dateTime={boundEvidence.observedAt}>
                {new Date(boundEvidence.observedAt).toLocaleString()}
              </time>
              . Recheck before acting.
            </p>
          )}
        </div>
        {saved.failed && (
          <p className="notice notice-danger mt-3" role="alert">
            Saved run selection could not be read. Restore app storage and open
            Sessions for recovery.
          </p>
        )}
        <Link
          className="mt-3 inline-block break-all text-sm text-accent underline"
          to={
            offeredRun
              ? `/sessions?run=${encodeURIComponent(offeredRun)}`
              : '/sessions'
          }
        >
          {offeredRun ? `Open run ${offeredRun}` : 'Open Sessions'}
        </Link>
      </section>
    </div>
  )
}

function ViewButton({
  selected,
  onClick,
  children,
}: {
  selected: boolean
  onClick: () => void
  children: string
}) {
  return (
    <button
      type="button"
      className={`rounded px-3 py-1.5 text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent ${
        selected
          ? 'bg-surface-raised font-medium text-ink ring-1 ring-accent'
          : 'text-ink-muted hover:text-ink'
      }`}
      aria-pressed={selected}
      onClick={onClick}
    >
      {children}
    </button>
  )
}

type AccountQuotaRow = {
  key: string
  provider: ProviderDescriptor
  accountId: string
  displayName: string
  isSelectedForLaunch: boolean
  isActive: boolean
}

function accountQuotaRows(
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
): AccountQuotaRow[] {
  const rows: AccountQuotaRow[] = []
  for (const provider of providers) {
    const listing = listings.find((item) => item.providerId === provider.id)
    if (listing === undefined) continue
    for (const account of listing.accounts) {
      rows.push({
        key: `${provider.id}:${account.id}`,
        provider,
        accountId: account.id,
        displayName: accountDisplayName(account),
        isSelectedForLaunch: account.isSelectedForLaunch,
        isActive: account.isActive,
      })
    }
  }
  return rows
}

function snapshotsFor(
  result: ProviderQuotaList | undefined,
  accountId: string,
): ProviderQuotaList['snapshots'] {
  if (result === undefined) return []
  return result.snapshots.filter((snapshot) => snapshot.accountId === accountId)
}

function adapterStatusNotes(
  providers: ProviderDescriptor[],
  listings: ProviderAccountList[],
  quota: ProviderQuotaList[],
): string[] {
  const notes: string[] = []
  for (const listing of listings) {
    const name = providerName(providers, listing.providerId)
    switch (listing.outcome.kind) {
      case 'failed':
        if (listing.outcome.error.kind === 'account-authority-unavailable')
          break
        notes.push(
          `${name}: account listing failed — ${listing.outcome.error.message}`,
        )
        break
      case 'listed-with-error':
        if (listing.outcome.error.kind === 'account-authority-unavailable')
          break
        notes.push(`${name}: ${listing.outcome.error.message}`)
        break
      case 'not-implemented':
        notes.push(
          `${name}: account listing is not implemented; account availability is unverified.`,
        )
        break
      default:
        break
    }
  }
  for (const result of quota) {
    if (result.outcome.kind !== 'failed') continue
    if (result.outcome.error.kind === 'account-authority-unavailable') continue
    const listing = listings.find(
      (item) => item.providerId === result.providerId,
    )
    if (listing !== undefined && listing.accounts.length > 0) continue
    notes.push(
      `${providerName(providers, result.providerId)}: quota collection failed — ${result.outcome.error.message}`,
    )
  }
  for (const provider of providers) {
    if (!provider.capabilities.includes('launch-tool')) continue
    const listing = listings.find((item) => item.providerId === provider.id)
    if (listing === undefined) continue
    const storedComplete = listing.accounts.filter(
      (account) => account.isStored && !account.isIncomplete,
    )
    if (storedComplete.length === 0) continue
    if (storedComplete.some((account) => account.isSelectedForLaunch)) continue
    notes.push(
      `${provider.displayName} has stored accounts but none is selected for app launch.`,
    )
  }
  return notes
}

function isAuthorityError(
  cause: unknown,
): cause is Pick<AccountAuthorityError, 'code' | 'state' | 'message'> {
  return (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    cause.code === 'account-authority-unavailable' &&
    'message' in cause &&
    typeof cause.message === 'string' &&
    'state' in cause &&
    (cause.state === 'setup-required' ||
      cause.state === 'invalid-configuration' ||
      cause.state === 'unavailable')
  )
}

/** Group only typed authority failures; other adapter diagnostics stay independent. */
function accountAuthorityIssues(
  listings: ProviderAccountList[],
  quota: ProviderQuotaList[],
  requests: { source: string; cause: unknown }[],
) {
  const issues = new Map<
    string,
    {
      key: string
      message: string
      path: string | null
      state: AccountAuthorityError['state'] | undefined
      sources: string[]
      providerIds: string[]
    }
  >()
  function add(
    source: string,
    message: string,
    path: string | null,
    providerId?: string,
    state?: AccountAuthorityError['state'],
  ) {
    const key = JSON.stringify([message, path, state])
    let issue = issues.get(key)
    if (issue === undefined) {
      issue = { key, message, path, state, sources: [], providerIds: [] }
      issues.set(key, issue)
    }
    if (!issue.sources.includes(source)) issue.sources.push(source)
    if (providerId !== undefined && !issue.providerIds.includes(providerId)) {
      issue.providerIds.push(providerId)
    }
  }
  for (const { source, cause } of requests) {
    if (isAuthorityError(cause))
      add(source, cause.message, null, undefined, cause.state)
  }
  for (const listing of listings) {
    if (
      (listing.outcome.kind === 'failed' ||
        listing.outcome.kind === 'listed-with-error') &&
      listing.outcome.error.kind === 'account-authority-unavailable'
    ) {
      const { message, path } = listing.outcome.error
      add('account listing', message, path, listing.providerId)
    }
  }
  for (const result of quota) {
    if (
      result.outcome.kind === 'failed' &&
      result.outcome.error.kind === 'account-authority-unavailable'
    ) {
      const { message, path } = result.outcome.error
      add('quota collection', message, path, result.providerId)
    }
  }
  return [...issues.values()]
}

function providerName(
  providers: ProviderDescriptor[],
  providerId: string,
): string {
  return (
    providers.find((provider) => provider.id === providerId)?.displayName ??
    providerId
  )
}
