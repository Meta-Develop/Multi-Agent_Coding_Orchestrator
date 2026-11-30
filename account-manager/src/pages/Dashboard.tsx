import { useContext, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { OverviewContext } from '@/App'
import { rememberedRun, runOutcome } from '@/lib/sessions'
import AccountAuthorityNotice from '@/components/AccountAuthorityNotice'
import { accountDisplayName } from '@/components/AccountActions'
import AccountQuotaCard, { type QuotaView } from '@/components/AccountQuotaCard'
import PageHeader from '@/components/PageHeader'
import { listAccounts, listProviders, listQuota } from '@/lib/tauri'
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
  const [summaryError, setSummaryError] = useState<string | null>(null)
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [quota, setQuota] = useState<ProviderQuotaList[]>([])
  const [quotaError, setQuotaError] = useState<string | null>(null)
  const [quotaLoading, setQuotaLoading] = useState(true)
  const [quotaView, setQuotaView] = useState<QuotaView>('grid')

  useEffect(() => {
    let cancelled = false
    setSummaryLoading(true)
    setQuotaLoading(true)
    setQuotaError(null)

    Promise.allSettled([
      Promise.resolve().then(listProviders),
      Promise.resolve().then(() => listAccounts()),
    ]).then(([providerResult, listingResult]) => {
      if (cancelled) return

      const failures: string[] = []
      if (providerResult.status === 'fulfilled') {
        setProviders(providerResult.value)
      } else {
        failures.push(`providers: ${String(providerResult.reason)}`)
      }
      if (listingResult.status === 'fulfilled') {
        setListings(listingResult.value)
      } else {
        failures.push(`accounts: ${String(listingResult.reason)}`)
      }
      setSummaryError(failures.length === 0 ? null : failures.join('; '))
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
        setQuotaError(String(cause))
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
  const statusNotes = adapterStatusNotes(providers, listings, quota)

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
          disabled={summaryLoading || quotaLoading}
          onClick={() => setRetryVersion((value) => value + 1)}
        >
          Refresh account summary
        </button>
      </div>
      <WorkOverview />
      {summaryLoading && (
        <p className="text-sm text-ink-muted" role="status">
          Loading summary…
        </p>
      )}
      {summaryError !== null && (
        <p className="notice notice-danger mb-4" role="alert">
          Failed to load dashboard summary: {summaryError}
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
      {!summaryLoading && providers.length === 0 && (
        <p className="notice mb-4">
          No providers were returned. Retry the account summary or open Accounts
          to check setup.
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
        {!summaryLoading && providers.length > 0 && rows.length === 0 && (
          <p className="mt-4 text-sm text-ink-muted">
            No accounts are listed. Open Accounts to add or inspect an account,
            then refresh this summary.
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
                    requestError={quotaError}
                    loading={quotaLoading}
                    view={quotaView}
                  />
                </li>
              )
            })}
          </ul>
        )}
      </section>
      <div className="mt-5">
        <AccountAuthorityNotice
          onRetry={() => setRetryVersion((value) => value + 1)}
        />
      </div>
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
              {session.run.maco.lifecycle ?? session.run.state}. Assignment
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
        notes.push(
          `${name}: account listing failed — ${listing.outcome.error.message}`,
        )
        break
      case 'listed-with-error':
        notes.push(`${name}: ${listing.outcome.error.message}`)
        break
      default:
        break
    }
  }
  for (const result of quota) {
    if (result.outcome.kind !== 'failed') continue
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

function providerName(
  providers: ProviderDescriptor[],
  providerId: string,
): string {
  return (
    providers.find((provider) => provider.id === providerId)?.displayName ??
    providerId
  )
}
