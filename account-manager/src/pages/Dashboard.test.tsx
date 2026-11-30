import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '@/pages/Dashboard'
import {
  OverviewContext,
  type OverviewEvidence,
  type OverviewSession,
} from '@/App'
import { invoke } from '@tauri-apps/api/core'
import { listAccounts, listProviders, listQuota } from '@/lib/tauri'
import type {
  Account,
  ProviderAccountList,
  ProviderDescriptor,
  ProviderQuotaList,
} from '@/types'

vi.mock('@/lib/tauri', () => ({
  accountAuthorityState: vi.fn(async () => ({
    state: 'ready',
    message: 'Account authority is ready.',
  })),
  listAccounts: vi.fn(),
  listProviders: vi.fn(),
  listQuota: vi.fn(),
}))

describe('Dashboard quota visibility', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    vi.mocked(listProviders).mockResolvedValue(PROVIDERS)
    vi.mocked(listAccounts).mockResolvedValue(
      PROVIDERS.map((item) => listing(item)),
    )
    vi.mocked(listQuota).mockResolvedValue(
      PROVIDERS.map((item) => noSignal(item.id)),
    )
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('keeps the account name visible next to an honest no-signal state', async () => {
    render(<Dashboard />, { wrapper: MemoryRouter })

    for (const provider of PROVIDERS) {
      const name = accountLabel(provider)
      const card = await screen.findByRole('article', {
        name: `${name} quota`,
      })
      expect(within(card).getByText(name)).toBeVisible()
      expect(within(card).getByText(provider.displayName)).toBeVisible()
      expect(within(card).getByText('No quota signal available')).toBeVisible()
      expect(within(card).queryByText(/% remaining/)).not.toBeInTheDocument()
      expect(within(card).queryByRole('progressbar')).not.toBeInTheDocument()
      expect(within(card).getByText('—')).toBeVisible()
    }
  })

  it('switches between accessible grid and list views', async () => {
    const user = userEvent.setup()
    render(<Dashboard />, { wrapper: MemoryRouter })

    expect(
      await screen.findByRole('list', { name: 'Quota grid' }),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: 'Grid' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(screen.getByRole('button', { name: 'List' })).toHaveAttribute(
      'aria-pressed',
      'false',
    )

    await user.click(screen.getByRole('button', { name: 'List' }))

    expect(screen.getByRole('list', { name: 'Quota list' })).toBeVisible()
    expect(screen.getByRole('button', { name: 'List' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(screen.getAllByRole('article')).toHaveLength(PROVIDERS.length)
    expect(
      screen.getByRole('article', {
        name: `${accountLabel(CLAUDE_PROVIDER)} quota`,
      }),
    ).toBeVisible()
  })

  it('shows name, remaining quota, and reset on the same sourced card', async () => {
    const provider = CLAUDE_PROVIDER
    const capturedAt = '2026-08-20T10:00:00Z'
    const resetsAt = '2026-08-20T15:00:00Z'
    vi.mocked(listProviders).mockResolvedValue([provider])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(provider, [
        account(provider, { id: 'work', label: 'Work', isActive: true }),
      ]),
    ])
    vi.mocked(listQuota).mockResolvedValue([
      {
        providerId: provider.id,
        planLabel: 'Pro',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: 'work',
            model: 'claude-sonnet',
            utilization: 0.25,
            windowLabel: '5 hours',
            resetsAt,
            capturedAt,
            source: 'local-file',
          },
        ],
      },
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const card = await screen.findByRole('article', {
      name: 'Work quota',
    })
    expect(within(card).getByText('Work')).toBeVisible()
    expect(within(card).getByText('Tool reports active')).toBeVisible()
    expect(within(card).getByText(provider.displayName)).toBeVisible()
    expect(within(card).getByText('75% remaining')).toBeVisible()
    expect(within(card).getByRole('progressbar')).toHaveAttribute(
      'aria-valuenow',
      '75',
    )
    expect(within(card).getByText('Pro')).toBeVisible()
    expect(within(card).getByText('5 hours')).toBeVisible()
    expect(within(card).getByTitle(capturedAt)).toHaveAttribute(
      'dateTime',
      capturedAt,
    )
    expect(within(card).getByText(/Source: local-file/)).toBeVisible()
    expect(within(card).getByText(/Reset has passed/)).toBeVisible()
    expect(within(card).getByTitle(resetsAt)).toHaveAttribute(
      'dateTime',
      resetsAt,
    )
  })

  it('renders collection failures distinctly from no-signal states', async () => {
    const failedProvider = CLAUDE_PROVIDER
    const emptyProvider = CODEX_PROVIDER
    vi.mocked(listProviders).mockResolvedValue([failedProvider, emptyProvider])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(failedProvider),
      listing(emptyProvider),
    ])
    vi.mocked(listQuota).mockResolvedValue([
      {
        providerId: failedProvider.id,
        planLabel: null,
        snapshots: [],
        outcome: {
          kind: 'failed',
          error: {
            kind: 'config-read',
            path: null,
            message: 'Quota cache is unreadable',
          },
        },
      },
      noSignal(emptyProvider.id),
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const failedCard = await screen.findByRole('article', {
      name: `${accountLabel(failedProvider)} quota`,
    })
    expect(
      within(failedCard).getByText(accountLabel(failedProvider)),
    ).toBeVisible()
    expect(within(failedCard).getByRole('alert')).toHaveTextContent(
      'Quota collection failed: Quota cache is unreadable',
    )
    expect(
      within(failedCard).queryByText('No quota signal available'),
    ).not.toBeInTheDocument()

    const emptyCard = screen.getByRole('article', {
      name: `${accountLabel(emptyProvider)} quota`,
    })
    expect(
      within(emptyCard).getByText(accountLabel(emptyProvider)),
    ).toBeVisible()
    expect(
      within(emptyCard).getByText('No quota signal available'),
    ).toBeVisible()
    expect(within(emptyCard).queryByRole('alert')).not.toBeInTheDocument()
    expect(within(emptyCard).getByText('—')).toBeVisible()
  })

  it('treats a missing provider result as an error', async () => {
    vi.mocked(listProviders).mockResolvedValue([CLAUDE_PROVIDER])
    vi.mocked(listAccounts).mockResolvedValue([listing(CLAUDE_PROVIDER)])
    vi.mocked(listQuota).mockResolvedValue([])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const card = await screen.findByRole('article', {
      name: `${accountLabel(CLAUDE_PROVIDER)} quota`,
    })
    expect(within(card).getByText(accountLabel(CLAUDE_PROVIDER))).toBeVisible()
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Quota result missing for this provider.',
    )
    expect(
      within(card).queryByText('No quota signal available'),
    ).not.toBeInTheDocument()
  })

  it('shows the app-launch chip only on selected accounts', async () => {
    const launchProvider = provider('grok-cli', 'Grok CLI', 'experimental', [
      'launch-tool',
    ])
    const otherProvider = CLAUDE_PROVIDER
    vi.mocked(listProviders).mockResolvedValue([launchProvider, otherProvider])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(launchProvider, [
        account(launchProvider, {
          id: 'selected',
          label: 'Grok selected',
          isSelectedForLaunch: true,
        }),
        account(launchProvider, {
          id: 'not-selected',
          label: 'Grok other',
          isSelectedForLaunch: false,
        }),
      ]),
      listing(otherProvider, [
        account(otherProvider, { isSelectedForLaunch: false }),
      ]),
    ])
    vi.mocked(listQuota).mockResolvedValue([
      noSignal(launchProvider.id),
      noSignal(otherProvider.id),
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const selectedCard = await screen.findByRole('article', {
      name: 'Grok selected quota',
    })
    const selectedChip = within(selectedCard).getByText(
      'Selected for app launch',
    )
    expect(selectedChip).toBeVisible()
    expect(selectedChip).toHaveClass('chip', 'chip-accent')

    const notSelectedCard = screen.getByRole('article', {
      name: 'Grok other quota',
    })
    expect(
      within(notSelectedCard).queryByText('Selected for app launch'),
    ).not.toBeInTheDocument()

    const claudeCard = screen.getByRole('article', {
      name: `${accountLabel(otherProvider)} quota`,
    })
    expect(
      within(claudeCard).queryByText('Selected for app launch'),
    ).not.toBeInTheDocument()
  })

  it('warns when a launch-tool provider has stored accounts but none selected', async () => {
    const launchProvider = provider(
      'gemini-cli',
      'Gemini CLI',
      'experimental',
      ['launch-tool'],
    )
    const noLaunchProvider = CODEX_PROVIDER
    vi.mocked(listProviders).mockResolvedValue([
      launchProvider,
      noLaunchProvider,
    ])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(launchProvider, [
        account(launchProvider, { isSelectedForLaunch: false }),
      ]),
      listing(noLaunchProvider, [
        account(noLaunchProvider, { isSelectedForLaunch: false }),
      ]),
    ])
    vi.mocked(listQuota).mockResolvedValue([
      noSignal(launchProvider.id),
      noSignal(noLaunchProvider.id),
    ])

    render(<Dashboard />, { wrapper: MemoryRouter })

    const status = await screen.findByRole('list', { name: 'Adapter status' })
    expect(status).toHaveTextContent(
      'Gemini CLI has stored accounts but none is selected for app launch.',
    )
    expect(status).not.toHaveTextContent('Codex CLI has stored accounts')
  })

  it('does not warn for launch-tool providers when an account is selected', async () => {
    const launchProvider = provider('grok-cli', 'Grok CLI', 'experimental', [
      'launch-tool',
    ])
    vi.mocked(listProviders).mockResolvedValue([launchProvider])
    vi.mocked(listAccounts).mockResolvedValue([
      listing(launchProvider, [
        account(launchProvider, { isSelectedForLaunch: true }),
      ]),
    ])
    vi.mocked(listQuota).mockResolvedValue([noSignal(launchProvider.id)])

    render(<Dashboard />, { wrapper: MemoryRouter })

    await screen.findByRole('article', {
      name: `${accountLabel(launchProvider)} quota`,
    })
    expect(
      screen.queryByRole('list', { name: 'Adapter status' }),
    ).not.toBeInTheDocument()
  })

  it('keeps the account row when quota loading rejects', async () => {
    vi.mocked(listProviders).mockResolvedValue([CLAUDE_PROVIDER])
    vi.mocked(listAccounts).mockResolvedValue([listing(CLAUDE_PROVIDER)])
    vi.mocked(listQuota).mockImplementation(() => {
      throw new Error('quota command unavailable')
    })

    render(<Dashboard />, { wrapper: MemoryRouter })

    const card = await screen.findByRole('article', {
      name: `${accountLabel(CLAUDE_PROVIDER)} quota`,
    })
    expect(within(card).getByText(accountLabel(CLAUDE_PROVIDER))).toBeVisible()
    expect(within(card).getByRole('alert')).toHaveTextContent(
      'Quota collection failed: Error: quota command unavailable',
    )
  })

  it('provides concrete first-use actions without connecting or probing accounts', async () => {
    vi.mocked(listAccounts).mockResolvedValue([])
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(screen.getByRole('heading', { name: 'Overview' })).toBeVisible()
    expect(
      screen.getByText(/No workspace selected in this window/),
    ).toBeVisible()
    expect(screen.getByText(/No session observed in this window/)).toBeVisible()
    expect(screen.getByText(/Unknown — load planning questions/)).toBeVisible()
    expect(
      screen.getByText(/Not reported — load an assignment preview/),
    ).toBeVisible()
    expect(
      await screen.findByText(/No accounts are listed. Open Accounts/),
    ).toBeVisible()
    expect(screen.getByRole('link', { name: 'Open Accounts' })).toHaveAttribute(
      'href',
      '/accounts',
    )
    expect(
      screen.getByRole('link', { name: 'Open Workbench' }),
    ).toHaveAttribute('href', '/workbench')
    expect(screen.getByRole('link', { name: 'Open Sessions' })).toHaveAttribute(
      'href',
      '/sessions',
    )
    expect(invoke).not.toHaveBeenCalled()
    expect(listQuota).toHaveBeenCalledTimes(1)
  })

  it('offers the remembered run without inventing current progress', async () => {
    const id = 'wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    localStorage.setItem('maco.sessions.v1.selected', id)
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(
      screen.getByRole('link', { name: `Open run ${id}` }),
    ).toHaveAttribute('href', `/sessions?run=${id}`)
    expect(
      screen.getByText(/current progress has not been observed/),
    ).toBeVisible()
    expect(screen.queryByText(/Running —/)).not.toBeInTheDocument()
    await screen.findByRole('list', { name: 'Quota grid' })
  })

  it('shows only reported evidence bound to the displayed native attempt', async () => {
    const runId = 'wb-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    const nativeId = 'wb-cccccccccccccccccccccccccccccccc'
    const session: OverviewSession = {
      route: 'Remote SSH · operator',
      observedAt: '2026-11-30T06:00:00Z',
      disconnected: true,
      run: {
        run_id: runId,
        native_run_id: nativeId,
        kind: 'task',
        attempt: 2,
        state: 'running',
        terminal: false,
        freshness: 'saved_snapshot',
        maco: { available: false },
      },
    }
    const evidence: OverviewEvidence = {
      runId,
      nativeRunId: nativeId,
      attempt: 2,
      observedAt: '2026-11-30T05:59:00Z',
      questions: {
        run_id: runId,
        available: true,
        native_agent_questions_available: false,
        questions: [
          {
            question_id: 'q1',
            kind: 'planning_clarification',
            native_run_id: nativeId,
            observations: [],
            prompt: 'Which verification target?',
          },
        ],
      },
      preview: {
        assignment_id: 'primary',
        candidate_validation_status: 'pending',
        native_validation_status: 'failed',
      },
    }
    const value = {
      workspace: {
        project: { handle: 'p', name: 'MACO', path: 'C:/code/maco' },
        tree: {
          handle: 't',
          name: 'Daily work',
          path: 'C:/code/maco/daily',
          branch: 'daily',
        },
      },
      session,
      evidence,
      setWorkspace: vi.fn(),
      setSession: vi.fn(),
      setEvidence: vi.fn(),
    }
    const view = render(
      <MemoryRouter>
        <OverviewContext.Provider value={value}>
          <Dashboard />
        </OverviewContext.Provider>
      </MemoryRouter>,
    )
    expect(screen.getByText('Daily work · daily')).toBeVisible()
    expect(screen.getByText('C:/code/maco/daily')).toBeVisible()
    expect(screen.getByText('Which verification target?')).toBeVisible()
    expect(screen.getByText(/candidate pending; native failed/)).toBeVisible()
    expect(screen.getByText(/Saved service snapshot/)).toHaveTextContent(
      'Connection unavailable',
    )
    expect(
      screen.getByRole('link', { name: `Open run ${runId}` }),
    ).toHaveAttribute('href', `/sessions?run=${runId}`)
    view.rerender(
      <MemoryRouter>
        <OverviewContext.Provider
          value={{ ...value, evidence: { ...evidence, attempt: 1 } }}
        >
          <Dashboard />
        </OverviewContext.Provider>
      </MemoryRouter>,
    )
    expect(
      screen.queryByText('Which verification target?'),
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/candidate pending/)).not.toBeInTheDocument()
    await screen.findByRole('list', { name: 'Quota grid' })
  })
})

const CLAUDE_PROVIDER = provider('claude-code', 'Claude Code')
const CODEX_PROVIDER = provider('codex-cli', 'Codex CLI')
const PROVIDERS: ProviderDescriptor[] = [
  CLAUDE_PROVIDER,
  CODEX_PROVIDER,
  provider('cursor', 'Cursor', 'planned'),
  provider('grok-cli', 'Grok CLI'),
  provider('gemini-cli', 'Gemini CLI'),
]

function provider(
  id: string,
  displayName: string,
  maturity: ProviderDescriptor['maturity'] = 'experimental',
  capabilities: ProviderDescriptor['capabilities'] = [],
): ProviderDescriptor {
  return {
    id,
    displayName,
    vendor: 'Vendor',
    authKinds: ['oauth'],
    maturity,
    installState: 'installed',
    capabilities,
  }
}

function accountLabel(item: ProviderDescriptor): string {
  return `${item.displayName} work`
}

function account(
  item: ProviderDescriptor,
  partial: Partial<Account> = {},
): Account {
  return {
    id: `${item.id}-work`,
    providerId: item.id,
    label: accountLabel(item),
    maskedIdentity: 'a***@example.com',
    authKind: 'oauth',
    isActive: false,
    isSelectedForLaunch: false,
    isStored: true,
    isIncomplete: false,
    expiresAt: null,
    ...partial,
  }
}

function listing(
  item: ProviderDescriptor,
  accounts: Account[] = [account(item)],
): ProviderAccountList {
  return {
    providerId: item.id,
    accounts,
    outcome: { kind: 'listed' },
  }
}

function noSignal(providerId: string): ProviderQuotaList {
  return {
    providerId,
    planLabel: null,
    snapshots: [],
    outcome: { kind: 'no-signal' },
  }
}
