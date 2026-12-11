import { render, screen, waitFor, within } from '@testing-library/react'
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
import {
  accountAuthorityState,
  listAccounts,
  listProviders,
  listQuota,
  type AccountAuthorityState,
} from '@/lib/tauri'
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
    checkGeneration: 1,
  })),
  listAccounts: vi.fn(),
  listProviders: vi.fn(),
  listQuota: vi.fn(),
}))

describe('Dashboard quota visibility', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(accountAuthorityState).mockResolvedValue({
      state: 'ready',
      message: 'Account authority is ready.',
      checkGeneration: 1,
    })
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
    vi.mocked(listAccounts).mockResolvedValue(
      PROVIDERS.map((item) => listing(item, [])),
    )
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

  it('summarizes the shared first-run failure once with distinct provider names and accessible details', async () => {
    const user = userEvent.setup()
    const providers = [...PROVIDERS, provider('copilot', 'GitHub Copilot')]
    const message = 'Managed Windows authority connection record is required.'
    vi.mocked(accountAuthorityState).mockResolvedValue({
      state: 'setup-required',
      message: 'Account authority setup required.',
      checkGeneration: 12,
    })
    vi.mocked(listProviders).mockResolvedValue(providers)
    vi.mocked(listAccounts).mockResolvedValue(
      providers.map((item) => failedListing(item, message)),
    )
    vi.mocked(listQuota).mockResolvedValue(
      providers.map((item) => failedQuota(item, message)),
    )

    render(<Dashboard />, { wrapper: MemoryRouter })

    const summary = await screen.findByRole('region', {
      name: 'Account authority',
    })
    expect(
      await within(summary).findByText(/Affected providers \(6\)/),
    ).toHaveTextContent(providers.map((item) => item.displayName).join(', '))
    expect(
      screen.getAllByRole('heading', { name: 'Account authority' }),
    ).toHaveLength(1)
    expect(
      within(summary).getByRole('link', {
        name: 'Settings → Account authority',
      }),
    ).toHaveAttribute('href', '/settings')
    expect(
      screen.queryByRole('list', { name: 'Adapter status' }),
    ).not.toBeInTheDocument()
    expect(screen.getByText(/Account availability is unverified/)).toBeVisible()
    expect(screen.queryByText(/No accounts are listed/)).not.toBeInTheDocument()
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open Workbench' }),
    ).toHaveAttribute('href', '/workbench')
    expect(screen.getByRole('link', { name: 'Open Sessions' })).toHaveAttribute(
      'href',
      '/sessions',
    )
    expect(screen.getByRole('link', { name: 'Open Accounts' })).toHaveAttribute(
      'href',
      '/accounts',
    )
    expect(screen.getByText(message, { exact: false })).not.toBeVisible()

    await user.click(
      within(summary).getByText('Account authority technical details'),
    )
    expect(
      within(summary).getByText(/Last completed check 12: setup-required/),
    ).toBeVisible()
    expect(within(summary).getAllByRole('listitem')).toHaveLength(1)
    expect(within(summary).getByRole('listitem')).toHaveTextContent(
      'account listing, quota collection',
    )
    expect(within(summary).getByText(message, { exact: false })).toBeVisible()
    expect(invoke).not.toHaveBeenCalled()
  })

  it('keeps distinct provider failures and successful zero quota beside a shared authority failure', async () => {
    const user = userEvent.setup()
    const [successful, blocked, distinct, retained, missing] = PROVIDERS as [
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
      ProviderDescriptor,
    ]
    const message = 'Authority connection unavailable'
    vi.mocked(listAccounts).mockResolvedValue([
      listing(successful),
      failedListing(blocked, message),
      {
        ...failedListing(distinct, message),
        outcome: {
          kind: 'failed',
          error: { kind: 'config-read', path: 'config.json', message },
        },
      },
      {
        ...listing(retained),
        outcome: {
          kind: 'listed-with-error',
          error: {
            kind: 'credential-store-unavailable',
            path: null,
            message: 'Credential store locked',
          },
        },
      },
    ])
    const capturedAt = '2026-08-20T10:00:00Z'
    const resetsAt = '2026-08-20T15:00:00Z'
    vi.mocked(listQuota).mockResolvedValue([
      {
        providerId: successful.id,
        planLabel: 'Pro',
        outcome: { kind: 'available' },
        snapshots: [
          {
            accountId: account(successful).id,
            model: null,
            utilization: 1,
            windowLabel: '5 hours',
            capturedAt,
            resetsAt,
            source: 'local-file',
          },
        ],
      },
      failedQuota(blocked, message),
      {
        ...failedQuota(distinct, 'Quota cache damaged'),
        outcome: {
          kind: 'failed',
          error: {
            kind: 'invalid-snapshot',
            path: null,
            message: 'Quota cache damaged',
          },
        },
      },
      noSignal(retained.id),
      noSignal(missing.id),
    ])
    render(<Dashboard />, { wrapper: MemoryRouter })

    const card = await screen.findByRole('article', {
      name: `${accountLabel(successful)} quota`,
    })
    expect(within(card).getByText('0% remaining')).toBeVisible()
    expect(within(card).getByRole('progressbar')).toHaveAttribute(
      'aria-valuenow',
      '0',
    )
    expect(within(card).getByTitle(capturedAt)).toBeVisible()
    expect(within(card).getByTitle(resetsAt)).toBeVisible()
    expect(within(card).getByText(/Reset has passed/)).toBeVisible()
    expect(within(card).getByText(/Source: local-file/)).toBeVisible()
    const summary = screen.getByRole('region', { name: 'Account authority' })
    expect(
      within(summary).getByText(/Affected providers \(1\)/),
    ).toHaveTextContent(blocked.displayName)
    expect(within(summary).getByRole('status')).not.toHaveTextContent(
      'Account authority is ready.',
    )
    const notes = screen.getByRole('list', { name: 'Adapter status' })
    expect(notes).toHaveTextContent(
      `${distinct.displayName}: account listing failed — ${message}`,
    )
    expect(notes).toHaveTextContent('Quota cache damaged')
    expect(notes).toHaveTextContent('Credential store locked')
    expect(notes).toHaveTextContent(
      `${missing.displayName}: account listing result missing; account availability is unverified.`,
    )
    const retainedCard = screen.getByRole('article', {
      name: `${accountLabel(retained)} quota`,
    })
    expect(
      within(retainedCard).getByText('No quota signal available'),
    ).toBeVisible()
    expect(
      within(retainedCard).queryByRole('progressbar'),
    ).not.toBeInTheDocument()
    await user.click(
      within(summary).getByText('Account authority technical details'),
    )
    expect(within(summary).getAllByRole('listitem')).toHaveLength(1)
  })

  it('keeps listed accounts while pointing shared quota failures to the summary in either view', async () => {
    const user = userEvent.setup()
    vi.mocked(listQuota).mockResolvedValue(
      PROVIDERS.map((item) =>
        failedQuota(item, 'Authority temporarily unreachable'),
      ),
    )
    render(<Dashboard />, { wrapper: MemoryRouter })

    await screen.findByRole('list', { name: 'Quota grid' })
    for (const provider of PROVIDERS) {
      const card = screen.getByRole('article', {
        name: `${accountLabel(provider)} quota`,
      })
      expect(within(card).getByText(/Quota unverified/)).toBeVisible()
      expect(
        within(card).getByRole('link', { name: 'See account authority' }),
      ).toHaveAttribute('href', '#account-authority-heading')
      expect(within(card).queryByRole('alert')).not.toBeInTheDocument()
      expect(
        within(card).queryByText('No quota signal available'),
      ).not.toBeInTheDocument()
    }
    await user.click(screen.getByRole('button', { name: 'List' }))
    expect(screen.getByRole('list', { name: 'Quota list' })).toBeVisible()
    expect(
      screen.getAllByRole('heading', { name: 'Account authority' }),
    ).toHaveLength(1)
    expect(screen.getAllByRole('article')).toHaveLength(PROVIDERS.length)
  })

  it.each([
    'missing',
    'failed',
    'not-implemented',
    'listed-with-error',
  ] as const)(
    'does not describe %s account results as zero accounts',
    async (kind) => {
      vi.mocked(listProviders).mockResolvedValue([CLAUDE_PROVIDER])
      vi.mocked(listAccounts).mockResolvedValue(
        kind === 'missing'
          ? []
          : [
              {
                ...listing(CLAUDE_PROVIDER, []),
                outcome:
                  kind === 'not-implemented'
                    ? { kind }
                    : {
                        kind,
                        error: {
                          kind: 'config-read',
                          path: null,
                          message: 'Account file unreadable',
                        },
                      },
              },
            ],
      )
      render(<Dashboard />, { wrapper: MemoryRouter })
      expect(
        await screen.findByText(/Account availability is unverified/),
      ).toBeVisible()
      expect(
        screen.queryByText(/No accounts are listed/),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('progressbar')).not.toBeInTheDocument()
    },
  )

  it('refreshes authority and provider results together after ordinary retry recovery', async () => {
    const user = userEvent.setup()
    vi.mocked(accountAuthorityState).mockResolvedValueOnce({
      state: 'setup-required',
      message: 'Managed authority setup required.',
      checkGeneration: 8,
    })
    vi.mocked(listAccounts).mockResolvedValueOnce(
      PROVIDERS.map((item) =>
        failedListing(item, 'Install the managed authority connection'),
      ),
    )
    vi.mocked(listQuota).mockResolvedValueOnce(
      PROVIDERS.map((item) =>
        failedQuota(item, 'Install the managed authority connection'),
      ),
    )
    render(<Dashboard />, { wrapper: MemoryRouter })
    expect(await screen.findByText(/Affected providers \(5\)/)).toBeVisible()

    await user.click(
      screen.getByRole('button', { name: 'Refresh account summary' }),
    )
    expect(
      await screen.findByRole('list', { name: 'Quota grid' }),
    ).toBeVisible()
    expect(screen.getByText('Account authority is ready.')).toBeVisible()
    expect(screen.queryByText(/Affected providers/)).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Install the managed authority connection/),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Account availability is unverified/),
    ).not.toBeInTheDocument()
    expect(screen.getAllByText('No quota signal available')).toHaveLength(
      PROVIDERS.length,
    )
    for (const request of [
      accountAuthorityState,
      listProviders,
      listAccounts,
      listQuota,
    ]) {
      expect(request).toHaveBeenCalledTimes(2)
    }
    expect(invoke).not.toHaveBeenCalled()
  })

  it('retains different authority diagnostics inside the shared summary', async () => {
    const user = userEvent.setup()
    vi.mocked(listProviders).mockResolvedValue([
      CLAUDE_PROVIDER,
      CODEX_PROVIDER,
    ])
    vi.mocked(listAccounts).mockResolvedValue([
      failedListing(CLAUDE_PROVIDER, 'Authority connection record missing'),
      failedListing(CODEX_PROVIDER, 'Authority connection refused'),
    ])
    vi.mocked(listQuota).mockResolvedValue([
      failedQuota(CLAUDE_PROVIDER, 'Authority connection record missing'),
      failedQuota(CODEX_PROVIDER, 'Authority connection refused'),
    ])
    render(<Dashboard />, { wrapper: MemoryRouter })
    const affected = await screen.findByText(/Affected providers \(2\)/)
    expect(affected).toHaveTextContent('Claude Code, Codex CLI')
    const summary = screen.getByRole('region', { name: 'Account authority' })
    await user.click(
      within(summary).getByText('Account authority technical details'),
    )
    const diagnostics = within(summary).getAllByRole('listitem')
    expect(diagnostics).toHaveLength(2)
    expect(diagnostics[0]).toHaveTextContent(
      'Claude Code: account-authority-unavailable. Authority connection record missing',
    )
    expect(diagnostics[1]).toHaveTextContent(
      'Codex CLI: account-authority-unavailable. Authority connection refused',
    )
  })

  it('shows an ordinary quota request failure after a previous authority failure', async () => {
    const user = userEvent.setup()
    vi.mocked(listQuota)
      .mockResolvedValueOnce(
        PROVIDERS.map((item) => failedQuota(item, 'Old authority failure')),
      )
      .mockRejectedValueOnce(new Error('Quota command unavailable'))
    render(<Dashboard />, { wrapper: MemoryRouter })
    await screen.findByText(/Affected providers/)
    await user.click(
      screen.getByRole('button', { name: 'Refresh account summary' }),
    )
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Refresh account summary' }),
      ).toBeEnabled(),
    )
    expect(screen.queryByText(/Affected providers/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Old authority failure/)).not.toBeInTheDocument()
    for (const provider of PROVIDERS) {
      const card = screen.getByRole('article', {
        name: `${accountLabel(provider)} quota`,
      })
      expect(within(card).getByRole('alert')).toHaveTextContent(
        'Quota command unavailable',
      )
      expect(
        within(card).queryByText(/Quota unverified/),
      ).not.toBeInTheDocument()
    }
  })

  it('offers the remembered run without inventing current progress', async () => {
    const id = 'wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    localStorage.setItem('mars.sessions.v1.selected', id)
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
        mars: { available: false },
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
        project: { handle: 'p', name: 'MARS', path: 'C:/code/mars' },
        tree: {
          handle: 't',
          name: 'Daily work',
          path: 'C:/code/mars/daily',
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
    expect(screen.getByText('C:/code/mars/daily')).toBeVisible()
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

describe('Dashboard native account authority errors', () => {
  beforeEach(async () => {
    vi.clearAllMocks()
    localStorage.clear()
    const native =
      await vi.importActual<typeof import('@/lib/tauri')>('@/lib/tauri')
    vi.mocked(accountAuthorityState).mockImplementation(
      native.accountAuthorityState,
    )
    vi.mocked(listProviders).mockImplementation(native.listProviders)
    vi.mocked(listAccounts).mockImplementation(native.listAccounts)
    vi.mocked(listQuota).mockImplementation(native.listQuota)
  })

  it.each(['setup-required', 'invalid-configuration', 'unavailable'] as const)(
    'groups typed native %s rejections and recovers through Retry account authority',
    async (state) => {
      const user = userEvent.setup()
      let recovered = false
      const cause = {
        code: 'account-authority-unavailable',
        state,
        message:
          'Open Settings and retry account authority after operator setup.',
        privateConnection: 'secret-must-never-be-rendered',
      }
      vi.mocked(invoke).mockImplementation(async (command) => {
        if (!recovered) throw cause
        switch (command) {
          case 'account_authority_state':
            return {
              state: 'ready',
              message: 'Account authority is ready.',
              checkGeneration: 4,
            } satisfies AccountAuthorityState
          case 'list_providers':
            return [CLAUDE_PROVIDER]
          case 'list_accounts':
            return [listing(CLAUDE_PROVIDER)]
          case 'list_quota':
            return [noSignal(CLAUDE_PROVIDER.id)]
          default:
            throw new Error(`Unexpected command: ${command}`)
        }
      })
      render(<Dashboard />, { wrapper: MemoryRouter })
      expect(
        await screen.findByText(/Account authority state could not be checked/),
      ).toBeVisible()
      await waitFor(() =>
        expect(
          screen.getByRole('button', { name: 'Retry account authority' }),
        ).toBeEnabled(),
      )
      const summary = screen.getByRole('region', { name: 'Account authority' })
      expect(
        within(summary).getByRole('link', {
          name: 'Settings → Account authority',
        }),
      ).toHaveAttribute('href', '/settings')
      expect(screen.queryByText(/Affected providers/)).not.toBeInTheDocument()
      expect(
        screen.queryByText(/No providers were returned/),
      ).not.toBeInTheDocument()
      expect(
        screen.queryByText(/No accounts are listed/),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      await user.click(
        within(summary).getByText('Account authority technical details'),
      )
      const diagnostic = within(summary).getByRole('listitem')
      expect(diagnostic).toHaveTextContent(
        `account-authority-unavailable (${state})`,
      )
      expect(diagnostic).toHaveTextContent('providers, accounts, quota')
      expect(diagnostic).toHaveTextContent(cause.message)
      expect(
        screen.queryByText(
          /\[object Object\]|secret-must-never-be-rendered|privateConnection/,
        ),
      ).not.toBeInTheDocument()
      expect(screen.queryByText(/Last completed check/)).not.toBeInTheDocument()

      recovered = true
      await user.click(
        screen.getByRole('button', { name: 'Retry account authority' }),
      )
      expect(
        await screen.findByText('Account authority is ready.'),
      ).toBeVisible()
      expect(
        await screen.findByRole('article', {
          name: `${accountLabel(CLAUDE_PROVIDER)} quota`,
        }),
      ).toBeVisible()
      expect(
        screen.queryByText(cause.message, { exact: false }),
      ).not.toBeInTheDocument()
      expect(
        screen.queryByText(/Account authority state could not be checked/),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
        'account_authority_state',
        'list_providers',
        'list_accounts',
        'list_quota',
        'account_authority_state',
        'list_providers',
        'list_accounts',
        'list_quota',
      ])
    },
  )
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

function failedListing(
  item: ProviderDescriptor,
  message: string,
): ProviderAccountList {
  return {
    ...listing(item, []),
    outcome: {
      kind: 'failed',
      error: {
        kind: 'account-authority-unavailable',
        path: null,
        message,
      },
    },
  }
}

function failedQuota(
  item: ProviderDescriptor,
  message: string,
): ProviderQuotaList {
  return {
    ...noSignal(item.id),
    outcome: {
      kind: 'failed',
      error: {
        kind: 'account-authority-unavailable',
        path: null,
        message,
      },
    },
  }
}
