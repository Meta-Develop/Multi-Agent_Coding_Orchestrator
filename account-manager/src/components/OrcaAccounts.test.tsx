import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import OrcaAccounts from '@/components/OrcaAccounts'
import Accounts from '@/pages/Accounts'
import { AccountMutationProvider } from '@/lib/accountMutation'
import type { OrcaAccountListing, OrcaProvider } from '@/lib/orcaAccounts'

const runtime = { id: 'fixture-runtime', label: 'Installed fixture Orca' }
function listing(
  provider: OrcaProvider = 'claude',
  selected = 'system-handle',
): OrcaAccountListing {
  const choices = [
    {
      handle: 'system-handle',
      label: 'System default',
      detail: 'Provider’s own sign-in outside Orca',
      isSystem: true,
      needsSignIn: false,
      isCurrentLogin: false,
    },
    {
      handle: 'managed-handle',
      label: 'Work',
      detail: 'fixture@example.invalid · Team',
      isSystem: false,
      needsSignIn: false,
      isCurrentLogin: false,
    },
    {
      handle: 'expired-handle',
      label: 'Expired fixture',
      detail: null,
      isSystem: false,
      needsSignIn: true,
      isCurrentLogin: false,
    },
  ]
  return {
    provider,
    choices: provider === 'antigravity' ? choices.slice(1) : choices,
    selectedHandle: selected,
  }
}
function stub(overrides: Record<string, (...args: unknown[]) => unknown> = {}) {
  const responses: Record<string, (...args: unknown[]) => unknown> = {
    orca_accounts_runtimes: () => [runtime],
    orca_accounts_list: (args) =>
      listing((args as { provider: OrcaProvider }).provider),
    orca_accounts_select: () => listing('claude', 'managed-handle'),
    orca_accounts_open_sign_in: (args) => {
      const { provider } = args as { provider: OrcaProvider }
      return {
        provider,
        destination: provider === 'antigravity' ? 'orcaApp' : 'nativeConsole',
      }
    },
    ...overrides,
  }
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    if (!Object.hasOwn(responses, command))
      throw new Error('Unexpected fixture command')
    const response = responses[command]
    if (!response) throw new Error('Missing fixture response')
    return response(args)
  })
}
async function load() {
  const user = userEvent.setup()
  await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
  await user.click(
    await screen.findByRole('button', { name: 'List Orca accounts' }),
  )
  await screen.findByLabelText('Claude account for Orca')
  return user
}
async function requestSelection() {
  const user = await load()
  await user.selectOptions(
    screen.getByLabelText('Claude account for Orca'),
    'managed-handle',
  )
  await user.click(screen.getByRole('button', { name: 'Select for Orca' }))
  return user
}

describe('Local Orca accounts', () => {
  it.each([
    ['claude', 'Claude'],
    ['codex', 'Codex'],
    ['opencode', 'OpenCode'],
    ['devin', 'Devin'],
  ] as const)(
    'opens %s only on request, clears choices and offers explicit refresh',
    async (provider, name) => {
      stub()
      render(<OrcaAccounts />)
      const user = await load()
      await user.selectOptions(screen.getByLabelText('Orca provider'), provider)
      await user.click(
        screen.getByRole('button', { name: 'List Orca accounts' }),
      )
      await screen.findByLabelText(`${name} account for Orca`)
      await user.click(screen.getByText('Official Orca sign-in'))
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(
            ([command]) => command === 'orca_accounts_open_sign_in',
          ),
      ).toBe(false)
      await user.click(
        screen.getByRole('button', {
          name: `Sign in to ${name} in Orca console`,
        }),
      )
      expect(invoke).toHaveBeenCalledWith('orca_accounts_open_sign_in', {
        runtimeId: runtime.id,
        provider,
      })
      expect(
        await screen.findByText(/Orca sign-in console opened/),
      ).toHaveTextContent('No saved account is confirmed yet')
      expect(
        screen.queryByLabelText(`${name} account for Orca`),
      ).not.toBeInTheDocument()
      expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
      const callCount = vi.mocked(invoke).mock.calls.length
      await user.click(
        screen.getByRole('button', { name: 'Refresh Orca accounts' }),
      )
      expect(vi.mocked(invoke).mock.calls.length).toBe(callCount + 1)
      expect(vi.mocked(invoke).mock.calls.at(-1)).toEqual([
        'orca_accounts_list',
        { runtimeId: runtime.id, provider },
      ])
      expect(
        await screen.findByLabelText(`${name} account for Orca`),
      ).toHaveValue('system-handle')
    },
  )
  it('opens the first-party app for Antigravity and states that Settings navigation is required', async () => {
    stub()
    render(<OrcaAccounts />)
    const user = await load()
    await user.selectOptions(
      screen.getByLabelText('Orca provider'),
      'antigravity',
    )
    await user.click(screen.getByText('Official Orca sign-in'))
    expect(
      screen.getByText(/no external link to this settings section/),
    ).toBeVisible()
    await user.click(
      screen.getByRole('button', {
        name: 'Open Orca for Antigravity settings',
      }),
    )
    expect(invoke).toHaveBeenCalledWith('orca_accounts_open_sign_in', {
      runtimeId: runtime.id,
      provider: 'antigravity',
    })
    expect(
      await screen.findByText(/Orca app open requested/),
    ).toHaveTextContent('Choose Settings → AI Provider Accounts')
    expect(
      screen.queryByText(/orca account add --agent/),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Refresh Orca accounts' }),
    ).toBeEnabled()
  })
  it('locks duplicate handoffs, redacts failure and retains a refresh action', async () => {
    let reject: (error: unknown) => void = () => undefined
    stub({
      orca_accounts_open_sign_in: () =>
        new Promise((_, fail) => {
          reject = fail
        }),
    })
    render(<OrcaAccounts />)
    const user = await load()
    await user.click(screen.getByText('Official Orca sign-in'))
    await user.dblClick(
      screen.getByRole('button', { name: 'Sign in to Claude in Orca console' }),
    )
    expect(screen.getByLabelText('Orca provider')).toBeDisabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(
          ([command]) => command === 'orca_accounts_open_sign_in',
        ),
    ).toHaveLength(1)
    await act(async () =>
      reject({ code: 'signInActive', message: 'FIXTURE-SECRET' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'console is already open',
    )
    expect(screen.queryByText(/FIXTURE-SECRET/)).not.toBeInTheDocument()
    expect(
      screen.queryByLabelText('Claude account for Orca'),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Refresh Orca accounts' }),
    ).toBeEnabled()
  })
  it('refuses an unexpected handoff receipt without claiming sign-in success', async () => {
    stub({
      orca_accounts_open_sign_in: () => ({
        provider: 'codex',
        destination: 'nativeConsole',
      }),
    })
    render(<OrcaAccounts />)
    const user = await load()
    await user.click(screen.getByText('Official Orca sign-in'))
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Claude in Orca console' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'could not complete',
    )
    expect(screen.queryByText(/console opened/)).not.toBeInTheDocument()
  })
  it('is independent on Accounts even when MACO listing fails, and does nothing until requested', async () => {
    stub({
      list_providers: () => Promise.reject('fixture failure'),
      list_accounts: () => [],
      list_quota: () => [],
    })
    render(
      <MemoryRouter>
        <AccountMutationProvider>
          <Accounts />
        </AccountMutationProvider>
      </MemoryRouter>,
    )
    expect(
      await screen.findByRole('heading', {
        name: 'Local Orca provider accounts',
      }),
    ).toBeVisible()
    await screen.findByText(/Failed to load accounts/)
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command.startsWith('orca_accounts')),
    ).toBe(false)
    await load()
    expect(
      screen.getByText(
        /MACO’s accounts, MACO launch selection, and native provider usage are separate/,
      ),
    ).toBeVisible()
  })
  it('lists projected accounts, stages selection and cancellation, then sends only an opaque handle', async () => {
    stub()
    render(<OrcaAccounts />)
    const user = await requestSelection()
    expect(invoke).toHaveBeenCalledWith('orca_accounts_list', {
      runtimeId: runtime.id,
      provider: 'claude',
    })
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'orca_accounts_select'),
    ).toBe(false)
    await user.click(
      screen.getByRole('button', { name: 'Cancel Orca selection' }),
    )
    expect(
      screen.queryByRole('group', { name: 'Confirm Orca account selection' }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Select for Orca' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm selection for Orca' }),
    )
    expect(invoke).toHaveBeenCalledWith('orca_accounts_select', {
      accountHandle: 'managed-handle',
    })
    expect(
      await screen.findByText(
        'Selection confirmed for future local Orca launches.',
      ),
    ).toBeVisible()
    expect(
      screen.getByText(/Selected for future local Orca Claude launches: Work/),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'Select for Orca' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('option', { name: /Expired fixture/ }),
    ).toBeDisabled()
  })
  it('clears pending confirmation on refresh and provider changes without automatic switches', async () => {
    stub()
    render(<OrcaAccounts />)
    const user = await requestSelection()
    await user.click(
      screen.getByRole('button', { name: 'Refresh Orca accounts' }),
    )
    expect(
      screen.queryByRole('group', { name: 'Confirm Orca account selection' }),
    ).not.toBeInTheDocument()
    expect(await screen.findByLabelText('Claude account for Orca')).toHaveValue(
      'system-handle',
    )
    await user.selectOptions(screen.getByLabelText('Orca provider'), 'codex')
    expect(
      screen.queryByLabelText('Claude account for Orca'),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'List Orca accounts' }),
    ).toBeEnabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'orca_accounts_select'),
    ).toBe(false)
  })
  it('prevents duplicate actions while confirmation is pending in the backend', async () => {
    let resolve: (value: OrcaAccountListing) => void = () => undefined
    const pending = new Promise<OrcaAccountListing>((done) => {
      resolve = done
    })
    stub({ orca_accounts_select: () => pending })
    render(<OrcaAccounts />)
    const user = await requestSelection()
    await user.dblClick(
      screen.getByRole('button', { name: 'Confirm selection for Orca' }),
    )
    expect(screen.getByLabelText('Orca provider')).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'List Orca accounts' }),
    ).toBeDisabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'orca_accounts_select'),
    ).toHaveLength(1)
    await act(async () => resolve(listing('claude', 'managed-handle')))
    expect(
      await screen.findByText(
        'Selection confirmed for future local Orca launches.',
      ),
    ).toBeVisible()
  })
  it('redacts errors and requires refresh after a stale or uncertain selection', async () => {
    stub({
      orca_accounts_select: () =>
        Promise.reject({ code: 'timeout', message: 'FIXTURE-SECRET' }),
    })
    render(<OrcaAccounts />)
    const user = await requestSelection()
    await user.click(
      screen.getByRole('button', { name: 'Confirm selection for Orca' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'A selection may have taken effect',
    )
    expect(screen.queryByText(/FIXTURE-SECRET/)).not.toBeInTheDocument()
    expect(
      screen.queryByLabelText('Claude account for Orca'),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Confirm selection for Orca' }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    expect(await screen.findByLabelText('Claude account for Orca')).toHaveValue(
      'system-handle',
    )
  })
  it('shows installation, loading and retry states without triggering account login', async () => {
    let resolve: (value: (typeof runtime)[]) => void = () => undefined
    stub({
      orca_accounts_runtimes: () =>
        new Promise((done) => {
          resolve = done
        }),
    })
    render(<OrcaAccounts />)
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
    expect(screen.getByRole('status')).toHaveTextContent('Finding local Orca')
    await act(async () => resolve([]))
    expect(
      await screen.findByText(/No supported local Orca installation found/),
    ).toBeVisible()
    stub()
    await user.click(
      screen.getByRole('button', { name: 'Check Orca installation again' }),
    )
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    await user.click(screen.getByText('Official Orca sign-in'))
    expect(screen.getByText(/orca account add --agent/)).toHaveTextContent(
      'orca account add --agent claude',
    )
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.every(([command]) =>
          ['orca_accounts_runtimes', 'orca_accounts_list'].includes(command),
        ),
    ).toBe(true)
  })
  it('handles unsupported provider failures with static feedback and retry', async () => {
    stub({
      orca_accounts_list: () =>
        Promise.reject({ code: 'cliFailed', message: 'FIXTURE-SECRET' }),
    })
    render(<OrcaAccounts />)
    const user = await (async () => {
      const u = userEvent.setup()
      await u.click(screen.getByRole('button', { name: 'Find local Orca' }))
      return u
    })()
    await user.click(
      await screen.findByRole('button', { name: 'List Orca accounts' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'check provider support',
    )
    expect(screen.queryByText(/FIXTURE-SECRET/)).not.toBeInTheDocument()
    stub({
      orca_accounts_list: () => ({
        provider: 'claude',
        choices: [listing().choices[0]],
        selectedHandle: 'system-handle',
      }),
    })
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    expect(
      await screen.findByText(/No managed Claude accounts saved/),
    ).toBeVisible()
  })
  it('never offers Antigravity a system choice or unsupported add command', async () => {
    stub({
      orca_accounts_list: () => ({
        provider: 'antigravity',
        choices: [],
        selectedHandle: null,
      }),
    })
    render(<OrcaAccounts />)
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
    await user.selectOptions(
      await screen.findByLabelText('Orca provider'),
      'antigravity',
    )
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    expect(
      await screen.findByText(/No managed Antigravity accounts saved/),
    ).toBeVisible()
    expect(
      screen.queryByRole('option', { name: /System default/ }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByText('Official Orca sign-in'))
    expect(
      screen.getByText(/Antigravity has no system-default choice/),
    ).toBeVisible()
    expect(
      screen.queryByText(/orca account add --agent/),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Select for Orca' }),
    ).not.toBeInTheDocument()
  })
  it('rejects a response for another provider', async () => {
    stub({ orca_accounts_list: () => listing('codex') })
    render(<OrcaAccounts />)
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent('could not complete'),
    )
    expect(
      screen.queryByLabelText('Claude account for Orca'),
    ).not.toBeInTheDocument()
  })
})
