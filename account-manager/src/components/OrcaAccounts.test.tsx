import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import { MemoryRouter, useNavigate } from 'react-router-dom'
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
      scopeLabel: 'Windows host',
      unavailableReason: null,
    },
    {
      handle: 'managed-handle',
      label: 'Work',
      detail: 'fixture@example.invalid · Team',
      isSystem: false,
      needsSignIn: false,
      isCurrentLogin: false,
      scopeLabel: 'Windows host',
      unavailableReason: null,
    },
    {
      handle: 'expired-handle',
      label: 'Expired fixture',
      detail: null,
      isSystem: false,
      needsSignIn: true,
      isCurrentLogin: false,
      scopeLabel: 'Windows host',
      unavailableReason: null,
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
    orca_accounts_invalidate: () => undefined,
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
  it('is independent on Accounts even when MARS listing fails, and does nothing until requested', async () => {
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
        /MARS’s accounts, MARS launch selection, and native provider usage are separate/,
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
    ).toBeEnabled()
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
  it.each(['claude', 'codex'] as const)(
    'keeps %s host choices available and exact WSL rows disabled',
    async (provider) => {
      stub({
        orca_accounts_list: () => ({
          ...listing(provider),
          choices: [
            ...listing(provider).choices,
            {
              handle: 'wsl-handle',
              label: 'Distro work',
              detail: null,
              scopeLabel: 'WSL · Ubuntu',
              unavailableReason: 'Out of scope: use Orca Settings',
              isSystem: false,
              needsSignIn: false,
              isCurrentLogin: false,
            },
          ],
        }),
      })
      render(<OrcaAccounts />)
      const user = userEvent.setup()
      await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
      await user.selectOptions(
        await screen.findByLabelText('Orca provider'),
        provider,
      )
      await user.click(
        screen.getByRole('button', { name: 'List Orca accounts' }),
      )
      const selector = await screen.findByLabelText(
        `${provider === 'claude' ? 'Claude' : 'Codex'} account for Orca`,
      )
      expect(
        screen.getByRole('option', {
          name: /Distro work.*WSL · Ubuntu.*Out of scope/,
        }),
      ).toBeDisabled()
      expect(
        screen.getByRole('option', { name: /Managed 1: Work.*Windows host/ }),
      ).toBeEnabled()
      await user.selectOptions(selector, 'wsl-handle')
      expect(selector).toHaveValue('system-handle')
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([c]) => c === 'orca_accounts_select'),
      ).toBe(false)
      await user.selectOptions(selector, 'managed-handle')
      await user.click(screen.getByRole('button', { name: 'Select for Orca' }))
      expect(
        screen.getByRole('group', { name: 'Confirm Orca account selection' }),
      ).toHaveTextContent('Windows host')
    },
  )
  it.each(['confirmed', 'native-error', 'mismatched-readback'] as const)(
    'requires explicit confirmation to reapply saved Antigravity A with native B (%s)',
    async (outcome) => {
      const before = listing('antigravity', 'managed-handle')
      const saved = before.choices[0]!
      const current = before.choices[1]!
      current.needsSignIn = false
      current.isCurrentLogin = true
      stub({
        orca_accounts_list: () => before,
        orca_accounts_select: () => {
          if (outcome === 'native-error')
            return Promise.reject({
              code: 'selectionUnconfirmed',
              message: 'FIXTURE-SECRET',
            })
          if (outcome === 'mismatched-readback') return before
          return {
            ...before,
            choices: [
              { ...saved, isCurrentLogin: true },
              { ...current, isCurrentLogin: false },
            ],
          }
        },
      })
      render(<OrcaAccounts />)
      const user = userEvent.setup()
      await user.click(screen.getByRole('button', { name: 'Find local Orca' }))
      await user.selectOptions(
        await screen.findByLabelText('Orca provider'),
        'antigravity',
      )
      await user.click(
        screen.getByRole('button', { name: 'List Orca accounts' }),
      )
      expect(
        await screen.findByLabelText('Antigravity account for Orca'),
      ).toHaveValue('managed-handle')
      expect(
        screen.getByText(/current Antigravity login differs/),
      ).toBeVisible()
      expect(screen.queryByText(/until launch/)).not.toBeInTheDocument()
      expect(
        screen.getByRole('option', {
          name: /Expired fixture.*Current Antigravity login/,
        }),
      ).toBeEnabled()
      await user.click(
        screen.getByRole('button', {
          name: 'Reapply saved Antigravity account',
        }),
      )
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([c]) => c === 'orca_accounts_select'),
      ).toBe(false)
      expect(
        screen.getByRole('group', { name: 'Confirm Orca account selection' }),
      ).toHaveTextContent('Orca will also change Antigravity’s native login.')
      await user.click(
        screen.getByRole('button', { name: 'Cancel Orca selection' }),
      )
      await user.click(
        screen.getByRole('button', {
          name: 'Reapply saved Antigravity account',
        }),
      )
      await user.click(
        screen.getByRole('button', { name: 'Confirm selection for Orca' }),
      )
      expect(invoke).toHaveBeenCalledWith('orca_accounts_select', {
        accountHandle: 'managed-handle',
      })
      if (outcome !== 'confirmed') {
        expect(await screen.findByRole('alert')).toHaveTextContent(
          'selection could not be confirmed',
        )
        expect(
          screen.queryByLabelText('Antigravity account for Orca'),
        ).not.toBeInTheDocument()
        expect(screen.queryByText(/FIXTURE-SECRET/)).not.toBeInTheDocument()
      } else {
        expect(
          await screen.findByText(
            'Saved Orca selection and current Antigravity login confirmed.',
          ),
        ).toBeVisible()
        expect(
          screen.queryByRole('button', {
            name: 'Reapply saved Antigravity account',
          }),
        ).not.toBeInTheDocument()
        expect(
          screen.getByRole('button', { name: 'Select for Orca' }),
        ).toBeDisabled()
      }
    },
  )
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

function removalReview(provider: OrcaProvider = 'claude') {
  return {
    confirmationHandle: 'single-use-removal-fixture',
    provider,
    runtimeId: runtime.id,
    runtimeLabel: runtime.label,
    target: {
      ...listing(provider).choices.find((c) => !c.isSystem)!,
      handle: 'managed-handle',
    },
    position: 1,
  }
}
async function requestRemoval(provider: OrcaProvider = 'claude') {
  const user = await load()
  if (provider !== 'claude') {
    await user.selectOptions(screen.getByLabelText('Orca provider'), provider)
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
  }
  const name = {
    claude: 'Claude',
    codex: 'Codex',
    opencode: 'OpenCode',
    devin: 'Devin',
    antigravity: 'Antigravity',
  }[provider]
  await user.selectOptions(
    await screen.findByLabelText(`${name} account for Orca`),
    'managed-handle',
  )
  await user.click(
    screen.getByRole('button', { name: 'Review removal of saved profile' }),
  )
  return user
}
describe('Saved Orca profile removal with fake accounts only', () => {
  it.each(['claude', 'codex', 'opencode', 'devin', 'antigravity'] as const)(
    'reviews exact %s target and removes only after explicit confirmation',
    async (provider) => {
      stub({
        orca_accounts_review_removal: () => removalReview(provider),
        orca_accounts_remove: () => ({
          provider,
          choices: [],
          selectedHandle: null,
        }),
      })
      render(<OrcaAccounts />)
      const user = await requestRemoval(provider)
      const confirm = await screen.findByRole('group', {
        name: 'Confirm saved Orca profile removal',
      })
      expect(confirm).toHaveTextContent(runtime.label)
      expect(confirm).toHaveTextContent('Windows host · Managed 1: Work')
      expect(confirm).toHaveTextContent('fixture@example.invalid · Team')
      expect(confirm).toHaveTextContent('System credentials')
      expect(confirm).toHaveTextContent('never stops agents')
      expect(
        confirm.textContent?.includes(
          'conversation data in this profile is also deleted and lost',
        ),
      ).toBe(provider === 'opencode' || provider === 'devin')
      expect(invoke).toHaveBeenCalledWith('orca_accounts_review_removal', {
        accountHandle: 'managed-handle',
      })
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([command]) => command === 'orca_accounts_remove'),
      ).toBe(false)
      expect(
        screen.getByRole('button', { name: 'Remove this saved Orca profile' }),
      ).toBeDisabled()
      await user.click(
        screen.getByRole('checkbox', {
          name: 'I checked in Orca that no running agent uses this profile.',
        }),
      )
      await user.dblClick(
        screen.getByRole('button', { name: 'Remove this saved Orca profile' }),
      )
      expect(invoke).toHaveBeenCalledWith('orca_accounts_remove', {
        confirmationHandle: 'single-use-removal-fixture',
        runtimeId: runtime.id,
        provider,
      })
      expect(
        vi
          .mocked(invoke)
          .mock.calls.filter(([c]) => c === 'orca_accounts_remove'),
      ).toHaveLength(1)
      expect(
        await screen.findByText(/Orca confirmed removal/),
      ).toHaveTextContent(
        'does not confirm removal of any credentials outside that Orca profile',
      )
      expect(screen.getByText(/No saved account selected/)).toBeInTheDocument()
    },
  )
  it.each(['cancel', 'refresh', 'provider', 'runtime', 'navigation'] as const)(
    'invalidates review on %s without removal',
    async (change) => {
      stub({
        orca_accounts_runtimes: () => [
          runtime,
          { id: 'second-runtime', label: 'Other fixture runtime' },
        ],
        orca_accounts_review_removal: () => removalReview(),
      })
      const view = render(<OrcaAccounts />)
      const user = await requestRemoval()
      await screen.findByRole('group', {
        name: 'Confirm saved Orca profile removal',
      })
      if (change === 'cancel')
        await user.click(
          screen.getByRole('button', { name: 'Cancel Orca removal' }),
        )
      if (change === 'refresh')
        await user.click(
          screen.getByRole('button', { name: 'Refresh Orca accounts' }),
        )
      if (change === 'provider')
        await user.selectOptions(
          screen.getByLabelText('Orca provider'),
          'codex',
        )
      if (change === 'runtime')
        await user.selectOptions(
          screen.getByLabelText('Local Orca installation'),
          'second-runtime',
        )
      if (change === 'navigation') view.unmount()
      expect(
        screen.queryByRole('group', {
          name: 'Confirm saved Orca profile removal',
        }),
      ).not.toBeInTheDocument()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([c]) => c === 'orca_accounts_remove'),
      ).toBe(false)
      if (change !== 'refresh')
        expect(invoke).toHaveBeenCalledWith('orca_accounts_invalidate')
    },
  )
  it('protects system and current agy login, separately from saved selection', async () => {
    const agy = listing('antigravity', 'expired-handle')
    agy.choices[0]!.isCurrentLogin = true
    stub({
      orca_accounts_list: (args) =>
        (args as { provider: string }).provider === 'antigravity'
          ? agy
          : listing(),
    })
    render(<OrcaAccounts />)
    const user = await load()
    expect(
      screen.getByRole('button', { name: 'Review removal of saved profile' }),
    ).toBeDisabled()
    await user.selectOptions(
      screen.getByLabelText('Orca provider'),
      'antigravity',
    )
    await user.click(screen.getByRole('button', { name: 'List Orca accounts' }))
    await user.selectOptions(
      await screen.findByLabelText('Antigravity account for Orca'),
      'managed-handle',
    )
    expect(
      screen.getByRole('button', { name: 'Review removal of saved profile' }),
    ).toBeDisabled()
    expect(
      screen.getByText(/current agy login is protected/),
    ).toBeInTheDocument()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([c]) => c === 'orca_accounts_review_removal'),
    ).toBe(false)
  })
  it.each(['provider', 'runtimeId', 'label'] as const)(
    'refuses a review with a mismatched %s',
    async (field) => {
      const review = removalReview()
      if (field === 'provider') review.provider = 'codex'
      if (field === 'runtimeId') review.runtimeId = 'wrong-runtime'
      if (field === 'label') review.target.label = 'Other similar fixture'
      stub({ orca_accounts_review_removal: () => review })
      render(<OrcaAccounts />)
      await requestRemoval()
      await screen.findByRole('alert')
      expect(
        screen.queryByRole('button', {
          name: 'Remove this saved Orca profile',
        }),
      ).not.toBeInTheDocument()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([c]) => c === 'orca_accounts_remove'),
      ).toBe(false)
    },
  )
  it('keeps similar labels distinct through their opaque handles and exact details', async () => {
    const before = listing()
    before.choices[2] = {
      ...before.choices[1]!,
      handle: 'similar-handle',
      detail: 'fixture@example.invalid · Other Team',
    }
    stub({
      orca_accounts_list: () => before,
      orca_accounts_review_removal: () => ({
        ...removalReview(),
        position: 2,
        target: before.choices[2],
      }),
    })
    render(<OrcaAccounts />)
    const user = await load()
    await user.selectOptions(
      screen.getByLabelText('Claude account for Orca'),
      'similar-handle',
    )
    await user.click(
      screen.getByRole('button', { name: 'Review removal of saved profile' }),
    )
    expect(
      await screen.findByRole('group', {
        name: 'Confirm saved Orca profile removal',
      }),
    ).toHaveTextContent(
      'Managed 2: Work · fixture@example.invalid · Other Team',
    )
    expect(invoke).toHaveBeenCalledWith('orca_accounts_review_removal', {
      accountHandle: 'similar-handle',
    })
  })
  it('does not replay uncertain removals or display upstream credential output', async () => {
    stub({
      orca_accounts_review_removal: () => removalReview(),
      orca_accounts_remove: () => {
        throw {
          code: 'removalUncertain',
          message: 'FIXTURE-SECRET C:/private/fixture',
        }
      },
    })
    render(<OrcaAccounts />)
    const user = await requestRemoval()
    await user.click(
      await screen.findByRole('checkbox', {
        name: 'I checked in Orca that no running agent uses this profile.',
      }),
    )
    await user.click(
      screen.getByRole('button', { name: 'Remove this saved Orca profile' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'may have taken effect',
    )
    expect(screen.queryByText(/FIXTURE-SECRET/)).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Remove this saved Orca profile' }),
    ).not.toBeInTheDocument()
    await user.click(
      screen.getByRole('button', { name: 'Refresh Orca accounts' }),
    )
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([c]) => c === 'orca_accounts_remove'),
    ).toHaveLength(1)
    expect(
      screen.queryByRole('group', {
        name: 'Confirm saved Orca profile removal',
      }),
    ).not.toBeInTheDocument()
  })
  it('discards a review that resolves after leaving Accounts', async () => {
    let resolve!: (value: ReturnType<typeof removalReview>) => void
    stub({
      orca_accounts_review_removal: () =>
        new Promise((done) => {
          resolve = done
        }),
    })
    const view = render(<OrcaAccounts />)
    await requestRemoval()
    view.unmount()
    await act(async () => resolve(removalReview()))
    expect(
      vi.mocked(invoke).mock.calls.some(([c]) => c === 'orca_accounts_remove'),
    ).toBe(false)
    expect(invoke).toHaveBeenCalledWith('orca_accounts_invalidate')
  })
})

function NavigateAccountFilter() {
  const navigate = useNavigate()
  return (
    <button onClick={() => navigate('?provider=codex')}>
      Change Accounts route
    </button>
  )
}
it('invalidates an Orca removal review on query-only Accounts navigation', async () => {
  stub({
    list_providers: () => [],
    list_accounts: () => [],
    list_quota: () => [],
    orca_accounts_review_removal: () => removalReview(),
  })
  render(
    <MemoryRouter initialEntries={['/accounts?provider=claude']}>
      <AccountMutationProvider>
        <Accounts />
        <NavigateAccountFilter />
      </AccountMutationProvider>
    </MemoryRouter>,
  )
  const user = await requestRemoval()
  await screen.findByRole('group', {
    name: 'Confirm saved Orca profile removal',
  })
  await user.click(
    screen.getByRole('button', { name: 'Change Accounts route' }),
  )
  expect(
    screen.queryByRole('group', { name: 'Confirm saved Orca profile removal' }),
  ).not.toBeInTheDocument()
  expect(
    screen.getByRole('button', { name: 'Find local Orca' }),
  ).toBeInTheDocument()
  expect(invoke).toHaveBeenCalledWith('orca_accounts_invalidate')
  expect(
    vi.mocked(invoke).mock.calls.some(([c]) => c === 'orca_accounts_remove'),
  ).toBe(false)
})
it('reviews an expired saved profile without selecting it for launches', async () => {
  stub({
    orca_accounts_review_removal: () => ({
      ...removalReview(),
      target: listing().choices[2],
      position: 2,
    }),
  })
  render(<OrcaAccounts />)
  const user = await load()
  await user.selectOptions(
    screen.getByLabelText('Claude account for Orca'),
    'expired-handle',
  )
  expect(screen.getByRole('button', { name: 'Select for Orca' })).toBeDisabled()
  await user.click(
    screen.getByRole('button', { name: 'Review removal of saved profile' }),
  )
  expect(
    await screen.findByRole('group', {
      name: 'Confirm saved Orca profile removal',
    }),
  ).toHaveTextContent('Managed 2: Expired fixture')
  expect(
    vi.mocked(invoke).mock.calls.some(([c]) => c === 'orca_accounts_select'),
  ).toBe(false)
})
