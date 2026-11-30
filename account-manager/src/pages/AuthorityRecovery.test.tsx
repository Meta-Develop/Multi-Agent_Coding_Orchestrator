import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import App from '@/App'
import Dashboard from '@/pages/Dashboard'
import Settings from '@/pages/Settings'
import Workbench from '@/pages/Workbench'
import { loginStart, type AccountAuthorityState } from '@/lib/tauri'

function mount(state: Omit<AccountAuthorityState, 'checkGeneration'>) {
  let current = state
  let generation = 0
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case 'account_authority_state':
        return { ...current, checkGeneration: ++generation }
      case 'list_providers':
        return []
      case 'list_accounts':
        return []
      case 'list_quota':
        return []
      case 'workbench_runtimes':
        return []
      default:
        throw new Error(`Unexpected command: ${command}`)
    }
  })
  const router = createMemoryRouter([
    {
      path: '/',
      element: <App />,
      children: [
        { index: true, element: <Dashboard /> },
        { path: 'settings', element: <Settings /> },
        { path: 'workbench', element: <Workbench /> },
        { path: 'providers', element: <h1>Providers</h1> },
      ],
    },
  ])
  render(<RouterProvider router={router} />)
  return {
    ready: () => {
      current = { state: 'ready', message: 'Account authority is ready.' }
    },
  }
}

describe('first-run account authority recovery', () => {
  it.each(['setup-required', 'invalid-configuration', 'unavailable'] as const)(
    'keeps normal navigation usable when authority is %s and retries in place',
    async (state) => {
      const user = userEvent.setup()
      const fixture = mount({
        state,
        message: `Account authority ${state}: configure the genuine managed authority in Settings.`,
      })
      expect(
        await screen.findByRole('heading', { name: 'Dashboard' }),
      ).toBeVisible()
      expect(
        await screen.findByText(
          /configure the genuine managed authority in Settings/,
        ),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Workbench' }))
      expect(
        await screen.findByRole('heading', { name: 'Workbench' }),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Providers' }))
      expect(
        await screen.findByRole('heading', { name: 'Providers' }),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Settings' }))
      expect(
        await screen.findByRole('heading', { name: 'Settings' }),
      ).toBeVisible()
      expect(
        await screen.findByText(
          /configure the genuine managed authority in Settings/,
        ),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Dashboard' }))
      await screen.findByText(
        /configure the genuine managed authority in Settings/,
      )
      const before = vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'list_accounts').length
      fixture.ready()
      await user.click(
        screen.getByRole('button', { name: 'Retry account authority' }),
      )
      expect(
        await screen.findByText('Account authority is ready.'),
      ).toBeVisible()
      await waitFor(() =>
        expect(
          vi
            .mocked(invoke)
            .mock.calls.filter(([command]) => command === 'list_accounts'),
        ).toHaveLength(before + 1),
      )
      await user.click(screen.getByRole('link', { name: 'Settings' }))
      expect(
        await screen.findByRole('heading', { name: 'Settings' }),
      ).toBeVisible()
      expect(
        await screen.findByText('Account authority is ready.'),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Workbench' }))
      expect(
        await screen.findByRole('heading', { name: 'Workbench' }),
      ).toBeVisible()
      await user.click(screen.getByRole('link', { name: 'Providers' }))
      expect(
        await screen.findByRole('heading', { name: 'Providers' }),
      ).toBeVisible()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.every(([command]) =>
            [
              'account_authority_state',
              'list_accounts',
              'list_providers',
              'list_quota',
              'workbench_runtimes',
            ].includes(command),
          ),
      ).toBe(true)
    },
  )

  it.each([
    ['setup-required', 'Setup required', '{Enter}'],
    ['invalid-configuration', 'Invalid configuration', ' '],
    ['unavailable', 'Unavailable', '{Enter}'],
    ['ready', 'Ready', ' '],
  ] as const)(
    'reports the completed native generation and %s result after keyboard retry',
    async (state, label, key) => {
      const user = userEvent.setup()
      const message = 'Configure the genuine managed authority, then retry.'
      vi.mocked(invoke).mockResolvedValueOnce({
        state: 'setup-required',
        message,
        checkGeneration: 41,
      })
      render(<Settings />)
      await screen.findByText('Last completed check 41: Setup required.')
      let complete!: (value: AccountAuthorityState) => void
      vi.mocked(invoke).mockImplementationOnce(
        () =>
          new Promise<AccountAuthorityState>((resolve) => {
            complete = resolve
          }),
      )
      screen.getByRole('button', { name: 'Retry account authority' }).focus()
      await user.keyboard(key)
      expect(invoke).toHaveBeenNthCalledWith(2, 'account_authority_state')
      expect(
        screen.getByRole('button', { name: 'Checking account authority…' }),
      ).toBeDisabled()
      expect(
        screen.getByText('Last completed check 41: Setup required.'),
      ).toBeVisible()
      expect(
        screen.queryByText(/Last completed check 57/),
      ).not.toBeInTheDocument()
      const retryMessage =
        state === 'ready' ? 'Account authority is ready.' : message
      complete({ state, message: retryMessage, checkGeneration: 57 })
      expect(
        await screen.findByText(`Last completed check 57: ${label}.`),
      ).toBeVisible()
      expect(screen.getByText(retryMessage)).toBeVisible()
      expect(
        screen.getByRole('button', { name: 'Retry account authority' }),
      ).toBeEnabled()
      expect(invoke).toHaveBeenCalledTimes(2)
    },
  )

  it('does not claim a completed native check on IPC rejection and allows another retry', async () => {
    const user = userEvent.setup()
    const result: AccountAuthorityState = {
      state: 'setup-required',
      message: 'Configure the genuine managed authority, then retry.',
      checkGeneration: 12,
    }
    vi.mocked(invoke).mockResolvedValueOnce(result)
    render(<Settings />)
    await screen.findByText('Last completed check 12: Setup required.')
    vi.mocked(invoke).mockRejectedValueOnce(new Error('private IPC details'))
    await user.click(
      screen.getByRole('button', { name: 'Retry account authority' }),
    )
    expect(
      await screen.findByText(/Account authority state could not be checked/),
    ).toBeVisible()
    expect(
      screen.getByText('Last completed check 12: Setup required.'),
    ).toBeVisible()
    expect(screen.queryByText(/private IPC details/)).not.toBeInTheDocument()
    vi.mocked(invoke).mockResolvedValueOnce({ ...result, checkGeneration: 13 })
    await user.click(
      screen.getByRole('button', { name: 'Retry account authority' }),
    )
    expect(
      await screen.findByText('Last completed check 13: Setup required.'),
    ).toBeVisible()
  })

  it('preserves a typed actionable IPC error and the original login retry key', async () => {
    const error = {
      code: 'account-authority-unavailable',
      state: 'setup-required',
      message: 'Open Settings and retry account authority.',
    }
    vi.mocked(invoke).mockRejectedValue(error)
    const request = {
      providerId: 'codex-cli',
      accountId: 'work',
      label: 'Work',
      authKind: 'oauth' as const,
      idempotencyKey: 'original-key',
    }
    await expect(loginStart(request)).rejects.toMatchObject(error)
    await expect(loginStart(request)).rejects.toThrow(
      'Open Settings and retry account authority.',
    )
    expect(invoke).toHaveBeenNthCalledWith(1, 'login_start', request)
    expect(invoke).toHaveBeenNthCalledWith(2, 'login_start', request)
  })
})
