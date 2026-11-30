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

function mount(state: AccountAuthorityState) {
  let current = state
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case 'account_authority_state':
        return current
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

  it('shows a failed retry and allows another attempt without leaving Settings', async () => {
    const user = userEvent.setup()
    const fixture = mount({
      state: 'unavailable',
      message: 'Original authority is unreachable; restore it and retry.',
    })
    await user.click(screen.getByRole('link', { name: 'Settings' }))
    await screen.findByText(/Original authority is unreachable/)
    await user.click(
      screen.getByRole('button', { name: 'Retry account authority' }),
    )
    expect(
      await screen.findByText(/Original authority is unreachable/),
    ).toBeVisible()
    fixture.ready()
    await user.click(
      screen.getByRole('button', { name: 'Retry account authority' }),
    )
    expect(await screen.findByText('Account authority is ready.')).toBeVisible()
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
