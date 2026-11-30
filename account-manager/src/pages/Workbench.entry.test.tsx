import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { invoke } from '@tauri-apps/api/core'
import { afterEach, expect, it, vi } from 'vitest'
import type { ReactNode } from 'react'

const rootRender = vi.hoisted(() => vi.fn())
vi.mock('react-dom/client', () => ({
  createRoot: () => ({ render: rootRender }),
}))

const desktop = { running: true, reachable: true, window: 'available' }
const rows = {
  terminals: {
    rows: [
      {
        handle: 'opaque-terminal',
        label: 'Development',
        state: 'connected',
        active: true,
        target: 'terminal',
        canReturn: true,
      },
    ],
    error: null,
    tabCount: 1,
  },
  agents: {
    rows: [
      {
        handle: 'opaque-chat',
        label: 'claude · chat',
        state: 'blocked',
        active: null,
        target: 'workspace',
        canReturn: true,
      },
    ],
    error: null,
  },
  tabs: {
    rows: [
      {
        handle: 'opaque-browser',
        label: 'Local preview',
        state: 'not loaded',
        active: true,
        target: 'browser',
        canReturn: true,
      },
    ],
    error: null,
  },
  references: { rows: [], error: null },
}

afterEach(() => {
  window.location.hash = ''
})

it('reaches daily controls through the production hash entry, keeps keyboard focus, and sends only opaque handles', async () => {
  const user = userEvent.setup()
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case 'workbench_runtimes':
        return [{ id: 'installed', label: 'Installed Orca' }]
      case 'workbench_connect':
        return {
          version: '1.4.282',
          desktop,
          projects: [
            { handle: 'project', name: 'Example', path: 'C:/code/example' },
          ],
        }
      case 'workbench_worktrees':
        return [
          {
            handle: 'worktree',
            name: 'Feature',
            path: 'C:/code/feature',
            branch: 'feature',
          },
        ]
      case 'workbench_daily':
        return {
          desktop,
          structuredChat: true,
          terminalProgress: true,
          ...rows,
        }
      case 'workbench_daily_action':
        return {
          outcome: 'navigationSkipped',
          desktop,
          opened: null,
          skipped: null,
        }
      case 'workbench_enter':
        return { activated: true, desktop }
      case 'workbench_management':
        return { activated: true, desktop, destination: 'notifications' }
      case 'session_routes':
        return {
          routes: [],
          selected: null,
          local: 'not_configured',
          remote: 'not_configured',
        }
      default:
        throw new Error('Unexpected fixture command')
    }
  })
  window.location.hash = '#/workbench'
  document.body.innerHTML = '<div id="root"></div>'
  // Exercise the real main.tsx lazy route and App/sidebar, not a test-only route.
  await import('@/main')
  render(rootRender.mock.calls[0]?.[0] as ReactNode)
  expect(
    await screen.findByRole('heading', { name: 'Workbench' }),
  ).toBeVisible()
  expect(screen.getByRole('link', { name: 'Workbench' })).toHaveAttribute(
    'href',
    '#/workbench',
  )
  await user.click(await screen.findByRole('button', { name: 'Connect' }))
  await user.selectOptions(screen.getByLabelText('Project'), 'project')
  await user.selectOptions(
    screen.getByLabelText('Worktree session'),
    'worktree',
  )
  expect(
    await screen.findByRole('heading', { name: 'Terminals · 1' }),
  ).toBeVisible()
  expect(screen.getByText('1 terminal tabs in topology')).toBeVisible()
  expect(
    within(screen.getByRole('region', { name: 'Agents & chats' })).getByText(
      'blocked',
    ),
  ).toBeVisible()
  const selected = screen.getByRole('button', { name: 'Return to Development' })
  selected.focus()
  await user.keyboard('{Enter}')
  await waitFor(() => expect(selected).toBeEnabled())
  expect(selected).toHaveFocus()
  expect(screen.getByLabelText('Worktree session')).toHaveValue('worktree')
  expect(invoke).toHaveBeenCalledWith('workbench_daily_action', {
    worktreeHandle: 'worktree',
    action: 'returnSurface',
    surfaceHandle: 'opaque-terminal',
  })
  expect(await screen.findByText(/skipped or superseded/)).toBeVisible()
  await user.click(screen.getByRole('button', { name: 'Mobile companion ↗' }))
  expect(
    await screen.findByText(/Workspace handoff verified.*Settings → Mobile/),
  ).toBeVisible()
  expect(invoke).toHaveBeenCalledWith('workbench_enter', {
    worktreeHandle: 'worktree',
    action: 'openOrca',
  })
  expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
  expect(
    vi
      .mocked(invoke)
      .mock.calls.some(([command]) =>
        /pair|send|launch|bot_create|automation_run/.test(command),
      ),
  ).toBe(false)
  await user.click(
    screen.getByRole('button', { name: 'Notification preferences ↗' }),
  )
  expect(
    await screen.findByText(
      /Workspace handoff verified.*Settings → Notifications/,
    ),
  ).toBeVisible()
  expect(invoke).toHaveBeenCalledWith('workbench_management', {
    worktreeHandle: 'worktree',
    destination: 'notifications',
  })
  await user.click(screen.getByRole('link', { name: 'Prepare Regression fix' }))
  expect(await screen.findByRole('heading', { name: 'Sessions' })).toBeVisible()
  expect(screen.getByLabelText('Reusable template')).toHaveValue('regression')
  expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
  expect(
    vi
      .mocked(invoke)
      .mock.calls.some(([command]) => command === 'session_request'),
  ).toBe(false)
}, 15000)
