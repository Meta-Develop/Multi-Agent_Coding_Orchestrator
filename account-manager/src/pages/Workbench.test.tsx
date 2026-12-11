import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import App from '@/App'
import Workbench from '@/pages/Workbench'
import Dashboard from '@/pages/Dashboard'
import type { WorkbenchConnection } from '@/types/workbench'

const desktop: WorkbenchConnection['desktop'] = {
  running: true,
  reachable: true,
  window: 'available',
}
const runtime = { id: 'windows-user-install', label: 'Installed Orca' }
const project = {
  handle: 'project-opaque',
  name: 'Example',
  path: 'C:/code/example',
}
const tree = {
  handle: 'tree-opaque',
  name: 'Daily controls',
  path: 'C:/code/daily',
  branch: 'daily',
}

function stub(overrides: Record<string, () => unknown> = {}) {
  let currentDesktop = desktop
  const responses: Record<string, () => unknown> = {
    workbench_runtimes: () => [runtime],
    workbench_connect: () => ({
      version: '1.4.282',
      projects: [project],
      desktop,
    }),
    workbench_projects: () => [project],
    workbench_worktrees: () => [tree],
    workbench_enter: () => ({ activated: true, desktop }),
    workbench_management: () => ({
      activated: true,
      desktop,
      destination: 'bots',
    }),
    workbench_daily: () => ({
      desktop: currentDesktop,
      structuredChat: true,
      terminalProgress: true,
      terminals: { rows: [], error: null },
      agents: { rows: [], error: null },
      tabs: { rows: [], error: null },
      references: { rows: [], error: null },
    }),
    ...overrides,
  }
  vi.mocked(invoke).mockImplementation(async (command) => {
    const response = responses[command]
    if (!Object.hasOwn(responses, command) || !response)
      throw new Error('Unexpected command')
    const result = await response()
    if (
      (command === 'workbench_connect' || command === 'workbench_enter') &&
      typeof result === 'object' &&
      result !== null &&
      'desktop' in result
    )
      currentDesktop = result.desktop as typeof desktop
    return result
  })
}

async function selectTree() {
  const user = userEvent.setup()
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
  )
  await user.click(screen.getByRole('button', { name: 'Connect' }))
  await user.selectOptions(
    await screen.findByLabelText('Project'),
    project.handle,
  )
  await user.selectOptions(
    await screen.findByLabelText('Worktree session'),
    tree.handle,
  )
  return user
}

describe('Workbench', () => {
  it.each([
    ['Bots', 'bots', 'Settings → Bots'],
    ['Automations', 'automations', 'open Automations'],
    ['Notification preferences', 'notifications', 'Settings → Notifications'],
  ])(
    'opens %s management only on an explicit scoped handoff',
    async (label, destination, path) => {
      stub()
      render(<Workbench />)
      const user = await selectTree()
      expect(
        screen.getByRole('region', { name: 'Reusable task templates' }),
      ).toBeVisible()
      expect(
        screen.getByRole('region', { name: 'Existing Orca workflows' }),
      ).toHaveTextContent('inventories are global')
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([command]) => command === 'workbench_management'),
      ).toBe(false)
      await user.click(screen.getByRole('button', { name: `${label} ↗` }))
      await waitFor(() =>
        expect(
          screen.getByRole('button', { name: `${label} ↗` }),
        ).toBeEnabled(),
      )
      expect(screen.getByText(/Workspace handoff verified/)).toHaveTextContent(
        path,
      )
      expect(invoke).toHaveBeenCalledWith('workbench_management', {
        worktreeHandle: tree.handle,
        destination,
      })
      expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
        'workbench_runtimes',
        'workbench_connect',
        'workbench_worktrees',
        'workbench_daily',
        'workbench_management',
      ])
    },
  )

  it('keeps templates available without Orca and does not mistake them for runs', async () => {
    stub({ workbench_runtimes: () => [] })
    render(<Workbench />)
    expect(
      screen.getByRole('link', { name: 'Prepare Regression fix' }),
    ).toHaveAttribute('href', '#/sessions?template=regression')
    await screen.findByText(/No supported local Orca installation found/)
    expect(
      screen.getByRole('link', { name: 'Open Sessions to inspect real runs' }),
    ).toHaveAttribute('href', '#/sessions')
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'workbench_runtimes',
    ])
  })

  it('clears stale selections on management failure without replaying the action', async () => {
    stub({
      workbench_management: () =>
        Promise.reject({
          code: 'staleSelection',
          message: 'FAKE-PRIVATE-TEXT',
        }),
    })
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'Bots ↗' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'no longer current',
    )
    expect(screen.queryByText(/FAKE-PRIVATE/)).not.toBeInTheDocument()
    expect(screen.getByLabelText('Worktree session')).toHaveValue('')
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_management'),
    ).toHaveLength(1)
  })

  it('does not offer direct return to a sleeping or unverified terminal process', async () => {
    stub({
      workbench_daily: () => ({
        desktop,
        structuredChat: true,
        terminalProgress: true,
        terminals: {
          error: null,
          tabCount: 1,
          rows: [
            {
              handle: 'opaque-slept',
              label: 'Saved terminal',
              state: 'connected',
              active: true,
              target: 'terminal',
              canReturn: false,
            },
          ],
        },
        agents: { rows: [], error: null },
        tabs: { rows: [], error: null },
        references: { rows: [], error: null },
      }),
    })
    render(<Workbench />)
    await selectTree()
    expect(
      screen.getByRole('button', {
        name: 'Verify live process in Orca for Saved terminal',
      }),
    ).toBeDisabled()
    expect(screen.getByText('Check in Orca')).toBeVisible()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'workbench_daily_action'),
    ).toBe(false)
  })

  it.each(['terminals', 'tabs'] as const)(
    'refreshes stale %s without clearing selection, repeating actions, or losing keyboard focus',
    async (section) => {
      let listings = 0
      const removed = {
        handle: 'removed-surface',
        label: 'Closed surface',
        state: 'open',
        active: true,
        target: section === 'terminals' ? 'terminal' : 'browser',
        canReturn: true,
      }
      const stable = {
        ...removed,
        handle: 'stable-surface',
        label: 'Stable surface',
      }
      const snapshot = () => ({
        desktop,
        structuredChat: true,
        terminalProgress: true,
        terminals: { rows: [], error: null },
        agents: { rows: [], error: null },
        tabs: { rows: [], error: null },
        references: { rows: [], error: null },
        [section]: {
          rows: ++listings === 1 ? [removed, stable] : [stable],
          error: null,
        },
      })
      stub({
        workbench_daily: snapshot,
        workbench_daily_action: () =>
          Promise.reject({ code: 'staleSurface', message: 'FAKE-SECRET' }),
      })
      render(<Workbench />)
      const user = await selectTree()
      const stableButton = screen.getByRole('button', {
        name: 'Return to Stable surface',
      })
      screen.getByRole('button', { name: 'Return to Closed surface' }).focus()
      await user.keyboard('{Enter}')
      expect(await screen.findByRole('alert')).toHaveTextContent(
        'surface is no longer current',
      )
      expect(
        screen.queryByRole('button', { name: 'Return to Closed surface' }),
      ).not.toBeInTheDocument()
      expect(
        screen.getByRole('button', { name: 'Return to Stable surface' }),
      ).toBe(stableButton)
      expect(
        screen.getByRole('button', { name: 'Refresh activity' }),
      ).toHaveFocus()
      expect(screen.getByLabelText('Project')).toHaveValue(project.handle)
      expect(screen.getByLabelText('Worktree session')).toHaveValue(tree.handle)
      expect(listings).toBe(2)
      expect(
        vi
          .mocked(invoke)
          .mock.calls.filter(
            ([command]) => command === 'workbench_daily_action',
          ),
      ).toHaveLength(1)
      expect(
        vi
          .mocked(invoke)
          .mock.calls.some(([command]) => command === 'workbench_enter'),
      ).toBe(false)
      expect(document.body.innerHTML).not.toContain('FAKE-SECRET')
    },
  )

  it.each(['action', 'refresh'])(
    'clears a stale worktree reported by the %s instead of treating it as a closed surface',
    async (failureAt) => {
      let listings = 0
      stub({
        workbench_daily: () => {
          if (++listings > 1) return Promise.reject({ code: 'staleSelection' })
          return {
            desktop,
            structuredChat: true,
            terminalProgress: true,
            terminals: { rows: [], error: null },
            agents: { rows: [], error: null },
            tabs: { rows: [], error: null },
            references: { rows: [], error: null },
          }
        },
        workbench_daily_action: () =>
          Promise.reject({
            code: failureAt === 'action' ? 'staleSelection' : 'staleSurface',
          }),
      })
      render(<Workbench />)
      const user = await selectTree()
      await user.click(screen.getByRole('button', { name: 'New terminal' }))
      expect(await screen.findByRole('alert')).toHaveTextContent(
        'selection is no longer current',
      )
      expect(screen.getByLabelText('Worktree session')).toHaveValue('')
      expect(
        screen.queryByRole('region', { name: 'Daily developer controls' }),
      ).not.toBeInTheDocument()
      expect(listings).toBe(failureAt === 'action' ? 1 : 2)
      expect(
        vi
          .mocked(invoke)
          .mock.calls.filter(
            ([command]) => command === 'workbench_daily_action',
          ),
      ).toHaveLength(1)
    },
  )

  it('keeps selection when stale-surface inventory refresh fails and permits an explicit refresh', async () => {
    let listings = 0
    stub({
      workbench_daily: () => {
        if (++listings === 2)
          return Promise.reject({ code: 'cliFailed', message: 'FAKE-SECRET' })
        return {
          desktop,
          structuredChat: true,
          terminalProgress: true,
          terminals: { rows: [], error: null },
          agents: { rows: [], error: null },
          tabs: { rows: [], error: null },
          references: { rows: [], error: null },
        }
      },
      workbench_daily_action: () => Promise.reject({ code: 'staleSurface' }),
    })
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'New terminal' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'could not complete the request',
    )
    expect(screen.getByLabelText('Worktree session')).toHaveValue(tree.handle)
    expect(
      screen.getByText('Activity not loaded. Refresh activity to retry.'),
    ).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Refresh activity' }))
    expect(
      await screen.findByRole('heading', { name: 'Terminals · 0' }),
    ).toBeVisible()
    expect(listings).toBe(3)
    expect(document.body.innerHTML).not.toContain('FAKE-SECRET')
  })

  it('is navigable through the normal sidebar and invokes only typed handles', async () => {
    stub({
      list_providers: () => [],
      list_accounts: () => [],
      list_quota: () => [],
      account_authority_state: () => ({
        state: 'ready',
        message: 'Account authority is ready.',
        checkGeneration: 1,
      }),
    })
    const user = userEvent.setup()
    const router = createMemoryRouter([
      {
        path: '/',
        element: <App />,
        children: [
          { index: true, element: <Dashboard /> },
          { path: 'workbench', element: <Workbench /> },
        ],
      },
    ])
    render(<RouterProvider router={router} />)
    await user.click(screen.getByRole('link', { name: 'Workbench' }))
    expect(
      await screen.findByRole('heading', { name: 'Workbench' }),
    ).toBeVisible()
    await selectTree()
    expect(invoke).toHaveBeenCalledWith('workbench_connect', {
      runtimeId: runtime.id,
    })
    expect(invoke).toHaveBeenCalledWith('workbench_worktrees', {
      projectHandle: project.handle,
    })
    expect(invoke).not.toHaveBeenCalledWith(
      'workbench_enter',
      expect.anything(),
    )
    await user.click(screen.getByRole('button', { name: 'Activate worktree' }))
    expect(invoke).toHaveBeenCalledWith('workbench_enter', {
      worktreeHandle: tree.handle,
    })
    expect(
      await screen.findByText(/Activated Daily controls in Orca’s runtime/),
    ).toBeVisible()
    expect(
      screen.getByText(/MARS retains run admission and publication ownership/),
    ).toBeVisible()
    const worktreeReads = vi
      .mocked(invoke)
      .mock.calls.filter(([name]) => name === 'workbench_worktrees').length
    await user.click(screen.getByRole('link', { name: 'Overview' }))
    expect(await screen.findByText('Daily controls · daily')).toBeVisible()
    expect(screen.getByText(tree.path)).toBeVisible()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([name]) => name === 'workbench_worktrees'),
    ).toHaveLength(worktreeReads)
  })

  it('has actionable missing-runtime and empty-project states', async () => {
    stub({ workbench_runtimes: () => [] })
    render(<Workbench />)
    expect(
      await screen.findByText(/No supported local Orca installation found/),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled()
    stub({
      workbench_connect: () => ({ version: '1.4.282', projects: [], desktop }),
    })
    await userEvent.click(screen.getByRole('button', { name: 'Check again' }))
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))
    expect(
      await screen.findByText(/No supported local Git projects registered/),
    ).toBeVisible()
  })

  it('requires an explicit reconnect after an interrupted first launch', async () => {
    const user = userEvent.setup()
    let finishConnection!: (connection: WorkbenchConnection) => void
    stub({
      workbench_connect: () =>
        new Promise<WorkbenchConnection>((resolve) => {
          finishConnection = resolve
        }),
    })
    const firstLaunch = render(<Workbench />)
    const launch = screen.getByRole('button', {
      name: 'Launch Orca and connect',
    })
    await waitFor(() => expect(launch).toBeEnabled())
    await user.click(launch)
    expect(
      screen.getByText('Launching installed Orca and verifying its window…'),
    ).toBeVisible()
    expect(invoke).toHaveBeenNthCalledWith(2, 'workbench_connect', {
      runtimeId: runtime.id,
      action: 'openOrca',
    })
    firstLaunch.unmount()

    stub()
    render(<Workbench />)
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
    )
    await act(async () => {
      finishConnection({ version: '1.4.282', projects: [project], desktop })
    })
    expect(screen.queryByLabelText('Project')).not.toBeInTheDocument()
    expect(invoke).toHaveBeenCalledTimes(3)

    await selectTree()
    expect(screen.getByLabelText('Project')).toHaveValue(project.handle)
    expect(screen.getByLabelText('Worktree session')).toHaveValue(tree.handle)
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual([
      'workbench_runtimes',
      'workbench_connect',
      'workbench_runtimes',
      'workbench_connect',
      'workbench_worktrees',
      'workbench_daily',
    ])
    expect(invoke).toHaveBeenNthCalledWith(4, 'workbench_connect', {
      runtimeId: runtime.id,
    })
    expect(invoke).toHaveBeenNthCalledWith(5, 'workbench_worktrees', {
      projectHandle: project.handle,
    })
  })

  it('reports a background terminal without claiming it was shown and never retries creation', async () => {
    stub({
      workbench_daily_action: () => ({
        outcome: 'terminalBackgroundCreated',
        desktop: { running: true, reachable: true, window: 'openable' },
        opened: null,
        skipped: null,
      }),
    })
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'New terminal' }))
    expect(
      await screen.findByText(
        /Background terminal created. No visible tab was confirmed/,
      ),
    ).toBeVisible()
    expect(invoke).toHaveBeenCalledWith('workbench_daily_action', {
      worktreeHandle: tree.handle,
      action: 'createTerminal',
    })
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_daily_action'),
    ).toHaveLength(1)
  })

  it('shows unavailable inventory without invented zero counts, and guards desktop-only controls', async () => {
    const blocked = { running: true, reachable: true, window: 'blocked' }
    stub({
      workbench_daily: () => ({
        desktop: blocked,
        structuredChat: null,
        terminalProgress: false,
        terminals: { rows: [], error: 'invalidResponse' },
        agents: { rows: [], error: 'cliFailed' },
        tabs: { rows: [], error: null },
        references: { rows: [], error: null },
      }),
    })
    render(<Workbench />)
    await selectTree()
    expect(
      screen.getByRole('heading', { name: 'Terminals · unavailable' }),
    ).toBeVisible()
    expect(screen.getByText(/Incomplete or unverified metadata/)).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'New browser tab' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Review changes' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Mobile companion ↗' }),
    ).toBeDisabled()
    expect(screen.getByRole('button', { name: 'New terminal' })).toBeEnabled()
  })

  it('shows connection errors without rendering raw payloads', async () => {
    stub({
      workbench_connect: () =>
        Promise.reject({
          code: 'unsupportedVersion',
          message: 'FAKE-SECRET-PAYLOAD',
        }),
    })
    render(<Workbench />)
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'requires Orca 1.4.282',
    )
    expect(screen.queryByText(/FAKE-SECRET/)).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Project')).not.toBeInTheDocument()
  })

  it('disables duplicate actions while opening and requires refresh after stale selection', async () => {
    let rejectOpen: (cause: unknown) => void = () => undefined
    const open = new Promise<unknown>((_, reject) => {
      rejectOpen = reject
    })
    stub({ workbench_enter: () => open })
    render(<Workbench />)
    const user = await selectTree()
    const button = screen.getByRole('button', { name: 'Activate worktree' })
    await user.dblClick(button)
    expect(button).toBeDisabled()
    expect(screen.getByLabelText('Project')).toBeDisabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_enter'),
    ).toHaveLength(1)
    await act(async () =>
      rejectOpen({ code: 'staleSelection', message: 'FAKE-SECRET-PAYLOAD' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'no longer current',
    )
    expect(button).toBeDisabled()
    expect(screen.queryByText(/FAKE-SECRET/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Refresh worktrees' }))
    await waitFor(() =>
      expect(screen.getByLabelText('Worktree session')).toBeEnabled(),
    )
    expect(button).toBeDisabled()
  })

  it('clears worktree selections on project refresh and does not auto-open', async () => {
    stub()
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'Refresh projects' }))
    expect(await screen.findByLabelText('Project')).toHaveValue('')
    expect(screen.queryByLabelText('Worktree session')).not.toBeInTheDocument()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'workbench_enter'),
    ).toBe(false)
  })

  it('supports retrying a failed worktree listing and empty worktrees', async () => {
    stub({ workbench_worktrees: () => Promise.reject('FAKE-SECRET-PAYLOAD') })
    render(<Workbench />)
    const user = userEvent.setup()
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
    )
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    await user.selectOptions(
      await screen.findByLabelText('Project'),
      project.handle,
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'could not complete',
    )
    expect(screen.queryByText(/FAKE-SECRET/)).not.toBeInTheDocument()
    stub({ workbench_worktrees: () => [] })
    await user.click(screen.getByRole('button', { name: 'Refresh worktrees' }))
    expect(
      await screen.findByText(/No selectable local worktrees loaded/),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'Activate worktree' }),
    ).toBeDisabled()
  })

  it('keeps detached and branched worktrees selectable without auto-activation', async () => {
    stub({
      workbench_worktrees: () => [
        tree,
        {
          ...tree,
          handle: 'detached',
          name: 'Detached sibling',
          branch: null,
          path: 'C:/code/detached',
        },
      ],
    })
    render(<Workbench />)
    const user = await selectTree()
    expect(
      screen.getByRole('option', { name: /Daily controls · daily/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('option', { name: /Detached sibling · Detached HEAD/ }),
    ).toBeInTheDocument()
    await user.selectOptions(
      screen.getByLabelText('Worktree session'),
      'detached',
    )
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'workbench_enter'),
    ).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Activate worktree' }))
    expect(invoke).toHaveBeenCalledWith('workbench_enter', {
      worktreeHandle: 'detached',
    })
  })

  it('reports headless activation without claiming a desktop or automatically opening Orca', async () => {
    const headless = { ...desktop, window: 'openable' }
    stub({
      workbench_connect: () => ({
        version: '1.4.282',
        projects: [project],
        desktop: headless,
      }),
      workbench_enter: () => ({ activated: true, desktop: headless }),
    })
    render(<Workbench />)
    const user = await selectTree()
    expect(screen.getByRole('button', { name: 'Open Orca' })).toBeEnabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.some(([command]) => command === 'workbench_enter'),
    ).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Activate worktree' }))
    expect(
      await screen.findByText(
        /Activated Daily controls.*running headlessly with no desktop window/,
      ),
    ).toBeVisible()
    expect(
      screen.queryByText(/Opened Daily|desktop window available/),
    ).not.toBeInTheDocument()
    expect(invoke).toHaveBeenCalledWith('workbench_enter', {
      worktreeHandle: tree.handle,
    })
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_enter'),
    ).toHaveLength(1)
  })

  it('offers deliberate Open Orca and reports only the verified desktop status', async () => {
    stub({
      workbench_connect: () => ({
        version: '1.4.282',
        projects: [project],
        desktop: { ...desktop, window: 'openable' },
      }),
    })
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'Open Orca' }))
    expect(invoke).toHaveBeenCalledWith('workbench_enter', {
      worktreeHandle: tree.handle,
      action: 'openOrca',
    })
    expect(
      await screen.findByText(
        /Activated Daily controls.*desktop window available/,
      ),
    ).toBeVisible()
    expect(
      screen.queryByRole('button', { name: 'Open Orca' }),
    ).not.toBeInTheDocument()
    expect(screen.queryByText(/Opened Daily/)).not.toBeInTheDocument()
  })

  it('distinguishes blocked desktop activation from headless openable mode', async () => {
    const blocked = { ...desktop, window: 'blocked' }
    stub({
      workbench_connect: () => ({
        version: '1.4.282',
        projects: [project],
        desktop: blocked,
      }),
      workbench_enter: () => ({ activated: true, desktop: blocked }),
    })
    render(<Workbench />)
    const user = await selectTree()
    expect(
      screen.getByText(/running headlessly; desktop activation is blocked/),
    ).toBeVisible()
    expect(
      screen.queryByRole('button', { name: 'Open Orca' }),
    ).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Activate worktree' }))
    expect(
      await screen.findByText(
        /Activated Daily controls.*desktop activation is blocked/,
      ),
    ).toBeVisible()
    expect(
      screen.queryByText(/desktop window available|Opened Daily/),
    ).not.toBeInTheDocument()
  })

  it.each(['unknown', 'initializing'])(
    'does not offer Open Orca for %s desktop status',
    async (window) => {
      stub({
        workbench_connect: () => ({
          version: '1.4.282',
          projects: [project],
          desktop: { ...desktop, window },
        }),
        workbench_enter: () => ({
          activated: true,
          desktop: { ...desktop, window },
        }),
      })
      render(<Workbench />)
      const user = await selectTree()
      expect(
        screen.queryByRole('button', { name: 'Open Orca' }),
      ).not.toBeInTheDocument()
      await user.click(
        screen.getByRole('button', { name: 'Activate worktree' }),
      )
      expect(
        await screen.findByText(
          new RegExp(
            'Activated Daily controls.*' +
              (window === 'unknown'
                ? 'availability is unknown'
                : 'activation is initializing'),
          ),
        ),
      ).toBeVisible()
      expect(
        screen.queryByText(/Opened Daily|desktop window available/),
      ).not.toBeInTheDocument()
    },
  )

  it('does not claim a handoff when Open Orca cannot verify a window and redacts native errors', async () => {
    stub({
      workbench_connect: () => ({
        version: '1.4.282',
        projects: [project],
        desktop: { ...desktop, window: 'openable' },
      }),
      workbench_enter: () =>
        Promise.reject({
          code: 'desktopUnavailable',
          message: 'FAKE-SECRET-PAYLOAD',
        }),
    })
    render(<Workbench />)
    const user = await selectTree()
    await user.click(screen.getByRole('button', { name: 'Open Orca' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'No Orca desktop window was verified',
    )
    expect(
      screen.queryByText(/FAKE-SECRET|Opened Daily|Activated Daily/),
    ).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open Orca' })).toBeDisabled()
  })

  it('disables duplicate Open Orca actions while waiting for native verification', async () => {
    let finish: (value: unknown) => void = () => undefined
    const request = new Promise<unknown>((resolve) => {
      finish = resolve
    })
    stub({
      workbench_connect: () => ({
        version: '1.4.282',
        projects: [project],
        desktop: { ...desktop, window: 'openable' },
      }),
      workbench_enter: () => request,
    })
    render(<Workbench />)
    const user = await selectTree()
    const button = screen.getByRole('button', { name: 'Open Orca' })
    await user.dblClick(button)
    expect(button).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Activate worktree' }),
    ).toBeDisabled()
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_enter'),
    ).toHaveLength(1)
    await act(async () => finish({ activated: true, desktop }))
    expect(
      await screen.findByText(
        /Activated Daily controls.*desktop window available/,
      ),
    ).toBeVisible()
  })
})

describe('operator desktop startup', () => {
  it('launches the selected installation explicitly before connecting and exposes desktop lifetime limits', async () => {
    stub()
    render(<Workbench />)
    const user = userEvent.setup()
    const launch = await screen.findByRole('button', {
      name: 'Launch Orca and connect',
    })
    await waitFor(() => expect(launch).toBeEnabled())
    expect(
      screen.getByText(/Workbench does not stop it on failure or timeout/),
    ).toBeVisible()
    expect(invoke).not.toHaveBeenCalledWith(
      'workbench_connect',
      expect.anything(),
    )
    await user.click(launch)
    expect(invoke).toHaveBeenCalledWith('workbench_connect', {
      runtimeId: runtime.id,
      action: 'openOrca',
    })
    expect(await screen.findByText(/Connected · Orca 1.4.282/)).toBeVisible()
    expect(
      screen.queryByRole('button', { name: 'Launch Orca and connect' }),
    ).not.toBeInTheDocument()
    expect(invoke).not.toHaveBeenCalledWith(
      'workbench_enter',
      expect.anything(),
    )
  })

  it('prevents duplicate startup and preserves actionable, redacted timeout feedback', async () => {
    let rejectLaunch!: (cause: unknown) => void
    stub({
      workbench_connect: () =>
        new Promise((_, reject) => {
          rejectLaunch = reject
        }),
    })
    render(<Workbench />)
    const user = userEvent.setup()
    const launch = await screen.findByRole('button', {
      name: 'Launch Orca and connect',
    })
    await waitFor(() => expect(launch).toBeEnabled())
    await user.click(launch)
    expect(launch).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled()
    await user.click(launch)
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([command]) => command === 'workbench_connect'),
    ).toHaveLength(1)
    await act(async () => {
      rejectLaunch({ code: 'timeout', message: 'PRIVATE-OUTPUT' })
    })
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /cleanup could not be verified.*desktop may remain open/,
    )
    expect(screen.queryByText(/PRIVATE-OUTPUT/)).not.toBeInTheDocument()
    expect(launch).toBeEnabled()
    expect(invoke).not.toHaveBeenCalledWith(
      'workbench_enter',
      expect.anything(),
    )
  })
})
