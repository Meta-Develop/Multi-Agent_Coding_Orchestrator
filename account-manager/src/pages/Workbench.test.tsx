import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { describe, expect, it, vi } from 'vitest'
import App from '@/App'
import Workbench from '@/pages/Workbench'

const runtime = { id: 'windows-user-install', label: 'Installed Orca' }
const project = { handle: 'project-opaque', name: 'MACO', path: 'C:/code/maco' }
const tree = {
  handle: 'tree-opaque',
  name: 'Daily controls',
  path: 'C:/code/daily',
  branch: 'daily',
}

function stub(overrides: Record<string, () => unknown> = {}) {
  const responses: Record<string, () => unknown> = {
    workbench_runtimes: () => [runtime],
    workbench_connect: () => ({ version: '1.4.282', projects: [project] }),
    workbench_projects: () => [project],
    workbench_worktrees: () => [tree],
    workbench_enter: () => undefined,
    ...overrides,
  }
  vi.mocked(invoke).mockImplementation(async (command) => {
    const response = responses[command]
    if (!Object.hasOwn(responses, command) || !response)
      throw new Error('Unexpected command')
    return response()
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
  it('is navigable through the normal sidebar and invokes only typed handles', async () => {
    stub()
    const user = userEvent.setup()
    const router = createMemoryRouter([
      {
        path: '/',
        element: <App />,
        children: [
          { index: true, element: <p>Home</p> },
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
    await user.click(
      screen.getByRole('button', { name: 'Open session in Orca' }),
    )
    expect(invoke).toHaveBeenCalledWith('workbench_enter', {
      worktreeHandle: tree.handle,
    })
    expect(
      await screen.findByText(/Opened Daily controls in Orca/),
    ).toBeVisible()
    expect(
      screen.getByText(/MACO retains run admission and publication ownership/),
    ).toBeVisible()
  })

  it('has actionable missing-runtime and empty-project states', async () => {
    stub({ workbench_runtimes: () => [] })
    render(<Workbench />)
    expect(
      await screen.findByText(/No supported local Orca installation found/),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled()
    stub({ workbench_connect: () => ({ version: '1.4.282', projects: [] }) })
    await userEvent.click(screen.getByRole('button', { name: 'Check again' }))
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Connect' })).toBeEnabled(),
    )
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }))
    expect(
      await screen.findByText(/No supported local Git projects registered/),
    ).toBeVisible()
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
    const open = new Promise<void>((_, reject) => {
      rejectOpen = reject
    })
    stub({ workbench_enter: () => open })
    render(<Workbench />)
    const user = await selectTree()
    const button = screen.getByRole('button', { name: 'Open session in Orca' })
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
      screen.getByRole('button', { name: 'Open session in Orca' }),
    ).toBeDisabled()
  })
})
