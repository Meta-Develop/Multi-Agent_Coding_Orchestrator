import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi, expect, it } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import ProjectInbox from './WorkbenchInbox'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
it('reads only the retained project and separates native links from intake and revisions', async () => {
  vi.mocked(invoke).mockResolvedValue({
    links: [
      {
        worktree: 'Fix CI',
        provider: 'github',
        kind: 'pull request',
        label: 'Example/Project #12',
        url: 'https://github.com/Example/Project/pull/12',
        state: 'linkOnly',
      },
    ],
    linksUnavailable: 1,
    actors: { working: 2, blocked: 1, waiting: 0, done: 3 },
    actorsUnavailable: 1,
    worktrees: 2,
  })
  render(<ProjectInbox projectHandle="opaque-project" disabled={false} />)
  expect(invoke).not.toHaveBeenCalled()
  await userEvent.click(screen.getByRole('button', { name: 'Refresh Inbox' }))
  expect(
    await screen.findByRole('link', {
      name: 'GitHub pull request Example/Project #12',
    }),
  ).toHaveAttribute('href', 'https://github.com/Example/Project/pull/12')
  expect(invoke).toHaveBeenCalledExactlyOnceWith('workbench_inbox', {
    projectHandle: 'opaque-project',
  })
  expect(screen.getByText(/Known actors: 2 working/)).toBeVisible()
  expect(screen.getByText(/link count is incomplete/)).toBeVisible()
  expect(screen.getByText(/actor counts are incomplete/)).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Prepare revision' }),
  ).toBeDisabled()
})
it('reports unavailable without exposing provider errors', async () => {
  vi.mocked(invoke).mockRejectedValue({ message: 'PRIVATE' })
  render(<ProjectInbox projectHandle="opaque-project" disabled={false} />)
  await userEvent.click(screen.getByRole('button', { name: 'Refresh Inbox' }))
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Inbox unavailable',
  )
  expect(screen.queryByText(/PRIVATE/)).not.toBeInTheDocument()
  expect(screen.queryByText(/known links/)).not.toBeInTheDocument()
})
