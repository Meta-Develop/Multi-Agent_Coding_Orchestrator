import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { vi, expect, it, beforeEach } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import ProjectInbox, { FailedCIInbox } from './WorkbenchInbox'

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

const id = `ci-${'1'.repeat(64)}`
const runId = `wb-${'2'.repeat(32)}`
const binding = { route: { kind: 'ssh' }, service_id: `s-${'a'.repeat(64)}` }
const ready = {
  pr: 12,
  requestable: true,
  reason: 'ready',
  observation_id: id,
  head_sha: 'b'.repeat(40),
  checks: [{ id: 321, conclusion: 'failure' }],
  run_id: runId,
  native_run_id: runId,
  assignment_id: 'worker-1',
  attempt: 1,
}
let revisionCalls: unknown[]
let rejectRevision: boolean
beforeEach(() => {
  localStorage.clear()
  revisionCalls = []
  rejectRevision = false
  vi.mocked(invoke)
    .mockReset()
    .mockImplementation(async (command, args) => {
      if (command === 'session_routes')
        return {
          routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
          selected: { handle: 'route-1' },
        }
      const request = args as {
        projectHandle: string
        route: { handle: string }
        action: { command: string; binding?: unknown }
      }
      expect(command).toBe('workbench_inbox_workflow')
      expect(request.projectHandle).toBe('project-1')
      expect(request.route).toEqual({ handle: 'route-1' })
      if (request.action.command === 'scan')
        return {
          binding,
          inbox: {
            project_path: '/repo',
            repository: 'example/project',
            items: [ready],
          },
        }
      expect(request.action.binding).toEqual(binding)
      revisionCalls.push(request.action)
      if (rejectRevision)
        throw { code: 'ci_stale_head', message: 'PRIVATE', ambiguous: false }
      return {
        binding,
        inbox_revision: {
          observation_id: id,
          state: 'submitted_unconfirmed',
          run: {
            run_id: runId,
            native_run_id: runId,
            state: 'running',
            terminal: false,
            attempt: 1,
            maco: { available: false },
          },
        },
      }
    })
})
async function connect() {
  await userEvent.click(
    screen.getByRole('button', { name: 'Find CI service routes' }),
  )
  await userEvent.click(
    await screen.findByRole('button', { name: 'Refresh CI checks' }),
  )
  await screen.findByText(/PR #12/)
}
it('reads only on clicks and never treats a queued service as accepted; replay uses identical identity', async () => {
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  expect(invoke).not.toHaveBeenCalled()
  await connect()
  expect(revisionCalls).toHaveLength(0)
  expect(screen.getByText(/Check #321: failure/)).toBeVisible()
  await userEvent.click(
    screen.getByRole('button', { name: 'Request revision' }),
  )
  expect(
    await screen.findByText(/Revision submitted, acceptance unconfirmed/),
  ).toBeVisible()
  expect(
    screen.getByText(/Running — task completion is unconfirmed/),
  ).toBeVisible()
  await userEvent.click(
    screen.getByRole('button', { name: 'Reconcile revision request' }),
  )
  expect(revisionCalls).toEqual(
    Array(2).fill({
      command: 'revision',
      observation_id: id,
      request_id: id,
      binding,
    }),
  )
})
it('shows a stale-head refusal, suppresses diagnostics and retains the original identity', async () => {
  rejectRevision = true
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  await connect()
  await userEvent.click(
    screen.getByRole('button', { name: 'Request revision' }),
  )
  expect(await screen.findByRole('alert')).toHaveTextContent('PR head changed')
  expect(screen.queryByText(/PRIVATE/)).not.toBeInTheDocument()
  expect(
    screen.getByText(/Request refused; no new admission was dispatched/),
  ).toBeVisible()
  expect(
    screen.queryByText(/Revision submitted, acceptance/),
  ).not.toBeInTheDocument()
  await userEvent.click(
    screen.getByRole('button', { name: 'Reconcile revision request' }),
  )
  expect(revisionCalls).toHaveLength(2)
  expect(revisionCalls[0]).toEqual(revisionCalls[1])
})
it('keeps the original bound request after transport uncertainty', async () => {
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  await connect()
  let original: unknown
  vi.mocked(invoke).mockImplementationOnce(async (_command, args) => {
    original = args
    throw { code: 'timeout', ambiguous: true }
  })
  await userEvent.click(
    screen.getByRole('button', { name: 'Request revision' }),
  )
  expect(
    await screen.findByText(/Revision request outcome unconfirmed/),
  ).toBeVisible()
  expect(screen.queryByText(/Request refused/)).not.toBeInTheDocument()
  await userEvent.click(
    screen.getByRole('button', { name: 'Reconcile revision request' }),
  )
  expect(invoke).toHaveBeenLastCalledWith('workbench_inbox_workflow', original)
  expect(revisionCalls).toEqual([
    { command: 'revision', observation_id: id, request_id: id, binding },
  ])
})
it('explicitly refuses a protected source without dispatch', async () => {
  vi.mocked(invoke)
    .mockResolvedValueOnce({
      routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
      selected: { handle: 'route-1' },
    })
    .mockResolvedValueOnce({
      binding,
      inbox: {
        project_path: '/repo',
        repository: 'example/project',
        items: [{ pr: 12, requestable: false, reason: 'ci_protected_ref' }],
      },
    })
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  await connect()
  expect(screen.getByText(/Head branch is protected/)).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Request revision' }),
  ).toBeDisabled()
  expect(revisionCalls).toHaveLength(0)
})
it('discards a response from the previous project selection', async () => {
  let resolve: (value: unknown) => void = () => undefined
  vi.mocked(invoke)
    .mockResolvedValueOnce({
      routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
      selected: { handle: 'route-1' },
    })
    .mockImplementationOnce(
      () =>
        new Promise((done) => {
          resolve = done
        }),
    )
  const { rerender } = render(
    <FailedCIInbox projectHandle="project-1" disabled={false} />,
  )
  await userEvent.click(
    screen.getByRole('button', { name: 'Find CI service routes' }),
  )
  await userEvent.click(
    await screen.findByRole('button', { name: 'Refresh CI checks' }),
  )
  rerender(<FailedCIInbox projectHandle="project-2" disabled={false} />)
  resolve({
    binding,
    inbox: {
      project_path: '/repo',
      repository: 'example/project',
      items: [ready],
    },
  })
  await waitFor(() =>
    expect(screen.queryByText(/PR #12/)).not.toBeInTheDocument(),
  )
})

it('retains an unconfirmed request across remount and reconciles after the current PR head disappears', async () => {
  const { unmount } = render(
    <FailedCIInbox projectHandle="project-1" disabled={false} />,
  )
  await connect()
  await userEvent.click(
    screen.getByRole('button', { name: 'Request revision' }),
  )
  await screen.findByText(/Revision submitted, acceptance unconfirmed/)
  unmount()
  vi.mocked(invoke)
    .mockResolvedValueOnce({
      routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
      selected: { handle: 'route-1' },
    })
    .mockResolvedValueOnce({
      binding,
      inbox: {
        project_path: '/repo',
        repository: 'example/project',
        items: [],
      },
    })
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  await userEvent.click(
    screen.getByRole('button', { name: 'Find CI service routes' }),
  )
  await userEvent.click(
    await screen.findByRole('button', { name: 'Refresh CI checks' }),
  )
  await userEvent.click(
    await screen.findByRole('button', {
      name: 'Reconcile original revision request',
    }),
  )
  expect(revisionCalls).toHaveLength(2)
  expect(revisionCalls[1]).toEqual(revisionCalls[0])
})

it.each([null, { ...binding, service_id: 'invalid' }])(
  'requires a verified scan identity (%j)',
  async (identity) => {
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
        selected: { handle: 'route-1' },
      })
      .mockResolvedValueOnce({
        binding: identity,
        inbox: {
          project_path: '/repo',
          repository: 'example/project',
          items: [ready],
        },
      })
    render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
    await userEvent.click(
      screen.getByRole('button', { name: 'Find CI service routes' }),
    )
    await userEvent.click(
      await screen.findByRole('button', { name: 'Refresh CI checks' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Original service identity unavailable',
    )
    expect(
      screen.queryByRole('button', { name: 'Request revision' }),
    ).not.toBeInTheDocument()
    expect(revisionCalls).toHaveLength(0)
  },
)

it.each([
  { ...binding, service_id: `s-${'b'.repeat(64)}` },
  { ...binding, route: { kind: 'wsl', distribution: 'Foreign Guest' } },
])(
  'preserves an uncertain journal and refuses a different scan binding (%j)',
  async (foreign) => {
    const { unmount } = render(
      <FailedCIInbox projectHandle="project-1" disabled={false} />,
    )
    await connect()
    await userEvent.click(
      screen.getByRole('button', { name: 'Request revision' }),
    )
    await screen.findByText(/Revision submitted, acceptance unconfirmed/)
    const key = 'maco.inbox.revision.v1:example/project:/repo'
    const journal = localStorage.getItem(key)
    expect(JSON.parse(journal!)).toEqual({ observation_id: id, binding })
    unmount()
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        routes: [{ route: { handle: 'route-1' }, label: 'Operator' }],
        selected: { handle: 'route-1' },
      })
      .mockResolvedValueOnce({
        binding: foreign,
        inbox: {
          project_path: '/repo',
          repository: 'example/project',
          items: [ready],
        },
      })
    render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
    await userEvent.click(
      screen.getByRole('button', { name: 'Find CI service routes' }),
    )
    await userEvent.click(
      await screen.findByRole('button', { name: 'Refresh CI checks' }),
    )
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Service identity changed',
    )
    expect(
      screen.queryByRole('button', { name: 'Request revision' }),
    ).not.toBeInTheDocument()
    expect(localStorage.getItem(key)).toBe(journal)
    expect(revisionCalls).toHaveLength(1)
  },
)

it('preserves an unbound legacy journal without replaying it', async () => {
  const key = 'maco.inbox.revision.v1:example/project:/repo'
  localStorage.setItem(key, id)
  render(<FailedCIInbox projectHandle="project-1" disabled={false} />)
  await userEvent.click(
    screen.getByRole('button', { name: 'Find CI service routes' }),
  )
  await userEvent.click(
    await screen.findByRole('button', { name: 'Refresh CI checks' }),
  )
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Original service identity unavailable',
  )
  expect(revisionCalls).toHaveLength(0)
  expect(localStorage.getItem(key)).toBe(id)
})
