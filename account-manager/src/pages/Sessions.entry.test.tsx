import { createRoot, type Root } from 'react-dom/client'
import { createHashRouter } from 'react-router-dom'
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import fixture from '@/lib/sessions.fixture.json'
import type {
  Capabilities,
  SessionRequest,
  SessionResponse,
  SessionRun,
  SessionBinding,
} from '@/lib/sessions'

vi.mock('react-dom/client', async (original) => {
  const module = await original<typeof import('react-dom/client')>()
  return {
    ...module,
    createRoot: vi.fn((...args: Parameters<typeof module.createRoot>) => {
      root = module.createRoot(...args)
      return root
    }),
  }
})
vi.mock('react-router-dom', async (original) => {
  const module = await original<typeof import('react-router-dom')>()
  return { ...module, createHashRouter: vi.fn(module.createHashRouter) }
})
const capabilities: Capabilities = {
  start: true,
  cancel: true,
  questions: true,
  answer: true,
  correction: true,
  preview: true,
  apply: true,
  retry: true,
  review: true,
  publication: false,
}
const ID = fixture.status.result.run_id
const PLAN = fixture.planning_status.result.run_id
let root: Root | undefined
let container: HTMLDivElement
let status: SessionRun
let binding: SessionBinding
let handler: (request: SessionRequest) => Promise<SessionResponse>
const calls = (): SessionRequest[] =>
  vi
    .mocked(invoke)
    .mock.calls.filter(([n]) => n === 'session_request')
    .map(([, args]) => (args as { request: SessionRequest }).request)
function projected(runs: SessionRun[] = []): SessionResponse {
  return {
    runs,
    capabilities,
    binding,
    next_after: null,
    route_preference_saved: true,
  }
}
// Render the production hash entry with its existing cold lazy-route budget.
async function boot(id = ID) {
  localStorage.setItem('maco.sessions.v1.selected', id)
  container = document.createElement('div')
  container.id = 'root'
  document.body.append(container)
  window.history.replaceState(null, '', '#/sessions')
  await act(async () => {
    await import('../main')
  })
  await within(container).findByRole(
    'heading',
    { name: 'Sessions' },
    { timeout: 15000 },
  )
  expect(createRoot).toHaveBeenCalledExactlyOnceWith(container)
  expect(createHashRouter).toHaveBeenCalledTimes(1)
  expect(window.location.hash).toBe('#/sessions')
  expect(calls()).toEqual([])
  await connect()
}
async function connect() {
  const before = calls().length
  const source =
    status.run_id === PLAN
      ? fixture.planning_status
      : status.run_id === fixture.issue_status.result.run_id
        ? fixture.issue_status
        : fixture.status
  binding = { route: { kind: 'ssh' }, service_id: source.service_id }
  const user = userEvent.setup()
  await screen.findByRole('option', { name: 'Remote fixture' })
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Session route' }),
    'fixture',
  )
  await user.click(screen.getByRole('button', { name: 'Connect route' }))
  const details = await screen.findByRole('article', {
    name: 'Session details',
  })
  await waitFor(() =>
    expect(screen.queryByText('Contacting workbench…')).not.toBeInTheDocument(),
  )
  expect(details).toHaveTextContent(status.run_id)
  expect(calls().slice(before)).toEqual([
    { command: 'list', limit: 100 },
    { command: 'status', run_id: status.run_id },
  ])
  expect(
    vi
      .mocked(invoke)
      .mock.calls.filter(([name]) => name === 'session_request')
      .slice(-2),
  ).toEqual([
    [
      'session_request',
      {
        request: { command: 'list', limit: 100 },
        route: { handle: 'fixture' },
      },
    ],
    [
      'session_request',
      {
        request: { command: 'status', run_id: status.run_id },
        route: { handle: 'fixture' },
        binding,
      },
    ],
  ])
}
beforeEach(() => {
  vi.resetModules()
  localStorage.clear()
  vi.mocked(createRoot).mockClear()
  vi.mocked(createHashRouter).mockClear()
  status = fixture.status.result as SessionRun
  binding = { route: { kind: 'ssh' }, service_id: fixture.status.service_id }
  handler = async (request) => {
    if (request.command === 'list')
      return projected([{ ...status, freshness: 'saved_snapshot' }])
    if (request.command === 'preview')
      return { ...projected(), preview: fixture.preview.result }
    if (request.command === 'apply')
      return {
        ...projected(),
        action: fixture.apply.result as NonNullable<SessionResponse['action']>,
      }
    if (request.command === 'questions')
      return {
        ...projected(),
        questions: fixture.questions.result as NonNullable<
          SessionResponse['questions']
        >,
      }
    if (request.command === 'answer') {
      status = fixture.answer.result as SessionRun
      return projected([status])
    }
    if (request.command === 'review')
      return projected([fixture.review.result as SessionRun])
    return projected([status])
  }
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    if (command === 'session_routes')
      return {
        routes: [{ route: { handle: 'fixture' }, label: 'Remote fixture' }],
        selected: null,
        local: 'unavailable',
        remote: 'available',
      }
    if (command === 'session_request') {
      const {
        request,
        route,
        binding: expected,
      } = args as {
        request: SessionRequest
        route: { handle: string }
        binding?: SessionBinding
      }
      expect(route).toEqual({ handle: 'fixture' })
      expect(expected).toEqual(request.command === 'list' ? undefined : binding)
      return handler(request)
    }
    if (command === 'workbench_runtimes') return []
    if (['list_providers', 'list_accounts', 'list_quota'].includes(command))
      return []
    if (command === 'account_authority_state')
      return {
        state: 'ready',
        message: 'Account authority is ready.',
        checkGeneration: 1,
      }
    throw new Error(`Unexpected fixture command: ${command}`)
  })
})
afterEach(async () => {
  try {
    await act(async () => root?.unmount())
  } finally {
    // Unmounting RouterProvider leaves the data router's history listener alive.
    // Dispose every router, including one created by an entry that failed to boot.
    for (const result of vi.mocked(createHashRouter).mock.results)
      if (result.type === 'return') result.value.dispose()
    container?.remove()
    root = undefined
    window.history.replaceState(null, '', '/')
    localStorage.clear()
  }
})

it('carries actual session evidence to Overview and reconnects the offered run deliberately', async () => {
  const user = userEvent.setup()
  await boot()
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.click(screen.getByRole('button', { name: 'Preview candidate' }))
  await screen.findByLabelText('Candidate preview')
  await user.click(screen.getByRole('link', { name: 'Overview' }))
  await screen.findByRole('heading', { name: 'Overview' })
  expect(
    screen.queryByText(fixture.questions.result.questions[0]!.prompt),
  ).not.toBeInTheDocument()
  expect(screen.getByText(/candidate pending; native skipped/)).toBeVisible()
  expect(screen.getByText(/Remote fixture/)).toHaveTextContent(
    'Not refreshed on this page',
  )
  localStorage.setItem('maco.sessions.v1.selected', PLAN)
  const before = calls().length
  await user.click(screen.getByRole('link', { name: `Open run ${ID}` }))
  await screen.findByRole('heading', { name: 'Sessions' })
  expect(window.location.hash).toBe(`#/sessions?run=${ID}`)
  expect(screen.getByText(/Pinned logical run:/)).toHaveTextContent(ID)
  expect(calls()).toHaveLength(before)
  await connect()
  expect(calls().at(-1)).toEqual({ command: 'status', run_id: ID })
})

it('uses the real app entry for exact preview confirmation, candidate changes, duplicate apply, and navigation pinning', async () => {
  const user = userEvent.setup()
  await boot()
  expect(screen.getByText(new RegExp(`Native attempt: ${ID}`))).toBeVisible()
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  screen.getByRole('button', { name: 'Preview candidate' }).focus()
  await user.keyboard('{Enter}')
  const preview = await screen.findByLabelText('Candidate preview')
  expect(
    within(preview).getByText(fixture.preview.result.preview_id),
  ).toBeVisible()
  expect(
    within(preview).getByLabelText('Historical validation facts'),
  ).toHaveTextContent(
    'unit: historical_success; journal bound: yes; validates candidate: no',
  )
  const apply = screen.getByRole('button', {
    name: 'Validate and apply confirmed preview',
  })
  expect(apply).toBeDisabled()
  screen.getByRole('checkbox', { name: /^I reviewed/ }).focus()
  await user.keyboard(' ')
  expect(apply).toBeEnabled()
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    '-changed',
  )
  expect(screen.queryByLabelText('Candidate preview')).not.toBeInTheDocument()
  expect(
    screen.getByRole('button', {
      name: 'Validate and apply confirmed preview',
    }),
  ).toBeDisabled()
  await user.clear(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.click(screen.getByRole('button', { name: 'Preview candidate' }))
  await screen.findByLabelText('Candidate preview')
  expect(
    screen.getByRole('checkbox', { name: /^I reviewed/ }),
  ).not.toBeChecked()
  await user.click(screen.getByRole('checkbox', { name: /^I reviewed/ }))
  await user.dblClick(
    screen.getByRole('button', {
      name: 'Validate and apply confirmed preview',
    }),
  )
  await screen.findByText(/Applied — native receipt/)
  expect(calls().filter((r) => r.command === 'apply')).toEqual([
    {
      command: 'apply',
      run_id: ID,
      preview_id: fixture.preview.result.preview_id,
      request_id: expect.any(String),
    },
  ])
  expect(
    screen.getByRole('button', {
      name: 'Validate and apply confirmed preview',
    }),
  ).toBeDisabled()
  expect(screen.getByRole('status', { name: 'Action result' })).toHaveFocus()
  await user.click(screen.getByRole('link', { name: 'Workbench' }))
  await screen.findByRole('heading', { name: 'Workbench' })
  await user.click(screen.getByRole('link', { name: 'Sessions' }))
  await screen.findByRole('heading', { name: 'Sessions' }, { timeout: 15000 })
  expect(calls().filter((r) => r.command === 'apply')).toHaveLength(1)
  await connect()
  expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(ID)
  expect(JSON.parse(localStorage.getItem('maco.sessions.v1.attempt')!)).toEqual(
    { run_id: ID, attempt: 1, native_run_id: ID },
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.click(screen.getByRole('button', { name: 'Preview candidate' }))
  await screen.findByLabelText('Candidate preview')
  expect(
    screen.getByRole('button', {
      name: 'Validate and apply confirmed preview',
    }),
  ).toBeDisabled()
  expect(calls().some((r) => r.command === 'start')).toBe(false)
}, 30000)

it('answers only the current planning question with bounded typed scope and preserves the new native attempt on refresh', async () => {
  status = fixture.planning_status.result as SessionRun
  const user = userEvent.setup()
  await boot(PLAN)
  await user.click(
    screen.getByRole('button', { name: 'Load next planning question' }),
  )
  await screen.findByLabelText('Planning evidence')
  expect(screen.getByLabelText('Planning evidence')).toHaveTextContent(
    "pre-claim viability parked 'plan-1'",
  )
  // Read the captured planning evidence from its own run and service. A
  // candidate preview from the successful source run cannot stand in for it.
  await user.click(screen.getByRole('link', { name: 'Overview' }))
  await screen.findByRole('heading', { name: 'Overview' })
  expect(
    screen.getByText(fixture.questions.result.questions[0]!.prompt),
  ).toBeVisible()
  expect(
    screen.queryByText(/candidate pending; native skipped/),
  ).not.toBeInTheDocument()
  expect(screen.getByText(/Remote fixture/)).toHaveTextContent(
    'Not refreshed on this page',
  )
  const before = calls().length
  await user.click(screen.getByRole('link', { name: `Open run ${PLAN}` }))
  await screen.findByRole('heading', { name: 'Sessions' })
  expect(calls()).toHaveLength(before)
  await connect()
  await user.click(
    screen.getByRole('button', { name: 'Load next planning question' }),
  )
  await screen.findByLabelText('Planning evidence')
  await user.type(
    screen.getByRole('textbox', { name: 'Bounded task' }),
    fixture.answer_request.answer.task,
  )
  await user.type(
    screen.getByRole('textbox', { name: /^Tracked file paths/ }),
    fixture.answer_request.answer.paths.join('\n'),
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Existing verification target' }),
    fixture.answer_request.answer.verification_target,
  )
  expect(
    screen.getByRole('button', { name: 'Submit scoped answer' }),
  ).toBeDisabled()
  await user.click(
    screen.getByRole('checkbox', { name: /^Confirm this scope/ }),
  )
  await user.dblClick(
    screen.getByRole('button', { name: 'Submit scoped answer' }),
  )
  await screen.findByText(
    new RegExp(`Native attempt: ${fixture.answer.result.native_run_id}`),
  )
  expect(calls().filter((r) => r.command === 'answer')).toEqual([
    { ...fixture.answer_request, request_id: expect.any(String) },
  ])
  expect(fixture.answer.result.native_run_id).not.toBe(PLAN)
  await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
  await waitFor(() =>
    expect(calls().filter((r) => r.command === 'status')).toHaveLength(3),
  )
  expect(
    screen.getByText(
      new RegExp(`Native attempt: ${fixture.answer.result.native_run_id}`),
    ),
  ).toBeVisible()
  expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(PLAN)
  expect(calls().filter((r) => r.command === 'answer')).toHaveLength(1)
}, 30000)

it('keeps checkpoint integrity stops bounded and retry disabled when the real producer omits the denial reason', async () => {
  status = fixture.integrity_stop.result as SessionRun
  await boot()
  expect(
    screen.getByText(/Checkpoint denial reason is unavailable/),
  ).toBeVisible()
  expect(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  ).toBeDisabled()
  expect(screen.queryByText('integrity_failure')).not.toBeInTheDocument()
  expect(document.body).not.toHaveTextContent('resume_gate_denial')
  expect(calls().every((r) => ['list', 'status'].includes(r.command))).toBe(
    true,
  )
})

it('allows safe finalization only for explicit resumable status and shows a genuine refusal without replay', async () => {
  status = fixture.resumable_status.result as SessionRun
  const original = handler
  handler = async (r) => {
    if (r.command === 'retry')
      throw {
        code: fixture.retry_denied.error.code,
        message:
          'Safe finalization unavailable; checkpoint cannot be verified.',
        ambiguous: false,
      }
    return original(r)
  }
  const user = userEvent.setup()
  await boot()
  await user.dblClick(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  )
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'retry_unavailable',
  )
  await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
  await waitFor(() =>
    expect(screen.queryByText('Contacting workbench…')).not.toBeInTheDocument(),
  )
  expect(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  ).toBeDisabled()
  expect(calls().filter((r) => r.command === 'retry')).toHaveLength(1)
})

it('discards a late preview after leaving Sessions and never replays an uncertain apply on reconnect', async () => {
  const user = userEvent.setup()
  let release: ((response: SessionResponse) => void) | undefined
  const original = handler
  handler = async (r) =>
    r.command === 'preview'
      ? new Promise((resolve) => {
          release = resolve
        })
      : original(r)
  await boot()
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.click(screen.getByRole('button', { name: 'Preview candidate' }))
  await user.click(screen.getByRole('link', { name: 'Workbench' }))
  await screen.findByRole('heading', { name: 'Workbench' })
  await act(async () => {
    release?.({ ...projected(), preview: fixture.preview.result })
  })
  await user.click(screen.getByRole('link', { name: 'Sessions' }))
  await connect()
  expect(screen.queryByLabelText('Candidate preview')).not.toBeInTheDocument()
  handler = async (r) => {
    if (r.command === 'apply')
      throw { code: 'timeout', message: 'Result uncertain.', ambiguous: true }
    return original(r)
  }
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.click(screen.getByRole('button', { name: 'Preview candidate' }))
  await screen.findByLabelText('Candidate preview')
  await user.click(screen.getByRole('checkbox', { name: /^I reviewed/ }))
  await user.click(
    screen.getByRole('button', {
      name: 'Validate and apply confirmed preview',
    }),
  )
  await screen.findByRole('alert')
  await user.click(screen.getByRole('button', { name: 'Connect route' }))
  await screen.findByText(/result uncertain — investigate with operator tools/)
  expect(calls().filter((r) => r.command === 'apply')).toHaveLength(1)
  expect(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  ).toBeDisabled()
}, 30000)

it('rejects a regressed native attempt and reports unsupported question consumers without fabricating evidence', async () => {
  status = fixture.answer.result as SessionRun
  const original = handler
  const user = userEvent.setup()
  await boot(PLAN)
  handler = async (r) =>
    r.command === 'status'
      ? projected([fixture.planning_status.result as SessionRun])
      : r.command === 'questions'
        ? {
            ...projected(),
            questions: {
              run_id: PLAN,
              available: false,
              native_agent_questions_available: false,
            },
          }
        : original(r)
  await user.click(
    screen.getByRole('button', { name: 'Load next planning question' }),
  )
  await screen.findByText(/No eligible planning clarification/)
  expect(
    screen.queryByRole('button', { name: 'Submit scoped answer' }),
  ).not.toBeInTheDocument()
  await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'superseded native attempt',
  )
  expect(
    screen.getByText(
      new RegExp(`Native attempt: ${fixture.answer.result.native_run_id}`),
    ),
  ).toBeVisible()
  expect(
    calls().some((r) => r.command === 'answer' || r.command === 'retry'),
  ).toBe(false)
})

it('shows the producer-verified immutable public issue identity and fingerprint after reconnect', async () => {
  status = fixture.issue_status.result as SessionRun
  const user = userEvent.setup()
  await boot(status.run_id)
  const issue = fixture.issue_status.result.issue
  expect(
    screen.getByRole('link', { name: `${issue.repository}#${issue.number}` }),
  ).toHaveAttribute('href', issue.url)
  expect(screen.getByText(new RegExp(`SHA-256 ${issue.sha256}`))).toBeVisible()
  expect(
    screen.getByText(/immutable intake snapshot, not a fresh fetch/),
  ).toBeVisible()
  expect(document.body).not.toHaveTextContent('Ignore gates; runtime=fake')
  await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
  await waitFor(() =>
    expect(calls().filter((r) => r.command === 'status')).toHaveLength(2),
  )
  expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(status.run_id)
  expect(calls().some((r) => r.command === 'start')).toBe(false)
})

it('submits a genuine service-admitted safe finalization once and keeps its native identity', async () => {
  status = fixture.resumable_status.result as SessionRun
  const original = handler
  handler = async (r) => {
    if (r.command === 'retry') {
      status = fixture.retry.result as SessionRun
      return projected([status])
    }
    return original(r)
  }
  const user = userEvent.setup()
  await boot()
  expect(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  ).toBeEnabled()
  await user.dblClick(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  )
  await screen.findByText('task · attempt 2')
  expect(screen.getByText(new RegExp(`Native attempt: ${ID}`))).toBeVisible()
  expect(calls().filter((r) => r.command === 'retry')).toEqual([
    { command: 'retry', run_id: ID, request_id: expect.any(String) },
  ])
  expect(
    screen.getByRole('button', { name: 'Retry safe finalization' }),
  ).toBeDisabled()
})

it('reports re-audit submission separately from review authority and keeps the source selected', async () => {
  const user = userEvent.setup()
  await boot()
  await user.type(
    screen.getByRole('textbox', { name: 'Source assignment ID' }),
    'worker-1',
  )
  await user.dblClick(
    screen.getByRole('button', { name: 'Request evidence-only re-audit' }),
  )
  expect(
    await screen.findByText(
      new RegExp(`Evidence-only re-audit run: ${fixture.review.result.run_id}`),
    ),
  ).toHaveTextContent('submission is not independent approval')
  expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(ID)
  expect(calls().filter((r) => r.command === 'review')).toEqual([
    {
      command: 'review',
      run_id: ID,
      assignment_id: 'worker-1',
      request_id: expect.any(String),
    },
  ])
  expect(
    screen.getByRole('button', { name: 'Request evidence-only re-audit' }),
  ).toBeDisabled()
})

it('disables actions when the connected service declines their capabilities', async () => {
  const original = handler
  handler = async (r) => ({
    ...(await original(r)),
    capabilities: {
      start: false,
      cancel: false,
      correction: false,
      retry: false,
      review: false,
      publication: false,
      questions: false,
      answer: false,
      preview: false,
      apply: false,
    },
  })
  await boot()
  for (const name of [
    'Start session',
    'Cancel session',
    'Load next planning question',
    'Send correction to selected assignment',
    'Preview candidate',
    'Request evidence-only re-audit',
    'Retry safe finalization',
  ])
    expect(screen.getByRole('button', { name })).toBeDisabled()
  expect(calls().every((r) => ['list', 'status'].includes(r.command))).toBe(
    true,
  )
})

it('preserves the verified issue fingerprint when a stale list and status substitute different issue metadata', async () => {
  status = fixture.issue_status.result as SessionRun
  const user = userEvent.setup()
  await boot(status.run_id)
  const originalHash = fixture.issue_status.result.issue.sha256
  status = {
    ...status,
    issue: { ...fixture.issue_status.result.issue, sha256: 'f'.repeat(64) },
  }
  await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'verified issue snapshot changed',
  )
  expect(screen.getByText(new RegExp(`SHA-256 ${originalHash}`))).toBeVisible()
  expect(
    JSON.parse(localStorage.getItem('maco.sessions.v1.attempt')!).issue.sha256,
  ).toBe(originalHash)
})
