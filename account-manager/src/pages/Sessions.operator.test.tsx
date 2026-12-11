import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import SessionsActions from './SessionsActions'
import SessionsEvidence from './SessionsEvidence'
import fixture from '@/lib/sessions.operator.fixture.json'
import {
  correctionSettled,
  pendingBinding,
  readAction,
  readPending,
  savePending,
  validAnswer,
  type ActionOutcome,
  type Capabilities,
  type CorrectionRequest,
  type SessionBinding,
  type SessionRequest,
  type SessionResponse,
  type SessionRun,
  type StartRequest,
} from '@/lib/sessions'

const binding: SessionBinding = {
  route: { kind: 'ssh' },
  service_id: `s-${'a'.repeat(64)}`,
}
const capabilities: Capabilities = {
  start: true,
  cancel: true,
  correction: true,
  retry: true,
  review: true,
  publication: false,
}
const live = fixture.live.result as unknown as SessionRun
const refreshed = fixture.refreshed.result as unknown as SessionRun
const delivered = fixture.delivered.result as unknown as ActionOutcome
const acknowledged = fixture.acknowledged.result as unknown as ActionOutcome
const perform = async (action: () => Promise<void>) => {
  await action()
}

function controls(
  run = live,
  send = vi.fn<(request: SessionRequest) => Promise<SessionResponse>>(),
  routeBinding = binding,
) {
  return (
    <SessionsActions
      run={run}
      capabilities={capabilities}
      binding={routeBinding}
      disabled={false}
      observation="observed"
      send={send}
      perform={perform}
      accept={vi.fn()}
    />
  )
}
async function confirmCorrection(text = 'Keep exact scope.\n\t') {
  const user = userEvent.setup()
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Correction assignment' }),
    'worker-1',
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Correction text' }),
    text,
  )
  await user.click(
    screen.getByRole('checkbox', { name: /Confirm correction to/ }),
  )
  return user
}
beforeEach(() => {
  localStorage.clear()
})

it('shows checkpoint execution and each lens decision without inferring acceptance', () => {
  const run = fixture.reviews.result as unknown as SessionRun
  render(<SessionsEvidence run={run} />)
  expect(screen.getByText(/Authenticated checkpoint progress/)).toBeVisible()
  expect(
    screen.getByRole('list', { name: 'Assignment progress' }),
  ).toHaveTextContent('worker-1: uncertain')
  const table = screen.getByRole('table', {
    name: 'Independent review verdicts',
  })
  expect(within(table).getByText(/Qualified reject/)).toHaveTextContent(
    'implementation defect',
  )
  expect(within(table).getByText('Qualified accept')).toBeVisible()
  expect(
    within(table).getByText('Unqualified — decision unavailable'),
  ).toBeVisible()
  expect(screen.getByText(/Evidence is truncated/)).toBeVisible()
  expect(screen.getByText(/Not retryable/)).toHaveTextContent(
    'integrity failure',
  )
})

it('distinguishes missing, null, empty, saved, and unavailable evidence', () => {
  const old: SessionRun = { ...live, mars: { available: true } }
  const view = render(<SessionsEvidence run={old} />)
  expect(screen.getByText(/Operator evidence unsupported/)).toBeVisible()
  view.rerender(
    <SessionsEvidence
      run={{ ...old, mars: { available: true, operator_evidence: null } }}
    />,
  )
  expect(
    screen.getByText(/unavailable from the installed native binary/),
  ).toBeVisible()
  view.rerender(
    <SessionsEvidence run={{ ...live, freshness: 'saved_snapshot' }} />,
  )
  expect(screen.getByText(/Saved observation/)).toBeVisible()
  expect(screen.getByText(/No independent review rows/)).toBeVisible()
  view.rerender(
    <SessionsEvidence run={{ ...old, mars: { available: false } }} />,
  )
  expect(
    screen.getByText(/Service exit alone does not establish task success/),
  ).toBeVisible()
})

it('persists the exact eligible target before send and reconciles original bytes after remount and generation change', async () => {
  const send = vi
    .fn<(request: SessionRequest) => Promise<SessionResponse>>()
    .mockImplementation(async (request) => {
      expect(readAction()?.correction?.request).toEqual(request)
      return { runs: [], capabilities, action: delivered }
    })
  const view = render(controls(live, send))
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
  const user = await confirmCorrection('Keep exact scope.')
  await user.click(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  )
  await waitFor(() => expect(send).toHaveBeenCalledTimes(1))
  const request = send.mock.calls[0]?.[0]
  if (!request) throw new Error('missing correction request')
  expect(request).toMatchObject({
    command: 'correction',
    assignment_id: 'worker-1',
    text: 'Keep exact scope.',
    target: live.correction_target,
  })
  expect(readAction()?.resolved).toBe(false)
  expect(
    screen.queryByText('Correction acknowledged by native evidence.'),
  ).not.toBeInTheDocument()
  view.unmount()
  const replay = vi
    .fn<(request: SessionRequest) => Promise<SessionResponse>>()
    .mockResolvedValue({ runs: [], capabilities, action: acknowledged })
  render(
    controls(
      { ...refreshed, attempt: 2, native_run_id: `wb-${'f'.repeat(32)}` },
      replay,
    ),
  )
  expect(replay).not.toHaveBeenCalled()
  await user.click(
    screen.getByRole('button', { name: 'Reconcile saved correction' }),
  )
  await waitFor(() => expect(replay).toHaveBeenCalledExactlyOnceWith(request))
  expect(readAction()?.resolved).toBe(true)
  expect(
    screen.getByText('Correction acknowledged by native evidence.'),
  ).toBeVisible()
})

it('invalidates confirmation when status publishes a new snapshot or text changes', async () => {
  const send = vi.fn<(request: SessionRequest) => Promise<SessionResponse>>()
  const view = render(controls(live, send))
  const user = await confirmCorrection('Bounded correction')
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeEnabled()
  await user.type(screen.getByRole('textbox', { name: 'Correction text' }), '!')
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
  await user.click(
    screen.getByRole('checkbox', { name: /Confirm correction to/ }),
  )
  view.rerender(controls(refreshed, send))
  expect(
    screen.getByRole('checkbox', { name: /Confirm correction to/ }),
  ).not.toBeChecked()
  expect(
    screen.getByRole('combobox', { name: 'Correction assignment' }),
  ).toHaveValue('')
  expect(send).not.toHaveBeenCalled()
})

it('blocks saved, old, ineligible and unbound targets and oversized UTF-8 corrections', async () => {
  const view = render(controls({ ...live, freshness: 'saved_snapshot' }))
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
  view.rerender(
    controls({ ...live, correction: null, correction_target: null }),
  )
  expect(
    screen.getByText(/Eligible target discovery is unsupported/),
  ).toBeVisible()
  view.rerender(controls(fixture.ineligible.result as unknown as SessionRun))
  expect(screen.getByRole('option', { name: /worker-1/ })).toBeDisabled()
  view.rerender(controls(live))
  const user = userEvent.setup()
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Correction assignment' }),
    'worker-1',
  )
  fireEvent.change(screen.getByRole('textbox', { name: 'Correction text' }), {
    target: { value: '雪'.repeat(1366) },
  })
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
  await user.clear(screen.getByRole('textbox', { name: 'Correction text' }))
  await user.type(
    screen.getByRole('textbox', { name: 'Correction text' }),
    'Bounded',
  )
  await user.click(
    screen.getByRole('checkbox', { name: /Confirm correction to/ }),
  )
  view.rerender(
    <SessionsActions
      run={live}
      capabilities={capabilities}
      binding={null}
      disabled={false}
      observation="observed"
      send={vi.fn()}
      perform={perform}
      accept={vi.fn()}
    />,
  )
  expect(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  ).toBeDisabled()
})

it('never reconciles a pending correction on another route or service', async () => {
  const send = vi
    .fn<(request: SessionRequest) => Promise<SessionResponse>>()
    .mockResolvedValue({ runs: [], capabilities, action: delivered })
  const view = render(controls(live, send))
  const user = await confirmCorrection('Bounded')
  await user.click(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  )
  await waitFor(() => expect(readAction()?.resolved).toBe(false))
  view.rerender(
    controls(live, send, { ...binding, service_id: `s-${'b'.repeat(64)}` }),
  )
  expect(
    screen.getByRole('button', { name: 'Reconcile saved correction' }),
  ).toBeDisabled()
  view.rerender(
    controls(live, send, {
      ...binding,
      route: { kind: 'wsl', distribution: 'Other' },
    }),
  )
  expect(
    screen.getByRole('button', { name: 'Reconcile saved correction' }),
  ).toBeDisabled()
  expect(send).toHaveBeenCalledTimes(1)
})

it('only settles an identity-matched correction from native acceptance or a terminal native refusal', () => {
  const request = fixture.correction_request as CorrectionRequest
  const settled = (action: ActionOutcome) => correctionSettled(action, request)
  expect(settled(delivered)).toBe(false)
  expect(settled({ ...delivered, state: 'dispatch_uncertain' })).toBe(false)
  expect(settled({ ...delivered, outcome: 'unknown' })).toBe(false)
  expect(settled({ ...delivered, outcome: 'acknowledged' })).toBe(false)
  expect(settled(acknowledged)).toBe(true)
  expect(settled({ ...acknowledged, state: 'dispatch_uncertain' })).toBe(true)
  for (const outcome of ['refused', 'timed_out', 'lost_child']) {
    expect(settled({ ...delivered, outcome })).toBe(true)
    expect(settled({ ...delivered, outcome, evidence_available: false })).toBe(
      false,
    )
  }
  for (const foreign of [
    { run_id: `wb-${'f'.repeat(32)}` },
    { native_run_id: `wb-${'f'.repeat(32)}` },
    { assignment_id: 'other-worker' },
    { action_id: null },
    { target: null },
    { target: { ...request.target, attempt: 2 } },
    { target: { ...request.target, issue_sha256: 'f'.repeat(64) } },
    {
      target: {
        ...request.target,
        snapshot_generation: `sg-${'f'.repeat(64)}`,
      },
    },
    { state: 'not_started' as const },
  ])
    expect(settled({ ...acknowledged, ...foreign })).toBe(false)
  expect(correctionSettled(acknowledged, request, 'other-action')).toBe(false)
})

it('preserves explicit scoped issue task bytes and binding through pending recovery', () => {
  const request = fixture.scoped_request as StartRequest
  if (!('scope' in request) || !request.scope)
    throw new Error('missing fixture scope')
  const exact = {
    ...request,
    scope: { ...request.scope, task: `${request.scope.task}\n\t日本語` },
  }
  expect(validAnswer(exact.scope)).toBe(true)
  savePending(exact, binding)
  expect(readPending()).toEqual(exact)
  expect(pendingBinding()).toEqual(binding)
  expect(
    validAnswer({ ...exact.scope, verification_target: 'elsewhere.rs' }),
  ).toBe(false)
  expect(validAnswer({ ...exact.scope, paths: ['../escape'] })).toBe(false)
  expect(validAnswer({ ...exact.scope, task: '雪'.repeat(1366) })).toBe(false)
})

it('retains the exact correction across transport uncertainty and replays only after explicit recovery', async () => {
  const errors: unknown[] = []
  const send = vi
    .fn<(request: SessionRequest) => Promise<SessionResponse>>()
    .mockRejectedValue({
      code: 'timeout',
      message: 'Outcome unknown',
      ambiguous: true,
    })
  const view = render(
    <SessionsActions
      run={live}
      capabilities={capabilities}
      binding={binding}
      disabled={false}
      observation="observed"
      send={send}
      perform={async (action) => {
        try {
          await action()
        } catch (error) {
          errors.push(error)
        }
      }}
      accept={vi.fn()}
    />,
  )
  const user = await confirmCorrection('Exact uncertain correction')
  await user.click(
    screen.getByRole('button', {
      name: 'Send correction to selected assignment',
    }),
  )
  await waitFor(() => expect(errors).toHaveLength(1))
  const exact = send.mock.calls[0]?.[0]
  if (!exact) throw new Error('missing correction request')
  expect(readAction()?.correction?.request).toEqual(exact)
  expect(readAction()?.resolved).toBe(false)
  view.unmount()
  const replay = vi
    .fn<(request: SessionRequest) => Promise<SessionResponse>>()
    .mockResolvedValue({
      runs: [],
      capabilities,
      action: { ...acknowledged, state: 'dispatch_uncertain' },
    })
  render(controls(refreshed, replay))
  expect(replay).not.toHaveBeenCalled()
  await user.click(
    screen.getByRole('button', { name: 'Reconcile saved correction' }),
  )
  await waitFor(() => expect(replay).toHaveBeenCalledExactlyOnceWith(exact))
  expect(readAction()?.resolved).toBe(true)
  expect(
    screen.getByText(/Dispatch bookkeeping remains uncertain/),
  ).toHaveTextContent('Correction acknowledged by native evidence.')
})
