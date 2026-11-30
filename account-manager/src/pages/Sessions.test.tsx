import { StrictMode } from 'react'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import Sessions from '@/pages/Sessions'
import Sidebar from '@/components/Sidebar'
import {
  readPending,
  runOutcome,
  sessionRequest,
  validIssue,
  validTask,
  type SessionRequest,
  type SessionRun,
  type SessionResponse,
  type SessionBinding,
} from '@/lib/sessions'

const ID = 'wb-0123456789abcdef0123456789abcdef'
const BINDING: SessionBinding = {
  route: { kind: 'ssh' },
  service_id: 's-' + 'a'.repeat(64),
}
const OTHER = 'wb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const run: SessionRun = {
  run_id: ID,
  kind: 'task',
  attempt: 1,
  state: 'running',
  terminal: false,
  submission_exit_code: 0,
  maco: { available: false, command_exit_code: 1 },
}
const capabilities = {
  start: true,
  cancel: true,
  correction: false,
  retry: true,
  review: true,
  publication: false,
}
function reply(runs: SessionRun[] = []): SessionResponse {
  return { runs, capabilities, binding: BINDING }
}
function requests(): SessionRequest[] {
  return vi
    .mocked(invoke)
    .mock.calls.filter((call) => call[0] === 'session_request')
    .map((call) => (call[1] as { request: SessionRequest }).request)
}
function mount() {
  return render(<Sessions />)
}
const ROUTE = { handle: 'fixture-ssh-route' }
const discovery = {
  routes: [
    { route: ROUTE, label: 'Remote SSH · maco-workbench' },
    { route: { handle: 'fixture-wsl-route' }, label: 'Local WSL · Test Guest' },
  ],
  selected: null,
  local: 'available',
  remote: 'available',
}
function mockTransport(
  implementation: (name: string, args?: unknown) => Promise<unknown>,
) {
  vi.mocked(invoke).mockImplementation((name, args) =>
    name === 'session_routes'
      ? Promise.resolve(discovery)
      : implementation(name, args).then((response) => {
          const value = response as SessionResponse
          const handle = (args as { route?: { handle: string } }).route?.handle
          return {
            ...value,
            binding: {
              ...BINDING,
              route:
                handle === 'fixture-wsl-route'
                  ? { kind: 'wsl', distribution: 'Test Guest' }
                  : { kind: 'ssh' },
            },
          }
        }),
  )
}
async function ready() {
  if (!screen.queryByText('Operator task or scoped issue')) {
    const user = userEvent.setup()
    await screen.findByRole('option', { name: 'Remote SSH · maco-workbench' })
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
  }
  await screen.findByText('Operator task or scoped issue')
}

beforeEach(() => {
  localStorage.clear()
  vi.mocked(invoke).mockReset()
  mockTransport(async (_name, args) => {
    const request = (args as { request: SessionRequest }).request
    return reply(request.command === 'list' ? [] : [run])
  })
})

describe('Sessions operator workflow', () => {
  it('prepares a template without starting, then uses the ordinary route and deliberate start', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter initialEntries={['/sessions?template=regression']}>
        <Sessions />
      </MemoryRouter>,
    )
    expect(screen.getByLabelText('Reusable template')).toHaveValue('regression')
    expect(requests()).toEqual([])
    await user.click(
      screen.getByRole('button', { name: 'Remember template choice' }),
    )
    expect(requests()).toEqual([])
    expect(
      localStorage.getItem('maco.workbench.v1.template-preference'),
    ).not.toMatch(/task|route|account|path/)
    await ready()
    expect(requests().some((request) => request.command === 'start')).toBe(
      false,
    )
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Fix src/example.rs; acceptance: regression fixture passes.',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByText('Running — task completion is unconfirmed')
    const starts = requests().filter((request) => request.command === 'start')
    expect(starts).toHaveLength(1)
    expect(starts[0]).toMatchObject({
      command: 'start',
      task: expect.stringContaining(
        'Fix src/example.rs; acceptance: regression fixture passes.',
      ),
    })
    expect(starts[0]).toMatchObject({
      task: expect.stringContaining('Task template — Regression fix:'),
    })
    expect(invoke).toHaveBeenLastCalledWith('session_request', {
      request: starts[0],
      route: ROUTE,
      binding: BINDING,
    })
    expect(
      screen.getByRole('article', { name: 'Session details' }),
    ).toHaveTextContent(ID)
  })

  it('uses the scoped issue contract unchanged and preserves failure on the actual run', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'start')
        throw {
          code: 'command_failed',
          message: 'Fixture admission failed.',
          ambiguous: true,
          run_id: ID,
        }
      return reply([])
    })
    render(
      <MemoryRouter initialEntries={['/sessions?template=scoped-issue']}>
        <Sessions />
      </MemoryRouter>,
    )
    await ready()
    expect(screen.getByLabelText('Work source')).toHaveValue('issue')
    await user.type(screen.getByLabelText('GitHub owner'), 'Example')
    await user.type(screen.getByLabelText('Repository'), 'Project')
    await user.type(screen.getByLabelText('Issue number'), '42')
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByRole('alert')
    const pending = readPending()
    expect(pending).toEqual({
      command: 'start',
      request_id: expect.any(String),
      issue: { owner: 'Example', repo: 'Project', number: 42 },
    })
    expect(screen.getByText(/Pinned logical run:/)).toHaveTextContent(ID)
    expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(ID)
    expect(screen.getByLabelText('Reusable template')).toBeDisabled()
    await user.click(
      screen.getByRole('button', { name: 'Reconnect pending start' }),
    )
    await screen.findByRole('alert')
    expect(requests().filter((request) => request.command === 'start')).toEqual(
      [pending, pending],
    )
    expect(readPending()).toEqual(pending)
  })

  it('opens the exact offered run instead of a different remembered run, and waits for connection', async () => {
    localStorage.setItem('maco.sessions.v1.selected', OTHER)
    render(
      <MemoryRouter initialEntries={[`/sessions?run=${ID}`]}>
        <Sessions />
      </MemoryRouter>,
    )
    await screen.findByRole('option', { name: 'Remote SSH · maco-workbench' })
    expect(screen.getByText(/Pinned logical run:/)).toHaveTextContent(ID)
    expect(requests()).toEqual([])
    const user = userEvent.setup()
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    await screen.findByRole('article', { name: 'Session details' })
    expect(requests()).toEqual([
      { command: 'list', limit: 100 },
      { command: 'status', run_id: ID },
    ])
    expect(
      vi
        .mocked(invoke)
        .mock.calls.filter(([name]) => name === 'session_request'),
    ).toEqual([
      [
        'session_request',
        { request: { command: 'list', limit: 100 }, route: ROUTE },
      ],
      [
        'session_request',
        {
          request: { command: 'status', run_id: ID },
          route: ROUTE,
          binding: BINDING,
        },
      ],
    ])
    expect(requests()).not.toContainEqual({ command: 'status', run_id: OTHER })
    expect(localStorage.getItem('maco.sessions.v1.selected')).toBe(ID)
  })

  it('only discovers on mount, including a remembered WSL route, and sends only its handle after explicit connection', async () => {
    const user = userEvent.setup()
    vi.mocked(invoke).mockImplementation(async (name, args) => {
      if (name === 'session_routes')
        return { ...discovery, selected: { handle: 'fixture-wsl-route' } }
      const request = (args as { request: SessionRequest }).request
      return {
        ...reply(request.command === 'list' ? [] : [run]),
        binding: {
          ...BINDING,
          route: { kind: 'wsl', distribution: 'Test Guest' },
        },
      }
    })
    render(
      <StrictMode>
        <Sessions />
      </StrictMode>,
    )
    await screen.findByRole('option', { name: 'Local WSL · Test Guest' })
    expect(screen.getByRole('combobox', { name: 'Session route' })).toHaveValue(
      'fixture-wsl-route',
    )
    expect(requests()).toEqual([])
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    expect(screen.getByText(/Not connected/)).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    await screen.findByText('Operator task or scoped issue')
    expect(screen.getByText('Connected')).toBeVisible()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Existing prepared workbench task',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByText('Running — task completion is unconfirmed')
    for (const [name, args] of vi.mocked(invoke).mock.calls) {
      if (name === 'session_request') {
        expect(args).toEqual({
          request: expect.any(Object),
          route: { handle: 'fixture-wsl-route' },
          ...('binding' in (args as object)
            ? { binding: expect.any(Object) }
            : {}),
        })
        expect(args).not.toHaveProperty('distribution')
        expect(args).not.toHaveProperty('executable')
      }
    }
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    expect(screen.queryByText('Connected')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    expect(
      requests().filter((request) => request.command === 'start'),
    ).toHaveLength(1)
  })

  it('shows unavailable and unconfigured environments with setup links and no automatic execution', async () => {
    vi.mocked(invoke).mockResolvedValue({
      routes: [],
      selected: { handle: 'stale' },
      local: 'not_configured',
      remote: 'unavailable',
    })
    mount()
    await screen.findByText(/Local WSL: not configured/)
    expect(screen.getByRole('combobox', { name: 'Session route' })).toHaveValue(
      '',
    )
    expect(screen.getByRole('button', { name: 'Connect route' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reconnect run' })).toBeDisabled()
    expect(screen.getByRole('link', { name: 'installation' })).toHaveAttribute(
      'href',
      expect.stringContaining('/docs/PACKAGING.md'),
    )
    expect(
      screen.getByRole('link', { name: 'Linux operator prerequisites' }),
    ).toBeVisible()
    expect(requests()).toEqual([])
  })

  it('clears stale route capabilities and lets the operator rediscover without starting a guest', async () => {
    const user = userEvent.setup()
    mount()
    await ready()
    vi.mocked(invoke).mockImplementation(async (name) => {
      if (name === 'session_routes')
        return {
          routes: [],
          selected: null,
          local: 'unavailable',
          remote: 'available',
        }
      throw {
        code: 'stale_route',
        message: 'Choose an available route.',
        ambiguous: false,
      }
    })
    await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
    await screen.findByRole('alert')
    expect(screen.queryByText('Connected')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    const calls = requests().length
    await user.click(screen.getByRole('button', { name: 'Discover routes' }))
    await screen.findByText(/Local WSL: unavailable/)
    expect(screen.getByRole('combobox', { name: 'Session route' })).toHaveValue(
      '',
    )
    expect(requests()).toHaveLength(calls)
  })

  it('keeps a verified route usable when a saved run belongs to another state domain', async () => {
    localStorage.setItem('maco.sessions.v1.selected', ID)
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'status')
        throw {
          code: 'unknown_run',
          message: 'Run is not owned by this state domain.',
          ambiguous: true,
        }
      return reply()
    })
    mount()
    await ready()
    await screen.findByRole('alert')
    expect(screen.getByText('Connected')).toBeVisible()
    expect(screen.getByRole('textbox', { name: /^Task/ })).toBeEnabled()
    expect(screen.getByRole('textbox', { name: 'Run ID' })).toBeEnabled()
  })

  it('recognizes a recovered connection after checking a reported run', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'list')
        throw {
          code: 'command_timeout',
          message: 'Check the reported run.',
          ambiguous: true,
          run_id: ID,
        }
      return reply([run])
    })
    mount()
    await screen.findByRole('option', { name: 'Remote SSH · maco-workbench' })
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    await screen.findByRole('alert')
    expect(screen.queryByText('Connected')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: `Check run ${ID}` }))
    await screen.findByText('Connected')
    expect(screen.getByRole('textbox', { name: /^Task/ })).toBeEnabled()
    expect(requests()).toEqual([
      { command: 'list', limit: 100 },
      { command: 'status', run_id: ID },
    ])
  })

  it('adds the Sessions navigation and retains the existing links', () => {
    render(<Sidebar />, { wrapper: MemoryRouter })
    for (const label of [
      'Overview',
      'Workbench',
      'Accounts',
      'Providers',
      'Relay',
      'Router',
      'Settings',
      'Sessions',
    ])
      expect(screen.getByRole('link', { name: label })).toBeVisible()
    expect(screen.getByRole('link', { name: 'Sessions' })).toHaveAttribute(
      'href',
      '/sessions',
    )
  })

  it('starts a task using only typed IPC and saves the original request before dispatch', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'start') expect(readPending()).toEqual(request)
      return reply(request.command === 'list' ? [] : [run])
    })
    mount()
    await ready()
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Fix the parser; this is goal data',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByText('Running — task completion is unconfirmed')
    expect(
      vi
        .mocked(invoke)
        .mock.calls.every((call) =>
          ['session_request', 'session_routes'].includes(call[0]),
        ),
    ).toBe(true)
    expect(requests()[1]).toEqual({
      command: 'start',
      request_id: expect.any(String),
      task: 'Fix the parser; this is goal data',
    })
    expect(readPending()).toBeNull()
    expect(screen.getByText(/submission is not task completion/)).toBeVisible()
    expect(screen.getByText('unavailable (query exit 1)')).toBeVisible()
    expect(screen.getAllByText('Not provided by service')).toHaveLength(3)
  })

  it('retains the same idempotency key and payload after timeout and reopen; never automatically starts', async () => {
    const user = userEvent.setup()
    let failed = false
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'start' && !failed) {
        failed = true
        throw { code: 'timeout', message: 'SSH timed out.', ambiguous: true }
      }
      return reply(request.command === 'list' ? [] : [run])
    })
    const view = mount()
    await ready()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Recover durable dispatch',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByRole('alert')
    const original = readPending()
    expect(original).not.toBeNull()
    expect(screen.getByRole('textbox', { name: /^Task/ })).toBeDisabled()
    view.unmount()
    render(
      <StrictMode>
        <Sessions />
      </StrictMode>,
    )
    await ready()
    expect(requests().filter((r) => r.command === 'start')).toHaveLength(1)
    await user.click(
      screen.getByRole('button', { name: 'Reconnect pending start' }),
    )
    await screen.findByText('Running — task completion is unconfirmed')
    expect(requests().filter((r) => r.command === 'start')).toEqual([
      original,
      original,
    ])
    expect(readPending()).toBeNull()
  })

  it('retains an uncertain start and refuses to replay through another WSL route or service', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'start')
        throw { code: 'timeout', message: 'Uncertain', ambiguous: true }
      return reply()
    })
    mount()
    await ready()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Preserve original domain',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByRole('alert')
    const saved = localStorage.getItem('maco.sessions.v1.pending')
    expect(JSON.parse(saved!).binding).toEqual(BINDING)
    expect(screen.getByText(/Original route:/)).toHaveTextContent(
      'Remote SSH · maco-workbench',
    )
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      'fixture-wsl-route',
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    await screen.findByText('Connected')
    expect(
      screen.getByRole('button', { name: 'Reconnect pending start' }),
    ).toBeDisabled()
    vi.mocked(invoke).mockImplementation(async (name) =>
      name === 'session_routes'
        ? discovery
        : {
            ...reply(),
            binding: { ...BINDING, service_id: 's-' + 'b'.repeat(64) },
          },
    )
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    await screen.findByText('Connected')
    expect(
      screen.getByRole('button', { name: 'Reconnect pending start' }),
    ).toBeDisabled()
    expect(
      screen.getByText(/This connection does not match the pending request/),
    ).toBeVisible()
    expect(requests().filter((r) => r.command === 'start')).toHaveLength(1)
    expect(localStorage.getItem('maco.sessions.v1.pending')).toBe(saved)
  })

  it('fails closed for a legacy unbound pending start without replacing its saved payload', async () => {
    const legacy = JSON.stringify({
      command: 'start',
      request_id: 'legacy',
      task: 'May already exist',
    })
    localStorage.setItem('maco.sessions.v1.pending', legacy)
    mount()
    await ready()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'do not discard an uncertain request',
    )
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    expect(
      screen.queryByRole('button', { name: 'Reconnect pending start' }),
    ).not.toBeInTheDocument()
    expect(localStorage.getItem('maco.sessions.v1.pending')).toBe(legacy)
    expect(requests().some((r) => r.command === 'start')).toBe(false)
  })

  it.each([
    'terminal',
    'attempt',
    'capability',
    'connection',
    'refusal',
  ] as const)(
    'invalidates cancellation confirmation on a %s refresh',
    async (change) => {
      const user = userEvent.setup()
      localStorage.setItem('maco.sessions.v1.selected', ID)
      let refresh = false
      mockTransport(async () => {
        if (refresh && change === 'connection')
          throw { code: 'timeout', message: 'Offline', ambiguous: true }
        if (refresh && change === 'refusal')
          throw {
            code: 'unknown_run',
            message: 'This run is not owned by this service.',
            ambiguous: false,
          }
        return {
          ...reply([
            {
              ...run,
              ...(refresh && change === 'terminal'
                ? { terminal: true, state: 'exited' as const }
                : {}),
              ...(refresh && change === 'attempt'
                ? { attempt: 2, native_run_id: OTHER }
                : {}),
            },
          ]),
          capabilities: {
            ...capabilities,
            cancel: !(refresh && change === 'capability'),
          },
        }
      })
      mount()
      await ready()
      await user.click(screen.getByRole('button', { name: 'Cancel session' }))
      expect(screen.getByRole('alertdialog')).toBeVisible()
      refresh = true
      await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
      await waitFor(() =>
        expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument(),
      )
      expect(requests().some((r) => r.command === 'cancel')).toBe(false)
      if (change === 'attempt') {
        await user.click(screen.getByRole('button', { name: 'Cancel session' }))
        expect(screen.getByRole('alertdialog')).toBeVisible()
        await user.selectOptions(
          screen.getByRole('combobox', { name: 'Session route' }),
          'fixture-wsl-route',
        )
        expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
      } else
        expect(
          screen.getByRole('button', { name: 'Cancel session' }),
        ).toBeDisabled()
    },
  )

  it('keeps typed partial service persistence and a completed start when preference storage is refused', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      return request.command === 'list'
        ? reply()
        : {
            ...reply([
              {
                ...run,
                persistence: {
                  saved: false,
                  stage: 'enrichment',
                  error: 'disk_full',
                  execution_saved: true,
                },
              },
            ]),
            route_preference_saved: false,
          }
    })
    mount()
    await ready()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Keep partial execution facts',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByText(/Service persistence incomplete at enrichment/)
    expect(
      screen.getByText(/Service persistence incomplete at enrichment/),
    ).toHaveTextContent(/Execution saved: yes/i)
    expect(
      screen.getByText(/route preference could not be saved/),
    ).toBeVisible()
    expect(readPending()).toBeNull()
    expect(
      screen.getByText('Running — task completion is unconfirmed'),
    ).toBeVisible()
  })

  it('renders a typed service reservation refusal and preserves recovery data', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'start')
        throw {
          code: 'persistence_failed',
          message: 'No submission was attempted.',
          ambiguous: false,
          persistence: {
            saved: false,
            stage: 'reservation',
            error: 'disk_full',
            execution_saved: false,
          },
        }
      return reply()
    })
    mount()
    await ready()
    await user.type(
      screen.getByRole('textbox', { name: /^Task/ }),
      'Keep reservation refusal',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('reservation: disk_full')
    expect(alert).toHaveTextContent('No submission was attempted')
    expect(readPending()).not.toBeNull()
  })

  it('passes the actual cursor and limit through GUI IPC and appends the second page', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      if (request.command === 'list' && request.after)
        return { ...reply([{ ...run, run_id: OTHER }]), next_after: null }
      return { ...reply([run]), next_after: ID }
    })
    mount()
    await ready()
    await user.click(screen.getByRole('button', { name: 'Load more sessions' }))
    await waitFor(() =>
      expect(requests().at(-1)).toEqual({
        command: 'list',
        after: ID,
        limit: 100,
      }),
    )
    expect(
      screen.getByRole('button', { name: new RegExp(OTHER) }),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: new RegExp(ID) })).toBeVisible()
    expect(
      screen.queryByRole('button', { name: 'Load more sessions' }),
    ).not.toBeInTheDocument()
    expect(vi.mocked(invoke).mock.calls.at(-1)?.[1]).toMatchObject({
      binding: BINDING,
    })
  })

  it('bounds session pagination to ten pages per refresh', async () => {
    const user = userEvent.setup()
    let page = 0
    mockTransport(async () => {
      page += 1
      const id = 'wb-' + page.toString(16).padStart(32, '0')
      return { ...reply([{ ...run, run_id: id }]), next_after: id }
    })
    mount()
    await ready()
    for (let i = 1; i < 10; i += 1) {
      await user.click(
        screen.getByRole('button', { name: 'Load more sessions' }),
      )
    }
    expect(
      screen.getByRole('button', { name: 'Load more sessions' }),
    ).toBeDisabled()
    expect(requests().filter((r) => r.command === 'list')).toHaveLength(10)
    expect(screen.getByText(/Session page limit reached/)).toBeVisible()
  })

  it('starts a structured issue and validates its scope fields without accepting a URL', async () => {
    const user = userEvent.setup()
    mount()
    await ready()
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Work source' }),
      'issue',
    )
    await user.type(
      screen.getByRole('textbox', { name: 'GitHub owner' }),
      'Example',
    )
    await user.type(
      screen.getByRole('textbox', { name: 'Repository' }),
      'Project',
    )
    await user.type(
      screen.getByRole('spinbutton', { name: 'Issue number' }),
      '42',
    )
    await user.click(screen.getByRole('button', { name: 'Start session' }))
    await screen.findByRole('article', { name: 'Session details' })
    expect(requests()[1]).toEqual({
      command: 'start',
      request_id: expect.any(String),
      issue: { owner: 'Example', repo: 'Project', number: 42 },
    })
  })

  it('reopens the saved run, refreshes status, and confirms cancellation before IPC', async () => {
    const user = userEvent.setup()
    localStorage.setItem('maco.sessions.v1.selected', ID)
    mockTransport(async (_name, args) => {
      const request = (args as { request: SessionRequest }).request
      return reply([
        {
          ...run,
          ...(request.command === 'cancel'
            ? {
                state: 'stopped' as const,
                terminal: true,
                stop_confirmed: true,
              }
            : {}),
        },
      ])
    })
    mount()
    await ready()
    await screen.findByText('Running — task completion is unconfirmed')
    expect(requests()).toEqual([
      { command: 'list', limit: 100 },
      { command: 'status', run_id: ID },
    ])
    await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
    await waitFor(() =>
      expect(requests().filter((r) => r.command === 'status')).toHaveLength(2),
    )
    await user.click(screen.getByRole('button', { name: 'Cancel session' }))
    expect(requests().some((r) => r.command === 'cancel')).toBe(false)
    const dialog = screen.getByRole('alertdialog', {
      name: 'Confirm session cancellation',
    })
    expect(
      within(dialog).getByText(/Cancellation does not undo side effects/),
    ).toBeVisible()
    expect(
      within(dialog).getByRole('button', { name: 'Keep running' }),
    ).toHaveFocus()
    await user.keyboard('{Escape}')
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Cancel session' }),
      ).toHaveFocus(),
    )
    expect(requests().some((r) => r.command === 'cancel')).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Cancel session' }))
    await user.click(screen.getByRole('button', { name: 'Keep running' }))
    expect(requests().some((r) => r.command === 'cancel')).toBe(false)
    await user.click(screen.getByRole('button', { name: 'Cancel session' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm cancellation' }),
    )
    await screen.findByText('Stopped — cancellation is not a rollback')
    expect(requests().at(-1)).toEqual({ command: 'cancel', run_id: ID })
    expect(
      screen.getByRole('button', { name: 'Cancel session' }),
    ).toBeDisabled()
  })

  it('shows actual failed service facts even when the source report says success', async () => {
    localStorage.setItem('maco.sessions.v1.selected', ID)
    mockTransport(async () =>
      reply([
        {
          ...run,
          state: 'failed',
          terminal: true,
          service_result: 'exit-code',
          exec_main_code: '1',
          exec_main_status: '2',
          started_at: '2026-11-30T01:00:00Z',
          maco: {
            available: true,
            lifecycle: 'finalized',
            source_report_success: true,
          },
        },
      ]),
    )
    mount()
    await ready()
    await screen.findByText('Service failed')
    expect(screen.getByText(/wait code 1, status 2/)).toBeVisible()
    expect(screen.getByText(/Success — source report only/)).toBeVisible()
    expect(
      document.querySelector('time[datetime="2026-11-30T01:00:00Z"]'),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: 'Cancel session' }),
    ).toBeDisabled()
  })

  it('keeps unknown outcomes honest and supports reconnect by run ID', async () => {
    const user = userEvent.setup()
    mockTransport(async (_name, args) => {
      const r = (args as { request: SessionRequest }).request
      return reply(
        r.command === 'list'
          ? []
          : [{ ...run, run_id: OTHER, state: 'unknown' }],
      )
    })
    mount()
    await ready()
    await user.type(screen.getByRole('textbox', { name: 'Run ID' }), OTHER)
    await user.click(screen.getByRole('button', { name: 'Reconnect run' }))
    await screen.findByText('Outcome unknown — operator investigation required')
    expect(
      screen.getByRole('button', { name: 'Cancel session' }),
    ).toBeDisabled()
    expect(requests().at(-1)).toEqual({ command: 'status', run_id: OTHER })
    expect(requests().some((r) => r.command === 'start')).toBe(false)
  })

  it('renders safe connection failures, disables unavailable starts, and refreshes to recover', async () => {
    const user = userEvent.setup()
    let fail = true
    mockTransport(async () => {
      if (fail) {
        fail = false
        throw new Error('private raw ssh diagnostics')
      }
      return reply()
    })
    mount()
    await screen.findByRole('option', { name: 'Remote SSH · maco-workbench' })
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      ROUTE.handle,
    )
    await user.click(screen.getByRole('button', { name: 'Connect route' }))
    expect(await screen.findByRole('alert')).not.toHaveTextContent('private')
    expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Refresh sessions' }))
    await ready()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(
      screen.getByText('No sessions in this configured state domain.'),
    ).toBeVisible()
  })

  it('does not dispatch a start if durable local recovery storage cannot be written', async () => {
    const user = userEvent.setup()
    mount()
    await ready()
    const spy = vi
      .spyOn(Storage.prototype, 'setItem')
      .mockImplementation(() => {
        throw new Error('storage disabled')
      })
    try {
      await user.type(
        screen.getByRole('textbox', { name: /^Task/ }),
        'Save before dispatch',
      )
      await user.click(screen.getByRole('button', { name: 'Start session' }))
      expect(await screen.findByRole('alert')).toHaveTextContent(
        'request could not be saved',
      )
      expect(requests().some((r) => r.command === 'start')).toBe(false)
    } finally {
      spy.mockRestore()
    }
  })

  it('refuses new starts if saved recovery data is corrupted', async () => {
    localStorage.setItem('maco.sessions.v1.pending', '{broken')
    mount()
    await ready()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Saved session recovery data is unavailable',
    )
    expect(screen.getByRole('textbox', { name: /^Task/ })).toBeDisabled()
    expect(requests().some((r) => r.command === 'start')).toBe(false)
  })
})

describe('session boundary and outcomes', () => {
  it('uses the fixed native command with no SSH endpoint or command fields', async () => {
    await sessionRequest({ command: 'list' }, ROUTE)
    expect(invoke).toHaveBeenCalledWith('session_request', {
      request: { command: 'list' },
      route: ROUTE,
    })
  })
  it('validates UTF-8 task size and structured issue identifiers', () => {
    expect(validTask('é'.repeat(32768))).toBe(true)
    expect(validTask('é'.repeat(32769))).toBe(false)
    expect(validTask(' ')).toBe(false)
    expect(validTask('a\0b')).toBe(false)
    expect(
      validIssue({ owner: 'https://github.com/x', repo: 'repo', number: 1 }),
    ).toBe(false)
    expect(validIssue({ owner: 'x', repo: 'r', number: 1.2 })).toBe(false)
  })
  it('does not infer completion from submission, missing exit facts, or unknown state', () => {
    expect(runOutcome(run)).toMatch(/^Running/)
    expect(runOutcome({ ...run, state: 'exited', terminal: true })).toMatch(
      /success is unconfirmed/,
    )
    expect(
      runOutcome({
        ...run,
        state: 'unknown',
        maco: { available: true, source_report_success: true },
      }),
    ).toMatch(/^Outcome unknown/)
    expect(
      runOutcome({
        ...run,
        state: 'exited',
        terminal: true,
        exec_main_code: '2',
        exec_main_status: '9',
      }),
    ).toMatch(/signal/)
    expect(
      runOutcome({
        ...run,
        state: 'exited',
        terminal: true,
        exec_main_code: '1',
        exec_main_status: '0',
        service_result: 'success',
      }),
    ).toBe('Service completed successfully')
  })
})

it('submits an ordinary explicitly scoped issue with exact task bytes and confirmation', async () => {
  const user = userEvent.setup()
  mount()
  await ready()
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Work source' }),
    'issue',
  )
  await user.type(
    screen.getByRole('textbox', { name: 'GitHub owner' }),
    'Example',
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Repository' }),
    'Project',
  )
  await user.type(
    screen.getByRole('spinbutton', { name: 'Issue number' }),
    '43',
  )
  await user.click(
    screen.getByRole('checkbox', {
      name: 'Provide explicit scope and task for this issue',
    }),
  )
  const task = 'Fix the parser within the confirmed files.\n日本語\t'
  // Preserve literal whitespace rather than treating task bytes as key presses.
  const { fireEvent } = await import('@testing-library/react')
  fireEvent.change(
    screen.getByRole('textbox', { name: 'Issue implementation task' }),
    { target: { value: task } },
  )
  fireEvent.change(
    screen.getByRole('textbox', {
      name: 'Issue tracked paths (one per line, 1–16)',
    }),
    { target: { value: 'src/parser.rs\ntests/parser.rs' } },
  )
  await user.type(
    screen.getByRole('textbox', { name: 'Issue verification target' }),
    'tests/parser.rs',
  )
  expect(screen.getByRole('button', { name: 'Start session' })).toBeDisabled()
  await user.click(
    screen.getByRole('checkbox', {
      name: 'Confirm this issue task, paths and verification target for normal native admission.',
    }),
  )
  await user.click(screen.getByRole('button', { name: 'Start session' }))
  await waitFor(() =>
    expect(requests().filter((r) => r.command === 'start')).toHaveLength(1),
  )
  expect(requests().find((r) => r.command === 'start')).toMatchObject({
    issue: { owner: 'Example', repo: 'Project', number: 43 },
    scope: {
      confirmed: true,
      paths: ['src/parser.rs', 'tests/parser.rs'],
      verification_target: 'tests/parser.rs',
      task,
    },
  })
})
