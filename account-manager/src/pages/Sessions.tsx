import {
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { useInRouterContext, useLocation } from 'react-router-dom'
import { OverviewContext } from '@/App'
import PageHeader from '@/components/PageHeader'
import SessionsActions from './SessionsActions'
import SessionsEvidence from './SessionsEvidence'
import SessionsSetup from './SessionsSetup'
import {
  taskTemplate,
  taskTemplates,
  templatePreference,
  rememberTemplate,
  templateTask,
} from '@/lib/taskTemplates'
import {
  acknowledgeStart,
  discoverSessionRoutes,
  readPending,
  pendingBinding,
  validSessionBinding,
  sameSessionBinding,
  readAction,
  sameIssueSnapshot,
  rememberedRun,
  rememberedAttempt,
  rememberAttempt,
  rememberRun,
  runOutcome,
  savePending,
  sessionError,
  sessionRequest,
  validIssue,
  validAnswer,
  validTask,
  RUN_ID,
  type Capabilities,
  type RouteDiscovery,
  type SessionError,
  type SessionResponse,
  type SessionRun,
  type StartRequest,
  type SessionBinding,
} from '@/lib/sessions'

function restore() {
  try {
    return {
      pending: readPending(),
      binding: pendingBinding(),
      selected: rememberedRun(),
      attempt: rememberedAttempt(),
      error: null,
    }
  } catch {
    return {
      attempt: null,
      pending: null,
      binding: null,
      selected: null,
      error:
        'Saved session recovery data is unavailable. Restore access to app storage before starting; do not discard an uncertain request.',
    }
  }
}

export default function Sessions() {
  return useInRouterContext() ? <RoutedSessions /> : <SessionsPage />
}

function RoutedSessions() {
  const location = useLocation()
  return (
    <SessionsPage
      key={location.search}
      offeredRun={new URLSearchParams(location.search).get('run')}
      offeredTemplate={new URLSearchParams(location.search).get('template')}
    />
  )
}

function SessionsPage({
  offeredRun,
  offeredTemplate,
}: {
  offeredRun?: string | null
  offeredTemplate?: string | null
}) {
  const { setSession, setEvidence } = useContext(OverviewContext)
  const [routes, setRoutes] = useState<RouteDiscovery | null>(null)
  const [route, setRoute] = useState('')
  const [connected, setConnected] = useState(false)
  const [saved] = useState(() => {
    const restored = restore()
    const offered = offeredRun
    return {
      ...restored,
      selected: offered && RUN_ID.test(offered) ? offered : restored.selected,
    }
  })
  const [pending, setPending] = useState(saved.pending)
  const [pendingRoute, setPendingRoute] = useState(saved.binding)
  const verifiedBinding = useRef<SessionBinding | null>(null)
  const [selected, setSelected] = useState(saved.selected ?? '')
  const selectedRef = useRef(saved.selected ?? '')
  const [storageError, setStorageError] = useState(saved.error)
  const [runs, setRuns] = useState<SessionRun[]>([])
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null)
  const [busy, setBusy] = useState(false)
  const locked = useRef(false)
  const alive = useRef(true)
  const generation = useRef(0)
  const attemptPin = useRef(saved.attempt)
  const [error, setError] = useState<SessionError | null>(null)
  const [nextAfter, setNextAfter] = useState<string | null>(null)
  const [loadedPages, setLoadedPages] = useState(0)
  const [preferenceWarning, setPreferenceWarning] = useState(false)
  const [observedAt, setObservedAt] = useState<string | null>(null)
  const [initialTemplate] = useState(() => {
    try {
      return {
        id:
          taskTemplate(offeredTemplate)?.id ??
          (offeredRun ? null : templatePreference()),
        error: null,
      }
    } catch {
      return {
        id: null,
        error:
          'Saved template preference is unavailable. Choose a template or forget the preference.',
      }
    }
  })
  const [templateId, setTemplateId] = useState(initialTemplate.id ?? '')
  const template = taskTemplate(templateId)
  const [templateNotice, setTemplateNotice] = useState(initialTemplate.error)
  const [mode, setMode] = useState<'task' | 'issue'>(
    taskTemplate(initialTemplate.id)?.source ?? 'task',
  )
  const [task, setTask] = useState('')
  const [owner, setOwner] = useState('')
  const [repo, setRepo] = useState('')
  const [number, setNumber] = useState('')
  const [scopedIssue, setScopedIssue] = useState(false)
  const [scopePaths, setScopePaths] = useState('')
  const [verificationTarget, setVerificationTarget] = useState('')
  const [scopeTask, setScopeTask] = useState('')
  const [scopeConfirmed, setScopeConfirmed] = useState(false)
  const issueScope = {
    confirmed: true as const,
    paths: scopePaths
      .split('\n')
      .map((p) => p.trim())
      .filter(Boolean),
    verification_target: verificationTarget,
    task: scopeTask,
  }
  const [reconnectId, setReconnectId] = useState('')
  const [confirmCancel, setConfirmCancel] = useState<{
    run: SessionRun
    route: string
    generation: number
  } | null>(null)
  const cancelButton = useRef<HTMLButtonElement>(null)
  const keepButton = useRef<HTMLButtonElement>(null)
  const errorFocus = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (confirmCancel) keepButton.current?.focus()
  }, [confirmCancel])
  useEffect(() => {
    if (error) errorFocus.current?.focus()
  }, [error])

  const accept = useCallback((response: SessionResponse, replace = false) => {
    setConfirmCancel(null)
    setPreferenceWarning(response.route_preference_saved === false)
    setConnected(true)
    setCapabilities(response.capabilities)
    setRuns((old) => {
      const incoming = response.runs
        .map((next) => {
          const prior = old.find((r) => r.run_id === next.run_id)
          const pin = attemptPin.current
          if (
            (prior &&
              (prior.attempt > next.attempt ||
                (prior.attempt === next.attempt &&
                  prior.native_run_id &&
                  next.native_run_id &&
                  prior.native_run_id !== next.native_run_id) ||
                (prior.attempt === next.attempt &&
                  (prior.observed_at ?? -1) > (next.observed_at ?? -1)))) ||
            (pin?.run_id === next.run_id &&
              pin.issue &&
              !sameIssueSnapshot(pin.issue, next.issue)) ||
            (pin?.run_id === next.run_id &&
              (pin.attempt > next.attempt ||
                (pin.attempt === next.attempt &&
                  next.native_run_id &&
                  pin.native_run_id !== next.native_run_id)))
          )
            return prior
          return next
        })
        .filter((r): r is SessionRun => !!r)
      return [
        ...incoming,
        ...old.filter(
          (r) =>
            !incoming.some((n) => n.run_id === r.run_id) &&
            (!replace || r.run_id === selectedRef.current),
        ),
      ]
    })
    setObservedAt(new Date().toISOString())
  }, [])

  // Discovery only lists registered choices. Even a remembered WSL route must
  // be explicitly connected; mounting never executes in a distribution.
  useEffect(() => {
    alive.current = true
    generation.current += 1
    let cancelled = false
    void discoverSessionRoutes()
      .then((result) => {
        if (!cancelled) {
          setRoutes(result)
          setRoute(
            result.routes.some(
              (choice) => choice.route.handle === result.selected?.handle,
            )
              ? result.selected!.handle
              : '',
          )
        }
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(sessionError(cause))
      })
    return () => {
      cancelled = true
      alive.current = false
      generation.current += 1
    }
  }, [])

  async function send(
    request: Parameters<typeof sessionRequest>[0],
    expected?: SessionBinding,
  ) {
    if (
      !route ||
      !routes?.routes.some((choice) => choice.route.handle === route)
    )
      throw {
        code: 'route_unavailable',
        message: 'Choose an available session route.',
        ambiguous: false,
      }
    setConfirmCancel(null)
    const current = generation.current
    const binding = expected ?? verifiedBinding.current
    const response = await sessionRequest(request, { handle: route }, binding)
    if (!alive.current || generation.current !== current)
      throw {
        code: 'stale_response',
        message: 'A superseded connection response was discarded.',
        ambiguous: true,
      }
    if (binding && !sameSessionBinding(binding, response.binding ?? null))
      throw {
        code: 'service_mismatch',
        message:
          'The verified service changed. Preserve the original request and reconnect its original installation.',
        ambiguous: true,
      }
    verifiedBinding.current = validSessionBinding(response.binding)
      ? response.binding
      : null
    if (['status', 'cancel', 'retry', 'answer'].includes(request.command)) {
      const run = response.runs[0]
      const pin = attemptPin.current
      if (
        run &&
        pin?.run_id === run.run_id &&
        (run.attempt < pin.attempt ||
          (run.attempt === pin.attempt &&
            pin.native_run_id !== run.native_run_id))
      )
        throw {
          code: 'stale_response',
          message:
            'The service returned a superseded native attempt. Refresh status; no action was replayed.',
          ambiguous: true,
        }
      if (
        run &&
        pin?.run_id === run.run_id &&
        pin.issue &&
        !sameIssueSnapshot(pin.issue, run.issue)
      )
        throw {
          code: 'stale_response',
          message:
            'The verified issue snapshot changed for this pinned run. Preserve its original identity and investigate with operator tools.',
          ambiguous: true,
        }
      if (run?.native_run_id) {
        try {
          rememberAttempt(run)
        } catch {
          setStorageError(
            'The native attempt could not be saved. Restore app storage before submitting another action.',
          )
        }
        attemptPin.current = run
      }
    }
    return response
  }
  async function connect() {
    await perform(async () => {
      setConfirmCancel(null)
      verifiedBinding.current = null
      setConnected(false)
      setCapabilities(null)
      const response = await send({ command: 'list', limit: 100 })
      if (!alive.current) return
      accept(response, true)
      setNextAfter(response.next_after ?? null)
      setLoadedPages(1)
      if (selected) {
        accept(await send({ command: 'status', run_id: selected }))
        if (offeredRun === selected) select(selected)
      }
    })
  }

  async function perform(action: () => Promise<void>) {
    if (locked.current) return
    const current = generation.current
    locked.current = true
    setBusy(true)
    setError(null)
    setConfirmCancel(null)
    try {
      await action()
    } catch (cause) {
      if (alive.current && generation.current === current) {
        const failure = sessionError(cause)
        setError(failure)
        // A refused operation (for example a run ID in another state domain)
        // does not erase an already verified connection.
        if (
          [
            'stale_route',
            'service_mismatch',
            'unbound_request',
            'route_unavailable',
            'invalid_response',
            'transport_unavailable',
            'ssh_unavailable',
            'ssh_failed',
            'workbench_unavailable',
            'transport_io',
            'timeout',
            'transport_failed',
          ].includes(failure.code)
        ) {
          setConnected(false)
          setCapabilities(null)
        }
      }
    } finally {
      if (alive.current && generation.current === current) {
        locked.current = false
        setBusy(false)
      }
    }
  }
  function select(id: string) {
    selectedRef.current = id
    setSelected(id)
    setConfirmCancel(null)
    try {
      rememberRun(id)
    } catch {
      setStorageError(
        'The selected run could not be saved. Restore app storage before starting another session.',
      )
    }
  }
  async function submit(
    request: StartRequest,
    binding: SessionBinding | null,
    recovering = false,
  ) {
    if (!binding || !sameSessionBinding(binding, verifiedBinding.current))
      throw {
        code: 'route_mismatch',
        message:
          'Reconnect the original verified route and service before recovering this request.',
        ambiguous: false,
      }
    // Keep the exact payload/key unless the producer definitively refused input
    // before launch_new reserved a run. In particular, persistence_failed can
    // carry a reservation/run ID even though the native client marks it definite.
    let response: SessionResponse
    try {
      response = await send(request, binding)
    } catch (cause) {
      const failure = sessionError(cause)
      // A failed admission can already have a real logical run. Pin that run
      // while retaining the exact pending request; never substitute a recipe.
      if (alive.current && failure.run_id && RUN_ID.test(failure.run_id))
        select(failure.run_id)
      if (
        !failure.ambiguous &&
        !failure.run_id &&
        !failure.persistence &&
        // repository() also uses repository_mismatch before looking up old
        // reservations. It cannot release a previously uncertain request.
        ((!recovering && failure.code === 'repository_mismatch') ||
          [
            'invalid_task',
            'invalid_issue',
            'issue_content_unavailable',
            'issue_lookup_timeout',
            'issue_too_large',
            'issue_identity_mismatch',
            'issue_is_pull_request',
            'issue_redirect_refused',
            'invalid_issue_response',
          ].includes(failure.code))
      ) {
        try {
          // Remove only this request after its definitive pre-reservation refusal.
          // A failed storage update must continue to block replacement work.
          if (
            readPending()?.request_id !== request.request_id ||
            !sameSessionBinding(pendingBinding(), binding)
          )
            throw new Error('pending request changed')
          localStorage.removeItem('maco.sessions.v1.pending')
          if (alive.current) {
            setPending(null)
            setPendingRoute(null)
          }
        } catch {
          setStorageError(
            'The refused request could not be released from recovery storage. Restore app storage before starting.',
          )
        }
      }
      throw cause
    }
    if (!alive.current) return
    accept(response)
    const run = response.runs[0]
    if (!run) throw new Error('missing run')
    select(run.run_id)
    try {
      rememberAttempt(run)
      attemptPin.current = run.native_run_id ? run : null
      acknowledgeStart(run.run_id)
      setPending(null)
      setPendingRoute(null)
      setTask('')
    } catch {
      setStorageError(
        'The start was acknowledged, but recovery data could not be updated. Keep the existing request ID and restore app storage.',
      )
    }
  }
  function start(event: FormEvent) {
    event.preventDefault()
    if (
      pending ||
      storageError ||
      unresolvedAction ||
      !connected ||
      !capabilities?.start ||
      !verifiedBinding.current ||
      !inputValid
    )
      return
    void perform(async () => {
      const request: StartRequest =
        mode === 'task'
          ? {
              command: 'start',
              request_id: crypto.randomUUID(),
              task: templateTask(template, task),
            }
          : {
              command: 'start',
              request_id: crypto.randomUUID(),
              issue: { owner, repo, number: Number(number) },
              ...(scopedIssue ? { scope: issueScope } : {}),
            }
      try {
        if (!verifiedBinding.current) throw new Error('unverified service')
        savePending(request, verifiedBinding.current)
      } catch {
        setStorageError(
          'The request could not be saved. Restore app storage before starting.',
        )
        return
      }
      const binding = verifiedBinding.current
      setPending(request)
      setPendingRoute(binding)
      await submit(request, binding)
    })
  }
  const chosen = runs.find((run) => run.run_id === selected)
  const routeLabel = routes?.routes.find(
    (choice) => choice.route.handle === route,
  )?.label
  useEffect(() => {
    if (chosen && observedAt && routeLabel) {
      setSession({
        run: chosen,
        route: routeLabel,
        observedAt,
        disconnected: !connected || !!error,
      })
      setEvidence(null)
    }
  }, [
    chosen,
    observedAt,
    routeLabel,
    connected,
    error,
    setSession,
    setEvidence,
  ])
  const unresolvedAction = (() => {
    try {
      return readAction()?.resolved === false
    } catch {
      return true
    }
  })()
  const inputValid = (() => {
    if (mode === 'issue')
      return (
        validIssue({ owner, repo, number: Number(number) }) &&
        (!scopedIssue || (scopeConfirmed && validAnswer(issueScope)))
      )
    try {
      return validTask(templateTask(template, task))
    } catch {
      return false
    }
  })()

  return (
    <>
      <PageHeader
        title="Sessions"
        description="Start and observe persistent MACO work on the operator workbench. Reconnect after closing this window; remote runs continue independently."
      />
      <section className="panel mb-4 p-5" aria-label="Session connection">
        <label className="block text-sm">
          Session route
          <select
            className="field mt-1"
            value={route}
            disabled={busy}
            onChange={(event) => {
              generation.current += 1
              verifiedBinding.current = null
              setRoute(event.target.value)
              setConnected(false)
              setCapabilities(null)
              setRuns([])
              setObservedAt(null)
              setNextAfter(null)
              setLoadedPages(0)
              setConfirmCancel(null)
              setError(null)
            }}
          >
            <option value="">Choose a route</option>
            {routes?.routes.map((choice) => (
              <option key={choice.route.handle} value={choice.route.handle}>
                {choice.label}
              </option>
            ))}
          </select>
        </label>
        <div className="mt-3 flex gap-2">
          <button
            className="btn btn-primary"
            disabled={busy || !route}
            onClick={() => void connect()}
          >
            Connect route
          </button>
          <button
            className="btn"
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                verifiedBinding.current = null
                setConnected(false)
                setCapabilities(null)
                setRuns([])
                setObservedAt(null)
                setRoute('')
                const result = await discoverSessionRoutes()
                if (alive.current) {
                  setRoutes(result)
                  setRoute(
                    result.routes.some(
                      (choice) =>
                        choice.route.handle === result.selected?.handle,
                    )
                      ? result.selected!.handle
                      : '',
                  )
                }
              })
            }
          >
            Discover routes
          </button>
        </div>
        {routes?.routes.find((choice) => choice.route.handle === route)
          ?.setup_available && (
          <SessionsSetup
            key={route}
            route={{ handle: route }}
            label={routeLabel ?? ''}
            disabled={busy || !!pending || !!storageError || unresolvedAction}
            perform={perform}
            onPrepared={async (result) => {
              if (!validSessionBinding(result.binding))
                throw new Error('missing setup binding')
              const response = await send(
                { command: 'list', limit: 100 },
                result.binding,
              )
              accept(response, true)
              setNextAfter(response.next_after ?? null)
              setLoadedPages(1)
            }}
          />
        )}
        <p className="mt-3 text-sm" role="status">
          {connected
            ? 'Connected'
            : error
              ? 'Unavailable or not configured — check setup and reconnect.'
              : 'Not connected — choose a route and connect.'}
        </p>
        {routes && (
          <p className="mt-2 text-sm">
            Local WSL: {routes.local.replace('_', ' ')}. Remote SSH:{' '}
            {routes.remote.replace('_', ' ')}. Availability does not verify a
            workbench installation.
          </p>
        )}
        <p className="mt-2 text-sm">
          Connecting may start the selected WSL distribution. The operator must
          already have a compatible MACO and Linux prerequisites. Use project
          setup below the route controls to preview and confirm an existing
          project. For recovery through the original route, connect its verified
          operator installation, repository, and state directory. Pending starts
          cannot be replayed through another route.
        </p>
        <p className="mt-2 text-sm">
          Setup:{' '}
          <a
            className="underline"
            href="https://github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/blob/main/account-manager/docs/SESSIONS.md"
            target="_blank"
            rel="noreferrer"
          >
            Sessions setup
          </a>
          ,{' '}
          <a
            className="underline"
            href="https://github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/blob/main/docs/PACKAGING.md"
            target="_blank"
            rel="noreferrer"
          >
            installation
          </a>{' '}
          and{' '}
          <a
            className="underline"
            href="https://github.com/Meta-Develop/Multi-Agent_Coding_Orchestrator/blob/main/docs/OPERATOR_QUICKSTART.md"
            target="_blank"
            rel="noreferrer"
          >
            Linux operator prerequisites
          </a>
          .
        </p>
      </section>
      {preferenceWarning && (
        <p className="notice notice-warn mb-4" role="status">
          The exchange completed, but the route preference could not be saved.
        </p>
      )}
      {unresolvedAction && (
        <p className="notice notice-warn mb-4" role="status">
          An action result or its recovery storage is uncertain. New submissions
          are disabled. Reconnect the original run and investigate with
          authenticated operator tools; no action is replayed.
        </p>
      )}
      {storageError && (
        <p className="notice notice-danger mb-4" role="alert">
          {storageError}
        </p>
      )}
      {error && (
        <div
          ref={errorFocus}
          tabIndex={-1}
          className="notice notice-danger mb-4"
          role="alert"
        >
          <p>
            {error.code}: {error.message}
          </p>
          {error.persistence && (
            <p>
              Service persistence incomplete at {error.persistence.stage}:{' '}
              {error.persistence.error}. Execution saved:{' '}
              {error.persistence.execution_saved === true
                ? 'Yes'
                : 'Unconfirmed'}
              .
            </p>
          )}
          {error.ambiguous && (
            <p>
              Keep the original request ID. Refresh or reconnect; an error does
              not prove the run stopped.
            </p>
          )}
          {error.run_id && (
            <button
              className="btn mt-2"
              disabled={busy}
              onClick={() => {
                const id = error.run_id
                if (id) {
                  select(id)
                  void perform(async () =>
                    accept(await send({ command: 'status', run_id: id })),
                  )
                }
              }}
            >
              Check run {error.run_id}
            </button>
          )}
        </div>
      )}
      {busy && (
        <p className="mb-4 text-sm text-ink-muted" role="status">
          Contacting workbench…
        </p>
      )}
      {pending && (
        <section className="notice notice-warn mb-6" aria-label="Pending start">
          <h2 className="font-semibold">Start acknowledgement pending</h2>
          <p className="break-all text-sm">Request ID: {pending.request_id}</p>
          {'scope' in pending && pending.scope && (
            <p className="text-sm whitespace-pre-wrap break-words">
              Scoped issue task: {pending.scope.task}
              <br />
              Paths: {pending.scope.paths.join(', ')}
              <br />
              Verification target: {pending.scope.verification_target}
            </p>
          )}
          {pendingRoute && (
            <p className="text-sm">
              Original route:{' '}
              {pendingRoute.route.kind === 'ssh'
                ? 'Remote SSH · maco-workbench'
                : `Local WSL · ${pendingRoute.route.distribution}`}
              . Reconnect this route to its original verified workbench.
            </p>
          )}
          {connected &&
            !sameSessionBinding(pendingRoute, verifiedBinding.current) && (
              <p className="text-sm">
                This connection does not match the pending request. Restore its
                original route and workbench setup before recovery.
              </p>
            )}
          <p className="text-sm">
            The remote run may already exist. Recover this exact request before
            starting other work.
          </p>
          <button
            className="btn mt-3"
            disabled={
              busy ||
              !connected ||
              !!storageError ||
              !sameSessionBinding(pendingRoute, verifiedBinding.current)
            }
            onClick={() =>
              void perform(() => submit(pending, pendingRoute, true))
            }
          >
            Reconnect pending start
          </button>
        </section>
      )}
      <div className="grid items-start gap-6 xl:grid-cols-[minmax(18rem,1fr)_minmax(20rem,1.4fr)]">
        <div className="space-y-6">
          <section className="panel p-5" aria-labelledby="start-session">
            <h2 id="start-session" className="text-lg font-semibold">
              Start a session
            </h2>
            <div
              className="mt-4 space-y-3"
              role="group"
              aria-label="Reusable task template"
            >
              <label className="block text-sm">
                Reusable template
                <select
                  className="field mt-1"
                  value={templateId}
                  disabled={busy || !!pending || unresolvedAction}
                  onChange={(event) => {
                    const next = taskTemplate(event.target.value)
                    setTemplateId(next?.id ?? '')
                    if (next) setMode(next.source)
                    setTemplateNotice(null)
                  }}
                >
                  <option value="">Custom task / issue</option>
                  {taskTemplates.map((entry) => (
                    <option key={entry.id} value={entry.id}>
                      {entry.name}
                    </option>
                  ))}
                </select>
              </label>
              <p className="text-sm text-ink-muted">
                {template?.description ?? 'Use the ordinary Sessions inputs.'} A
                template is reusable; each deliberate Start session creates a
                normal MACO run instance. The selected route owns the configured
                repository. Planning confirms assigned paths; candidate review
                and acceptance remain in this run.
              </p>
              {template?.guidance && (
                <p className="text-sm" aria-label="Template instructions">
                  {template.guidance}
                </p>
              )}
              <p className="text-xs text-ink-muted">
                Only the template choice can be remembered in app storage
                outside the target repository. Goals and issue inputs are not
                template preferences. Pending starts use normal session
                recovery.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  className="btn"
                  disabled={busy || !template}
                  onClick={() => {
                    try {
                      rememberTemplate(template!.id)
                      setTemplateNotice(
                        'Template choice remembered. No run was started.',
                      )
                    } catch {
                      setTemplateNotice(
                        'Template preference could not be saved.',
                      )
                    }
                  }}
                >
                  Remember template choice
                </button>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => {
                    try {
                      rememberTemplate(null)
                      setTemplateNotice(
                        'Template preference forgotten. Existing runs and pending starts are retained.',
                      )
                    } catch {
                      setTemplateNotice(
                        'Template preference could not be removed.',
                      )
                    }
                  }}
                >
                  Forget template preference
                </button>
              </div>
              {templateNotice && (
                <p role="status" className="text-sm">
                  {templateNotice}
                </p>
              )}
            </div>
            <form className="mt-4 space-y-4" onSubmit={start}>
              <fieldset
                disabled={
                  busy ||
                  !connected ||
                  !verifiedBinding.current ||
                  !!pending ||
                  !!storageError ||
                  unresolvedAction
                }
                className="space-y-4"
              >
                <label className="block text-sm">
                  Work source
                  <select
                    className="field mt-1"
                    value={mode}
                    onChange={(e) => {
                      const source = e.target.value as 'task' | 'issue'
                      setMode(source)
                      setScopeConfirmed(false)
                      if (template?.source !== source) setTemplateId('')
                    }}
                  >
                    <option value="task">Operator task</option>
                    <option value="issue">Scoped GitHub issue</option>
                  </select>
                </label>
                {mode === 'task' ? (
                  <label className="block text-sm">
                    Task
                    <textarea
                      className="field mt-1 min-h-32"
                      value={task}
                      onChange={(e) => setTask(e.target.value)}
                      maxLength={65536}
                      required
                    />
                    <span className="text-xs text-ink-muted">
                      Up to 65536 UTF-8 bytes. Pending goal text is saved
                      locally for recovery; omit secrets.
                    </span>
                  </label>
                ) : (
                  <>
                    <label className="block text-sm">
                      GitHub owner
                      <input
                        className="field mt-1"
                        value={owner}
                        onChange={(e) => {
                          setOwner(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        maxLength={39}
                        required
                      />
                    </label>
                    <label className="block text-sm">
                      Repository
                      <input
                        className="field mt-1"
                        value={repo}
                        onChange={(e) => {
                          setRepo(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        maxLength={100}
                        required
                      />
                    </label>
                    <label className="block text-sm">
                      Issue number
                      <input
                        className="field mt-1"
                        type="number"
                        min="1"
                        max="2147483647"
                        step="1"
                        value={number}
                        onChange={(e) => {
                          setNumber(e.target.value)
                          setScopeConfirmed(false)
                        }}
                        required
                      />
                    </label>
                    <label className="flex items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={scopedIssue}
                        onChange={(e) => {
                          setScopedIssue(e.target.checked)
                          setScopeConfirmed(false)
                        }}
                      />
                      Provide explicit scope and task for this issue
                    </label>
                    {scopedIssue && (
                      <div className="space-y-3">
                        <label className="block text-sm">
                          Issue implementation task
                          <textarea
                            className="field mt-1"
                            value={scopeTask}
                            onChange={(e) => {
                              setScopeTask(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <label className="block text-sm">
                          Issue tracked paths (one per line, 1–16)
                          <textarea
                            className="field mt-1"
                            value={scopePaths}
                            onChange={(e) => {
                              setScopePaths(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <label className="block text-sm">
                          Issue verification target
                          <input
                            className="field mt-1"
                            value={verificationTarget}
                            onChange={(e) => {
                              setVerificationTarget(e.target.value)
                              setScopeConfirmed(false)
                            }}
                          />
                        </label>
                        <p className="text-xs">
                          Confirm existing tracked files and a verification
                          target among them. The service authors a native plan
                          from the exact task (up to 4096 UTF-8 bytes), checks
                          the clean repository and verification contracts, and
                          uses normal admission and independent review.
                          Unsupported servers may refuse. Scope and task are
                          saved locally with the original request for recovery;
                          omit secrets.
                        </p>
                        <label className="flex items-start gap-2 text-sm">
                          <input
                            type="checkbox"
                            checked={scopeConfirmed}
                            onChange={(e) =>
                              setScopeConfirmed(e.target.checked)
                            }
                          />
                          Confirm this issue task, paths and verification target
                          for normal native admission.
                        </label>
                      </div>
                    )}
                    <p className="text-xs text-ink-muted">
                      Must match the operator-configured repository. The service
                      fetches a bounded public GitHub snapshot and pins its
                      fingerprint to the run. Private issues are unavailable.
                    </p>
                  </>
                )}
                <button
                  className="btn btn-primary"
                  disabled={!connected || !inputValid || !capabilities?.start}
                  type="submit"
                >
                  Start session
                </button>
              </fieldset>
            </form>
          </section>
          <section className="panel p-5" aria-labelledby="capabilities">
            <h2 id="capabilities" className="font-semibold">
              Workbench capabilities
            </h2>
            {!capabilities ? (
              <p className="mt-2 text-sm text-ink-muted">
                Unavailable until connected.
              </p>
            ) : (
              <dl className="mt-3 space-y-2 text-sm">
                <div>
                  <dt className="inline font-medium">Start: </dt>
                  <dd className="inline">
                    {capabilities.start
                      ? 'Operator task or scoped issue'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Cancel: </dt>
                  <dd className="inline">
                    {capabilities.cancel
                      ? 'Verified run unit and its cgroup only'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Live correction: </dt>
                  <dd className="inline">
                    {capabilities.correction
                      ? 'Native support; refreshed eligible process evidence required'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Retry: </dt>
                  <dd className="inline">
                    {capabilities.retry
                      ? 'Safe finalization only; requires authenticated checkpoint'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Review: </dt>
                  <dd className="inline">
                    {capabilities.review
                      ? 'Evidence-only re-audit; never apply authorization'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Publication: </dt>
                  <dd className="inline">Unavailable</dd>
                </div>
              </dl>
            )}
          </section>
        </div>
        <section className="panel p-5" aria-labelledby="remote-sessions">
          <div className="flex items-center justify-between gap-3">
            <h2 id="remote-sessions" className="text-lg font-semibold">
              Workbench sessions
            </h2>
            <button
              className="btn"
              disabled={busy || !route}
              onClick={() => void connect()}
            >
              Refresh sessions
            </button>
            {nextAfter && (
              <button
                className="btn"
                disabled={busy || !connected || loadedPages >= 10}
                onClick={() =>
                  void perform(async () => {
                    const response = await send({
                      command: 'list',
                      after: nextAfter,
                      limit: 100,
                    })
                    accept(response)
                    setNextAfter(response.next_after ?? null)
                    setLoadedPages((pages) => pages + 1)
                  })
                }
              >
                Load more sessions
              </button>
            )}
            {nextAfter && loadedPages >= 10 && (
              <p className="text-sm">
                Session page limit reached. Reconnect a specific run by its ID.
              </p>
            )}
          </div>
          <p className="mt-2 text-sm text-ink-muted">
            Run instances · Select the real run to inspect its attempts and
            acceptance. A failed attempt stays attached to that run.
          </p>
          {observedAt && (
            <p className="mt-2 text-xs text-ink-muted">
              Last observed locally:{' '}
              <time dateTime={observedAt}>
                {new Date(observedAt).toLocaleString()}
              </time>
              {error ? ' (refresh failed; data may be stale)' : ''}
            </p>
          )}
          <form
            className="mt-4 flex items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (connected && RUN_ID.test(reconnectId)) {
                const id = reconnectId
                void perform(async () => {
                  const response = await send({
                    command: 'status',
                    run_id: id,
                  })
                  if (alive.current) {
                    accept(response)
                    select(id)
                  }
                })
              }
            }}
          >
            <label className="min-w-0 flex-1 text-sm">
              Run ID
              <input
                className="field mt-1"
                placeholder="wb-…"
                value={reconnectId}
                onChange={(e) => setReconnectId(e.target.value)}
              />
            </label>
            <button
              className="btn"
              disabled={busy || !connected || !RUN_ID.test(reconnectId)}
            >
              Reconnect run
            </button>
          </form>
          {runs.length === 0 && !busy && (
            <p className="notice notice-empty mt-4">
              {error
                ? 'Sessions could not be loaded.'
                : !connected
                  ? 'Connect a prepared workbench to load sessions.'
                  : 'No sessions in this configured state domain.'}
            </p>
          )}
          {selected && !chosen && (
            <p className="mt-3 break-all text-sm">
              Pinned logical run: {selected}. Current observations unavailable;
              reconnect this run to inspect its native attempt.
            </p>
          )}
          <ul className="mt-4 space-y-2" aria-label="Sessions">
            {runs.map((run) => (
              <li key={run.run_id}>
                <button
                  className="btn w-full flex-wrap justify-between gap-2 text-left"
                  aria-pressed={run.run_id === selected}
                  disabled={busy || !connected}
                  onClick={() => {
                    select(run.run_id)
                    void perform(async () =>
                      accept(
                        await send({
                          command: 'status',
                          run_id: run.run_id,
                        }),
                      ),
                    )
                  }}
                >
                  <span className="break-all font-mono text-xs">
                    {run.run_id}
                  </span>
                  <span className="chip">{run.state}</span>
                </button>
              </li>
            ))}
          </ul>
          {chosen && (
            <article
              className="mt-5 border-t border-border-subtle pt-4"
              aria-label="Session details"
            >
              <h3 className="break-all font-mono text-sm font-semibold">
                {chosen.run_id}
              </h3>
              <p className="mt-2 font-medium">{runOutcome(chosen)}</p>
              <p className="mt-2 break-all text-sm">
                Native attempt:{' '}
                {chosen.native_run_id ?? 'Not provided by service'} ·
                observation: {chosen.freshness ?? 'freshness not provided'}
                {error || !connected
                  ? ' · stale or disconnected; refresh before acting'
                  : ''}
                .
              </p>
              {chosen.observed_at != null && (
                <p className="mt-2 text-xs">
                  Execution observed by service:{' '}
                  <time
                    dateTime={new Date(chosen.observed_at * 1000).toISOString()}
                  >
                    {new Date(chosen.observed_at * 1000).toLocaleString()}
                  </time>
                  {chosen.maco_observed_at != null && (
                    <>
                      {' '}
                      · MACO observed:{' '}
                      <time
                        dateTime={new Date(
                          chosen.maco_observed_at * 1000,
                        ).toISOString()}
                      >
                        {new Date(
                          chosen.maco_observed_at * 1000,
                        ).toLocaleString()}
                      </time>
                    </>
                  )}
                </p>
              )}
              {chosen.enrichment_discarded === 'observation_changed' && (
                <p className="notice notice-warn mt-2 text-sm">
                  Native enrichment was superseded by another observation.
                  Refresh current status before acting.
                </p>
              )}
              <SessionsEvidence run={chosen} />
              {chosen.issue && (
                <p className="mt-2 break-all text-sm">
                  Verified public GitHub snapshot:{' '}
                  <a
                    className="underline"
                    href={chosen.issue.url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {chosen.issue.repository}#{chosen.issue.number}
                  </a>{' '}
                  · GitHub ID {chosen.issue.id} · updated{' '}
                  {chosen.issue.updated_at} · SHA-256 {chosen.issue.sha256}.
                  Issue text is not exposed by the service; this is the
                  immutable intake snapshot, not a fresh fetch.
                </p>
              )}
              {chosen.persistence && !chosen.persistence.saved && (
                <p className="notice notice-warn mt-2">
                  Service persistence incomplete at {chosen.persistence.stage}:{' '}
                  {chosen.persistence.error}. Execution saved:{' '}
                  {chosen.persistence.execution_saved === true
                    ? 'yes'
                    : 'unconfirmed'}
                  . Preserve this run and investigate before another submission.
                </p>
              )}
              {chosen.terminal &&
                chosen.maco.final_report_exists !== true &&
                !chosen.maco.resume_gate_denial && (
                  <p className="notice notice-warn mt-2">
                    Service ended without an authenticated final report.
                    Checkpoint denial reason is unavailable in this service
                    projection. Investigate authenticated native status with
                    operator tools; never resume an unverifiable checkpoint.
                  </p>
                )}
              <dl className="mt-3 space-y-2 text-sm">
                <div>
                  <dt className="inline font-medium">Work: </dt>
                  <dd className="inline">
                    {chosen.kind} · attempt {chosen.attempt}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Service: </dt>
                  <dd className="inline">
                    {chosen.active_state ?? 'unavailable'} /{' '}
                    {chosen.sub_state ?? 'unavailable'} · result{' '}
                    {chosen.service_result ?? 'unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Exit facts: </dt>
                  <dd className="inline">
                    wait code {chosen.exec_main_code ?? 'unavailable'}, status{' '}
                    {chosen.exec_main_status ?? 'unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Submission exit: </dt>
                  <dd className="inline">
                    {chosen.submission_exit_code ?? 'unavailable'} (submission
                    is not task completion)
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">MACO status: </dt>
                  <dd className="inline">
                    {chosen.maco.available
                      ? (chosen.maco.lifecycle ?? 'available')
                      : `unavailable${chosen.maco.command_exit_code != null ? ` (query exit ${chosen.maco.command_exit_code})` : ''}`}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Source final report: </dt>
                  <dd className="inline">
                    {chosen.maco.runtime === 'fake'
                      ? 'Simulated — task success unavailable'
                      : chosen.maco.source_report_success === true
                        ? 'Success'
                        : chosen.maco.source_report_success === false
                          ? 'Failed'
                          : 'Unavailable'}{' '}
                    — source report only; follow-up cascade may differ.
                  </dd>
                </div>
                {(['created_at', 'started_at', 'finished_at'] as const).map(
                  (field, i) => (
                    <div key={field}>
                      <dt className="inline font-medium">
                        {['Created', 'Started', 'Finished'][i]}:{' '}
                      </dt>
                      <dd className="inline">
                        {chosen[field] ? (
                          <time dateTime={chosen[field]}>
                            {new Date(chosen[field]).toLocaleString()}
                          </time>
                        ) : (
                          'Not provided by service'
                        )}
                      </dd>
                    </div>
                  ),
                )}
              </dl>
              {confirmCancel?.run === chosen &&
              confirmCancel.route === route &&
              confirmCancel.generation === generation.current &&
              connected &&
              !error &&
              capabilities?.cancel &&
              !chosen.terminal &&
              chosen.state === 'running' ? (
                <div
                  role="alertdialog"
                  aria-label="Confirm session cancellation"
                  onKeyDown={(event) => {
                    if (event.key === 'Escape') {
                      setConfirmCancel(null)
                      requestAnimationFrame(() => cancelButton.current?.focus())
                    }
                    if (event.key === 'Tab') {
                      const buttons =
                        event.currentTarget.querySelectorAll('button')
                      const next = event.shiftKey
                        ? buttons[buttons.length - 1]
                        : buttons[0]
                      const edge = event.shiftKey
                        ? buttons[0]
                        : buttons[buttons.length - 1]
                      if (document.activeElement === edge) {
                        event.preventDefault()
                        next?.focus()
                      }
                    }
                  }}
                  aria-describedby="cancel-effect"
                  className="notice notice-warn mt-4"
                >
                  <p id="cancel-effect">
                    Stop {chosen.run_id} and its cgroup? Artifacts remain.
                    Cancellation does not undo side effects.
                  </p>
                  <div className="mt-3 flex gap-2">
                    <button
                      className="btn btn-danger"
                      disabled={
                        busy ||
                        !connected ||
                        !!error ||
                        !capabilities?.cancel ||
                        chosen.terminal ||
                        chosen.state !== 'running'
                      }
                      onClick={() => {
                        if (
                          !confirmCancel ||
                          confirmCancel.run !== chosen ||
                          confirmCancel.route !== route ||
                          confirmCancel.generation !== generation.current ||
                          !connected ||
                          !!error ||
                          !capabilities?.cancel ||
                          chosen.terminal ||
                          chosen.state !== 'running'
                        )
                          return
                        const id = chosen.run_id
                        setConfirmCancel(null)
                        void perform(async () =>
                          accept(
                            await send({
                              command: 'cancel',
                              run_id: id,
                            }),
                          ),
                        )
                      }}
                    >
                      Confirm cancellation
                    </button>
                    <button
                      className="btn"
                      disabled={busy}
                      ref={keepButton}
                      onClick={() => {
                        setConfirmCancel(null)
                        requestAnimationFrame(() =>
                          cancelButton.current?.focus(),
                        )
                      }}
                    >
                      Keep running
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  ref={cancelButton}
                  className="btn btn-danger mt-4"
                  disabled={
                    busy ||
                    !connected ||
                    !!error ||
                    chosen.terminal ||
                    !capabilities?.cancel ||
                    chosen.state !== 'running'
                  }
                  onClick={() =>
                    setConfirmCancel({
                      run: chosen,
                      route,
                      generation: generation.current,
                    })
                  }
                >
                  Cancel session
                </button>
              )}
              {capabilities && (
                <SessionsActions
                  key={`${route}:${chosen.run_id}`}
                  run={chosen}
                  capabilities={capabilities}
                  error={error}
                  binding={verifiedBinding.current}
                  disabled={
                    busy ||
                    !connected ||
                    !!storageError ||
                    !!pending ||
                    chosen.enrichment_discarded === 'observation_changed' ||
                    (!!chosen.persistence && !chosen.persistence.saved)
                  }
                  observation={observedAt}
                  send={send}
                  perform={perform}
                  accept={accept}
                />
              )}
              {chosen.state === 'unknown' && (
                <p className="notice notice-warn mt-3">
                  The service cannot verify dispatch or the unit result.
                  Investigate with operator tools; this screen will not relaunch
                  it.
                </p>
              )}
            </article>
          )}
        </section>
      </div>
    </>
  )
}
