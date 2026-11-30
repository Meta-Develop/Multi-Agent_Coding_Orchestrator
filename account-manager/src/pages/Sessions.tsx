import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import PageHeader from '@/components/PageHeader'
import {
  acknowledgeStart,
  readPending,
  rememberedRun,
  rememberRun,
  runOutcome,
  savePending,
  sessionError,
  sessionRequest,
  validIssue,
  validTask,
  RUN_ID,
  type Capabilities,
  type SessionError,
  type SessionResponse,
  type SessionRun,
  type StartRequest,
} from '@/lib/sessions'

function restore() {
  try {
    return { pending: readPending(), selected: rememberedRun(), error: null }
  } catch {
    return {
      pending: null,
      selected: null,
      error:
        'Saved session recovery data is unavailable. Restore access to app storage before starting; do not discard an uncertain request.',
    }
  }
}

export default function Sessions() {
  const [saved] = useState(restore)
  const [pending, setPending] = useState(saved.pending)
  const [selected, setSelected] = useState(saved.selected ?? '')
  const [storageError, setStorageError] = useState(saved.error)
  const [runs, setRuns] = useState<SessionRun[]>([])
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null)
  const [busy, setBusy] = useState(false)
  const locked = useRef(false)
  const alive = useRef(true)
  const [error, setError] = useState<SessionError | null>(null)
  const [observedAt, setObservedAt] = useState<string | null>(null)
  const [mode, setMode] = useState<'task' | 'issue'>('task')
  const [task, setTask] = useState('')
  const [owner, setOwner] = useState('')
  const [repo, setRepo] = useState('')
  const [number, setNumber] = useState('')
  const [reconnectId, setReconnectId] = useState('')
  const [confirmCancel, setConfirmCancel] = useState<string | null>(null)

  const accept = useCallback((response: SessionResponse, replace = false) => {
    setCapabilities(response.capabilities)
    setRuns((old) =>
      replace
        ? response.runs
        : [
            ...response.runs,
            ...old.filter(
              (r) => !response.runs.some((n) => n.run_id === r.run_id),
            ),
          ],
    )
    setObservedAt(new Date().toISOString())
  }, [])

  // Reopening observes the remote registry and last selected run. Never starts or
  // cancels from an effect (including React StrictMode's repeated effects).
  useEffect(() => {
    alive.current = true
    let cancelled = false
    setBusy(true)
    locked.current = true
    void (async () => {
      try {
        const response = await sessionRequest({ command: 'list' })
        if (!cancelled) accept(response, true)
        if (saved.selected) {
          const status = await sessionRequest({
            command: 'status',
            run_id: saved.selected,
          })
          if (!cancelled) accept(status)
        }
      } catch (cause) {
        if (!cancelled) setError(sessionError(cause))
      } finally {
        if (!cancelled) {
          setBusy(false)
          locked.current = false
        }
      }
    })()
    return () => {
      cancelled = true
      alive.current = false
    }
  }, [accept, saved.selected])

  async function perform(action: () => Promise<void>) {
    if (locked.current) return
    locked.current = true
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (cause) {
      if (alive.current) setError(sessionError(cause))
    } finally {
      if (alive.current) {
        locked.current = false
        setBusy(false)
      }
    }
  }
  function select(id: string) {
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
  async function submit(request: StartRequest) {
    // Native errors and transport uncertainty retain exactly the same payload/key.
    const response = await sessionRequest(request)
    if (!alive.current) return
    accept(response)
    const run = response.runs[0]
    if (!run) throw new Error('missing run')
    select(run.run_id)
    try {
      acknowledgeStart(run.run_id)
      setPending(null)
      setTask('')
    } catch {
      setStorageError(
        'The start was acknowledged, but recovery data could not be updated. Keep the existing request ID and restore app storage.',
      )
    }
  }
  function start(event: FormEvent) {
    event.preventDefault()
    if (pending || storageError || !capabilities?.start || !inputValid) return
    void perform(async () => {
      const request: StartRequest =
        mode === 'task'
          ? { command: 'start', request_id: crypto.randomUUID(), task }
          : {
              command: 'start',
              request_id: crypto.randomUUID(),
              issue: { owner, repo, number: Number(number) },
            }
      try {
        savePending(request)
      } catch {
        setStorageError(
          'The request could not be saved. Restore app storage before starting.',
        )
        return
      }
      setPending(request)
      await submit(request)
    })
  }
  const chosen = runs.find((run) => run.run_id === selected)
  const inputValid =
    mode === 'task'
      ? validTask(task)
      : validIssue({ owner, repo, number: Number(number) })

  return (
    <>
      <PageHeader
        title="Sessions"
        description="Start and observe persistent MACO work on the operator workbench. Reconnect after closing this window; remote runs continue independently."
      />
      <p className="notice mb-4">
        Connection: <strong>maco-workbench</strong>. The operator configures the
        repository and trusted MACO installation. Issue contents must be
        resolved by MACO.
      </p>
      {storageError && (
        <p className="notice notice-danger mb-4" role="alert">
          {storageError}
        </p>
      )}
      {error && (
        <div className="notice notice-danger mb-4" role="alert">
          <p>
            {error.code}: {error.message}
          </p>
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
                    accept(
                      await sessionRequest({ command: 'status', run_id: id }),
                    ),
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
          <p className="text-sm">
            The remote run may already exist. Recover this exact request before
            starting other work.
          </p>
          <button
            className="btn mt-3"
            disabled={busy || !!storageError}
            onClick={() => void perform(() => submit(pending))}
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
            <form className="mt-4 space-y-4" onSubmit={start}>
              <fieldset
                disabled={busy || !!pending || !!storageError}
                className="space-y-4"
              >
                <label className="block text-sm">
                  Work source
                  <select
                    className="field mt-1"
                    value={mode}
                    onChange={(e) =>
                      setMode(e.target.value as 'task' | 'issue')
                    }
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
                        onChange={(e) => setOwner(e.target.value)}
                        maxLength={39}
                        required
                      />
                    </label>
                    <label className="block text-sm">
                      Repository
                      <input
                        className="field mt-1"
                        value={repo}
                        onChange={(e) => setRepo(e.target.value)}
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
                        onChange={(e) => setNumber(e.target.value)}
                        required
                      />
                    </label>
                    <p className="text-xs text-ink-muted">
                      Must match the operator-configured repository. This screen
                      does not fetch or authenticate issue contents.
                    </p>
                  </>
                )}
                <button
                  className="btn btn-primary"
                  disabled={!inputValid || !capabilities?.start}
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
                  <dd className="inline">Unsupported</dd>
                </div>
                <div>
                  <dt className="inline font-medium">Retry: </dt>
                  <dd className="inline">
                    {capabilities.retry
                      ? 'Safe finalization only; use operator tools'
                      : 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Review: </dt>
                  <dd className="inline">
                    {capabilities.review
                      ? 'Evidence-only re-audit; use operator tools'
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
              Remote sessions
            </h2>
            <button
              className="btn"
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  accept(await sessionRequest({ command: 'list' }), true)
                  if (selected)
                    accept(
                      await sessionRequest({
                        command: 'status',
                        run_id: selected,
                      }),
                    )
                })
              }
            >
              Refresh sessions
            </button>
          </div>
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
              if (RUN_ID.test(reconnectId)) {
                const id = reconnectId
                void perform(async () => {
                  const response = await sessionRequest({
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
              disabled={busy || !RUN_ID.test(reconnectId)}
            >
              Reconnect run
            </button>
          </form>
          {runs.length === 0 && !busy && (
            <p className="notice notice-empty mt-4">
              {error
                ? 'Sessions could not be loaded.'
                : 'No sessions in this configured state domain.'}
            </p>
          )}
          <ul className="mt-4 space-y-2" aria-label="Sessions">
            {runs.map((run) => (
              <li key={run.run_id}>
                <button
                  className="btn w-full flex-wrap justify-between gap-2 text-left"
                  aria-pressed={run.run_id === selected}
                  disabled={busy}
                  onClick={() => {
                    select(run.run_id)
                    void perform(async () =>
                      accept(
                        await sessionRequest({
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
                    {chosen.maco.source_report_success === true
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
              {confirmCancel === chosen.run_id ? (
                <div
                  role="alertdialog"
                  aria-label="Confirm session cancellation"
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
                      disabled={busy}
                      onClick={() => {
                        const id = chosen.run_id
                        setConfirmCancel(null)
                        void perform(async () =>
                          accept(
                            await sessionRequest({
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
                      onClick={() => setConfirmCancel(null)}
                    >
                      Keep running
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  className="btn btn-danger mt-4"
                  disabled={
                    busy ||
                    chosen.terminal ||
                    !capabilities?.cancel ||
                    chosen.state !== 'running'
                  }
                  onClick={() => setConfirmCancel(chosen.run_id)}
                >
                  Cancel session
                </button>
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
