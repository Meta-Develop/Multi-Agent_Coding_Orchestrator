import {
  discoverSessionRoutes,
  runOutcome,
  sameSessionBinding,
  validSessionBinding,
} from '@/lib/sessions'
import type { RouteDiscovery, SessionBinding } from '@/lib/sessions'
import {
  ciReason,
  inboxWorkflow,
  rememberInboxRevision,
  rememberedInboxRevision,
  forgetInboxRevision,
} from '@/lib/tauri'
import type {
  InboxObservation,
  InboxRevision,
  PendingInboxRevision,
} from '@/lib/tauri'
import { useEffect, useRef, useState } from 'react'
import { workbenchInbox } from '@/lib/tauri'
import type { WorkbenchProjectInbox } from '@/types/workbench'

export default function ProjectInbox({
  projectHandle,
  disabled,
}: {
  projectHandle: string
  disabled: boolean
}) {
  const [snapshot, setSnapshot] = useState<WorkbenchProjectInbox | null>(null)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState(false)
  const alive = useRef(true)
  const inFlight = useRef(false)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  async function refresh() {
    if (inFlight.current) return
    inFlight.current = true
    setPending(true)
    setSnapshot(null)
    setFailure(false)
    try {
      const value = await workbenchInbox(projectHandle)
      if (alive.current) setSnapshot(value)
    } catch {
      if (alive.current) setFailure(true)
    } finally {
      inFlight.current = false
      if (alive.current) setPending(false)
    }
  }
  return (
    <section aria-label="Project Inbox" className="card space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold">Project Inbox</h2>
        <button
          className="btn"
          disabled={disabled || pending}
          onClick={() => void refresh()}
        >
          {pending ? 'Reading Inbox…' : 'Refresh Inbox'}
        </button>
      </div>
      <p>
        Stored GitHub and Linear references in this project’s local worktrees.
        Link only; attachment does not establish intake or a responsible worker.
      </p>
      {failure && (
        <p role="alert">
          Inbox unavailable. Refresh the project and reconnect to the pinned
          Orca runtime.
        </p>
      )}
      {!snapshot && !failure && !pending && <p>Inbox has not been read.</p>}
      {snapshot && (
        <>
          <p>
            {snapshot.worktrees} worktrees inspected · {snapshot.links.length}{' '}
            known links
          </p>
          <p>
            Known actors: {snapshot.actors.working} working ·{' '}
            {snapshot.actors.blocked} blocked · {snapshot.actors.waiting}{' '}
            waiting · {snapshot.actors.done} done. Presence does not establish
            assignment ownership.
          </p>
          {snapshot.linksUnavailable > 0 && (
            <p role="status">
              References unavailable for {snapshot.linksUnavailable} worktrees;
              the link count is incomplete.
            </p>
          )}
          {snapshot.actorsUnavailable > 0 && (
            <p role="status">
              Actors unavailable for {snapshot.actorsUnavailable} worktrees;
              actor counts are incomplete.
            </p>
          )}
          <ul className="space-y-2">
            {snapshot.links.map((link, index) => (
              <li key={`${index}:${link.url}`}>
                <a href={link.url} target="_blank" rel="noreferrer">
                  {link.provider === 'github' ? 'GitHub' : 'Linear'} {link.kind}{' '}
                  {link.label}
                </a>
                {' · '}
                {link.worktree}
                {' · Link only'}
              </li>
            ))}
          </ul>
        </>
      )}
      <FailedCIInbox projectHandle={projectHandle} disabled={disabled} />
    </section>
  )
}

export function FailedCIInbox({
  projectHandle,
  disabled,
}: {
  projectHandle: string
  disabled: boolean
}) {
  const [routes, setRoutes] = useState<RouteDiscovery | null>(null)
  const [route, setRoute] = useState('')
  const [observation, setObservation] = useState<InboxObservation | null>(null)
  const [revision, setRevision] = useState<InboxRevision | null>(null)
  const [binding, setBinding] = useState<SessionBinding | null>(null)
  const [submitted, setSubmitted] = useState<PendingInboxRevision | null>(null)
  const [refused, setRefused] = useState(false)
  const [reason, setReason] = useState('')
  const [pending, setPending] = useState(false)
  const inFlight = useRef(false)
  const generation = useRef(0)
  useEffect(() => {
    setObservation(null)
    setBinding(null)
    setSubmitted(null)
    setRevision(null)
    setRefused(false)
    return () => {
      generation.current += 1
    }
  }, [projectHandle, route])
  async function perform(operation: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
    setPending(true)
    try {
      await operation()
    } finally {
      inFlight.current = false
      setPending(false)
    }
  }
  async function discover() {
    try {
      const value = await discoverSessionRoutes()
      setRoutes(value)
      setRoute(value.selected?.handle ?? '')
      setReason(value.routes.length ? '' : 'CI service routes unavailable.')
    } catch {
      setReason('CI service route discovery unavailable.')
    }
  }
  async function read() {
    const expected = generation.current
    setObservation(null)
    setBinding(null)
    setReason('')
    try {
      const value = await inboxWorkflow(
        projectHandle,
        { handle: route },
        { command: 'scan' },
      )
      if (expected !== generation.current) return
      if (!validSessionBinding(value.binding)) throw { code: 'unbound_request' }
      const saved = value.inbox ? rememberedInboxRevision(value.inbox) : null
      const original = submitted ?? saved
      if (original && !sameSessionBinding(original.binding, value.binding))
        throw { code: 'service_mismatch' }
      setSubmitted(original)
      setBinding(value.binding)
      setObservation(value.inbox ?? null)
      if (!value.inbox) setReason('Verified CI observation unavailable.')
    } catch (error) {
      if (expected === generation.current) setReason(ciReason(code(error)))
    }
  }
  async function request(observationId: string) {
    const expected = generation.current
    // Deterministic identity survives remount and lost responses. The backend
    // durably deduplicates before dispatch; clicks only reconcile that identity.
    setReason('')
    try {
      if (!observation) throw new Error('Missing workspace observation')
      const original = submitted ?? { observation_id: observationId, binding }
      if (
        !validSessionBinding(original.binding) ||
        !sameSessionBinding(original.binding, binding)
      )
        throw { code: 'unbound_request' }
      if (original.observation_id !== observationId)
        throw { code: 'service_mismatch' }
      rememberInboxRevision(observation, observationId, original.binding)
      setSubmitted({ observation_id: observationId, binding: original.binding })
      setRefused(false)
      const value = await inboxWorkflow(
        projectHandle,
        { handle: route },
        {
          command: 'revision',
          observation_id: observationId,
          request_id: observationId,
          binding: original.binding,
        },
      )
      if (expected !== generation.current) return
      if (value.inbox_revision) setRevision(value.inbox_revision)
      else
        setReason(
          'Revision dispatch unconfirmed. Reconcile the original request.',
        )
    } catch (error) {
      if (expected === generation.current) {
        const failure = code(error)
        setReason(ciReason(failure))
        setRefused(
          failure.startsWith('ci_') ||
            ['repository_mismatch', 'stale_project', 'stale_identity'].includes(
              failure,
            ),
        )
      }
    }
  }
  return (
    <div className="space-y-3" aria-label="Failed CI revision">
      <p>
        Read failed CI through the operator’s authenticated MACO service. Linear
        remains link only.
      </p>
      <button
        className="btn"
        disabled={disabled || pending || submitted !== null}
        onClick={() => void perform(discover)}
      >
        Find CI service routes
      </button>
      {routes && (
        <>
          <label>
            CI service route
            <select
              aria-label="CI service route"
              value={route}
              disabled={pending || submitted !== null}
              onChange={(e) => {
                setRoute(e.target.value)
                setObservation(null)
                setRevision(null)
                setReason('')
              }}
            >
              <option value="">Choose a route</option>
              {routes.routes.map((r) => (
                <option key={r.route.handle} value={r.route.handle}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn"
            disabled={disabled || pending || !route}
            onClick={() => void perform(read)}
          >
            Refresh CI checks
          </button>
        </>
      )}
      {pending && <p role="status">Reading CI service…</p>}
      {reason && <p role="alert">{reason}</p>}
      {!observation && (
        <>
          <p>No verified failed check is bound to an owning run.</p>
          <button
            className="btn"
            disabled
            title="Read verified failed checks first"
          >
            Prepare revision
          </button>
        </>
      )}
      {observation && (
        <>
          <p>
            {observation.repository} · {observation.project_path}
          </p>
          {!observation.items.length && (
            <p>No PRs in the read-only Inbox scan.</p>
          )}
          <ul>
            {observation.items.map((item) => (
              <li key={item.pr}>
                <p>
                  PR #{item.pr}
                  {item.head_sha && (
                    <>
                      {' '}
                      · head <code>{item.head_sha}</code>
                    </>
                  )}
                </p>
                {item.checks?.map((check) => (
                  <p key={check.id}>
                    Check #{check.id}: {check.conclusion}
                  </p>
                ))}
                {item.requestable ? (
                  <p>
                    Source {item.run_id} · native {item.native_run_id} · attempt{' '}
                    {item.attempt} · assignment {item.assignment_id}
                  </p>
                ) : (
                  <p>{ciReason(item.reason)}</p>
                )}
                <button
                  className="btn"
                  disabled={
                    disabled ||
                    pending ||
                    !item.requestable ||
                    !item.observation_id ||
                    !binding ||
                    (!!submitted &&
                      submitted.observation_id !== item.observation_id)
                  }
                  onClick={() =>
                    item.observation_id &&
                    void perform(() => request(item.observation_id!))
                  }
                >
                  {submitted && submitted.observation_id === item.observation_id
                    ? 'Reconcile revision request'
                    : 'Request revision'}
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
      {submitted &&
        observation &&
        !observation.items.some(
          (i) => i.observation_id === submitted.observation_id,
        ) && (
          <button
            className="btn"
            disabled={disabled || pending || !route || !binding}
            onClick={() =>
              void perform(() => request(submitted.observation_id))
            }
          >
            Reconcile original revision request
          </button>
        )}
      {submitted && refused && (
        <p role="status">Request refused; no new admission was dispatched.</p>
      )}
      {submitted && !revision && !refused && (
        <p role="status">
          Revision request outcome unconfirmed. Reconcile the original request.
        </p>
      )}
      {(revision || refused) && observation && (
        <button
          className="btn"
          disabled={pending}
          onClick={() => {
            forgetInboxRevision(observation)
            setSubmitted(null)
            setRevision(null)
            setRefused(false)
          }}
        >
          Clear displayed request
        </button>
      )}
      {revision && (
        <div role="status">
          <p>
            Revision submitted, acceptance unconfirmed · {revision.run.run_id}
          </p>
          <p>
            {runOutcome(revision.run)} · attempt {revision.run.attempt} · native{' '}
            {revision.run.native_run_id ?? 'unconfirmed'}
          </p>
          <p>MACO lifecycle: {revision.run.maco.lifecycle ?? 'unavailable'}</p>
          <p>
            Inspect this run in Sessions for candidate preview, exact validation
            and evidence-only review.
          </p>
        </div>
      )}
      <p>
        A submitted service request is separate from an accepted or reviewed
        revision. Normal admission, correction, validation and review gates
        retain their authority.
      </p>
    </div>
  )
}
function code(error: unknown): string {
  return typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof error.code === 'string'
    ? error.code
    : 'unavailable'
}
