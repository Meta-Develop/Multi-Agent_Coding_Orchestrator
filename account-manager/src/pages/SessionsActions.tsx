import { useContext, useEffect, useRef, useState } from 'react'
import { OverviewContext } from '@/App'
import {
  actionSubmitted,
  recordCorrectionReceipt,
  sameSessionBinding,
  validCorrectionTarget,
  validTask,
  type SessionBinding,
  readAction,
  sessionError,
  resolveAction,
  saveAction,
  validAnswer,
  type ActionOutcome,
  type CandidatePreview,
  type Capabilities,
  type MutationRequest,
  type PlanningAnswer,
  type PlanningQuestions,
  type SessionRequest,
  type SessionResponse,
  type SessionRun,
  type SessionError,
} from '@/lib/sessions'

function answerRefusedBeforeReservation(failure: SessionError): boolean {
  return (
    !failure.ambiguous &&
    !failure.run_id &&
    !failure.persistence &&
    [
      'invalid_answer',
      'invalid_scope',
      'planning_scope_mismatch',
      'planning_verification_missing',
    ].includes(failure.code)
  )
}

type Props = {
  run: SessionRun
  capabilities: Capabilities
  binding: SessionBinding | null
  disabled: boolean
  error?: SessionError | null
  observation: string | null
  send: (request: SessionRequest) => Promise<SessionResponse>
  perform: (action: () => Promise<void>) => Promise<void>
  accept: (response: SessionResponse) => void
}

export default function SessionsActions({
  run,
  capabilities,
  binding,
  disabled,
  error = null,
  observation,
  send,
  perform,
  accept,
}: Props) {
  const { setEvidence } = useContext(OverviewContext)
  const [questions, setQuestions] = useState<PlanningQuestions | null>(null)
  const [assignment, setAssignment] = useState('')
  const [correctionAssignment, setCorrectionAssignment] = useState('')
  const [correctionText, setCorrectionText] = useState('')
  const [correctionConfirmed, setCorrectionConfirmed] = useState(false)
  const [preview, setPreview] = useState<CandidatePreview | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const [answerConfirmed, setAnswerConfirmed] = useState(false)
  const [task, setTask] = useState('')
  const [paths, setPaths] = useState('')
  const [target, setTarget] = useState('')
  const [outcome, setOutcome] = useState<ActionOutcome | null>(null)
  const [reviewRun, setReviewRun] = useState<string | null>(null)
  const [journal, setJournal] = useState(() => {
    try {
      return { action: readAction(), error: false }
    } catch {
      return { action: null, error: true }
    }
  })
  const resultFocus = useRef<HTMLDivElement>(null)
  const [resultVersion, setResultVersion] = useState(0)
  const consumed = useRef(new Set<string>())
  const epoch = useRef(0)
  useEffect(() => {
    epoch.current += 1
    setConfirmed(false)
    setCorrectionConfirmed(false)
    setCorrectionAssignment('')
    setOutcome(null)
    setPreview(null)
    setQuestions(null)
    setAnswerConfirmed(false)
    return () => {
      epoch.current += 1
    }
  }, [
    run.run_id,
    run.attempt,
    run.native_run_id,
    run.snapshot_generation,
    observation,
  ])
  useEffect(() => {
    if (resultVersion) resultFocus.current?.focus()
  }, [resultVersion])

  const unresolved =
    journal.error || (journal.action && !journal.action.resolved)
  const actionsDisabled = disabled || !!error
  const journalBlocked = !!unresolved || run.freshness === 'saved_snapshot'
  const blocked = actionsDisabled || journalBlocked
  const answerBlocked =
    disabled ||
    journalBlocked ||
    (!!error && !answerRefusedBeforeReservation(error))
  const correctionTarget = run.correction_target
  const eligibleCorrection = run.correction?.assignments.find(
    (a) =>
      a.assignment_id === correctionAssignment &&
      a.eligible &&
      !!a.identity_sha256,
  )
  const correctionIdentity = correctionTarget
    ? `correction:${correctionTarget.snapshot_generation}:${correctionAssignment}`
    : ''
  const canCorrect =
    !blocked &&
    !submitted(correctionIdentity) &&
    capabilities.correction &&
    !!binding &&
    run.freshness === 'refreshed' &&
    run.state === 'running' &&
    !run.terminal &&
    run.maco.available &&
    run.maco.lifecycle === 'active' &&
    run.correction?.available &&
    !!eligibleCorrection &&
    !!correctionTarget &&
    validCorrectionTarget(correctionTarget) &&
    correctionTarget.snapshot_generation === run.snapshot_generation &&
    correctionTarget.run_id === run.run_id &&
    correctionTarget.native_run_id === run.native_run_id &&
    correctionTarget.attempt === run.attempt &&
    correctionTarget.issue_sha256 === (run.issue?.sha256 ?? null) &&
    validTask(correctionText) &&
    new TextEncoder().encode(correctionText).length <= 4096
  const recovery = journal.action?.correction
  const canReconcile =
    !disabled &&
    !!recovery &&
    !journal.action?.resolved &&
    recovery.request.run_id === run.run_id &&
    sameSessionBinding(recovery.binding, binding)
  const assignmentValid = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(assignment)
  const question = questions?.questions?.find(
    (q) => q.native_run_id === run.native_run_id,
  )
  const answer: PlanningAnswer = {
    confirmed: true,
    paths: paths
      .split('\n')
      .map((p) => p.trim())
      .filter(Boolean)
      .sort(),
    verification_target: target,
    task,
  }
  function scopedIdentity(identity: string) {
    return `${run.run_id}:${run.native_run_id}:${run.attempt}:${identity}`
  }
  function submitted(identity: string): boolean {
    try {
      return (
        consumed.current.has(scopedIdentity(identity)) ||
        actionSubmitted(scopedIdentity(identity))
      )
    } catch {
      return true
    }
  }
  function announce() {
    setResultVersion((v) => v + 1)
  }
  async function query(
    request: SessionRequest,
    show: (response: SessionResponse) => void,
  ) {
    const current = epoch.current
    await perform(async () => {
      const response = await send(request)
      if (epoch.current !== current) return
      show(response)
      const readAt = new Date().toISOString()
      setEvidence((previous) => ({
        ...(previous?.runId === run.run_id &&
        previous.attempt === run.attempt &&
        previous.nativeRunId === (run.native_run_id ?? null)
          ? previous
          : {}),
        runId: run.run_id,
        attempt: run.attempt,
        nativeRunId: run.native_run_id ?? null,
        observedAt: readAt,
        ...(request.command === 'questions'
          ? {
              questions:
                response.questions?.run_id === run.run_id
                  ? response.questions
                  : null,
            }
          : {}),
        ...(request.command === 'preview'
          ? {
              preview:
                response.preview?.run_id === run.run_id
                  ? {
                      assignment_id: response.preview.assignment_id,
                      candidate_validation_status:
                        response.preview.candidate_validation_status,
                      native_validation_status:
                        response.preview.native_validation_status ?? null,
                    }
                  : null,
            }
          : {}),
      }))
      announce()
    })
  }
  function mutate(request: MutationRequest, identity: string) {
    if (
      (request.command === 'answer' ? answerBlocked : blocked) ||
      submitted(identity)
    )
      return
    setEvidence(null)
    const current = epoch.current
    void perform(async () => {
      try {
        saveAction(request, scopedIdentity(identity), binding)
      } catch {
        setJournal({ action: null, error: true })
        throw {
          code: 'action_storage',
          message:
            'The action request could not be saved. Restore storage before submitting.',
          ambiguous: false,
        }
      }
      setJournal({ action: readAction(), error: false })
      const submittedIdentity = scopedIdentity(identity)
      consumed.current.add(submittedIdentity)
      setConfirmed(false)
      setCorrectionConfirmed(false)
      let response: SessionResponse
      try {
        response = await send(request)
      } catch (cause) {
        const failure = sessionError(cause)
        try {
          const recorded = readAction()
          if (recorded?.request_id !== request.request_id)
            throw new Error('action journal changed')
          if (!failure.ambiguous) resolveAction()
          // Questions.answer validates these before recording answer_fingerprint
          // or reserving the next attempt. Other definite errors (including
          // already_answered, stale_question and persistence_failed) do not prove
          // this question is still answerable. Never release them globally.
          if (
            request.command === 'answer' &&
            answerRefusedBeforeReservation(failure)
          ) {
            // actionSubmitted/readAction validate the bounded identity array.
            const ids = JSON.parse(
              localStorage.getItem('maco.sessions.v1.action.sent') ?? '[]',
            ) as string[]
            localStorage.setItem(
              'maco.sessions.v1.action.sent',
              JSON.stringify(ids.filter((id) => id !== submittedIdentity)),
            )
            consumed.current.delete(submittedIdentity)
            if (epoch.current === current) setAnswerConfirmed(false)
          }
          if (epoch.current === current)
            setJournal({ action: readAction(), error: false })
        } catch {
          if (epoch.current === current)
            setJournal({ action: null, error: true })
        }
        throw cause
      }
      const matched =
        request.command === 'correction'
          ? recordCorrectionReceipt(request, response.action)
          : true
      if (
        request.command !== 'correction' &&
        response.action?.state !== 'dispatch_uncertain'
      )
        resolveAction()
      if (epoch.current !== current) return
      setJournal({ action: readAction(), error: false })
      if (matched && response.action) setOutcome(response.action)
      if (request.command === 'review')
        setReviewRun(response.runs[0]?.run_id ?? null)
      else if (response.runs.length) accept(response)
      announce()
    })
  }
  function reconcileCorrection() {
    if (!canReconcile || !recovery) return
    // Explicit reconciliation only: exact stored ID, text, target and service.
    const current = epoch.current
    void perform(async () => {
      try {
        const response = await send(recovery.request)
        const matched = recordCorrectionReceipt(
          recovery.request,
          response.action,
        )
        if (epoch.current !== current) return
        setOutcome(matched ? (response.action ?? null) : null)
        setJournal({ action: readAction(), error: false })
        announce()
      } catch (cause) {
        // A refusal of this reconciliation says nothing about whether the
        // original correction was accepted. Keep its exact request recoverable.
        if (epoch.current === current)
          setJournal({ action: readAction(), error: false })
        throw cause
      }
    })
  }
  const canApply =
    !!preview &&
    capabilities.apply &&
    preview.apply_available &&
    preview.source_matches_candidate &&
    preview.source_review_eligible &&
    !preview.diff_truncated &&
    preview.candidate_validation_status === 'pending' &&
    !submitted(preview.preview_id)
  const retryAvailable =
    capabilities.retry &&
    run.terminal &&
    run.maco.available &&
    run.maco.lifecycle === 'resumable' &&
    !run.maco.resume_gate_denial &&
    !!run.native_run_id
  return (
    <section
      className="mt-5 space-y-4 border-t border-border-subtle pt-4"
      aria-label="Session actions"
    >
      <div
        ref={resultFocus}
        tabIndex={-1}
        className="space-y-2"
        role="status"
        aria-label="Action result"
      >
        {journal.error && (
          <p className="notice notice-danger">
            Action recovery storage is unavailable. Restore storage before
            submitting.
          </p>
        )}
        {journal.action && (
          <p className="break-all text-sm">
            {journal.action.command} request {journal.action.request_id}:{' '}
            {journal.action.resolved
              ? 'result recorded'
              : journal.action.correction
                ? 'native acceptance unconfirmed — reconcile the saved correction to read its evidence'
                : 'result uncertain — investigate with operator tools; reconnect only reads status and does not replay this submission'}
            .
          </p>
        )}
        {outcome && (
          <p className="text-sm">
            {outcome.steered === true &&
            outcome.evidence_available === true &&
            outcome.outcome === 'acknowledged'
              ? 'Correction acknowledged by native evidence.'
              : outcome.state === 'dispatch_uncertain'
                ? `Dispatch bookkeeping uncertain; native outcome: ${outcome.outcome ?? 'unknown'}. Reconcile the original request.`
                : outcome.applied === true
                  ? 'Applied — native receipt matches the reviewed preview and candidate validation passed.'
                  : `Service outcome: ${outcome.native_status ?? outcome.outcome ?? outcome.state}; application unconfirmed.`}{' '}
            {outcome.state === 'dispatch_uncertain' &&
              outcome.steered === true &&
              'Dispatch bookkeeping remains uncertain.'}{' '}
            {outcome.review_binding_status &&
              `Preview binding: ${outcome.review_binding_status}.`}{' '}
            {outcome.candidate_validation_status &&
              `Candidate validation: ${outcome.candidate_validation_status}.`}
          </p>
        )}
        {recovery && !journal.action?.resolved && (
          <div className="space-y-2 text-sm">
            <p className="break-all">
              Saved correction: {recovery.request.assignment_id}, native attempt{' '}
              {recovery.request.target.native_run_id}, generation{' '}
              {recovery.request.target.snapshot_generation}. The exact
              correction text is saved locally for recovery; omit secrets.
            </p>
            <button
              className="btn"
              disabled={!canReconcile}
              onClick={reconcileCorrection}
            >
              Reconcile saved correction
            </button>
            {!canReconcile && (
              <p>
                Reconnect the original route, service and logical run to
                reconcile this request.
              </p>
            )}
          </div>
        )}
        {reviewRun && (
          <p className="break-all text-sm">
            Evidence-only re-audit run: {reviewRun}. Source selection remains
            pinned. Reconnect that run to inspect its actual outcome; submission
            is not independent approval.
          </p>
        )}
      </div>
      <div>
        <h4 className="font-semibold">Operator planning questions</h4>
        <p className="text-sm">
          Preclaim planning clarification is separate from live steering. Native
          agent questions and HITL decisions are unavailable.
        </p>
        <button
          className="btn mt-2"
          disabled={actionsDisabled || !capabilities.questions}
          onClick={() => {
            setQuestions(null)
            setAnswerConfirmed(false)
            void query({ command: 'questions', run_id: run.run_id }, (r) =>
              setQuestions(r.questions ?? null),
            )
          }}
        >
          Load next planning question
        </button>
        {questions && !question && (
          <p className="mt-2 text-sm">
            No eligible planning clarification for this native attempt. This
            does not establish an empty native agent question queue.
          </p>
        )}
        {question && (
          <form
            className="mt-3 space-y-3"
            onSubmit={(e) => {
              e.preventDefault()
              if (answerConfirmed && validAnswer(answer))
                mutate(
                  {
                    command: 'answer',
                    run_id: run.run_id,
                    question_id: question.question_id,
                    request_id: crypto.randomUUID(),
                    answer,
                  },
                  question.question_id,
                )
            }}
          >
            <p className="break-all text-xs">
              Question {question.question_id} · native attempt{' '}
              {question.native_run_id}
            </p>
            <p className="text-sm whitespace-pre-wrap">{question.prompt}</p>
            <ul className="space-y-2 text-sm" aria-label="Planning evidence">
              {question.observations.map((o, i) => (
                <li className="break-words" key={i}>
                  {o.assignment_id}: {o.message}
                  {o.paths.length > 0 && ` · ${o.paths.join(', ')}`}
                </li>
              ))}
            </ul>
            <fieldset
              disabled={
                answerBlocked ||
                !capabilities.answer ||
                submitted(question.question_id)
              }
              className="space-y-3"
            >
              <label className="block text-sm">
                Bounded task
                <textarea
                  className="field mt-1"
                  value={task}
                  onChange={(e) => {
                    setTask(e.target.value)
                    setAnswerConfirmed(false)
                  }}
                />
              </label>
              <label className="block text-sm">
                Tracked file paths (one per line, 1–16)
                <textarea
                  className="field mt-1"
                  value={paths}
                  onChange={(e) => {
                    setPaths(e.target.value)
                    setAnswerConfirmed(false)
                  }}
                />
              </label>
              <label className="block text-sm">
                Existing verification target
                <input
                  className="field mt-1"
                  value={target}
                  onChange={(e) => {
                    setTarget(e.target.value)
                    setAnswerConfirmed(false)
                  }}
                />
              </label>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={answerConfirmed}
                  onChange={(e) => setAnswerConfirmed(e.target.checked)}
                />
                Confirm this scope and a new native planning attempt through
                normal admission. This answer does not override a gate.
              </label>
              <button
                className="btn"
                type="submit"
                disabled={!answerConfirmed || !validAnswer(answer)}
              >
                Submit scoped answer
              </button>
            </fieldset>
          </form>
        )}
      </div>
      <div>
        <h4 className="font-semibold">Live correction</h4>
        <p className="text-sm">
          {!capabilities.correction
            ? 'The connected service does not support correction.'
            : !run.correction_target || !run.correction
              ? 'Eligible target discovery is unsupported or unavailable on this server. Refresh status; correction remains disabled.'
              : run.freshness !== 'refreshed'
                ? 'Saved observations cannot authorize correction. Refresh current status.'
                : 'Select a verified eligible live Worker. Native steering rechecks process generation and may refuse.'}
        </p>
        {run.correction &&
          !run.correction.assignments.some((a) => a.eligible) && (
            <p className="text-sm mt-2">
              No currently eligible assignment. Refresh status after a supported
              live Worker is registered.
            </p>
          )}
        <label className="block text-sm mt-2">
          Correction assignment
          <select
            className="field mt-1"
            value={correctionAssignment}
            disabled={blocked}
            onChange={(e) => {
              setCorrectionAssignment(e.target.value)
              setCorrectionConfirmed(false)
            }}
          >
            <option value="">Select an eligible assignment</option>
            {run.correction?.assignments.map((a) => (
              <option
                key={a.assignment_id}
                value={a.assignment_id}
                disabled={!a.eligible}
              >
                {a.assignment_id} — {a.reason.replaceAll('_', ' ')}
              </option>
            ))}
          </select>
        </label>
        {eligibleCorrection && correctionTarget && (
          <p className="break-all text-xs mt-2">
            Observed process fingerprint: {eligibleCorrection.identity_sha256}.
            Native attempt {correctionTarget.native_run_id}; attempt{' '}
            {correctionTarget.attempt}; snapshot{' '}
            {correctionTarget.snapshot_generation}. Refreshing status
            invalidates this selection.
          </p>
        )}
        <label className="block text-sm mt-2">
          Correction text
          <textarea
            className="field mt-1"
            value={correctionText}
            disabled={blocked}
            onChange={(e) => {
              setCorrectionText(e.target.value)
              setCorrectionConfirmed(false)
            }}
          />
        </label>
        <p className="text-xs">
          Up to 4096 UTF-8 bytes. The exact request is saved locally before
          submission for recovery; omit secrets.
        </p>
        <label className="flex items-start gap-2 text-sm mt-2">
          <input
            type="checkbox"
            disabled={!canCorrect}
            checked={correctionConfirmed}
            onChange={(e) => setCorrectionConfirmed(e.target.checked)}
          />
          Confirm correction to{' '}
          {correctionAssignment || 'the selected assignment'} at the observed
          process and snapshot generation.
        </label>
        <button
          className="btn mt-2"
          disabled={!canCorrect || !correctionConfirmed}
          onClick={() => {
            if (canCorrect && correctionConfirmed && correctionTarget)
              mutate(
                {
                  command: 'correction',
                  run_id: run.run_id,
                  assignment_id: correctionAssignment,
                  request_id: crypto.randomUUID(),
                  text: correctionText,
                  target: { ...correctionTarget },
                },
                correctionIdentity,
              )
          }}
        >
          Send correction to selected assignment
        </button>
      </div>
      <div className="space-y-3">
        <h4 className="font-semibold">Candidate and review</h4>
        <p className="text-sm">
          Use an exact source assignment from authenticated progress or operator
          tools. Independent lens decisions below are historical evidence.
          Native review and candidate validation still guard application.
        </p>
        <label className="block text-sm">
          Source assignment ID
          <input
            className="field mt-1"
            value={assignment}
            disabled={actionsDisabled}
            onChange={(e) => {
              setAssignment(e.target.value)
              setPreview(null)
              setConfirmed(false)
            }}
          />
        </label>
        <div className="flex flex-wrap gap-2">
          <button
            className="btn"
            disabled={
              actionsDisabled ||
              !capabilities.preview ||
              !assignmentValid ||
              !run.native_run_id
            }
            onClick={() => {
              setConfirmed(false)
              setPreview(null)
              void query(
                {
                  command: 'preview',
                  run_id: run.run_id,
                  assignment_id: assignment,
                },
                (r) => setPreview(r.preview ?? null),
              )
            }}
          >
            Preview candidate
          </button>
          <button
            className="btn"
            disabled={
              blocked ||
              !capabilities.review ||
              !run.terminal ||
              run.maco.lifecycle !== 'finalized' ||
              !assignmentValid ||
              !run.native_run_id ||
              submitted(`review:${assignment}`)
            }
            onClick={() =>
              mutate(
                {
                  command: 'review',
                  run_id: run.run_id,
                  assignment_id: assignment,
                  request_id: crypto.randomUUID(),
                },
                `review:${assignment}`,
              )
            }
          >
            Request evidence-only re-audit
          </button>
        </div>
        {preview && (
          <div className="space-y-3" aria-label="Candidate preview">
            <p className="break-all text-sm">
              Exact stored preview fingerprint:{' '}
              <code>{preview.preview_id}</code>
            </p>
            <dl className="space-y-1 break-all text-xs">
              {Object.entries(
                preview.candidate_binding ?? preview.source_binding,
              ).map(([key, value]) => (
                <div key={key}>
                  <dt className="inline font-medium">{key}: </dt>
                  <dd className="inline">{value}</dd>
                </div>
              ))}
            </dl>
            <p className="text-sm">
              Source matches candidate:{' '}
              {preview.source_matches_candidate ? 'yes' : 'no'}. Source report
              eligible: {preview.source_review_eligible ? 'yes' : 'no'}.
              Independent review decisions are shown separately from candidate
              validation.
            </p>
            <p className="text-sm">
              Candidate validation: {preview.candidate_validation_status}.
              Native historical validation:{' '}
              {preview.native_validation_status ?? 'unavailable'}; evidence:{' '}
              {preview.native_validation_evidence_status ?? 'unavailable'};
              binding:{' '}
              {preview.native_validation_binding_status ?? 'unavailable'}.
              Historical facts do not validate the current candidate.
            </p>
            {preview.validation_facts.length === 0 ? (
              <p className="text-sm">
                No authenticated historical validation facts.
              </p>
            ) : (
              <ul
                aria-label="Historical validation facts"
                className="space-y-2 break-all text-sm"
              >
                {preview.validation_facts.map((f, i) => (
                  <li key={i}>
                    {f.name}: {f.status}; journal bound:{' '}
                    {f.journal_bound ? 'yes' : 'no'}; validates candidate:{' '}
                    {f.validates_candidate ? 'yes' : 'no'}.<br />
                    Command SHA-256: {f.command_sha256}
                    <br />
                    Journal SHA-256: {f.journal_sha256}
                  </li>
                ))}
              </ul>
            )}
            <p className="break-words text-sm">
              Changed paths: {preview.changed_paths.join(', ') || 'none'}.{' '}
              {preview.diff_truncated && 'Diff incomplete — apply disabled.'}
            </p>
            <pre
              className="max-h-96 max-w-full overflow-auto whitespace-pre-wrap break-words rounded border border-border-subtle p-3 text-xs"
              aria-label="Candidate diff"
            >
              {preview.diff || 'No candidate diff.'}
            </pre>
            <label className="flex items-start gap-2 break-all text-sm">
              <input
                type="checkbox"
                disabled={blocked || !canApply}
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />
              I reviewed {preview.preview_id} and explicitly confirm native
              validation and guarded application of this exact candidate.
            </label>
            {!canApply && (
              <p className="text-sm">
                Apply disabled: this preview lacks current service authority, is
                incomplete, or was already submitted. Obtain a current eligible
                preview and confirm again.
              </p>
            )}
          </div>
        )}
        <button
          className="btn btn-danger"
          disabled={blocked || !preview || !canApply || !confirmed}
          onClick={() => {
            if (preview && canApply && confirmed)
              mutate(
                {
                  command: 'apply',
                  run_id: run.run_id,
                  preview_id: preview.preview_id,
                  request_id: crypto.randomUUID(),
                },
                preview.preview_id,
              )
          }}
        >
          Validate and apply confirmed preview
        </button>
        {!preview && (
          <p className="text-sm">
            Apply disabled: load the current candidate preview and confirm its
            exact fingerprint.
          </p>
        )}
      </div>
      <div>
        <button
          className="btn"
          disabled={blocked || !retryAvailable || submitted('retry')}
          onClick={() =>
            mutate(
              {
                command: 'retry',
                run_id: run.run_id,
                request_id: crypto.randomUUID(),
              },
              'retry',
            )
          }
        >
          Retry safe finalization
        </button>
        <p className="mt-2 text-sm">
          {retryAvailable
            ? 'The service reports a terminal run and a resumable finalization checkpoint. It rechecks admission before resuming; worker reexecution is not allowed.'
            : 'Safe finalization unavailable: requires explicit service support, a terminal run, and an authenticated resumable checkpoint. Never resume an unverifiable checkpoint.'}
        </p>
      </div>
    </section>
  )
}
