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
      <p>
        Workflow checks and MACO intake are unavailable in this connection.
        Linear remains link only.
      </p>
      <button
        className="btn"
        disabled
        title="Requires fresh failed-check evidence and exact MACO ownership"
      >
        Prepare revision
      </button>
      <p>
        No verified failed check is bound to an owning run. A prepared request
        is separate from a confirmed worker revision; correction and review
        retain their existing MACO authority.
      </p>
    </section>
  )
}
