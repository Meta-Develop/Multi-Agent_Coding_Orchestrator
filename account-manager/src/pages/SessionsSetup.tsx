import { useEffect, useRef, useState } from 'react'
import {
  setupSessionProject,
  type RouteHandle,
  type SetupResult,
} from '@/lib/sessions'

export default function SessionsSetup({
  route,
  label,
  disabled,
  perform,
  onPrepared,
}: {
  route: RouteHandle
  label: string
  disabled: boolean
  perform: (action: () => Promise<void>) => Promise<void>
  onPrepared: (result: SetupResult) => Promise<void>
}) {
  const [repo, setRepo] = useState('')
  const [scope, setScope] = useState('')
  const [preview, setPreview] = useState<SetupResult | null>(null)
  const [prepared, setPrepared] = useState(false)
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  const valid =
    repo.startsWith('/') && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(scope)
  return (
    <section
      className="mt-4 border-t border-border-subtle pt-4"
      aria-label="WSL project setup"
    >
      <h3 className="font-semibold">Set up an existing WSL project</h3>
      <p className="mt-2 text-sm">
        {label}. Preview checks your existing repository, installed MACO and
        Linux prerequisites. Confirming creates a private persistent Sessions
        entry outside the project. Existing installations and account settings
        are retained. No model starts during setup.
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          if (disabled || !valid) return
          setPreview(null)
          setPrepared(false)
          void perform(async () => {
            const result = await setupSessionProject(
              { repo, github_repo: scope },
              route,
            )
            if (alive.current) setPreview(result)
          })
        }}
      >
        <label className="mt-3 block text-sm">
          Existing Linux repository path
          <input
            className="field mt-1"
            value={repo}
            disabled={disabled}
            placeholder="/home/operator/projects/project"
            onChange={(event) => {
              setRepo(event.target.value)
              setPreview(null)
              setPrepared(false)
            }}
          />
        </label>
        <label className="mt-3 block text-sm">
          Exact GitHub owner/repository
          <input
            className="field mt-1"
            value={scope}
            disabled={disabled}
            placeholder="Example/Project"
            onChange={(event) => {
              setScope(event.target.value)
              setPreview(null)
              setPrepared(false)
            }}
          />
        </label>
        <button className="btn mt-3" disabled={disabled || !valid}>
          Preview project setup
        </button>
      </form>
      {preview && (
        <div
          className="notice mt-3"
          role="region"
          aria-label="Project setup preview"
        >
          <p className="text-sm">
            Review this setup in {label} before confirming.
          </p>
          <dl className="mt-2 break-all text-sm">
            {(
              [
                ['Repository', preview.repo],
                ['GitHub scope', preview.github_repo],
                ['Installed MACO', preview.maco],
                ['Persistent entry', preview.user_entry],
                ['Configuration', preview.config],
                ['Session data', preview.data],
                ['Runtime root', preview.runtime],
                ['Claims root', preview.claims],
                ['Preview identity', preview.preview_id],
              ] as const
            ).map(([name, value]) => (
              <div key={name}>
                <dt className="inline font-medium">{name}: </dt>
                <dd className="inline">{value}</dd>
              </div>
            ))}
          </dl>
          <button
            className="btn btn-primary mt-3"
            disabled={disabled}
            onClick={() => {
              if (disabled) return
              void perform(async () => {
                const result = await setupSessionProject(
                  { repo, github_repo: scope, confirm: preview.preview_id },
                  route,
                )
                if (!alive.current) return
                await onPrepared(result)
                if (alive.current) setPrepared(true)
              })
            }}
          >
            Confirm project setup
          </button>
          {prepared && (
            <p role="status" className="mt-2">
              Project prepared; sessions loaded from its verified service.
            </p>
          )}
        </div>
      )}
    </section>
  )
}
