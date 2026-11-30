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
  const [options, setOptions] = useState({
    maco: '',
    validation_policy: '',
    apply_branch: '',
    inbox_project_root: '',
  })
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
    repo.startsWith('/') &&
    /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(scope) &&
    (!options.maco || options.maco.startsWith('/')) &&
    (!options.validation_policy || options.validation_policy.startsWith('/')) &&
    (!options.apply_branch ||
      /^workbench\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(
        options.apply_branch,
      )) &&
    (!options.inbox_project_root ||
      /^[A-Za-z]:[\\/]/.test(options.inbox_project_root))
  const selectedOptions = Object.fromEntries(
    Object.entries(options).filter(([, value]) => value !== ''),
  )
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
              { repo, github_repo: scope, ...selectedOptions },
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
        <p className="mt-3 text-sm">
          Optional choices require your explicit review. Leave them empty to use
          existing bindings or defaults. Inbox mapping and apply are disabled
          for a new binding unless selected. The validation policy must already
          be trusted and outside this repository; setup never runs its commands.
          Use a physical installed MACO path if fixed locations are symlinks;
          setup does not install or relink executables.
        </p>
        {(
          [
            [
              'maco',
              'Installed MACO executable (optional)',
              '/nix/store/.../bin/maco',
            ],
            [
              'validation_policy',
              'Trusted validation policy path (optional)',
              '/home/operator/policies/validation.json',
            ],
            [
              'apply_branch',
              'Authorized apply target (optional)',
              'workbench/integration',
            ],
            [
              'inbox_project_root',
              'Windows Inbox repository coordinate (optional)',
              'C:\\Projects\\Project',
            ],
          ] as const
        ).map(([key, name, placeholder]) => (
          <label key={key} className="mt-3 block text-sm">
            {name}
            <input
              className="field mt-1"
              value={options[key]}
              disabled={disabled}
              placeholder={placeholder}
              onChange={(event) => {
                setOptions((current) => ({
                  ...current,
                  [key]: event.target.value,
                }))
                setPreview(null)
                setPrepared(false)
              }}
            />
          </label>
        ))}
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
                ['Validation policy', preview.validation_policy ?? 'Disabled'],
                ['Authorized apply target', preview.apply_branch ?? 'Disabled'],
                [
                  'Windows Inbox repository coordinate',
                  preview.inbox_project_root ?? 'Disabled',
                ],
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
                  {
                    repo: preview.repo,
                    github_repo: preview.github_repo,
                    maco: preview.maco,
                    ...(preview.validation_policy != null && {
                      validation_policy: preview.validation_policy,
                    }),
                    ...(preview.apply_branch != null && {
                      apply_branch: preview.apply_branch,
                    }),
                    ...(preview.inbox_project_root != null && {
                      inbox_project_root: preview.inbox_project_root,
                    }),
                    confirm: preview.preview_id,
                  },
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
