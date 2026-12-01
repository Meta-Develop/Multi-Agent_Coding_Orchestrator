import { useEffect, useRef, useState } from 'react'
import {
  checkWslReadiness,
  setupSessionProject,
  type RouteHandle,
  type SetupResult,
  type WslReadinessResult,
} from '@/lib/sessions'

function safePowerShellDistro(distribution: string) {
  for (const character of distribution) {
    const code = character.charCodeAt(0)
    // PowerShell also treats these smart quotes as single-quote delimiters.
    if (
      code <= 0x1f ||
      (code >= 0x7f && code <= 0x9f) ||
      (code >= 0x2018 && code <= 0x201b) ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      return false
    }
  }
  return true
}

function hostSetupCommand(route: WslReadinessResult['route']) {
  if (
    route.kind === 'wsl' &&
    route.distribution &&
    safePowerShellDistro(route.distribution)
  ) {
    return String.raw`.\maco-wsl-setup.ps1 -Distro '${route.distribution.replace(/'/g, "''")}' -Apply`
  }
  return String.raw`.\maco-wsl-setup.ps1 -Apply`
}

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
  const [readiness, setReadiness] = useState<WslReadinessResult | null>(null)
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
      <button
        type="button"
        className="btn mt-3"
        disabled={disabled}
        onClick={() => {
          if (disabled) return
          setReadiness(null)
          void perform(async () => {
            const result = await checkWslReadiness(route)
            if (alive.current) setReadiness(result)
          })
        }}
      >
        Check WSL readiness
      </button>
      {readiness && (
        <WslReadiness
          readiness={readiness}
          disabled={disabled}
          onUseMaco={(maco) => {
            setOptions((current) => ({ ...current, maco }))
            setPreview(null)
            setPrepared(false)
          }}
        />
      )}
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

function WslReadiness({
  readiness,
  disabled,
  onUseMaco,
}: {
  readiness: WslReadinessResult
  disabled: boolean
  onUseMaco: (maco: string) => void
}) {
  const recommended = readiness.recommended_maco
  const detected = recommended
    ? readiness.maco_candidates.find(
        (candidate) =>
          candidate.compatible && candidate.physical_path === recommended,
      )
    : undefined
  const checks = [
    ['systemd enabled in /etc/wsl.conf', readiness.wsl_conf_systemd],
    ['systemd user manager', readiness.systemd_user_manager],
    ['Linger', readiness.linger],
    ['Private runtime directory', readiness.runtime_dir_private],
    ['python3', readiness.tools.python3],
    ['git', readiness.tools.git],
    ['bwrap', readiness.tools.bwrap],
    ['systemctl', readiness.tools.systemctl],
    ['systemd-run', readiness.tools.systemd_run],
    ['loginctl', readiness.tools.loginctl],
    ['Compatible installed MACO', recommended != null],
  ] as const
  return (
    <div className="notice mt-3" role="region" aria-label="WSL readiness">
      <p className="font-semibold">
        <span className={readiness.ready ? 'chip chip-ok' : 'chip chip-warn'}>
          {readiness.ready ? 'Ready' : 'Setup required'}
        </span>
      </p>
      <p className="mt-1 text-sm">
        Read-only check for Linux user {readiness.user} (uid {readiness.uid}).
        Nothing was installed, changed or started.
      </p>
      <ul className="mt-2 text-sm" aria-label="Readiness checklist">
        {checks.map(([name, ok]) => (
          <li key={name}>
            {ok ? '✓' : '✗'} {name}: {ok ? 'OK' : 'Missing'}
          </li>
        ))}
      </ul>
      {detected ? (
        <dl className="mt-2 break-all text-sm">
          <div>
            <dt className="inline font-medium">Detected MACO: </dt>
            <dd className="inline">{detected.physical_path}</dd>
          </div>
          <div>
            <dt className="inline font-medium">Version: </dt>
            <dd className="inline">{detected.version ?? 'Unknown'}</dd>
          </div>
          <div>
            <dt className="inline font-medium">Source revision: </dt>
            <dd className="inline">{detected.source_revision ?? 'Unknown'}</dd>
          </div>
          <div>
            <dt className="inline font-medium">Compatibility: </dt>
            <dd className="inline">
              <span className="chip chip-ok">
                Compatible · steer · merge preview
              </span>
            </dd>
          </div>
        </dl>
      ) : (
        <p className="mt-2 text-sm">
          No compatible installed MACO with steer and merge preview support was
          detected at the fixed locations
          {readiness.maco_candidates.length > 0 &&
            ` (${readiness.maco_candidates.length} inspected)`}
          .
        </p>
      )}
      {recommended && (
        <button
          type="button"
          className="btn mt-2"
          disabled={disabled}
          onClick={() => {
            if (!disabled) onUseMaco(recommended)
          }}
        >
          Use detected MACO path
        </button>
      )}
      {readiness.machine_global_tmpfs_warning && (
        <p className="notice notice-warn mt-2 text-sm">
          The existing machine-global state root is on tmpfs (for example under
          /run/user) and is lost when WSL restarts. Review the machine-global
          configuration before relying on persistent sessions.
        </p>
      )}
      {readiness.workbench_prepared && (
        <p className="mt-2 text-sm">
          This Linux user already has a prepared Sessions entry.
        </p>
      )}
      {!readiness.ready && (
        <label className="mt-3 block text-sm">
          One-shot host setup command (run in Windows PowerShell from the
          portable Windows bundle folder containing the executable and
          maco-wsl-setup.ps1, then check again)
          <input
            className="field mt-1 font-mono"
            readOnly
            value={hostSetupCommand(readiness.route)}
            onFocus={(event) => event.target.select()}
          />
        </label>
      )}
    </div>
  )
}
