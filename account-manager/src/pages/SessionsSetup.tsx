import { useEffect, useRef, useState } from 'react'
import {
  checkWslReadiness,
  isValidRepoPathInput,
  setupSessionProject,
  type RouteHandle,
  type SetupResult,
  type StorageReport,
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
    return String.raw`.\mars-wsl-setup.ps1 -Distro '${route.distribution.replace(/'/g, "''")}' -Apply`
  }
  return String.raw`.\mars-wsl-setup.ps1 -Apply`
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
  const readinessGeneration = useRef(0)
  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])
  const valid =
    isValidRepoPathInput(repo) &&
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
        {label}. Preview checks your existing repository, installed MARS and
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
          const generation = ++readinessGeneration.current
          void perform(async () => {
            const result = await checkWslReadiness(
              route,
              isValidRepoPathInput(repo) ? repo : undefined,
            )
            if (alive.current && generation === readinessGeneration.current) {
              setReadiness(result)
            }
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
          Existing repository path (Linux or local Windows drive)
          <input
            className="field mt-1"
            value={repo}
            disabled={disabled}
            placeholder="I:\projects\project or /mnt/i/projects/project"
            onChange={(event) => {
              setRepo(event.target.value)
              readinessGeneration.current += 1
              setReadiness(null)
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
          Use a physical installed MARS path if fixed locations are symlinks;
          setup does not install or relink executables.
        </p>
        {(
          [
            [
              'maco',
              'Installed MARS executable (optional)',
              '/nix/store/.../bin/mars',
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
                ...(preview.windows_repo
                  ? [['Windows repository path', preview.windows_repo]]
                  : []),
                ['GitHub scope', preview.github_repo],
                ['Installed MARS', preview.maco],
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
    ['Compatible installed MARS', recommended != null],
  ] as const
  return (
    <div className="notice mt-3" role="region" aria-label="WSL readiness">
      <section aria-label="Host prerequisites">
        <h4 className="font-semibold">Host prerequisites</h4>
        <p className="mt-1">
          <span className={readiness.ready ? 'chip chip-ok' : 'chip chip-warn'}>
            {readiness.ready ? 'Ready' : 'Setup required'}
          </span>
        </p>
        <p className="mt-1 text-sm">
          Read-only check for Linux user {readiness.user} (uid {readiness.uid}).
          No setup changes were made. Guest checks require a running
          distribution.
        </p>
        {readiness.running_state_guard && (
          <p className="mt-1 text-sm">{readiness.running_state_guard}</p>
        )}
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
              <dt className="inline font-medium">Detected MARS: </dt>
              <dd className="inline">{detected.physical_path}</dd>
            </div>
            <div>
              <dt className="inline font-medium">Version: </dt>
              <dd className="inline">{detected.version ?? 'Unknown'}</dd>
            </div>
            <div>
              <dt className="inline font-medium">Source revision: </dt>
              <dd className="inline">
                {detected.source_revision ?? 'Unknown'}
              </dd>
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
            No compatible installed MARS with steer and merge preview support
            was detected at the fixed locations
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
            Use detected MARS path
          </button>
        )}
        {readiness.machine_global_tmpfs_warning && (
          <p className="notice notice-warn mt-2 text-sm">
            The existing machine-global state root is on tmpfs (for example
            under /run/user) and is lost when WSL restarts. Review the
            machine-global configuration before relying on persistent sessions.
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
            mars-wsl-setup.ps1, then check again)
            <input
              className="field mt-1 font-mono"
              readOnly
              value={hostSetupCommand(readiness.route)}
              onFocus={(event) => event.target.select()}
            />
          </label>
        )}
      </section>
      <StorageReadiness readiness={readiness} />
      <section className="mt-4" aria-label="Live execution qualification">
        <h4 className="font-semibold">Live execution qualification</h4>
        <p className="mt-1 text-sm">
          Unknown:{' '}
          {readiness.live_execution?.reason ??
            'Not qualified by this read-only check.'}
        </p>
        <p className="mt-1 text-sm">
          A running systemd user manager does not establish delegated cgroup
          qualification or prove live execution. Host prerequisites and storage
          observations do not qualify an execution route.
        </p>
        {readiness.doctor_checks && readiness.doctor_checks.length > 0 && (
          <ul
            className="mt-2 text-sm"
            aria-label="Doctor prerequisite observations"
          >
            {readiness.doctor_checks.map((check) => (
              <li key={check.id}>
                {check.id}: {check.status}: {check.reason}. Remedy:{' '}
                {check.remedy}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}

function observedBytes(value: number | null | undefined) {
  return value == null
    ? 'Unknown'
    : `${value.toLocaleString('en-US')} bytes (${(value / 1024 ** 3).toFixed(2)} GiB)`
}

const storageCheckIds = [
  'wsl_environment',
  'repository_mount',
  'worktree_mount',
  'drvfs_permissions',
  'repo_state_location',
  'filesystem_capabilities',
  'wsl_root_budget',
  'lingering_footprints',
  'worktree_interop',
  'build_output_location',
] as const

const storageObservationNames = {
  wsl_detected: 'WSL detected',
  repository_mount: 'Repository mount',
  worktree_mount: 'Worktree mount',
  drvfs_permissions: 'DrvFs permissions',
  repo_state_location: 'Repository state location',
  root_budget: 'Guest root budget details',
  lingering_footprints: 'Lingering footprints',
  worktree_interop: 'Worktree interoperability',
  build_output_location: 'Build output location',
} as const

function storageChecksPassed(storage: StorageReport) {
  const observations = storage.observations
  return (
    storage.has_failures === false &&
    Array.isArray(storage.checks) &&
    storage.checks.length === storageCheckIds.length &&
    storageCheckIds.every(
      (id) =>
        storage.checks.filter((check) => check.id === id).length === 1 &&
        storage.checks.some(
          (check) => check.id === id && check.status === 'PASS',
        ),
    ) &&
    observations != null &&
    Object.keys(storageObservationNames).every(
      (key) =>
        observations[key as keyof typeof storageObservationNames] != null,
    ) &&
    observations.wsl_detected === true &&
    observations.root_budget?.used_bytes != null &&
    observations.root_budget.exceeds_budget === false &&
    observations.root_budget.error == null &&
    observations.lingering_footprints?.completeness === 'complete' &&
    observations.worktree_interop?.errors.length === 0
  )
}

function StorageReadiness({ readiness }: { readiness: WslReadinessResult }) {
  const storage = readiness.storage
  const budget = storage?.observations?.root_budget
  const footprint = readiness.wsl_vhd_footprint
  const selectedFootprint =
    footprint &&
    readiness.route.kind === 'wsl' &&
    footprint.distribution === readiness.route.distribution
      ? footprint
      : null
  return (
    <section className="mt-4" aria-label="Storage-policy compliance">
      <h4 className="font-semibold">Storage-policy compliance</h4>
      <p className="mt-1 text-sm">
        {storage
          ? storage.has_failures
            ? 'Storage-policy failures reported'
            : storageChecksPassed(storage)
              ? 'Storage checks passed'
              : 'Storage-policy compliance unknown or incomplete; review observations'
          : 'Unknown: storage not reported by binary (older schema or unavailable doctor).'}
      </p>
      <p className="mt-1 text-sm">
        Storage observation scope: {readiness.storage_repo ?? 'Unknown'}. Choose
        an existing repository and check again for project-specific
        observations.
      </p>
      {readiness.storage_repo_windows && (
        <p className="mt-1 text-sm">
          Windows path: {readiness.storage_repo_windows}
        </p>
      )}
      {storage && (
        <ul className="mt-2 text-sm" aria-label="Storage-policy checks">
          {storage.checks?.map((check) => (
            <li key={check.id}>
              {check.id}: {check.status}: {check.reason}. Remedy: {check.remedy}
            </li>
          ))}
        </ul>
      )}
      <dl
        className="mt-2 text-sm"
        aria-label="Guest and host storage footprint"
      >
        <div>
          <dt className="font-medium">Guest WSL root usage</dt>
          <dd>
            {observedBytes(budget?.used_bytes)} /{' '}
            {budget
              ? observedBytes(budget.budget_bytes)
              : '5 GiB policy budget (usage unknown)'}
          </dd>
        </div>
        <div>
          <dt className="font-medium">Selected distribution VHD footprint</dt>
          <dd>
            {selectedFootprint?.status === 'complete'
              ? 'Complete'
              : 'Unknown / incomplete'}
            {': '}
            {selectedFootprint?.reason ??
              'Not reported for the selected distribution.'}
          </dd>
        </div>
        <div>
          <dt className="font-medium">VHD file size</dt>
          <dd>{observedBytes(selectedFootprint?.file_bytes)}</dd>
        </div>
        <div>
          <dt className="font-medium">VHD allocated on-disk size</dt>
          <dd>{observedBytes(selectedFootprint?.allocated_bytes)}</dd>
        </div>
        <div>
          <dt className="font-medium">VHD sparse file</dt>
          <dd>
            {selectedFootprint?.sparse == null
              ? 'Unknown'
              : selectedFootprint.sparse
                ? 'Yes'
                : 'No'}
          </dd>
        </div>
      </dl>
      <p className="mt-1 text-sm">
        Guest filesystem usage and the Windows VHD file and allocated sizes
        measure different storage layers; freeing guest files may leave host
        allocation unchanged. This check only observes these sizes.
      </p>
      <details className="mt-2 text-sm">
        <summary>Storage observations</summary>
        <dl>
          {Object.entries(storageObservationNames).map(([key, name]) => {
            const value =
              storage?.observations?.[
                key as keyof typeof storageObservationNames
              ]
            return (
              <div key={key}>
                <dt className="font-medium">{name}</dt>
                <dd>
                  <pre className="whitespace-pre-wrap break-all">
                    {value == null
                      ? 'Unknown / not reported by binary'
                      : JSON.stringify(value, null, 2)}
                  </pre>
                </dd>
              </div>
            )
          })}
        </dl>
      </details>
    </section>
  )
}
