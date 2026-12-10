import { useContext, useEffect, useRef, useState } from 'react'
import { OverviewContext } from '@/App'
import './Workbench.css'
import PageHeader from '@/components/PageHeader'
import ProjectInbox from '@/components/WorkbenchInbox'
import DailyControls, { handoffs } from '@/components/WorkbenchDaily'
import WorkbenchTemplates from '@/components/WorkbenchTemplates'
import {
  workbenchConnect,
  workbenchDaily,
  workbenchDailyAction,
  workbenchEnter,
  workbenchManagement,
  workbenchProjects,
  workbenchRuntimes,
  workbenchWorktrees,
} from '@/lib/tauri'
import type {
  OrcaRuntime,
  WorkbenchDaily,
  WorkbenchDailyAction,
  WorkbenchDesktopStatus,
  WorkbenchErrorCode,
  WorkbenchProject,
  WorkbenchWorktree,
} from '@/types/workbench'

const errors: Record<WorkbenchErrorCode, string> = {
  invalidResponse: 'Orca returned unsupported metadata. Refresh or reconnect.',
  staleSelection:
    'This selection is no longer current. Refresh and select it again.',
  staleSurface:
    'This surface is no longer current. Activity has been refreshed; choose a surface again.',
  unavailable:
    'The installed native Orca CLI is unavailable. Start Orca and reconnect.',
  timeout:
    'Orca did not finish or CLI cleanup could not be verified. The action may have taken effect and the desktop may remain open; check Orca before retrying.',
  cliFailed:
    'Orca could not complete the request. Check that Orca is running and refresh.',
  disconnected: 'Connect an installed Orca runtime first.',
  invalidRuntime: 'Select an installed local Orca runtime.',
  unsupportedVersion: 'This Workbench requires Orca 1.4.282.',
  desktopBlocked:
    'Orca desktop activation is blocked. Manage the running server in Orca; Workbench will not stop or replace it.',
  desktopUnavailable:
    'No Orca desktop window was verified. Check Orca manually and reconnect before retrying.',
}

function desktopMessage(desktop: WorkbenchDesktopStatus): string {
  if (!desktop.running || !desktop.reachable)
    return 'Orca desktop status is unverified. Check Orca and reconnect.'
  switch (desktop.window) {
    case 'available':
      return 'Orca reports a desktop window available. Continue in Orca.'
    case 'openable':
      return 'Orca is running headlessly with no desktop window. Use Open Orca to request its desktop explicitly.'
    case 'blocked':
      return 'Orca is running headlessly; desktop activation is blocked because the persistent terminal provider is unavailable. Manage the running server in Orca, then reconnect. Workbench will not stop or replace it.'
    case 'initializing':
      return 'Orca desktop activation is initializing. Reconnect to check its status.'
    default:
      return 'Orca desktop availability is unknown. Open Orca manually and reconnect.'
  }
}

function errorMessage(cause: unknown): string {
  if (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    typeof cause.code === 'string' &&
    Object.hasOwn(errors, cause.code)
  ) {
    return errors[cause.code as WorkbenchErrorCode]
  }
  // Never render raw native errors, CLI output, or unexpected payloads.
  return 'Workbench could not complete the request. Reconnect and try again.'
}

export default function Workbench() {
  const { setWorkspace } = useContext(OverviewContext)
  const [runtimes, setRuntimes] = useState<OrcaRuntime[]>([])
  const [runtimeId, setRuntimeId] = useState('')
  const [loading, setLoading] = useState(true)
  const [discovery, setDiscovery] = useState(0)
  const [version, setVersion] = useState<string | null>(null)
  const [desktop, setDesktop] = useState<WorkbenchDesktopStatus | null>(null)
  const [projects, setProjects] = useState<WorkbenchProject[]>([])
  const [projectHandle, setProjectHandle] = useState('')
  const [trees, setTrees] = useState<WorkbenchWorktree[]>([])
  const [treeHandle, setTreeHandle] = useState('')
  const [daily, setDaily] = useState<WorkbenchDaily | null>(null)
  const [pending, setPending] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const inFlight = useRef(false)
  const alive = useRef(true)
  const focusAfter = useRef<HTMLElement | null>(null)
  const activityRefresh = useRef<HTMLButtonElement | null>(null)

  useEffect(() => {
    if (pending !== null) return
    const previous = focusAfter.current
    const target = previous?.isConnected ? previous : activityRefresh.current
    focusAfter.current = null
    if (
      target?.isConnected &&
      (document.activeElement === document.body ||
        document.activeElement === target)
    ) {
      target.focus({ preventScroll: true })
    }
  }, [pending])

  useEffect(() => {
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    workbenchRuntimes()
      .then((items) => {
        if (cancelled) return
        setRuntimes(items)
        setRuntimeId(items[0]?.id ?? '')
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(errorMessage(cause))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [discovery])

  function clearTrees() {
    setDaily(null)
    setWorkspace(null)
    setTrees([])
    setTreeHandle('')
  }

  async function perform(label: string, action: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
    focusAfter.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
    setPending(label)
    setError(null)
    setNotice(null)
    try {
      await action()
    } catch (cause: unknown) {
      if (alive.current) setError(errorMessage(cause))
    } finally {
      inFlight.current = false
      if (alive.current) setPending(null)
    }
  }

  async function connect(action?: 'openOrca') {
    setVersion(null)
    setDesktop(null)
    setProjects([])
    setProjectHandle('')
    clearTrees()
    const connection = await workbenchConnect(runtimeId, action)
    if (!alive.current) return
    setVersion(connection.version)
    setDesktop(connection.desktop)
    setProjects(connection.projects)
    setNotice('Connected to local Orca. Select a project to continue.')
  }

  async function refreshProjects() {
    setProjects([])
    setProjectHandle('')
    clearTrees()
    const items = await workbenchProjects()
    if (alive.current) setProjects(items)
  }

  async function selectProject(handle: string) {
    setProjectHandle(handle)
    clearTrees()
    if (!handle) return
    const items = await workbenchWorktrees(handle)
    if (alive.current) setTrees(items)
  }

  async function enter(action?: 'openOrca') {
    const selected = trees.find((tree) => tree.handle === treeHandle)
    if (!selected) return
    try {
      const result = await workbenchEnter(selected.handle, action)
      if (alive.current) {
        setDesktop(result.desktop)
        setNotice(
          result.activated
            ? `Activated ${selected.name} in Orca’s runtime. ${desktopMessage(result.desktop)}`
            : 'Orca did not confirm the worktree activation. Check Orca before retrying.',
        )
      }
    } catch (cause) {
      if (alive.current) clearTrees()
      throw cause
    }
  }

  async function refreshDaily(handle = treeHandle) {
    try {
      const snapshot = await workbenchDaily(handle)
      if (!alive.current) return
      setDaily(snapshot)
      setDesktop(snapshot.desktop)
    } catch (cause) {
      if (!alive.current) return
      setDaily(null)
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      throw cause
    }
  }

  async function dailyAction(action: WorkbenchDailyAction, surface?: string) {
    let result
    try {
      result = await workbenchDailyAction(treeHandle, action, surface)
    } catch (cause) {
      if (!alive.current) return
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      else if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSurface'
      )
        await refreshDaily()
      throw cause
    }
    if (!alive.current) return
    setDesktop(result.desktop)
    const outcomes = {
      terminalTabCreated:
        'Terminal created as an Orca tab; focus was not requested.',
      terminalBackgroundCreated:
        'Background terminal created. No visible tab was confirmed; refresh activity or check Orca.',
      terminalCreated:
        'Terminal created. Its visible surface is unverified; check Orca before retrying.',
      browserRequested:
        'Browser tab request acknowledged. Continue in Orca; foreground visibility is not independently verified.',
      terminalRequested:
        'Terminal switch acknowledged. Continue in Orca; foreground visibility is not independently verified.',
      filesRequested: `${result.opened ?? 0} changed file targets opened; ${result.skipped ?? 0} skipped. Continue in Orca.`,
      navigationSkipped:
        'Orca skipped or superseded the navigation. Check the selected tab in Orca.',
      workspaceHandoff:
        'Workspace handoff acknowledged. Select this chat or linked reference in Orca; no direct CLI tab switch is available.',
    }
    setNotice(`${outcomes[result.outcome]} ${desktopMessage(result.desktop)}`)
    await refreshDaily()
  }

  async function handoff(destination: keyof typeof handoffs) {
    let result
    try {
      result =
        destination === 'bots' ||
        destination === 'automations' ||
        destination === 'notifications'
          ? await workbenchManagement(treeHandle, destination)
          : await workbenchEnter(treeHandle, 'openOrca')
    } catch (cause) {
      if (
        typeof cause === 'object' &&
        cause !== null &&
        'code' in cause &&
        cause.code === 'staleSelection'
      )
        clearTrees()
      throw cause
    }
    if (!alive.current) return
    setDesktop(result.desktop)
    setNotice(
      result.activated && result.desktop.window === 'available'
        ? `Workspace handoff verified. ${handoffs[destination]}`
        : `Workspace activation acknowledged; destination panel is unverified. ${desktopMessage(result.desktop)}`,
    )
  }

  const busy = loading || pending !== null
  return (
    <div className="workbench-page">
      <PageHeader
        title="Workbench"
        description="Choose a registered local project and activate its existing worktree in Orca."
      />
      <p className="mb-5 text-sm text-ink-muted">
        Orca provides the terminal, editor/browser, and diff/PR views. MARS
        retains run admission and publication ownership. Opening a worktree does
        not admit a MARS run or authorize publication.
      </p>
      <WorkbenchTemplates />
      {error && (
        <p className="notice notice-danger mb-4" role="alert">
          {error}
        </p>
      )}
      {loading && <p role="status">Finding installed Orca…</p>}
      {pending && <p role="status">{pending}</p>}
      {notice && (
        <p className="notice mb-4" role="status">
          {notice}
        </p>
      )}
      {!loading && runtimes.length === 0 && (
        <div className="notice mb-4">
          <p>
            No supported local Orca installation found. This unit supports Orca
            1.4.282 installed for the current Windows user. Open the Windows
            desktop app with Orca installed and running.
          </p>
          <button
            className="btn mt-3"
            disabled={busy}
            onClick={() => setDiscovery((value) => value + 1)}
          >
            Check again
          </button>
        </div>
      )}
      <section className="mb-6 space-y-3" aria-label="Orca runtime">
        <label className="block" htmlFor="orca-runtime">
          Local runtime
        </label>
        <select
          id="orca-runtime"
          className="field w-full"
          disabled={busy || runtimes.length === 0}
          value={runtimeId}
          onChange={(event) => {
            setRuntimeId(event.target.value)
            setVersion(null)
            setDesktop(null)
            setProjects([])
            setProjectHandle('')
            clearTrees()
            setNotice(null)
          }}
        >
          {runtimes.length === 0 && (
            <option value="">No runtime available</option>
          )}
          {runtimes.map((runtime) => (
            <option key={runtime.id} value={runtime.id}>
              {runtime.label}
            </option>
          ))}
        </select>
        <button
          className="btn btn-primary"
          disabled={busy || !runtimeId}
          onClick={() => void perform('Connecting to Orca…', connect)}
        >
          {version ? 'Reconnect' : 'Connect'}
        </button>
        {!version && (
          <>
            <button
              className="btn"
              disabled={busy || !runtimeId}
              onClick={() =>
                void perform(
                  'Launching installed Orca and verifying its window…',
                  () => connect('openOrca'),
                )
              }
            >
              Launch Orca and connect
            </button>
            <p className="text-sm text-ink-muted">
              Launches the installed Orca desktop with its default profile,
              including first startup. Orca manages that desktop; Workbench does
              not stop it on failure or timeout. Connection requires Orca to
              report an available window.
            </p>
          </>
        )}
        {version && (
          <p className="text-sm">Connected · Orca {version} · local only</p>
        )}
        {desktop && <p className="text-sm">{desktopMessage(desktop)}</p>}
      </section>
      {version && (
        <section
          className="min-w-0 space-y-4"
          aria-label="Local projects and worktrees"
        >
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-lg font-semibold">Projects</h2>
            <button
              className="btn"
              disabled={busy}
              onClick={() =>
                void perform('Refreshing projects…', refreshProjects)
              }
            >
              Refresh projects
            </button>
          </div>
          {projects.length === 0 && !busy && (
            <p>
              No supported local Git projects registered in Orca. Register a
              project in Orca, then refresh.
            </p>
          )}
          <label className="block" htmlFor="orca-project">
            Project
          </label>
          <select
            id="orca-project"
            className="field w-full"
            disabled={busy || projects.length === 0}
            value={projectHandle}
            onChange={(event) => {
              const handle = event.target.value
              void perform('Loading worktrees…', () => selectProject(handle))
            }}
          >
            <option value="">Select a project</option>
            {projects.map((project) => (
              <option key={project.handle} value={project.handle}>
                {project.name} · {project.path}
              </option>
            ))}
          </select>
          {projectHandle && (
            <ProjectInbox
              key={projectHandle}
              projectHandle={projectHandle}
              disabled={busy}
            />
          )}
          {projectHandle && (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="text-lg font-semibold">Worktrees</h2>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() =>
                    void perform('Refreshing worktrees…', () =>
                      selectProject(projectHandle),
                    )
                  }
                >
                  Refresh worktrees
                </button>
              </div>
              {trees.length === 0 && !busy && (
                <p>
                  No selectable local worktrees loaded. Refresh, or manage
                  worktrees in Orca. Remote and folder workspaces are excluded.
                </p>
              )}
              <label className="block" htmlFor="orca-worktree">
                Worktree session
              </label>
              <select
                id="orca-worktree"
                className="field w-full"
                disabled={busy || trees.length === 0}
                value={treeHandle}
                onChange={(event) => {
                  const handle = event.target.value
                  setTreeHandle(handle)
                  setDaily(null)
                  const project = projects.find(
                    (item) => item.handle === projectHandle,
                  )
                  const tree = trees.find((item) => item.handle === handle)
                  setWorkspace(project && tree ? { project, tree } : null)
                  setNotice(null)
                  if (handle)
                    void perform('Loading activity…', () =>
                      refreshDaily(handle),
                    )
                }}
              >
                <option value="">Select a worktree</option>
                {trees.map((tree) => (
                  <option key={tree.handle} value={tree.handle}>
                    {tree.name}
                    {tree.branch
                      ? ` · ${tree.branch}`
                      : ' · Detached HEAD'} · {tree.path}
                  </option>
                ))}
              </select>
              <p className="text-sm text-ink-muted">
                Activate selects the worktree in Orca’s runtime. A headless
                runtime has no desktop window; activation alone does not open an
                editor. Open Orca launches the installed desktop with its
                default profile and verifies its window status before
                activation. Orca manages the desktop; it can remain open after
                failure or timeout.
              </p>
              <button
                className="btn btn-primary"
                disabled={busy || !treeHandle}
                onClick={() =>
                  void perform('Activating worktree in Orca…', () => enter())
                }
              >
                Activate worktree
              </button>
              {desktop?.window === 'openable' &&
                desktop.running &&
                desktop.reachable && (
                  <button
                    className="btn"
                    disabled={busy || !treeHandle}
                    onClick={() =>
                      void perform('Requesting Orca desktop…', () =>
                        enter('openOrca'),
                      )
                    }
                  >
                    Open Orca
                  </button>
                )}
              {treeHandle && (
                <DailyControls
                  refreshButtonRef={activityRefresh}
                  snapshot={daily}
                  desktop={desktop}
                  busy={busy}
                  refresh={() =>
                    void perform('Refreshing activity…', () => refreshDaily())
                  }
                  action={(action, surface) =>
                    void perform('Updating Orca surface…', () =>
                      dailyAction(action, surface),
                    )
                  }
                  handoff={(destination) =>
                    void perform('Verifying desktop handoff…', () =>
                      handoff(destination),
                    )
                  }
                />
              )}
            </>
          )}
        </section>
      )}
    </div>
  )
}
