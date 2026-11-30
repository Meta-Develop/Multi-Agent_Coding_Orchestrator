import { useEffect, useRef, useState } from 'react'
import PageHeader from '@/components/PageHeader'
import {
  workbenchConnect,
  workbenchEnter,
  workbenchProjects,
  workbenchRuntimes,
  workbenchWorktrees,
} from '@/lib/tauri'
import type {
  OrcaRuntime,
  WorkbenchDesktopStatus,
  WorkbenchErrorCode,
  WorkbenchProject,
  WorkbenchWorktree,
} from '@/types/workbench'

const errors: Record<WorkbenchErrorCode, string> = {
  invalidResponse: 'Orca returned unsupported metadata. Refresh or reconnect.',
  staleSelection:
    'This selection is no longer current. Refresh and select it again.',
  unavailable:
    'The installed native Orca CLI is unavailable. Start Orca and reconnect.',
  timeout:
    'Orca did not finish. The worktree may have opened; check Orca before retrying.',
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
  const [pending, setPending] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const inFlight = useRef(false)
  const alive = useRef(true)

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
    setTrees([])
    setTreeHandle('')
  }

  async function perform(label: string, action: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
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

  async function connect() {
    setVersion(null)
    setDesktop(null)
    setProjects([])
    setProjectHandle('')
    clearTrees()
    const connection = await workbenchConnect(runtimeId)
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

  const busy = loading || pending !== null
  return (
    <>
      <PageHeader
        title="Workbench"
        description="Choose a registered local project and activate its existing worktree in Orca."
      />
      <p className="mb-5 text-sm text-ink-muted">
        Orca provides the terminal, editor/browser, and diff/PR views. MACO
        retains run admission and publication ownership. Opening a worktree does
        not admit a MACO run or authorize publication.
      </p>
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
        {version && (
          <p className="text-sm">Connected · Orca {version} · local only</p>
        )}
        {desktop && <p className="text-sm">{desktopMessage(desktop)}</p>}
      </section>
      {version && (
        <section
          className="space-y-4"
          aria-label="Local projects and worktrees"
        >
          <div className="flex gap-3">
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
            <>
              <div className="flex gap-3">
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
                  setTreeHandle(event.target.value)
                  setNotice(null)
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
                editor. Open Orca explicitly requests the installed desktop when
                supported and verifies its window status.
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
            </>
          )}
        </section>
      )}
    </>
  )
}
