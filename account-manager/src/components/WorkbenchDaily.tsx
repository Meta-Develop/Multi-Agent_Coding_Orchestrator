import type { Ref } from 'react'
import type {
  WorkbenchDaily,
  WorkbenchDailyAction,
  WorkbenchDesktopStatus,
} from '@/types/workbench'

export const handoffs = {
  bots: 'In Orca, open Settings → Bots and choose an existing bot to inspect. Bot setup and connector choices stay in Orca.',
  mobile:
    'In Orca, open Settings → Mobile → Mobile pairing. Pairing is a separate action there; Workbench does not request a code.',
  ci: 'In Orca, open the selected worktree’s pull request checks. CI results and any rerun stay in Orca.',
  automations:
    'In Orca, open Automations. Inspect definitions and run history there; Workbench does not start a run.',
  notifications:
    'In Orca, open Settings → Notifications to inspect desktop notification preferences. Review any changes there. Workbench does not enable notifications, pair mobile devices, or send a test notification.',
  links:
    'In Orca, manage the selected worktree’s linked issues and pull requests. Reference URLs and Linear issue input stay in Orca.',
} as const

interface Props {
  snapshot: WorkbenchDaily | null
  desktop: WorkbenchDesktopStatus | null
  busy: boolean
  refreshButtonRef: Ref<HTMLButtonElement>
  refresh: () => void
  action: (action: WorkbenchDailyAction, surface?: string) => void
  handoff: (destination: keyof typeof handoffs) => void
}

export default function WorkbenchDailyControls({
  snapshot,
  desktop,
  busy,
  refreshButtonRef,
  refresh,
  action,
  handoff,
}: Props) {
  const canHandoff =
    desktop?.running &&
    desktop.reachable &&
    (desktop.window === 'available' || desktop.window === 'openable')
  return (
    <section
      className="mt-5 min-w-0 space-y-3"
      aria-label="Daily developer controls"
      aria-busy={busy}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">Daily controls</h2>
        <button
          ref={refreshButtonRef}
          className="btn"
          disabled={busy}
          onClick={refresh}
        >
          Refresh activity
        </button>
      </div>
      <div className="flex flex-wrap gap-2">
        <button
          className="btn btn-primary"
          disabled={busy}
          onClick={() => action('createTerminal')}
        >
          New terminal
        </button>
        <button
          className="btn"
          disabled={busy || !canHandoff}
          onClick={() => action('openFiles')}
        >
          Edit changed files
        </button>
        <button
          className="btn"
          disabled={busy || !canHandoff}
          onClick={() => action('openDiff')}
        >
          Review changes
        </button>
        <button
          className="btn"
          disabled={busy || !canHandoff}
          onClick={() => action('openBrowser')}
        >
          New browser tab
        </button>
      </div>
      <p className="text-xs text-ink-muted">
        Selected worktree only · New terminal starts the default shell. View
        controls explicitly hand off to a verified Orca window.
      </p>
      {!snapshot && (
        <p role="status">Activity not loaded. Refresh activity to retry.</p>
      )}
      {snapshot && (
        <>
          <p className="text-xs text-ink-muted">
            Latest refresh · Chat support:{' '}
            {snapshot.structuredChat === null
              ? 'unverified'
              : snapshot.structuredChat
                ? 'advertised'
                : 'not advertised'}
            {' · '}Terminal progress:{' '}
            {snapshot.terminalProgress === null
              ? 'unverified'
              : snapshot.terminalProgress
                ? 'advertised'
                : 'not advertised'}
          </p>
          {!snapshot.agents.error && (
            <p className="text-sm" aria-label="Agent progress counts">
              {(['working', 'blocked', 'waiting', 'done'] as const)
                .map(
                  (state) =>
                    `${snapshot.agents.rows.filter((row) => row.state === state).length} ${state}`,
                )
                .join(' · ')}
            </p>
          )}
          <div className="grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-2">
            {(
              [
                ['terminals', 'Terminals'],
                ['agents', 'Agents & chats'],
                ['tabs', 'Browser tabs'],
                ['references', 'Linked references'],
              ] as const
            ).map(([key, title]) => {
              const section = snapshot[key]
              return (
                <section
                  key={key}
                  className="min-w-0 rounded-lg border border-border-subtle p-3"
                  aria-label={title}
                >
                  <h3 className="mb-2 font-semibold">
                    {title} ·{' '}
                    {section.error ? 'unavailable' : section.rows.length}
                  </h3>
                  {section.tabCount != null && (
                    <p className="mb-2 text-xs text-ink-muted">
                      {section.tabCount} terminal tabs in topology
                    </p>
                  )}
                  {section.error ? (
                    <p className="text-sm">
                      {section.error === 'invalidResponse'
                        ? 'Incomplete or unverified metadata.'
                        : 'Orca could not list this surface.'}{' '}
                      Refresh activity or continue in Orca.
                    </p>
                  ) : section.rows.length === 0 ? (
                    <p className="text-sm text-ink-muted">
                      None in this worktree.
                    </p>
                  ) : (
                    <ul className="space-y-2">
                      {section.rows.map((row) => (
                        <li
                          key={row.handle}
                          className="flex min-w-0 flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-2"
                        >
                          <div className="min-w-0 flex-1 break-words">
                            <p className="text-sm font-medium">{row.label}</p>
                            <p className="text-xs text-ink-muted">
                              {row.state}
                              {!row.canReturn &&
                                ' · verify live process in Orca'}
                              {row.active
                                ? row.target === 'terminal'
                                  ? ' · active pane'
                                  : ' · active'
                                : ''}
                            </p>
                          </div>
                          <button
                            className="btn shrink-0"
                            disabled={busy || !canHandoff || !row.canReturn}
                            onClick={() => action('returnSurface', row.handle)}
                            aria-label={`${!row.canReturn ? 'Verify live process in Orca for' : row.target === 'workspace' ? 'Open workspace for' : 'Return to'} ${row.label}`}
                          >
                            {!row.canReturn
                              ? 'Check in Orca'
                              : row.target === 'workspace'
                                ? 'Workspace ↗'
                                : 'Return ↗'}
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </section>
              )
            })}
          </div>
        </>
      )}
      <section
        className="rounded-lg border border-border-subtle p-3"
        aria-label="Existing Orca workflows"
      >
        <h3 className="font-semibold">Existing Orca Bots &amp; automations</h3>
        <p className="my-2 text-sm">
          Open the verified selected workspace, then inspect existing workflows
          in Orca’s first-party management. These are separate from MARS
          templates and run instances. Choose the matching project in Orca; its
          bot and automation inventories are global.
        </p>
        <p className="my-2 text-xs text-ink-muted">
          Opening management does not pair, enable a schedule, create, run or
          delete a bot, subscribe, or send messages. The destination panel is a
          manual next step.
        </p>
        <ul className="space-y-3">
          {(
            [
              ['bots', 'Bots', 'Settings → Bots → choose an existing bot'],
              [
                'automations',
                'Automations',
                'Automations → inspect a definition and run history',
              ],
              [
                'notifications',
                'Notification preferences',
                'Settings → Notifications → desktop notification preferences',
              ],
            ] as const
          ).map(([key, label, path]) => (
            <li key={key}>
              <button
                className="btn"
                disabled={busy || !canHandoff}
                onClick={() => handoff(key)}
              >
                {label} ↗
              </button>
              <p className="mt-1 text-sm">{path}</p>
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-ink-muted">
          Notification changes remain in Orca. Mobile delivery uses its separate
          Settings → Mobile flow. Workbench has no notification subscription or
          test-send control.
        </p>
        {!canHandoff && (
          <p className="mt-2 text-sm">
            Desktop handoff unavailable. Check Orca’s window status and
            reconnect.
          </p>
        )}
      </section>
      <div className="rounded-lg border border-border-subtle p-3">
        <h3 className="font-semibold">Continue in Orca</h3>
        <p className="my-2 text-xs text-ink-muted">
          These controls verify and activate this workspace, then show the next
          step. The destination panel opens in Orca by your choice.
        </p>
        <div className="flex flex-wrap gap-2">
          {(
            [
              ['mobile', 'Mobile companion'],
              ['ci', 'PR / CI checks'],
              ['links', 'Issues / PR links'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              className="btn"
              disabled={busy || !canHandoff}
              onClick={() => handoff(key)}
            >
              {label} ↗
            </button>
          ))}
        </div>
        {!canHandoff && (
          <p className="mt-2 text-sm">
            Desktop handoff unavailable. Check Orca’s window status and
            reconnect.
          </p>
        )}
      </div>
    </section>
  )
}
