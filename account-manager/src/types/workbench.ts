export interface OrcaRuntime {
  id: string
  label: string
}

export interface WorkbenchProject {
  handle: string
  name: string
  path: string
}

export interface WorkbenchWorktree {
  handle: string
  name: string
  path: string
  branch: string | null
}

export interface WorkbenchConnection {
  version: string
  projects: WorkbenchProject[]
  desktop: WorkbenchDesktopStatus
}

export interface WorkbenchDesktopStatus {
  running: boolean
  reachable: boolean
  window: 'available' | 'openable' | 'blocked' | 'initializing' | 'unknown'
}

export interface WorkbenchHandoff {
  activated: boolean
  desktop: WorkbenchDesktopStatus
}

export type WorkbenchManagementDestination =
  'bots' | 'automations' | 'notifications'
export interface WorkbenchManagementHandoff extends WorkbenchHandoff {
  destination: WorkbenchManagementDestination
}

export interface WorkbenchSurface {
  handle: string
  label: string
  state: string
  active: boolean | null
  target: 'terminal' | 'browser' | 'workspace'
  canReturn: boolean
}

export interface WorkbenchSection {
  tabCount: number | null
  rows: WorkbenchSurface[]
  error: WorkbenchErrorCode | null
}

export interface WorkbenchDaily {
  desktop: WorkbenchDesktopStatus
  structuredChat: boolean | null
  terminalProgress: boolean | null
  terminals: WorkbenchSection
  agents: WorkbenchSection
  tabs: WorkbenchSection
  references: WorkbenchSection
}

export type WorkbenchDailyAction =
  'createTerminal' | 'openBrowser' | 'openFiles' | 'openDiff' | 'returnSurface'

export interface WorkbenchDailyResult {
  outcome:
    | 'terminalTabCreated'
    | 'terminalBackgroundCreated'
    | 'terminalCreated'
    | 'browserRequested'
    | 'filesRequested'
    | 'workspaceHandoff'
    | 'navigationSkipped'
    | 'terminalRequested'
  desktop: WorkbenchDesktopStatus
  opened: number | null
  skipped: number | null
}

export type WorkbenchErrorCode =
  | 'invalidResponse'
  | 'staleSelection'
  | 'staleSurface'
  | 'unavailable'
  | 'timeout'
  | 'cliFailed'
  | 'disconnected'
  | 'invalidRuntime'
  | 'unsupportedVersion'
  | 'desktopBlocked'
  | 'desktopUnavailable'

export interface WorkbenchProjectInbox {
  links: {
    worktree: string
    provider: 'github' | 'linear'
    kind: 'issue' | 'pull request'
    label: string
    url: string
    state: 'linkOnly'
  }[]
  linksUnavailable: number
  actors: { working: number; blocked: number; waiting: number; done: number }
  actorsUnavailable: number
  worktrees: number
}
