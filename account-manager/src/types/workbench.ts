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

export type WorkbenchErrorCode =
  | 'invalidResponse'
  | 'staleSelection'
  | 'unavailable'
  | 'timeout'
  | 'cliFailed'
  | 'disconnected'
  | 'invalidRuntime'
  | 'unsupportedVersion'
  | 'desktopBlocked'
  | 'desktopUnavailable'
