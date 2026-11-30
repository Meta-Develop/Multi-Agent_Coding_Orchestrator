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
