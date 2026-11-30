import { invoke } from '@tauri-apps/api/core'

export type Issue = { owner: string; repo: string; number: number }
export type StartRequest = { command: 'start'; request_id: string } & (
  { task: string; issue?: never } | { issue: Issue; task?: never }
)
export type SessionRequest =
  | StartRequest
  | { command: 'list' }
  | { command: 'status' | 'cancel'; run_id: string }
export interface SessionRun {
  run_id: string
  kind: 'task' | 'issue' | 'review'
  attempt: number
  state: 'running' | 'exited' | 'failed' | 'stopped' | 'unknown'
  terminal: boolean
  active_state?: string | null
  sub_state?: string | null
  service_result?: string | null
  exec_main_code?: string | null
  exec_main_status?: string | null
  submission_exit_code?: number | null
  stop_confirmed?: boolean | null
  created_at?: string | null
  started_at?: string | null
  finished_at?: string | null
  maco: {
    available: boolean
    lifecycle?: string | null
    command_exit_code?: number | null
    final_report_exists?: boolean | null
    source_report_success?: boolean | null
    runtime?: string | null
  }
}
export interface Capabilities {
  start: boolean
  cancel: boolean
  correction: boolean
  retry: boolean
  review: boolean
  publication: boolean
}
export interface SessionResponse {
  runs: SessionRun[]
  capabilities: Capabilities
}
export interface SessionError {
  code: string
  message: string
  ambiguous: boolean
  run_id?: string | null
}
export interface RouteHandle {
  handle: string
}
export interface RouteDiscovery {
  routes: { route: RouteHandle; label: string }[]
  selected: RouteHandle | null
  local: 'available' | 'unavailable' | 'not_configured'
  remote: 'available' | 'unavailable' | 'not_configured'
}
export function discoverSessionRoutes(): Promise<RouteDiscovery> {
  return invoke<RouteDiscovery>('session_routes')
}
export function sessionRequest(
  request: SessionRequest,
  route: RouteHandle,
): Promise<SessionResponse> {
  return invoke<SessionResponse>('session_request', { request, route })
}

const PENDING = 'maco.sessions.v1.pending'
const SELECTED = 'maco.sessions.v1.selected'
const ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/
export const RUN_ID = /^wb-[a-f0-9]{32}$/
export function validIssue(issue: Issue): boolean {
  return (
    /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(issue.owner) &&
    /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/.test(issue.repo) &&
    issue.repo !== '.' &&
    issue.repo !== '..' &&
    Number.isInteger(issue.number) &&
    issue.number > 0 &&
    issue.number <= 2147483647
  )
}
export function validTask(task: string): boolean {
  return (
    task.trim().length > 0 &&
    !task.includes('\0') &&
    new TextEncoder().encode(task).length <= 65536
  )
}
export function readPending(): StartRequest | null {
  const raw = localStorage.getItem(PENDING)
  if (raw === null) return null
  const value: unknown = JSON.parse(raw)
  if (typeof value !== 'object' || value === null)
    throw new Error('invalid pending request')
  const p = value as Record<string, unknown>
  if (
    p.command !== 'start' ||
    typeof p.request_id !== 'string' ||
    !ID.test(p.request_id)
  )
    throw new Error('invalid pending request')
  if (
    typeof p.task === 'string' &&
    p.issue === undefined &&
    validTask(p.task)
  ) {
    return { command: 'start', request_id: p.request_id, task: p.task }
  }
  if (p.task === undefined && typeof p.issue === 'object' && p.issue !== null) {
    const i = p.issue as Record<string, unknown>
    if (
      typeof i.owner === 'string' &&
      typeof i.repo === 'string' &&
      typeof i.number === 'number'
    ) {
      const issue = { owner: i.owner, repo: i.repo, number: i.number }
      if (validIssue(issue))
        return { command: 'start', request_id: p.request_id, issue }
    }
  }
  throw new Error('invalid pending request')
}
/** Persist BEFORE invoking native IPC; do not rotate this key on any failure. */
export function savePending(request: StartRequest): void {
  localStorage.setItem(PENDING, JSON.stringify(request))
}
export function acknowledgeStart(runId: string): void {
  rememberRun(runId)
  localStorage.removeItem(PENDING)
}
export function rememberRun(runId: string): void {
  localStorage.setItem(SELECTED, runId)
}
export function rememberedRun(): string | null {
  const id = localStorage.getItem(SELECTED)
  return id !== null && RUN_ID.test(id) ? id : null
}
export function sessionError(cause: unknown): SessionError {
  if (
    typeof cause === 'object' &&
    cause !== null &&
    'code' in cause &&
    'message' in cause &&
    typeof cause.code === 'string' &&
    typeof cause.message === 'string' &&
    'ambiguous' in cause &&
    typeof cause.ambiguous === 'boolean'
  ) {
    return cause as SessionError
  }
  // Never render arbitrary exception text or raw transport diagnostics.
  return {
    code: 'transport_unavailable',
    message:
      'Workbench connection unavailable. Check the operator setup and reconnect with the original request.',
    ambiguous: true,
  }
}
export function runOutcome(run: SessionRun): string {
  if (run.state === 'unknown')
    return 'Outcome unknown — operator investigation required'
  if (run.state === 'stopped' || run.stop_confirmed)
    return 'Stopped — cancellation is not a rollback'
  if (run.state === 'failed') return 'Service failed'
  if (run.state === 'running' && !run.terminal)
    return 'Running — task completion is unconfirmed'
  if (
    run.terminal &&
    run.exec_main_code === '1' &&
    run.exec_main_status === '0' &&
    run.service_result === 'success'
  )
    return 'Service completed successfully'
  if (
    run.terminal &&
    (run.exec_main_code === '2' || run.exec_main_code === '3')
  )
    return 'Service terminated by signal'
  if (
    run.terminal &&
    run.exec_main_code === '1' &&
    run.exec_main_status !== undefined &&
    run.exec_main_status !== null &&
    run.exec_main_status !== '0'
  )
    return 'Service exited with an error'
  return 'Service ended — success is unconfirmed'
}
