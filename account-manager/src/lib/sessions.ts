import { invoke } from '@tauri-apps/api/core'

export type Issue = { owner: string; repo: string; number: number }
export type StartRequest = { command: 'start'; request_id: string } & (
  | { task: string; issue?: never }
  | { issue: Issue; task?: never; scope?: PlanningAnswer }
)
export type SessionRequest =
  | StartRequest
  | { command: 'list'; after?: string; limit?: number }
  | { command: 'status' | 'cancel'; run_id: string }
  | { command: 'questions'; run_id: string }
  | { command: 'preview'; run_id: string; assignment_id: string }
  | { command: 'retry'; run_id: string; request_id: string }
  | {
      command: 'review'
      run_id: string
      request_id: string
      assignment_id: string
    }
  | {
      command: 'correction'
      run_id: string
      request_id: string
      assignment_id: string
      text: string
      target: CorrectionTarget
    }
  | {
      command: 'answer'
      run_id: string
      request_id: string
      question_id: string
      answer: PlanningAnswer
    }
  | { command: 'apply'; run_id: string; request_id: string; preview_id: string }
export type MutationRequest = Extract<SessionRequest, { request_id: string }>
export interface PlanningAnswer {
  confirmed: true
  paths: string[]
  verification_target: string
  task: string
}
export interface PlanningQuestions {
  run_id: string
  available: boolean
  native_agent_questions_available: boolean
  questions?: {
    question_id: string
    kind: 'planning_clarification'
    native_run_id: string
    observations: { assignment_id: string; message: string; paths: string[] }[]
    prompt: string
  }[]
}
export interface CandidateBinding {
  version: number
  agent_id: string
  primary_head: string
  agent_head: string
  merge_base: string
  diff_oid: string
}
export interface CandidatePreview {
  run_id: string
  assignment_id: string
  preview_id: string
  source_binding: CandidateBinding
  candidate_binding: CandidateBinding | null
  source_matches_candidate: boolean
  source_review_eligible: boolean
  candidate_validation_status: string
  native_validation_status?: string | null
  native_validation_evidence_status?: string | null
  native_validation_binding_status?: string | null
  validation_facts: {
    name: string
    status: string
    validates_candidate: boolean
    journal_bound: boolean
    command_sha256: string
    journal_sha256: string
  }[]
  diff: string
  diff_truncated: boolean
  changed_paths: string[]
  apply_available: boolean
}
export interface ActionOutcome {
  run_id: string
  state: 'observed' | 'dispatch_uncertain' | 'not_started'
  applied?: boolean
  review_bound?: boolean
  review_binding_status?: string
  candidate_validation_status?: string
  native_status?: string
  preview_id?: string
  native_run_id?: string | null
  assignment_id?: string | null
  action_id?: string | null
  target?: CorrectionTarget | null
  steered?: boolean
  evidence_available?: boolean
  outcome?: string
}
export interface CorrectionTarget {
  run_id: string
  native_run_id: string
  attempt: number
  issue_sha256: string | null
  snapshot_generation: string
}
export interface OperatorEvidence {
  version: 1
  progress: null | {
    source: 'authenticated_checkpoint' | 'authenticated_final_report'
    assignments: {
      assignment_id: string
      checkpoint_state: 'completed' | 'pending' | 'uncertain' | null
      report_status: string | null
    }[]
  }
  independent_review: {
    assignment_id: string
    auditor_id: string
    qualified: boolean
    status: string
    rejection_kind: 'implementation_defect' | 'evidence_quality' | null
    outcome: 'accept' | 'reject' | 'procedural_failure' | null
  }[]
  weekly_quota_warnings?: string[]
  truncated: boolean
}
export interface CheckpointDenial {
  version: 1
  denial_id: string
  retryability: 'not_retryable'
  reason:
    | {
        family: 'resume_checkpoint'
        denial: 'integrity_failure' | 'unsupported_lifecycle'
      }
    | { family: 'external_side_effect'; state: 'ambiguous' }
  next_safe_operation:
    'inspect_authenticated_checkpoint' | 'reconcile_external_side_effect'
}
export function validCorrectionTarget(t: CorrectionTarget): boolean {
  return (
    !!t &&
    RUN_ID.test(t.run_id) &&
    RUN_ID.test(t.native_run_id) &&
    Number.isInteger(t.attempt) &&
    t.attempt >= 1 &&
    t.attempt <= 2147483647 &&
    (t.issue_sha256 === null || /^[a-f0-9]{64}$/.test(t.issue_sha256)) &&
    /^sg-[a-f0-9]{64}$/.test(t.snapshot_generation) &&
    Object.keys(t).sort().join(',') ===
      'attempt,issue_sha256,native_run_id,run_id,snapshot_generation'
  )
}
export type CorrectionRequest = Extract<
  SessionRequest,
  { command: 'correction' }
>
function validCorrection(r: CorrectionRequest): boolean {
  return (
    !!r &&
    r.command === 'correction' &&
    Object.keys(r).sort().join(',') ===
      'assignment_id,command,request_id,run_id,target,text' &&
    ID.test(r.request_id) &&
    ID.test(r.assignment_id) &&
    validTask(r.text) &&
    new TextEncoder().encode(r.text).length <= 4096 &&
    validCorrectionTarget(r.target) &&
    r.run_id === r.target.run_id
  )
}
export function correctionSettled(
  action: ActionOutcome | null | undefined,
  request: CorrectionRequest,
  actionId?: string,
): boolean {
  return (
    correctionReceiptMatches(action, request, actionId) &&
    action.evidence_available === true &&
    ((action.steered === true && action.outcome === 'acknowledged') ||
      ['refused', 'timed_out', 'lost_child'].includes(action.outcome ?? ''))
  )
}
function sameCorrectionTarget(
  a: CorrectionTarget,
  b: CorrectionTarget,
): boolean {
  return (
    validCorrectionTarget(a) &&
    validCorrectionTarget(b) &&
    (Object.keys(b) as (keyof CorrectionTarget)[]).every((k) => a[k] === b[k])
  )
}
function correctionReceiptMatches(
  action: ActionOutcome | null | undefined,
  request: CorrectionRequest,
  actionId?: string,
): action is ActionOutcome {
  return (
    !!action &&
    ['observed', 'dispatch_uncertain'].includes(action.state) &&
    action.run_id === request.run_id &&
    action.native_run_id === request.target.native_run_id &&
    action.assignment_id === request.assignment_id &&
    typeof action.action_id === 'string' &&
    ID.test(action.action_id) &&
    (actionId === undefined || action.action_id === actionId) &&
    !!action.target &&
    sameCorrectionTarget(action.target, request.target) &&
    typeof action.evidence_available === 'boolean' &&
    typeof action.steered === 'boolean' &&
    [
      'pending',
      'delivered',
      'acknowledged',
      'refused',
      'timed_out',
      'lost_child',
      'unknown',
    ].includes(action.outcome ?? '') &&
    (!action.steered ||
      (action.evidence_available && action.outcome === 'acknowledged'))
  )
}

export interface SessionRun {
  run_id: string
  kind: 'task' | 'issue' | 'review' | 'planning_clarification'
  attempt: number
  state: 'running' | 'exited' | 'failed' | 'stopped' | 'unknown'
  terminal: boolean
  native_run_id?: string
  snapshot_generation?: string | null
  correction_target?: CorrectionTarget | null
  correction?: {
    available: boolean
    reason: 'native_live_registry' | 'no_verified_live_native_target'
    assignments: {
      assignment_id: string
      eligible: boolean
      reason:
        | 'eligible_to_request_native_steering'
        | 'unsupported_runtime_or_role'
        | 'unverified_or_ambiguous_identity'
      identity_sha256: string | null
    }[]
  } | null
  freshness?: 'saved_snapshot' | 'refreshed'
  observed_at?: number | null
  mars_observed_at?: number | null
  enrichment_discarded?: string | null
  persistence?: {
    saved: boolean
    stage: string
    error: string
    execution_saved?: boolean
  } | null
  issue?: {
    repository: string
    number: number
    id: number
    url: string
    updated_at: string
    sha256: string
  } | null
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
  mars: {
    available: boolean
    lifecycle?: string | null
    command_exit_code?: number | null
    final_report_exists?: boolean | null
    source_report_success?: boolean | null
    runtime?: string | null
    operator_evidence?: OperatorEvidence | null
    resume_gate_denial?: CheckpointDenial | null
    supported_next_action?:
      | 'wait_for_native_status'
      | 'resume_finalization'
      | 'inspect_authenticated_checkpoint'
      | 'reconcile_external_side_effect'
      | 'inspect_final_report'
  }
}
export interface Capabilities {
  start: boolean
  cancel: boolean
  correction: boolean
  retry: boolean
  review: boolean
  publication: boolean
  questions?: boolean
  answer?: boolean
  preview?: boolean
  apply?: boolean
}
export type SessionBinding = {
  route: { kind: 'ssh' } | { kind: 'wsl'; distribution: string }
  service_id: string
}
export function validSessionBinding(value: unknown): value is SessionBinding {
  if (!value || typeof value !== 'object') return false
  const b = value as SessionBinding
  return (
    typeof b.service_id === 'string' &&
    /^s-[a-f0-9]{64}$/.test(b.service_id) &&
    !!b.route &&
    (b.route.kind === 'ssh' ||
      (b.route.kind === 'wsl' &&
        typeof b.route.distribution === 'string' &&
        b.route.distribution.length > 0 &&
        b.route.distribution.length <= 256))
  )
}
export function sameSessionBinding(
  a: SessionBinding | null,
  b: SessionBinding | null,
): boolean {
  return (
    !!a &&
    !!b &&
    a.service_id === b.service_id &&
    a.route.kind === b.route.kind &&
    (a.route.kind === 'ssh' ||
      (b.route.kind === 'wsl' && a.route.distribution === b.route.distribution))
  )
}
export interface SessionResponse {
  runs: SessionRun[]
  capabilities: Capabilities
  questions?: PlanningQuestions | null
  preview?: CandidatePreview | null
  action?: ActionOutcome | null
  next_after?: string | null
  binding?: SessionBinding | null
  route_preference_saved?: boolean
}
export interface SessionError {
  code: string
  message: string
  ambiguous: boolean
  run_id?: string | null
  persistence?: SessionRun['persistence']
}
export interface RouteHandle {
  handle: string
}
export interface RouteDiscovery {
  routes: { route: RouteHandle; label: string; setup_available?: boolean }[]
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
  binding?: SessionBinding | null,
): Promise<SessionResponse> {
  return invoke<SessionResponse>('session_request', {
    request,
    route,
    ...(binding ? { binding } : {}),
  })
}

export interface SetupRequest {
  repo: string
  github_repo: string
  mars?: string
  validation_policy?: string
  apply_branch?: string
  inbox_project_root?: string
  confirm?: string
}
export interface SetupResult {
  preview_id: string
  repo: string
  windows_repo?: string | null
  github_repo: string
  mars: string
  validation_policy?: string | null
  apply_branch?: string | null
  inbox_project_root?: string | null
  user_entry: string
  config: string
  data: string
  runtime: string
  claims: string
  writes: boolean
  prepared: boolean
  route: SessionBinding['route']
  binding: SessionBinding | null
}
export function setupSessionProject(
  request: SetupRequest,
  route: RouteHandle,
): Promise<SetupResult> {
  return invoke<SetupResult>('session_setup', { request, route })
}

export function isValidRepoPathInput(value: string): boolean {
  if (!value || value.length > 4096) return false
  for (const character of value) {
    const code = character.charCodeAt(0)
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return false
  }
  if (value.startsWith('/') && !value.startsWith('//')) return true
  const local = value.startsWith('\\\\?\\') ? value.slice(4) : value
  if (!/^[A-Za-z]:[\\/]/.test(local)) return false
  return local
    .slice(3)
    .split(/[\\/]/)
    .every((part) => part !== '.' && part !== '..')
}

export interface WslToolsStatus {
  python3: boolean
  git: boolean
  bwrap: boolean
  systemctl: boolean
  systemd_run: boolean
  loginctl: boolean
}
export interface WslMarsCandidate {
  path: string
  physical_path: string | null
  is_symlink: boolean
  trusted: boolean
  version: string | null
  source_revision: string | null
  has_supervise: boolean
  has_machine_global: boolean
  has_steer: boolean
  has_merge_preview: boolean
  compatible: boolean
}
export interface DoctorCheck {
  id: string
  status: 'PASS' | 'WARN' | 'FAIL'
  reason: string
  remedy: string
}
export interface StorageMount {
  mount_id: number
  parent_id: number
  device: string
  root: string
  mount_point: string
  filesystem: string
  mount_options: string[]
  superblock_options: string[]
}
export interface StorageLocation {
  path: string
  exists: boolean | null
  mount: StorageMount | null
  error: string | null
}
export interface StorageRootBudget {
  budget_bytes: number
  total_bytes: number | null
  used_bytes: number | null
  available_bytes: number | null
  exceeds_budget: boolean | null
  error: string | null
}
export type StorageCompleteness =
  'complete' | 'truncated' | 'permission_denied' | 'error'
export interface StorageFootprintEntry {
  location: StorageLocation
  count: number
  total_bytes: number | null
  observed_bytes_lower_bound: number
  completeness: StorageCompleteness
}
export interface StorageObservations {
  wsl_detected: boolean | null
  repository_mount: {
    repository: StorageLocation
    common_dir: StorageLocation
  } | null
  worktree_mount: {
    location: StorageLocation
    same_mount: boolean | null
    same_device: boolean | null
  } | null
  drvfs_permissions: {
    mounts: {
      mount_id: number
      metadata: boolean
      uid: string | null
      gid: string | null
      umask: string | null
      fmask: string | null
      dmask: string | null
    }[]
    modes: { path: string; mode: number | null; error: string | null }[]
  } | null
  repo_state_location:
    | (StorageLocation & {
        selection: string
        external_state_path: string | null
        authoritative_on_drvfs: boolean | null
      })
    | null
  root_budget: StorageRootBudget | null
  lingering_footprints: {
    entries: StorageFootprintEntry[]
    count: number
    total_bytes: number | null
    observed_bytes_lower_bound: number
    completeness: StorageCompleteness
    max_depth: number
    max_entries: number
  } | null
  worktree_interop: {
    linked: boolean
    links: {
      file: string
      target: string
      kind: 'relative' | 'absolute_linux' | 'foreign_platform'
      resolved: string | null
      exists: boolean
    }[]
    errors: string[]
  } | null
  build_output_location: {
    location: StorageLocation
    source: string
    consumes_root_budget: boolean | null
  } | null
}
export interface StorageReport {
  has_failures: boolean
  checks: DoctorCheck[]
  observations: StorageObservations
}
export interface WslVhdFootprint {
  distribution: string
  status: 'complete' | 'unknown'
  file_bytes: number | null
  allocated_bytes: number | null
  sparse: boolean | null
  reason: string
}
export interface LiveExecutionQualification {
  status: 'unknown'
  reason: string
}
export interface WslReadinessResult {
  /** Host prerequisites only; storage and live execution remain separate. */
  ready: boolean
  storage?: StorageReport | null
  storage_repo?: string | null
  storage_repo_windows?: string | null
  doctor_checks?: DoctorCheck[] | null
  live_execution?: LiveExecutionQualification | null
  wsl_vhd_footprint?: WslVhdFootprint | null
  /** Immediate pre-exec running-state guard; wsl.exe holds no attach lock. */
  running_state_guard?: string | null
  user: string
  uid: number
  wsl_conf_systemd: boolean
  systemd_user_manager: boolean
  linger: boolean
  runtime_dir_private: boolean
  tools: WslToolsStatus
  recommended_mars: string | null
  mars_candidates: WslMarsCandidate[]
  machine_global_tmpfs_warning: boolean
  workbench_prepared: boolean
  missing: string[]
  route: SessionBinding['route']
}
/** Read-only local WSL probe with an immediate running-state guard, not an attach lock. */
export function checkWslReadiness(
  route: RouteHandle,
  repo?: string,
): Promise<WslReadinessResult> {
  return invoke<WslReadinessResult>('session_wsl_readiness', {
    route,
    ...(repo !== undefined && isValidRepoPathInput(repo) ? { repo } : {}),
  })
}

const PENDING = 'mars.sessions.v1.pending'
const SELECTED = 'mars.sessions.v1.selected'
const ATTEMPT = 'mars.sessions.v1.attempt'
const ACTION = 'mars.sessions.v1.action'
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
  if (!validSessionBinding(p.binding))
    throw new Error('unbound pending request')
  if (
    p.command !== 'start' ||
    typeof p.request_id !== 'string' ||
    !ID.test(p.request_id)
  )
    throw new Error('invalid pending request')
  if (
    p.scope !== undefined &&
    (!p.issue || !validAnswer(p.scope as PlanningAnswer))
  )
    throw new Error('invalid pending scope')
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
        return {
          command: 'start',
          request_id: p.request_id,
          issue,
          ...(p.scope ? { scope: p.scope as PlanningAnswer } : {}),
        }
    }
  }
  throw new Error('invalid pending request')
}
/** Persist BEFORE invoking native IPC; do not rotate this key on any failure. */
export function pendingBinding(): SessionBinding | null {
  const raw = localStorage.getItem(PENDING)
  if (raw === null) return null
  const value = JSON.parse(raw) as { binding?: unknown }
  if (!validSessionBinding(value.binding))
    throw new Error('unbound pending request')
  return value.binding
}
export function savePending(
  request: StartRequest,
  binding: SessionBinding,
): void {
  if (!validSessionBinding(binding)) throw new Error('unbound pending request')
  localStorage.setItem(PENDING, JSON.stringify({ ...request, binding }))
}
export function acknowledgeStart(runId: string): void {
  rememberRun(runId)
  localStorage.removeItem(PENDING)
}
export function rememberRun(runId: string): void {
  localStorage.setItem(SELECTED, runId)
}
export function rememberAttempt(run: SessionRun): void {
  if (run.native_run_id)
    localStorage.setItem(
      ATTEMPT,
      JSON.stringify({
        run_id: run.run_id,
        attempt: run.attempt,
        native_run_id: run.native_run_id,
        ...(run.issue ? { issue: run.issue } : {}),
      }),
    )
}
export function sameIssueSnapshot(
  expected: NonNullable<SessionRun['issue']>,
  actual: SessionRun['issue'],
): boolean {
  return (
    !!actual &&
    (
      ['repository', 'number', 'id', 'url', 'updated_at', 'sha256'] as const
    ).every((key) => expected[key] === actual[key])
  )
}
export function rememberedAttempt(): Pick<
  SessionRun,
  'run_id' | 'attempt' | 'native_run_id' | 'issue'
> | null {
  const raw = localStorage.getItem(ATTEMPT)
  if (!raw) return null
  const p = JSON.parse(raw) as SessionRun
  if (
    !RUN_ID.test(p.run_id) ||
    !p.native_run_id ||
    !RUN_ID.test(p.native_run_id) ||
    !Number.isInteger(p.attempt) ||
    p.attempt < 1 ||
    (p.issue != null &&
      (typeof p.issue.repository !== 'string' ||
        typeof p.issue.sha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(p.issue.sha256) ||
        !Number.isSafeInteger(p.issue.id) ||
        p.issue.id <= 0 ||
        !validIssue({
          owner: p.issue.repository.split('/')[0] ?? '',
          repo: p.issue.repository.split('/')[1] ?? '',
          number: p.issue.number,
        }) ||
        p.issue.repository.split('/').length !== 2 ||
        p.issue.url !==
          `https://github.com/${p.issue.repository}/issues/${p.issue.number}`))
  )
    throw new Error('invalid attempt')
  return {
    run_id: p.run_id,
    attempt: p.attempt,
    native_run_id: p.native_run_id,
    ...(p.issue ? { issue: p.issue } : {}),
  }
}
// A journal entry prevents remount/reconnect from replaying a mutation. It stores
// identity only for older actions. Correction recovery also retains the exact
// payload and service binding: replay must reconcile the original target.
export function actionSubmitted(identity: string): boolean {
  const ids: unknown = JSON.parse(
    localStorage.getItem(`${ACTION}.sent`) ?? '[]',
  )
  if (
    !Array.isArray(ids) ||
    ids.length > 256 ||
    !ids.every((s) => typeof s === 'string')
  )
    throw new Error('invalid action identities')
  return ids.includes(identity)
}
export function saveAction(
  request: MutationRequest,
  identity: string,
  binding?: SessionBinding | null,
): void {
  if (
    request.command === 'correction' &&
    (!validCorrection(request) || !validSessionBinding(binding))
  )
    throw new Error('unbound correction')
  const ids: string[] = JSON.parse(
    localStorage.getItem(`${ACTION}.sent`) ?? '[]',
  ) as string[]
  if (actionSubmitted(identity) || ids.length >= 256)
    throw new Error('action already submitted or journal full')
  localStorage.setItem(`${ACTION}.sent`, JSON.stringify([...ids, identity]))
  localStorage.setItem(
    ACTION,
    JSON.stringify({
      command: request.command,
      request_id: request.request_id,
      run_id: 'run_id' in request ? request.run_id : null,
      resolved: false,
      ...(request.command === 'correction'
        ? { correction: { request, binding } }
        : {}),
    }),
  )
}
export function readAction(): {
  command: string
  request_id: string
  run_id: string
  resolved: boolean
  correction?: {
    request: CorrectionRequest
    binding: SessionBinding
    action_id?: string
  }
} | null {
  actionSubmitted('') // Validate the bounded identity journal before allowing new work.
  const raw = localStorage.getItem(ACTION)
  if (!raw) return null
  const p = JSON.parse(raw) as Record<string, unknown>
  if (
    typeof p.command !== 'string' ||
    !['answer', 'correction', 'review', 'retry', 'apply'].includes(p.command) ||
    typeof p.request_id !== 'string' ||
    !ID.test(p.request_id) ||
    typeof p.run_id !== 'string' ||
    !RUN_ID.test(p.run_id) ||
    typeof p.resolved !== 'boolean'
  )
    throw new Error('invalid action journal')
  if (p.correction !== undefined) {
    const c = p.correction as {
      request: CorrectionRequest
      binding: SessionBinding
      action_id?: string
    }
    if (
      p.command !== 'correction' ||
      !c ||
      !validSessionBinding(c.binding) ||
      !validCorrection(c.request) ||
      (c.action_id !== undefined &&
        (typeof c.action_id !== 'string' || !ID.test(c.action_id))) ||
      c.request.request_id !== p.request_id ||
      c.request.run_id !== p.run_id
    )
      throw new Error('invalid correction recovery')
  }
  return p as ReturnType<typeof readAction>
}
// Only a receipt for the saved original can update its recovery state. Remember
// the native action ID even when delivery has not yet established acceptance.
export function recordCorrectionReceipt(
  request: CorrectionRequest,
  action: ActionOutcome | null | undefined,
): boolean {
  const p = readAction()
  const c = p?.correction
  if (
    !p ||
    !c ||
    p.resolved ||
    c.request.request_id !== request.request_id ||
    c.request.run_id !== request.run_id ||
    c.request.assignment_id !== request.assignment_id ||
    c.request.text !== request.text ||
    !sameCorrectionTarget(c.request.target, request.target) ||
    !correctionReceiptMatches(action, request, c.action_id)
  )
    return false
  localStorage.setItem(
    ACTION,
    JSON.stringify({
      ...p,
      resolved: correctionSettled(action, request, c.action_id),
      correction: { ...c, action_id: action.action_id },
    }),
  )
  return true
}
export function resolveAction(): void {
  const p = readAction()
  if (p) localStorage.setItem(ACTION, JSON.stringify({ ...p, resolved: true }))
}
export function validAnswer(answer: PlanningAnswer): boolean {
  return (
    !!answer &&
    answer.confirmed === true &&
    Array.isArray(answer.paths) &&
    typeof answer.task === 'string' &&
    typeof answer.verification_target === 'string' &&
    validTask(answer.task) &&
    new TextEncoder().encode(answer.task).length <= 4096 &&
    Array.from(answer.task).every(
      (c) => c.charCodeAt(0) >= 32 || c === '\n' || c === '\t',
    ) &&
    answer.paths.length >= 1 &&
    answer.paths.length <= 16 &&
    new Set(answer.paths).size === answer.paths.length &&
    answer.paths.includes(answer.verification_target) &&
    answer.paths.every(
      (p) =>
        typeof p === 'string' &&
        /^[A-Za-z0-9_][A-Za-z0-9_./-]{0,1023}$/.test(p) &&
        p
          .split('/')
          .every((s) => !['', '.', '..', '.git', '.mars', '.maco'].includes(s)),
    )
  )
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
