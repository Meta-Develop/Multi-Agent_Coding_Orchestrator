import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import Sessions from './Sessions'
import SessionsSetup from './SessionsSetup'
import {
  isValidRepoPathInput,
  savePending,
  type SetupRequest,
  type SetupResult,
  type StorageReport,
  type WslMacoCandidate,
  type WslReadinessResult,
} from '@/lib/sessions'

const repoLabel = 'Existing repository path (Linux or local Windows drive)'
const route = { handle: 'installed-wsl' }
const binding = {
  route: { kind: 'wsl' as const, distribution: 'Chosen Linux' },
  service_id: 's-' + 'b'.repeat(64),
}
const preview: SetupResult = {
  preview_id: 'prepare-' + 'a'.repeat(64),
  repo: '/home/operator/project with spaces',
  github_repo: 'Example/Project',
  maco: '/usr/local/bin/maco',
  user_entry: '/home/operator/.local/share/maco/workbench/entry.pyz',
  config: '/home/operator/.local/share/maco/workbench/machine-global.json',
  data: '/home/operator/.local/share/maco/workbench',
  runtime: '/home/operator/runtime',
  claims: '/home/operator/claims',
  writes: false,
  prepared: false,
  route: binding.route,
  binding: null,
}
const physicalMaco =
  '/nix/store/0m52cdh04q0gaihym0h26bmr6c6b7lqm-maco-0.3.0/bin/maco'
const revision = 'e026d157' + '0'.repeat(32)
const detectedMaco: WslMacoCandidate = {
  path: '/home/operator/.local/bin/maco',
  physical_path: physicalMaco,
  is_symlink: true,
  trusted: true,
  version: 'maco 0.3.0',
  source_revision: revision,
  has_supervise: true,
  has_machine_global: true,
  has_steer: true,
  has_merge_preview: true,
  compatible: true,
}
const readyHost: WslReadinessResult = {
  ready: true,
  user: 'operator',
  uid: 1000,
  wsl_conf_systemd: true,
  systemd_user_manager: true,
  linger: true,
  runtime_dir_private: true,
  tools: {
    python3: true,
    git: true,
    bwrap: true,
    systemctl: true,
    systemd_run: true,
    loginctl: true,
  },
  recommended_maco: physicalMaco,
  maco_candidates: [detectedMaco],
  machine_global_tmpfs_warning: false,
  workbench_prepared: false,
  missing: [],
  route: binding.route,
}
let wrong = false
let selected: Partial<SetupResult> = {}
let readiness: WslReadinessResult | { error: unknown } = readyHost
beforeEach(() => {
  localStorage.clear()
  wrong = false
  selected = {}
  readiness = readyHost
  vi.mocked(invoke).mockReset()
  vi.mocked(invoke).mockImplementation(async (name, args) => {
    if (name === 'session_routes')
      return {
        routes: [
          { route, label: 'Local WSL · Chosen Linux', setup_available: true },
          {
            route: { handle: 'other-wsl' },
            label: 'Local WSL · Other Linux',
            setup_available: true,
          },
        ],
        selected: null,
        local: 'available',
        remote: 'unavailable',
      }
    if (name === 'session_setup') {
      const request = (args as { request: SetupRequest }).request
      if (wrong)
        throw {
          code: 'repository_mismatch',
          message: 'Select the exact existing Git worktree root.',
          ambiguous: false,
        }
      return request.confirm
        ? { ...preview, ...selected, prepared: true, writes: true, binding }
        : { ...preview, ...selected }
    }
    if (name === 'session_wsl_readiness') {
      if ('error' in readiness) throw readiness.error
      return readiness
    }
    if (name === 'session_request')
      return {
        runs: [],
        capabilities: { start: true, cancel: true, publication: false },
        binding,
      }
    throw new Error('Unexpected fixture command')
  })
})
async function fill() {
  const user = userEvent.setup()
  await screen.findByRole('option', { name: 'Local WSL · Chosen Linux' })
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Session route' }),
    route.handle,
  )
  await user.type(screen.getByLabelText(repoLabel), preview.repo)
  await user.type(
    screen.getByLabelText('Exact GitHub owner/repository'),
    preview.github_repo,
  )
  return user
}
it.each([String.raw`I:\projects\project`, String.raw`\\?\I:\projects\project`])(
  'previews and checks a local Windows path %s, then confirms its Linux coordinate',
  async (windows) => {
    const canonicalLinux = '/mnt/i/projects/project'
    const canonicalWindows = String.raw`I:\projects\project`
    selected = { repo: canonicalLinux, windows_repo: canonicalWindows }
    readiness = {
      ...readyHost,
      storage_repo: canonicalLinux,
      storage_repo_windows: canonicalWindows,
    }
    render(
      <SessionsSetup
        route={route}
        label="Selected WSL route"
        disabled={false}
        perform={async (action) => action()}
        onPrepared={async () => {}}
      />,
    )
    const user = userEvent.setup()
    await user.type(screen.getByLabelText(repoLabel), windows)
    await user.type(
      screen.getByLabelText('Exact GitHub owner/repository'),
      preview.github_repo,
    )
    const button = screen.getByRole('button', { name: 'Preview project setup' })
    expect(button).toBeEnabled()
    await user.click(
      screen.getByRole('button', { name: 'Check WSL readiness' }),
    )
    const storage = await screen.findByRole('region', {
      name: 'Storage-policy compliance',
    })
    expect(storage).toHaveTextContent(canonicalLinux)
    expect(storage).toHaveTextContent(`Windows path: ${canonicalWindows}`)
    expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', {
      route,
      repo: windows,
    })
    await user.click(button)
    const region = await screen.findByRole('region', {
      name: 'Project setup preview',
    })
    expect(region).toHaveTextContent(`Repository: ${canonicalLinux}`)
    expect(region).toHaveTextContent(
      `Windows repository path: ${canonicalWindows}`,
    )
    expect(invoke).toHaveBeenLastCalledWith('session_setup', {
      route,
      request: { repo: windows, github_repo: preview.github_repo },
    })
    await user.click(
      screen.getByRole('button', { name: 'Confirm project setup' }),
    )
    await screen.findByText(
      'Project prepared; sessions loaded from its verified service.',
    )
    expect(invoke).toHaveBeenLastCalledWith('session_setup', {
      route,
      request: {
        repo: canonicalLinux,
        github_repo: preview.github_repo,
        maco: preview.maco,
        confirm: preview.preview_id,
      },
    })
  },
)
it('disables UNC preview and omits the network path from readiness', async () => {
  render(
    <SessionsSetup
      route={route}
      label="Selected WSL route"
      disabled={false}
      perform={async (action) => action()}
      onPrepared={async () => {}}
    />,
  )
  const user = userEvent.setup()
  await user.type(
    screen.getByLabelText(repoLabel),
    String.raw`\\server\share\repo`,
  )
  await user.type(
    screen.getByLabelText('Exact GitHub owner/repository'),
    preview.github_repo,
  )
  expect(
    screen.getByRole('button', { name: 'Preview project setup' }),
  ).toBeDisabled()
  await user.click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  await screen.findByRole('region', { name: 'WSL readiness' })
  expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', { route })
  expect(calls('session_setup')).toHaveLength(0)
})
it.each([
  '/',
  '/repo with spaces',
  '/repo/../project',
  String.raw`I:\projects\project`,
  'i:/projects/project',
  String.raw`\\?\I:\projects\project`,
  String.raw`I:\作業\プロジェクト`,
])('accepts repository input %s', (value) => {
  expect(isValidRepoPathInput(value)).toBe(true)
})
it.each([
  '',
  'relative',
  'I:relative',
  String.raw`I:\repo\..\project`,
  String.raw`I:\.\repo`,
  String.raw`\\server\share\repo`,
  '//server/share/repo',
  String.raw`\\?\UNC\server\share`,
  String.raw`\\.\disk`,
  String.raw`\\?\Volume{123}\repo`,
  'file://server/repo',
  '/repo\0',
  '/repo\r\n',
  '/repo\u0085',
  '/' + 'x'.repeat(4096),
])('rejects invalid repository input %s', (value) => {
  expect(isValidRepoPathInput(value)).toBe(false)
})
it('previews without dispatch and explicitly confirms before first bound list; repeat keeps the same identity', async () => {
  render(<Sessions />)
  const user = await fill()
  expect(invoke).toHaveBeenCalledTimes(1)
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByRole('region', { name: 'Project setup preview' })
  expect(invoke).toHaveBeenLastCalledWith('session_setup', {
    route,
    request: { repo: preview.repo, github_repo: preview.github_repo },
  })
  expect(
    vi.mocked(invoke).mock.calls.some(([name]) => name === 'session_request'),
  ).toBe(false)
  const confirm = screen.getByRole('button', { name: 'Confirm project setup' })
  await user.click(confirm)
  await screen.findByText(
    'Project prepared; sessions loaded from its verified service.',
  )
  expect(invoke).toHaveBeenLastCalledWith('session_request', {
    route,
    binding,
    request: { command: 'list', limit: 100 },
  })
  await user.click(confirm)
  await waitFor(() =>
    expect(
      vi.mocked(invoke).mock.calls.filter(([name]) => name === 'session_setup'),
    ).toHaveLength(3),
  )
  const confirmations = vi
    .mocked(invoke)
    .mock.calls.filter(
      ([name, args]) =>
        name === 'session_setup' &&
        !!(args as { request: { confirm?: string } }).request.confirm,
    )
  const [firstConfirmation, secondConfirmation] = confirmations
  if (!firstConfirmation || !secondConfirmation)
    throw new Error('Expected two setup confirmations')
  expect(firstConfirmation).toEqual(secondConfirmation)
  expect(
    vi
      .mocked(invoke)
      .mock.calls.filter(([name]) => name === 'session_request')
      .every(
        ([, args]) =>
          (args as { request: { command: string } }).request.command === 'list',
      ),
  ).toBe(true)
})
it('requires another preview after project edits or route changes, and refuses mismatched workspace', async () => {
  render(<Sessions />)
  const user = await fill()
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByRole('region', { name: 'Project setup preview' })
  await user.type(screen.getByLabelText(repoLabel), '/other')
  expect(
    screen.queryByRole('button', { name: 'Confirm project setup' }),
  ).not.toBeInTheDocument()
  wrong = true
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByText(/Select the exact existing Git worktree root/)
  expect(
    vi.mocked(invoke).mock.calls.some(([name]) => name === 'session_request'),
  ).toBe(false)
  await user.selectOptions(
    screen.getByRole('combobox', { name: 'Session route' }),
    'other-wsl',
  )
  expect(screen.getByLabelText(repoLabel)).toHaveValue('')
})
it('reviews explicit installed executable and authorization scopes and confirms those exact choices', async () => {
  selected = {
    maco: '/nix/store/existing/bin/maco',
    validation_policy: '/home/operator/policies/validation.json',
    apply_branch: 'workbench/integration',
    inbox_project_root: 'C:\\Projects\\Project',
  }
  render(<Sessions />)
  const user = await fill()
  for (const [label, key] of [
    ['Installed MARS executable (optional)', 'maco'],
    ['Trusted validation policy path (optional)', 'validation_policy'],
    ['Authorized apply target (optional)', 'apply_branch'],
    ['Windows Inbox repository coordinate (optional)', 'inbox_project_root'],
  ] as const) {
    await user.type(screen.getByLabelText(label), selected[key]!)
  }
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByRole('region', { name: 'Project setup preview' })
  expect(invoke).toHaveBeenLastCalledWith('session_setup', {
    route,
    request: {
      repo: preview.repo,
      github_repo: preview.github_repo,
      ...selected,
    },
  })
  for (const value of Object.values(selected))
    expect(screen.getByText(value as string)).toBeInTheDocument()
  await user.click(
    screen.getByRole('button', { name: 'Confirm project setup' }),
  )
  await screen.findByText(
    'Project prepared; sessions loaded from its verified service.',
  )
  expect(invoke).toHaveBeenCalledWith('session_setup', {
    route,
    request: {
      repo: preview.repo,
      github_repo: preview.github_repo,
      ...selected,
      confirm: preview.preview_id,
    },
  })
  await user.type(
    screen.getByLabelText('Authorized apply target (optional)'),
    'changed',
  )
  expect(
    screen.queryByRole('button', { name: 'Confirm project setup' }),
  ).not.toBeInTheDocument()
})
it('shows previous optional bindings in preview and carries them into confirmation', async () => {
  selected = {
    apply_branch: 'workbench/previous',
    inbox_project_root: 'D:\\Old Project',
  }
  render(<Sessions />)
  const user = await fill()
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByText('workbench/previous')
  await user.click(
    screen.getByRole('button', { name: 'Confirm project setup' }),
  )
  await screen.findByText(
    'Project prepared; sessions loaded from its verified service.',
  )
  expect(invoke).toHaveBeenCalledWith('session_setup', {
    route,
    request: {
      repo: preview.repo,
      github_repo: preview.github_repo,
      maco: preview.maco,
      ...selected,
      confirm: preview.preview_id,
    },
  })
})
it('preserves unresolved start recovery and prevents setup from changing its installation', async () => {
  savePending(
    { command: 'start', request_id: 'keep-original', task: 'Original task' },
    binding,
  )
  const before = localStorage.getItem('maco.sessions.v1.pending')
  render(<Sessions />)
  await screen.findByRole('option', { name: 'Local WSL · Chosen Linux' })
  await userEvent
    .setup()
    .selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      route.handle,
    )
  expect(
    screen.getByRole('button', { name: 'Preview project setup' }),
  ).toBeDisabled()
  expect(localStorage.getItem('maco.sessions.v1.pending')).toBe(before)
  expect(
    vi.mocked(invoke).mock.calls.some(([name]) => name === 'session_setup'),
  ).toBe(false)
})

function calls(command: string) {
  return vi.mocked(invoke).mock.calls.filter(([name]) => name === command)
}
it('checks WSL readiness only on explicit click and fills the detected physical MARS path without submitting', async () => {
  render(<Sessions />)
  const user = await fill()
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByRole('region', { name: 'Project setup preview' })
  expect(calls('session_wsl_readiness')).toHaveLength(0)
  await user.click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  const region = await screen.findByRole('region', { name: 'WSL readiness' })
  expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', {
    route,
    repo: preview.repo,
  })
  expect(within(region).getByText('Ready')).toBeInTheDocument()
  const checklist = within(region).getByRole('list', {
    name: 'Readiness checklist',
  })
  const items = within(checklist).getAllByRole('listitem')
  expect(items.length).toBeGreaterThanOrEqual(10)
  for (const item of items) expect(item).toHaveTextContent(/: OK$/)
  for (const name of ['systemd', 'Linger', 'bwrap', 'loginctl'])
    expect(checklist).toHaveTextContent(name)
  expect(within(region).getByText(physicalMaco)).toBeInTheDocument()
  expect(within(region).getByText(revision)).toBeInTheDocument()
  expect(
    within(region).getByText('Compatible · steer · merge preview'),
  ).toBeInTheDocument()
  expect(
    within(region).queryByLabelText(/One-shot host setup command/),
  ).not.toBeInTheDocument()
  expect(within(region).queryByText(/tmpfs/)).not.toBeInTheDocument()
  const setupCalls = calls('session_setup').length
  await user.click(
    within(region).getByRole('button', { name: 'Use detected MARS path' }),
  )
  expect(
    screen.getByLabelText('Installed MARS executable (optional)'),
  ).toHaveValue(physicalMaco)
  // The stale preview is discarded and nothing is submitted automatically.
  expect(
    screen.queryByRole('region', { name: 'Project setup preview' }),
  ).not.toBeInTheDocument()
  expect(calls('session_setup')).toHaveLength(setupCalls)
  expect(calls('session_wsl_readiness')).toHaveLength(1)
  expect(calls('session_request')).toHaveLength(0)
  await user.click(
    screen.getByRole('button', { name: 'Preview project setup' }),
  )
  await screen.findByRole('region', { name: 'Project setup preview' })
  expect(invoke).toHaveBeenLastCalledWith('session_setup', {
    route,
    request: {
      repo: preview.repo,
      github_repo: preview.github_repo,
      maco: physicalMaco,
    },
  })
})
it('shows setup required with the host setup command, missing bwrap and the tmpfs state-root notice', async () => {
  readiness = {
    ...readyHost,
    ready: false,
    linger: false,
    tools: { ...readyHost.tools, bwrap: false },
    recommended_maco: null,
    maco_candidates: [
      {
        ...detectedMaco,
        has_steer: false,
        compatible: false,
      },
    ],
    machine_global_tmpfs_warning: true,
    missing: ['linger', 'bwrap', 'maco'],
  }
  render(<Sessions />)
  const user = await fill()
  await user.click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  const region = await screen.findByRole('region', { name: 'WSL readiness' })
  expect(within(region).getByText('Setup required')).toBeInTheDocument()
  const checklist = within(region).getByRole('list', {
    name: 'Readiness checklist',
  })
  const item = (name: string) =>
    within(checklist)
      .getAllByRole('listitem')
      .find((li) => li.textContent?.includes(` ${name}:`))
  expect(item('bwrap')).toHaveTextContent('bwrap: Missing')
  expect(item('Linger')).toHaveTextContent('Linger: Missing')
  expect(item('Compatible installed MARS')).toHaveTextContent('Missing')
  expect(item('systemd enabled in /etc/wsl.conf')).toHaveTextContent(': OK')
  expect(item('git')).toHaveTextContent('git: OK')
  expect(within(region).getByText(/state root is on tmpfs/)).toBeInTheDocument()
  expect(
    within(region).getByText(/No compatible installed MARS/),
  ).toHaveTextContent('(1 inspected)')
  expect(
    within(region).queryByRole('button', { name: 'Use detected MARS path' }),
  ).not.toBeInTheDocument()
  const command = within(region).getByLabelText(
    /One-shot host setup command.*portable Windows bundle folder containing the executable and mars-wsl-setup.ps1/,
  )
  expect(command).toHaveValue(
    String.raw`.\mars-wsl-setup.ps1 -Distro 'Chosen Linux' -Apply`,
  )
  expect(command).toHaveAttribute('readonly')
  expect(
    screen.getByLabelText('Installed MARS executable (optional)'),
  ).toHaveValue('')
  expect(calls('session_setup')).toHaveLength(0)
})
it.each<{
  name: string
  nativeRoute: WslReadinessResult['route']
  command: string
}>([
  {
    name: 'a distribution containing an apostrophe',
    nativeRoute: { kind: 'wsl', distribution: "O'Brien Linux" },
    command: String.raw`.\mars-wsl-setup.ps1 -Distro 'O''Brien Linux' -Apply`,
  },
  {
    name: 'an empty distribution',
    nativeRoute: { kind: 'wsl', distribution: '' },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  },
  {
    name: 'a distribution containing a control character',
    nativeRoute: { kind: 'wsl', distribution: 'Chosen\nLinux' },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  },
  {
    name: 'a distribution containing DEL',
    nativeRoute: { kind: 'wsl', distribution: 'Chosen\u007fLinux' },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  },
  ...[
    ...Array.from({ length: 0x20 }, (_, index) => index),
    ...Array.from({ length: 0x21 }, (_, index) => 0x7f + index),
    0x2028,
    0x2029,
  ].map((codePoint) => ({
    name: `a distribution containing U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`,
    nativeRoute: {
      kind: 'wsl' as const,
      distribution: `Chosen${String.fromCodePoint(codePoint)}Linux`,
    },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  })),
  ...[0x2018, 0x2019, 0x201a, 0x201b].map((codePoint) => ({
    name: `a quote-injection payload containing U+${codePoint.toString(16).toUpperCase()}`,
    nativeRoute: {
      kind: 'wsl' as const,
      distribution: `Ubuntu${String.fromCodePoint(codePoint)}; Write-Output PWNED; #`,
    },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  })),
  ...[0x2032, 0x2035, 0xff07].map((codePoint) => ({
    name: `a distribution containing literal U+${codePoint.toString(16).toUpperCase()}`,
    nativeRoute: {
      kind: 'wsl' as const,
      distribution: `Chosen${String.fromCodePoint(codePoint)}Linux`,
    },
    command: String.raw`.\mars-wsl-setup.ps1 -Distro 'Chosen${String.fromCodePoint(codePoint)}Linux' -Apply`,
  })),
  {
    name: 'an SSH route',
    nativeRoute: { kind: 'ssh' },
    command: String.raw`.\mars-wsl-setup.ps1 -Apply`,
  },
])(
  'uses the verified readiness route for the host setup command with $name',
  async ({ nativeRoute, command }) => {
    readiness = { ...readyHost, ready: false, route: nativeRoute }
    render(
      <SessionsSetup
        route={route}
        label="Selected WSL route"
        disabled={false}
        perform={async (action) => action()}
        onPrepared={async () => {}}
      />,
    )
    await userEvent
      .setup()
      .click(screen.getByRole('button', { name: 'Check WSL readiness' }))
    const region = await screen.findByRole('region', { name: 'WSL readiness' })
    expect(
      within(region).getByLabelText(/One-shot host setup command/),
    ).toHaveValue(command)
    expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', { route })
    expect(calls('session_setup')).toHaveLength(0)
  },
)
it('renders readiness refusals as fixed guidance without a summary', async () => {
  readiness = {
    error: {
      code: 'operator_required',
      message:
        'Check readiness as the existing non-root Linux user of the chosen WSL distribution.',
      ambiguous: false,
    },
  }
  render(<Sessions />)
  const user = await fill()
  await user.click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  await screen.findByText(/existing non-root Linux user/)
  expect(
    screen.queryByRole('region', { name: 'WSL readiness' }),
  ).not.toBeInTheDocument()
})
it('never checks readiness on mount and keeps the check disabled with unresolved start recovery', async () => {
  savePending(
    { command: 'start', request_id: 'keep-original', task: 'Original task' },
    binding,
  )
  render(<Sessions />)
  await screen.findByRole('option', { name: 'Local WSL · Chosen Linux' })
  await userEvent
    .setup()
    .selectOptions(
      screen.getByRole('combobox', { name: 'Session route' }),
      route.handle,
    )
  expect(
    screen.getByRole('button', { name: 'Check WSL readiness' }),
  ).toBeDisabled()
  expect(calls('session_wsl_readiness')).toHaveLength(0)
})

const storageV2: StorageReport = {
  has_failures: true,
  checks: [
    {
      id: 'drvfs_permissions',
      status: 'FAIL',
      reason: 'DrvFs metadata is disabled',
      remedy: 'Review the selected mount configuration',
    },
    {
      id: 'wsl_root_budget',
      status: 'PASS',
      reason: 'Guest usage is within budget',
      remedy: 'none',
    },
  ],
  observations: {
    wsl_detected: true,
    repository_mount: null,
    worktree_mount: null,
    drvfs_permissions: {
      mounts: [
        {
          mount_id: 12,
          metadata: false,
          uid: '1000',
          gid: '1000',
          umask: null,
          fmask: null,
          dmask: null,
        },
      ],
      modes: [],
    },
    repo_state_location: null,
    root_budget: {
      budget_bytes: 5 * 1024 ** 3,
      total_bytes: null,
      used_bytes: 2 * 1024 ** 3,
      available_bytes: null,
      exceeds_budget: false,
      error: null,
    },
    lingering_footprints: null,
    worktree_interop: null,
    build_output_location: null,
  },
}

function completeStorageV2(): StorageReport {
  const location = {
    path: '/workspace/project',
    exists: true,
    mount: {
      mount_id: 1,
      parent_id: 0,
      device: '0:1',
      root: '/',
      mount_point: '/',
      filesystem: 'ext4',
      mount_options: ['rw'],
      superblock_options: [],
    },
    error: null,
  }
  return {
    has_failures: false,
    checks: [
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
    ].map((id) => ({
      id,
      status: 'PASS' as const,
      reason: 'Observed',
      remedy: 'none',
    })),
    observations: {
      wsl_detected: true,
      repository_mount: { repository: location, common_dir: location },
      worktree_mount: { location, same_mount: true, same_device: true },
      drvfs_permissions: { mounts: [], modes: [] },
      repo_state_location: {
        ...location,
        selection: 'external',
        external_state_path: '/workspace/state',
        authoritative_on_drvfs: false,
      },
      root_budget: {
        budget_bytes: 5 * 1024 ** 3,
        total_bytes: 10 * 1024 ** 3,
        used_bytes: 2 * 1024 ** 3,
        available_bytes: 8 * 1024 ** 3,
        exceeds_budget: false,
        error: null,
      },
      lingering_footprints: {
        entries: [],
        count: 0,
        total_bytes: 0,
        observed_bytes_lower_bound: 0,
        completeness: 'complete',
        max_depth: 6,
        max_entries: 4096,
      },
      worktree_interop: { linked: false, links: [], errors: [] },
      build_output_location: {
        location,
        source: 'environment',
        consumes_root_budget: false,
      },
    },
  }
}

it('reports passed storage only with all ten checks and complete v2 observations', async () => {
  readiness = { ...readyHost, storage: completeStorageV2() }
  const region = await inspectReadiness()
  const storage = within(region).getByRole('region', {
    name: 'Storage-policy compliance',
  })
  expect(storage).toHaveTextContent('Storage checks passed')
})

it.each([
  'one passing check',
  'no checks',
  'missing checks',
  'duplicate check',
  'unknown check',
  'warning',
  'failure despite false summary',
  'missing observations',
  'empty observations',
  'missing observation',
  'unknown observation',
  'unknown root usage',
  'contradictory root budget',
  'truncated footprints',
])('keeps %s storage evidence unknown', async (condition) => {
  const storage = completeStorageV2()
  const firstCheck = storage.checks[0]
  if (!firstCheck) throw new Error('Expected a storage check in the fixture')
  if (condition === 'one passing check')
    storage.checks = storage.checks.slice(0, 1)
  if (condition === 'no checks') storage.checks = []
  if (condition === 'missing checks') {
    delete (storage as Partial<StorageReport>).checks
  }
  if (condition === 'duplicate check') storage.checks[1] = firstCheck
  if (condition === 'unknown check') firstCheck.id = 'future_check'
  if (condition === 'warning') firstCheck.status = 'WARN'
  if (condition === 'failure despite false summary') {
    firstCheck.status = 'FAIL'
  }
  if (condition === 'missing observations') {
    delete (storage as Partial<StorageReport>).observations
  }
  if (condition === 'empty observations') {
    storage.observations = {} as StorageReport['observations']
  }
  if (condition === 'missing observation') {
    const observations: Partial<StorageReport['observations']> =
      storage.observations
    delete observations.repository_mount
  }
  if (condition === 'unknown observation') {
    storage.observations.repository_mount = null
  }
  if (condition === 'unknown root usage') {
    storage.observations.root_budget!.used_bytes = null
  }
  if (condition === 'contradictory root budget') {
    storage.observations.root_budget!.exceeds_budget = true
  }
  if (condition === 'truncated footprints') {
    storage.observations.lingering_footprints!.completeness = 'truncated'
  }
  readiness = { ...readyHost, storage }
  const region = await inspectReadiness()
  const compliance = within(region).getByRole('region', {
    name: 'Storage-policy compliance',
  })
  expect(compliance).toHaveTextContent(
    'Storage-policy compliance unknown or incomplete',
  )
  expect(compliance).not.toHaveTextContent('Storage checks passed')
})

async function inspectReadiness() {
  render(
    <SessionsSetup
      route={route}
      label="Selected WSL route"
      disabled={false}
      perform={async (action) => action()}
      onPrepared={async () => {}}
    />,
  )
  expect(calls('session_wsl_readiness')).toHaveLength(0)
  await userEvent
    .setup()
    .click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  return screen.findByRole('region', { name: 'WSL readiness' })
}
it('keeps schema v2 storage failures separate from ready host prerequisites and unknown live qualification', async () => {
  readiness = {
    ...readyHost,
    storage: storageV2,
    storage_repo: '/workspace/project',
    doctor_checks: [
      {
        id: 'delegated_cgroup',
        status: 'FAIL',
        reason: 'No delegated controls observed',
        remedy: 'Qualify separately',
      },
    ],
    live_execution: { status: 'unknown', reason: 'No live workload executed' },
    wsl_vhd_footprint: {
      distribution: 'Chosen Linux',
      status: 'complete',
      file_bytes: 12 * 1024 ** 3,
      allocated_bytes: 8 * 1024 ** 3,
      sparse: true,
      reason: 'Selected registered VHD inspected read-only',
    },
  }
  const region = await inspectReadiness()
  const host = within(region).getByRole('region', {
    name: 'Host prerequisites',
  })
  expect(within(host).getByText('Ready')).toBeInTheDocument()
  expect(host).not.toHaveTextContent('Storage-policy failures')
  const storage = within(region).getByRole('region', {
    name: 'Storage-policy compliance',
  })
  expect(storage).toHaveTextContent('Storage-policy failures reported')
  expect(storage).toHaveTextContent('DrvFs metadata is disabled')
  expect(storage).toHaveTextContent('Review the selected mount configuration')
  expect(storage).toHaveTextContent(
    'Storage observation scope: /workspace/project',
  )
  expect(within(storage).getByText(/2,147,483,648 bytes/)).toHaveTextContent(
    '5,368,709,120 bytes (5.00 GiB)',
  )
  expect(
    within(storage).getByText('12,884,901,888 bytes (12.00 GiB)'),
  ).toBeInTheDocument()
  expect(
    within(storage).getByText('8,589,934,592 bytes (8.00 GiB)'),
  ).toBeInTheDocument()
  const live = within(region).getByRole('region', {
    name: 'Live execution qualification',
  })
  expect(live).toHaveTextContent('Unknown: No live workload executed')
  expect(live).toHaveTextContent(
    'does not establish delegated cgroup qualification',
  )
  expect(live).toHaveTextContent('delegated_cgroup: FAIL')
  expect(vi.mocked(invoke).mock.calls.map(([name]) => name)).toEqual([
    'session_wsl_readiness',
  ])
})
it('accepts a v1 binary without storage and reports unknown observations without qualifying execution', async () => {
  const region = await inspectReadiness()
  expect(
    within(region).getByRole('region', { name: 'Host prerequisites' }),
  ).toHaveTextContent('Ready')
  const storage = within(region).getByRole('region', {
    name: 'Storage-policy compliance',
  })
  expect(storage).toHaveTextContent('Unknown: storage not reported by binary')
  expect(storage).toHaveTextContent('5 GiB policy budget (usage unknown)')
  expect(storage).toHaveTextContent(
    'Not reported for the selected distribution',
  )
  expect(storage).not.toHaveTextContent(/\b0 bytes\b/)
  expect(
    within(region).getByRole('region', {
      name: 'Live execution qualification',
    }),
  ).toHaveTextContent('Unknown: Not qualified by this read-only check')
  expect(calls('session_setup')).toHaveLength(0)
  expect(calls('session_request')).toHaveLength(0)
})
it.each([
  {
    status: 'unknown' as const,
    file_bytes: null,
    allocated_bytes: null,
    reason: 'VHD file is missing or inaccessible',
  },
  {
    status: 'unknown' as const,
    file_bytes: 7 * 1024 ** 3,
    allocated_bytes: null,
    reason: 'Allocated size is unavailable',
  },
])(
  'keeps missing or partial VHD observations unknown: $reason',
  async (observation) => {
    readiness = {
      ...readyHost,
      storage: {
        ...storageV2,
        has_failures: false,
        checks: [
          {
            id: 'wsl_root_budget',
            status: 'WARN',
            reason: 'Usage unavailable',
            remedy: 'Inspect separately',
          },
        ],
      },
      wsl_vhd_footprint: {
        distribution: 'Chosen Linux',
        sparse: null,
        ...observation,
      },
    }
    const region = await inspectReadiness()
    const storage = within(region).getByRole('region', {
      name: 'Storage-policy compliance',
    })
    expect(storage).toHaveTextContent('Unknown / incomplete')
    expect(storage).toHaveTextContent(observation.reason)
    expect(storage).toHaveTextContent(
      'Storage-policy compliance unknown or incomplete',
    )
    expect(storage).not.toHaveTextContent('Storage checks passed')
    expect(storage).not.toHaveTextContent(/\b0 bytes\b/)
    expect(
      within(region).getByRole('region', { name: 'Host prerequisites' }),
    ).toHaveTextContent('Ready')
  },
)
it('never presents another distribution VHD footprint as the selected distribution', async () => {
  readiness = {
    ...readyHost,
    wsl_vhd_footprint: {
      distribution: 'Other Linux',
      status: 'complete',
      file_bytes: 99,
      allocated_bytes: 88,
      sparse: false,
      reason: 'Other distribution data',
    },
  }
  const region = await inspectReadiness()
  const storage = within(region).getByRole('region', {
    name: 'Storage-policy compliance',
  })
  expect(storage).toHaveTextContent(
    'Not reported for the selected distribution',
  )
  expect(storage).not.toHaveTextContent('Other distribution data')
  expect(storage).not.toHaveTextContent('99 bytes')
})
it('sends the selected repository only on explicit check and discards observations after repository edits', async () => {
  render(<Sessions />)
  const user = await fill()
  await user.click(screen.getByRole('button', { name: 'Check WSL readiness' }))
  await screen.findByRole('region', { name: 'WSL readiness' })
  expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', {
    route,
    repo: preview.repo,
  })
  await user.type(screen.getByLabelText(repoLabel), '/changed')
  expect(
    screen.queryByRole('region', { name: 'WSL readiness' }),
  ).not.toBeInTheDocument()
  expect(calls('session_wsl_readiness')).toHaveLength(1)
  expect(calls('session_setup')).toHaveLength(0)
  expect(calls('session_request')).toHaveLength(0)
})
