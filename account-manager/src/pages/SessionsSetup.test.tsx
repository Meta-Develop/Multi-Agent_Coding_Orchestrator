import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import Sessions from './Sessions'
import SessionsSetup from './SessionsSetup'
import {
  savePending,
  type SetupRequest,
  type SetupResult,
  type WslMacoCandidate,
  type WslReadinessResult,
} from '@/lib/sessions'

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
  await user.type(
    screen.getByLabelText('Existing Linux repository path'),
    preview.repo,
  )
  await user.type(
    screen.getByLabelText('Exact GitHub owner/repository'),
    preview.github_repo,
  )
  return user
}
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
  expect(confirmations[0]).toEqual(confirmations[1])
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
  await user.type(
    screen.getByLabelText('Existing Linux repository path'),
    '/other',
  )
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
  expect(screen.getByLabelText('Existing Linux repository path')).toHaveValue(
    '',
  )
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
  expect(invoke).toHaveBeenLastCalledWith('session_wsl_readiness', { route })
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
