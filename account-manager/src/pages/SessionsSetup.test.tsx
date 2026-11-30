import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import Sessions from './Sessions'
import {
  savePending,
  type SetupRequest,
  type SetupResult,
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
let wrong = false
let selected: Partial<SetupResult> = {}
beforeEach(() => {
  localStorage.clear()
  wrong = false
  selected = {}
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
    ['Installed MACO executable (optional)', 'maco'],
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
