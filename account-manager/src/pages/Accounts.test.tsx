import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { invoke } from '@tauri-apps/api/core'
import { OAUTH_LOGIN_POLL_INTERVAL_MS } from '@/lib/oauthLoginLifecycle'
import { describe, expect, it, afterEach, vi } from 'vitest'
import App from '@/App'
import Dashboard from '@/pages/Dashboard'
import Accounts from '@/pages/Accounts'
import Providers from '@/pages/Providers'
import Relay from '@/pages/Relay'
import RouterRules from '@/pages/RouterRules'
import Settings from '@/pages/Settings'
import type {
  Account,
  LaunchedProcess,
  LoginAccountBinding,
  LoginStatus,
  ProviderAccountList,
  ProviderDescriptor,
  ProviderQuotaList,
} from '@/types'

describe('Accounts page', () => {
  it('opens a provider from its quota card and binds each gauge to its account', async () => {
    const user = userEvent.setup()
    const snapshot = {
      accountId: 'work',
      model: null,
      utilization: 0.205,
      windowLabel: '5 hours',
      resetsAt: null,
      capturedAt: '2026-11-30T00:00:00Z',
      source: 'api' as const,
    }
    stubInvoke({
      providers: [provider(), claudeProviderDescriptor()],
      listings: [
        listing('codex-cli', {
          accounts: [account({ id: 'work' }), account({ id: 'other' })],
        }),
        listing('claude-code', {
          accounts: [account({ id: 'work', providerId: 'claude-code' })],
        }),
      ],
      quota: [
        {
          providerId: 'codex-cli',
          planLabel: null,
          outcome: { kind: 'available' },
          snapshots: [
            { ...snapshot, utilization: 0 },
            snapshot,
            { ...snapshot, utilization: 1.2 },
          ],
        },
      ],
    })
    renderApp('/')
    const card = await screen.findByRole('article', { name: 'other quota' })
    await user.click(
      within(card).getByRole('link', { name: 'Manage Codex CLI accounts' }),
    )
    const row = await screen.findByRole('row', { name: /work/ })
    expect(within(row).getByText('79%')).toBeVisible()
    expect(within(row).getByText('5 hours')).toBeVisible()
    expect(
      within(screen.getByRole('row', { name: /other/ })).getByText('Unknown'),
    ).toBeVisible()
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Provider' }),
      'claude-code',
    )
    const otherProvider = screen.getByRole('region', { name: 'Claude Code' })
    expect(within(otherProvider).getByText('Unknown')).toBeVisible()
    expect(screen.queryByRole('heading', { name: 'Codex CLI' })).toBeNull()
  })

  it.each(['switch', 'delete'] as const)(
    'discards an unconfirmed %s when navigating through Dashboard to another provider',
    async (kind) => {
      const user = userEvent.setup()
      stubInvoke({
        providers: [provider(), claudeProviderDescriptor()],
        listings: [
          listing('codex-cli', {
            accounts: [account({ id: 'work', label: 'Work' })],
          }),
          listing('claude-code', {
            accounts: [account({ id: 'work', providerId: 'claude-code' })],
          }),
        ],
      })
      renderApp('/accounts?provider=codex-cli')

      await user.click(
        await screen.findByRole('button', {
          name: kind === 'switch' ? 'Switch to Work' : 'Delete Work',
        }),
      )
      expect(
        screen.getByRole('button', {
          name: kind === 'switch' ? 'Cancel switch' : 'Cancel deletion',
        }),
      ).toBeVisible()
      expect(screen.getByRole('combobox', { name: 'Provider' })).toBeDisabled()

      await user.click(screen.getByRole('link', { name: 'Dashboard' }))
      await user.click(
        await screen.findByRole('link', {
          name: 'Manage Claude Code accounts',
        }),
      )

      expect(
        await screen.findByRole('region', { name: 'Claude Code' }),
      ).toBeVisible()
      const filter = screen.getByRole('combobox', { name: 'Provider' })
      expect(filter).toHaveValue('claude-code')
      expect(filter).toBeEnabled()
      expect(screen.queryByRole('heading', { name: 'Codex CLI' })).toBeNull()

      await user.selectOptions(filter, 'codex-cli')
      expect(screen.getByRole('region', { name: 'Codex CLI' })).toBeVisible()
      expect(
        screen.queryByRole('button', { name: /Confirm|Cancel/ }),
      ).not.toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Delete Work' })).toBeEnabled()
      expect(
        vi
          .mocked(invoke)
          .mock.calls.every(([command]) =>
            [
              'account_authority_state',
              'list_providers',
              'list_accounts',
              'list_quota',
            ].includes(command),
          ),
      ).toBe(true)
    },
  )

  describe.each(['Back', 'Forward'] as const)(
    'query-only %s navigation',
    (direction) => {
      it.each(['switch', 'delete'] as const)(
        'discards an unconfirmed %s and leaves the selected provider usable',
        async (kind) => {
          const user = userEvent.setup()
          stubInvoke({
            providers: [provider(), claudeProviderDescriptor()],
            listings: [
              listing('codex-cli', {
                accounts: [account({ id: 'work', label: 'Work' })],
              }),
              listing('claude-code', {
                accounts: [
                  account({
                    id: 'work',
                    label: 'Work',
                    providerId: 'claude-code',
                  }),
                ],
              }),
            ],
          })
          const { router } = renderApp('/accounts?provider=codex-cli')
          const filter = await screen.findByRole('combobox', {
            name: 'Provider',
          })
          // Push a second query-only entry through the real provider picker.
          await user.selectOptions(filter, 'claude-code')
          if (direction === 'Forward') {
            await act(async () => {
              await router.navigate(-1)
            })
          }
          const delta = direction === 'Back' ? -1 : 1
          const destination = direction === 'Back' ? 'codex-cli' : 'claude-code'
          const destinationName =
            direction === 'Back' ? 'Codex CLI' : 'Claude Code'
          const origin = direction === 'Back' ? 'claude-code' : 'codex-cli'
          const actionLabel =
            kind === 'switch' ? 'Switch to Work' : 'Delete Work'
          const cancelLabel =
            kind === 'switch' ? 'Cancel switch' : 'Cancel deletion'

          await user.click(screen.getByRole('button', { name: actionLabel }))
          expect(
            screen.getByRole('button', { name: cancelLabel }),
          ).toBeVisible()
          expect(filter).toBeDisabled()

          // A history delta exercises POP navigation without remounting Accounts.
          await act(async () => {
            await router.navigate(delta)
          })

          expect(router.state.historyAction).toBe('POP')
          expect(router.state.location.pathname).toBe('/accounts')
          expect(router.state.location.search).toBe(`?provider=${destination}`)
          expect(filter).toHaveValue(destination)
          expect(filter).toBeEnabled()
          expect(
            screen.getByRole('region', { name: destinationName }),
          ).toBeVisible()
          expect(screen.getAllByRole('region')).toHaveLength(1)
          expect(
            screen.queryByRole('button', { name: /Confirm|Cancel/ }),
          ).toBeNull()

          // The destination can open a new confirmation and cancel by keyboard.
          await user.click(screen.getByRole('button', { name: actionLabel }))
          await user.tab()
          expect(
            screen.getByRole('button', { name: cancelLabel }),
          ).toHaveFocus()
          await user.keyboard('{Enter}')
          expect(filter).toBeEnabled()
          expect(
            screen.getByRole('button', { name: actionLabel }),
          ).toBeEnabled()

          await act(async () => {
            await router.navigate(-delta)
          })
          expect(filter).toHaveValue(origin)
          expect(filter).toBeEnabled()
          expect(
            screen.queryByRole('button', { name: /Confirm|Cancel/ }),
          ).toBeNull()
          expect(
            screen.getByRole('button', { name: actionLabel }),
          ).toBeEnabled()
          expect(
            vi
              .mocked(invoke)
              .mock.calls.every(([command]) =>
                ['list_providers', 'list_accounts', 'list_quota'].includes(
                  command,
                ),
              ),
          ).toBe(true)
        },
      )
    },
  )

  it('shows no Add, Switch, or Delete when the provider advertises nothing', async () => {
    stubInvoke({
      providers: [
        provider({
          id: 'cursor',
          displayName: 'Cursor',
          vendor: 'Anysphere',
          capabilities: [],
        }),
      ],
      listings: [
        listing('cursor', {
          accounts: [
            account({
              id: 'work',
              providerId: 'cursor',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('heading', { name: 'Cursor' })
    expect(
      screen.queryByRole('button', {
        name: /Add account|Sign in|Import API key/i,
      }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Switch/i }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: /Delete/i }),
    ).not.toBeInTheDocument()
  })

  it('offers Claude sign-in and switch that rewrites the live tool config', async () => {
    const user = userEvent.setup()
    const loginStart = vi.fn(async () =>
      loginStatusFixture('ready', {
        binding: loginBinding({
          providerId: 'claude-code',
          accountId: 'personal',
        }),
      }),
    )
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [
        listing('claude-code', {
          accounts: [
            account({
              id: 'claude-code-on-disk',
              providerId: 'claude-code',
              label: 'Live Claude',
              isActive: true,
              isStored: false,
            }),
            account({
              id: 'work',
              providerId: 'claude-code',
              label: 'Work',
              isStored: true,
            }),
          ],
        }),
      ],
      loginStart,
    })
    renderApp()

    await screen.findByRole('heading', { name: 'Claude Code' })
    expect(
      screen.queryByText(/cannot start Claude sign-in/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/OAuth is unavailable|cannot start.*sign-in/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/cannot switch accounts or select an account/i),
    ).not.toBeInTheDocument()

    const liveRow = screen.getByRole('row', { name: /Live Claude/ })
    expect(
      within(liveRow).queryByRole('button', {
        name: /Switch|Delete|Forget|Launch|Select/,
      }),
    ).not.toBeInTheDocument()

    await user.type(
      screen.getByRole('textbox', { name: 'Nickname' }),
      'personal',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Claude Code' }),
    )
    expect(loginStart).toHaveBeenCalledWith(
      'claude-code',
      'personal',
      'oauth',
      expect.any(String),
    )
    expect(callsOf('login_start').at(-1)?.[1]).toEqual({
      providerId: 'claude-code',
      accountId: 'personal',
      label: 'personal',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
    })
    expect(callsOf('add_account')).toHaveLength(0)

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    const switchCopy = screen.getByText(/Switch Claude Code to Work\?/)
    expect(switchCopy).toHaveTextContent(/rewrites the live tool config/i)
    expect(switchCopy).toHaveTextContent(/restorable backup/i)
    expect(switchCopy).not.toHaveTextContent(
      /app-owned launch|launch environment/i,
    )

    await user.click(screen.getByRole('button', { name: 'Cancel switch' }))
    await user.click(screen.getByRole('button', { name: 'Delete Work' }))
    const deleteCopy = screen.getByText(
      /Forget this application's stored copy of Work\?/,
    )
    expect(deleteCopy).toHaveTextContent(/Claude Code is not signed out/i)
    expect(deleteCopy).toHaveTextContent(/own files are left untouched/i)
  })

  it('rejects the reserved Claude live-slot id before calling add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [claudeProviderDescriptor()],
      listings: [listing('claude-code', { accounts: [] })],
      add,
    })
    renderApp()

    await user.type(
      await screen.findByRole('textbox', { name: 'Nickname' }),
      'claude-code-on-disk',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Claude Code' }),
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      '`claude-code-on-disk` is reserved for the live on-disk Claude Code identity; choose a different name.',
    )
    expect(add).not.toHaveBeenCalled()
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('offers Switch and Delete only on stored complete rows', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'codex-cli-on-disk',
              label: 'Codex CLI',
              maskedIdentity: '****ab12',
              isActive: true,
              isStored: false,
            }),
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****cd34',
              isStored: true,
            }),
            account({
              id: 'unfinished',
              label: 'unfinished',
              maskedIdentity: null,
              authKind: 'unknown',
              isStored: true,
              isIncomplete: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('table')

    expect(
      screen.queryByRole('button', { name: 'Switch to Codex CLI' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Delete Codex CLI' }),
    ).not.toBeInTheDocument()

    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Delete Work' }),
    ).toBeInTheDocument()

    expect(
      screen.queryByRole('button', { name: 'Switch to unfinished' }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Delete unfinished' }),
    ).toBeInTheDocument()

    const incompleteRow = screen.getByRole('row', { name: /unfinished/i })
    expect(
      within(incompleteRow).getByText('No usable credential'),
    ).toBeInTheDocument()
    // Visible status is the one-word label so the cell stays on one line;
    // the full explanation is on title (and identity already says the
    // credential is unusable).
    const incompleteStatus = within(incompleteRow).getByTitle(
      'Incomplete — sign-in pending or not completed',
    )
    expect(incompleteStatus).toHaveTextContent(/^Incomplete$/)
  })

  it('renders the table and the damaged-file error for listed-with-error', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          outcome: {
            kind: 'listed-with-error',
            error: {
              kind: 'config-read',
              path: '/tmp/cam-test/auth.json',
              message:
                'configuration for `codex-cli` could not be read: /tmp/cam-test/auth.json is not valid JSON',
            },
          },
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByRole('table')
    expect(screen.getByText(/own login file is damaged/i)).toBeInTheDocument()
    // The adapter path is an inline <code>, so the sentence is no longer
    // one text node. The notice still carries the same error text.
    expect(
      screen.getByText(/own login file is damaged/i).parentElement,
    ).toHaveTextContent(/auth\.json is not valid JSON/)
    expect(screen.queryByText(/Looking failed/i)).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
  })

  it('renders the error and no table for a failed listing', async () => {
    stubInvoke({
      listings: [
        listing('codex-cli', {
          outcome: {
            kind: 'failed',
            error: {
              kind: 'config-read',
              path: '/tmp/cam-test/auth.json',
              message:
                'configuration for `codex-cli` could not be read: /tmp/cam-test/auth.json is not valid JSON',
            },
          },
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    await screen.findByText(/Looking failed:/)
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Switch to Work' }),
    ).not.toBeInTheDocument()
  })

  it('asks before switch, cancels, confirms, and dismisses on Escape', async () => {
    const user = userEvent.setup()
    const activate = vi.fn(async () => undefined)
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
      activate,
    })
    renderApp()

    await screen.findByRole('button', { name: 'Switch to Work' })

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    expect(screen.getByText(/Switch Codex CLI to Work\?/)).toBeInTheDocument()
    expect(activate).not.toHaveBeenCalled()

    await user.click(screen.getByRole('button', { name: 'Cancel switch' }))
    expect(
      screen.queryByText(/Switch Codex CLI to Work\?/),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.keyboard('{Escape}')
    expect(
      screen.queryByText(/Switch Codex CLI to Work\?/),
    ).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )
    expect(activate).toHaveBeenCalledTimes(1)
    expect(activate).toHaveBeenCalledWith('codex-cli', 'work')
  })

  it('shows a failed mutation as an alert and keeps the previous listing', async () => {
    const user = userEvent.setup()
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
            account({
              id: 'personal',
              label: 'Personal',
              maskedIdentity: '****cd34',
              isActive: true,
              isStored: true,
            }),
          ],
        }),
      ],
      activate: async () => {
        throw 'Codex CLI appears to be running (process name `codex`). Close the Codex CLI before switching.'
      },
    })
    renderApp()

    await screen.findByRole('button', { name: 'Switch to Work' })
    const listsBefore = callsOf('list_accounts').length

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not switch Codex CLI to Work:')
    expect(alert).toHaveTextContent(
      'Codex CLI appears to be running (process name `codex`). Close the Codex CLI before switching.',
    )
    expect(callsOf('list_accounts')).toHaveLength(listsBefore)
    expect(screen.getByRole('table')).toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /Personal/ })).getByText('Active'),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeInTheDocument()
  })

  it('re-fetches the listing after a successful mutation instead of editing it in place', async () => {
    const user = userEvent.setup()
    let listings: ProviderAccountList[] = [
      listing('codex-cli', {
        accounts: [
          account({
            id: 'work',
            label: 'Work',
            maskedIdentity: '****ab12',
            isStored: true,
          }),
          account({
            id: 'personal',
            label: 'Personal',
            maskedIdentity: '****cd34',
            isActive: true,
            isStored: true,
          }),
        ],
      }),
    ]
    stubInvoke({
      listings: () => listings,
      activate: async () => {
        listings = [
          listing('codex-cli', {
            accounts: [
              account({
                id: 'work',
                label: 'Work',
                maskedIdentity: '****zz99',
                isActive: true,
                isStored: true,
              }),
              account({
                id: 'personal',
                label: 'Personal',
                maskedIdentity: '****cd34',
                isStored: true,
              }),
            ],
          }),
        ]
      },
    })
    renderApp()

    await screen.findByText('****ab12')
    const listsBefore = callsOf('list_accounts').length

    await user.click(screen.getByRole('button', { name: 'Switch to Work' }))
    await user.click(
      screen.getByRole('button', { name: 'Confirm switch to Work' }),
    )

    expect(await screen.findByText('****zz99')).toBeInTheDocument()
    expect(screen.queryByText('****ab12')).not.toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /Work/ })).getByText('Active'),
    ).toBeInTheDocument()
    expect(callsOf('list_accounts').length).toBeGreaterThan(listsBefore)
  })

  it('disables mutating controls while a mutation is running, including after remount', async () => {
    const user = userEvent.setup()
    stubInvoke({
      listings: [
        listing('codex-cli', {
          accounts: [
            account({
              id: 'work',
              label: 'Work',
              maskedIdentity: '****ab12',
              isStored: true,
            }),
          ],
        }),
      ],
      loginStart: async () =>
        loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: 'codex-cli',
            accountId: 'unfinished',
          }),
        }),
    })
    renderApp()

    await screen.findByRole('textbox', { name: 'Nickname' })
    await user.type(
      screen.getByRole('textbox', { name: 'Nickname' }),
      'unfinished',
    )
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Codex CLI' }),
    )

    expect(
      await screen.findByText(/Signing in to Codex CLI as unfinished/),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Sign in to Codex CLI' }),
    ).toBeDisabled()
    expect(screen.getByRole('textbox', { name: 'Nickname' })).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Delete Work' })).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'Dashboard' }))
    expect(
      screen.getByText(/Signing in to Codex CLI as unfinished/),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('textbox', { name: 'Nickname' }),
    ).not.toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'Accounts' }))
    expect(
      await screen.findByRole('button', { name: 'Sign in to Codex CLI' }),
    ).toBeDisabled()
    expect(
      screen.getByText(/Signing in to Codex CLI as unfinished/),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: 'Switch to Work' }),
    ).toBeDisabled()
    expect(
      screen.getByRole('button', { name: 'Cancel sign-in' }),
    ).toBeInTheDocument()
    expect(callsOf('login_start')).toHaveLength(1)
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('rejects an id the backend would reject before calling add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      listings: [listing('codex-cli', { accounts: [] })],
      add,
    })
    renderApp()

    const name = await screen.findByRole('textbox', { name: 'Nickname' })
    const submit = screen.getByRole('button', {
      name: 'Sign in to Codex CLI',
    })

    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Enter an account name.',
    )
    expect(add).not.toHaveBeenCalled()

    await user.type(name, 'acct/work')
    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Use only letters, digits, `-` and `_`, at most 128 characters.',
    )
    expect(add).not.toHaveBeenCalled()

    await user.clear(name)
    await user.type(name, 'codex-cli-on-disk')
    await user.click(submit)
    expect(screen.getByRole('alert')).toHaveTextContent(
      '`codex-cli-on-disk` is reserved for the live on-disk Codex identity; choose a different name.',
    )
    expect(add).not.toHaveBeenCalled()
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('renders launch selection independently from the active tool identity', async () => {
    stubInvoke({
      providers: [
        provider({
          id: 'gemini-cli',
          displayName: 'Gemini CLI',
          vendor: 'Google',
          capabilities: [
            'add-account',
            'switch-account',
            'delete-account',
            'launch-tool',
          ],
        }),
      ],
      listings: [
        listing('gemini-cli', {
          accounts: [
            account({
              id: 'selected',
              providerId: 'gemini-cli',
              label: 'Selected',
              authKind: 'api-key',
              isSelectedForLaunch: true,
            }),
            account({
              id: 'google-work',
              providerId: 'gemini-cli',
              label: 'Google work',
              authKind: 'oauth',
            }),
            account({
              id: 'active',
              providerId: 'gemini-cli',
              label: 'Active elsewhere',
              authKind: 'api-key',
              isActive: true,
            }),
            account({
              id: 'unfinished',
              providerId: 'gemini-cli',
              label: 'Unfinished',
              authKind: 'api-key',
              isSelectedForLaunch: true,
              isIncomplete: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    const selectedRow = await screen.findByRole('row', { name: /Selected/ })
    const oauthRow = screen.getByRole('row', { name: /Google work/ })
    const activeRow = screen.getByRole('row', { name: /Active elsewhere/ })
    expect(within(oauthRow).getByText('oauth')).toBeInTheDocument()
    expect(
      screen.queryByText(/does not support Google OAuth/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/Google OAuth accounts are not supported/i),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByText(/lists API-key accounts only/i),
    ).not.toBeInTheDocument()
    expect(
      within(selectedRow).getByText('Selected for app launch'),
    ).toBeInTheDocument()
    expect(within(selectedRow).queryByText(/^Active$/)).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', {
        name: 'Check selected account access for gemini-cli',
      }),
    ).toBeInTheDocument()
    expect(callsOf('observe_account')).toHaveLength(0)
    expect(callsOf('selected_account_binding')).toHaveLength(0)
    expect(within(activeRow).getByText(/^Active$/)).toBeInTheDocument()
    expect(
      within(activeRow).queryByText('Selected for app launch'),
    ).not.toBeInTheDocument()
    expect(
      within(selectedRow).getByRole('button', { name: 'Launch Selected' }),
    ).toBeInTheDocument()
    expect(
      within(selectedRow).queryByRole('button', {
        name: /Select Selected for app launch/,
      }),
    ).not.toBeInTheDocument()
    expect(
      within(activeRow).getByRole('button', {
        name: 'Select Active elsewhere for app launch',
      }),
    ).toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /Unfinished/ })).queryByRole(
        'button',
        { name: /Launch Unfinished/ },
      ),
    ).not.toBeInTheDocument()
  })

  it('confirms launch selection as metadata-only and invokes activation with public ids', async () => {
    const user = userEvent.setup()
    const activate = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [
        listing('gemini-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'gemini-cli',
              label: 'Work',
              authKind: 'oauth',
            }),
          ],
        }),
      ],
      activate,
    })
    renderApp()

    await user.click(
      await screen.findByRole('button', {
        name: 'Select Work for app launch',
      }),
    )
    expect(
      screen.getByText(/changes manager metadata only/i),
    ).toHaveTextContent(/affects only a process launched by this application/i)
    expect(
      screen.getByText(/changes manager metadata only/i),
    ).toHaveTextContent(/does not rewrite the tool's configuration/i)
    await user.click(
      screen.getByRole('button', {
        name: 'Confirm selection of Work for app launch',
      }),
    )

    expect(activate).toHaveBeenCalledWith('gemini-cli', 'work')
    expect(callsOf('activate_account').at(-1)?.[1]).toEqual({
      providerId: 'gemini-cli',
      accountId: 'work',
    })
    expect(
      await screen.findByText(/Selected Work for Gemini CLI app launches/),
    ).toBeInTheDocument()
  })

  it('launches only the selected complete account with provider-id-only IPC', async () => {
    const user = userEvent.setup()
    const launch = vi.fn(async (): Promise<LaunchedProcess> => ({
      providerId: 'gemini-cli',
      accountId: 'work',
      processId: 4242,
    }))
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [
        listing('gemini-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'gemini-cli',
              label: 'Work',
              authKind: 'oauth',
              isSelectedForLaunch: true,
            }),
          ],
        }),
      ],
      launch,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Launch Work' }))

    expect(launch).toHaveBeenCalledWith('gemini-cli')
    expect(callsOf('launch_provider')).toHaveLength(1)
    expect(callsOf('launch_provider')[0]?.[1]).toEqual({
      providerId: 'gemini-cli',
    })
    expect(
      await screen.findByText(
        /Launched an app-owned Gemini CLI child for work \(PID 4242\)/,
      ),
    ).toBeInTheDocument()
    expect(screen.getByText(/app-owned Gemini CLI child/i)).toHaveTextContent(
      /External launches and already-running sessions are unchanged/i,
    )
  })

  it('reports launch refusal without claiming an external session changed', async () => {
    const user = userEvent.setup()
    stubInvoke({
      providers: [launchProviderDescriptor('grok-cli', 'Grok CLI')],
      listings: [
        listing('grok-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'grok-cli',
              label: 'Work',
              isSelectedForLaunch: true,
            }),
          ],
        }),
      ],
      launch: async () => {
        throw 'vendor lock is held'
      },
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Launch Work' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(
      'Could not launch Grok CLI for Work: vendor lock is held',
    )
    expect(alert).not.toHaveTextContent(/switched|active session changed/i)
  })

  it('reports an unconfirmed remote launch only after a lost reply', async () => {
    const user = userEvent.setup()
    const reason =
      'configuration for `account-authority` could not be read: launch reply unconfirmed; retry Launch to recover a pending start, or Check launch status for a known handle'
    stubInvoke({
      providers: [launchProviderDescriptor('grok-cli', 'Grok CLI')],
      listings: [
        listing('grok-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'grok-cli',
              label: 'Work',
              isSelectedForLaunch: true,
            }),
          ],
        }),
      ],
      launch: async () => {
        throw reason
      },
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Launch Work' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      `Could not confirm launch of Grok CLI for Work: ${reason}`,
    )
  })

  it('offers Gemini Google sign-in and sends oauth without a password field', async () => {
    const user = userEvent.setup()
    const loginStart = vi.fn(async () => loginStatusFixture('waiting-for-user'))
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [listing('gemini-cli')],
      loginStart,
    })
    renderApp()

    expect(
      await screen.findByRole('heading', { name: 'Sign in to Gemini CLI' }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Nothing is configured for this provider/i),
    ).toBeInTheDocument()
    expect(
      screen.queryByText(/does not support Google OAuth/i),
    ).not.toBeInTheDocument()
    expect(
      screen.getByText(/browser completes Google sign-in/i),
    ).toHaveTextContent(/never takes a password/i)
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument()
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Sign in to Gemini CLI' }),
    )

    expect(loginStart).toHaveBeenCalledWith(
      'gemini-cli',
      'work',
      'oauth',
      expect.any(String),
    )
    expect(callsOf('login_start').at(-1)?.[1]).toEqual({
      providerId: 'gemini-cli',
      accountId: 'work',
      label: 'work',
      authKind: 'oauth',
      idempotencyKey: expect.any(String),
    })
    expect(callsOf('add_account')).toHaveLength(0)
  })

  it('imports a Gemini API key as a secondary path and sends no key through IPC', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [listing('gemini-cli')],
      add,
    })
    renderApp()

    expect(
      await screen.findByRole('heading', { name: 'Import API key' }),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Start or restart this application with/i),
    ).toHaveTextContent(/GEMINI_API_KEY/)
    expect(
      screen.getByText(/Start or restart this application with/i),
    ).toHaveTextContent(/different source key/)
    const explanation = screen.getByText(
      /parent-process key into CredentialStore/i,
    )
    expect(explanation).toHaveTextContent(
      /never typed into or returned to this webview/i,
    )
    expect(explanation).not.toHaveTextContent(
      /Google OAuth is not offered here/i,
    )
    await user.type(screen.getByRole('textbox', { name: 'Nickname' }), 'work')
    await user.click(
      screen.getByRole('button', { name: 'Import API key for Gemini CLI' }),
    )

    expect(add).toHaveBeenCalledWith('gemini-cli', 'work', 'api-key')
    expect(callsOf('add_account').at(-1)?.[1]).toEqual({
      providerId: 'gemini-cli',
      accountId: 'work',
      authKind: 'api-key',
    })
  })

  it('warns that forgetting Grok metadata retains the vendor home and credential', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('grok-cli', 'Grok CLI')],
      listings: [
        listing('grok-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'grok-cli',
              label: 'Work',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    expect(
      await screen.findByRole('button', { name: 'Sign in to Grok CLI' }),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out Grok CLI or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('grok-cli', 'work')
  })

  it('lists a live Gemini OAuth row as a read-only on-disk identity', async () => {
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [
        listing('gemini-cli', {
          accounts: [
            account({
              id: 'gemini-cli-on-disk',
              providerId: 'gemini-cli',
              label: 'On-disk Gemini OAuth',
              authKind: 'oauth',
              isStored: false,
            }),
            account({
              id: 'work',
              providerId: 'gemini-cli',
              label: 'Work',
              authKind: 'oauth',
              isStored: true,
            }),
          ],
        }),
      ],
    })
    renderApp()

    const liveRow = await screen.findByRole('row', {
      name: /On-disk Gemini OAuth/,
    })
    expect(within(liveRow).getByText('oauth')).toBeInTheDocument()
    expect(
      within(liveRow).queryByRole('button', {
        name: /Select|Forget|Launch|Switch|Delete/,
      }),
    ).not.toBeInTheDocument()

    const storedRow = screen.getByRole('row', { name: /^Work/ })
    expect(
      within(storedRow).getByRole('button', {
        name: 'Select Work for app launch',
      }),
    ).toBeInTheDocument()
    expect(
      within(storedRow).getByRole('button', { name: 'Forget Work' }),
    ).toBeInTheDocument()
    expect(
      within(storedRow).queryByRole('button', { name: /Launch Work/ }),
    ).not.toBeInTheDocument()
  })

  it('warns that forgetting Gemini OAuth metadata retains the isolated home', async () => {
    const user = userEvent.setup()
    const remove = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [
        listing('gemini-cli', {
          accounts: [
            account({
              id: 'work',
              providerId: 'gemini-cli',
              label: 'Work',
              authKind: 'oauth',
            }),
          ],
        }),
      ],
      remove,
    })
    renderApp()

    await user.click(await screen.findByRole('button', { name: 'Forget Work' }))
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /credential deliberately remain on disk/i,
    )
    expect(screen.getByText(/vendor-written isolated home/i)).toHaveTextContent(
      /does not sign out Gemini CLI or destroy its credential/i,
    )
    await user.click(
      screen.getByRole('button', { name: 'Confirm forgetting Work' }),
    )
    expect(remove).toHaveBeenCalledWith('gemini-cli', 'work')
  })

  describe.each([
    ['codex-cli', 'Codex CLI'],
    ['grok-cli', 'Grok CLI'],
    ['gemini-cli', 'Gemini CLI'],
  ])('%s OAuth login lifecycle', (providerId, displayName) => {
    function boundStatus(
      state: LoginStatus['state'],
      partial: Partial<LoginStatus> = {},
    ) {
      return loginStatusFixture(state, {
        binding: loginBinding({ providerId }),
        ...partial,
      })
    }
    afterEach(() => {
      vi.useRealTimers()
    })

    it('polls from waiting to ready without activating an account', async () => {
      let statusCalls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          statusCalls += 1
          return boundStatus(statusCalls >= 2 ? 'ready' : 'in-progress')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(callsOf('login_start')).toHaveLength(1)
      expect(callsOf('login_start')[0]?.[1]).toEqual({
        providerId,
        accountId: 'work',
        label: 'work',
        authKind: 'oauth',
        idempotencyKey: expect.any(String),
      })
      expect(callsOf('add_account')).toHaveLength(0)
      expect(screen.getByRole('status')).not.toHaveTextContent('Google')
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)

      expect(
        screen.getByText(new RegExp(`Added work to ${displayName}`, 'i')),
      ).toHaveTextContent(/nothing was activated automatically/i)
      expect(callsOf('activate_account')).toHaveLength(0)
      expect(callsOf('list_accounts').length).toBeGreaterThan(1)
    })

    it('keeps progress visible after cancel is requested until core reports cancelled', async () => {
      let statusPolls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginCancel: async () => boundStatus('in-progress'),
        loginStatus: async () => {
          statusPolls += 1
          return boundStatus(statusPolls >= 3 ? 'cancelled' : 'in-progress')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel sign-in' }))
      await flushReactUpdates()
      expect(screen.getByRole('status')).toHaveTextContent(
        /Cancelling sign-in/i,
      )
      expect(callsOf('login_cancel')).toHaveLength(1)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 3)
      expect(
        screen.getByText(`Sign-in to ${displayName} as work was cancelled.`),
      ).toBeInTheDocument()
    })

    it('opens only a bound owner action without rendering or submitting its URI', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-URI-sentinel',
      }
      const open = vi.fn(async () => undefined)
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginOpenAuthorization: open,
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      fireEvent.click(
        screen.getByRole('button', { name: `Open ${displayName} sign-in` }),
      )
      await flushReactUpdates()
      expect(open).toHaveBeenCalledWith({
        handle: 'login-handle-1',
        binding: loginBinding({ providerId }),
      })
      expect(callsOf('login_open_authorization')[0]?.[1]).toEqual({
        handle: 'login-handle-1',
        binding: loginBinding({ providerId }),
      })
      expect(document.body.innerHTML).not.toContain('FAKE-URI-sentinel')
      expect(callsOf('activate_account')).toHaveLength(0)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel sign-in' }))
      await flushReactUpdates()
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
    })

    it('does not offer authorization from a stale provider or incarnation', async () => {
      let calls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          calls += 1
          return boundStatus('in-progress', {
            binding:
              calls === 1
                ? loginBinding({ providerId: 'other-provider' })
                : loginBinding({ providerId, accountIncarnation: 'stale' }),
            authorization: {
              authorizationUrl: 'https://official.invalid/FAKE-stale',
            },
          })
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
      expect(callsOf('login_open_authorization')).toHaveLength(0)
      expect(document.body.innerHTML).not.toContain('FAKE-stale')
    })

    it('drops an unavailable owner action without exposing its IPC error', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', {
            authorization: {
              authorizationUrl: 'https://official.invalid/FAKE-action',
            },
          }),
        loginOpenAuthorization: async () => {
          throw new Error('FAKE-private-error')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      fireEvent.click(
        screen.getByRole('button', { name: `Open ${displayName} sign-in` }),
      )
      await flushReactUpdates()
      expect(screen.getByRole('alert')).toHaveTextContent('Use Check status')
      expect(document.body.innerHTML).not.toContain('FAKE-private-error')
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(callsOf('login_status')).toHaveLength(0)
    })

    it('ignores stale status responses for a different binding', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () =>
          boundStatus('ready', {
            handle: 'stale-handle',
            binding: {
              providerId,
              accountId: 'work',
              accountIncarnation: 'wrong-incarnation',
            },
          }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
    })

    it('surfaces unknown outcomes with Check status and no auto activation', async () => {
      const authorization = {
        authorizationUrl: 'https://official.invalid/FAKE-unknown',
      }
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('waiting-for-user', { authorization }),
        loginStatus: async () => boundStatus('unknown', { authorization }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.getByRole('alert')).toHaveTextContent(
        new RegExp(`outcome for ${displayName} as work is unknown`, 'i'),
      )
      expect(
        screen.getByRole('button', { name: 'Check status' }),
      ).toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
      expect(
        screen.queryByRole('button', { name: `Open ${displayName} sign-in` }),
      ).not.toBeInTheDocument()
    })

    it('stops automatic polling after status errors and offers Check status', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          throw new Error('ipc unavailable')
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      expect(screen.getByRole('alert')).toHaveTextContent(
        /will not retry automatically/i,
      )
      expect(
        screen.getByRole('button', { name: 'Check status' }),
      ).toBeInTheDocument()
      const statusCallsAfterFirstPoll = callsOf('login_status').length
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 3)
      expect(callsOf('login_status').length).toBe(statusCallsAfterFirstPoll)
    })

    it('refuses a start response bound to a different provider', async () => {
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () =>
          boundStatus('ready', {
            binding: loginBinding({ providerId: 'other-provider' }),
          }),
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      expect(screen.getByRole('alert')).toHaveTextContent(
        'did not match the requested account',
      )
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(callsOf('login_status')).toHaveLength(0)
      expect(callsOf('activate_account')).toHaveLength(0)
    })

    it('does not resume polling when Check status returns another incarnation', async () => {
      let calls = 0
      stubInvoke({
        providers: [launchProviderDescriptor(providerId, displayName)],
        listings: [listing(providerId)],
        loginStart: async () => boundStatus('waiting-for-user'),
        loginStatus: async () => {
          calls += 1
          return calls === 1
            ? boundStatus('unknown')
            : boundStatus('ready', {
                binding: loginBinding({
                  providerId,
                  accountIncarnation: 'other-incarnation',
                }),
              })
        },
      })
      const nickname = await mountAccountsNicknameField()
      vi.useFakeTimers()
      await submitOAuthSignIn(nickname, displayName)
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS)
      fireEvent.click(screen.getByRole('button', { name: 'Check status' }))
      await flushReactUpdates()
      await advanceOAuthPollTimers(OAUTH_LOGIN_POLL_INTERVAL_MS * 2)
      expect(calls).toBe(2)
      expect(screen.getByRole('alert')).toHaveTextContent('is unknown')
      expect(screen.queryByText(/Added work/i)).not.toBeInTheDocument()
      expect(callsOf('activate_account')).toHaveLength(0)
    })
  })

  it('still imports Gemini API keys through add_account', async () => {
    const user = userEvent.setup()
    const add = vi.fn(async () => undefined)
    stubInvoke({
      providers: [launchProviderDescriptor('gemini-cli', 'Gemini CLI')],
      listings: [listing('gemini-cli')],
      add,
    })
    renderApp()

    await user.type(
      await screen.findByRole('textbox', { name: 'Nickname' }),
      'work',
    )
    await user.click(
      screen.getByRole('button', {
        name: 'Import API key for Gemini CLI',
      }),
    )
    expect(add).toHaveBeenCalledWith('gemini-cli', 'work', 'api-key')
    expect(callsOf('login_start')).toHaveLength(0)
  })
})

async function flushReactUpdates() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
  })
}

/** Mount Accounts with real timers so `findBy` can resolve listing load. */
async function mountAccountsNicknameField() {
  renderApp()
  return screen.findByRole('textbox', { name: 'Nickname' })
}

/** Start OAuth after fake timers are active so poll `setTimeout`s are faked. */
async function submitOAuthSignIn(
  nickname: HTMLElement,
  displayName = 'Gemini CLI',
) {
  fireEvent.change(nickname, { target: { value: 'work' } })
  fireEvent.click(
    screen.getByRole('button', { name: `Sign in to ${displayName}` }),
  )
  await flushReactUpdates()
}

async function advanceOAuthPollTimers(totalMs: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(totalMs)
  })
}

function renderApp(path = '/accounts') {
  const router = createMemoryRouter(
    [
      {
        path: '/',
        element: <App />,
        children: [
          { index: true, element: <Dashboard /> },
          { path: 'accounts', element: <Accounts /> },
          { path: 'providers', element: <Providers /> },
          { path: 'relay', element: <Relay /> },
          { path: 'router', element: <RouterRules /> },
          { path: 'settings', element: <Settings /> },
        ],
      },
    ],
    { initialEntries: [path] },
  )
  return { ...render(<RouterProvider router={router} />), router }
}

function stubInvoke(options: {
  quota?: ProviderQuotaList[]
  providers?: ProviderDescriptor[]
  listings?: ProviderAccountList[] | (() => ProviderAccountList[])
  add?: (
    providerId: string,
    accountId: string,
    authKind?: string,
  ) => Promise<void>
  activate?: (providerId: string, accountId: string) => Promise<void>
  remove?: (providerId: string, accountId: string) => Promise<void>
  launch?: (providerId: string) => Promise<LaunchedProcess>
  loginStart?: (
    providerId: string,
    accountId: string,
    authKind: string,
    idempotencyKey: string,
  ) => Promise<LoginStatus>
  loginStatus?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<LoginStatus>
  loginCancel?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<LoginStatus>
  loginOpenAuthorization?: (input: {
    handle: string
    binding: LoginAccountBinding
  }) => Promise<void>
}) {
  const providers = options.providers ?? [provider()]
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    const payload = (args ?? {}) as {
      providerId?: string | null
      accountId?: string
      authKind?: string
      idempotencyKey?: string
      handle?: string
      binding?: LoginAccountBinding
    }
    switch (command) {
      case 'account_authority_state':
        return { state: 'ready', message: 'Account authority is ready.' }
      case 'list_quota':
        return options.quota ?? []
      case 'list_providers':
        return providers
      case 'list_accounts':
        return typeof options.listings === 'function'
          ? options.listings()
          : (options.listings ?? [])
      case 'add_account':
        if (options.add) {
          await options.add(
            payload.providerId ?? '',
            payload.accountId ?? '',
            payload.authKind,
          )
        }
        return undefined
      case 'activate_account':
        if (options.activate) {
          await options.activate(
            payload.providerId ?? '',
            payload.accountId ?? '',
          )
        }
        return undefined
      case 'delete_account':
        if (options.remove) {
          await options.remove(
            payload.providerId ?? '',
            payload.accountId ?? '',
          )
        }
        return undefined
      case 'launch_provider':
        if (options.launch) {
          return options.launch(payload.providerId ?? '')
        }
        throw new Error('launch was not stubbed')
      case 'login_start':
        if (options.loginStart) {
          return options.loginStart(
            payload.providerId ?? '',
            payload.accountId ?? '',
            payload.authKind ?? 'oauth',
            payload.idempotencyKey ?? '',
          )
        }
        return loginStatusFixture('waiting-for-user', {
          binding: loginBinding({
            providerId: payload.providerId ?? '',
            accountId: payload.accountId ?? '',
          }),
        })
      case 'login_status':
        if (options.loginStatus) {
          return options.loginStatus({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return loginStatusFixture('in-progress', {
          handle: payload.handle ?? '',
          binding: payload.binding ?? loginBinding(),
        })
      case 'login_cancel':
        if (options.loginCancel) {
          return options.loginCancel({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return loginStatusFixture('cancelled', {
          handle: payload.handle ?? '',
          binding: payload.binding ?? loginBinding(),
        })
      case 'login_open_authorization':
        if (options.loginOpenAuthorization) {
          await options.loginOpenAuthorization({
            handle: payload.handle ?? '',
            binding: payload.binding ?? loginBinding(),
          })
        }
        return undefined
      default:
        throw new Error(`unexpected command: ${String(command)}`)
    }
  })
}

function claudeProviderDescriptor(): ProviderDescriptor {
  return provider({
    id: 'claude-code',
    displayName: 'Claude Code',
    vendor: 'Anthropic',
    capabilities: ['add-account', 'switch-account', 'delete-account'],
  })
}

function launchProviderDescriptor(
  id: string,
  displayName: string,
): ProviderDescriptor {
  return provider({
    id,
    displayName,
    vendor:
      id === 'gemini-cli' ? 'Google' : id === 'grok-cli' ? 'xAI' : 'Unknown',
    capabilities: [
      'add-account',
      'switch-account',
      'delete-account',
      'launch-tool',
    ],
  })
}

function callsOf(command: string) {
  return vi.mocked(invoke).mock.calls.filter(([name]) => name === command)
}

function provider(
  partial: Partial<ProviderDescriptor> = {},
): ProviderDescriptor {
  return {
    id: 'codex-cli',
    displayName: 'Codex CLI',
    vendor: 'OpenAI',
    authKinds: ['oauth', 'api-key'],
    maturity: 'experimental',
    installState: 'installed',
    capabilities: ['add-account', 'switch-account', 'delete-account'],
    ...partial,
  }
}

function listing(
  providerId: string,
  partial: Partial<ProviderAccountList> = {},
): ProviderAccountList {
  return {
    providerId,
    accounts: [],
    outcome: { kind: 'listed' },
    ...partial,
  }
}

function account(partial: Partial<Account> & Pick<Account, 'id'>): Account {
  return {
    providerId: 'codex-cli',
    label: partial.id,
    maskedIdentity: '****ab12',
    authKind: 'oauth',
    isActive: false,
    isSelectedForLaunch: false,
    isStored: true,
    isIncomplete: false,
    expiresAt: null,
    ...partial,
  }
}

function loginBinding(
  partial: Partial<LoginAccountBinding> = {},
): LoginAccountBinding {
  return {
    providerId: 'gemini-cli',
    accountId: 'work',
    accountIncarnation: 'incarnation-1',
    ...partial,
  }
}

function loginStatusFixture(
  state: LoginStatus['state'],
  partial: Partial<LoginStatus> = {},
): LoginStatus {
  return {
    handle: 'login-handle-1',
    binding: loginBinding(),
    state,
    ...partial,
  }
}
