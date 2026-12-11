import { beforeEach, expect, it } from 'vitest'
import {
  rememberTemplate,
  taskTemplate,
  taskTemplates,
  templatePreference,
  templateTask,
} from './taskTemplates'

const KEY = 'mars.workbench.v1.template-preference'
beforeEach(() => localStorage.clear())

it('stores only a bounded shipped template ID, and forgets only that preference', () => {
  localStorage.setItem('mars.sessions.v1.selected', 'fixture-run')
  for (const template of taskTemplates) {
    rememberTemplate(template.id)
    expect(templatePreference()).toBe(template.id)
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual({
      version: 1,
      template: template.id,
    })
    expect(localStorage.getItem(KEY)!.length).toBeLessThan(128)
  }
  rememberTemplate(null)
  expect(templatePreference()).toBeNull()
  expect(localStorage.getItem('mars.sessions.v1.selected')).toBe('fixture-run')
})

it.each([
  '{',
  'x'.repeat(129),
  JSON.stringify({ version: 2, template: 'regression' }),
  JSON.stringify({ version: 1, template: '/tmp/arbitrary-command' }),
  JSON.stringify({
    version: 1,
    template: 'regression',
    prompt: 'FAKE-PRIVATE-TEXT',
  }),
  JSON.stringify({
    version: 1,
    template: 'regression',
    account: 'FAKE-ACCOUNT',
  }),
])('refuses malformed or non-allowlisted preference data: %s', (raw) => {
  localStorage.setItem(KEY, raw)
  expect(() => templatePreference()).toThrow()
  rememberTemplate(null)
  expect(templatePreference()).toBeNull()
})

it('composes only a bounded per-run goal and fixed instructions, never saves the goal', () => {
  const task = templateTask(
    taskTemplate('regression'),
    'Fix src/example.rs; acceptance: the fixture passes.',
  )
  expect(task).toContain('Fix src/example.rs; acceptance: the fixture passes.')
  expect(task).toContain('approved assigned paths')
  expect(task).toContain('normal acceptance flow')
  expect(localStorage.length).toBe(0)
  expect(() => templateTask(taskTemplate('regression'), '')).toThrow()
  expect(() =>
    templateTask(taskTemplate('regression'), 'x'.repeat(65536)),
  ).toThrow()
  expect(taskTemplate('orca://bot/unknown')).toBeNull()
})
