import { validTask } from './sessions'

// Shipped recipes, not saved prompts or executable configuration. Only their
// closed IDs may be persisted; per-run inputs stay in the normal Sessions flow.
export const taskTemplates = [
  {
    id: 'scoped-change',
    name: 'Scoped change',
    source: 'task',
    description: 'Implement a bounded goal and verify its acceptance criteria.',
    guidance:
      'Implement the scoped goal. Reuse MACO planning and approved assigned paths; ask for clarification when scope or acceptance is missing. Verify the candidate through the normal acceptance flow. Publication remains with the parent operator.',
  },
  {
    id: 'regression',
    name: 'Regression fix',
    source: 'task',
    description: 'Reproduce a reported failure, fix its cause, and verify it.',
    guidance:
      'Reproduce the reported regression, identify its cause, and make a scoped fix with meaningful regression coverage. Reuse MACO planning and approved assigned paths. Verify the candidate through the normal acceptance flow. Publication remains with the parent operator.',
  },
  {
    id: 'acceptance',
    name: 'Acceptance check',
    source: 'task',
    description: 'Check a scoped goal against its stated acceptance criteria.',
    guidance:
      'Check the scoped goal against its acceptance criteria and report evidence and unresolved gaps. Reuse MACO planning and approved assigned paths; request clarification for missing criteria. Use the normal candidate acceptance flow. Publication remains with the parent operator.',
  },
  {
    id: 'scoped-issue',
    name: 'Scoped GitHub issue',
    source: 'issue',
    description: 'Use the existing issue snapshot and MACO planning unchanged.',
    guidance: null,
  },
] as const

export type TaskTemplate = (typeof taskTemplates)[number]
export type TaskTemplateId = TaskTemplate['id']
export function taskTemplate(id: unknown): TaskTemplate | null {
  return taskTemplates.find((template) => template.id === id) ?? null
}

const KEY = 'maco.workbench.v1.template-preference'
export function templatePreference(): TaskTemplateId | null {
  const raw = localStorage.getItem(KEY)
  if (raw === null) return null
  if (raw.length > 128) throw new Error('Invalid template preference')
  const value: unknown = JSON.parse(raw)
  if (
    typeof value !== 'object' ||
    value === null ||
    Object.keys(value).sort().join(',') !== 'template,version' ||
    !('version' in value) ||
    value.version !== 1 ||
    !('template' in value) ||
    !taskTemplate(value.template)
  )
    throw new Error('Invalid template preference')
  return taskTemplate(value.template)!.id
}

export function rememberTemplate(id: TaskTemplateId | null): void {
  if (id === null) localStorage.removeItem(KEY)
  else {
    if (!taskTemplate(id)) throw new Error('Invalid template preference')
    localStorage.setItem(KEY, JSON.stringify({ version: 1, template: id }))
  }
}

export function templateTask(
  template: TaskTemplate | null,
  goal: string,
): string {
  if (!validTask(goal)) throw new Error('A bounded scoped goal is required')
  const task =
    template?.source === 'task'
      ? `${goal}\n\nTask template — ${template.name}:\n${template.guidance}`
      : goal
  if (!validTask(task))
    throw new Error('Template and goal exceed the task limit')
  return task
}
