import { useContext } from 'react'
import { OverviewContext } from '@/App'
import { taskTemplates } from '@/lib/taskTemplates'

export default function WorkbenchTemplates() {
  const { session } = useContext(OverviewContext)
  return (
    <section
      className="panel mb-6 space-y-3 p-5"
      aria-label="Reusable task templates"
    >
      <h2 className="text-lg font-semibold">Reusable task templates</h2>
      <p className="text-sm text-ink-muted">
        Templates are recipes, separate from run instances. Prepare one in
        Sessions, choose the existing repository route and issue or scoped goal,
        then deliberately Start session. MACO retains planning, assigned paths
        and acceptance. The Orca workspace selected below does not select a
        Sessions repository.
      </p>
      <ul className="grid gap-3 sm:grid-cols-2">
        {taskTemplates.map((template) => (
          <li
            key={template.id}
            className="rounded-lg border border-border-subtle p-3"
          >
            <h3 className="font-semibold">{template.name}</h3>
            <p className="my-2 text-sm">{template.description}</p>
            <a className="btn" href={`#/sessions?template=${template.id}`}>
              Prepare {template.name}
            </a>
          </li>
        ))}
      </ul>
      <p className="text-sm">
        Run instances:{' '}
        <a
          className="underline"
          href={session ? `#/sessions?run=${session.run.run_id}` : '#/sessions'}
        >
          {session
            ? `Inspect run ${session.run.run_id}`
            : 'Open Sessions to inspect real runs'}
        </a>
        . Failed attempts remain with their run; preparing a template does not
        retry one.
      </p>
    </section>
  )
}
