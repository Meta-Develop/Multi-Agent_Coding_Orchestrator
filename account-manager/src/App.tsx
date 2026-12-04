import { Outlet } from 'react-router-dom'
import { createContext, useState, type SetStateAction } from 'react'
import Sidebar from '@/components/Sidebar'
import { AccountMutationProvider, MutationNotice } from '@/lib/accountMutation'
import type {
  SessionRun,
  PlanningQuestions,
  CandidatePreview,
} from '@/lib/sessions'
import type { WorkbenchProject, WorkbenchWorktree } from '@/types/workbench'

// In-window observations from the existing pages. No credentials, new disk
// cache, or implicit connection: a cold start has no workspace/run observation.
export type OverviewSession = {
  run: SessionRun
  route: string
  observedAt: string
  disconnected: boolean
}
export type OverviewEvidence = {
  runId: string
  attempt: number
  nativeRunId: string | null
  observedAt: string
  questions?: PlanningQuestions | null
  preview?: Pick<
    CandidatePreview,
    'assignment_id' | 'candidate_validation_status' | 'native_validation_status'
  > | null
}
export const OverviewContext = createContext({
  workspace: null as {
    project: WorkbenchProject
    tree: WorkbenchWorktree
  } | null,
  setWorkspace: (
    _value: { project: WorkbenchProject; tree: WorkbenchWorktree } | null,
  ) => {},
  session: null as OverviewSession | null,
  setSession: (_value: OverviewSession | null) => {},
  evidence: null as OverviewEvidence | null,
  setEvidence: (_value: SetStateAction<OverviewEvidence | null>) => {},
})

export default function App() {
  const [workspace, setWorkspace] = useState<{
    project: WorkbenchProject
    tree: WorkbenchWorktree
  } | null>(null)
  const [session, setSession] = useState<OverviewSession | null>(null)
  const [evidence, setEvidence] = useState<OverviewEvidence | null>(null)
  return (
    <OverviewContext.Provider
      value={{
        workspace,
        setWorkspace,
        session,
        setSession,
        evidence,
        setEvidence,
      }}
    >
      <AccountMutationProvider>
        <div className="flex h-full flex-col bg-surface md:flex-row">
          <a
            className="skip-link"
            href="#main-content"
            onClick={(event) => {
              event.preventDefault()
              document.getElementById('main-content')?.focus()
            }}
          >
            Skip to content
          </a>
          <Sidebar />
          <main
            id="main-content"
            tabIndex={-1}
            className="app-canvas min-h-0 min-w-0 flex-1 overflow-y-auto"
          >
            <div className="app-page">
              <MutationNotice />
              <Outlet />
            </div>
          </main>
        </div>
      </AccountMutationProvider>
    </OverviewContext.Provider>
  )
}
