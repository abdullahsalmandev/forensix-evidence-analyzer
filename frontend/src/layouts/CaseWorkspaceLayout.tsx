import { FolderLock } from 'lucide-react'
import { Link, Outlet, useParams } from 'react-router-dom'
import { buttonClasses } from '../components/ui/controls'
import { EmptyState, Metadata, PageHeader, Panel, SectionHeader } from '../components/ui/display'
import { useActiveCase, type CaseSummary } from '../features/cases/context'
import { globalRoutes } from '../navigation/routes'

export function CaseWorkspaceLayout() {
  const { caseId } = useParams()
  const activeCase = useActiveCase()
  const verifiedCase = activeCase && activeCase.id === caseId ? activeCase : null

  return <Outlet context={verifiedCase} />
}

export function CaseUnavailable() {
  return <EmptyState title="Case context unavailable" icon={FolderLock}
    description="An authorized case is required. Case selection will be available once the case management backend is implemented."
    action={<Link to={globalRoutes.cases.path} className={buttonClasses('secondary')}>Back to Cases</Link>} />
}

export function CaseOverview({ activeCase }: { activeCase: CaseSummary | null }) {
  return (
    <>
      <PageHeader title={activeCase?.title ?? 'Case workspace'} icon={FolderLock}
        description="Review case details and open case-scoped investigation modules." />
      <Panel aria-labelledby="case-workspace">
        <SectionHeader id="case-workspace" title="Case details" icon={FolderLock} />
        {activeCase ? <div className="px-4 sm:px-5"><Metadata rows={[
          { label: 'Case identifier', value: <code>{activeCase.id}</code> },
          { label: 'Case status', value: activeCase.status },
          { label: 'Evidence context', value: activeCase.evidenceContext },
        ]} /></div> : <CaseUnavailable />}
      </Panel>
    </>
  )
}
