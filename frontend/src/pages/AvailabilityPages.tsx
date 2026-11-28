import { CircleHelp, LockKeyhole } from 'lucide-react'
import { Link, useOutletContext } from 'react-router-dom'
import { buttonClasses } from '../components/ui/controls'
import { Badge, EmptyState, PageHeader, Panel, SectionHeader } from '../components/ui/display'
import type { CaseSummary } from '../features/cases/context'
import { CaseOverview, CaseUnavailable } from '../layouts/CaseWorkspaceLayout'
import { globalRoutes, type ModuleDefinition } from '../navigation/routes'

export function CasePage() {
  return <CaseOverview activeCase={useOutletContext<CaseSummary | null>()} />
}

export function ModulePage({ module }: { module: ModuleDefinition }) {
  const activeCase = useOutletContext<CaseSummary | null>()
  return (
    <>
      <PageHeader title={module.label} description={module.description} icon={module.icon} />
      <Panel aria-labelledby="module-workspace">
        <SectionHeader id="module-workspace" title="Module workspace" icon={module.icon} action={<Badge>Module unavailable</Badge>} />
        {activeCase ? <EmptyState title="Module unavailable" icon={LockKeyhole}
          description="This module will become available with its corresponding backend functionality." />
          : <CaseUnavailable />}
      </Panel>
    </>
  )
}

export function NotFoundPage() {
  return (
    <>
      <PageHeader title="Page not found" icon={CircleHelp} description="This address does not match a ForensiX workspace page." />
      <Link to={globalRoutes.dashboard.path} className={buttonClasses('secondary')}>Back to Dashboard</Link>
    </>
  )
}
