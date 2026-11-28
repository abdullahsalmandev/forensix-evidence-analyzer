import { Activity, ArrowRight, Database, FolderOpen, ListChecks } from 'lucide-react'
import { Link, useOutletContext } from 'react-router-dom'
import { SummaryCard } from '../components/shared/SummaryCard'
import { SystemStatus } from '../components/shared/SystemStatus'
import { buttonClasses } from '../components/ui/controls'
import { EmptyState, PageHeader, Panel, SectionHeader } from '../components/ui/display'
import { CaseCounts, CasesTable, useDashboard } from '../features/cases/components'
import type { SystemHealth } from '../hooks/useSystemHealth'
import { globalRoutes } from '../navigation/routes'

const summaryMetrics = [
  { label: 'Evidence items', icon: Database, explanation: 'Evidence intake pending' },
  { label: 'Pending analysis jobs', icon: Activity, explanation: 'Job queue pending' },
  { label: 'Findings', icon: ListChecks, explanation: 'Findings management pending' },
]

export function DashboardPage() {
  const health = useOutletContext<SystemHealth>()
  const dashboard = useDashboard()
  return (
    <>
      <PageHeader title={globalRoutes.dashboard.label} icon={globalRoutes.dashboard.icon}
        description="Overview of the forensic investigation workspace." />
      <section aria-labelledby="workspace-overview" className="mb-6">
        <h2 id="workspace-overview" className="mb-3 text-sm font-semibold">Workspace overview</h2>
        <CaseCounts dashboard={dashboard} />
        <ul className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,12rem),1fr))] gap-3 mt-3">
          {summaryMetrics.map((metric) => <SummaryCard key={metric.label} {...metric} />)}
        </ul>
      </section>
      <div className="grid items-start gap-4 xl:grid-cols-[1.55fr_1fr]">
        <Panel aria-labelledby="investigation-workspace" className="min-w-0">
          <SectionHeader id="investigation-workspace" title="Investigation workspace" icon={FolderOpen} />
          {dashboard.isSuccess && (dashboard.data.recent.length ? <div className="p-3">
            <CasesTable cases={dashboard.data.recent} />
          </div> : <EmptyState title="No visible cases" icon={FolderOpen}
            description="Cases appear here once you create one or receive an assignment."
            action={<Link to={globalRoutes.cases.path} className={buttonClasses('secondary')}>
              View Cases <ArrowRight aria-hidden="true" size={14} />
            </Link>} />)}
          {!dashboard.isSuccess && <p className="p-4 text-sm text-secondary">
            {dashboard.isPending ? 'Loading recent cases…' : 'Recent cases are unavailable.'}
          </p>}
        </Panel>
        <SystemStatus health={health}
          action={<Link to={globalRoutes.system.path} className="inline-flex items-center gap-1.5 rounded text-xs font-medium text-accent hover:underline">
            View details <ArrowRight aria-hidden="true" size={13} />
          </Link>} />
      </div>
    </>
  )
}
