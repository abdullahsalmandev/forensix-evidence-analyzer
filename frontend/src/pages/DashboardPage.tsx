import { Activity, ArrowRight, Database, Folder, FolderOpen, ListChecks } from 'lucide-react'
import { Link, useOutletContext } from 'react-router-dom'
import { SummaryCard } from '../components/shared/SummaryCard'
import { SystemStatus } from '../components/shared/SystemStatus'
import { buttonClasses } from '../components/ui/controls'
import { EmptyState, PageHeader, Panel, SectionHeader } from '../components/ui/display'
import type { SystemHealth } from '../hooks/useSystemHealth'
import { globalRoutes } from '../navigation/routes'

const summaryMetrics = [
  { label: 'Active cases', icon: Folder, explanation: 'Case management pending' },
  { label: 'Evidence items', icon: Database, explanation: 'Evidence intake pending' },
  { label: 'Pending analysis jobs', icon: Activity, explanation: 'Job queue pending' },
  { label: 'Findings', icon: ListChecks, explanation: 'Findings management pending' },
]

export function DashboardPage() {
  const health = useOutletContext<SystemHealth>()
  return (
    <>
      <PageHeader title={globalRoutes.dashboard.label} icon={globalRoutes.dashboard.icon}
        description="Overview of the forensic investigation workspace." />
      <section aria-labelledby="workspace-overview" className="mb-6">
        <h2 id="workspace-overview" className="mb-3 text-sm font-semibold">Workspace overview</h2>
        <ul className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,12rem),1fr))] gap-3">
          {summaryMetrics.map((metric) => <SummaryCard key={metric.label} {...metric} />)}
        </ul>
      </section>
      <div className="grid items-start gap-4 xl:grid-cols-[1.55fr_1fr]">
        <Panel aria-labelledby="investigation-workspace">
          <SectionHeader id="investigation-workspace" title="Investigation workspace" icon={FolderOpen} />
          <EmptyState title="No active case" icon={FolderOpen}
            description="Case management will be available once the case backend is implemented."
            action={<Link to={globalRoutes.cases.path} className={buttonClasses('secondary')}>
              View Cases <ArrowRight aria-hidden="true" size={14} />
            </Link>} />
        </Panel>
        <SystemStatus health={health}
          action={<Link to={globalRoutes.system.path} className="inline-flex items-center gap-1.5 rounded text-xs font-medium text-accent hover:underline">
            View details <ArrowRight aria-hidden="true" size={13} />
          </Link>} />
      </div>
    </>
  )
}
