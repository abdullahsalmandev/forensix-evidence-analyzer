import { FolderOpen } from 'lucide-react'
import { EmptyState, PageHeader, Panel, SectionHeader } from '../components/ui/display'
import { globalRoutes } from '../navigation/routes'

export function CasesPage() {
  return (
    <>
      <PageHeader title={globalRoutes.cases.label} icon={globalRoutes.cases.icon}
        description="Open and manage investigation cases." />
      <Panel aria-labelledby="cases-register">
        <SectionHeader id="cases-register" title="Case register" icon={FolderOpen} />
        <EmptyState title="Case management unavailable" icon={FolderOpen}
          description="Cases can be listed and opened once the case management backend is implemented." />
      </Panel>
    </>
  )
}
