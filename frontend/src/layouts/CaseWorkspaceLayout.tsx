import { FolderLock } from 'lucide-react'
import { Link, Outlet } from 'react-router-dom'
import { Button, buttonClasses } from '../components/ui/controls'
import { EmptyState, ErrorState, Skeleton } from '../components/ui/display'
import { useCaseContext } from '../features/cases/context'
import { globalRoutes } from '../navigation/routes'

export function CaseWorkspaceLayout() {
  const { active, pending, unavailable, refresh } = useCaseContext()
  if (pending) return <p role="status"><Skeleton /><span className="sr-only">Validating case access</span></p>
  if (unavailable) return <ErrorState message="Unable to validate case access."
    action={<Button onClick={refresh}>Retry</Button>} />
  if (!active) return <EmptyState title="Case unavailable" icon={FolderLock}
    description="This case could not be opened with your current account."
    action={<Link to={globalRoutes.cases.path} className={buttonClasses('secondary')}>Back to Cases</Link>} />
  return <Outlet />
}
