import { Link } from 'react-router-dom'
import { buttonClasses } from '../../components/ui/controls'
import { useAuth } from '../auth/context'
import { params } from '../cases/client'
import { useActiveCase } from '../cases/context'
import type { Source } from './client'

export function AddFinding({ source, id, event_type = null }: {
  source: Source['source']; id: string; event_type?: string | null
}) {
  const { user } = useAuth()
  const active = useActiveCase()
  if (!active?.content_access || !active.can_edit || user?.role !== 'INVESTIGATOR') return null
  return <Link className={buttonClasses('secondary')}
    to={`/cases/${active.id}/findings` + params({ source, id, event: event_type ?? '' })}>Add to Findings</Link>
}
