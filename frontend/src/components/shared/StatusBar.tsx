import { useEffect, useState } from 'react'
import { Clock3, Monitor } from 'lucide-react'
import { usePreferences } from '../../hooks/preferences-context'
import type { SystemHealth } from '../../hooks/useSystemHealth'
import { formatTimestamp } from '../../lib/dates'
import { StatusBadge } from '../ui/StatusBadge'

function WorkspaceClock() {
  const { preferences } = usePreferences()
  const [now, setNow] = useState(Date.now)

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  return (
    <span className="ml-auto inline-flex items-center gap-1.5">
      <Clock3 aria-hidden="true" size={13} />
      <time dateTime={new Date(now).toISOString()}>{formatTimestamp(now, preferences.timezone, false)}</time>
    </span>
  )
}

export function StatusBar({ health }: { health: SystemHealth }) {
  const version = health.version ? `v${health.version}`
    : health.info.state === 'waiting' || health.backend.state === 'waiting' ? '· checking version' : '· version unavailable'
  return (
    <footer aria-label="Workbench status"
      className="col-span-full flex min-w-0 flex-wrap items-center gap-x-4 gap-y-0.5 border-t border-line bg-sidebar px-3 py-1 font-mono text-[0.7rem] text-secondary sm:px-4">
      <span>ForensiX {version}</span>
      <StatusBadge state={health.backend.state} compact name="API" />
      <StatusBadge state={health.database.state} compact name="DB" readyLabel="Ready" />
      <span className="inline-flex items-center gap-1.5"><Monitor aria-hidden="true" size={13} />Local deployment</span>
      <WorkspaceClock />
    </footer>
  )
}
