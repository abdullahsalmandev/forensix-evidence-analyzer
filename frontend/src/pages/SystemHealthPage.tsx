import { Info, RefreshCw } from 'lucide-react'
import { useOutletContext } from 'react-router-dom'
import { ServiceHealthPanel, VersionValue } from '../components/shared/SystemStatus'
import { Button } from '../components/ui/controls'
import { CopyButton } from '../components/ui/CopyButton'
import { ErrorState, Metadata, PageHeader, Panel, SectionHeader, Skeleton } from '../components/ui/display'
import { usePreferences } from '../hooks/preferences-context'
import type { SystemHealth } from '../hooks/useSystemHealth'
import { cn } from '../lib/utils'
import { formatTimestamp } from '../lib/dates'
import { globalRoutes } from '../navigation/routes'

function CheckTime({ timestamp }: { timestamp: number }) {
  const { preferences } = usePreferences()
  if (!timestamp) return <span className="text-xs text-secondary">No successful check yet</span>
  return <time className="font-mono text-xs" dateTime={new Date(timestamp).toISOString()}>
    {formatTimestamp(timestamp, preferences.timezone)}
  </time>
}

export function SystemHealthPage() {
  const health = useOutletContext<SystemHealth>()
  const infoDetail = health.info.detail

  return (
    <>
      <PageHeader title={globalRoutes.system.label} icon={globalRoutes.system.icon}
        description="Live API connectivity, database readiness, and application information."
        action={<Button disabled={health.refreshing} onClick={() => void health.refresh()}>
          <RefreshCw aria-hidden="true" size={15} className={cn(health.refreshing && 'motion-safe:animate-spin')} />
          <span aria-live="polite">{health.refreshing ? 'Refreshing…' : 'Refresh checks'}</span>
        </Button>} />
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <ServiceHealthPanel kind="api" check={health.backend}
          lastSuccess={<CheckTime timestamp={health.backend.lastSuccess} />} />
        <ServiceHealthPanel kind="database" check={health.database}
          lastSuccess={<CheckTime timestamp={health.database.lastSuccess} />} />
        <Panel aria-labelledby="application-info" className="xl:col-span-2">
          <SectionHeader id="application-info" title="Application information" icon={Info} />
          <div className="px-4 sm:px-5">
            {infoDetail && <div className="mt-3"><ErrorState message={`Application information could not be refreshed. ${infoDetail}`} /></div>}
            <Metadata rows={[
              { label: 'Application name', value: health.info.state === 'waiting'
                ? <><Skeleton /><span className="sr-only">Checking application name</span></>
                : health.name ?? 'Unavailable' },
              { label: 'Application version', value: <span className="inline-flex items-center gap-2">
                <VersionValue health={health} />
                {health.version && <CopyButton label="Copy application version" value={health.version} />}
              </span> },
            ]} />
          </div>
        </Panel>
      </div>
    </>
  )
}
