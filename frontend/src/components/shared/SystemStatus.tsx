import { Activity, Database, Server } from 'lucide-react'
import type { ServiceCheck, SystemHealth } from '../../hooks/useSystemHealth'
import { StatusBadge } from '../ui/StatusBadge'
import { Metadata, Panel, SectionHeader, Skeleton } from '../ui/display'
import type { ReactNode } from 'react'

export function CheckStatus({ check, readyLabel, showDetail = true }: {
  check: ServiceCheck; readyLabel?: string; showDetail?: boolean
}) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      {showDetail && check.detail && <span className="text-xs text-secondary">{check.detail}</span>}
      <StatusBadge state={check.state} readyLabel={readyLabel} announce />
    </div>
  )
}

export function VersionValue({ health }: { health: SystemHealth }) {
  if (!health.version && (health.info.state === 'waiting' || health.backend.state === 'waiting')) {
    return <><Skeleton className="w-12" /><span className="sr-only">Checking application version</span></>
  }
  return <span className="font-mono text-xs">{health.version ?? 'Unavailable'}</span>
}

export function SystemStatus({ health, action }: { health: SystemHealth; action?: ReactNode }) {
  return (
    <Panel aria-labelledby="system-status">
      <SectionHeader id="system-status" title="System status" icon={Activity} action={action} />
      <div className="px-4 sm:px-5">
        <Metadata rows={[
          { label: 'API liveness', value: <CheckStatus check={health.backend} readyLabel="Healthy" showDetail={false} /> },
          { label: 'Database readiness', value: <CheckStatus check={health.database} readyLabel="Ready" showDetail={false} /> },
          { label: 'Application version', value: <VersionValue health={health} /> },
        ]} />
      </div>
    </Panel>
  )
}

export function ServiceHealthPanel({ kind, check, lastSuccess }: {
  kind: 'api' | 'database'; check: ServiceCheck; lastSuccess: ReactNode
}) {
  const database = kind === 'database'
  const headingId = `${kind}-health-heading`
  return (
    <Panel aria-labelledby={headingId}>
      <SectionHeader id={headingId} title={database ? 'Database readiness' : 'API liveness'} icon={database ? Database : Server} />
      <div className="px-4 sm:px-5">
        <Metadata rows={[
          { label: database ? 'Readiness' : 'Connectivity', value: <CheckStatus check={check} readyLabel={database ? 'Ready' : 'Healthy'} /> },
          { label: 'Last successful check', value: lastSuccess },
        ]} />
      </div>
    </Panel>
  )
}
