import { cn } from '../../lib/utils'
import type { ServiceStatus } from '../../types/system'

const appearances = {
  waiting: ['Checking', 'text-slate-300'],
  connected: ['Connected', 'text-emerald-300'],
  unavailable: ['Unavailable', 'text-amber-300'],
  error: ['Check failed', 'text-red-300'],
} satisfies Record<ServiceStatus, [string, string]>

export function StatusBadge({ state, readyLabel }: { state: ServiceStatus; readyLabel?: string }) {
  const [label, color] = appearances[state]
  return (
    <span role="status" className={cn(
      'inline-flex items-center gap-2 rounded-full bg-surface px-3 py-1 font-mono text-xs', color,
    )}>
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {state === 'connected' && readyLabel ? readyLabel : label}
    </span>
  )
}
