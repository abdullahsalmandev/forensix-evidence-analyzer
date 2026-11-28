import { cn } from '../../lib/utils'
import type { ServiceStatus } from '../../types/system'
import { Badge } from './display'

const appearances = {
  waiting: ['Checking', 'text-secondary'],
  connected: ['Connected', 'text-success'],
  unavailable: ['Unavailable', 'text-warning'],
  error: ['Check failed', 'text-danger'],
} satisfies Record<ServiceStatus, [string, string]>

export function StatusBadge({ state, readyLabel, compact, name, announce = false }: {
  state: ServiceStatus; readyLabel?: string; compact?: boolean; name?: string; announce?: boolean
}) {
  const [label, color] = appearances[state]
  return (
    <Badge role={announce ? 'status' : undefined} className={cn('whitespace-nowrap', compact && 'border-transparent bg-transparent px-0', color)}>
      <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
      {name && <span className="text-secondary">{name}</span>}
      {state === 'connected' && readyLabel ? readyLabel : label}
    </Badge>
  )
}
