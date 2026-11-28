import type { LucideIcon } from 'lucide-react'
import { Badge } from '../ui/display'

export function SummaryCard({ label, icon: Icon, explanation }: {
  label: string; icon: LucideIcon; explanation: string
}) {
  return (
    <li className="min-w-0 rounded-lg border border-line bg-panel p-4 shadow-xs">
      <div className="flex min-w-0 items-center gap-2 text-sm font-medium">
        <Icon aria-hidden="true" size={16} className="shrink-0 text-accent" />
        {label}
      </div>
      <div className="mt-4"><Badge>Unavailable</Badge></div>
      <p className="mt-2 text-xs text-secondary">{explanation}</p>
    </li>
  )
}
