import { ChevronRight, CircleAlert, type LucideIcon } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { cn } from '../../lib/utils'

export function Panel({ className, ...props }: ComponentProps<'section'>) {
  return <section className={cn('rounded-lg border border-line bg-panel shadow-xs', className)} {...props} />
}

export function Badge({ className, ...props }: ComponentProps<'span'>) {
  return <span className={cn('inline-flex items-center gap-1.5 rounded-md border border-line bg-surface px-2 py-0.5 text-xs font-medium text-secondary', className)} {...props} />
}

export function Separator({ className }: { className?: string }) {
  return <hr className={cn('border-line', className)} />
}

export function PageHeader({ title, description, icon: Icon, action }: {
  title: string; description: string; icon?: LucideIcon; action?: ReactNode
}) {
  return (
    <header className="mb-7 flex flex-wrap items-start justify-between gap-4 border-b border-line pb-6">
      <div className="flex min-w-0 items-start gap-4">
        {Icon && <span className="hidden size-11 shrink-0 place-items-center rounded-lg border border-accent/20 bg-accent/8 text-accent sm:grid">
          <Icon aria-hidden="true" size={21} />
        </span>}
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[1.85rem]">{title}</h1>
          <p className="mt-1 text-sm text-secondary">{description}</p>
        </div>
      </div>
      {action}
    </header>
  )
}

export function SectionHeader({ id, title, icon: Icon, action }: {
  id: string; title: string; icon?: LucideIcon; action?: ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3.5 sm:px-5">
      <h2 id={id} className="flex items-center gap-2 text-sm font-semibold">
        {Icon && <Icon aria-hidden="true" size={16} className="text-muted" />}{title}
      </h2>
      {action}
    </div>
  )
}

export function EmptyState({ title, description, icon: Icon, action }: {
  title: string; description: string; icon: LucideIcon; action?: ReactNode
}) {
  return (
    <div className="grid justify-items-center gap-3 px-5 py-12 text-center">
      <span className="grid size-14 place-items-center rounded-xl border border-line bg-surface text-secondary">
        <Icon aria-hidden="true" size={25} strokeWidth={1.55} />
      </span>
      <div>
        <h3 className="text-base font-semibold">{title}</h3>
        <p className="mx-auto mt-1.5 max-w-sm text-sm leading-relaxed text-secondary">{description}</p>
      </div>
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function ErrorState({ message, action }: { message: string; action?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-md border border-danger/35 bg-danger/8 p-3 text-sm">
      <p role="alert" className="flex flex-1 items-center gap-2"><CircleAlert aria-hidden="true" size={16} className="shrink-0 text-danger" />{message}</p>
      {action}
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return <span aria-hidden="true" className={cn('inline-block h-4 w-24 max-w-full rounded bg-elevated motion-safe:animate-pulse', className)} />
}

export function Table({ className, ...props }: ComponentProps<'table'>) {
  return (
    <div className="overflow-x-auto">
      <table className={cn('w-full border-collapse text-left text-sm [&_td]:border-b [&_td]:border-line [&_td]:px-3 [&_td]:py-2 [&_th]:bg-surface [&_th]:px-3 [&_th]:py-2', className)} {...props} />
    </div>
  )
}

export function Breadcrumbs({ items }: { items: { label: string; href?: string }[] }) {
  return (
    <nav aria-label="Breadcrumb" className="min-w-0">
      <ol className="flex items-center gap-2 text-sm">
        {items.map(({ label, href }, index) => (
          <li key={label} className="flex min-w-0 items-center gap-2">
            {index > 0 && <ChevronRight aria-hidden="true" size={13} className="shrink-0 text-muted" />}
            {href ? <Link to={href} className="truncate rounded text-secondary hover:text-content">{label}</Link>
              : <span aria-current="page" className="truncate font-medium">{label}</span>}
          </li>
        ))}
      </ol>
    </nav>
  )
}

export function Metadata({ rows }: { rows: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="divide-y divide-line">
      {rows.map(({ label, value }) => (
        <div key={label} className="workspace-row flex flex-wrap items-center justify-between gap-2 text-sm">
          <dt className="text-secondary">{label}</dt>
          <dd className="min-w-0 max-w-full break-words">{value}</dd>
        </div>
      ))}
    </dl>
  )
}
