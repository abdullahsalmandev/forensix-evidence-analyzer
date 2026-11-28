import type { ComponentProps, ReactNode } from 'react'
import { cn } from '../../lib/utils'

const control = 'inline-flex min-h-9 items-center justify-center gap-2 rounded-md border px-3 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50'
const variants = {
  primary: 'border-transparent bg-accent text-canvas enabled:hover:bg-accent-hover',
  secondary: 'border-line bg-surface text-content hover:bg-elevated',
  ghost: 'border-transparent text-secondary hover:bg-surface hover:text-content',
}

export function buttonClasses(variant: keyof typeof variants = 'secondary', className?: string) {
  return cn(control, variants[variant], className)
}

export function Button({ variant, className, type = 'button', ...props }: ComponentProps<'button'> & {
  variant?: keyof typeof variants
}) {
  return <button type={type} className={buttonClasses(variant, className)} {...props} />
}

export function IconButton({ label, className, ...props }: Omit<ComponentProps<typeof Button>, 'aria-label'> & { label: string }) {
  return <Button variant="ghost" aria-label={label} title={label} className={cn('size-9 shrink-0 p-0', className)} {...props} />
}

const field = 'w-full rounded-md border border-line bg-canvas px-3 py-2 text-sm text-content placeholder:text-muted disabled:opacity-50'

export function Input({ className, ...props }: ComponentProps<'input'>) {
  return <input className={cn(field, className)} {...props} />
}

export function Textarea({ className, ...props }: ComponentProps<'textarea'>) {
  return <textarea className={cn(field, 'min-h-24', className)} {...props} />
}

export function Select({ className, ...props }: ComponentProps<'select'>) {
  return <select className={cn(field, className)} {...props} />
}

export function Checkbox({ className, ...props }: Omit<ComponentProps<'input'>, 'type'>) {
  return <input type="checkbox" className={cn('size-4 accent-accent', className)} {...props} />
}

export function Pagination({ page, pageCount, onPageChange }: {
  page: number; pageCount: number; onPageChange: (page: number) => void
}) {
  if (pageCount < 1) return null
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center gap-3">
      <Button disabled={page <= 1} onClick={() => onPageChange(page - 1)}>Previous</Button>
      <span aria-live="polite" className="font-mono text-xs text-secondary">Page {page} of {pageCount}</span>
      <Button disabled={page >= pageCount} onClick={() => onPageChange(page + 1)}>Next</Button>
    </nav>
  )
}

export function Field({ label, htmlFor, description, children }: {
  label: string; htmlFor: string; description?: string; children: ReactNode
}) {
  return (
    <div className="workspace-row grid gap-2 sm:grid-cols-[1fr_11rem] sm:items-center">
      <div>
        <label htmlFor={htmlFor} className="text-sm font-medium">{label}</label>
        {description && <p id={`${htmlFor}-description`} className="mt-1 text-xs text-secondary">{description}</p>}
      </div>
      {children}
    </div>
  )
}
