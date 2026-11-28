import { useEffect, useId, useRef, type ReactNode } from 'react'
import { ChevronDown, X } from 'lucide-react'
import { Button, IconButton, buttonClasses } from './controls'

export function DropdownMenu({ label, items }: {
  label: string; items: { label: string; onSelect: () => void; disabled?: boolean }[]
}) {
  const details = useRef<HTMLDetailsElement>(null)
  const trigger = useRef<HTMLElement>(null)

  function close() {
    if (details.current) details.current.open = false
    trigger.current?.focus()
  }

  return (
    <details ref={details} className="relative w-fit"
      onKeyDown={(event) => { if (event.key === 'Escape' && details.current?.open) close() }}
      onBlur={(event) => { if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false }}>
      <summary ref={trigger} className={buttonClasses('secondary', 'list-none')}>
        <span className="max-w-24 truncate sm:max-w-44">{label}</span><ChevronDown className="shrink-0" aria-hidden="true" size={14} />
      </summary>
      <ul aria-label={label} className="absolute right-0 z-20 mt-1 min-w-44 rounded-md border border-line bg-elevated p-1 shadow-lg">
        {items.map((item) => (
          <li key={item.label}>
            <Button variant="ghost" className="w-full justify-start" disabled={item.disabled}
              onClick={() => { close(); item.onSelect() }}>{item.label}</Button>
          </li>
        ))}
      </ul>
    </details>
  )
}

export function Dialog({ open, onClose, title, description, children }: {
  open: boolean; onClose: () => void; title: string; description?: string; children: ReactNode
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const descriptionId = useId()

  useEffect(() => {
    const element = dialog.current
    if (!element) return
    if (open && !element.open) element.showModal()
    if (!open && element.open) element.close()
  }, [open])

  return (
    <dialog ref={dialog} aria-labelledby={titleId} aria-describedby={description ? descriptionId : undefined}
      onCancel={(event) => { event.preventDefault(); onClose() }}
      className="fixed inset-0 m-auto w-[min(90vw,30rem)] rounded-lg border border-line bg-panel p-5 text-content shadow-xl">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 id={titleId} className="text-lg font-semibold">{title}</h2>
        <IconButton label="Close dialog" autoFocus onClick={onClose}><X aria-hidden="true" size={17} /></IconButton>
      </div>
      {description && <p id={descriptionId} className="mb-4 text-sm text-secondary">{description}</p>}
      {children}
    </dialog>
  )
}

export function ConfirmationDialog({ open, title, description, confirmLabel, onClose, onConfirm }: {
  open: boolean; title: string; description: string; confirmLabel: string;
  onClose: () => void; onConfirm: () => void
}) {
  return (
    <Dialog open={open} title={title} description={description} onClose={onClose}>
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="primary" onClick={() => { onConfirm(); onClose() }}>{confirmLabel}</Button>
      </div>
    </Dialog>
  )
}
