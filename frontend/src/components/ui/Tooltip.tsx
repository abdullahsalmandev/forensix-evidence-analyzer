import { useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'

export function Tooltip({ label, children }: { label: string; children: ReactNode }) {
  const [position, setPosition] = useState<{ left: number; top: number } | null>(null)

  function show(anchor: HTMLElement) {
    const box = anchor.getBoundingClientRect()
    setPosition({ left: box.right + 8, top: (box.top + box.bottom) / 2 })
  }
  return (
    <div
      onMouseEnter={(event) => show(event.currentTarget)}
      onMouseLeave={() => setPosition(null)}
      onFocus={(event) => show(event.currentTarget)}
      onBlur={() => setPosition(null)}
      onKeyDown={(event) => { if (event.key === 'Escape') setPosition(null) }}
    >
      {children}
      {position && createPortal(
        <span aria-hidden="true" className="pointer-events-none fixed z-30 -translate-y-1/2 whitespace-nowrap rounded-md border border-line bg-elevated px-2.5 py-1.5 text-xs text-content shadow-lg"
          style={position}>{label}</span>,
        document.body,
      )}
    </div>
  )
}
