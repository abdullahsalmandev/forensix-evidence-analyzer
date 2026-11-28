import { useId, useRef, useState, type ReactNode } from 'react'
import { cn } from '../../lib/utils'

export function Tabs({ label, tabs }: { label: string; tabs: { label: string; content: ReactNode }[] }) {
  const [selected, setSelected] = useState(0)
  const id = useId()
  const buttons = useRef<(HTMLButtonElement | null)[]>([])
  return (
    <div>
      <div role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-line">
        {tabs.map((tab, index) => (
          <button key={tab.label} id={`${id}-tab-${index}`} type="button" role="tab"
            ref={(node) => { buttons.current[index] = node }}
            aria-controls={`${id}-panel-${index}`} aria-selected={selected === index}
            tabIndex={selected === index ? 0 : -1} onClick={() => setSelected(index)}
            onKeyDown={(event) => {
              const destinations: Record<string, number> = {
                ArrowLeft: (index + tabs.length - 1) % tabs.length,
                ArrowRight: (index + 1) % tabs.length,
                Home: 0,
                End: tabs.length - 1,
              }
              const next = destinations[event.key]
              if (next === undefined) return
              event.preventDefault()
              setSelected(next)
              buttons.current[next]?.focus()
            }}
            className={cn('border-b-2 px-3 py-2 text-sm', selected === index ? 'border-accent text-content' : 'border-transparent text-secondary')}>
            {tab.label}
          </button>
        ))}
      </div>
      {tabs.map((tab, index) => (
        <div key={tab.label} id={`${id}-panel-${index}`} role="tabpanel" aria-labelledby={`${id}-tab-${index}`}
          hidden={selected !== index} tabIndex={0}>{tab.content}</div>
      ))}
    </div>
  )
}
