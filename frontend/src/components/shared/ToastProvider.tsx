import { useEffect, useState, type ReactNode } from 'react'
import { X } from 'lucide-react'
import { ToastContext } from '../../hooks/toast-context'
import { IconButton } from '../ui/controls'

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toast, setToast] = useState<{ message: string } | null>(null)
  useEffect(() => {
    if (!toast) return
    const timeout = window.setTimeout(() => setToast(null), 5000)
    return () => window.clearTimeout(timeout)
  }, [toast])

  return (
    <ToastContext.Provider value={(message) => setToast({ message })}>
      {children}
      <div aria-live="polite" className="fixed right-3 bottom-12 z-20 max-w-[calc(100vw-1.5rem)]">
        {toast && <div className="flex items-center gap-4 rounded-md border border-line bg-elevated px-3 py-1.5 text-sm shadow-lg">
          {toast.message}
          <IconButton label="Dismiss notification" onClick={() => setToast(null)}><X aria-hidden="true" size={14} /></IconButton>
        </div>}
      </div>
    </ToastContext.Provider>
  )
}
