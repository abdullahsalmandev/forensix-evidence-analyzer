import { ShieldCheck } from 'lucide-react'
import { Link, Outlet } from 'react-router-dom'

export function AppLayout() {
  return (
    <div className="min-h-screen bg-canvas text-slate-100">
      <header className="border-b border-slate-800 bg-panel">
        <div className="mx-auto flex h-16 max-w-5xl items-center px-6">
          <Link to="/" className="flex items-center gap-3 rounded font-semibold focus-visible:outline-accent">
            <ShieldCheck aria-hidden="true" className="size-5 text-accent" />
            ForensiX
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-14 sm:py-20">
        <Outlet />
      </main>
    </div>
  )
}
