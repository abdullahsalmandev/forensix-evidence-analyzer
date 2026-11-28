import { Activity, Database, Server } from 'lucide-react'
import { StatusBadge } from '../components/ui/StatusBadge'
import { useSystemHealth } from '../hooks/useSystemHealth'

export function HomePage() {
  const health = useSystemHealth()
  return (
    <>
      <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">ForensiX</h1>
      <p className="mt-3 text-lg text-slate-300">Digital Forensics Evidence Analyzer</p>
      <section aria-labelledby="system-status" className="mt-10 max-w-2xl rounded-xl border border-slate-800 bg-panel">
        <div className="flex items-center gap-3 border-b border-slate-800 px-5 py-4">
          <Activity aria-hidden="true" className="size-5 text-accent" />
          <h2 id="system-status" className="font-semibold">System status</h2>
        </div>
        <dl className="divide-y divide-slate-800 px-5 text-sm">
          <div className="flex min-h-14 items-center justify-between gap-3">
            <dt className="flex items-center gap-2"><Server aria-hidden="true" className="size-4 text-slate-400" />Backend API</dt>
            <dd><StatusBadge state={health.backend} /></dd>
          </div>
          <div className="flex min-h-14 items-center justify-between gap-3">
            <dt className="flex items-center gap-2"><Database aria-hidden="true" className="size-4 text-slate-400" />Database</dt>
            <dd><StatusBadge state={health.database} readyLabel="Ready" /></dd>
          </div>
          <div className="flex min-h-14 items-center justify-between gap-3">
            <dt>Application version</dt>
            <dd className="font-mono text-slate-300" aria-live="polite">
              {health.backend === 'waiting' ? 'Checking' : health.version}
            </dd>
          </div>
        </dl>
      </section>
    </>
  )
}
