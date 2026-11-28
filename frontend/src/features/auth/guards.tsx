import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { LockKeyhole } from 'lucide-react'
import { Button } from '../../components/ui/controls'
import { EmptyState, ErrorState, Skeleton } from '../../components/ui/display'
import { useAuth } from './context'

export function safeDestination(value: unknown) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') ||
    /[\\\s]/.test(value)) return '/dashboard'
  const url = new URL(value, window.location.origin)
  if (url.origin !== window.location.origin || ['/login', '/change-password'].includes(url.pathname)) {
    return '/dashboard'
  }
  return url.pathname + url.search + url.hash
}

export function SessionStatus({ problem }: { problem: boolean }) {
  const auth = useAuth()
  return <main className="mx-auto max-w-lg px-5 py-12">
    {problem
      ? <ErrorState message="The authentication service is unavailable."
          action={<Button onClick={auth.reload}>Retry connection</Button>} />
      : <p role="status" className="flex items-center gap-3 text-sm"><Skeleton />Checking session…</p>}
  </main>
}

export function RequireSession({ allowTemporary = false }: { allowTemporary?: boolean }) {
  const auth = useAuth()
  const location = useLocation()
  const from = location.pathname + location.search + location.hash
  if (auth.error || auth.user === undefined) return <SessionStatus problem={auth.error} />
  if (!auth.user) return <Navigate to="/login" state={{ from }} replace />
  if (auth.user.must_change_password && !allowTemporary) {
    return <Navigate to="/change-password" state={{ from }} replace />
  }
  return <Outlet />
}

export function RequireAdministrator() {
  const { user } = useAuth()
  if (user?.role !== 'ADMINISTRATOR') return <EmptyState icon={LockKeyhole}
    title="Access denied" description="User administration requires the Administrator role." />
  return <Outlet />
}
