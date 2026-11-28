import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { KeyRound, ShieldCheck, UserRound } from 'lucide-react'
import { Button, Input, buttonClasses } from '../components/ui/controls'
import { Badge, ErrorState, Metadata, PageHeader, Panel, SectionHeader, Skeleton, Table } from '../components/ui/display'
import { ConfirmationDialog } from '../components/ui/overlays'
import { usePreferences } from '../hooks/preferences-context'
import { useToast } from '../hooks/toast-context'
import { displayRole, parseSessions, protectedGet, protectedWrite, status } from '../features/auth/client'
import { useAuth } from '../features/auth/context'
import { safeDestination } from '../features/auth/guards'
import { formatTimestamp } from '../lib/dates'
import { SignInPanel } from './LoginPage'

export function ChangePasswordPage() {
  const auth = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const notifier = useToast()

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    const form = event.currentTarget
    const data = new FormData(form)
    const next = String(data.get('new'))
    if (next !== data.get('confirmation')) {
      setError('The new passwords do not match.')
      return
    }
    setPending(true)
    setError('')
    setNotice('')
    try {
      await protectedWrite('/auth/change-password', 'POST', {
        current_password: String(data.get('current')), new_password: next,
      })
      form.reset()
      auth.accept(null)
      notifier('Password changed. Sign in with your new password.')
      navigate('/login', { state: { from: safeDestination(location.state?.from) }, replace: true })
    } catch (error) {
      if (status(error, 401)) setError('The current password is incorrect or the session expired.')
      else if (status(error, 422)) setError('Choose a different password with 15–256 characters and avoid common passwords.')
      else setError('Unable to change the password. Check the connection.')
    } finally {
      setPending(false)
    }
  }

  async function signOut() {
    setPending(true)
    try {
      await protectedWrite('/auth/logout', 'POST')
      auth.accept(null)
      navigate('/login', { replace: true })
    } catch {
      setNotice('Sign-out could not be confirmed. Try again.')
    } finally {
      setPending(false)
    }
  }

  return <SignInPanel title="Change password">
    {auth.user?.must_change_password &&
      <p className="mb-4 text-sm text-secondary">Replace your temporary password to open the workbench.</p>}
    <form onSubmit={(event) => void submit(event)} className="grid gap-4">
      {(error || notice) && <ErrorState message={error || notice} />}
      {[
        { name: 'current', label: 'Current password', autocomplete: 'current-password' },
        { name: 'new', label: 'New password', autocomplete: 'new-password' },
        { name: 'confirmation', label: 'Confirm new password', autocomplete: 'new-password' },
      ].map(({ name, label, autocomplete }) => <div key={name} className="grid gap-1.5">
        <label htmlFor={name} className="text-sm font-medium">{label}</label>
        <Input id={name} name={name} type="password" autoComplete={autocomplete} required
          minLength={name === 'current' ? undefined : 15} maxLength={256} />
      </div>)}
      <Button variant="primary" type="submit" disabled={pending}>{pending ? 'Working…' : 'Change password'}</Button>
    </form>
    <div className="mt-4 flex flex-wrap items-center gap-2">
      {!auth.user?.must_change_password && <Link className={buttonClasses('ghost')} to="/account">Back to account</Link>}
      <Button variant="ghost" disabled={pending} onClick={() => void signOut()}>Sign out</Button>
    </div>
  </SignInPanel>
}

export function AccountPage() {
  const auth = useAuth()
  const cache = useQueryClient()
  const notifier = useToast()
  const { preferences } = usePreferences()
  const [confirmation, setConfirmation] = useState<{ id: string; current: boolean } | 'all' | null>(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const user = auth.user!
  const queryKey = ['protected', user.id, 'sessions'] as const
  const query = useQuery({
    queryKey, retry: false,
    queryFn: ({ signal }) => protectedGet('/auth/sessions', signal).then(parseSessions),
  })

  async function revoke(target: NonNullable<typeof confirmation>) {
    setPending(true)
    setError('')
    try {
      if (target === 'all') await protectedWrite('/auth/logout-all', 'POST')
      else await protectedWrite(`/auth/sessions/${target.id}`, 'DELETE')
      if (target === 'all' || target.current) auth.accept(null)
      else await cache.invalidateQueries({ queryKey })
      notifier(target === 'all' ? 'Signed out from all sessions.' : 'Session revoked.')
    } catch {
      setError('Unable to revoke the session. Check your connection and try again.')
      auth.reload()
    } finally {
      setPending(false)
    }
  }

  function timestamp(value: string | null) {
    return value ? formatTimestamp(Date.parse(value), preferences.timezone) : 'Unavailable'
  }

  return <>
    <PageHeader title="Account" icon={UserRound} description="Manage your profile, password, and active sessions."
      action={<Link to="/change-password" className={buttonClasses('secondary')}>
        <KeyRound size={15} aria-hidden="true" />Change password</Link>} />
    <div className="grid gap-4">
      <Panel aria-labelledby="account-profile">
        <SectionHeader id="account-profile" title="Profile" icon={UserRound} />
        <div className="px-4 sm:px-5"><Metadata rows={[
          { label: 'Display name', value: user.display_name },
          { label: 'Username', value: user.username },
          { label: 'Email', value: user.email },
          { label: 'Role', value: displayRole(user.role) },
        ]} /></div>
      </Panel>
      <Panel aria-labelledby="account-sessions">
        <SectionHeader title="Active sessions" id="account-sessions" icon={ShieldCheck}
          action={<Button disabled={pending} onClick={() => setConfirmation('all')}>Sign out all sessions</Button>} />
        <div className="space-y-3 p-4">
          {error && <ErrorState message={error} />}
          {query.isPending ? <p role="status"><Skeleton /><span className="sr-only">Loading sessions</span></p>
            : query.isError ? <ErrorState message="Unable to load active sessions."
                action={<Button onClick={() => void query.refetch()}>Retry</Button>} />
            : !query.data.length ? <p className="text-sm text-secondary">No active sessions.</p>
            : <Table aria-label="Active sessions">
              <thead><tr><th>Session</th><th>Created</th><th>Last used</th><th>Expires</th><th>Actions</th></tr></thead>
              <tbody>{query.data.map((row) => <tr key={row.id}>
                <td>{row.current ? <Badge>Current session</Badge> : 'Other session'}</td>
                <td className="font-mono text-xs">{timestamp(row.created_at)}</td>
                <td className="font-mono text-xs">{timestamp(row.last_used_at)}</td>
                <td className="font-mono text-xs">{timestamp(row.expires_at)}</td>
                <td><Button disabled={pending} onClick={() => setConfirmation(row)}>Revoke</Button></td>
              </tr>)}</tbody>
            </Table>}
        </div>
      </Panel>
    </div>
    <ConfirmationDialog open={confirmation !== null} title={confirmation === 'all' ? 'Sign out all sessions?' : 'Revoke session?'}
      description="Revoked sessions lose access immediately and require a new sign-in."
      confirmLabel={confirmation === 'all' ? 'Sign out all' : 'Revoke session'}
      onClose={() => setConfirmation(null)}
      onConfirm={() => { if (confirmation) void revoke(confirmation) }} />
  </>
}
