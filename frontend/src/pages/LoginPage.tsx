import { useState, type FormEvent, type ReactNode } from 'react'
import { Eye, EyeOff, ShieldCheck } from 'lucide-react'
import { Navigate, useLocation } from 'react-router-dom'
import { Button, IconButton, Input } from '../components/ui/controls'
import { ErrorState, Panel } from '../components/ui/display'
import { login, status } from '../features/auth/client'
import { useAuth } from '../features/auth/context'
import { safeDestination, SessionStatus } from '../features/auth/guards'
import { HttpError } from '../services/api'

export function SignInPanel({ title, children }: { title: string; children: ReactNode }) {
  return <main className="grid min-h-dvh content-center justify-items-center bg-canvas px-4 py-10">
    <Panel className="w-full max-w-md p-6 sm:p-8">
      <div className="mb-6 flex items-center gap-3 border-b border-line pb-5">
        <span className="grid size-11 place-items-center rounded-lg border border-accent/25 bg-accent/10 text-accent">
          <ShieldCheck size={24} aria-hidden="true" />
        </span>
        <div><p className="text-xl font-semibold">ForensiX</p>
          <p className="text-sm text-secondary">Digital Forensics Evidence Analyzer</p></div>
      </div>
      <h1 className="mb-4 text-2xl font-semibold">{title}</h1>
      {children}
    </Panel>
  </main>
}

export function LoginPage() {
  const { user, error, accept } = useAuth()
  const location = useLocation()
  const from = safeDestination(location.state?.from)
  const [shown, setShown] = useState(false)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState('')

  if (user) return <Navigate to={user.must_change_password ? '/change-password' : from} state={{ from }} replace />
  if (user === undefined && !error) return <SessionStatus problem={false} />

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    const form = event.currentTarget
    const values = new FormData(form)
    setFailure('')
    setPending(true)
    try {
      accept(await login(String(values.get('username')), String(values.get('password'))))
      form.reset()
    } catch (error) {
      if (status(error, 401)) setFailure('Invalid username or password.')
      else if (error instanceof HttpError && error.status === 429) {
        setFailure(`Too many attempts. Try again in ${error.retryAfter ?? 300} seconds.`)
      } else if (status(error, 422)) setFailure('Enter a valid username and password.')
      else setFailure('Sign-in is unavailable. Check the connection and try again.')
      const password = form.elements.namedItem('password')
      if (password instanceof HTMLInputElement) password.value = ''
    } finally {
      setPending(false)
    }
  }

  return <SignInPanel title="Sign in">
    <form className="grid gap-4" onSubmit={(event) => void submit(event)}>
      {(failure || error) && <ErrorState message={failure || 'The authentication service is unavailable.'} />}
      <div className="grid gap-1.5">
        <label htmlFor="login-username" className="text-sm font-medium">Username</label>
        <Input id="login-username" name="username" autoComplete="username" required maxLength={64} />
      </div>
      <div className="grid gap-1.5">
        <label htmlFor="login-password" className="text-sm font-medium">Password</label>
        <div className="flex items-center gap-2">
          <Input id="login-password" name="password" type={shown ? 'text' : 'password'}
            autoComplete="current-password" maxLength={256} required />
          <IconButton label={shown ? 'Hide password' : 'Show password'} onClick={() => setShown(!shown)}>
            {shown ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
          </IconButton>
        </div>
      </div>
      <Button variant="primary" type="submit" disabled={pending}>{pending ? 'Signing in…' : 'Sign in'}</Button>
    </form>
  </SignInPanel>
}
