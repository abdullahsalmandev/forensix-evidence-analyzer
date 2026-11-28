import { Link } from 'react-router-dom'
import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldCheck, UserPlus } from 'lucide-react'
import { Button, Input, Pagination, Select } from '../components/ui/controls'
import { Badge, ErrorState, PageHeader, Panel, SectionHeader, Skeleton, Table } from '../components/ui/display'
import { ConfirmationDialog, Dialog } from '../components/ui/overlays'
import { useToast } from '../hooks/toast-context'
import { displayRole, parseUser, protectedGet, protectedWrite, roles, status, type Role, type User } from '../features/auth/client'
import { useAuth } from '../features/auth/context'
import { InvalidResponseError } from '../services/api'

type Action = { kind: 'create' } | { kind: 'edit' | 'reset' | 'active'; user: User }

async function fetchUsers(page: number, search: string, role: string, active: string, signal: AbortSignal) {
  const params = new URLSearchParams({ page: String(page), search })
  if (role) params.set('role', role)
  if (active) params.set('active', active)
  const data = await protectedGet(`/users?${params}`, signal)
  if (!data || typeof data !== 'object' || !('items' in data) || !Array.isArray(data.items) ||
    !('total' in data) || typeof data.total !== 'number' ||
    !('page_size' in data) || typeof data.page_size !== 'number' || data.page_size < 1) {
    throw new InvalidResponseError()
  }
  return { items: data.items.map(parseUser), total: data.total, pageSize: data.page_size }
}

function Editor({ action, currentUser, pending, error, close, submit }: {
  action: Exclude<Action, { kind: 'active' }>
  currentUser: string
  pending: boolean
  error: string
  close: () => void
  submit: (values: FormData) => void
}) {
  const user = 'user' in action ? action.user : undefined
  const title = action.kind === 'create' ? 'Create user' : action.kind === 'reset' ? 'Reset password' : 'Edit user'
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!pending) submit(new FormData(event.currentTarget))
  }
  return <Dialog open onClose={pending ? () => undefined : close} title={title}
    description={action.kind === 'edit' ? 'Update the selected account.' :
      'Set a temporary password. The user must change it after signing in.'}>
    <form onSubmit={save} className="grid gap-3">
      {error && <ErrorState message={error} />}
      {action.kind !== 'reset' && <>
        <label className="grid gap-1 text-sm">Username
          <Input name="username" defaultValue={user?.username} minLength={3} maxLength={64} required autoComplete="off" />
        </label>
        <label className="grid gap-1 text-sm">Display name
          <Input name="display_name" defaultValue={user?.display_name} maxLength={160} required />
        </label>
        <label className="grid gap-1 text-sm">Email
          <Input name="email" type="email" defaultValue={user?.email} maxLength={254} required />
        </label>
        <label className="grid gap-1 text-sm">Role
          <Select name="role" defaultValue={user?.role ?? 'INVESTIGATOR'} disabled={user?.id === currentUser}>
            {roles.map((role) => <option value={role} key={role}>{displayRole(role)}</option>)}
          </Select>
        </label>
      </>}
      {action.kind !== 'edit' && <label className="grid gap-1 text-sm">Temporary password
        <Input name="password" type="password" autoComplete="new-password" minLength={15} maxLength={256} required />
      </label>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button disabled={pending} onClick={close}>Cancel</Button>
        <Button disabled={pending} variant="primary" type="submit">{pending ? 'Working…' : title}</Button>
      </div>
    </form>
  </Dialog>
}

export function AdministrationPage() {
  const auth = useAuth()
  const account = auth.user!
  const cache = useQueryClient()
  const notifier = useToast()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [role, setRole] = useState('')
  const [active, setActive] = useState('')
  const [action, setAction] = useState<Action | null>(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const scope = ['protected', account.id, 'users'] as const
  const query = useQuery({ queryKey: [...scope, page, search, role, active], retry: false,
    queryFn: ({ signal }) => fetchUsers(page, search, role, active, signal) })

  function choose(next: Action | null) {
    setError('')
    setAction(next)
  }

  function showError(error: unknown) {
    if (status(error, 409)) return 'The account already exists or the change would lock out an administrator.'
    if (status(error, 422)) return 'Check the account fields and use a unique temporary password with 15–256 characters.'
    if (status(error, 403)) return 'Administrator access is required to make this change.'
    return 'The operation could not be confirmed. Refresh the list before trying again.'
  }

  async function save(selection: Action, data?: FormData) {
    if (pending) return
    setPending(true)
    setError('')
    try {
      if (selection.kind === 'active') {
        await protectedWrite(`/users/${selection.user.id}/${selection.user.is_active ? 'deactivate' : 'activate'}`, 'POST')
      } else if (selection.kind === 'reset') {
        await protectedWrite(`/users/${selection.user.id}/reset-password`, 'POST', { password: data?.get('password') })
      } else {
        const fields = { username: data?.get('username'), display_name: data?.get('display_name'),
          email: data?.get('email'), ...(data?.has('role') ? { role: data.get('role') as Role } : {}) }
        if (selection.kind === 'create') {
          await protectedWrite('/users', 'POST', { ...fields, password: data?.get('password') })
        } else await protectedWrite(`/users/${selection.user.id}`, 'PATCH', fields)
      }
      setAction(null)
      await cache.invalidateQueries({ queryKey: scope })
      notifier('Account change saved.')
      if ('user' in selection && selection.user.id === account.id) auth.reload()
    } catch (error) {
      setError(showError(error))
      if (status(error, 401) || status(error, 403)) auth.reload()
    } finally {
      setPending(false)
    }
  }

  return <>
    <PageHeader title="Administration" icon={ShieldCheck}
      description="Manage investigator accounts, roles, and access."
      action={<Button variant="primary" onClick={() => choose({ kind: 'create' })} disabled={pending}>
        <UserPlus size={16} aria-hidden="true" />
        Create user</Button>} />
    <Link to="/detection-sets" className="mb-4 inline-block text-sm text-accent underline">Manage detection sets</Link>
    <Panel aria-labelledby="user-management">
      <SectionHeader title="User management" id="user-management" icon={ShieldCheck} />
      <div className="space-y-4 p-4">
        {!action && error && <ErrorState message={error} />}
        <div className="grid gap-3 sm:grid-cols-[2fr_1fr_1fr]">
          <Input aria-label="Search users" value={search} maxLength={160} placeholder="Search username or display name"
            onChange={(event) => { setSearch(event.currentTarget.value); setPage(1) }} />
          <Select aria-label="Filter by role" value={role} onChange={(event) => { setRole(event.currentTarget.value); setPage(1) }}>
            <option value="">All roles</option>
            {roles.map((role) => <option value={role} key={role}>{displayRole(role)}</option>)}
          </Select>
          <Select aria-label="Filter by status" value={active} onChange={(event) => { setActive(event.currentTarget.value); setPage(1) }}>
            <option value="">All statuses</option><option value="true">Active</option><option value="false">Inactive</option>
          </Select>
        </div>
        {query.isPending ? <p role="status"><Skeleton /><span className="sr-only">Loading accounts</span></p>
          : query.isError ? <ErrorState message="Unable to load user accounts."
              action={<Button onClick={() => void query.refetch()}>Retry</Button>} />
          : <>
            {!query.data.items.length ? <p className="text-sm text-secondary">No accounts match the selected filters.</p>
              : <Table aria-label="User accounts">
                <thead><tr><th>Account</th><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>{query.data.items.map((user) => <tr key={user.id}>
                  <td><span className="font-medium">{user.display_name}</span><br /><span className="text-xs text-secondary">{user.username}</span></td>
                  <td>{user.email}</td><td>{displayRole(user.role)}</td>
                  <td><Badge>{user.is_active ? 'Active' : 'Inactive'}</Badge>
                    {user.must_change_password && <span className="ml-2 text-xs text-secondary">Password change required</span>}</td>
                  <td><div className="flex flex-wrap gap-1">
                    <Button disabled={pending} onClick={() => choose({ kind: 'edit', user })}>Edit</Button>
                    <Button disabled={pending || user.id === account.id} onClick={() => choose({ kind: 'reset', user })}>Reset password</Button>
                    <Button disabled={pending || user.id === account.id} onClick={() => choose({ kind: 'active', user })}>
                      {user.is_active ? 'Deactivate' : 'Activate'}</Button>
                  </div></td>
                </tr>)}</tbody>
              </Table>}
            <Pagination page={page} pageCount={Math.max(page, Math.ceil(query.data.total / query.data.pageSize))}
              onPageChange={setPage} />
          </>}
      </div>
    </Panel>
    {action && action.kind !== 'active' && <Editor key={action.kind} action={action} currentUser={account.id}
      pending={pending} error={error} close={() => choose(null)} submit={(values) => void save(action, values)} />}
    {action?.kind === 'active' && <ConfirmationDialog open
      title={action.user.is_active ? 'Deactivate account?' : 'Activate account?'}
      description={action.user.is_active
        ? `Deactivate ${action.user.display_name} and revoke their active sessions.`
        : `Allow ${action.user.display_name} to sign in again.`}
      confirmLabel={action.user.is_active ? 'Deactivate account' : 'Activate account'}
      onClose={() => setAction(null)} onConfirm={() => void save(action)} />}
  </>
}
