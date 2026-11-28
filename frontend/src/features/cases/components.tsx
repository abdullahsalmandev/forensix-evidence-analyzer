import { useId, useState, type FormEvent, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ArrowRight } from 'lucide-react'
import { Button, Input, Pagination, Select, Textarea, buttonClasses } from '../../components/ui/controls'
import { Badge, ErrorState, Skeleton, Table } from '../../components/ui/display'
import { Dialog } from '../../components/ui/overlays'
import { usePreferences } from '../../hooks/preferences-context'
import { formatTimestamp } from '../../lib/dates'
import { caseHref } from '../../navigation/routes'
import { useAuth } from '../auth/context'
import {
  caseKey, classifications, label, params, priorities, readCaseData, statuses,
  type CaseDetail, type CaseSummary, type Dashboard, type Page, type Person,
} from './client'

export function useDashboard() {
  const { user } = useAuth()
  return useQuery({
    queryKey: caseKey(user?.id, 'summary'), retry: false,
    queryFn: ({ signal }) => readCaseData<Dashboard>('/dashboard/summary', signal),
    refetchInterval: 10000,
  })
}

export function CaseCounts({ dashboard }: { dashboard: ReturnType<typeof useDashboard> }) {
  if (dashboard.isPending) return <p role="status"><Skeleton /><span className="sr-only">Loading case counts</span></p>
  if (dashboard.isError) return <ErrorState message="Unable to load case counts."
    action={<Button onClick={() => void dashboard.refetch()}>Retry</Button>} />
  return <dl className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
    {[['Visible cases', dashboard.data.total] as const,
      ...statuses.map((status) => [label(status), dashboard.data.counts[status]] as const),
    ].map(([name, count]) => <div key={name} className="rounded-lg border border-line bg-panel px-3 py-2">
      <dt className="text-xs text-secondary">{name}</dt><dd className="mt-1 font-mono text-lg">{count}</dd>
    </div>)}
  </dl>
}

export function DateValue({ value, utc = false }: { value: string; utc?: boolean }) {
  const { preferences } = usePreferences()
  return <time className="font-mono text-xs" dateTime={value}>
    {formatTimestamp(Date.parse(value), utc ? 'utc' : preferences.timezone)}
  </time>
}

export function CasesTable({ cases }: { cases: CaseSummary[] }) {
  return <Table aria-label="Cases">
    <thead><tr><th>Case number</th><th>Title</th><th>Status</th><th>Priority</th>
      <th>Classification</th><th>Lead investigator</th><th>Updated</th><th>Open</th></tr></thead>
    <tbody>{cases.map((entry) => <tr key={entry.id}>
      <td className="font-mono whitespace-nowrap text-accent">{entry.case_number}</td>
      <td className="min-w-36 font-medium break-words">{entry.title}</td>
      <td><Badge>{label(entry.status)}</Badge></td><td><Badge>{label(entry.priority)}</Badge></td>
      <td><Badge>{label(entry.classification)}</Badge></td>
      <td>{entry.lead_investigator?.display_name ?? 'Unassigned'}</td>
      <td><DateValue value={entry.updated_at} /></td>
      <td><Link className={buttonClasses('ghost')} to={caseHref(entry.id)} aria-label={`Open ${entry.title}`}>
        <ArrowRight size={16} aria-hidden="true" />
      </Link></td>
    </tr>)}</tbody>
  </Table>
}

export function EnumSelect({ label: title, values, all, ...props }: {
  label: string; values: readonly string[]; all?: string
} & React.ComponentProps<'select'>) {
  const id = useId()
  return <div className="grid gap-1 text-sm"><label htmlFor={id}>{title}</label>
    <Select {...props} id={id}>
      {all && <option value="">{all}</option>}
      {values.map((value) => <option key={value} value={value}>{label(value)}</option>)}
    </Select>
  </div>
}

export function PersonPicker({ title, name = 'user_id', assignedCase, investigatorsOnly = false,
  optional = false, selected,
}: { title: string; name?: string; assignedCase?: string; investigatorsOnly?: boolean
  optional?: boolean; selected?: Person }) {
  const { user } = useAuth()
  const [search, setSearch] = useState('')
  const id = useId()
  const query = useQuery({
    queryKey: caseKey(user?.id, 'eligible', search, assignedCase, investigatorsOnly), retry: false,
    queryFn: ({ signal }) => readCaseData<Page<Person>>(`/cases/eligible-members${params({
      search, case_id: assignedCase ?? '', role: investigatorsOnly ? 'INVESTIGATOR' : '',
    })}`, signal),
  })
  const people = query.data?.items ?? []
  const options = selected && !people.some((person) => person.id === selected.id)
    ? [selected, ...people] : people
  return <div className="grid gap-2">
    <label className="grid gap-1 text-sm">Search eligible users
      <Input value={search} maxLength={160} onChange={(event) => setSearch(event.target.value)} />
    </label>
    <div className="grid gap-1 text-sm"><label htmlFor={id}>{title}</label>
      <Select id={id} name={name} required={!optional} defaultValue={selected?.id ?? ''}
        aria-busy={query.isFetching}>
        <option value="">{optional ? 'Unassigned' : 'Select an account'}</option>
        {options.map((person) => <option key={person.id} value={person.id}>
          {person.display_name} ({person.username}) · {label(person.role)}
        </option>)}
      </Select>
    </div>
    {query.isError && <span role="alert" className="text-xs text-danger">Unable to load eligible users.</span>}
    {query.data && query.data.total > people.length &&
      <p className="text-xs text-secondary">Search by username or display name for more matches.</p>}
  </div>
}

export function FormDialog({ title, pending, error, close, submit, children, submitLabel }: {
  title: string; pending: boolean; error: string; close: () => void
  submit: (data: FormData) => void; children: ReactNode; submitLabel?: string
}) {
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!pending) submit(new FormData(event.currentTarget))
  }
  return <Dialog open title={title} onClose={pending ? () => undefined : close}>
    <form onSubmit={onSubmit} className="grid max-h-[70dvh] gap-3 overflow-y-auto p-1">
      {error && <ErrorState message={error} />}
      {children}
      <div className="flex flex-wrap justify-end gap-2">
        <Button disabled={pending} onClick={close}>Cancel</Button>
        <Button variant="primary" type="submit" disabled={pending}>{pending ? 'Saving…' : submitLabel ?? title}</Button>
      </div>
    </form>
  </Dialog>
}

export function CaseFields({ existing, includeDescription }: {
  existing?: CaseDetail; includeDescription: boolean
}) {
  const descriptionId = useId()
  return <>
    <label className="grid gap-1 text-sm">Case title
      <Input name="title" defaultValue={existing?.title} maxLength={240} required />
    </label>
    {includeDescription && <div className="grid gap-1 text-sm"><label htmlFor={descriptionId}>Description</label>
      <Textarea id={descriptionId} name="description" maxLength={10000} defaultValue={
        existing?.content_access ? existing.description ?? '' : ''
      } />
    </div>}
    <EnumSelect label="Priority" name="priority" values={priorities} defaultValue={existing?.priority ?? 'MEDIUM'} />
    <EnumSelect label="Classification" name="classification" values={classifications}
      defaultValue={existing?.classification ?? 'INTERNAL'} />
  </>
}

export function PageControls({ data, setPage }: { data: Page<unknown>; setPage: (page: number) => void }) {
  return <Pagination page={data.page} pageCount={Math.max(data.page, Math.ceil(data.total / data.page_size))}
    onPageChange={setPage} />
}
