import { useId, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { BriefcaseBusiness } from 'lucide-react'
import { Button, Textarea } from '../components/ui/controls'
import { Badge, ErrorState, Metadata, PageHeader, Panel, Skeleton, Table } from '../components/ui/display'
import { Dialog } from '../components/ui/overlays'
import { Tabs } from '../components/ui/Tabs'
import { useAuth } from '../features/auth/context'
import { caseError, caseKey, label, params, readCaseData, writeCaseData,
  type Activity, type CaseDetail, type CaseStatus, type Membership, type Note,
  type Page, type Revision, type WorkflowSummary } from '../features/cases/client'
import { CaseFields, DateValue, FormDialog, PageControls, PersonPicker } from '../features/cases/components'
import { useActiveCase } from '../features/cases/context'
import { WorkflowMetrics } from '../features/reporting/WorkflowMetrics'
import { useToast } from '../hooks/toast-context'

function useCaseMutation() {
  const cache = useQueryClient()
  const { user } = useAuth()
  const notify = useToast()
  return useMutation({
    mutationFn: ({ path, method, payload }: { path: string; method: string; payload: object }) =>
      writeCaseData(path, method, payload),
    onSuccess: async () => {
      notify('Case updated.')
      await cache.invalidateQueries({ queryKey: caseKey(user?.id) })
    },
    onError: () => { void cache.invalidateQueries({ queryKey: caseKey(user?.id, 'detail') }) },
  })
}

function usePage<T>(path: string) {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: caseKey(user?.id, path, page), retry: false,
    queryFn: ({ signal }) => readCaseData<Page<T>>(`${path}${params({ page })}`, signal),
    refetchInterval: 10000,
  })
  return { query, setPage }
}

function Results<T>({ result, empty, children }: {
  result: ReturnType<typeof usePage<T>>; empty: string; children: (items: T[]) => ReactNode
}) {
  const { query, setPage } = result
  if (query.isPending) return <p role="status"><Skeleton /><span className="sr-only">Loading case records</span></p>
  if (query.isError) return <ErrorState message={caseError(query.error)}
    action={<Button onClick={() => void query.refetch()}>Retry</Button>} />
  return <>
    {query.data.items.length ? children(query.data.items) : <p className="text-sm text-secondary">{empty}</p>}
    <PageControls data={query.data} setPage={setPage} />
  </>
}

function transitionLabel(entry: CaseDetail, next: CaseStatus) {
  if (next === 'UNDER_ANALYSIS') {
    if (entry.status === 'UNDER_REVIEW') return 'Return to analysis'
    if (entry.status === 'CLOSED') return 'Reopen case'
    return 'Start analysis'
  }
  return { UNDER_REVIEW: 'Submit for review', CLOSED: 'Close case',
    ARCHIVED: 'Archive case', OPEN: 'Open case' }[next]
}

function Overview({ entry }: { entry: CaseDetail }) {
  const base = `/cases/${entry.id}`
  const mutation = useCaseMutation()
  const { user } = useAuth()
  const workflow = useQuery({
    queryKey: caseKey(user?.id, base, 'workflow-summary'),
    queryFn: ({ signal }) => readCaseData<WorkflowSummary>(`${base}/workflow-summary`, signal),
    enabled: entry.content_access,
    refetchInterval: 10000,
  })
  const [action, setAction] = useState<{ snapshot: CaseDetail; status?: CaseStatus } | null>(null)
  const start = (status?: CaseStatus) => { mutation.reset(); setAction({ snapshot: entry, status }) }
  const rows = [
    { label: 'Case number', value: <code>{entry.case_number}</code> },
    { label: 'Status', value: <Badge>{label(entry.status)}</Badge> },
    { label: 'Priority', value: <Badge>{label(entry.priority)}</Badge> },
    { label: 'Classification', value: <Badge>{label(entry.classification)}</Badge> },
    { label: 'Lead investigator', value: entry.lead_investigator?.display_name ?? 'Unassigned' },
    { label: 'Created', value: <DateValue value={entry.created_at} /> },
    { label: 'Updated', value: <DateValue value={entry.updated_at} /> },
  ]
  if (entry.closed_at) rows.push({ label: 'Closed', value: <DateValue value={entry.closed_at} /> })
  if (entry.archived_at) rows.push({ label: 'Archived', value: <DateValue value={entry.archived_at} /> })
  const totals = workflow.data
  const nextStep = !totals ? null
    : totals.integrity_warnings ? { path: 'evidence', label: 'Review evidence integrity warnings' }
    : entry.status === 'CLOSED' || entry.status === 'ARCHIVED' ? null
    : !totals.evidence ? { path: 'evidence', label: 'Open evidence intake' }
    : !totals.jobs ? { path: 'files', label: 'Open File Explorer to index evidence' }
    : totals.findings_by_status.UNDER_REVIEW ? { path: 'findings', label: 'Open findings awaiting review' }
    : !totals.checkpoints ? { path: 'custody', label: 'Review custody and checkpoint coverage' }
    : !totals.reports ? { path: 'reports', label: 'Open the report workspace' } : null
  const needsReason = Boolean(action?.status && (
    action.status === 'CLOSED' || action.status === 'ARCHIVED' ||
    action.snapshot.status === 'CLOSED' || action.snapshot.status === 'UNDER_REVIEW'
  ))

  function submit(form: FormData) {
    if (!action) return
    const { snapshot, status } = action
    const payload = status
      ? { status, reason: String(form.get('reason') ?? '').trim() || null, version: snapshot.version }
      : { ...Object.fromEntries(form), version: snapshot.version }
    mutation.mutate({ path: status ? `${base}/transitions` : base,
      method: status ? 'POST' : 'PATCH', payload }, { onSuccess: () => setAction(null) })
  }

  return <div className="grid gap-4 p-4">
    <div className="flex flex-wrap gap-2">
      {entry.can_edit && <Button onClick={() => start()}>Edit case</Button>}
      {entry.transitions.map((next) => <Button key={next} onClick={() => start(next)}>
        {transitionLabel(entry, next)}
      </Button>)}
    </div>
    <Metadata rows={rows} />
    {entry.content_access ? <section aria-label="Description">
      <h2 className="mb-2 text-sm font-semibold">Description</h2>
      <p className="text-sm whitespace-pre-wrap break-words text-secondary">{entry.description || 'No description provided.'}</p>
    </section> : <p className="text-sm text-secondary">Investigation content requires an active investigator or reviewer assignment.</p>}
    {entry.content_access && <section aria-label="Investigation summary" className="grid gap-2">
      <h2 className="text-sm font-semibold">Investigation summary</h2>
      {workflow.isPending && <p role="status">Loading investigation totals…</p>}
      {workflow.isError && <p role="alert">Investigation totals unavailable.</p>}
      {workflow.data && <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
        <WorkflowMetrics data={workflow.data} caseId={entry.id} />
      </ul>}
      {nextStep && <Link className="text-sm text-accent underline" to={`${base}/${nextStep.path}`}>{nextStep.label}</Link>}
    </section>}
    {action && <FormDialog title={action.status ? transitionLabel(action.snapshot, action.status) : 'Edit case'}
      submitLabel={action.status ? 'Confirm transition' : 'Save case'} pending={mutation.isPending}
      error={mutation.isError ? caseError(mutation.error) : ''}
      close={() => setAction(null)} submit={submit}>
      {action.status ? <label className="grid gap-1 text-sm">{needsReason ? 'Reason (required)' : 'Reason (optional)'}
        <Textarea name="reason" required={needsReason} minLength={5} maxLength={1000} />
      </label> : <CaseFields existing={action.snapshot} includeDescription={action.snapshot.content_access} />}
    </FormDialog>}
  </div>
}

type MemberAction = { kind: 'assign' | 'lead' | 'revoke'; snapshot: CaseDetail; member?: Membership }

function Members({ entry }: { entry: CaseDetail }) {
  const path = `/cases/${entry.id}/members`
  const result = usePage<Membership>(path)
  const mutation = useCaseMutation()
  const [action, setAction] = useState<MemberAction | null>(null)
  const start = (kind: MemberAction['kind'], member?: Membership) => {
    mutation.reset()
    setAction({ kind, snapshot: entry, member })
  }

  function submit(data: FormData) {
    if (!action) return
    const user_id = data.get('user_id') || null
    let request = { path, method: 'POST', payload: {} }
    if (action.kind === 'assign') request = { ...request, payload: { user_id } }
    if (action.kind === 'lead') request = { path: `/cases/${entry.id}/lead-investigator`,
      method: 'PUT', payload: { user_id, version: action.snapshot.version } }
    if (action.kind === 'revoke') request = { ...request, path: `${path}/${action.member?.id}/revoke` }
    mutation.mutate(request, { onSuccess: () => setAction(null) })
  }

  const title = action?.kind === 'assign' ? 'Assign member' : action?.kind === 'lead' ? 'Replace lead' : 'Revoke membership'
  return <div className="grid gap-3 p-4">
    {entry.can_manage_members && <div className="flex flex-wrap gap-2">
      <Button onClick={() => start('assign')}>Assign member</Button>
      <Button onClick={() => start('lead')}>Replace lead</Button>
    </div>}
    <Results result={result} empty="No case members.">{(items) => <Table aria-label="Case members">
      <thead><tr><th>Account</th><th>Role</th><th>Assigned</th><th>Membership</th>
        {entry.can_manage_members && <th>Actions</th>}</tr></thead>
      <tbody>{items.map((item) => <tr key={item.id}>
        <td>{item.member.display_name}<br /><span className="text-xs text-secondary">{item.member.username}</span></td>
        <td>{label(item.member.role)}{!item.revoked_at && item.member.id === entry.lead_investigator?.id &&
          <Badge className="ml-2">Lead</Badge>}</td>
        <td><DateValue value={item.assigned_at} /></td>
        <td>{item.revoked_at ? <>Revoked · <DateValue value={item.revoked_at} /></> : 'Active'}</td>
        {entry.can_manage_members && <td>{!item.revoked_at && <Button onClick={() => start('revoke', item)}>Revoke</Button>}</td>}
      </tr>)}</tbody>
    </Table>}</Results>
    {action && <FormDialog title={title} pending={mutation.isPending}
      error={mutation.isError ? caseError(mutation.error) : ''} close={() => setAction(null)} submit={submit}>
      {action.kind === 'revoke' ? <p className="text-sm text-secondary">
        Revoke access for {action.member?.member.display_name}? The previous assignment remains in case history.
      </p> : <PersonPicker title={action.kind === 'lead' ? 'Lead investigator' : 'Eligible member'}
        assignedCase={action.kind === 'lead' ? entry.id : undefined}
        investigatorsOnly={action.kind === 'lead'} optional={action.kind === 'lead'}
        selected={action.kind === 'lead' ? action.snapshot.lead_investigator ?? undefined : undefined} />}
    </FormDialog>}
  </div>
}

function NoteHistory({ path, close }: { path: string; close: () => void }) {
  const result = usePage<Revision>(path)
  return <Dialog open title="Note revisions" onClose={close}>
    <div className="grid max-h-[65dvh] gap-3 overflow-y-auto">
      <Results result={result} empty="There are no earlier revisions.">{(rows) => rows.map((row) => <section
        key={row.revision} className="rounded-md border border-line p-3">
        <h3 className="text-sm font-medium">Revision {row.revision}</h3>
        <p className="text-xs text-secondary">Replaced by {row.changed_by.display_name} · <DateValue value={row.replaced_at} /></p>
        <p className="mt-2 text-sm whitespace-pre-wrap break-words">{row.content}</p>
      </section>)}</Results>
    </div>
  </Dialog>
}

function Notes({ entry }: { entry: CaseDetail }) {
  const noteInput = useId()
  const path = `/cases/${entry.id}/notes`
  const result = usePage<Note>(path)
  const mutation = useCaseMutation()
  const [editing, setEditing] = useState<Note | 'new' | null>(null)
  const [history, setHistory] = useState<string | null>(null)
  const start = (note: Note | 'new') => { mutation.reset(); setEditing(note) }

  function submit(data: FormData) {
    if (!editing) return
    const content = data.get('content')
    const request = editing === 'new' ? { path, method: 'POST', payload: { content } }
      : { path: `${path}/${editing.id}`, method: 'PATCH', payload: { content, revision: editing.revision } }
    mutation.mutate(request, { onSuccess: () => setEditing(null) })
  }

  return <div className="grid gap-3 p-4">
    {entry.can_add_note && <div><Button onClick={() => start('new')}>Add note</Button></div>}
    <Results result={result} empty="No investigation notes.">{(items) => items.map((note) =>
      <article key={note.id} className="grid gap-2 rounded-md border border-line p-3">
        <div className="flex flex-wrap gap-2 text-xs text-secondary">
          <strong className="text-content">{note.author.display_name}</strong><DateValue value={note.created_at} />
          {note.revision > 1 && <Badge>Edited · revision {note.revision}</Badge>}
        </div>
        <p className="text-sm whitespace-pre-wrap break-words">{note.content}</p>
        <div className="flex flex-wrap gap-2">
          {note.can_edit && <Button onClick={() => start(note)}>Edit note</Button>}
          {note.revision > 1 && <Button onClick={() => setHistory(note.id)}>View revisions</Button>}
        </div>
      </article>)}</Results>
    {editing && <FormDialog title={editing === 'new' ? 'Add note' : 'Edit note'} pending={mutation.isPending}
      submitLabel="Save note" error={mutation.isError ? caseError(mutation.error) : ''}
      close={() => setEditing(null)} submit={submit}>
      <div className="grid gap-1 text-sm"><label htmlFor={noteInput}>Note</label>
        <Textarea id={noteInput} name="content" required maxLength={20000}
          defaultValue={editing === 'new' ? '' : editing.content} />
      </div>
    </FormDialog>}
    {history && <NoteHistory path={`${path}/${history}/revisions`} close={() => setHistory(null)} />}
  </div>
}

function ActivityView({ entry }: { entry: CaseDetail }) {
  const result = usePage<Activity>(`/cases/${entry.id}/activity`)
  return <div className="grid gap-3 p-4">
    <p className="text-xs text-secondary">Case activity records workspace changes and the actors who made them.</p>
    <Results result={result} empty="No recorded case activity.">{(items) => <ol className="grid gap-2">
      {items.map((event) => <li key={event.id} className="rounded-md border border-line p-3 text-sm">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <strong>{label(event.event_type)}</strong><DateValue value={event.occurred_at} utc />
        </div>
        <p className="text-secondary">{event.actor.display_name}
          {event.target_user && <> · {event.target_user.display_name}</>}
          {event.from_status && event.to_status && <> · {label(event.from_status)} → {label(event.to_status)}</>}
        </p>
        {event.reason && <p className="mt-1 whitespace-pre-wrap break-words">{event.reason}</p>}
      </li>)}</ol>}</Results>
  </div>
}

export function CasePage() {
  const entry = useActiveCase()
  if (!entry) return null
  return <>
    <PageHeader title={entry.title} icon={BriefcaseBusiness}
      description={`${entry.case_number} · ${label(entry.status)}`} />
    <Panel>
      <Tabs key={`${entry.id}:${entry.content_access}`} label="Case workspace" tabs={[
        { label: 'Overview', content: <Overview entry={entry} /> },
        { label: 'Members', content: <Members entry={entry} /> },
        ...(entry.content_access ? [{ label: 'Notes', content: <Notes entry={entry} /> }] : []),
        { label: 'Activity', content: <ActivityView entry={entry} /> },
      ]} />
    </Panel>
  </>
}
