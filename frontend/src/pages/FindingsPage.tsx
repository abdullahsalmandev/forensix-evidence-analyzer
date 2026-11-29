import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ListChecks } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Input, Pagination, Select, Textarea } from '../components/ui/controls'
import { Badge, ErrorState, PageHeader, Panel, Table } from '../components/ui/display'
import { useAuth } from '../features/auth/context'
import { caseError, caseKey, label, params, readCaseData, writeCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { utc } from '../features/evidence-workspace/client'
import { findingStates, referencePath, severities, sourceInput, sources, uuidPattern, type Finding, type Reference, type Revision, type Source } from '../features/reporting/client'

function References({ caseId, refs, remove }: { caseId: string; refs: Reference[]; remove?: (ref: Reference) => void }) {
  return <ul aria-label="Supporting sources" className="grid gap-2 text-sm">
    {refs.map((ref) => <li key={JSON.stringify(sourceInput(ref))} className="grid gap-1 rounded border border-line p-3">
      <Link className="break-all text-accent underline" to={referencePath(caseId, ref)}>{ref.label}</Link>
      <span>{label(ref.source)}{ref.attempt !== null && ` · Attempt ${ref.attempt}`}</span>
      {ref.job_id && <code className="break-all text-xs">{ref.job_id}</code>}
      {ref.warning && <p role="status" className="font-semibold">{label(ref.warning)}</p>}
      {remove && <Button className="w-fit" onClick={() => remove(ref)}>Remove source</Button>}
    </li>)}
  </ul>
}

function FindingForm({ caseId, finding, source, busy, save, dismiss }: {
  caseId: string; finding?: Finding; source?: Reference; busy: boolean; save: (body: object) => void; dismiss: () => void
}) {
  const [refs, setRefs] = useState(() => finding?.references ?? (source ? [source] : []))
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    save({ ...Object.fromEntries(new FormData(event.currentTarget)),
      references: refs.map(sourceInput), ...(finding ? { revision: finding.revision } : {}) })
  }
  return <Panel className="p-4"><form className="grid gap-3" onSubmit={submit}>
    <h2 className="font-semibold">{finding ? 'Edit finding' : 'New finding'}</h2>
    <label className="grid gap-1 text-sm">Title<Input name="title" required maxLength={200} defaultValue={finding?.title} /></label>
    <label className="grid gap-1 text-sm">Observation<Textarea name="observation" required maxLength={5000} defaultValue={finding?.observation} /></label>
    <label className="grid gap-1 text-sm">Investigator interpretation<Textarea name="interpretation" maxLength={5000} defaultValue={finding?.interpretation} /></label>
    <label className="grid gap-1 text-sm">Severity<Select name="severity" defaultValue={finding?.severity}>
      {severities.map((name) => <option key={name} value={name}>{label(name)}</option>)}
    </Select></label>
    <References caseId={caseId} refs={refs} remove={(ref) => setRefs(refs.filter((item) => item !== ref))} />
    <div className="flex gap-2"><Button variant="primary" type="submit" disabled={busy}>Save finding</Button>
      <Button onClick={dismiss}>Cancel edit</Button></div>
  </form></Panel>
}

function History({ path }: { path: string }) {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: caseKey(user?.id, path, 'revisions', page),
    queryFn: ({ signal }) => readCaseData<Page<Revision>>(`${path}/revisions` + params({ page }), signal),
  })
  return <section className="grid gap-2">
    <h3 className="font-semibold">Revision history</h3>
    {query.isPending && <p role="status">Loading revisions…</p>}
    {query.isError && <ErrorState message={caseError(query.error)} />}
    {query.data?.items.map((row) => <details key={row.revision} className="rounded border border-line p-2">
      <summary className="cursor-pointer">Revision {row.revision} · {label(row.action)} · {utc(row.occurred_at)}</summary>
      <p className="break-all">Actor {row.actor_id}</p>
      {row.comment && <p className="whitespace-pre-wrap break-words">Reviewer comment · {row.comment}</p>}
      <p className="break-words font-medium">{row.snapshot.title} · {label(row.snapshot.severity)} · {label(row.snapshot.status)}</p>
      <p className="whitespace-pre-wrap break-words">{row.snapshot.observation}</p>
      {row.snapshot.interpretation && <p className="whitespace-pre-wrap break-words">{row.snapshot.interpretation}</p>}
      <References caseId={path.split('/')[2]} refs={row.snapshot.references} />
    </details>)}
    {query.data && <Pagination page={page} pageCount={Math.ceil(query.data.total / query.data.page_size)} onPageChange={setPage} />}
  </section>
}

function Workspace({ active }: { active: CaseDetail }) {
  const { user } = useAuth()
  const cache = useQueryClient()
  const [search, setSearch] = useSearchParams()
  const [page, setPage] = useState(1)
  const [filters, setFilters] = useState({ status: '', severity: '', query: '' })
  const [editing, setEditing] = useState<'new' | 'existing' | null>(null)
  const selected = search.get('finding') ?? ''
  const sourceType = sources.find((value) => value === search.get('source'))
  const sourceId = search.get('id') ?? ''
  const eventType = search.get('event')
  const source: Source | null = sourceType && uuidPattern.test(sourceId)
    ? { source: sourceType, id: sourceId, event_type: eventType } : null
  const base = `/cases/${active.id}/findings`
  const detailPath = `${base}/${selected}`
  const investigator = user?.role === 'INVESTIGATOR'
  const canCreate = investigator && active.can_edit
  const requests = useQuery({
    queryKey: caseKey(user?.id, base, filters, page),
    queryFn: ({ signal }) => readCaseData<Page<Finding>>(base + params({ ...filters, page }), signal),
  })
  const counts = useQuery({
    queryKey: caseKey(user?.id, base, 'summary'),
    queryFn: ({ signal }) => readCaseData<Record<'severity' | 'status', Record<string, number>>>(`${base}/summary`, signal),
  })
  const detail = useQuery({
    queryKey: caseKey(user?.id, detailPath),
    queryFn: ({ signal }) => readCaseData<Finding>(detailPath, signal), enabled: uuidPattern.test(selected),
  })
  const resolved = useQuery({
    queryKey: caseKey(user?.id, base, 'reference', source),
    queryFn: () => writeCaseData<Reference>(`${base}/resolve`, 'POST', source ?? {}),
    enabled: !!source && canCreate, retry: false,
  })
  const mutate = useMutation({
    mutationFn: ({ path, body, method = 'POST' }: { path: string; body: object; method?: string }) =>
      writeCaseData<Finding>(path, method, body),
    onSuccess: (value) => {
      setEditing(null)
      setSearch({ finding: value.id })
      cache.setQueryData(caseKey(user?.id, `${base}/${value.id}`), value)
      void cache.invalidateQueries({ queryKey: caseKey(user?.id) })
    },
  })
  const finding = detail.data
  const canEdit = canCreate && finding?.author_id === user?.id && finding?.status === 'OPEN'
  const canReview = user?.role === 'REVIEWER' && finding?.status === 'UNDER_REVIEW' &&
    ['OPEN', 'UNDER_ANALYSIS', 'UNDER_REVIEW'].includes(active.status)
  function select(id: string) {
    setEditing(null)
    mutate.reset()
    setSearch((previous) => {
      const next = new URLSearchParams(previous)
      if (id) next.set('finding', id)
      else next.delete('finding')
      return next
    })
  }

  return <div className="grid gap-4">
    <Panel className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Case findings</h2>
        {canCreate && !source && <Button variant="primary" onClick={() => { mutate.reset(); setEditing('new') }}>New finding</Button>}
      </div>
      {counts.data && <ul aria-label="Finding severity totals" className="flex flex-wrap gap-2">
        {severities.map((name) => <li key={name}><Badge>{label(name)} · {counts.data.severity[name] ?? 0}</Badge></li>)}
      </ul>}
      {counts.isError && <p role="alert">Finding totals unavailable.</p>}
      <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => {
        event.preventDefault()
        const fields = new FormData(event.currentTarget)
        setFilters({ status: String(fields.get('status')), severity: String(fields.get('severity')), query: String(fields.get('query')).trim() })
        setPage(1)
      }}>
        <label className="grid gap-1 text-sm">Search findings<Input type="search" name="query" maxLength={160} /></label>
        <label className="grid gap-1 text-sm">Status<Select name="status"><option value="">All statuses</option>
          {findingStates.map((name) => <option key={name} value={name}>{label(name)}{counts.data && ` (${counts.data.status[name] ?? 0})`}</option>)}
        </Select></label>
        <label className="grid gap-1 text-sm">Severity<Select name="severity"><option value="">All severities</option>
          {severities.map((name) => <option key={name} value={name}>{label(name)}</option>)}
        </Select></label>
        <Button type="submit">Apply filters</Button>
      </form>
      {resolved.isFetching && <p role="status">Validating supporting source…</p>}
      {resolved.isError && <ErrorState message={caseError(resolved.error)} />}
      {resolved.data && <section aria-label="Selected supporting source" className="grid gap-2 rounded border border-line p-3">
        <References caseId={active.id} refs={[resolved.data]} />
        <p className="text-sm">Create a finding with this source or select one of your open findings below.</p>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => { mutate.reset(); setEditing('new') }}>Create finding with source</Button>
          <Button onClick={() => { setEditing(null); setSearch(selected ? { finding: selected } : {}) }}>Clear source</Button>
        </div>
      </section>}
      {requests.isPending && <p role="status">Loading findings…</p>}
      {requests.isError && <ErrorState message={caseError(requests.error)} action={<Button onClick={() => void requests.refetch()}>Retry</Button>} />}
      {requests.data && <p className="text-sm text-secondary">{requests.data.total} findings match these filters.</p>}
      {!!requests.data?.items.length && <Table aria-label="Case findings">
        <thead><tr><th>Finding</th><th>Status</th><th>Severity</th><th>Revision</th></tr></thead>
        <tbody>{requests.data.items.map((row) => <tr key={row.id}>
          <td><Button variant="ghost" className="break-words text-left" aria-pressed={selected === row.id} onClick={() => select(row.id)}>{row.title}</Button></td>
          <td>{label(row.status)}</td><td>{label(row.severity)}</td><td>{row.revision}</td>
        </tr>)}</tbody>
      </Table>}
      {requests.data && <Pagination page={page} pageCount={Math.ceil(requests.data.total / requests.data.page_size)} onPageChange={setPage} />}
    </Panel>
    {mutate.isError && <ErrorState message={caseError(mutate.error)} />}
    {editing === 'new' && canCreate && <FindingForm key={resolved.data?.id ?? 'new'} caseId={active.id}
      source={resolved.data} busy={mutate.isPending} dismiss={() => setEditing(null)} save={(body) => mutate.mutate({ path: base, body })} />}
    {detail.isFetching && !finding && <p role="status">Loading finding…</p>}
    {detail.isError && <ErrorState message={caseError(detail.error)} />}
    {editing === 'existing' && finding && canEdit && <FindingForm key={finding.id} caseId={active.id}
      finding={finding} busy={mutate.isPending} dismiss={() => setEditing(null)}
      save={(body) => mutate.mutate({ path: detailPath, method: 'PUT', body })} />}
    {finding && editing === null && <Panel className="grid gap-3 p-4 text-sm">
      <div className="flex flex-wrap justify-between gap-2">
        <h2 className="break-words text-base font-semibold">{finding.title}</h2>
        <Button onClick={() => select('')}>Close finding</Button>
      </div>
      <p>{label(finding.status)} · {label(finding.severity)} · Revision {finding.revision}</p>
      <p className="break-all">Author {finding.author_id} · Created {utc(finding.created_at)} · Updated {utc(finding.updated_at)}</p>
      <div><h3 className="font-semibold">Observation</h3><p className="whitespace-pre-wrap break-words">{finding.observation}</p></div>
      <div><h3 className="font-semibold">Investigator interpretation</h3>
        <p className="whitespace-pre-wrap break-words">{finding.interpretation || 'No interpretation entered.'}</p></div>
      <h3 className="font-semibold">Supporting sources</h3>
      {finding.references.length ? <References caseId={active.id} refs={finding.references} /> : <p>No supporting sources attached.</p>}
      {canEdit && <div className="flex flex-wrap gap-2">
        <Button onClick={() => { mutate.reset(); setEditing('existing') }}>Edit finding</Button>
        <Button disabled={mutate.isPending} onClick={() => mutate.mutate({ path: `${detailPath}/review`, body: { revision: finding.revision, action: 'SUBMIT' } })}>Submit finding for review</Button>
        {resolved.data && <Button disabled={mutate.isPending} onClick={() => mutate.mutate({
          path: `${detailPath}/references`, body: { revision: finding.revision, reference: sourceInput(resolved.data) },
        })}>Attach source to finding</Button>}
      </div>}
      {canReview && <form key={finding.revision} className="grid gap-2" onSubmit={(event) => {
        event.preventDefault()
        mutate.mutate({ path: `${detailPath}/review`, body: { ...Object.fromEntries(new FormData(event.currentTarget)), revision: finding.revision } })
      }}>
        <label className="grid gap-1">Review outcome<Select name="action">
          <option value="COMMENT">Comment</option><option value="CONFIRM">Confirm</option>
          <option value="RETURN">Return for clarification</option><option value="DISMISS">Dismiss</option>
        </Select></label>
        <label className="grid gap-1">Reviewer comment<Textarea name="comment" required maxLength={2000} /></label>
        <Button className="w-fit" type="submit" disabled={mutate.isPending}>Record review</Button>
      </form>}
      <History key={finding.id} path={detailPath} />
    </Panel>}
  </div>
}

export function FindingsPage() {
  const active = useActiveCase()
  return <><PageHeader title="Findings" icon={ListChecks} description="Document observations, link forensic results, and record reviewer assessments." />
    {active?.content_access ? <Workspace key={active.id} active={active} /> : <p>This workspace requires an investigator or reviewer assignment.</p>}
  </>
}
