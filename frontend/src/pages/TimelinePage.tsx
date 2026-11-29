import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Clock3 } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Input, Pagination, Select } from '../components/ui/controls'
import { Badge, PageHeader, Panel } from '../components/ui/display'
import type { Job } from '../features/analysis/client'
import { useAuth } from '../features/auth/context'
import { caseKey, label, readCaseData, writeCaseData, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { evidenceError, type Evidence } from '../features/evidence-workspace/client'
import { filePath, rootPath, type TimelineEvent } from '../features/investigation/client'
import { usePreferences } from '../hooks/preferences-context'
import { formatTimestamp } from '../lib/dates'

import { AddFinding } from '../features/reporting/AddFinding'
import { uuidPattern } from '../features/reporting/client'

type Filters = {
  view: string; category: string | null; evidence_id: string | null; event_type: string | null
  query: string; start: string | null; end: string | null; order: string
}

function Timeline({ caseId }: { caseId: string }) {
  const { user } = useAuth()
  const { preferences } = usePreferences()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useSearchParams()
  const selectedJob = search.get('job') ?? ''
  function setSelectedJob(id: string) { setSearch(id ? { job: id } : {}) }
  const [view, setView] = useState('HISTORICAL')
  const [filters, setFilters] = useState<Filters>({
    view, category: null, evidence_id: null, event_type: null, query: '', start: null, end: null, order: 'desc',
  })
  const listing = useQuery({
    queryKey: caseKey(user?.id, 'timeline', caseId, filters, page),
    queryFn: () => writeCaseData<Page<TimelineEvent> & { counts: Record<string, number> }>(
      `${rootPath(caseId)}/timeline`, 'POST', { ...filters, page },
    ), retry: false,
  })
  const evidence = useQuery({
    queryKey: caseKey(user?.id, 'timeline-evidence', caseId),
    queryFn: ({ signal }) => readCaseData<Page<Evidence>>(`/cases/${caseId}/evidence?page_size=100`, signal),
  })
  const job = useQuery({
    queryKey: caseKey(user?.id, 'timeline-job', caseId, selectedJob),
    queryFn: ({ signal }) => readCaseData<Job>(`/cases/${caseId}/analysis/jobs/${selectedJob}`, signal),
    enabled: uuidPattern.test(selectedJob),
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const read = (name: string) => String(fields.get(name) ?? '')
    setPage(1)
    setFilters({
      view, category: read('category') || null, evidence_id: read('evidence') || null,
      event_type: read('event') || null, query: read('query'), order: read('order'),
      start: read('start') ? `${read('start')}T00:00:00Z` : null,
      end: read('end') ? `${read('end')}T23:59:59.999999Z` : null,
    })
  }
  return <div className="grid gap-4">
    <Panel className="p-4">
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="text-sm">Timeline view<Select value={view} onChange={(event) => setView(event.target.value)}>
          <option value="HISTORICAL">Historical evidence</option><option value="INVESTIGATION">Investigation activity</option>
          <option value="UNCERTAIN">Uncertain timestamps</option>
        </Select></label>
        <label className="text-sm">Evidence<Select name="evidence"><option value="">All case evidence</option>
          {evidence.data?.items.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </Select></label>
        <label className="text-sm">Source category<Select name="category" key={view}>
          <option value="">All sources</option>{(view === 'INVESTIGATION' ? ['INVESTIGATION'] :
            view === 'UNCERTAIN' ? ['BROWSER', 'REGISTRY', 'EXIF'] : ['FILESYSTEM', 'BROWSER', 'REGISTRY', 'EXIF']).map((value) =>
            <option key={value} value={value}>{label(value)}</option>)}
        </Select></label>
        <label className="text-sm">Ordering<Select name="order"><option value="desc">Newest first</option><option value="asc">Oldest first</option></Select></label>
        <label className="text-sm">From date UTC<Input name="start" type="date" disabled={view === 'UNCERTAIN'} /></label>
        <label className="text-sm">To date UTC<Input name="end" type="date" disabled={view === 'UNCERTAIN'} /></label>
        <label className="text-sm">Event type<Input name="event" maxLength={40} placeholder="FILE_MODIFIED" /></label>
        <label className="text-sm">Description keyword<Input name="query" maxLength={160} /></label>
        <Button type="submit" variant="primary">Apply timeline filters</Button>
      </form>
    </Panel>
    <Panel className="grid gap-3 p-4">
      <h2 className="font-semibold">{label(filters.view)} events</h2>
      {listing.isPending && <p role="status">Loading timeline…</p>}
      {listing.isError && <p role="alert">{evidenceError(listing.error)}</p>}
      {listing.data?.total === 0 && <p>No timeline events match these filters.</p>}
      {listing.data && <div className="flex flex-wrap gap-2">{Object.entries(listing.data.counts).map(([name, count]) =>
        <Badge key={name}>{label(name)} · {count}</Badge>)}</div>}
      {!!listing.data?.items.length && <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead><tr><th className="p-2">Timestamp</th><th className="p-2">Event</th><th className="p-2">Source and interpretation</th></tr></thead>
          <tbody>{listing.data.items.map((event) => <tr key={`${event.source_id}-${event.event_type}`} className="border-t border-line align-top">
            <td className="p-2">{event.occurred_at ? formatTimestamp(Date.parse(event.occurred_at), preferences.timezone) : event.raw_time ?? '—'}</td>
            <td className="p-2"><strong>{label(event.event_type)}</strong><p className="break-all">{event.description}</p></td>
            <td className="p-2"><p>{label(event.category)} · {label(event.interpretation)}</p>
              <details><summary className="cursor-pointer">Event details</summary>
                <p>Raw timestamp {event.raw_time ?? 'Unavailable'}</p>
                <p>Precision {label(event.precision ?? 'UNKNOWN')}</p>
                {event.warnings.map((warning) => <p key={warning}>{label(warning)}</p>)}
              </details>
              <div className="my-2"><AddFinding source="TIMELINE" id={event.source_id} event_type={event.event_type} /></div>
              {event.category === 'FILESYSTEM' && event.file_id && event.volume_id ? <Link className="text-accent underline"
                to={filePath(caseId, event.job_id, event.volume_id, event.file_id)}>Inspect source file</Link> :
                event.category !== 'INVESTIGATION' ? <Link className="text-accent underline"
                  to={`/cases/${caseId}/artifacts?record=${event.source_id}`}>Inspect artifact</Link> :
                  <Button variant="ghost" onClick={() => setSelectedJob(event.job_id)}>Inspect analysis job</Button>}
            </td>
          </tr>)}</tbody>
        </table>
      </div>}
      {listing.data && <Pagination page={page} pageCount={Math.ceil(listing.data.total / 20)} onPageChange={setPage} />}
    </Panel>
    {selectedJob && <Panel className="grid gap-2 p-4 text-sm">
      <div className="flex flex-wrap justify-between gap-2"><h2 className="font-semibold">Analysis job</h2>
        <Button onClick={() => setSelectedJob('')}>Close job details</Button></div>
      {job.isPending && <p role="status">Loading job…</p>}
      {job.isError && <p role="alert">{evidenceError(job.error)}</p>}
      {job.data && <>
        <p>{label(job.data.kind ?? 'ANALYSIS')} · {label(job.data.state)}</p>
        <p className="break-all">{job.data.id}</p>
        <p>{formatTimestamp(Date.parse(job.data.created_at), preferences.timezone)}</p>
      </>}
    </Panel>}
  </div>
}

export function TimelinePage() {
  const active = useActiveCase()
  return <>
    <PageHeader title="Timeline" icon={Clock3} description="Review evidence timestamps and investigation activity with their source context." />
    {active?.content_access ? <Timeline key={active.id} caseId={active.id} /> : <p>This workspace requires a case assignment.</p>}
  </>
}
