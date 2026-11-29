import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileText } from 'lucide-react'
import { Button, Checkbox, Input, Pagination, Select, Textarea } from '../components/ui/controls'
import { Badge, ErrorState, Metadata, PageHeader, Panel } from '../components/ui/display'
import type { Job } from '../features/analysis/client'
import { useAuth } from '../features/auth/context'
import { caseError, caseKey, label, params, readCaseData, writeCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { utc, type Evidence } from '../features/evidence-workspace/client'
import { download } from '../features/examination/client'
import type { Finding, Report, Verification } from '../features/reporting/client'
import { HashValue } from './EvidencePage'

const sections = {
  FILESYSTEM_INDEX: 'Filesystem examination', RECOVERY: 'Deleted-file recovery', CARVING: 'File carving',
  SIGNATURE_SCAN: 'Signature analysis', HASH_SCAN: 'Known-file hash analysis', YARA_SCAN: 'YARA analysis',
  ARTIFACT_EXTRACT: 'Artifact examination', CONTENT_SEARCH: 'Search results', TIMELINE: 'Timeline',
}
const editableStates = ['OPEN', 'UNDER_ANALYSIS', 'UNDER_REVIEW']
const pending = (report: Report) => ['QUEUED', 'RUNNING'].includes(report.status)

function Selection<T extends { id: string }>({ title, path, selected, update, limit, render, hint }: {
  title: string; path: string; selected: string[]; update: (items: string[]) => void
  limit: number; render: (item: T) => string; hint: string
}) {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const listing = useQuery({
    queryKey: caseKey(user?.id, path, 'report-selection', page),
    queryFn: ({ signal }) => readCaseData<Page<T>>(path + params({ page }), signal),
  })
  return <fieldset className="grid gap-1 rounded border border-line p-3">
    <legend className="px-1 font-medium">{title}</legend>
    <p className="text-xs text-secondary">{selected.length} selected · {hint}</p>
    {listing.isPending && <p role="status">Loading choices…</p>}
    {listing.isError && <ErrorState message={caseError(listing.error)} />}
    {listing.data?.total === 0 && <p>No records available.</p>}
    {listing.data?.items.map((item) => <label key={item.id} className="flex min-w-0 items-start gap-2">
      <Checkbox checked={selected.includes(item.id)} disabled={!selected.includes(item.id) && selected.length >= limit}
        onChange={(event) => update(event.target.checked ? [...selected, item.id] : selected.filter((id) => id !== item.id))} />
      <span className="break-all">{render(item)}</span>
    </label>)}
    {listing.data && <Pagination page={page} pageCount={Math.ceil(listing.data.total / listing.data.page_size)} onPageChange={setPage} />}
  </fieldset>
}

function Configuration({ base, save, busy }: { base: string; save: (body: object) => void; busy: boolean }) {
  const [findings, setFindings] = useState<string[]>([])
  const [evidence, setEvidence] = useState<string[]>([])
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const requested = form.getAll('section')
    form.delete('section')
    save({ ...Object.fromEntries(form), sections: requested, finding_ids: findings, evidence_ids: evidence })
  }
  return <Panel className="p-4"><form className="grid gap-3 text-sm" onSubmit={submit}>
    <h2 className="text-base font-semibold">Configure examination report</h2>
    <label className="grid gap-1">Report title<Input name="title" required maxLength={200} /></label>
    <label className="grid gap-1">Examination scope<Textarea name="scope" required maxLength={3000} /></label>
    <label className="grid gap-1">Executive summary<Textarea name="executive_summary" maxLength={4000} /></label>
    <label className="grid gap-1">Conclusion<Textarea name="conclusion" maxLength={4000} /></label>
    <label className="grid gap-1">Examination limitations<Textarea name="limitations" maxLength={3000} /></label>
    <div className="grid gap-3 xl:grid-cols-2">
      <Selection<Finding> path={`${base}/findings`} title="Findings" selected={findings} update={setFindings} limit={32}
        hint="Select up to 32 findings." render={(row) => `${row.title} · ${label(row.status)} · Revision ${row.revision}`} />
      <Selection<Evidence> path={`${base}/evidence`} title="Evidence" selected={evidence} update={setEvidence} limit={16}
        hint="Leave empty to include all case evidence. Include every source cited by selected findings."
        render={(row) => `EV-${row.number} · ${row.name} · ${label(row.integrity)}`} />
    </div>
    <fieldset className="grid gap-2 rounded border border-line p-3 sm:grid-cols-2">
      <legend className="px-1 font-medium">Examination sections</legend>
      {Object.entries(sections).map(([name, text]) => <label key={name} className="flex items-center gap-2">
        <Checkbox name="section" value={name} defaultChecked />{text}
      </label>)}
    </fieldset>
    <label className="grid gap-1">Report mode<Select name="mode">
      <option value="DIAGNOSTIC">Diagnostic draft</option><option value="FINAL">Final verified report</option>
    </Select></label>
    <p className="text-secondary">Final reports require verified evidence and a trusted signed custody checkpoint. Diagnostic drafts retain verification warnings.</p>
    <Button className="w-fit" variant="primary" type="submit" disabled={busy}>{busy ? 'Queueing report…' : 'Generate report'}</Button>
  </form></Panel>
}

function ReportDetails({ report, base, manage, refresh }: { report: Report; base: string; manage: boolean; refresh: () => void }) {
  const { user } = useAuth()
  const [message, setMessage] = useState('')
  const path = `${base}/reports/${report.id}`
  const jobPath = `${base}/analysis/jobs/${report.job_id}`
  const job = useQuery({
    queryKey: caseKey(user?.id, jobPath),
    queryFn: ({ signal }) => readCaseData<Job>(jobPath, signal),
    enabled: pending(report), refetchInterval: 1500,
  })
  const published = report.status === 'FINALIZED' || report.status === 'DIAGNOSTIC'
  const action = useMutation({
    mutationFn: async (operation: 'verify' | 'cancel' | 'html' | 'pdf') => {
      if (operation === 'verify') {
        const result = await readCaseData<Verification>(`${path}/verify`)
        const names = [result.snapshot_valid ? 'Snapshot matches' : 'Snapshot mismatch',
          result.html_valid ? 'HTML matches' : 'HTML missing or mismatched',
          result.pdf_valid ? 'PDF matches' : 'PDF missing or mismatched']
        return names.join(' · ')
      }
      if (operation === 'cancel') {
        await writeCaseData(`${jobPath}/cancel`, 'POST')
        refresh()
        return 'Cancellation requested.'
      }
      await download(`${path}/download/${operation}`, report.id, operation)
      return `${operation.toUpperCase()} download started.`
    },
    onMutate: () => setMessage(''),
    onSuccess: setMessage,
  })
  return <Panel className="grid gap-3 p-4">
    <h2 className="break-words font-semibold">Version {report.version} · {report.title}</h2>
    <Metadata rows={[
      { label: 'Status', value: <Badge>{label(report.status)}</Badge> },
      { label: 'Mode', value: label(report.mode) },
      { label: 'Evidence and custody verification', value: report.verified ? 'Final verification passed' : 'Final verification not established' },
      { label: 'Custody coverage', value: `Through sequence ${report.covered_sequence} · ${label(report.custody_status)}` },
      { label: 'Trusted checkpoint', value: report.trusted_through === null ? 'Unavailable' : `Through sequence ${report.trusted_through}` },
      { label: 'Requested', value: utc(report.requested_at) },
      { label: 'Generated', value: report.generated_at ? utc(report.generated_at) : 'Pending publication' },
      { label: 'Generating investigator', value: <span className="break-all">{report.actor_id}</span> },
      { label: 'Template', value: report.template },
    ]} />
    <HashValue name="Covered custody head" value={report.chain_head} />
    {report.warnings.length > 0 && <ul aria-label="Report warnings" className="grid gap-2 text-sm">
      {report.warnings.map((warning, index) => <li key={index}><Badge>{label(warning)}</Badge></li>)}
    </ul>}
    {pending(report) && <div className="grid gap-2 text-sm">
      <p role="status">{report.status === 'QUEUED' ? 'Waiting for a report worker.' : 'Verifying evidence and rendering report formats.'}</p>
      {job.data && <p>{job.data.processed} evidence items verified · Attempt {job.data.attempts}{job.data.cancel_requested && ' · Cancellation requested'}</p>}
      {manage && <Button className="w-fit" disabled={action.isPending || job.data?.cancel_requested} onClick={() => action.mutate('cancel')}>Cancel report generation</Button>}
    </div>}
    {published && <>
      <HashValue name="Snapshot SHA-256" value={report.snapshot_sha256} />
      <HashValue name="HTML SHA-256" value={report.html_sha256} />
      <HashValue name="PDF SHA-256" value={report.pdf_sha256} />
      <div className="flex flex-wrap gap-2">
        <Button disabled={action.isPending} onClick={() => action.mutate('verify')}>Verify stored report</Button>
        <Button disabled={action.isPending} onClick={() => action.mutate('html')}>Download HTML</Button>
        <Button disabled={action.isPending} onClick={() => action.mutate('pdf')}>Download PDF</Button>
      </div>
    </>}
    {action.isError && <ErrorState message={caseError(action.error)} />}
    {message && <p role="status" className="text-sm">{message}</p>}
  </Panel>
}

function Workspace({ active }: { active: CaseDetail }) {
  const { user } = useAuth()
  const cache = useQueryClient()
  const base = `/cases/${active.id}`
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState('')
  const query = useQuery({
    queryKey: caseKey(user?.id, base, 'reports', page),
    queryFn: ({ signal }) => readCaseData<Page<Report>>(`${base}/reports` + params({ page }), signal),
    refetchInterval: (query) => query.state.data?.items.some(pending) ? 2000 : 10000,
  })
  const detail = useQuery({
    queryKey: caseKey(user?.id, base, 'report', selected),
    queryFn: ({ signal }) => readCaseData<Report>(`${base}/reports/${selected}`, signal),
    enabled: !!selected,
    refetchInterval: (query) => query.state.data && pending(query.state.data) ? 1500 : false,
  })
  const create = useMutation({
    mutationFn: (body: object) => writeCaseData<Report>(`${base}/reports`, 'POST', body),
    onSuccess: (report) => {
      cache.setQueryData(caseKey(user?.id, base, 'report', report.id), report)
      setSelected(report.id)
      setPage(1)
      void query.refetch()
    },
  })
  const manage = user?.role === 'INVESTIGATOR' && editableStates.includes(active.status)
  return <div className="grid gap-4">
    {manage && <Configuration base={base} save={(body) => create.mutate(body)} busy={create.isPending} />}
    {create.isError && <ErrorState message={caseError(create.error)} />}
    <Panel className="grid gap-3 p-4">
      <h2 className="font-semibold">Report versions</h2>
      {query.isPending && <p role="status">Loading report versions…</p>}
      {query.isError && <ErrorState message={caseError(query.error)} action={<Button onClick={() => void query.refetch()}>Retry</Button>} />}
      {query.data?.total === 0 && <p>No report versions have been requested.</p>}
      {query.data?.items.map((report) => <div key={report.id} className="flex flex-wrap items-center gap-2 rounded border border-line p-2">
        <Button variant="ghost" className="break-words text-left" aria-pressed={selected === report.id} onClick={() => setSelected(report.id)}>
          Version {report.version} · {report.title}
        </Button>
        <Badge>{label(report.status)}</Badge>
      </div>)}
      {query.data && <Pagination page={page} pageCount={Math.ceil(query.data.total / query.data.page_size)} onPageChange={setPage} />}
    </Panel>
    {selected && detail.isPending && <p role="status">Loading report details…</p>}
    {detail.isError && <ErrorState message={caseError(detail.error)} />}
    {detail.data && <ReportDetails key={detail.data.id} report={detail.data} base={base} manage={manage} refresh={() => { void detail.refetch(); void query.refetch() }} />}
  </div>
}

export function ReportsPage() {
  const active = useActiveCase()
  return <><PageHeader title="Reports" icon={FileText} description="Generate and verify versioned examination reports from case records." />
    {active?.content_access ? <Workspace active={active} key={active.id} /> : <p>This workspace requires an investigator or reviewer assignment.</p>}
  </>
}
