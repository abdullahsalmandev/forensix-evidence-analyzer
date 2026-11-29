import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ScanSearch } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Badge, PageHeader, Panel } from '../components/ui/display'
import { Button, Checkbox, Pagination, Select } from '../components/ui/controls'
import { JobMonitor } from '../features/analysis/JobMonitor'
import { activeJob, publishedJob, type IndexedFile, type Job } from '../features/analysis/client'
import { useAuth } from '../features/auth/context'
import { caseKey, label, params, readCaseData, writeCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { evidenceError, formatBytes, type Evidence } from '../features/evidence-workspace/client'
import { download, modes, type DetectionSet, type Mode, type Result } from '../features/examination/client'
import { HashValue } from './EvidencePage'

import { AddFinding } from '../features/reporting/AddFinding'
import { uuidPattern } from '../features/reporting/client'

const formats = ['JPEG', 'PNG', 'PDF', 'ZIP']

function Results({ active, job, root, index, resultId = '' }: { active: CaseDetail; job: Job; root: string; index: string; resultId?: string }) {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const [exporting, setExporting] = useState('')
  const path = `${root}/jobs/${job.id}`
  const query = useQuery({
    queryKey: caseKey(user?.id, 'examination', path, page, status, resultId),
    queryFn: ({ signal }) => readCaseData<Page<Result>>(`${path}/results` + params({ page, status, result_id: resultId }), signal),
  })
  const summary = useQuery({
    queryKey: caseKey(user?.id, 'examination', path, 'summary'),
    queryFn: ({ signal }) => readCaseData<Record<string, number>>(`${path}/summary`, signal),
  })
  async function exportItem(result: Result) {
    setExporting(result.id)
    setError('')
    try {
      await download(`${path}/results/${result.id}/export`, result.id)
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setExporting('')
    }
  }
  return <Panel className="grid gap-3 p-4">
    <h2 className="font-semibold">Results · {label(job.state)}</h2>
    {job.state === 'PARTIAL' && <p>Analysis reached a limit or encountered unreadable or unsupported sources.</p>}
    {summary.data && <ul className="flex flex-wrap gap-2 text-sm">
      {Object.entries(summary.data).map(([name, count]) => <li key={name}><Badge>{label(name)} · {count}</Badge></li>)}
    </ul>}
    {!resultId && <label className="text-sm">Classification<Select value={status} onChange={(event) => { setStatus(event.target.value); setPage(1) }}>
      <option value="">All results</option>
      {Object.keys(summary.data ?? {}).sort().map((name) => <option key={name} value={name}>{label(name)}</option>)}
    </Select></label>}
    {query.isPending && <p role="status">Loading results…</p>}
    {(query.isError || error) && <p role="alert">{error || evidenceError(query.error)}</p>}
    {query.data?.total === 0 && <p>No results match this view.</p>}
    {query.data?.items.map((result) => <article key={result.id} className="grid gap-2 rounded border border-line p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm"><strong className="break-all">{result.name}</strong>
        <Badge>{label(result.status)}</Badge>{result.size !== null && <span>{formatBytes(result.size)}</span>}
        {typeof result.details.offset === 'number' && <span>Offset {result.details.offset} bytes</span>}
        {typeof result.details.extension === 'string' && <span>Extension {result.details.extension || '—'} · {String(result.details.format ?? 'Unknown')}</span>}
      </div>
      {(result.md5 || result.sha256) && <>
        <HashValue name="MD5" value={result.md5} /><HashValue name="SHA-256" value={result.sha256} />
      </>}
      {result.details.hashes && typeof result.details.hashes === 'object'
        ? Object.entries(result.details.hashes).map(([algorithm, digest]) => <HashValue key={algorithm} name={algorithm} value={String(digest)} />) : null}
      <details><summary className="cursor-pointer text-sm">Provenance and details</summary>
        <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(result.details, null, 2)}</pre>
      </details>
      <div className="flex flex-wrap items-center gap-3">
        <AddFinding source="EXAMINATION" id={result.id} />
        {result.stored && <Button disabled={!!exporting} onClick={() => void exportItem(result)}>Export derivative</Button>}
        {result.file_id && result.volume_id && <Link className="text-sm text-accent underline"
          to={`/cases/${active.id}/files` + params({ job: index, volume: result.volume_id, file: result.file_id })}>Inspect source file</Link>}
      </div>
    </article>)}
    {!resultId && query.data && <Pagination page={page} pageCount={Math.ceil(query.data.total / 20)} onPageChange={setPage} />}
  </Panel>
}

function Examination({ active, evidence, mode }: { active: CaseDetail; evidence: Evidence; mode: Mode }) {
  const { user } = useAuth()
  const client = useQueryClient()
  const config = modes[mode]
  const root = `/cases/${active.id}/examination`
  const analysis = `/cases/${active.id}/analysis`
  const key = caseKey(user?.id, 'examination', evidence.id, mode)
  const [jobPage, setJobPage] = useState(1)
  const [deletedPage, setDeletedPage] = useState(1)
  const [selected, setSelected] = useState<string[]>([])
  const [sets, setSets] = useState<string[]>([])
  const [setPage, setSetPage] = useState(1)
  const [types, setTypes] = useState(formats)
  const [picked, setPicked] = useState<Job>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const index = useQuery({
    queryKey: [...key, 'index'],
    queryFn: ({ signal }) => readCaseData<Job | null>(`${analysis}/evidence/${evidence.id}/latest`, signal),
    refetchInterval: 3000,
  })
  const indexId = index.data?.id
  const history = useQuery({
    queryKey: [...key, 'history', jobPage],
    queryFn: ({ signal }) => readCaseData<Page<Job>>(`${analysis}/jobs` + params({
      evidence_id: evidence.id, kind: config.kind, page: jobPage,
    }), signal),
    refetchInterval: 2000,
  })
  const deleted = useQuery({
    queryKey: [...key, 'deleted', indexId, deletedPage],
    queryFn: ({ signal }) => readCaseData<Page<IndexedFile>>(`${root}/evidence/${evidence.id}/deleted` + params({
      index_id: indexId ?? '', page: deletedPage,
    }), signal),
    enabled: mode === 'deleted-files' && !!indexId,
  })
  const catalog = useQuery({
    queryKey: [...key, 'sets', setPage],
    queryFn: ({ signal }) => readCaseData<Page<DetectionSet>>(`/detection-sets?page=${setPage}`, signal),
    enabled: mode === 'hashes' || mode === 'yara',
  })
  const manage = user?.role === 'INVESTIGATOR'
  const eligible = manage && !!indexId && ['OPEN', 'UNDER_ANALYSIS'].includes(active.status) && evidence.integrity === 'VERIFIED'
  const supported = mode !== 'carving' || evidence.kind === 'RAW' || evidence.kind === 'E01'
  const ready = mode === 'deleted-files' ? selected.length > 0 : mode === 'carving' ? types.length > 0 :
    mode === 'hashes' || mode === 'yara' ? sets.length > 0 : true
  const visible = picked ?? history.data?.items.find(publishedJob)

  function toggle(values: string[], id: string, cap: number) {
    return values.includes(id) ? values.filter((value) => value !== id) :
      values.length < cap ? [...values, id] : values
  }

  async function act(path: string, payload?: object) {
    setBusy(true)
    setError('')
    try {
      await writeCaseData<Job>(path, 'POST', payload)
      setJobPage(1)
      setPicked(undefined)
      await client.invalidateQueries({ queryKey: key })
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }

  return <>
    <Panel className="grid gap-3 p-4">
      {index.isPending && <p role="status">Checking filesystem index…</p>}
      {index.isError && <p role="alert">{evidenceError(index.error)}</p>}
      {index.data === null && <p>Run a filesystem index on verified evidence to begin. <Link className="text-accent underline" to={`/cases/${active.id}/files`}>Open File Explorer</Link></p>}
      {mode === 'deleted-files' && indexId && <>
        <h2 className="font-semibold">Indexed deleted entries</h2>
        {deleted.isPending && <p role="status">Loading deleted entries…</p>}
        {deleted.isError && <p role="alert">{evidenceError(deleted.error)}</p>}
        {deleted.data?.total === 0 && <p>No deleted regular-file entries were indexed.</p>}
        {deleted.data?.items.map((entry) => <label key={entry.id} className="flex flex-wrap items-center gap-2 break-all text-sm">
          {manage && <Checkbox checked={selected.includes(entry.id)}
            disabled={entry.inode === null || !entry.size || entry.size > 8 * 1024 ** 2}
            onChange={() => setSelected(toggle(selected, entry.id, 64))} />}
          {entry.path} · {entry.size === null ? 'Unknown size' : formatBytes(entry.size)} · Inode {entry.inode ?? 'unavailable'}
        </label>)}
        {deleted.data && <Pagination page={deletedPage} pageCount={Math.ceil(deleted.data.total / 20)} onPageChange={setDeletedPage} />}
      </>}
      {mode === 'carving' && <p className="text-sm">{supported
        ? 'Carving scans unallocated FAT32 clusters for contiguous candidates.'
        : 'Logical evidence has no unallocated space.'}</p>}
      {mode === 'carving' && eligible && supported && <fieldset className="flex flex-wrap gap-3 text-sm">
        <legend>Select formats</legend>{formats.map((format) => <label key={format} className="flex gap-1">
          <Checkbox checked={types.includes(format)} onChange={() => setTypes(toggle(types, format, 4))} />{format}{format === 'ZIP' && ' and Office files'}
        </label>)}
      </fieldset>}
      {(mode === 'hashes' || mode === 'yara') && <>
        {catalog.isPending && <p role="status">Loading detection sets…</p>}
        {catalog.isError && <p role="alert">{evidenceError(catalog.error)}</p>}
        {catalog.data?.items.filter((stamp) => (stamp.kind === 'YARA') === (mode === 'yara')).map((stamp) =>
          <label key={stamp.id} className="flex flex-wrap items-center gap-2 text-sm">
            {manage && <Checkbox checked={sets.includes(stamp.id)} onChange={() => setSets(mode === 'yara' ? [stamp.id] : toggle(sets, stamp.id, 16))} />}
            {stamp.name} · {stamp.version} · {label(stamp.kind)}
          </label>
        )}
        {catalog.data && <Pagination page={setPage} pageCount={Math.ceil(catalog.data.total / 20)} onPageChange={setSetPage} />}
        {catalog.data?.total === 0 && <p>An administrator must import a detection set to enable scanning.</p>}
      </>}
      {eligible && supported && <Button type="button" variant="primary" disabled={!ready || busy || history.data?.items.some(activeJob)}
        onClick={() => void act(`${root}/evidence/${evidence.id}`, {
          kind: config.kind, index_id: indexId, file_ids: mode === 'deleted-files' ? selected : [],
          formats: mode === 'carving' ? types : [], set_ids: mode === 'hashes' || mode === 'yara' ? sets : [],
        })}>{config.action}</Button>}
      {error && <p role="alert">{error}</p>}
    </Panel>
    {history.isError && <p role="alert">{evidenceError(history.error)}</p>}
    {history.data && <JobMonitor jobs={history.data} page={jobPage} changePage={setJobPage}
      manage={manage} busy={busy} retryAllowed={eligible} canBrowse={evidence.integrity === 'VERIFIED'}
      onAction={(job, action) => void act(`${analysis}/jobs/${job.id}/${action}`)} onSelect={setPicked} />}
    {visible && evidence.integrity === 'VERIFIED' && <Results key={visible.id} active={active}
      root={root} index={String(visible.config?.index_id ?? indexId ?? '')} job={visible} />}
  </>
}

function Workspace({ active, mode }: { active: CaseDetail; mode: Mode }) {
  const { user } = useAuth()
  const [id, setId] = useState('')
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: caseKey(user?.id, 'examination-inventory', active.id, page),
    queryFn: ({ signal }) => readCaseData<Page<Evidence>>(`/cases/${active.id}/evidence?page=${page}`, signal),
    refetchInterval: 3000,
  })
  const evidence = query.data?.items.find((item) => item.id === id) ?? query.data?.items[0]
  return <div className="grid gap-4">
    {query.isPending && <p role="status">Loading evidence…</p>}
    {query.isError && <p role="alert">{evidenceError(query.error)}</p>}
    {query.data?.total === 0 && <p>No evidence is available in this case.</p>}
    {evidence && <Panel className="grid gap-2 p-4">
      <label className="text-sm">Evidence<Select value={evidence.id} onChange={(event) => setId(event.target.value)}>
        {query.data?.items.map((item) => <option key={item.id} value={item.id}>EV-{item.number} · {item.name}</option>)}
      </Select></label>
      {query.data && <Pagination page={page} pageCount={Math.ceil(query.data.total / 20)} onPageChange={setPage} />}
    </Panel>}
    {evidence && !query.isError && <Examination key={evidence.id} active={active} evidence={evidence} mode={mode} />}
  </div>
}

function LinkedResult({ active, mode, jobId, resultId }: { active: CaseDetail; mode: Mode; jobId: string; resultId: string }) {
  const { user } = useAuth()
  const base = `/cases/${active.id}`
  const job = useQuery({
    queryKey: caseKey(user?.id, base, 'linked-examination', jobId),
    queryFn: ({ signal }) => readCaseData<Job>(`${base}/analysis/jobs/${jobId}`, signal),
  })
  return <div className="grid gap-3">
    <Link className="text-accent underline" to={`${base}/${mode}`}>Browse examination workspace</Link>
    {job.isPending && <p role="status">Loading source analysis run…</p>}
    {(job.isError || (job.data && job.data.kind !== modes[mode].kind)) && <p role="alert">This source run is unavailable.</p>}
    {job.data?.kind === modes[mode].kind && <Results active={active} job={job.data}
      root={`${base}/examination`} index={String(job.data.config?.index_id ?? '')} resultId={resultId} />}
  </div>
}

export function ExaminationPage({ mode }: { mode: Mode }) {
  const active = useActiveCase()
  const [search] = useSearchParams()
  const jobId = search.get('job') ?? ''
  const resultId = search.get('result') ?? ''
  const linked = uuidPattern.test(jobId) && uuidPattern.test(resultId)
  return <>
    <PageHeader title={modes[mode].title} description="Examine indexed evidence and review results for this case." icon={ScanSearch} />
    {mode === 'deleted-files' && <p className="mb-3 text-sm text-secondary">Retrieved bytes require independent comparison to establish the original contents.</p>}
    {['yara', 'hashes', 'signatures'].includes(mode) && <p className="mb-3 text-sm text-secondary">Classifications and matches are investigative indicators. Interpret them in context.</p>}
    {active?.content_access ? (linked
      ? <LinkedResult key={`${jobId}-${resultId}`} active={active} mode={mode} jobId={jobId} resultId={resultId} />
      : <Workspace key={`${active.id}-${mode}`} active={active} mode={mode} />)
      : <p>This workspace requires an active case assignment.</p>}
  </>
}
