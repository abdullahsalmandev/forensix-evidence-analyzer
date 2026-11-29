import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { FolderOpen } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Badge, PageHeader, Panel } from '../components/ui/display'
import { Button, Pagination, Select } from '../components/ui/controls'
import { JobMonitor } from '../features/analysis/JobMonitor'
import { activeJob, type IndexedFile, type Job, type Preview, type Volume } from '../features/analysis/client'
import { useAuth } from '../features/auth/context'
import { caseKey, label, params, readCaseData, writeCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { evidenceError, formatBytes, utc, type Evidence } from '../features/evidence-workspace/client'

import { AddFinding } from '../features/reporting/AddFinding'

const date = (value: string | null) => value ? utc(value) : 'Unavailable'

function Inspector({ path, item, onClose }: { path: string; item: IndexedFile; onClose: () => void }) {
  const active = useActiveCase()
  const [preview, setPreview] = useState<Preview>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function read(mode: 'hex' | 'text') {
    setBusy(true)
    setError('')
    setPreview(undefined)
    try {
      const result = await writeCaseData<Preview>(`${path}/${item.id}/preview`, 'POST', { mode, length: 4096 })
      setPreview(mode === 'hex' && result.content !== null
        ? { ...result, content: (result.content.match(/.{1,32}/g) ?? []).map((line, i) =>
          `${(i * 16).toString(16).padStart(4, '0')}  ${line.match(/../g)?.join(' ')}`).join('\n') }
        : result)
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }
  return <Panel className="grid min-w-0 gap-3 p-4">
    <div className="flex flex-wrap justify-between gap-2"><h3 className="break-all font-semibold">{item.name}</h3><Button onClick={onClose}>Close inspector</Button></div>
    <dl className="grid gap-1 text-sm">
      {Object.entries({
        Path: item.path, Type: label(item.kind), Allocation: label(item.allocation),
        Size: item.size === null ? 'Unavailable' : formatBytes(item.size), Inode: item.inode,
        Component: item.component, Created: date(item.created), Modified: date(item.modified),
        Accessed: date(item.accessed), 'Metadata changed': date(item.changed),
        'Source name bytes': item.source_name_hex,
      }).filter(([, value]) => value !== null).map(([field, value]) => <div key={field} className="break-all">
        <dt className="inline font-medium">{field} </dt><dd className="inline">{value}</dd>
      </div>)}
    </dl>
    <div><AddFinding source="FILE" id={item.id} /></div>
    {item.allocation === 'DELETED' && <p className="text-sm">Deleted entry. {active &&
      <Link className="text-accent underline" to={`/cases/${active.id}/deleted-files`}>Open Deleted Files to request recovery</Link>}</p>}
    {item.kind === 'FILE' && item.allocation === 'ALLOCATED' && <div className="flex gap-2">
      <Button disabled={busy} onClick={() => void read('hex')}>Hex preview</Button>
      <Button disabled={busy} onClick={() => void read('text')}>Text preview</Button>
    </div>}
    {busy && <p role="status" className="text-sm">Loading preview…</p>}
    {error && <p role="alert" className="text-sm">{error}</p>}
    {preview?.status === 'UNSUPPORTED' && <p role="status" className="text-sm">Preview unavailable for this file or mode.</p>}
    {preview?.status === 'AVAILABLE' && <>
      <p className="text-sm">{preview.length} bytes{preview.truncated && ' · Prefix only'}</p>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-line bg-canvas p-3 text-xs">{preview.content}</pre>
    </>}
  </Panel>
}

function Directory({ path }: { path: string }) {
  const { user } = useAuth()
  const [trail, setTrail] = useState<IndexedFile[]>([])
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<IndexedFile>()
  const parent = trail.at(-1)?.id ?? ''
  const listing = useQuery({
    queryKey: caseKey(user?.id, 'analysis', path, parent, page),
    queryFn: ({ signal }) => readCaseData<Page<IndexedFile>>(path + params({ page, parent_id: parent }), signal),
  })
  function navigate(trail: IndexedFile[]) {
    setTrail(trail)
    setPage(1)
    setSelected(undefined)
  }
  return <>
    <nav aria-label="Evidence directory" className="flex flex-wrap gap-2">
      <Button onClick={() => navigate([])}>Root</Button>
      {trail.map((folder, i) => <Button key={folder.id} onClick={() => navigate(trail.slice(0, i + 1))}>{folder.name}</Button>)}
    </nav>
    {listing.isPending && <p role="status">Loading directory…</p>}
    {listing.isError && <p role="alert">{evidenceError(listing.error)}</p>}
    {listing.data && (listing.data.items.length ? <>
      <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr className="border-b border-line">
          {['Filename', 'Type', 'Allocation', 'Size', 'Modified'].map((name) => <th key={name} className="p-2">{name}</th>)}
        </tr></thead>
        <tbody>{listing.data.items.map((item) => <tr key={item.id} className="border-b border-line">
          <td className="p-2"><Button variant="ghost" className="break-all text-left" onClick={() =>
            item.kind === 'DIRECTORY' && item.allocation === 'ALLOCATED' ? navigate([...trail, item]) : setSelected(item)
          }>{item.name}</Button></td>
          <td className="p-2">{label(item.kind)}</td><td className="p-2"><Badge>{label(item.allocation)}</Badge></td>
          <td className="p-2">{item.size === null ? '—' : formatBytes(item.size)}</td><td className="p-2">{date(item.modified)}</td>
        </tr>)}</tbody>
      </table></div>
      <Pagination page={page} pageCount={Math.ceil(listing.data.total / 20)} onPageChange={setPage} />
    </> : <p className="text-sm text-secondary">This directory is empty.</p>)}
    {selected && !listing.isError && <Inspector key={selected.id} path={path} item={selected} onClose={() => setSelected(undefined)} />}
  </>
}

function Results({ path, job }: { path: string; job: Job }) {
  const { user } = useAuth()
  const [volume, setVolume] = useState('')
  const locations = useQuery({
    queryKey: caseKey(user?.id, 'analysis', path, 'volumes'),
    queryFn: ({ signal }) => readCaseData<Volume[]>(`${path}/volumes`, signal),
  })
  const choice = locations.data?.find((item) => item.id === volume) ?? locations.data?.[0]
  return <Panel className="grid min-w-0 gap-3 p-4">
    <h2 className="font-semibold">Indexed evidence · {label(job.state)}</h2>
    {job.state === 'PARTIAL' && <p className="text-sm text-secondary">This run contains incomplete results.</p>}
    {locations.isPending && <p role="status">Loading volumes…</p>}
    {locations.isError && <p role="alert">{evidenceError(locations.error)}</p>}
    {locations.data && !choice && <p>No volumes were indexed.</p>}
    {choice && !locations.isError && <>
      <label className="text-sm">Partition or filesystem
        <Select value={choice.id} onChange={(event) => setVolume(event.target.value)}>
          {locations.data?.map((item) => <option key={item.id} value={item.id}>
            {item.filesystem ?? 'Unsupported filesystem'} · {item.label || `Volume ${item.ordinal + 1}`} · {item.offset} bytes
          </option>)}
        </Select>
      </label>
      <p className="text-sm text-secondary">{formatBytes(choice.size)}{choice.sector_size && ` · ${choice.sector_size} bytes per sector`}</p>
      {choice.filesystem ? <Directory key={choice.id} path={`${path}/volumes/${choice.id}/files`} />
        : <p className="text-sm">The worker could not index a supported filesystem at this location.</p>}
    </>}
  </Panel>
}

function EvidenceAnalysis({ active, evidence }: { active: CaseDetail; evidence: Evidence }) {
  const { user } = useAuth()
  const client = useQueryClient()
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Job>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const root = `/cases/${active.id}/analysis`
  const key = caseKey(user?.id, 'analysis', active.id, evidence.id)
  const history = useQuery({
    queryKey: [...key, 'jobs', page],
    queryFn: ({ signal }) => readCaseData<Page<Job>>(`${root}/jobs` + params({ evidence_id: evidence.id, page, kind: 'FILESYSTEM_INDEX' }), signal),
    refetchInterval: 2000,
  })
  const latest = useQuery({
    queryKey: [...key, 'latest'],
    queryFn: ({ signal }) => readCaseData<Job | null>(`${root}/evidence/${evidence.id}/latest`, signal),
    refetchInterval: 2000,
  })
  const manage = user?.role === 'INVESTIGATOR'
  const eligible = ['OPEN', 'UNDER_ANALYSIS'].includes(active.status) && evidence.integrity === 'VERIFIED'
    && evidence.preservation === 'PRESERVED'
  async function dispatch(path: string, payload?: object) {
    setBusy(true)
    setError('')
    try {
      await writeCaseData(path, 'POST', payload)
      setPage(1)
      await client.invalidateQueries({ queryKey: key })
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }
  const show = evidence.integrity === 'VERIFIED' && !latest.isError ? (selected ?? latest.data) : null
  return <>
    {manage && eligible && <Button variant="primary" disabled={busy || history.data?.items.some(activeJob)}
      onClick={() => void dispatch(`${root}/evidence/${evidence.id}`, {})}>Start filesystem analysis</Button>}
    {error && <p role="alert">{error}</p>}
    {history.isPending && <p role="status">Loading analysis jobs…</p>}
    {history.isError && <p role="alert">{evidenceError(history.error)}</p>}
    {history.data && <JobMonitor jobs={history.data} page={page} changePage={setPage}
      manage={manage} retryAllowed={eligible} canBrowse={evidence.integrity === 'VERIFIED'}
      busy={busy} onAction={(job, action) => void dispatch(`${root}/jobs/${job.id}/${action}`)}
      onSelect={setSelected} />}
    {evidence.integrity !== 'VERIFIED' && <p className="text-sm">Analysis results require verified evidence integrity.</p>}
    {latest.isError && <p role="alert">{evidenceError(latest.error)}</p>}
    {selected && <Button onClick={() => setSelected(undefined)}>Return to latest index</Button>}
    {show && <Results key={show.id} path={`${root}/jobs/${show.id}`} job={show} />}
  </>
}

function Explorer({ active }: { active: CaseDetail }) {
  const { user } = useAuth()
  const [evidencePage, setPage] = useState(1)
  const [id, setId] = useState('')
  const list = useQuery({
    queryKey: caseKey(user?.id, 'analysis', active.id, 'evidence', evidencePage),
    queryFn: ({ signal }) => readCaseData<Page<Evidence>>(`/cases/${active.id}/evidence?page=${evidencePage}`, signal),
    refetchInterval: 3000,
  })
  const selected = list.data?.items.find((item) => item.id === id) ?? list.data?.items[0]
  return <div className="grid gap-4">
    <Panel className="grid gap-3 p-4">
      {list.isPending && <p role="status">Loading evidence…</p>}
      {list.isError && <p role="alert">{evidenceError(list.error)}</p>}
      {list.data && !selected && <p>No evidence is available in this case.</p>}
      {selected && <label className="text-sm">Evidence
        <Select value={selected.id} onChange={(event) => setId(event.target.value)}>
          {list.data?.items.map((item) => <option key={item.id} value={item.id}>EV-{item.number} · {item.name}</option>)}
        </Select>
      </label>}
      {list.data && <Pagination page={evidencePage} pageCount={Math.ceil(list.data.total / 20)} onPageChange={setPage} />}
    </Panel>
    {selected && !list.isError && <EvidenceAnalysis key={selected.id} active={active} evidence={selected} />}
  </div>
}

function SourceFile({ caseId }: { caseId: string }) {
  const { user } = useAuth()
  const [search, setSearch] = useSearchParams()
  const values = ['job', 'volume', 'file'].map((key) => search.get(key) ?? '')
  const [job, volume, file] = values
  const enabled = values.every((id) => /^[a-f0-9-]{36}$/i.test(id))
  const path = `/cases/${caseId}/analysis/jobs/${job}/volumes/${volume}/files`
  const query = useQuery({
    queryKey: caseKey(user?.id, 'source-file', path, file),
    queryFn: ({ signal }) => readCaseData<IndexedFile>(`${path}/${file}`, signal),
    enabled,
  })
  if (!enabled) return null
  if (query.isError) return <p role="alert">{evidenceError(query.error)}</p>
  return query.data ? <Inspector key={file} path={path} item={query.data} onClose={() => setSearch({})} /> : <p role="status">Loading source metadata…</p>
}

export function FileExplorerPage() {
  const active = useActiveCase()
  return <>
    <PageHeader title="File Explorer" description="Index preserved evidence and inspect filesystem metadata and bounded previews." icon={FolderOpen} />
    {active?.content_access ? <><SourceFile caseId={active.id} /><Explorer key={active.id} active={active} /></> : <p>File Explorer is available to assigned investigators and reviewers.</p>}
  </>
}
