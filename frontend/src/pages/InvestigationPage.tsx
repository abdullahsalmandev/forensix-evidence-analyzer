import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ScanSearch } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Checkbox, Input, Pagination, Select } from '../components/ui/controls'
import { PageHeader, Panel } from '../components/ui/display'
import { JobMonitor } from '../features/analysis/JobMonitor'
import { activeJob, publishedJob, type Job } from '../features/analysis/client'
import { useAuth } from '../features/auth/context'
import { caseKey, label, params, readCaseData, writeCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { evidenceError, type Evidence } from '../features/evidence-workspace/client'
import { filePath, rootPath, type Derivative, type LookupRow, type RecordRow } from '../features/investigation/client'
import { RecordDetail, Records } from '../features/investigation/Records'

type Mode = 'artifacts' | 'search'
const categories = ['BROWSER', 'REGISTRY', 'EXIF']
import { AddFinding } from '../features/reporting/AddFinding'

const lookupModes = ['FILENAME', 'PATH', 'EXTENSION', 'METADATA', 'ARTIFACT', 'HASH']

function Lookup({ caseId, evidenceId }: { caseId: string; evidenceId: string }) {
  const [form, setForm] = useState<{ mode: string; query: string; allocation: string; size: string }>()
  const [mode, setMode] = useState('FILENAME')
  const [page, setPage] = useState(1)
  const { user } = useAuth()
  const query = useQuery({
    queryKey: caseKey(user?.id, 'investigation-lookup', caseId, evidenceId, form, page),
    queryFn: () => writeCaseData<Page<LookupRow>>(`${rootPath(caseId)}/lookup`, 'POST', {
      mode: form?.mode, query: form?.query,
      allocation: form?.allocation || null, min_size: form?.size ? Number(form.size) : null,
      evidence_id: evidenceId || null, page,
    }),
    enabled: !!form, retry: false,
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const next = { mode, query: String(fields.get('query') ?? ''), allocation: String(fields.get('allocation') ?? ''),
      size: String(fields.get('size') ?? '') }
    if (page === 1 && JSON.stringify(form) === JSON.stringify(next)) {
      void query.refetch()
      return
    }
    setForm(next)
    setPage(1)
  }
  return <Panel className="grid gap-3 p-4">
    <form onSubmit={submit} className="grid gap-3">
      <h2 className="font-semibold">Indexed lookup</h2>
      <label className="text-sm">Lookup type<Select value={mode} onChange={(event) => setMode(event.target.value)}>
        {lookupModes.map((value) => <option key={value} value={value}>{label(value)}</option>)}
      </Select></label>
      <label className="text-sm">Lookup query<Input name="query" maxLength={256} required={mode !== 'METADATA'} /></label>
      {mode === 'METADATA' && <div className="grid gap-2 sm:grid-cols-2">
        <label className="text-sm">Allocation<Select name="allocation"><option value="">Any</option>
          {['ALLOCATED', 'DELETED', 'UNKNOWN'].map((value) => <option key={value} value={value}>{label(value)}</option>)}
        </Select></label>
        <label className="text-sm">Minimum size in bytes<Input name="size" type="number" min={0} max={34359738368} /></label>
      </div>}
      <Button type="submit" disabled={query.isFetching}>Search indexed records</Button>
    </form>
    {query.isFetching && <p role="status">Searching indexed records…</p>}
    {query.isError && <p role="alert">{evidenceError(query.error)}</p>}
    {query.data?.total === 0 && <p>No indexed matches.</p>}
    {query.data && <ul className="grid gap-2">{query.data.items.map((row) => <li key={row.id} className="break-all text-sm">
      {row.source === 'FILE' && row.job_id && row.volume_id ? <Link className="text-accent underline"
        to={filePath(caseId, row.job_id, row.volume_id, row.id)}>{row.description}</Link> :
        row.source === 'ARTIFACT' ? <Link className="text-accent underline"
          to={`/cases/${caseId}/artifacts?record=${row.id}`}>{row.description}</Link> :
          <Link className="text-accent underline" to={`/cases/${caseId}/evidence`}>{row.description}</Link>}
      <span className="text-secondary"> · {label(row.source)}</span> <AddFinding source={row.source} id={row.id} />
    </li>)}</ul>}
    {query.data && <Pagination page={page} pageCount={Math.ceil(query.data.total / 20)} onPageChange={setPage} />}
  </Panel>
}

function InvestigationJobs({ active, evidence, mode }: { active: CaseDetail; evidence: Evidence; mode: Mode }) {
  const client = useQueryClient()
  const { user } = useAuth()
  const root = rootPath(active.id)
  const analysis = `/cases/${active.id}/analysis`
  const key = caseKey(user?.id, 'investigation-jobs', active.id, evidence.id, mode)
  const kind = mode === 'artifacts' ? 'ARTIFACT_EXTRACT' : 'CONTENT_SEARCH'
  const [page, setPage] = useState(1)
  const [job, setJob] = useState<Job>()
  const [selected, setSelected] = useState(categories)
  const [category, setCategory] = useState('')
  const [keyword, setKeyword] = useState('')
  const [searchMode, setSearchMode] = useState('KEYWORD')
  const [scope, setScope] = useState('ALLOCATED')
  const [derived, setDerived] = useState<string[]>([])
  const [derivedPage, setDerivedPage] = useState(1)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const index = useQuery({
    queryKey: [...key, 'index'],
    queryFn: ({ signal }) => readCaseData<Job | null>(`${analysis}/evidence/${evidence.id}/latest`, signal),
    refetchInterval: 3000,
  })
  const history = useQuery({
    queryKey: [...key, 'history', page],
    queryFn: ({ signal }) => readCaseData<Page<Job>>(`${analysis}/jobs` + params({ page, evidence_id: evidence.id, kind }), signal),
    refetchInterval: 2000,
  })
  const derivatives = useQuery({
    queryKey: [...key, 'derivatives', derivedPage],
    queryFn: ({ signal }) => readCaseData<Page<Derivative>>(`${root}/evidence/${evidence.id}/derivatives?page=${derivedPage}`, signal),
    enabled: mode === 'search' && scope !== 'ALLOCATED',
  })
  const manage = user?.role === 'INVESTIGATOR'
  const canStart = manage && !!index.data && ['OPEN', 'UNDER_ANALYSIS'].includes(active.status) && evidence.integrity === 'VERIFIED'
  const show = job ?? history.data?.items.find(publishedJob)

  async function act(path: string, payload?: object) {
    setBusy(true)
    setError('')
    try {
      await writeCaseData(path, 'POST', payload)
      setPage(1)
      setJob(undefined)
      await client.invalidateQueries({ queryKey: key })
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!index.data) return
    const fields = new FormData(event.currentTarget)
    const offset = String(fields.get('offset') ?? '')
    const reason = String(fields.get('reason') ?? '').trim()
    const payload = mode === 'artifacts' ? {
      index_id: index.data.id, categories: selected,
      timezone_offset_minutes: offset.trim() ? Number(offset) : null, timezone_reason: reason || null,
    } : {
      index_id: index.data.id, mode: searchMode, query: String(fields.get('query') ?? ''),
      pattern: fields.get('pattern') || null, scope, derivative_ids: scope !== 'ALLOCATED' ? derived : [],
    }
    void act(`${root}/evidence/${evidence.id}/${mode}`, payload)
  }

  return <>
    {index.isPending && <p role="status">Checking filesystem index…</p>}
    {index.isError && <p role="alert">{evidenceError(index.error)}</p>}
    {index.data === null && <p>Verified evidence needs a filesystem index. <Link className="text-accent underline"
      to={`/cases/${active.id}/files`}>Open File Explorer</Link></p>}
    {canStart && <Panel className="p-4">
      <form onSubmit={submit} className="grid gap-3">
        {mode === 'artifacts' ? <>
          <fieldset className="flex flex-wrap gap-3"><legend>Artifact categories</legend>
            {categories.map((name) => <label key={name} className="flex items-center gap-1 text-sm">
              <Checkbox checked={selected.includes(name)} onChange={() => setSelected(selected.includes(name)
                ? selected.filter((value) => value !== name) : [...selected, name])} />{label(name)}
            </label>)}
          </fieldset>
          <details><summary className="cursor-pointer text-sm">EXIF timezone assumption</summary>
            <div className="mt-2 grid gap-2 sm:grid-cols-2">
              <label className="text-sm">UTC offset in minutes<Input name="offset" type="number" min={-840} max={840} /></label>
              <label className="text-sm">Assumption reason<Input name="reason" maxLength={240} /></label>
            </div>
          </details>
        </> : <>
          <label className="text-sm">Content search type<Select value={searchMode} onChange={(event) => setSearchMode(event.target.value)}>
            <option value="KEYWORD">Keyword</option><option value="REGEX">Regular expression</option><option value="PATTERN">Built-in pattern</option>
          </Select></label>
          {searchMode === 'PATTERN' ? <label className="text-sm">Pattern<Select name="pattern">
            {['EMAIL', 'URL', 'IPV4', 'PHONE'].map((value) => <option key={value}>{value}</option>)}
          </Select></label> : <label className="text-sm">Content query<Input name="query" required maxLength={256} /></label>}
          <label className="text-sm">Content sources<Select value={scope} onChange={(event) => setScope(event.target.value)}>
            <option value="ALLOCATED">Allocated files</option><option value="DERIVED">Selected derivatives</option>
            <option value="BOTH">Allocated files and selected derivatives</option>
          </Select></label>
          {scope !== 'ALLOCATED' && <fieldset className="grid gap-2"><legend>Choose derivatives</legend>
            {derivatives.isPending && <p role="status">Loading derivatives…</p>}
            {derivatives.isError && <p role="alert">{evidenceError(derivatives.error)}</p>}
            {derivatives.data?.total === 0 && <p>No published derivatives are available.</p>}
            {derivatives.data?.items.map((item) => <label key={item.id} className="flex items-center gap-2 text-sm">
              <Checkbox checked={derived.includes(item.id)} onChange={() => setDerived(derived.includes(item.id)
                ? derived.filter((id) => id !== item.id) : derived.length < 32 ? [...derived, item.id] : derived)} />{item.name}
            </label>)}
            {derivatives.data && <Pagination page={derivedPage} pageCount={Math.ceil(derivatives.data.total / 20)} onPageChange={setDerivedPage} />}
          </fieldset>}
        </>}
        <Button type="submit" variant="primary" disabled={busy || history.data?.items.some(activeJob)
          || (mode === 'artifacts' ? selected.length === 0 : scope !== 'ALLOCATED' && !derived.length)}>
          {mode === 'artifacts' ? 'Extract artifacts' : 'Start content search'}
        </Button>
      </form>
    </Panel>}
    {error && <p role="alert">{error}</p>}
    {history.isPending && <p role="status">Loading analysis history…</p>}
    {history.isError && <p role="alert">{evidenceError(history.error)}</p>}
    {history.data && <JobMonitor jobs={history.data} page={page} changePage={setPage} manage={manage} busy={busy}
      retryAllowed={canStart} canBrowse={evidence.integrity === 'VERIFIED'} onSelect={setJob}
      onAction={(row, action) => void act(`${analysis}/jobs/${row.id}/${action}`)} />}
    {mode === 'artifacts' && <div className="grid gap-2 sm:grid-cols-2">
      <label className="text-sm">Artifact category<Select value={category} onChange={(event) => setCategory(event.target.value)}>
        <option value="">All categories</option>{categories.map((name) => <option key={name} value={name}>{label(name)}</option>)}
      </Select></label>
      <label className="text-sm">Filter artifact records<Input value={keyword} maxLength={160} onChange={(event) => setKeyword(event.target.value)} /></label>
    </div>}
    {(show || mode === 'artifacts') && evidence.integrity === 'VERIFIED' && <Records
      key={`${show?.id}-${category}-${keyword}`} caseId={active.id} evidenceId={evidence.id}
      jobId={show?.id ?? ''} category={category} keyword={keyword} />}
  </>
}

function Workspace({ active, mode }: { active: CaseDetail; mode: Mode }) {
  const { user } = useAuth()
  const [search, setSearch] = useSearchParams()
  const selectedRecord = search.get('record') ?? ''
  const [evidence, setEvidence] = useState(search.get('evidence') ?? '')
  const [page, setPage] = useState(1)
  const list = useQuery({
    queryKey: caseKey(user?.id, 'investigation-inventory', active.id, page),
    queryFn: ({ signal }) => readCaseData<Page<Evidence>>(`/cases/${active.id}/evidence?page=${page}`, signal),
    refetchInterval: 3000,
  })
  const detail = useQuery({
    queryKey: caseKey(user?.id, 'investigation-record', active.id, selectedRecord),
    queryFn: ({ signal }) => readCaseData<RecordRow>(`${rootPath(active.id)}/records/${selectedRecord}`, signal),
    enabled: /^[a-f0-9-]{36}$/i.test(selectedRecord),
  })
  const item = list.data?.items.find((row) => row.id === evidence) ?? (
    evidence === '' && mode === 'search' ? undefined : list.data?.items[0]
  )
  return <div className="grid gap-4">
    {selectedRecord && detail.isFetching && <p role="status">Loading source record…</p>}
    {detail.data && <RecordDetail row={detail.data} caseId={active.id} dismiss={() => setSearch({})} />}
    {detail.isError && <p role="alert">{evidenceError(detail.error)}</p>}
    <Panel className="grid gap-2 p-4">
      {list.isPending && <p role="status">Loading evidence…</p>}
      {list.isError && <p role="alert">{evidenceError(list.error)}</p>}
      {list.data?.total === 0 && <p>No case evidence.</p>}
      {!!list.data?.items.length && <label className="text-sm">Evidence<Select value={item?.id ?? ''} onChange={(event) => setEvidence(event.target.value)}>
        {mode === 'search' && <option value="">All evidence for indexed lookup</option>}
        {list.data.items.map((row) => <option key={row.id} value={row.id}>{row.name}</option>)}
      </Select></label>}
      {list.data && <Pagination page={page} pageCount={Math.ceil(list.data.total / 20)} onPageChange={setPage} />}
    </Panel>
    {mode === 'search' && <Lookup key={item?.id} caseId={active.id} evidenceId={item?.id ?? ''} />}
    {mode === 'search' && !item && <p className="text-sm text-secondary">Select evidence to run content search.</p>}
    {item && !list.isError && <InvestigationJobs key={item.id} active={active} evidence={item} mode={mode} />}
  </div>
}

export function InvestigationPage({ mode }: { mode: Mode }) {
  const active = useActiveCase()
  return <>
    <PageHeader title={mode === 'artifacts' ? 'Artifacts' : 'Search'} icon={ScanSearch}
      description={mode === 'artifacts' ? 'Extract and inspect browser, registry, and image artifacts.' : 'Search case indexes or run a bounded text scan.'} />
    {active?.content_access ? <Workspace key={`${active.id}-${mode}`} active={active} mode={mode} />
      : <p>This workspace requires a case assignment.</p>}
  </>
}
