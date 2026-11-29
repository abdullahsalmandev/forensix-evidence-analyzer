import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { HardDrive } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Input, Pagination, Select, Textarea } from '../components/ui/controls'
import { Badge, PageHeader, Panel } from '../components/ui/display'
import { useAuth } from '../features/auth/context'
import { protectedLongWrite } from '../features/auth/client'
import { caseKey, label, readCaseData, type CaseDetail, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import {
  evidenceError, formatBytes, kinds, uploadEvidence, utc,
  type Evidence, type EvidenceDetail, type Kind, type Totals, type Verification,
} from '../features/evidence-workspace/client'

import { AddFinding } from '../features/reporting/AddFinding'
import { uuidPattern } from '../features/reporting/client'

const kindNames: Record<Kind, string> = { RAW: 'RAW image', E01: 'E01 image', LOGICAL: 'Logical collection', FILE: 'Individual file' }

export function HashValue({ name, value }: { name: string; value: string | null }) {
  const [status, setStatus] = useState('')
  async function copy() {
    if (!value) return
    try {
      await navigator.clipboard.writeText(value)
      setStatus('Copied')
    } catch {
      setStatus('Copy failed')
    }
  }
  return <div className="min-w-0">
    <p className="text-xs font-medium text-secondary">{name}</p>
    <div className="flex flex-wrap items-center gap-2">
      <code className="break-all text-xs">{value ?? 'Unavailable'}</code>
      {value && <Button onClick={() => void copy()} aria-label={`Copy ${name}`}>Copy</Button>}
      <span role="status" className="text-xs">{status}</span>
    </div>
  </div>
}

function ImportDialog({ path, refresh }: { path: string; refresh: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const controller = useRef<AbortController | null>(null)
  const [kind, setKind] = useState<Kind>('RAW')
  const [progress, setProgress] = useState<number | null>(null)
  const [error, setError] = useState('')
  useEffect(() => () => controller.current?.abort(), [])
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const input = form.elements.namedItem('files') as HTMLInputElement
    const selected = Array.from(input.files ?? [])
    const values = new FormData(form)
    const abort = new AbortController()
    controller.current = abort
    setProgress(0)
    setError('')
    try {
      await uploadEvidence(path, {
        kind, name: String(values.get('name') || selected[0]?.name || ''),
        source: String(values.get('source') || ''), description: String(values.get('description') || ''),
      }, selected, setProgress, abort.signal)
      form.reset()
      setKind('RAW')
      dialog.current?.close()
    } catch (failure) {
      setError(abort.signal.aborted ? 'Upload cancelled. The inventory has been refreshed.' : evidenceError(failure))
    } finally {
      controller.current = null
      setProgress(null)
      refresh()
    }
  }
  return <>
    <Button variant="primary" onClick={() => { setError(''); dialog.current?.showModal() }}>Import evidence</Button>
    <dialog ref={dialog} aria-labelledby="intake-title"
      onCancel={(event) => { if (progress !== null) event.preventDefault() }}
      className="fixed inset-0 m-auto w-[min(92vw,34rem)] rounded-lg border border-line bg-panel p-5 text-content backdrop:bg-black/55">
      <form onSubmit={(event) => void submit(event)} className="grid gap-3">
        <h2 id="intake-title" className="text-lg font-semibold">Import evidence</h2>
        <fieldset disabled={progress !== null} className="grid gap-3">
          <label className="text-sm">Evidence type
            <Select value={kind} onChange={(event) => setKind(event.target.value as Kind)}>
              {kinds.map((option) => <option key={option} value={option}>{kindNames[option]}</option>)}
            </Select>
          </label>
          <label className="text-sm">{kind === 'LOGICAL' ? 'Collection folder' : 'Evidence files'}
            <Input key={kind} name="files" type="file" required multiple={kind === 'E01' || kind === 'LOGICAL'}
              {...(kind === 'LOGICAL' ? { webkitdirectory: '' } : {})}
              accept={kind === 'RAW' ? '.raw,.dd,.img' : undefined} />
          </label>
          <label className="text-sm">Evidence name <Input name="name" maxLength={255} required={kind === 'LOGICAL'}
            placeholder={kind === 'LOGICAL' ? undefined : 'Defaults to the original filename'} /></label>
          <label className="text-sm">Source information <Input name="source" maxLength={1000} /></label>
          <label className="text-sm">Description <Textarea name="description" maxLength={2000} /></label>
        </fieldset>
        {progress !== null && <div role="status" className="grid gap-1 text-sm">
          {progress === 1 ? 'Verifying and preserving the uploaded bytes…' : `Uploading ${Math.floor(progress * 100)}%`}
          <progress className="w-full" max={1} value={progress} aria-label="Upload progress" />
        </div>}
        {error && <p role="alert" className="text-sm">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button onClick={() => progress === null ? dialog.current?.close() : controller.current?.abort()}>
            {progress === null ? 'Close' : 'Cancel upload'}
          </Button>
          <Button type="submit" variant="primary" disabled={progress !== null}>Preserve evidence</Button>
        </div>
      </form>
    </dialog>
  </>
}

function DetailPanel({
  item, path, investigator, custody, onClose, refresh,
}: {
  item: Evidence; path: string; investigator: boolean; custody: string; onClose: () => void; refresh: () => void
}) {
  const [page, setPage] = useState(1)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const { user } = useAuth()
  const query = useQuery({
    queryKey: caseKey(user?.id, 'evidence', path, 'detail'),
    queryFn: ({ signal }) => readCaseData<EvidenceDetail>(path, signal),
  })
  const history = useQuery({
    queryKey: caseKey(user?.id, 'evidence', path, 'history', page),
    queryFn: ({ signal }) => readCaseData<Page<Verification>>(`${path}/verifications?page=${page}`, signal),
  })
  async function act(operation: 'verify' | 'reconcile') {
    setBusy(true)
    setMessage('')
    try {
      const result = await protectedLongWrite(`${path}/${operation}`) as Evidence | Verification
      setMessage('result' in result ? label(result.result) : label(result.preservation))
      setPage(1)
    } catch (error) {
      setMessage(evidenceError(error))
    } finally {
      refresh()
      setBusy(false)
    }
  }
  const container = item.kind === 'E01' || item.kind === 'LOGICAL' ? 'Manifest ' : ''
  return <Panel className="grid gap-4 p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="break-all font-semibold">EV-{item.number} · {item.name}</h2>
      <Button onClick={onClose}>Close details</Button>
    </div>
    <p className="break-words text-sm">{item.description}</p>
    <dl className="grid gap-1 text-sm">
      <div><dt className="inline font-medium">Source </dt><dd className="inline break-words">{item.source || 'Unspecified'}</dd></div>
      <div><dt className="inline font-medium">Ingested </dt><dd className="inline">{utc(item.ingested_at)} · {item.ingested_by}</dd></div>
    </dl>
    <HashValue name={`${container}MD5`} value={item.md5} />
    <HashValue name={`${container}SHA-256`} value={item.sha256} />
    {item.kind === 'E01' && <div className="grid gap-2">
      <p className="text-sm">Decoded media stream · {label(item.media_status)}</p>
      <HashValue name="Decoded media MD5" value={item.media_md5} />
      <HashValue name="Decoded media SHA-256" value={item.media_sha256} />
    </div>}
    {query.data && <details><summary className="cursor-pointer text-sm font-medium">Components ({query.data.components.length})</summary>
      <ol className="grid gap-2 py-2">{query.data.components.map((part) => <li key={part.position} className="rounded border border-line p-2">
        <p className="break-all text-sm">{part.path} · {formatBytes(part.size)}</p>
        <HashValue name="Component MD5" value={part.md5} />
        <HashValue name="Component SHA-256" value={part.sha256} />
      </li>)}</ol>
    </details>}
    {query.isError && <p role="alert">{evidenceError(query.error)}</p>}
    <div className="flex flex-wrap items-center gap-3">
      {investigator && (item.preservation === 'PENDING'
        ? <Button disabled={busy} onClick={() => void act('reconcile')}>Reconcile pending intake</Button>
        : <Button disabled={busy} onClick={() => void act('verify')}>Verify integrity</Button>)}
      <AddFinding source="EVIDENCE" id={item.id} />
      <Link className="text-sm text-accent underline" to={`${custody}?evidence=${item.id}`}>View associated custody records</Link>
    </div>
    {(busy || message) && <p role="status" className="text-sm">{busy ? 'Checking preserved evidence…' : message}</p>}
    <h3 className="text-sm font-semibold">Verification history</h3>
    {history.isPending && <p className="text-sm">Loading verification history…</p>}
    {history.isError && <p role="alert">{evidenceError(history.error)}</p>}
    {history.data && (history.data.total ? <>
      <ul className="grid gap-2">{history.data.items.map((row) => <li key={row.id} className="rounded border border-line p-2 text-sm">
        <details><summary className="cursor-pointer">{label(row.result)} · {utc(row.occurred_at)}</summary>
          <p className="break-all">Actor {row.actor_id}{row.reason && ` · ${label(row.reason)}`}</p>
          <HashValue name="Expected MD5" value={row.expected_md5} /><HashValue name="Calculated MD5" value={row.calculated_md5} />
          <HashValue name="Expected SHA-256" value={row.expected_sha256} /><HashValue name="Calculated SHA-256" value={row.calculated_sha256} />
        </details>
      </li>)}</ul>
      <Pagination page={page} pageCount={Math.ceil(history.data.total / 20)} onPageChange={setPage} />
    </> : <p className="text-sm text-secondary">No manual verifications recorded.</p>)}
  </Panel>
}

function Inventory({ active }: { active: CaseDetail }) {
  const { user } = useAuth()
  const client = useQueryClient()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useSearchParams()
  const selected = search.get('evidence') ?? ''
  function setSelected(id?: string) { setSearch(id ? { evidence: id } : {}) }
  const casePath = `/cases/${active.id}`
  const path = `${casePath}/evidence`
  const key = caseKey(user?.id, 'evidence')
  const list = useQuery({
    queryKey: [...key, path, page],
    queryFn: ({ signal }) => readCaseData<Page<Evidence>>(`${path}?page=${page}`, signal),
  })
  const totals = useQuery({
    queryKey: [...key, path, 'totals'],
    queryFn: ({ signal }) => readCaseData<Totals>(`${path}/totals`, signal),
  })
  const investigator = user?.role === 'INVESTIGATOR'
  function refresh() {
    void client.invalidateQueries({ queryKey: key })
    void client.invalidateQueries({ queryKey: caseKey(user?.id, 'dashboard') })
    void client.invalidateQueries({ queryKey: caseKey(user?.id, 'custody', active.id) })
  }
  const linked = useQuery({
    queryKey: [...key, path, selected, 'linked'],
    queryFn: ({ signal }) => readCaseData<EvidenceDetail>(`${path}/${selected}`, signal),
    enabled: uuidPattern.test(selected),
  })
  const detail = linked.data ?? list.data?.items.find((item) => item.id === selected)
  return <div className="grid gap-4">
    <Panel className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Evidence inventory</h2>
        {investigator && ['OPEN', 'UNDER_ANALYSIS'].includes(active.status) && <ImportDialog path={path} refresh={() => { setPage(1); refresh() }} />}
      </div>
      <p className="text-sm text-secondary">{totals.data
        ? `${totals.data.count} preserved · ${formatBytes(totals.data.size)} total`
        : totals.isPending ? 'Loading inventory totals…' : 'Inventory totals unavailable.'}</p>
      {list.isPending && <p className="text-sm">Loading evidence…</p>}
      {list.isError && <p role="alert" className="text-sm">{evidenceError(list.error)}</p>}
      {list.data && (list.data.total ? <>
        <ul className="grid gap-2">{list.data.items.map((item) => <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line p-3">
          <div className="min-w-0">
            <Button variant="ghost" aria-pressed={selected === item.id} onClick={() => setSelected(item.id)}>EV-{item.number} · <span className="break-all">{item.name}</span></Button>
            <p className="text-xs text-secondary">{kindNames[item.kind]} · {formatBytes(item.size)}</p>
          </div>
          <div className="flex gap-2"><Badge>{label(item.preservation)}</Badge><Badge>{label(item.integrity)}</Badge></div>
        </li>)}</ul>
        <Pagination page={page} pageCount={Math.ceil(list.data.total / 20)} onPageChange={setPage} />
      </> : <p className="text-sm text-secondary">No evidence has been registered for this case.</p>)}
    </Panel>
    {linked.isError && <p role="alert">{evidenceError(linked.error)}</p>}
    {selected && !detail && linked.isFetching && <p role="status">Loading evidence record…</p>}
    {detail && <DetailPanel key={detail.id} item={detail} path={`${path}/${detail.id}`} custody={`${casePath}/custody`}
      investigator={investigator} onClose={() => setSelected(undefined)} refresh={refresh} />}
  </div>
}

export function EvidencePage() {
  const active = useActiveCase()
  return <>
    <PageHeader title="Evidence" description="Preserve case evidence and compare stored bytes with acquisition hashes." icon={HardDrive} />
    {active?.content_access ? <Inventory key={active.id} active={active} /> : <p className="text-sm">Evidence is available to assigned investigators and reviewers.</p>}
  </>
}
