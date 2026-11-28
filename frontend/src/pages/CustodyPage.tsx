import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Gavel } from 'lucide-react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Input, Pagination } from '../components/ui/controls'
import { Badge, PageHeader, Panel } from '../components/ui/display'
import { useAuth } from '../features/auth/context'
import { caseKey, label, params, readCaseData, writeCaseData, type Page } from '../features/cases/client'
import { useActiveCase } from '../features/cases/context'
import { evidenceError, utc, type ChainResult, type Checkpoint, type CheckpointExport, type Entry } from '../features/evidence-workspace/client'
import { HashValue } from './EvidencePage'

function Workspace({ id, evidence }: { id: string; evidence: string }) {
  const { user } = useAuth()
  const client = useQueryClient()
  const [page, setPage] = useState(1)
  const [checkpointPage, setCheckpointPage] = useState(1)
  const [result, setResult] = useState<ChainResult>()
  const [resultScope, setResultScope] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [anchorFile, setAnchorFile] = useState<File>()
  const root = `/cases/${id}/custody`
  const key = caseKey(user?.id, 'custody', id)
  const rows = useQuery({
    queryKey: [...key, 'entries', page, evidence],
    queryFn: ({ signal }) => readCaseData<Page<Entry>>(root + params({ page, evidence_id: evidence }), signal),
  })
  const anchors = useQuery({
    queryKey: [...key, 'checkpoints', checkpointPage],
    queryFn: ({ signal }) => readCaseData<Page<Checkpoint>>(`${root}/checkpoints?page=${checkpointPage}`, signal),
  })
  async function run(action: () => Promise<void>) {
    setBusy(true)
    setError('')
    try {
      await action()
    } catch (failure) {
      setError(evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }
  function verify(path: string, scope: string, anchor?: object) {
    return run(async () => {
      setResult(undefined)
      setResultScope(scope)
      setResult(await writeCaseData<ChainResult>(path, 'POST', anchor))
    })
  }
  function create() {
    return run(async () => {
      await writeCaseData<Checkpoint>(`${root}/checkpoints`, 'POST')
      setResult(undefined)
      setCheckpointPage(1)
      await client.invalidateQueries({ queryKey: [...key, 'checkpoints'] })
    })
  }
  function download(checkpoint: Checkpoint) {
    return run(async () => {
      const exported = await readCaseData<CheckpointExport>(`${root}/checkpoints/${checkpoint.id}/export`)
      const url = URL.createObjectURL(new Blob([JSON.stringify(exported, null, 2)], { type: 'application/json' }))
      const link = document.createElement('a')
      link.href = url
      link.download = `custody-${id}-${checkpoint.sequence}.json`
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    })
  }
  async function verifyExport(file: File) {
    await run(async () => {
      setResult(undefined)
      setResultScope('Against saved checkpoint')
      if (file.size > 16384) throw new Error('Invalid checkpoint size')
      const data = JSON.parse(await file.text()) as CheckpointExport
      if (!data?.checkpoint || data.algorithm !== 'Ed25519') throw new Error('Invalid checkpoint')
      setResult(await writeCaseData<ChainResult>(`${root}/verify`, 'POST', data.checkpoint))
    })
  }
  return <div className="grid gap-4">
    <Panel className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Chain verification</h2>
        <Button variant="primary" disabled={busy} onClick={() => void verify(`${root}/verify`, 'Case chain')}>Verify chain</Button>
      </div>
      <div role="status" className="grid gap-1 text-sm">
        <p>{busy && !result ? 'Working…' : result ? `${resultScope} · ${label(result.status)}` : 'Unverified'}</p>
        {result?.trusted_through != null && <p>Trusted through entry #{result.trusted_through}</p>}
        {result?.first_invalid != null && <p>First invalid entry #{result.first_invalid}</p>}
        {result?.reason && <p>{label(result.reason)}</p>}
      </div>
      {error && <p role="alert" className="text-sm">{error}</p>}
    </Panel>
    <Panel className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Custody records</h2>
        {evidence && <Link className="text-sm text-accent underline" to={root}>Show all entries</Link>}
      </div>
      {rows.isPending && <p className="text-sm">Loading custody records…</p>}
      {rows.isError && <p role="alert">{evidenceError(rows.error)}</p>}
      {rows.data && (rows.data.total ? <>
        <ol className="grid gap-2">{rows.data.items.map((entry) => <li key={entry.sequence} className="rounded-md border border-line p-3">
          <details open={entry.sequence === result?.first_invalid || undefined}>
            <summary className="cursor-pointer break-words text-sm font-medium">#{entry.sequence} · {label(entry.action)} · {utc(entry.occurred_at)}
              {entry.sequence === result?.first_invalid && <span className="ml-2"><Badge>Invalid entry</Badge></span>}
            </summary>
            <div className="grid gap-2 pt-2 text-sm">
              <p className="break-all">Actor {entry.system_actor ?? entry.actor_id}</p>
              {entry.evidence_id && <p className="break-all">Evidence {entry.evidence_id}</p>}
              <dl>{Object.entries(entry.details).filter(([, value]) => value !== null).map(([field, value]) =>
                <div key={field} className="break-all"><dt className="inline font-medium">{label(field)} </dt><dd className="inline">{value}</dd></div>)}</dl>
              <HashValue name="Previous hash" value={entry.previous_hash} />
              <HashValue name="Entry hash" value={entry.entry_hash} />
            </div>
          </details>
        </li>)}</ol>
        <Pagination page={page} pageCount={Math.ceil(rows.data.total / 20)} onPageChange={setPage} />
      </> : <p className="text-sm text-secondary">No entries match this view.</p>)}
    </Panel>
    <Panel className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Signed checkpoints</h2>
        {user?.role === 'INVESTIGATOR' && <Button disabled={busy} onClick={() => void create()}>Create signed checkpoint</Button>}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <label className="text-sm">Saved checkpoint
          <Input type="file" accept=".json,application/json" onChange={(event) => setAnchorFile(event.target.files?.[0])} />
        </label>
        <Button disabled={busy || !anchorFile} onClick={() => { if (anchorFile) void verifyExport(anchorFile) }}>Verify saved checkpoint</Button>
      </div>
      {anchors.isPending && <p className="text-sm">Loading checkpoints…</p>}
      {anchors.isError && <p role="alert">{evidenceError(anchors.error)}</p>}
      {anchors.data && (anchors.data.total ? <>
        <ul className="grid gap-2">{anchors.data.items.map((row) => <li key={row.id} className="grid gap-2 rounded-md border border-line p-3">
          <p className="text-sm font-medium">Entry #{row.sequence} · {utc(row.occurred_at)}</p>
          <HashValue name="Chain head" value={row.head_hash} />
          <p className="break-all text-xs text-secondary">Signing key {row.key_id}</p>
          <div className="flex gap-2">
            <Button disabled={busy} onClick={() => void verify(`${root}/checkpoints/${row.id}/verify`, `Checkpoint #${row.sequence}`)}>Verify checkpoint</Button>
            <Button disabled={busy} onClick={() => void download(row)}>Export checkpoint</Button>
          </div>
        </li>)}</ul>
        <Pagination page={checkpointPage} pageCount={Math.ceil(anchors.data.total / 20)} onPageChange={setCheckpointPage} />
      </> : <p className="text-sm text-secondary">No signed checkpoints recorded.</p>)}
    </Panel>
  </div>
}

export function CustodyPage() {
  const active = useActiveCase()
  const [search] = useSearchParams()
  const evidence = search.get('evidence') ?? ''
  return <>
    <PageHeader title="Chain of Custody" description="Review attributed case actions and validate cryptographic custody records." icon={Gavel} />
    {active?.content_access ? <Workspace key={`${active.id}:${evidence}`} id={active.id} evidence={evidence} />
      : <p className="text-sm">Custody records are available to assigned investigators and reviewers.</p>}
  </>
}
