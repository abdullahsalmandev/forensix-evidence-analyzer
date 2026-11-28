import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Database } from 'lucide-react'
import { Button, Input, Pagination, Select, Textarea } from '../components/ui/controls'
import { PageHeader, Panel } from '../components/ui/display'
import { useAuth } from '../features/auth/context'
import { caseKey, label, readCaseData, writeCaseData, type Page } from '../features/cases/client'
import { evidenceError } from '../features/evidence-workspace/client'
import type { DetectionSet } from '../features/examination/client'

export function DetectionSetsPage() {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const [kind, setKind] = useState('KNOWN_GOOD')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [selected, setSelected] = useState('')
  const listing = useQuery({
    queryKey: caseKey(user?.id, 'detection-sets', page),
    queryFn: ({ signal }) => readCaseData<Page<DetectionSet>>(`/detection-sets?page=${page}`, signal),
  })
  const detail = useQuery({
    queryKey: caseKey(user?.id, 'detection-set', selected),
    queryFn: ({ signal }) => readCaseData<DetectionSet>(`/detection-sets/${selected}`, signal),
    enabled: !!selected,
  })

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const payload = Object.fromEntries(new FormData(form))
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const stamp = await writeCaseData<DetectionSet>('/detection-sets', 'POST', payload)
      setNotice(`${stamp.name} · Version ${stamp.version} imported with ${stamp.count} ${kind === 'YARA' ? 'validated rules' : 'unique digests'}.`)
      await listing.refetch()
    } catch (failure) {
      setError(kind === 'YARA'
        ? 'Import failed. Check rule syntax, rule limits, forbidden includes or imports, and version uniqueness.'
        : evidenceError(failure))
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageHeader title="Detection sets" description="Import versioned hash lists and YARA rules for case analysis." icon={Database} />
    <div className="grid gap-4">
      <Panel className="p-4">
        <form className="grid max-w-3xl gap-3" onSubmit={(event) => void create(event)}>
          <h2 className="font-semibold">Import a new version</h2>
          <label className="text-sm">Set type<Select name="kind" value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="KNOWN_GOOD">Known-good hashes</option><option value="KNOWN_BAD">Known-bad hashes</option><option value="YARA">YARA rule set</option>
          </Select></label>
          <label className="text-sm">Import format<Select key={kind} name="layout">
            {kind === 'YARA' ? <option value="YARA">YARA source</option> : <>
              <option value="TEXT">Plain text</option><option value="CSV">Algorithm and digest CSV</option>
              {kind === 'KNOWN_GOOD' && <option value="NSRL">NSRL-derived CSV</option>}
            </>}
          </Select></label>
          <label className="text-sm">Set name<Input name="name" maxLength={120} required /></label>
          <label className="text-sm">Version<Input name="version" maxLength={60} required /></label>
          <label className="text-sm">Source and provenance<Input name="source" maxLength={300} required /></label>
          <label className="text-sm">Input content<Textarea name="content" maxLength={kind === 'YARA' ? 32768 : 512000} required /></label>
          <Button variant="primary" type="submit" disabled={busy}>{busy ? 'Validating…' : 'Validate and import'}</Button>
          {notice && <p role="status">{notice}</p>}{error && <p role="alert">{error}</p>}
        </form>
      </Panel>
      <Panel className="grid gap-3 p-4">
        <h2 className="font-semibold">Imported versions</h2>
        {listing.isPending && <p role="status">Loading sets…</p>}
        {listing.isError && <p role="alert">{evidenceError(listing.error)}</p>}
        {listing.data?.total === 0 && <p>No detection sets have been imported.</p>}
        {listing.data?.items.map((item) => <div key={item.id} className="rounded border border-line p-2 text-sm">
          <Button onClick={() => setSelected(item.id)}>{item.name} · {item.version}</Button>
          <p>{label(item.kind)} · {item.count} entries · {item.source}</p><code className="break-all">{item.digest}</code>
        </div>)}
        {listing.data && <Pagination page={page} pageCount={Math.ceil(listing.data.total / 20)} onPageChange={setPage} />}
        {detail.data?.rules && <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded bg-canvas p-3 text-xs">{detail.data.rules}</pre>}
        {detail.isError && <p role="alert">{evidenceError(detail.error)}</p>}
      </Panel>
    </div>
  </>
}
