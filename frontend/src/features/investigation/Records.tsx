import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Button, Pagination } from '../../components/ui/controls'
import { Badge, Panel } from '../../components/ui/display'
import { useAuth } from '../auth/context'
import { caseKey, label, params, readCaseData, type Page } from '../cases/client'
import { evidenceError, utc } from '../evidence-workspace/client'
import { filePath, rootPath, type RecordRow } from './client'

import { AddFinding } from '../reporting/AddFinding'

export function RecordDetail({ row, caseId, dismiss }: { row: RecordRow; caseId: string; dismiss: () => void }) {
  return <Panel className="grid gap-3 p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="break-all font-semibold">{label(row.subtype)}</h2><Button onClick={dismiss}>Close details</Button>
    </div>
    <p className="break-all text-sm">{row.description}</p>
    <p className="break-all text-sm">{row.parser_version} · {row.source_ref}</p>
    {row.raw_time && <p className="text-sm">Source timestamp {row.raw_time} · {label(row.interpretation)}</p>}
    {row.occurred_at && <p className="text-sm">{utc(row.occurred_at)} · {label(row.precision ?? 'UNKNOWN')}</p>}
    {row.warnings.map((warning) => <p key={warning} className="text-sm text-secondary">{label(warning)}</p>)}
    <dl className="grid gap-1 text-sm">
      {Object.entries(row.values).map(([key, value]) => <div key={key} className="break-all">
        <dt className="font-medium">{label(key)}</dt>
        <dd className="whitespace-pre-wrap text-secondary">{typeof value === 'string' ? value : JSON.stringify(value, null, 2)}</dd>
      </div>)}
    </dl>
    {row.source_index && row.file_id && row.volume_id && <Link className="text-sm text-accent underline"
      to={filePath(caseId, row.source_index, row.volume_id, row.file_id)}>Inspect source file</Link>}
    <div><AddFinding source="ARTIFACT" id={row.id} /></div>
    {row.derivative_id && <p className="break-all text-sm">Source derivative {row.derivative_id}</p>}
  </Panel>
}

export function Records({ caseId, evidenceId, jobId, category, keyword }: {
  caseId: string; evidenceId: string; jobId: string; category?: string; keyword?: string
}) {
  const { user } = useAuth()
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<RecordRow>()
  const path = rootPath(caseId)
  const listing = useQuery({
    queryKey: caseKey(user?.id, 'investigation', path, evidenceId, jobId, category, keyword, page),
    queryFn: ({ signal }) => readCaseData<Page<RecordRow>>(`${path}/records` + params({
      evidence_id: evidenceId, job_id: jobId, category: category ?? '', keyword: keyword ?? '', page,
    }), signal),
  })
  const summary = useQuery({
    queryKey: caseKey(user?.id, 'investigation', path, 'summary', evidenceId, jobId),
    queryFn: ({ signal }) => readCaseData<Record<string, number>>(`${path}/summary` + params({
      evidence_id: evidenceId, job_id: jobId,
    }), signal),
  })
  return <div className="grid gap-3">
    <Panel className="grid gap-3 p-4">
      <h2 className="font-semibold">Published records</h2>
      {summary.data && <div className="flex flex-wrap gap-2">{Object.entries(summary.data).map(([name, count]) =>
        <Badge key={name}>{label(name)} · {count}</Badge>)}</div>}
      {listing.isPending && <p role="status">Loading records…</p>}
      {listing.isError && <p role="alert">{evidenceError(listing.error)}</p>}
      {listing.data?.total === 0 && <p>No records match this view.</p>}
      {!!listing.data?.items.length && <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead><tr><th className="p-2">Record</th><th className="p-2">Type</th><th className="p-2">Status</th><th className="p-2">Time or offset</th></tr></thead>
          <tbody>{listing.data.items.map((row) => <tr key={row.id} className="border-t border-line">
            <td className="p-2"><Button variant="ghost" className="max-w-md break-all text-left"
              onClick={() => setSelected(row)}>{String(row.values.match ?? row.description)}</Button></td>
            <td className="p-2">{label(row.subtype)}</td><td className="p-2"><Badge>{label(row.status)}</Badge></td>
            <td className="p-2">{row.occurred_at ? utc(row.occurred_at) : row.raw_time ?? (
              typeof row.values.offset === 'number' ? `${row.values.offset} bytes` : '—'
            )}</td>
          </tr>)}</tbody>
        </table>
      </div>}
      {listing.data && <Pagination page={page} pageCount={Math.ceil(listing.data.total / 20)} onPageChange={setPage} />}
    </Panel>
    {selected && !listing.isError && <RecordDetail row={selected} caseId={caseId} dismiss={() => setSelected(undefined)} />}
  </div>
}
