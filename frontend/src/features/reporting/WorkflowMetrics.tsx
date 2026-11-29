import { Badge, Panel } from '../../components/ui/display'
import { utc } from '../evidence-workspace/client'
import { severities } from './client'
import { Link } from 'react-router-dom'
import { label, type WorkflowSummary } from '../cases/client'

export function WorkflowMetrics({ data, caseId }: { data: WorkflowSummary; caseId?: string }) {
  const metrics = [
    { label: 'Findings', count: data.findings, path: 'findings',
      detail: `${data.findings_by_status.UNDER_REVIEW ?? 0} awaiting review · ${(data.findings_by_severity.HIGH ?? 0) + (data.findings_by_severity.CRITICAL ?? 0)} high or critical` },
    { label: 'Generated reports', count: data.reports, path: 'reports' },
    { label: 'Evidence integrity warnings', count: data.integrity_warnings, path: 'evidence' },
    ...(caseId ? [
      { label: 'Preserved evidence', count: data.evidence, path: 'evidence' },
      { label: 'Analysis jobs', count: data.jobs, path: 'files', detail: `${(data.jobs_by_status.QUEUED ?? 0) + (data.jobs_by_status.RUNNING ?? 0)} active` },
      { label: 'Signed checkpoints', count: data.checkpoints, path: 'custody' },
    ] : []),
  ]
  return <>{metrics.map((metric) => <li key={metric.label} className="min-w-0 rounded-lg border border-line bg-panel p-4 text-sm">
    {caseId ? <Link className="font-medium text-accent underline" to={`/cases/${caseId}/${metric.path}`}>{metric.label}</Link>
      : <p className="font-medium">{label(metric.label)}</p>}
    <p className="mt-2"><strong className="text-lg tabular-nums">{metric.count}</strong>{metric.detail && <span> · {metric.detail}</span>}</p>
  </li>)}</>
}


const jobRoute: Record<string, string> = {
  FILESYSTEM_INDEX: 'files', RECOVERY: 'deleted-files', CARVING: 'carving',
  SIGNATURE_SCAN: 'signatures', HASH_SCAN: 'hashes', YARA_SCAN: 'yara',
  ARTIFACT_EXTRACT: 'artifacts', CONTENT_SEARCH: 'search',
}

export function RecentWorkflow({ data }: { data: WorkflowSummary }) {
  return <Panel aria-label="Investigation activity" className="grid min-w-0 gap-4 p-4 md:grid-cols-2">
    <section aria-label="Finding severity distribution">
      <h2 className="mb-3 text-sm font-semibold">Finding severity</h2>
      {data.findings ? <ul className="grid gap-2">{severities.map((severity) => {
        const count = data.findings_by_severity[severity] ?? 0
        return <li key={severity} className="grid grid-cols-[7rem_1fr_2rem] items-center gap-2 text-xs">
          <span>{label(severity)}</span>
          <meter className="h-2 w-full accent-accent" aria-label={label(severity)} min={0} max={data.findings} value={count} />
          <span className="text-right tabular-nums">{count}</span>
        </li>
      })}</ul> : <p className="text-sm text-secondary">No findings recorded.</p>}
    </section>
    <section aria-label="Recent analysis jobs">
      <h2 className="mb-3 text-sm font-semibold">Recent analysis jobs</h2>
      {data.recent_jobs.length ? <ul className="grid gap-2">
        {data.recent_jobs.map((job, index) => <li className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs" key={index}>
          <Link className="text-accent underline" to={`/cases/${job.case_id}/${jobRoute[job.kind] ?? 'files'}`}>{label(job.kind)}</Link>
          <Badge>{label(job.state)}</Badge>
          <time className="text-secondary tabular-nums" dateTime={job.created_at}>{utc(job.created_at)}</time>
        </li>)}
      </ul> : <p className="text-sm text-secondary">No analysis jobs in your cases.</p>}
    </section>
  </Panel>
}
