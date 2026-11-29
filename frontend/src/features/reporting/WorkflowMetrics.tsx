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
      { label: 'Analysis jobs', count: data.jobs, path: 'files' },
    ] : []),
  ]
  return <>{metrics.map((metric) => <li key={metric.label} className="rounded-lg border border-line bg-panel p-4 text-sm">
    {caseId ? <Link className="font-medium text-accent underline" to={`/cases/${caseId}/${metric.path}`}>{metric.label}</Link>
      : <p className="font-medium">{label(metric.label)}</p>}
    <p className="mt-2"><strong>{metric.count}</strong>{metric.detail && <span> · {metric.detail}</span>}</p>
  </li>)}</>
}
