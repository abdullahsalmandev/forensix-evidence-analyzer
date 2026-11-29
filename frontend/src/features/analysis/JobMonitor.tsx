import { Badge, Panel } from '../../components/ui/display'
import { Button, Pagination } from '../../components/ui/controls'
import { label, type Page } from '../cases/client'
import { utc } from '../evidence-workspace/client'
import { activeJob, publishedJob, type Job } from './client'

export function JobMonitor({ jobs, page, changePage, manage, busy, retryAllowed, canBrowse, onAction, onSelect }: {
  jobs: Page<Job>; page: number; changePage: (page: number) => void; manage: boolean
  retryAllowed: boolean; canBrowse: boolean; busy: boolean
  onAction: (job: Job, action: 'cancel' | 'retry') => void; onSelect: (job: Job) => void
}) {
  return <Panel className="grid gap-3 p-4">
    <h2 className="font-semibold">Analysis jobs</h2>
    {jobs.total === 0 && <p className="text-sm text-secondary">No analysis has been requested for this evidence.</p>}
    <ul className="grid gap-2">
      {jobs.items.map((job) => <li key={job.id} className="grid gap-2 rounded-md border border-line p-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <Badge>{label(job.state)}</Badge><time dateTime={job.created_at}>{utc(job.created_at)}</time>
          {job.cancel_requested && activeJob(job) && <span>Cancellation requested</span>}
        </div>
        <p>{job.processed.toLocaleString()} {job.kind === 'CARVING' ? 'bytes scanned' : job.kind && job.kind !== 'FILESYSTEM_INDEX' ? 'files examined' : 'entries indexed'}{job.total !== null && ` of ${job.total.toLocaleString()}`} · Attempt {job.attempts}</p>
        {job.error && <p className="text-secondary">{label(job.error)}</p>}
        <details><summary className="cursor-pointer">Run provenance</summary>
          <p className="break-all">{job.id}</p>
          {Object.entries(job.versions).map(([library, version]) => <p key={library}>{library} {version}</p>)}
          {job.retry_of && <p className="break-all">Retry of {job.retry_of}</p>}
          {job.kind === 'CONTENT_SEARCH' && job.config && <dl className="break-all">
            <dt>Search type</dt><dd>{label(String(job.config.mode))}</dd>
            <dt>Query or pattern</dt><dd>{String(job.config.pattern ?? job.config.query ?? '')}</dd>
            <dt>Sources</dt><dd>{label(String(job.config.scope))}</dd>
          </dl>}
        </details>
        <div className="flex flex-wrap gap-2">
          {canBrowse && publishedJob(job) && <Button onClick={() => onSelect(job)}>Browse this run</Button>}
          {manage && activeJob(job) && <Button disabled={busy || job.cancel_requested} onClick={() => onAction(job, 'cancel')}>Cancel job</Button>}
          {manage && retryAllowed && job.state === 'FAILED' && <Button disabled={busy} onClick={() => onAction(job, 'retry')}>Retry job</Button>}
        </div>
      </li>)}
    </ul>
    <Pagination page={page} pageCount={Math.ceil(jobs.total / 20)} onPageChange={changePage} />
  </Panel>
}
