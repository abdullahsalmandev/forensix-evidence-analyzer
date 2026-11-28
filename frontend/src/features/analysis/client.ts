export type JobState = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'PARTIAL' | 'FAILED' | 'CANCELLED'
export type Job = {
  id: string; kind?: string; config?: Record<string, unknown>; evidence_id: string; state: JobState; created_at: string
  started_at: string | null; finished_at: string | null; error: string | null
  processed: number; total: number | null; cancel_requested: boolean
  attempts: number; retry_of: string | null; versions: Record<string, string>
}
export type Volume = {
  id: string; ordinal: number; offset: number; size: number; filesystem: string | null
  label: string | null; sector_size: number | null; start_sector: number | null
  sector_count: number | null; partition_table: string | null
}
export type IndexedFile = {
  id: string; volume_id: string; parent_id: string | null; name: string; path: string
  kind: string; allocation: string; size: number | null; inode: number | null
  component: number | null; source_name_hex: string | null
  created: string | null; modified: string | null; accessed: string | null; changed: string | null
}
export type Preview = {
  status: 'AVAILABLE' | 'UNSUPPORTED'; offset: number; length: number
  truncated: boolean; content: string | null
}
export const activeJob = (job: Job) => job.state === 'QUEUED' || job.state === 'RUNNING'
export const publishedJob = (job: Job) => job.state === 'COMPLETED' || job.state === 'PARTIAL'
