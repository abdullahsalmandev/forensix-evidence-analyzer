import { params } from '../cases/client'

export type RecordRow = {
  id: string; category: string; subtype: string; application: string; description: string
  evidence_id: string; job_id: string; file_id: string | null; volume_id: string | null
  derivative_id: string | null; source_index: string | null; source_ref: string
  parser_version: string; raw_time: string | null; occurred_at: string | null
  interpretation: string; precision: string | null; status: string
  values: Record<string, unknown>; warnings: string[]
}
export type TimelineEvent = {
  source_id: string; evidence_id: string; job_id: string; category: string; event_type: string
  file_id: string | null; volume_id: string | null; occurred_at: string | null; raw_time: string | null
  description: string; interpretation: string; precision: string | null; warnings: string[]
}
export type LookupRow = {
  source: 'FILE' | 'ARTIFACT' | 'EXAMINATION'; id: string; evidence_id: string
  job_id: string | null; volume_id: string | null; description: string
}
export type Derivative = { id: string; name: string; size: number | null; job_id: string }

export const rootPath = (caseId: string) => `/cases/${caseId}/investigation`
export function filePath(caseId: string, job: string, volume: string, file: string) {
  return `/cases/${caseId}/files` + params({ job, volume, file })
}
