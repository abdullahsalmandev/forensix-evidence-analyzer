import { params } from '../cases/client'
import { modes, type Mode } from '../examination/client'

export const severities = ['INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const
export const findingStates = ['OPEN', 'UNDER_REVIEW', 'CONFIRMED', 'DISMISSED'] as const
export const sources = ['EVIDENCE', 'FILE', 'EXAMINATION', 'ARTIFACT', 'TIMELINE'] as const
export const uuidPattern = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i

export type Source = { source: typeof sources[number]; id: string; event_type: string | null }
export type Reference = Source & {
  evidence_id: string; label: string; job_id: string | null; volume_id: string | null
  attempt: number | null; category: string | null; warning: string | null
}
export type Finding = {
  id: string; author_id: string; title: string; observation: string; interpretation: string
  severity: string; status: string; references: Reference[]; revision: number
  created_at: string; updated_at: string
}
export type Revision = {
  revision: number; actor_id: string; occurred_at: string; action: string; comment: string | null; snapshot: Finding
}
export type Report = {
  id: string; version: number; job_id: string; actor_id: string; requested_at: string; generated_at: string | null
  mode: string; status: string; title: string; template: string; verified: boolean; covered_sequence: number
  custody_status: string; chain_head: string | null; trusted_through: number | null
  html_sha256: string | null; pdf_sha256: string | null; snapshot_sha256: string | null; warnings: string[]
}
export type Verification = { snapshot_valid: boolean; html_valid: boolean; pdf_valid: boolean }
export const sourceInput = ({ source, id, event_type }: Source): Source => ({ source, id, event_type })

export function referencePath(caseId: string, ref: Reference) {
  const base = `/cases/${caseId}`
  if (ref.source === 'EVIDENCE') return `${base}/evidence` + params({ evidence: ref.id })
  if ((ref.source === 'FILE' || ref.category === 'FILESYSTEM') && ref.job_id && ref.volume_id) {
    return `${base}/files` + params({ job: ref.job_id, volume: ref.volume_id, file: ref.id })
  }
  if (ref.source === 'EXAMINATION' && ref.job_id) {
    const mode = (Object.keys(modes) as Mode[]).find((key) => modes[key].kind === ref.category)
    if (mode) return `${base}/${mode}` + params({ job: ref.job_id, result: ref.id })
  }
  if (ref.category === 'INVESTIGATION') return `${base}/timeline` + params({ job: ref.job_id ?? '' })
  return `${base}/${ref.category === 'CONTENT_SEARCH' ? 'search' : 'artifacts'}` + params({ record: ref.id })
}
