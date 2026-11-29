import { protectedGet, protectedWrite, type Role } from '../auth/client'
import { HttpError } from '../../services/api'

export const statuses = ['OPEN', 'UNDER_ANALYSIS', 'UNDER_REVIEW', 'CLOSED', 'ARCHIVED'] as const
export const priorities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const
export const classifications = ['INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'] as const
export type CaseStatus = typeof statuses[number]
export type Person = { id: string; username: string; display_name: string; role: Role }
export type CaseSummary = {
  id: string; case_number: string; title: string; status: CaseStatus
  priority: typeof priorities[number]; classification: typeof classifications[number]
  created_at: string; updated_at: string; lead_investigator: Person | null
}
export type CaseDetail = CaseSummary & {
  version: number; closed_at: string | null; archived_at: string | null
  can_edit: boolean; can_manage_members: boolean; can_add_note: boolean
  transitions: CaseStatus[]
} & ({ content_access: true; description: string | null } | { content_access: false })
export type Membership = { id: string; member: Person; assigned_at: string; revoked_at: string | null }
export type Note = {
  id: string; author: Person; content: string; created_at: string; updated_at: string
  revision: number; can_edit: boolean
}
export type Revision = {
  revision: number; content: string; saved_at: string; replaced_at: string; changed_by: Person
}
export type Activity = {
  id: string; actor: Person; target_user: Person | null; event_type: string; occurred_at: string
  from_status: CaseStatus | null; to_status: CaseStatus | null; reason?: string | null
}
export type Page<T> = { items: T[]; total: number; page: number; page_size: number }
export type WorkflowSummary = {
  findings: number; findings_by_status: Record<string, number>; findings_by_severity: Record<string, number>
  reports: number; integrity_warnings: number; evidence: number; jobs: number
  jobs_by_status: Record<string, number>; checkpoints: number
  recent_jobs: { case_id: string; kind: string; state: string; created_at: string }[]
}
export type Dashboard = { total: number; counts: Record<CaseStatus, number>; recent: CaseSummary[]; evidence_count: number; evidence_size: number; analysis_counts: Record<string, number>; workflow: WorkflowSummary | null }

export function caseKey(userId: string | undefined, ...parts: unknown[]) {
  return ['protected', userId, 'cases', ...parts] as const
}

export function params(values: Record<string, string | number>) {
  const query = new URLSearchParams()
  for (const [key, value] of Object.entries(values)) {
    if (value !== '') query.set(key, String(value))
  }
  return query.size ? `?${query}` : ''
}

export function readCaseData<T>(path: string, signal?: AbortSignal) {
  return protectedGet(path, signal) as Promise<T>
}

export function writeCaseData<T>(path: string, method: string, payload?: object) {
  return protectedWrite(path, method, payload) as Promise<T>
}

export function label(value: string) {
  return value.toLowerCase().replaceAll('_', ' ').replace(/^./, (first) => first.toUpperCase())
}

export function caseError(error: unknown) {
  if (error instanceof HttpError) {
    if (error.status === 403 || error.status === 404) return 'This case or action is unavailable to your account.'
    if (error.status === 409) return 'The case changed or the action conflicts with its current state. Refresh the workspace and try again.'
    if (error.status === 422) return 'Check the fields, required reason, and selected account.'
  }
  return 'The request could not be confirmed. Check the connection and refresh before retrying.'
}
