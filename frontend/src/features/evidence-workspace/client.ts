import { csrfToken } from '../auth/client'
import { HttpError, NetworkError, sameOriginApiUrl } from '../../services/api'

export const kinds = ['RAW', 'E01', 'LOGICAL', 'FILE'] as const
export type Kind = typeof kinds[number]
export type Evidence = {
  id: string; number: number; name: string; kind: Kind; source: string; description: string
  size: number; md5: string; sha256: string; media_md5: string | null; media_sha256: string | null
  media_status: string; preservation: string; integrity: string; analysis: string
  ingested_by: string; ingested_at: string
}
export type EvidenceDetail = Evidence & {
  components: { position: number; path: string; size: number; md5: string; sha256: string }[]
}
export type Totals = { count: number; size: number }
export type Verification = {
  id: string; actor_id: string; occurred_at: string; result: string; reason: string | null
  expected_md5: string; calculated_md5: string | null
  expected_sha256: string; calculated_sha256: string | null
}
export type Entry = {
  sequence: number; actor_id: string | null; system_actor: string | null
  occurred_at: string; action: string; evidence_id: string | null
  details: Record<string, string | number | null>; previous_hash: string; entry_hash: string
}
export type Checkpoint = {
  id: string; case_id: string; sequence: number; occurred_at: string; key_id: string
  head_hash: string; signature: string; version: number
}
export type CheckpointExport = { checkpoint: Checkpoint; public_key: string; algorithm: 'Ed25519' }
export type ChainResult = {
  status: string; first_invalid: number | null; reason: string | null
  sequence: number | null; trusted_through: number | null
}

const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
export function formatBytes(size: number) {
  if (!Number.isFinite(size)) return 'Unavailable'
  const power = size > 0 ? Math.min(Math.floor(Math.log(size) / Math.log(1024)), units.length - 1) : 0
  return `${(size / 1024 ** power).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[power]}`
}

export function utc(value: string) {
  return new Date(value).toISOString().replace('T', ' ').replace('Z', ' UTC')
}

export function evidenceError(error: unknown) {
  if (error instanceof HttpError) {
    if (error.status === 403 || error.status === 404) return 'This item or action is unavailable to your account.'
    if (error.status === 409) return 'The record could not be processed in its current state.'
    if (error.status === 413) return 'The upload exceeds the 8 GiB limit.'
    if (error.status === 422) return 'Check the evidence type, file names, paths, and collection completeness.'
    if (error.status === 503) return 'Storage, verification capacity, or the signing key is unavailable. Refresh before retrying.'
  }
  return 'The request could not be confirmed. Refresh before retrying.'
}

export async function uploadEvidence(
  path: string, fields: { name: string; kind: Kind; source: string; description: string },
  selected: File[], onProgress: (fraction: number) => void, signal: AbortSignal,
) {
  const parts = selected.map((file) => ({ path: file.webkitRelativePath || file.name, file }))
  parts.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0)
  const manifest = JSON.stringify({
    ...fields, files: parts.map(({ path, file }) => ({ path, size: file.size })),
  }).replace(/[\u007f-\uffff]/g, (value) => `\\u${value.charCodeAt(0).toString(16).padStart(4, '0')}`)
  if (!parts.length || parts.length > 128 || manifest.length > 24576) throw new HttpError(422)
  const bytes = new Blob(parts.map(({ file }) => file))
  if (bytes.size > 8 * 1024 ** 3) throw new HttpError(413)
  const url = sameOriginApiUrl(path)
  const token = await csrfToken()
  if (signal.aborted) throw new NetworkError('Upload cancelled')
  return new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', url)
    xhr.timeout = 1_200_000
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.setRequestHeader('X-CSRF-Token', token)
    xhr.setRequestHeader('X-Evidence-Manifest', manifest)
    xhr.upload.onprogress = ({ total, loaded }) => { if (total) onProgress(loaded / total) }
    xhr.upload.onload = () => onProgress(1)
    const abort = () => xhr.abort()
    signal.addEventListener('abort', abort, { once: true })
    xhr.onloadend = () => signal.removeEventListener('abort', abort)
    xhr.onload = () => xhr.status === 201 ? resolve() : reject(new HttpError(xhr.status))
    xhr.onerror = xhr.ontimeout = xhr.onabort = () => reject(new NetworkError('Upload interrupted'))
    xhr.send(bytes)
  })
}
