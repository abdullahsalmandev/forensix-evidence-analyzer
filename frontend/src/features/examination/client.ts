import { csrfToken } from '../auth/client'
import { HttpError, sameOriginApiUrl } from '../../services/api'

export const modes = {
  'deleted-files': { title: 'Deleted Files', kind: 'RECOVERY', action: 'Recover selected files' },
  carving: { title: 'File Carving', kind: 'CARVING', action: 'Start carving' },
  signatures: { title: 'Signature Analysis', kind: 'SIGNATURE_SCAN', action: 'Start signature scan' },
  hashes: { title: 'Hash Analysis', kind: 'HASH_SCAN', action: 'Start hash analysis' },
  yara: { title: 'YARA Scanner', kind: 'YARA_SCAN', action: 'Start YARA scan' },
} as const
export type Mode = keyof typeof modes
export type DetectionSet = {
  id: string; name: string; version: string; source: string; digest: string
  kind: 'KNOWN_GOOD' | 'KNOWN_BAD' | 'YARA'; count: number; rules?: string
}
export type Result = {
  id: string; file_id: string | null; volume_id: string | null; name: string
  status: string; details: Record<string, unknown>; size: number | null
  md5: string | null; sha256: string | null; stored: boolean
}

export async function download(path: string, id: string, extension: 'bin' | 'html' | 'pdf' = 'bin') {
  const response = await fetch(sameOriginApiUrl(path), {
    method: 'POST', cache: 'no-store', credentials: 'same-origin', redirect: 'error',
    headers: { 'X-CSRF-Token': await csrfToken() }, signal: AbortSignal.timeout(30000),
  })
  if (!response.ok) throw new HttpError(response.status)
  const href = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = href
  link.download = `forensix-${id}.${extension}`
  link.click()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}
