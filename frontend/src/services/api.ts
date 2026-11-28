const apiBase = (import.meta.env?.VITE_API_BASE_URL || '/api/v1').replace(/\/$/, '')

export class HttpError extends Error {
  readonly status: number

  readonly retryAfter: number | null

  constructor(status: number, retryAfter: number | null = null) {
    super(`Unexpected HTTP status ${status}`)
    this.status = status
    this.retryAfter = retryAfter
  }
}

export class UnavailableError extends HttpError {}
export class NetworkError extends TypeError {}
export class InvalidResponseError extends Error {}

export function sameOriginApiUrl(path: string) {
  const url = new URL(`${apiBase}${path}`, window.location.origin)
  if (url.origin !== window.location.origin) {
    throw new NetworkError('Authentication requires a same-origin API')
  }
  return url.href
}

export async function request(
  path: string, init: RequestInit = {}, sameOrigin = false, timeout = 10_000,
): Promise<unknown> {
  if (sameOrigin) sameOriginApiUrl(path)
  const { signal } = init
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  let response: Response
  try {
    response = await fetch(`${apiBase}${path}`, {
      ...init,
      ...(sameOrigin ? { redirect: 'error', credentials: 'same-origin' } : {}),
      signal: AbortSignal.any([AbortSignal.timeout(timeout), ...(signal ? [signal] : [])]),
      headers,
      cache: 'no-store',
    })
  } catch (error) {
    if (signal?.aborted) throw error
    throw new NetworkError('Unable to reach the service', { cause: error })
  }
  if ([502, 503, 504].includes(response.status)) throw new UnavailableError(response.status)
  if (!response.ok) {
    const retryAfter = Number(response.headers.get('Retry-After'))
    throw new HttpError(response.status, retryAfter > 0 ? retryAfter : null)
  }
  if (response.status === 204) return null
  try {
    return await response.json()
  } catch {
    throw new InvalidResponseError('Invalid JSON response')
  }
}

export async function getHealth(signal?: AbortSignal) {
  const data = await request('/health', { signal })
  if (
    !data || typeof data !== 'object' ||
    !('status' in data) || data.status !== 'healthy' ||
    !('service' in data) || data.service !== 'forensix-api' ||
    !('version' in data) || typeof data.version !== 'string'
  ) {
    throw new InvalidResponseError('Invalid liveness response')
  }
  return { version: data.version }
}

export async function getReadiness(signal?: AbortSignal) {
  const data = await request('/health/ready', { signal })
  if (!data || typeof data !== 'object' || !('status' in data) || data.status !== 'ready') {
    throw new InvalidResponseError('Invalid readiness response')
  }
  return 'ready'
}

export async function getSystemInfo(signal?: AbortSignal) {
  const data = await request('/system/info', { signal })
  if (
    !data || typeof data !== 'object' ||
    !('name' in data) || typeof data.name !== 'string' || !data.name ||
    !('version' in data) || typeof data.version !== 'string' || !data.version
  ) {
    throw new InvalidResponseError('Invalid system information response')
  }
  return { name: data.name, version: data.version }
}
