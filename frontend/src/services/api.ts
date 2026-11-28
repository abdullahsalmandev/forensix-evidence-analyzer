const apiBase = (import.meta.env?.VITE_API_BASE_URL || '/api/v1').replace(/\/$/, '')

export class HttpError extends Error {
  readonly status: number

  constructor(status: number) {
    super(`Unexpected HTTP status ${status}`)
    this.status = status
  }
}

export class UnavailableError extends HttpError {}
export class NetworkError extends TypeError {}
export class InvalidResponseError extends Error {}

async function get(path: string, signal?: AbortSignal): Promise<unknown> {
  let response: Response
  try {
    response = await fetch(`${apiBase}${path}`, {
      signal: AbortSignal.any([AbortSignal.timeout(10_000), ...(signal ? [signal] : [])]),
      headers: { Accept: 'application/json' },
      cache: 'no-store',
    })
  } catch (error) {
    if (signal?.aborted) throw error
    throw new NetworkError('Unable to reach the service', { cause: error })
  }
  if ([502, 503, 504].includes(response.status)) throw new UnavailableError(response.status)
  if (!response.ok) throw new HttpError(response.status)
  try {
    return await response.json()
  } catch {
    throw new InvalidResponseError('Invalid JSON response')
  }
}

export async function getHealth(signal?: AbortSignal) {
  const data = await get('/health', signal)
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
  const data = await get('/health/ready', signal)
  if (!data || typeof data !== 'object' || !('status' in data) || data.status !== 'ready') {
    throw new InvalidResponseError('Invalid readiness response')
  }
  return 'ready'
}

export async function getSystemInfo(signal?: AbortSignal) {
  const data = await get('/system/info', signal)
  if (
    !data || typeof data !== 'object' ||
    !('name' in data) || typeof data.name !== 'string' || !data.name ||
    !('version' in data) || typeof data.version !== 'string' || !data.version
  ) {
    throw new InvalidResponseError('Invalid system information response')
  }
  return { name: data.name, version: data.version }
}
