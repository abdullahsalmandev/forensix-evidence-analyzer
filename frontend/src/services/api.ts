const apiBase = (import.meta.env?.VITE_API_BASE_URL || '/api/v1').replace(/\/$/, '')

export class UnavailableError extends Error {}

async function get(path: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch(`${apiBase}${path}`, {
    signal: AbortSignal.any([AbortSignal.timeout(10_000), ...(signal ? [signal] : [])]),
    headers: { Accept: 'application/json' },
    cache: 'no-store',
  })
  if ([502, 503, 504].includes(response.status)) throw new UnavailableError()
  if (!response.ok) throw new Error(`Unexpected HTTP status ${response.status}`)
  return response.json()
}

export async function getHealth(signal?: AbortSignal) {
  const data = await get('/health', signal)
  if (
    !data || typeof data !== 'object' ||
    !('status' in data) || data.status !== 'healthy' ||
    !('service' in data) || data.service !== 'forensix-api' ||
    !('version' in data) || typeof data.version !== 'string'
  ) {
    throw new Error('Invalid liveness response')
  }
  return { version: data.version }
}

export async function getReadiness(signal?: AbortSignal) {
  const data = await get('/health/ready', signal)
  if (!data || typeof data !== 'object' || !('status' in data) || data.status !== 'ready') {
    throw new Error('Invalid readiness response')
  }
  return 'ready'
}
