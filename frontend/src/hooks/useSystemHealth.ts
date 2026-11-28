import { useQuery } from '@tanstack/react-query'
import { getHealth, getReadiness, getSystemInfo, HttpError, NetworkError, UnavailableError } from '../services/api'
import type { ServiceStatus } from '../types/system'

export type ServiceCheck = {
  state: ServiceStatus
  detail?: string
  lastSuccess: number
}

function serviceCheck(query: { status: string; error: unknown; dataUpdatedAt: number }): ServiceCheck {
  const lastSuccess = query.dataUpdatedAt
  if (query.status === 'pending') return { state: 'waiting', lastSuccess }
  if (query.status === 'success') return { state: 'connected', lastSuccess }
  if (query.error instanceof UnavailableError) {
    return { state: 'unavailable', detail: `Service unavailable (HTTP ${query.error.status}).`, lastSuccess }
  }
  if (query.error instanceof HttpError) {
    return { state: 'error', detail: `Unexpected HTTP status ${query.error.status}.`, lastSuccess }
  }
  if (query.error instanceof NetworkError) {
    return { state: 'error', detail: 'Network request failed or timed out.', lastSuccess }
  }
  return { state: 'error', detail: 'Unexpected response from the service.', lastSuccess }
}

const polling = { refetchInterval: 10_000, retry: false, staleTime: 5000 } as const

export function useSystemHealth() {
  const backend = useQuery({
    ...polling,
    queryKey: ['health'],
    queryFn: ({ signal }) => getHealth(signal),
  })
  const database = useQuery({
    ...polling,
    queryKey: ['readiness'],
    queryFn: ({ signal }) => getReadiness(signal),
  })
  const info = useQuery({
    ...polling,
    queryKey: ['system-info'],
    queryFn: ({ signal }) => getSystemInfo(signal),
  })

  return {
    name: info.isSuccess ? info.data.name : null,
    version: info.isSuccess ? info.data.version : backend.isSuccess ? backend.data.version : null,
    backend: serviceCheck(backend),
    database: serviceCheck(database),
    info: serviceCheck(info),
    refreshing: backend.isFetching || database.isFetching || info.isFetching,
    refresh: () => Promise.all([backend.refetch(), database.refetch(), info.refetch()]),
  }
}

export type SystemHealth = ReturnType<typeof useSystemHealth>
