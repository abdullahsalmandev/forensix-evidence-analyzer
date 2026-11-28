import { useQuery } from '@tanstack/react-query'
import { getHealth, getReadiness, UnavailableError } from '../services/api'
import type { ServiceStatus } from '../types/system'

function serviceStatus(query: { status: string; error: unknown }): ServiceStatus {
  if (query.status === 'pending') return 'waiting'
  if (query.status === 'success') return 'connected'
  if (query.error instanceof UnavailableError) return 'unavailable'
  return 'error'
}

export function useSystemHealth() {
  const backend = useQuery({
    queryKey: ['health'],
    queryFn: ({ signal }) => getHealth(signal),
    refetchInterval: 10_000,
    retry: false,
  })
  const database = useQuery({
    queryKey: ['readiness'],
    queryFn: ({ signal }) => getReadiness(signal),
    refetchInterval: 10_000,
    retry: false,
  })

  return {
    version: backend.isSuccess ? backend.data.version : 'Unavailable',
    backend: serviceStatus(backend),
    database: serviceStatus(database),
  }
}
