import { useEffect, useRef, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AuthContext } from './context'
import { restoreSession, type User } from './client'

const key = ['auth', 'profile'] as const

export function AuthProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const channel = useRef<BroadcastChannel | null>(null)
  const profile = useQuery({
    queryKey: key, queryFn: restoreSession, retry: false, refetchInterval: 60_000,
  })
  const userId = profile.data?.id

  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return
    const bus = new BroadcastChannel('forensix-session')
    channel.current = bus
    bus.onmessage = () => {
      client.removeQueries({ queryKey: ['protected'] })
      void client.resetQueries({ queryKey: key, exact: true })
    }
    return () => { bus.close(); channel.current = null }
  }, [client])

  useEffect(() => {
    client.removeQueries({ predicate: (query) =>
      query.queryKey[0] === 'protected' && query.queryKey[1] !== userId })
  }, [client, userId])

  function accept(user: User | null) {
    void client.cancelQueries({ queryKey: key, exact: true })
    client.removeQueries({ queryKey: ['protected'] })
    client.setQueryData(key, user)
    channel.current?.postMessage('session-changed')
  }

  return <AuthContext.Provider value={{
    user: profile.data, error: profile.isError, reload: () => void profile.refetch(), accept,
  }}>{children}</AuthContext.Provider>
}
