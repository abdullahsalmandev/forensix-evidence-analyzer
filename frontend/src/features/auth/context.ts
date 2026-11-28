import { createContext, useContext } from 'react'
import type { User } from './client'

export const AuthContext = createContext<{
  user: User | null | undefined
  error: boolean
  reload: () => void
  accept: (user: User | null) => void
} | null>(null)

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('Authentication provider is missing')
  return context
}
