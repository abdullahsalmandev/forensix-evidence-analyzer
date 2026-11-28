import { createContext, useContext } from 'react'
import type { CaseDetail } from './client'

export const CaseContext = createContext<{
  active: CaseDetail | null; pending: boolean; unavailable: boolean; refresh: () => void
}>({ active: null, pending: false, unavailable: false, refresh: () => undefined })

export function useCaseContext() {
  return useContext(CaseContext)
}

export function useActiveCase() {
  return useCaseContext().active
}
