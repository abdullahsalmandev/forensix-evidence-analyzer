import { createContext, useContext } from 'react'

export type CaseSummary = {
  id: string
  title: string
  status: string
  evidenceContext: string
}

// A future provider may supply a case returned by the authorized case API.
export const CaseContext = createContext<CaseSummary | null>(null)

export function useActiveCase() {
  return useContext(CaseContext)
}

