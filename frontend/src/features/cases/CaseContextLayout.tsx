import { useQuery } from '@tanstack/react-query'
import { matchPath, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../auth/context'
import { status } from '../auth/client'
import { casePath } from '../../navigation/routes'
import { caseKey, readCaseData, type CaseDetail } from './client'
import { CaseContext } from './context'

export function CaseContextLayout() {
  const location = useLocation()
  const { user } = useAuth()
  const id = matchPath({ path: casePath, end: false }, location.pathname)?.params.caseId
  const valid = Boolean(id && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(id))
  const query = useQuery({
    queryKey: caseKey(user?.id, 'detail', id, location.key),
    queryFn: ({ signal }) => readCaseData<CaseDetail>(`/cases/${id}`, signal),
    enabled: Boolean(user && valid), gcTime: 0, retry: false, refetchInterval: 5000,
  })
  const denied = status(query.error, 404) || status(query.error, 403) || status(query.error, 401)
  return <CaseContext.Provider value={{
    active: valid && query.isSuccess && query.data.id.toLowerCase() === id?.toLowerCase()
      ? query.data : null,
    pending: valid && query.isPending,
    unavailable: valid && query.isError && !denied,
    refresh: () => { if (valid) void query.refetch() },
  }}><Outlet /></CaseContext.Provider>
}
