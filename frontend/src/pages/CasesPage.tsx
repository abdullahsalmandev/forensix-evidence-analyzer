import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { FolderOpen, Plus } from 'lucide-react'
import { Button, Input } from '../components/ui/controls'
import { EmptyState, ErrorState, PageHeader, Panel, SectionHeader, Skeleton } from '../components/ui/display'
import { useAuth } from '../features/auth/context'
import { caseError, caseKey, classifications, params, priorities, readCaseData, statuses, writeCaseData,
  type CaseDetail, type CaseSummary, type Page } from '../features/cases/client'
import { CaseCounts, CaseFields, CasesTable, EnumSelect, FormDialog, PageControls, PersonPicker,
  useDashboard } from '../features/cases/components'
import { useToast } from '../hooks/toast-context'
import { caseHref, globalRoutes } from '../navigation/routes'

export function CasesPage() {
  const { user } = useAuth()
  const cache = useQueryClient()
  const navigate = useNavigate()
  const notify = useToast()
  const [open, setOpen] = useState(false)
  const [page, setPage] = useState(1)
  const [filters, setFilters] = useState({ search: '', status: '', priority: '', classification: '', sort: 'updated' })
  const update = (key: keyof typeof filters, value: string) => {
    setPage(1)
    setFilters((old) => ({ ...old, [key]: value }))
  }
  const dashboard = useDashboard()
  const query = useQuery({
    queryKey: caseKey(user?.id, 'list', page, filters), retry: false,
    queryFn: ({ signal }) => readCaseData<Page<CaseSummary>>(`/cases${params({ ...filters, page })}`, signal),
    refetchInterval: 10000,
  })
  const create = useMutation({
    mutationFn: (data: FormData) => writeCaseData<CaseDetail>('/cases', 'POST', {
      title: data.get('title'), description: data.get('description'),
      priority: data.get('priority'), classification: data.get('classification'),
      ...(user?.role === 'ADMINISTRATOR' ? { lead_investigator_id: data.get('lead') || null } : {}),
    }),
    onSuccess: (entry) => {
      setOpen(false)
      void cache.invalidateQueries({ queryKey: caseKey(user?.id) })
      notify('Case created.')
      navigate(caseHref(entry.id))
    },
  })
  const hasFilters = Boolean(filters.search || filters.status || filters.priority || filters.classification)
  return <>
    <PageHeader title={globalRoutes.cases.label} icon={globalRoutes.cases.icon}
      description="Open and manage investigation cases."
      action={user?.role !== 'REVIEWER' && <Button variant="primary" onClick={() => { create.reset(); setOpen(true) }}>
        <Plus size={16} aria-hidden="true" />New Case
      </Button>} />
    <div className="mb-4"><CaseCounts dashboard={dashboard} /></div>
    <Panel aria-labelledby="cases-register">
      <SectionHeader id="cases-register" title="Case register" icon={FolderOpen} />
      <div className="grid gap-4 p-4">
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-[2fr_1fr_1fr_1fr_1fr]">
          <label className="grid gap-1 text-sm">Search cases
            <Input value={filters.search} maxLength={160} placeholder="Case number or title"
              onChange={(event) => update('search', event.target.value)} />
          </label>
          <EnumSelect label="Status" values={statuses} all="All statuses" value={filters.status}
            onChange={(event) => update('status', event.target.value)} />
          <EnumSelect label="Priority" values={priorities} all="All priorities" value={filters.priority}
            onChange={(event) => update('priority', event.target.value)} />
          <EnumSelect label="Classification" values={classifications} all="All classifications" value={filters.classification}
            onChange={(event) => update('classification', event.target.value)} />
          <label className="grid gap-1 text-sm">Sort by
            <select className="rounded-md border border-line bg-canvas px-3 py-2 text-sm"
              value={filters.sort} onChange={(event) => update('sort', event.target.value)}>
              <option value="updated">Last updated</option><option value="created">Newest</option>
              <option value="number">Case number</option><option value="title">Title</option>
            </select>
          </label>
        </div>
        {query.isPending ? <p role="status"><Skeleton /><span className="sr-only">Loading cases</span></p>
          : query.isError ? <ErrorState message={caseError(query.error)}
              action={<Button onClick={() => void query.refetch()}>Retry</Button>} />
          : <>
            {query.data.items.length ? <CasesTable cases={query.data.items} /> : <EmptyState icon={FolderOpen}
              title={hasFilters ? 'No matching cases' : 'No visible cases'}
              description={hasFilters ? 'Try adjusting the search or filters.' : 'Cases will appear here when you create one or receive an assignment.'} />}
            <PageControls data={query.data} setPage={setPage} />
          </>}
      </div>
    </Panel>
    {open && <FormDialog title="New case" submitLabel="Create case" pending={create.isPending}
      error={create.isError ? caseError(create.error) : ''} close={() => setOpen(false)}
      submit={(data) => create.mutate(data)}>
      <CaseFields includeDescription />
      {user?.role === 'ADMINISTRATOR' && <>
        <p className="text-xs text-secondary">Investigation descriptions are available to assigned investigators and reviewers.</p>
        <PersonPicker title="Lead investigator" name="lead" investigatorsOnly optional />
      </>}
    </FormDialog>}
  </>
}
