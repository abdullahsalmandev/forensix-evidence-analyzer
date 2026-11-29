import { Folder, PanelLeft } from 'lucide-react'
import { Link, matchPath, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { Suspense, useEffect, useRef } from 'react'
import { Sidebar } from '../components/shared/Sidebar'
import { StatusBar } from '../components/shared/StatusBar'
import { IconButton } from '../components/ui/controls'
import { Breadcrumbs } from '../components/ui/display'
import { StatusBadge } from '../components/ui/StatusBadge'
import { DropdownMenu } from '../components/ui/overlays'
import { useToast } from '../hooks/toast-context'
import { displayRole, protectedWrite } from '../features/auth/client'
import { useAuth } from '../features/auth/context'
import { useActiveCase } from '../features/cases/context'
import { usePreferences } from '../hooks/preferences-context'
import { useSidebar } from '../hooks/useSidebar'
import { useSystemHealth } from '../hooks/useSystemHealth'
import { caseHref, casePath, globalRoutes, modules } from '../navigation/routes'

function useBreadcrumbs(pathname: string) {
  const activeCase = useActiveCase()
  const module = modules.find((entry) => matchPath(`${casePath}/${entry.path}`, pathname))
  if (module || matchPath(casePath, pathname)) {
    const routeCase = matchPath({ path: casePath, end: false }, pathname)?.params.caseId
    const verified = activeCase && activeCase.id === routeCase ? activeCase : null
    const parent = { label: 'Cases', href: globalRoutes.cases.path }
    if (!module) return [parent, { label: verified ? `${verified.case_number} · ${verified.title}` : 'Case workspace' }]
    const scoped = verified ? [{ label: `${verified.case_number} · ${verified.title}`, href: caseHref(verified.id) }] : []
    return [parent, ...scoped, { label: module.label }]
  }

  const route = Object.values(globalRoutes).find((entry) => matchPath(entry.path, pathname))
  return [{ label: 'Workspace', href: globalRoutes.dashboard.path }, { label: route?.label ?? (pathname === '/account' ? 'Account' : 'Page unavailable') }]
}

export function AppLayout() {
  const { pathname } = useLocation()
  const auth = useAuth()
  const navigate = useNavigate()
  const notify = useToast()

  async function signOut() {
    try {
      await protectedWrite('/auth/logout', 'POST')
      auth.accept(null)
    } catch {
      notify('Sign-out could not be confirmed. Try again.')
    }
  }
  const breadcrumbs = useBreadcrumbs(pathname)
  const health = useSystemHealth()
  const { preferences } = usePreferences()
  const { collapsed, toggle } = useSidebar()
  const activeCase = useActiveCase()
  const content = useRef<HTMLElement>(null)
  const previousPath = useRef(pathname)

  useEffect(() => {
    const title = breadcrumbs.at(-1)?.label
    document.title = title ? `${title} · ForensiX` : 'ForensiX'
    if (previousPath.current !== pathname) {
      previousPath.current = pathname
      content.current?.scrollTo(0, 0)
      content.current?.focus()
    }
  }, [breadcrumbs, pathname])

  return (
    <div className="workbench" data-sidebar={collapsed ? 'collapsed' : 'expanded'} data-density={preferences.density}>
      <a href="#workspace-content" className="sr-only z-40 rounded-md bg-accent px-3 py-2 text-canvas focus:not-sr-only focus:absolute focus:top-2 focus:left-2">Skip to content</a>
      <Sidebar collapsed={collapsed} toggle={toggle} />
      <div className="flex min-h-0 min-w-0 flex-col">
        <header className="flex min-h-16 shrink-0 items-center justify-between gap-2 border-b border-line bg-panel px-3 sm:gap-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-2 sm:gap-3">
            <IconButton label={collapsed ? 'Expand navigation' : 'Collapse navigation'} aria-expanded={!collapsed}
              aria-controls="primary-navigation" onClick={toggle}><PanelLeft aria-hidden="true" size={17} /></IconButton>
            <Breadcrumbs items={breadcrumbs} />
          </div>
          <div className="flex min-w-0 shrink-0 items-center gap-4">
            <span className="hidden max-w-40 items-center gap-1.5 truncate text-xs text-secondary sm:inline-flex">
              <Folder aria-hidden="true" size={14} className="shrink-0 text-muted" />
              <span className="truncate">{activeCase ? `${activeCase.case_number} · ${activeCase.title}` : 'No active case'}</span>
            </span>
            <Link to={globalRoutes.system.path} aria-label="Open System Health" className="rounded">
              <StatusBadge state={health.backend.state} name="API" />
            </Link>
            {auth.user && <DropdownMenu label={`${auth.user.display_name} · ${displayRole(auth.user.role)}`}
              items={[
                { label: 'Account and sessions', onSelect: () => navigate('/account') },
                { label: 'Change password', onSelect: () => navigate('/change-password') },
                { label: 'Sign out', onSelect: () => void signOut() },
              ]} />}
          </div>
        </header>
        <main id="workspace-content" ref={content} tabIndex={-1}
          className="min-w-0 flex-1 overflow-y-auto focus:outline-none">
          <div className="mx-auto w-full max-w-[89rem] px-3 pt-6 pb-8 sm:px-6 lg:px-8 lg:pt-8 xl:px-10">
            <Suspense fallback={<p className="rounded-md border border-line bg-panel p-4 text-sm text-secondary" role="status">Loading workspace…</p>}>
              <Outlet context={health} />
            </Suspense>
          </div>
        </main>
      </div>
      <StatusBar health={health} />
    </div>
  )
}
