import { ChevronLeft, ChevronRight, LockKeyhole, ShieldCheck } from 'lucide-react'
import { Link, matchPath, NavLink, useLocation } from 'react-router-dom'
import { useAuth } from '../../features/auth/context'
import { useActiveCase } from '../../features/cases/context'
import { cn } from '../../lib/utils'
import { caseHref, casePath, globalRoutes, navigationGroups } from '../../navigation/routes'
import { IconButton } from '../ui/controls'
import { Tooltip } from '../ui/Tooltip'

export function Sidebar({ collapsed, toggle }: { collapsed: boolean; toggle: () => void }) {
  const { pathname } = useLocation()
  const activeCase = useActiveCase()
  const { user } = useAuth()
  return (
    <aside className="flex min-h-0 flex-col border-r border-line bg-sidebar">
      <div className={cn('flex h-16 shrink-0 items-center border-b border-line', collapsed ? 'justify-center' : 'px-4')}>
        <Link to={globalRoutes.dashboard.path} aria-label="ForensiX Dashboard" className="flex min-w-0 items-center gap-3 rounded-md">
          <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-accent/25 bg-accent/10 text-accent">
            <ShieldCheck aria-hidden="true" size={21} strokeWidth={1.8} />
          </span>
          {!collapsed && <span className="truncate text-[1.07rem] font-semibold tracking-wide">ForensiX</span>}
        </Link>
      </div>
      <nav id="primary-navigation" aria-label="Primary" className="min-h-0 flex-1 overflow-y-auto px-2 py-3">
        {navigationGroups.map((group) => (
          <div key={group.label} role="group" aria-label={group.label} className="mb-4 last:mb-0">
            {collapsed ? <div aria-hidden="true" className="mx-2 mb-2 border-t border-line first:mt-0" />
              : <div className="px-2 pb-1.5 text-[0.66rem] font-semibold tracking-widest text-muted uppercase">{group.label}</div>}
            <ul className="space-y-px">
              {group.items.filter((item) => item.path !== globalRoutes.administration.path || user?.role === 'ADMINISTRATOR').map((item) => {
                const scoped = 'description' in item
                const pattern = scoped ? `${casePath}/${item.path}` : item.path
                const selected = matchPath(pattern, pathname) !== null
                const caseOverview = item.path === globalRoutes.cases.path && matchPath(casePath, pathname) !== null
                const target = scoped && activeCase ? caseHref(activeCase.id, item.path) : item.path
                const unavailable = scoped && !activeCase?.content_access
                const Icon = item.icon
                const row = cn('flex min-h-8 items-center gap-2.5 rounded-md border border-transparent px-2 text-[0.8rem]',
                  collapsed && 'justify-center px-0',
                  selected || caseOverview ? 'border-accent/15 bg-accent/10 font-semibold text-accent' : 'text-secondary',
                  unavailable && !selected && 'text-muted',
                )
                const content = <><Icon aria-hidden="true" size={16} strokeWidth={1.7} className="shrink-0" />
                  {!collapsed && <><span className="min-w-0 flex-1 truncate">{item.label}</span>
                    {unavailable && <LockKeyhole aria-hidden="true" size={11} className="shrink-0 opacity-80" />}</>}</>
                const label = unavailable ? `${item.label} — requires an active investigation assignment` : item.label
                const element = unavailable
                  ? <span role="link" aria-disabled="true" aria-label={label} aria-current={selected ? 'page' : undefined}
                      tabIndex={0} className={row}>{content}</span>
                  : <NavLink to={target} end aria-label={item.label}
                      className={({ isActive }) => cn(row, 'hover:bg-surface hover:text-content',
                        isActive && 'border-accent/15 bg-accent/10 font-semibold text-accent')}>{content}</NavLink>
                return <li key={item.path}>
                  {collapsed || unavailable ? <Tooltip label={label}>{element}</Tooltip> : element}
                </li>
              })}
            </ul>
          </div>
        ))}
      </nav>
      <div className={cn('flex shrink-0 items-center border-t border-line p-2', collapsed ? 'justify-center' : 'justify-between pl-4')}>
        {!collapsed && <span className="text-xs text-secondary">Collapse sidebar</span>}
        <IconButton label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} aria-expanded={!collapsed}
          aria-controls="primary-navigation" onClick={toggle}>
          {collapsed ? <ChevronRight aria-hidden="true" size={17} /> : <ChevronLeft aria-hidden="true" size={17} />}
        </IconButton>
      </div>
    </aside>
  )
}
