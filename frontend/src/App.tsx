import { Navigate, Route, Routes } from 'react-router-dom'
import { PreferencesProvider } from './components/shared/PreferencesProvider'
import { ToastProvider } from './components/shared/ToastProvider'
import { AppLayout } from './layouts/AppLayout'
import { CaseWorkspaceLayout } from './layouts/CaseWorkspaceLayout'
import { casePath, globalRoutes, modules } from './navigation/routes'
import { AdministrationPage, CasePage, ModulePage, NotFoundPage } from './pages/AvailabilityPages'
import { CasesPage } from './pages/CasesPage'
import { DashboardPage } from './pages/DashboardPage'
import { SettingsPage } from './pages/SettingsPage'
import { SystemHealthPage } from './pages/SystemHealthPage'

export default function App() {
  return (
    <PreferencesProvider>
      <ToastProvider>
        <Routes>
          <Route element={<AppLayout />}>
            <Route index element={<Navigate to={globalRoutes.dashboard.path} replace />} />
            <Route path={globalRoutes.dashboard.path} element={<DashboardPage />} />
            <Route path={globalRoutes.cases.path} element={<CasesPage />} />
            <Route path={casePath} element={<CaseWorkspaceLayout />}>
              <Route index element={<CasePage />} />
              {modules.map((module) => <Route key={module.path} path={module.path} element={<ModulePage module={module} />} />)}
            </Route>
            <Route path={globalRoutes.administration.path} element={<AdministrationPage />} />
            <Route path={globalRoutes.settings.path} element={<SettingsPage />} />
            <Route path={globalRoutes.system.path} element={<SystemHealthPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </ToastProvider>
    </PreferencesProvider>
  )
}
