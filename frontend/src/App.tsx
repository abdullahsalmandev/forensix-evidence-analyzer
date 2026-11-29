import { Navigate, Route, Routes } from 'react-router-dom'
import { PreferencesProvider } from './components/shared/PreferencesProvider'
import { ToastProvider } from './components/shared/ToastProvider'
import { AuthProvider } from './features/auth/AuthProvider'
import { RequireAdministrator, RequireSession } from './features/auth/guards'
import { AppLayout } from './layouts/AppLayout'
import { CaseContextLayout } from './features/cases/CaseContextLayout'
import { CaseWorkspaceLayout } from './layouts/CaseWorkspaceLayout'
import { casePath, globalRoutes, modules } from './navigation/routes'
import { AccountPage, ChangePasswordPage } from './pages/AccountPage'
import { AdministrationPage } from './pages/AdministrationPage'
import { ModulePage, NotFoundPage } from './pages/AvailabilityPages'
import { CustodyPage } from "./pages/CustodyPage"
import { EvidencePage } from "./pages/EvidencePage"
import { CasePage } from './pages/CasePage'
import { CasesPage } from './pages/CasesPage'
import { DashboardPage } from './pages/DashboardPage'
import { DetectionSetsPage } from './pages/DetectionSetsPage'
import { ExaminationPage } from './pages/ExaminationPage'
import { modes, type Mode } from './features/examination/client'
import { InvestigationPage } from './pages/InvestigationPage'
import { TimelinePage } from './pages/TimelinePage'
import { FileExplorerPage } from './pages/FileExplorerPage'
import { LoginPage } from './pages/LoginPage'
import { SettingsPage } from './pages/SettingsPage'
import { SystemHealthPage } from './pages/SystemHealthPage'

export default function App() {
  return (
    <PreferencesProvider>
      <ToastProvider>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<RequireSession allowTemporary />}>
              <Route path="/change-password" element={<ChangePasswordPage />} />
            </Route>
            <Route element={<RequireSession />}>
              <Route element={<CaseContextLayout />}>
                <Route element={<AppLayout />}>
                  <Route index element={<Navigate to={globalRoutes.dashboard.path} replace />} />
                  <Route path={globalRoutes.dashboard.path} element={<DashboardPage />} />
                  <Route path={globalRoutes.cases.path} element={<CasesPage />} />
                  <Route path={casePath} element={<CaseWorkspaceLayout />}>
                    <Route index element={<CasePage />} />
                    <Route path="evidence" element={<EvidencePage />} />
                    <Route path="custody" element={<CustodyPage />} />
                    <Route path="files" element={<FileExplorerPage />} />
                    <Route path="artifacts" element={<InvestigationPage mode="artifacts" />} />
                    <Route path="search" element={<InvestigationPage mode="search" />} />
                    <Route path="timeline" element={<TimelinePage />} />
                    {(Object.keys(modes) as Mode[]).map((mode) => (
                      <Route key={mode} path={mode} element={<ExaminationPage mode={mode} />} />
                    ))}
                    {modules.filter(({ path }) => !['evidence', 'custody', 'files', 'artifacts', 'search', 'timeline'].includes(path) && !(path in modes)).map((module) => (
                      <Route key={module.path} path={module.path} element={<ModulePage module={module} />} />
                    ))}
                  </Route>
                  <Route element={<RequireAdministrator />}>
                    <Route path="/detection-sets" element={<DetectionSetsPage />} />
                    <Route path={globalRoutes.administration.path} element={<AdministrationPage />} />
                  </Route>
                  <Route path="/account" element={<AccountPage />} />
                  <Route path={globalRoutes.settings.path} element={<SettingsPage />} />
                  <Route path={globalRoutes.system.path} element={<SystemHealthPage />} />
                  <Route path="*" element={<NotFoundPage />} />
                </Route>
              </Route>
            </Route>
          </Routes>
        </AuthProvider>
      </ToastProvider>
    </PreferencesProvider>
  )
}
