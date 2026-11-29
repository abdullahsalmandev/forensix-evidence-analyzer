import { lazy } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { PreferencesProvider } from './components/shared/PreferencesProvider'
import { ToastProvider } from './components/shared/ToastProvider'
import { AuthProvider } from './features/auth/AuthProvider'
import { RequireAdministrator, RequireSession } from './features/auth/guards'
import { AppLayout } from './layouts/AppLayout'
import { CaseContextLayout } from './features/cases/CaseContextLayout'
import { CaseWorkspaceLayout } from './layouts/CaseWorkspaceLayout'
import { casePath, globalRoutes } from './navigation/routes'
import { AccountPage, ChangePasswordPage } from './pages/AccountPage'
import { NotFoundPage } from './pages/AvailabilityPages'
import { DashboardPage } from './pages/DashboardPage'
import { modes, type Mode } from './features/examination/client'
import { LoginPage } from './pages/LoginPage'

const AdministrationPage = lazy(() => import('./pages/AdministrationPage').then((module) => ({ default: module.AdministrationPage })))
const CustodyPage = lazy(() => import('./pages/CustodyPage').then((module) => ({ default: module.CustodyPage })))
const EvidencePage = lazy(() => import('./pages/EvidencePage').then((module) => ({ default: module.EvidencePage })))
const CasePage = lazy(() => import('./pages/CasePage').then((module) => ({ default: module.CasePage })))
const CasesPage = lazy(() => import('./pages/CasesPage').then((module) => ({ default: module.CasesPage })))
const DetectionSetsPage = lazy(() => import('./pages/DetectionSetsPage').then((module) => ({ default: module.DetectionSetsPage })))
const ExaminationPage = lazy(() => import('./pages/ExaminationPage').then((module) => ({ default: module.ExaminationPage })))
const InvestigationPage = lazy(() => import('./pages/InvestigationPage').then((module) => ({ default: module.InvestigationPage })))
const TimelinePage = lazy(() => import('./pages/TimelinePage').then((module) => ({ default: module.TimelinePage })))
const FileExplorerPage = lazy(() => import('./pages/FileExplorerPage').then((module) => ({ default: module.FileExplorerPage })))
const FindingsPage = lazy(() => import('./pages/FindingsPage').then((module) => ({ default: module.FindingsPage })))
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((module) => ({ default: module.ReportsPage })))
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((module) => ({ default: module.SettingsPage })))
const SystemHealthPage = lazy(() => import('./pages/SystemHealthPage').then((module) => ({ default: module.SystemHealthPage })))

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
                    <Route path="findings" element={<FindingsPage />} />
                    <Route path="reports" element={<ReportsPage />} />
                    {(Object.keys(modes) as Mode[]).map((mode) => (
                      <Route key={mode} path={mode} element={<ExaminationPage mode={mode} />} />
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
