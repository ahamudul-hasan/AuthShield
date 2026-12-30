import type { ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider } from './hooks/AuthProvider'
import { useAuth } from './hooks/useAuth'
import { AuthLayout } from './layouts/AuthLayout'
import { DashboardLayout } from './layouts/DashboardLayout'
import { AccountSecurity } from './pages/AccountSecurity'
import { Alerts } from './pages/Alerts'
import { Analytics } from './pages/Analytics'
import { AuditLogs } from './pages/AuditLogs'
import { ForgotPassword } from './pages/ForgotPassword'
import { IPAnalysis } from './pages/IPAnalysis'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { Login } from './pages/Login'
import { Overview } from './pages/Overview'
import { Register } from './pages/Register'
import { ResetPassword } from './pages/ResetPassword'
import { Settings } from './pages/Settings'
import { UserSecurity } from './pages/UserSecurity'

function HomeRedirect() {
  const { user, loading } = useAuth()
  if (loading) {
    return null
  }
  if (!user) {
    return <Navigate to="/login" replace />
  }
  return <Navigate to={user.role === 'admin' ? '/overview' : '/account-security'} replace />
}

function AdminRoute({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  if (loading) {
    return null
  }
  if (!user) {
    return <Navigate to="/login" replace />
  }
  if (user.role !== 'admin') {
    return <Navigate to="/account-security" replace />
  }
  return <>{children}</>
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AuthLayout />}>
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/forgot-password" element={<ForgotPassword />} />
            <Route path="/reset-password" element={<ResetPassword />} />
          </Route>

          <Route element={<DashboardLayout />}>
            <Route path="/" element={<HomeRedirect />} />
            <Route
              path="/overview"
              element={
                <AdminRoute>
                  <Overview />
                </AdminRoute>
              }
            />
            <Route
              path="/live-monitoring"
              element={
                <AdminRoute>
                  <LiveMonitoring />
                </AdminRoute>
              }
            />
            <Route
              path="/alerts"
              element={
                <AdminRoute>
                  <Alerts />
                </AdminRoute>
              }
            />
            <Route
              path="/ip-analysis"
              element={
                <AdminRoute>
                  <IPAnalysis />
                </AdminRoute>
              }
            />
            <Route
              path="/user-security"
              element={
                <AdminRoute>
                  <UserSecurity />
                </AdminRoute>
              }
            />
            <Route
              path="/analytics"
              element={
                <AdminRoute>
                  <Analytics />
                </AdminRoute>
              }
            />
            <Route
              path="/audit-logs"
              element={
                <AdminRoute>
                  <AuditLogs />
                </AdminRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <AdminRoute>
                  <Settings />
                </AdminRoute>
              }
            />
            <Route path="/account-security" element={<AccountSecurity />} />
          </Route>

          <Route path="*" element={<HomeRedirect />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}

export default App
