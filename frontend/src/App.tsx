import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthLayout } from './layouts/AuthLayout'
import { DashboardLayout } from './layouts/DashboardLayout'
import { AccountSecurity } from './pages/AccountSecurity'
import { Alerts } from './pages/Alerts'
import { Analytics } from './pages/Analytics'
import { AuditLogs } from './pages/AuditLogs'
import { IPAnalysis } from './pages/IPAnalysis'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { Login } from './pages/Login'
import { Overview } from './pages/Overview'
import { Register } from './pages/Register'
import { Settings } from './pages/Settings'
import { UserSecurity } from './pages/UserSecurity'

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AuthLayout />}>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
        </Route>

        <Route element={<DashboardLayout />}>
          <Route path="/" element={<Navigate to="/overview" replace />} />
          <Route path="/overview" element={<Overview />} />
          <Route path="/live-monitoring" element={<LiveMonitoring />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/ip-analysis" element={<IPAnalysis />} />
          <Route path="/user-security" element={<UserSecurity />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/audit-logs" element={<AuditLogs />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/account-security" element={<AccountSecurity />} />
        </Route>

        <Route path="*" element={<Navigate to="/overview" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
