import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ToastProvider } from '../components/ui'
import { AuthContext, type AuthContextValue } from '../hooks/useAuth'
import { Sidebar } from '../components/layout/Sidebar'
import { Alerts } from '../pages/Alerts'
import { UserSecurity } from '../pages/UserSecurity'
import { alertsApi } from '../services/api'
import type { SecurityAlert, User } from '../types'

vi.mock('../hooks/useSecuritySocket', () => ({
  useSecuritySocket: vi.fn(() => 'disconnected'),
}))

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>()
  return {
    ...actual,
    alertsApi: {
      ...actual.alertsApi,
      listAlerts: vi.fn(),
      updateAlertStatus: vi.fn(),
    },
  }
})

const ADMIN_USER: User = {
  id: 1,
  username: 'sec_admin',
  email: 'admin@example.com',
  role: 'admin',
  is_active: true,
  mfa_enabled: true,
}

const NORMAL_USER: User = {
  id: 5,
  username: 'standard_user',
  email: 'user@example.com',
  role: 'user',
  is_active: true,
  mfa_enabled: false,
}

const SAMPLE_ALERT: SecurityAlert = {
  id: 101,
  alert_type: 'BRUTE_FORCE',
  severity: 'HIGH',
  risk_score: 78,
  source_ip: '203.0.113.45',
  target_user_id: 5,
  target_username: 'standard_user',
  description: 'Detected 5 failed login attempts within 5 minutes.',
  evidence: { failed_attempts: 5 },
  status: 'OPEN',
  event_count: 5,
  created_at: '2026-12-22T10:00:00+00:00',
  last_seen: '2026-12-22T10:04:00+00:00',
}

function renderWithAuth(ui: React.ReactNode, user: User | null) {
  const contextValue: AuthContextValue = {
    user,
    session: null,
    loading: false,
    setSessionState: vi.fn(),
    refreshUser: vi.fn(async () => {}),
    logout: vi.fn(async () => {}),
  }

  return render(
    <ToastProvider>
      <AuthContext.Provider value={contextValue}>
        <MemoryRouter>{ui}</MemoryRouter>
      </AuthContext.Provider>
    </ToastProvider>,
  )
}

describe('Alerts Filtering, Status Updates & Role Visibility (Step 7.2)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('filters alerts by severity, type, status, and date and updates alert status', async () => {
    const user = userEvent.setup()
    vi.mocked(alertsApi.listAlerts).mockResolvedValue({
      data: {
        status: 'ok',
        alerts: [SAMPLE_ALERT],
        total: 1,
      },
    } as never)
    vi.mocked(alertsApi.updateAlertStatus).mockResolvedValueOnce({
      data: {
        status: 'ok',
        alert: {
          ...SAMPLE_ALERT,
          status: 'RESOLVED',
          updated_by: 'sec_admin',
        },
      },
    } as never)

    renderWithAuth(<Alerts />, ADMIN_USER)

    expect(
      await screen.findByText('Brute Force'),
    ).toBeInTheDocument()

    // Apply filters
    await user.selectOptions(screen.getByLabelText('Severity'), 'HIGH')
    await user.selectOptions(screen.getByLabelText('Alert Type'), 'BRUTE_FORCE')
    await user.selectOptions(screen.getByLabelText('Status'), 'OPEN')

    await waitFor(() => {
      expect(alertsApi.listAlerts).toHaveBeenLastCalledWith({
        severity: 'HIGH',
        alert_type: 'BRUTE_FORCE',
        status: 'OPEN',
        date_from: undefined,
        date_to: undefined,
        limit: 100,
      })
    })

    // Click the alert row to open the Investigation Drawer
    await user.click(screen.getByText('Brute Force'))
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(
      screen.getByText('Detected 5 failed login attempts within 5 minutes.'),
    ).toBeInTheDocument()

    // Transition alert status to Resolved
    await user.click(screen.getByRole('button', { name: 'Resolved' }))

    await waitFor(() => {
      expect(alertsApi.updateAlertStatus).toHaveBeenCalledWith(101, 'RESOLVED')
    })
    expect(await screen.findByText('Alert #101 status updated to RESOLVED.')).toBeInTheDocument()
  })

  it('blocks normal users from admin-only Alerts and UserSecurity views', () => {
    renderWithAuth(<Alerts />, NORMAL_USER)
    expect(screen.getByText('Administrator Role Required')).toBeInTheDocument()
    expect(alertsApi.listAlerts).not.toHaveBeenCalled()

    renderWithAuth(<UserSecurity />, NORMAL_USER)
    expect(
      screen.getByText(/Normal users cannot access administrator user-management APIs/i),
    ).toBeInTheDocument()
  })

  it('shows only Account Security in the sidebar for normal users and all ops for admins', () => {
    const { unmount } = renderWithAuth(<Sidebar open={true} onClose={vi.fn()} />, NORMAL_USER)
    expect(screen.getByRole('link', { name: 'Account Security' })).toBeInTheDocument()
    for (const adminLabel of [
      'Overview',
      'Live Monitoring',
      'Alerts',
      'IP Analysis',
      'User Security',
      'Analytics',
      'Audit Logs',
      'Settings',
      'Login',
      'Register',
    ]) {
      expect(screen.queryByRole('link', { name: adminLabel })).not.toBeInTheDocument()
    }
    unmount()

    renderWithAuth(<Sidebar open={true} onClose={vi.fn()} />, ADMIN_USER)
    expect(screen.getByRole('link', { name: 'Overview' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Live Monitoring' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Account Security' })).toBeInTheDocument()
  })
})
