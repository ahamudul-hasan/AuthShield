import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthContext, type AuthContextValue } from '../hooks/useAuth'
import { Overview } from '../pages/Overview'
import { dashboardApi } from '../services/api'
import type { DashboardOverview, User } from '../types'

vi.mock('../hooks/useSecuritySocket', () => ({
  useSecuritySocket: vi.fn(() => 'connected'),
}))

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>()
  return {
    ...actual,
    dashboardApi: {
      ...actual.dashboardApi,
      getOverview: vi.fn(),
    },
  }
})

function renderOverview(user: User | null, loading = false) {
  const contextValue: AuthContextValue = {
    user,
    session: null,
    loading,
    setSessionState: vi.fn(),
    refreshUser: vi.fn(async () => {}),
    logout: vi.fn(async () => {}),
  }

  return render(
    <AuthContext.Provider value={contextValue}>
      <MemoryRouter>
        <Overview />
      </MemoryRouter>
    </AuthContext.Provider>,
  )
}

const SAMPLE_OVERVIEW: DashboardOverview = {
  status: 'ok',
  window_hours: 24,
  generated_at: '2026-12-22T12:00:00+00:00',
  total_users: 42,
  total_events: 150,
  active_alerts: 3,
  active_sessions: 12,
  kpis: {
    registered_users: 42,
    mfa_enabled_users: 18,
    successful_logins: 95,
    failed_logins: 27,
    active_sessions: 12,
    open_alerts: 3,
    blocked_ips: 2,
    locked_users: 4,
    total_events: 150,
  },
  auth_timeline: [
    {
      bucket: '2026-12-22T11:00:00+00:00',
      label: '11:00',
      successful_logins: 10,
      failed_logins: 4,
      total_events: 14,
    },
  ],
  alert_severity_breakdown: [
    { severity: 'CRITICAL', count: 1, open_count: 1 },
    { severity: 'HIGH', count: 2, open_count: 2 },
    { severity: 'MEDIUM', count: 0, open_count: 0 },
    { severity: 'LOW', count: 0, open_count: 0 },
  ],
  top_targeted_accounts: [],
  top_suspicious_ips: [],
  blocked_ip_list: [],
  recent_alerts: [],
  recent_events: [],
}

describe('Dashboard Overview States & RBAC (Step 7.2)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('shows sign-in prompt when unauthenticated and RBAC warning for normal users', () => {
    renderOverview(null)
    expect(screen.getByText('Administrator sign-in required')).toBeInTheDocument()
    expect(dashboardApi.getOverview).not.toHaveBeenCalled()

    renderOverview({
      id: 2,
      username: 'regular_alice',
      email: 'alice@example.com',
      role: 'user',
      is_active: true,
      mfa_enabled: false,
    })
    expect(screen.getByText('Administrator Role Required')).toBeInTheDocument()
    expect(dashboardApi.getOverview).not.toHaveBeenCalled()
  })

  it('displays loading state, handles API error with retry, and renders live KPIs', async () => {
    const user = userEvent.setup()
    vi.mocked(dashboardApi.getOverview)
      .mockRejectedValueOnce(new Error('Network timeout'))
      .mockResolvedValueOnce({ data: SAMPLE_OVERVIEW } as never)

    renderOverview({
      id: 1,
      username: 'sec_admin',
      email: 'admin@example.com',
      role: 'admin',
      is_active: true,
      mfa_enabled: true,
    })

    // Initial loading message before rejection resolves
    expect(
      screen.getByText('Loading live operational telemetry from /api/dashboard/overview...'),
    ).toBeInTheDocument()

    // Error banner + Retry button appears
    expect(await screen.findByText('Unable to Load Overview Data')).toBeInTheDocument()
    expect(screen.getByText('Network timeout')).toBeInTheDocument()

    // Retry loads real API data
    await user.click(screen.getByRole('button', { name: 'Retry' }))

    await waitFor(() => {
      expect(screen.getByText('42')).toBeInTheDocument()
    })
    expect(screen.getByText('18')).toBeInTheDocument()
    expect(screen.getByText('95')).toBeInTheDocument()
    expect(screen.getByText('27')).toBeInTheDocument()
    expect(screen.getByText('Temporarily Locked Users')).toBeInTheDocument()
    expect(screen.getByText('4')).toBeInTheDocument()
    expect(screen.getByText(/150 total events/i)).toBeInTheDocument()
  })
})
