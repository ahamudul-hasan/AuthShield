import axios from 'axios'
import type {
  AlertSeverity,
  AlertStatus,
  DashboardAnalytics,
  DashboardOverview,
  DashboardStats,
  DefenseAction,
  DefensePolicy,
  IpAnalysisResponse,
  LoginResponse,
  MfaEnableResponse,
  MfaSetupResponse,
  MfaVerifyResponse,
  PasswordValidationResult,
  RecoveryResponse,
  SecurityAlert,
  SecurityEvent,
  User,
  UserSession,
} from '../types'

export const api = axios.create({
  baseURL: '/api',
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
})

let cachedCsrfToken: string | null = null

export function resetCsrfTokenCache() {
  cachedCsrfToken = null
}

const STATE_CHANGING_METHODS = new Set(['post', 'put', 'patch', 'delete'])

api.interceptors.request.use(async (config) => {
  const method = (config.method ?? 'get').toLowerCase()
  const url = config.url ?? ''
  if (STATE_CHANGING_METHODS.has(method) && !url.includes('/auth/csrf')) {
    if (!cachedCsrfToken) {
      try {
        const res = await axios.get<{ csrf_token: string }>('/api/auth/csrf', {
          withCredentials: true,
        })
        cachedCsrfToken = res.data.csrf_token
      } catch {
        // Proceed without cached token; backend decides whether CSRF is enforced
      }
    }
    if (cachedCsrfToken) {
      config.headers.set('X-CSRF-Token', cachedCsrfToken)
    }
  }
  return config
})

api.interceptors.response.use(
  (response) => {
    const url = response.config.url ?? ''
    if (
      url.includes('/auth/login') ||
      url.includes('/auth/verify-mfa') ||
      url.includes('/auth/recovery') ||
      url.includes('/auth/logout')
    ) {
      cachedCsrfToken = null
    }
    return response
  },
  (error) => {
    if (axios.isAxiosError(error) && error.response?.status === 403) {
      cachedCsrfToken = null
    }
    return Promise.reject(error)
  },
)

export interface ApiErrorInfo {
  message: string
  errors: string[]
}

export function extractApiError(err: unknown, fallback = 'Request failed. Please try again.'): ApiErrorInfo {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as
      | {
        message?: string
        error?: string
        details?: { errors?: string[] }
      }
      | undefined
    const detailErrors = Array.isArray(data?.details?.errors) ? data.details.errors : []
    return {
      message: data?.message || data?.error || err.message || fallback,
      errors: detailErrors,
    }
  }
  return {
    message: err instanceof Error ? err.message : fallback,
    errors: [],
  }
}

export const healthApi = {
  getHealth: () =>
    api.get<{ status: string; service: string; version: string; database: string }>('/health'),
}

export const authApi = {
  getStatus: () =>
    api.get<{ status: string; module: string; default_algorithm: string; mfa_supported: boolean }>(
      '/auth/status',
    ),
  getMe: () => api.get<{ user: User; session: UserSession }>('/auth/me'),
  validatePassword: (payload: { password: string; username?: string; email?: string }) =>
    api.post<PasswordValidationResult>('/auth/validate-password', payload),
  login: (payload: { username: string; password: string }) =>
    api.post<LoginResponse>('/auth/login', payload),
  register: (payload: { username: string; email: string; password: string }) =>
    api.post<{ message: string; user: User; password_algorithm: string }>('/auth/register', payload),
  logout: () => api.post<{ message: string }>('/auth/logout'),
  verifyMfa: (payload: { mfa_token: string; code: string }) =>
    api.post<MfaVerifyResponse>('/auth/verify-mfa', payload),
  verifyRecovery: (payload: {
    mfa_token?: string
    username?: string
    password?: string
    recovery_code: string
  }) => api.post<RecoveryResponse>('/auth/recovery', payload),
  getSessions: () => api.get<{ sessions: UserSession[]; total: number }>('/auth/sessions'),
  revokeSession: (sessionId: number) =>
    api.delete<{ message: string }>(`/auth/sessions/${sessionId}`),
  revokeOtherSessions: () =>
    api.delete<{ message: string; revoked_count: number }>('/auth/sessions'),
  setupMfa: (payload: { username: string; password: string }) =>
    api.post<MfaSetupResponse>('/auth/mfa/setup', payload),
  enableMfa: (payload: { setup_token: string; code: string }) =>
    api.post<MfaEnableResponse>('/auth/mfa/enable', payload),
  disableMfa: (payload: { username: string; password: string; code: string }) =>
    api.post<{ message: string; mfa_enabled: boolean }>('/auth/mfa/disable', payload),
  getRecoveryCodesStatus: (username: string) =>
    api.get<{ mfa_enabled: boolean; remaining_recovery_codes: number }>(
      '/auth/mfa/recovery-codes/status',
      { params: { username } },
    ),
  regenerateRecoveryCodes: (payload: { username: string; password: string }) =>
    api.post<{ message: string; recovery_codes: string[]; warning?: string }>(
      '/auth/mfa/recovery-codes/regenerate',
      payload,
    ),
  changePassword: (payload: { username: string; current_password: string; new_password: string }) =>
    api.post<{ message: string; password_algorithm: string }>('/auth/change-password', payload),
  forgotPassword: (email: string) =>
    api.post<{ message: string }>('/auth/forgot-password', { email }),
  resetPassword: (payload: { token: string; new_password: string }) =>
    api.post<{ message: string; mfa_required_on_next_login: boolean; revoked_sessions: number }>(
      '/auth/reset-password',
      payload,
    ),
}

export const dashboardApi = {
  getSummary: () => api.get<DashboardStats>('/dashboard/summary'),
  getOverview: (hours = 24) =>
    api.get<DashboardOverview>('/dashboard/overview', { params: { hours } }),
  getIpAnalysis: (params?: { ip?: string; only_blocked?: boolean; limit?: number }) =>
    api.get<IpAnalysisResponse>('/dashboard/ip-analysis', { params }),
  getAnalytics: (hours = 168) =>
    api.get<DashboardAnalytics>('/dashboard/analytics', { params: { hours } }),
}

export const alertsApi = {
  listAlerts: (params?: {
    status?: AlertStatus | string
    alert_type?: string
    severity?: AlertSeverity | string
    date_from?: string
    date_to?: string
    limit?: number
    offset?: number
  }) => api.get<{ status: string; alerts: SecurityAlert[]; total: number }>('/alerts', { params }),
  getAlert: (alertId: number) =>
    api.get<{ status: string; alert: SecurityAlert }>(`/alerts/${alertId}`),
  updateAlertStatus: (alertId: number, status: AlertStatus) =>
    api.patch<{ status: string; alert: SecurityAlert }>(`/alerts/${alertId}/status`, { status }),
}

export const adminApi = {
  listUsers: () => api.get<{ users: User[]; total: number }>('/users'),
  updateUserRole: (userId: number, role: string) =>
    api.patch<{ message: string; user: User }>(`/users/${userId}/role`, { role }),
  updateUserStatus: (userId: number, is_active: boolean) =>
    api.patch<{ message: string; user: User }>(`/users/${userId}/status`, { is_active }),
  unlockUser: (userId: number) =>
    api.post<{ message: string; user: User }>(`/users/${userId}/unlock`),
  revokeUserSessions: (userId: number) =>
    api.post<{ message: string; revoked_count: number }>(`/users/${userId}/revoke-sessions`),
  listEvents: (params?: {
    event_type?: string
    user_id?: number
    source_ip?: string
    success?: boolean
    search?: string
    date_from?: string
    date_to?: string
    limit?: number
    offset?: number
  }) =>
    api.get<{ events: SecurityEvent[]; total: number; server_time?: string }>('/events', {
      params,
    }),
}

export const defenseApi = {
  getPolicy: () => api.get<{ status: string; policy: DefensePolicy }>('/defense/policy'),
  listActions: (params?: { status?: string; limit?: number }) =>
    api.get<{ status: string; actions: DefenseAction[]; total: number }>('/defense/actions', {
      params,
    }),
  reverseAction: (actionId: number, reason?: string) =>
    api.post(`/defense/actions/${actionId}/reverse`, { reason }),
  getFail2banStatus: () => api.get('/defense/fail2ban/status'),
  runFail2banAction: (action: 'ban' | 'unban', ip: string, jail?: string, reason?: string) =>
    api.post(`/defense/fail2ban/${action}`, { ip, jail, reason }),
}
