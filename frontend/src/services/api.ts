import axios from 'axios'
import type {
  AlertSeverity,
  AlertStatus,
  DashboardStats,
  DefenseAction,
  DefensePolicy,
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

export const healthApi = {
  getHealth: () =>
    api.get<{ status: string; service: string; version: string; database: string }>('/health'),
}

export const authApi = {
  getStatus: () => api.get<{ authenticated: boolean; user?: User }>('/auth/status'),
  getMe: () => api.get<{ status: string; user: User }>('/auth/me'),
  login: (payload: { username: string; password: string }) =>
    api.post('/auth/login', payload),
  register: (payload: { username: string; email: string; password: string }) =>
    api.post('/auth/register', payload),
  logout: () => api.post('/auth/logout'),
  verifyMfa: (payload: { mfa_token: string; code: string }) =>
    api.post('/auth/verify-mfa', payload),
  verifyRecovery: (payload: { mfa_token: string; recovery_code: string }) =>
    api.post('/auth/recovery', payload),
  getSessions: () => api.get<{ status: string; sessions: UserSession[] }>('/auth/sessions'),
  revokeSession: (sessionId: number) => api.delete(`/auth/sessions/${sessionId}`),
  revokeAllSessions: () => api.delete('/auth/sessions'),
  setupMfa: () => api.post('/auth/mfa/setup'),
  enableMfa: (code: string) => api.post('/auth/mfa/enable', { code }),
  disableMfa: (payload: { password: string; code: string }) =>
    api.post('/auth/mfa/disable', payload),
  changePassword: (payload: { current_password: string; new_password: string }) =>
    api.post('/auth/change-password', payload),
  forgotPassword: (email: string) => api.post('/auth/forgot-password', { email }),
  resetPassword: (payload: { token: string; new_password: string }) =>
    api.post('/auth/reset-password', payload),
}

export const dashboardApi = {
  getSummary: () => api.get<DashboardStats>('/dashboard/summary'),
}

export const alertsApi = {
  listAlerts: (params?: {
    status?: AlertStatus
    alert_type?: string
    severity?: AlertSeverity
    limit?: number
    offset?: number
  }) => api.get<{ status: string; alerts: SecurityAlert[]; total: number }>('/alerts', { params }),
  getAlert: (alertId: number) =>
    api.get<{ status: string; alert: SecurityAlert }>(`/alerts/${alertId}`),
  updateAlertStatus: (alertId: number, status: AlertStatus) =>
    api.patch<{ status: string; alert: SecurityAlert }>(`/alerts/${alertId}/status`, { status }),
}

export const adminApi = {
  listUsers: () => api.get<{ status: string; users: User[] }>('/admin/users'),
  updateUserRole: (userId: number, role: string) =>
    api.patch(`/admin/users/${userId}/role`, { role }),
  updateUserStatus: (userId: number, is_active: boolean) =>
    api.patch(`/admin/users/${userId}/status`, { is_active }),
  listEvents: (params?: {
    event_type?: string
    username?: string
    ip_address?: string
    limit?: number
    offset?: number
  }) =>
    api.get<{ status: string; events: SecurityEvent[]; total: number }>('/admin/events', {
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
  runFail2banAction: (action: 'ban' | 'unban', ip_address: string, jail?: string) =>
    api.post(`/defense/fail2ban/${action}`, { ip_address, jail }),
}
