export type UserRole = 'admin' | 'analyst' | 'user'

export type AlertSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export type AlertStatus =
  | 'NEW'
  | 'ACKNOWLEDGED'
  | 'INVESTIGATING'
  | 'RESOLVED'
  | 'FALSE_POSITIVE'

export type DefenseActionStatus = 'ACTIVE' | 'REVERSED' | 'EXPIRED'

export interface User {
  id: number
  username: string
  email: string
  role: UserRole | string
  is_active: boolean
  mfa_enabled: boolean
  created_at?: string
  last_login_at?: string | null
  failed_attempts?: number
  lockout_until?: string | null
}

export interface UserSession {
  id: number
  user_id?: number
  ip_address: string | null
  user_agent: string | null
  created_at: string | null
  last_active_at: string | null
  expires_at: string | null
  is_current?: boolean
  is_active?: boolean
}

export interface PasswordValidationResult {
  is_valid: boolean
  score: number
  strength: string
  errors: string[]
  suggestions: string[]
  is_passphrase: boolean
}

export interface LoginResponse {
  message: string
  mfa_required: boolean
  mfa_token?: string
  hash_upgraded?: boolean
  user?: User
  session_token?: string
  session?: UserSession
}

export interface MfaVerifyResponse {
  message: string
  user: User
  authenticated: boolean
  session_token?: string
  session?: UserSession
}

export interface RecoveryResponse {
  message: string
  authenticated: boolean
  mfa_reset?: boolean
  require_mfa_re_enroll?: boolean
  user: User
  session?: UserSession
}

export interface MfaSetupResponse {
  message: string
  setup_token: string
  secret: string
  provisioning_uri: string
  qr_code: string
}

export interface MfaEnableResponse {
  message: string
  mfa_enabled: boolean
  recovery_codes: string[]
  warning?: string
}

export interface SecurityEvent {
  id: number
  timestamp: string
  event_type: string
  user_id?: number | null
  username?: string | null
  ip_address?: string | null
  user_agent?: string | null
  success: boolean
  reason?: string | null
  metadata?: Record<string, unknown>
}

export interface SecurityAlert {
  id: number
  created_at: string
  updated_at?: string | null
  alert_type: string
  severity: AlertSeverity
  status: AlertStatus
  risk_score: number
  ip_address?: string | null
  username?: string | null
  title: string
  description: string
  evidence?: Record<string, unknown>
}

export interface DefenseAction {
  id: number
  created_at: string
  expires_at?: string | null
  reversed_at?: string | null
  action_type: string
  status: DefenseActionStatus
  target_ip?: string | null
  target_username?: string | null
  risk_score?: number
  reason: string
  details?: Record<string, unknown>
}

export interface DefensePolicy {
  enabled: boolean
  min_score: number
  critical_score: number
  ip_ban_minutes: number
  throttle_minutes: number
  throttled_limit: string
  shared_ip_allowlist: string[]
}

export interface DashboardStats {
  status: string
  total_users: number
  total_events: number
  active_alerts: number
  active_sessions: number
}

export interface NavItem {
  label: string
  path: string
  badge?: string
  group: 'Monitoring' | 'Account' | 'Access'
}
