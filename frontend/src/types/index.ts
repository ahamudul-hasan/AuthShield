export type UserRole = 'admin' | 'analyst' | 'user'

export type AlertSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export type AlertStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'RESOLVED'
  | 'DISMISSED'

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
  password_algorithm?: string
  failed_attempts?: number
  lockout_until?: string | null
  is_locked?: boolean
  active_sessions_count?: number
  flagged_for_review?: boolean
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

export interface RelatedAlertSummary {
  id: number
  alert_type: string
  severity: AlertSeverity | string
  status: AlertStatus | string
  risk_score: number
}

export interface SecurityEvent {
  id: number
  timestamp: string
  event_type: string
  user_id?: number | null
  username?: string | null
  source_ip?: string | null
  user_agent?: string | null
  success: boolean | null
  attempted_identifier?: string | null
  details?: Record<string, unknown>
  related_alert?: RelatedAlertSummary | null
}

export interface SecurityAlert {
  id: number
  incident_key?: string
  alert_type: string
  severity: AlertSeverity | string
  risk_score: number
  source_ip?: string | null
  target_user_id?: number | null
  target_username?: string | null
  description: string
  evidence?: Record<string, unknown>
  status: AlertStatus | string
  event_count?: number
  first_seen?: string | null
  last_seen?: string | null
  created_at: string | null
  updated_at?: string | null
  updated_by?: string | null
  resolved_at?: string | null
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
  mfa_enabled_users?: number
  successful_logins?: number
  failed_logins?: number
  total_events: number
  active_alerts: number
  active_sessions: number
  blocked_ips?: number
}

export interface DashboardKpis {
  registered_users: number
  mfa_enabled_users: number
  successful_logins: number
  failed_logins: number
  active_sessions: number
  open_alerts: number
  blocked_ips: number
  locked_users: number
  total_events: number
}

export interface AuthTimelinePoint {
  bucket: string
  label: string
  successful_logins: number
  failed_logins: number
  total_events: number
}

export interface AlertSeverityCount {
  severity: AlertSeverity
  count: number
  open_count: number
}

export interface TargetedAccountRow {
  account: string
  user_id: number | null
  failed_attempts: number
  alert_count: number
  last_attempt: string | null
}

export interface SuspiciousIpRow {
  source_ip: string
  failed_attempts: number
  targeted_accounts: number
  alert_count: number
  is_blocked: boolean
  last_seen: string | null
}

export interface BlockedIpItem {
  id: number
  source_ip: string
  risk_score: number
  reason: string
  created_at: string | null
  expires_at: string | null
}

export interface DashboardAlertItem {
  id: number
  incident_key?: string
  alert_type: string
  severity: AlertSeverity
  risk_score: number
  source_ip: string | null
  target_user_id: number | null
  target_username: string | null
  description: string
  status: AlertStatus | string
  event_count: number
  first_seen: string | null
  last_seen: string | null
  created_at: string | null
}

export interface DashboardEventItem {
  id: number
  event_type: string
  user_id: number | null
  username: string | null
  source_ip: string | null
  user_agent: string | null
  timestamp: string | null
  success: boolean | null
  attempted_identifier: string | null
  details?: Record<string, unknown>
}

export interface DashboardOverview {
  status: string
  window_hours: number
  generated_at: string
  total_users: number
  total_events: number
  active_alerts: number
  active_sessions: number
  kpis: DashboardKpis
  auth_timeline: AuthTimelinePoint[]
  alert_severity_breakdown: AlertSeverityCount[]
  top_targeted_accounts: TargetedAccountRow[]
  top_suspicious_ips: SuspiciousIpRow[]
  blocked_ip_list: BlockedIpItem[]
  recent_alerts: DashboardAlertItem[]
  recent_events: DashboardEventItem[]
}

export interface IpAnalysisAlertSummary {
  id: number
  alert_type: string
  severity: AlertSeverity | string
  status: AlertStatus | string
  risk_score: number
  description: string
  last_seen: string | null
}

export interface IpActiveBlockSummary {
  id: number
  action_type: string
  risk_score: number
  reason: string
  created_at: string | null
  expires_at: string | null
}

export interface IpAnalysisEntry {
  source_ip: string
  failed_attempts: number
  successful_logins: number
  total_events: number
  targeted_accounts: number
  most_recent_activity: string | null
  related_alerts: IpAnalysisAlertSummary[]
  related_alerts_count: number
  is_blocked: boolean
  is_throttled: boolean
  active_block_action: IpActiveBlockSummary | null
  is_shared_or_allowlisted: boolean
  shared_reason: string | null
}

export interface IpAnalysisResponse {
  status: string
  ips: IpAnalysisEntry[]
  total: number
  generated_at: string
}

export interface AnalyticsSummary {
  total_events: number
  successful_logins: number
  failed_logins: number
  failure_rate_pct: number
  total_alerts: number
  resolved_alerts: number
  avg_alert_response_minutes: number | null
}

export interface AlertTypeCount {
  alert_type: string
  count: number
  open_count: number
}

export interface AlertResponseMetric {
  alert_type: string
  count: number
  avg_response_minutes: number
  min_response_minutes: number
  max_response_minutes: number
}

export interface DashboardAnalytics {
  status: string
  window_hours: number
  generated_at: string
  summary: AnalyticsSummary
  auth_timeline: AuthTimelinePoint[]
  alert_severity_breakdown: AlertSeverityCount[]
  alert_type_breakdown: AlertTypeCount[]
  top_targeted_accounts: TargetedAccountRow[]
  alert_response_breakdown: AlertResponseMetric[]
}

export interface NavItem {
  label: string
  path: string
  badge?: string
  group: 'Monitoring' | 'Account' | 'Access'
}
