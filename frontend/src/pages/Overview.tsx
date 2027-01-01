import {
  Activity,
  Ban,
  Bell,
  CheckCircle2,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Users,
  XCircle,
} from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { AlertSeverityChart } from '../components/charts/AlertSeverityChart'
import { AuthTimelineChart } from '../components/charts/AuthTimelineChart'
import { SecurityChartCard } from '../components/charts/SecurityChartCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { useSecuritySocket } from '../hooks/useSecuritySocket'
import { dashboardApi, extractApiError } from '../services/api'
import type {
  BlockedIpItem,
  DashboardAlertItem,
  DashboardEventItem,
  DashboardOverview,
  SuspiciousIpRow,
  TargetedAccountRow,
} from '../types'

const TIME_WINDOWS = [
  { label: '24h', hours: 24 },
  { label: '3d', hours: 72 },
  { label: '7d', hours: 168 },
]

function formatTimestamp(value: string | null): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

const SEVERITY_BADGE_CLASSES: Record<string, string> = {
  CRITICAL: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
}

const TARGETED_ACCOUNT_COLUMNS: TableColumn<TargetedAccountRow>[] = [
  {
    key: 'account',
    header: 'Account',
    render: (row) => <span className="font-mono text-xs text-slate-200">{row.account}</span>,
  },
  {
    key: 'failed_attempts',
    header: 'Failed Attempts',
    render: (row) => (
      <span className="font-semibold text-rose-300">{row.failed_attempts}</span>
    ),
  },
  {
    key: 'alert_count',
    header: 'Alerts',
    render: (row) => <span className="text-slate-300">{row.alert_count}</span>,
  },
  {
    key: 'last_attempt',
    header: 'Last Activity',
    render: (row) => (
      <span className="text-xs text-slate-400">{formatTimestamp(row.last_attempt)}</span>
    ),
  },
]

const SUSPICIOUS_IP_COLUMNS: TableColumn<SuspiciousIpRow>[] = [
  {
    key: 'source_ip',
    header: 'Source IP',
    render: (row) => <span className="font-mono text-xs text-slate-200">{row.source_ip}</span>,
  },
  {
    key: 'failed_attempts',
    header: 'Failures',
    render: (row) => <span className="font-semibold text-rose-300">{row.failed_attempts}</span>,
  },
  {
    key: 'targeted_accounts',
    header: 'Accounts',
    render: (row) => <span className="text-slate-300">{row.targeted_accounts}</span>,
  },
  {
    key: 'alert_count',
    header: 'Alerts',
    render: (row) => <span className="text-slate-300">{row.alert_count}</span>,
  },
  {
    key: 'status',
    header: 'Status',
    render: (row) => (
      <span
        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
          row.is_blocked
            ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
            : 'border-slate-700 bg-slate-800 text-slate-300'
        }`}
      >
        {row.is_blocked ? 'Blocked' : 'Observed'}
      </span>
    ),
  },
]

const BLOCKED_IP_COLUMNS: TableColumn<BlockedIpItem>[] = [
  {
    key: 'source_ip',
    header: 'IP Address',
    render: (row) => <span className="font-mono text-xs text-rose-200">{row.source_ip}</span>,
  },
  {
    key: 'risk_score',
    header: 'Risk Score',
    render: (row) => <span className="font-semibold text-rose-300">{row.risk_score}</span>,
  },
  {
    key: 'reason',
    header: 'Reason',
    render: (row) => (
      <span className="max-w-xs truncate text-xs text-slate-300">{row.reason}</span>
    ),
  },
  {
    key: 'expires_at',
    header: 'Expires',
    render: (row) => (
      <span className="text-xs text-slate-400">{formatTimestamp(row.expires_at)}</span>
    ),
  },
]

const RECENT_ALERT_COLUMNS: TableColumn<DashboardAlertItem>[] = [
  {
    key: 'severity',
    header: 'Severity',
    render: (row) => (
      <span
        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
          SEVERITY_BADGE_CLASSES[row.severity] ?? 'border-slate-700 bg-slate-800 text-slate-300'
        }`}
      >
        {row.severity}
      </span>
    ),
  },
  {
    key: 'alert_type',
    header: 'Type',
    render: (row) => <span className="text-xs font-medium text-white">{row.alert_type}</span>,
  },
  {
    key: 'target',
    header: 'Target / IP',
    render: (row) => (
      <span className="font-mono text-xs text-slate-300">
        {row.target_username || row.source_ip || '—'}
      </span>
    ),
  },
  {
    key: 'risk_score',
    header: 'Risk',
    render: (row) => <span className="text-xs font-semibold text-slate-200">{row.risk_score}</span>,
  },
  {
    key: 'status',
    header: 'Status',
    render: (row) => <span className="text-xs text-slate-300">{row.status}</span>,
  },
  {
    key: 'last_seen',
    header: 'Last Seen',
    render: (row) => (
      <span className="text-xs text-slate-400">{formatTimestamp(row.last_seen)}</span>
    ),
  },
]

const RECENT_EVENT_COLUMNS: TableColumn<DashboardEventItem>[] = [
  {
    key: 'timestamp',
    header: 'Timestamp',
    render: (row) => (
      <span className="text-xs text-slate-400">{formatTimestamp(row.timestamp)}</span>
    ),
  },
  {
    key: 'event_type',
    header: 'Event',
    render: (row) => <span className="font-mono text-xs text-indigo-300">{row.event_type}</span>,
  },
  {
    key: 'username',
    header: 'Account',
    render: (row) => (
      <span className="text-xs text-slate-200">
        {row.username || (row.attempted_identifier ? `unknown:${row.attempted_identifier.slice(0, 8)}` : '—')}
      </span>
    ),
  },
  {
    key: 'source_ip',
    header: 'Source IP',
    render: (row) => (
      <span className="font-mono text-xs text-slate-300">{row.source_ip || '—'}</span>
    ),
  },
  {
    key: 'outcome',
    header: 'Outcome',
    render: (row) => (
      <span
        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
          row.success === true
            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
            : row.success === false
              ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
              : 'border-slate-700 bg-slate-800 text-slate-300'
        }`}
      >
        {row.success === true ? 'SUCCESS' : row.success === false ? 'FAILURE' : 'INFO'}
      </span>
    ),
  },
]

export function Overview() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [hours, setHours] = useState(24)
  const [data, setData] = useState<DashboardOverview | null>(null)
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const refreshOverview = useCallback(async (selectedHours: number) => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await dashboardApi.getOverview(selectedHours)
      setData(response.data)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load dashboard overview.').message)
    } finally {
      setLoading(false)
    }
  }, [])

  const silentRefreshInFlight = useRef(false)
  const debounceTimerRef = useRef<number | null>(null)
  const hoursRef = useRef(hours)

  useEffect(() => {
    hoursRef.current = hours
  }, [hours])

  const silentRefresh = useCallback(async () => {
    if (silentRefreshInFlight.current) {
      return
    }
    silentRefreshInFlight.current = true
    try {
      const response = await dashboardApi.getOverview(hoursRef.current)
      setData(response.data)
      setErrorMsg(null)
    } catch {
      // Preserve current data during background live sync
    } finally {
      silentRefreshInFlight.current = false
    }
  }, [])

  const scheduleLiveRefresh = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current)
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null
      void silentRefresh()
    }, 200)
  }, [silentRefresh])

  useSecuritySocket({
    enabled: isAdmin,
    onEvent: scheduleLiveRefresh,
    onAlert: scheduleLiveRefresh,
    onReconnectSync: () => {
      void silentRefresh()
    },
  })

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    const intervalId = window.setInterval(() => {
      void silentRefresh()
    }, 5000)
    return () => {
      window.clearInterval(intervalId)
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current)
      }
    }
  }, [isAdmin, silentRefresh])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const response = await dashboardApi.getOverview(hours)
        if (!cancelled) {
          setData(response.data)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load dashboard overview.').message)
        }
      }
    }

    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [isAdmin, hours])

  if (authLoading) {
    return (
      <PageShell
        title="Security Overview"
        description="Operational telemetry across users, authentication traffic, active alerts, and automated defense actions."
        badge="Step 6.4"
      >
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-6 text-sm text-slate-400">
          Checking session status...
        </div>
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Security Overview"
        description="Live authentication telemetry, threat detections, and automated response metrics."
        badge="Step 6.4"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            The Security Overview pulls live data from protected administrator endpoints (
            <code className="text-indigo-300">/api/dashboard/overview</code>). Please sign in with
            an administrator account to view metrics.
          </p>
          <div className="flex flex-wrap gap-3">
            <Link
              to="/login"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
            >
              Sign In
            </Link>
            <Link
              to="/register"
              className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800"
            >
              Create Account
            </Link>
          </div>
        </div>
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="Security Overview"
        description="Live authentication telemetry, threat detections, and automated response metrics."
        badge="Step 6.4"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Dashboard overview telemetry is restricted to administrators.`}
          action={
            <Link
              to="/account-security"
              className="inline-block rounded-md border border-amber-500/40 bg-slate-900 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-slate-800"
            >
              Go to Account Security
            </Link>
          }
        />
      </PageShell>
    )
  }

  const kpis = data?.kpis
  const mfaPercent =
    kpis && kpis.registered_users > 0
      ? Math.round((kpis.mfa_enabled_users / kpis.registered_users) * 100)
      : 0

  return (
    <PageShell
      title="Security Overview"
      description={
        data
          ? `Live database metrics • Last updated ${formatTimestamp(data.generated_at)}`
          : 'Loading live operational telemetry from /api/dashboard/overview...'
      }
      badge="Live API"
      actions={
        <div className="flex items-center gap-2">
          <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
            {TIME_WINDOWS.map((option) => (
              <button
                key={option.hours}
                type="button"
                onClick={() => setHours(option.hours)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  hours === option.hours
                    ? 'bg-indigo-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {option.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={() => void refreshOverview(hours)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      }
    >
      {errorMsg && (
        <AlertBanner
          variant="error"
          title="Unable to Load Overview Data"
          message={errorMsg}
          action={
            <button
              type="button"
              onClick={() => void refreshOverview(hours)}
              className="rounded-md bg-rose-600 px-3 py-1 text-xs font-medium text-white hover:bg-rose-500"
            >
              Retry
            </button>
          }
        />
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <StatCard
          label="Registered Users"
          value={kpis ? kpis.registered_users : '—'}
          hint="Total user accounts"
          icon={<Users className="h-4 w-4" />}
        />
        <StatCard
          label="MFA-Enabled Users"
          value={kpis ? kpis.mfa_enabled_users : '—'}
          hint={kpis ? `${mfaPercent}% adoption rate` : 'TOTP protection'}
          tone={kpis && kpis.mfa_enabled_users > 0 ? 'success' : 'warning'}
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Successful Logins"
          value={kpis ? kpis.successful_logins : '—'}
          hint="Total LOGIN_SUCCESS events"
          tone="success"
          icon={<CheckCircle2 className="h-4 w-4" />}
        />
        <StatCard
          label="Failed Logins"
          value={kpis ? kpis.failed_logins : '—'}
          hint="Total LOGIN_FAILURE events"
          tone={kpis && kpis.failed_logins > 0 ? 'danger' : 'default'}
          icon={<XCircle className="h-4 w-4" />}
        />
        <StatCard
          label="Active Sessions"
          value={kpis ? kpis.active_sessions : '—'}
          hint="Non-revoked, unexpired"
          icon={<KeyRound className="h-4 w-4" />}
        />
        <StatCard
          label="Open Security Alerts"
          value={kpis ? kpis.open_alerts : '—'}
          hint="OPEN & INVESTIGATING"
          tone={kpis && kpis.open_alerts > 0 ? 'warning' : 'success'}
          icon={<Bell className="h-4 w-4" />}
        />
        <StatCard
          label="Blocked IP Addresses"
          value={kpis ? kpis.blocked_ips : '—'}
          hint="Active temporary restrictions"
          tone={kpis && kpis.blocked_ips > 0 ? 'danger' : 'default'}
          icon={<Ban className="h-4 w-4" />}
        />
        <StatCard
          label="Temporarily Locked Users"
          value={kpis ? kpis.locked_users : '—'}
          hint="Active account lockouts"
          tone={kpis && kpis.locked_users > 0 ? 'warning' : 'default'}
          icon={<Lock className="h-4 w-4" />}
        />
        <StatCard
          label="Total Security Events"
          value={kpis ? kpis.total_events : '—'}
          hint="Recorded audit telemetry"
          icon={<Activity className="h-4 w-4" />}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <SecurityChartCard
          title="Authentication Activity Timeline"
          subtitle={`Successful vs. failed logins over the last ${hours} hours (UTC)`}
        >
          <AuthTimelineChart data={data?.auth_timeline ?? []} />
        </SecurityChartCard>

        <SecurityChartCard
          title="Alert Severity Distribution"
          subtitle="Total and active alerts grouped by detection severity"
        >
          <AlertSeverityChart data={data?.alert_severity_breakdown ?? []} />
        </SecurityChartCard>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Most Targeted Accounts</h2>
            <span className="text-xs text-slate-400">Ranked by failed attempts</span>
          </div>
          <DataTable
            columns={TARGETED_ACCOUNT_COLUMNS}
            rows={data?.top_targeted_accounts ?? []}
            getRowKey={(row) => `${row.account}-${row.user_id ?? 'anon'}`}
            emptyMessage="No targeted accounts recorded."
          />
        </section>

        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Most Active Suspicious Source IPs</h2>
            <Link to="/ip-analysis" className="text-xs text-indigo-400 hover:text-indigo-300">
              View IP Analysis
            </Link>
          </div>
          <DataTable
            columns={SUSPICIOUS_IP_COLUMNS}
            rows={data?.top_suspicious_ips ?? []}
            getRowKey={(row) => row.source_ip}
            emptyMessage="No suspicious source IPs recorded."
          />
        </section>
      </div>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-rose-400" />
          <h2 className="text-sm font-semibold text-white">Active Blocked IP Addresses</h2>
        </div>
        <DataTable
          columns={BLOCKED_IP_COLUMNS}
          rows={data?.blocked_ip_list ?? []}
          getRowKey={(row) => row.id}
          emptyMessage="No IP addresses are currently under temporary automated restriction."
        />
      </section>

      <div className="grid gap-6 xl:grid-cols-2">
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Recent Security Alerts</h2>
            <Link to="/alerts" className="text-xs text-indigo-400 hover:text-indigo-300">
              View All Alerts
            </Link>
          </div>
          <DataTable
            columns={RECENT_ALERT_COLUMNS}
            rows={data?.recent_alerts ?? []}
            getRowKey={(row) => row.id}
            emptyMessage="No security alerts recorded yet."
          />
        </section>

        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Recent Security Events</h2>
            <Link to="/audit-logs" className="text-xs text-indigo-400 hover:text-indigo-300">
              View Audit Logs
            </Link>
          </div>
          <DataTable
            columns={RECENT_EVENT_COLUMNS}
            rows={data?.recent_events ?? []}
            getRowKey={(row) => row.id}
            emptyMessage="No security events recorded yet."
          />
        </section>
      </div>
    </PageShell>
  )
}
