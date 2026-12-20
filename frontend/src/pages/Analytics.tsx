import {
  Activity,
  Bell,
  Clock,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { AlertSeverityChart } from '../components/charts/AlertSeverityChart'
import { AuthTimelineChart } from '../components/charts/AuthTimelineChart'
import { SecurityChartCard } from '../components/charts/SecurityChartCard'
import { PageShell } from '../components/layout/PageShell'
import { useAuth } from '../hooks/useAuth'
import { dashboardApi, extractApiError } from '../services/api'
import type { DashboardAnalytics } from '../types'

const WINDOW_OPTIONS = [
  { label: '24h', hours: 24 },
  { label: '3d', hours: 72 },
  { label: '7d', hours: 168 },
  { label: '30d', hours: 720 },
]

const TOOLTIP_STYLE = {
  backgroundColor: '#020617',
  border: '1px solid #334155',
  borderRadius: '0.5rem',
  color: '#e2e8f0',
  fontSize: '12px',
}

export function Analytics() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [hours, setHours] = useState(168)
  const [data, setData] = useState<DashboardAnalytics | null>(null)
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const refreshAnalytics = useCallback(async (selectedHours: number) => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await dashboardApi.getAnalytics(selectedHours)
      setData(response.data)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load security analytics.').message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const response = await dashboardApi.getAnalytics(hours)
        if (!cancelled) {
          setData(response.data)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load security analytics.').message)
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
        title="Security Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
        badge="Step 6.9"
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
        title="Security Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
        badge="Step 6.9"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            Historical security analytics are served from{' '}
            <code className="text-indigo-300">/api/dashboard/analytics</code>. Please sign in with
            an administrator account.
          </p>
          <Link
            to="/login"
            className="inline-block rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
          >
            Sign In
          </Link>
        </div>
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="Security Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
        badge="Step 6.9"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Security analytics are restricted to administrators.`}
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

  const summary = data?.summary

  return (
    <PageShell
      title="Security Analytics"
      description="Evaluate historical authentication patterns, detection volumes, targeted accounts, and alert resolution speed."
      badge="Step 6.9"
      actions={
        <div className="flex items-center gap-2">
          <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
            {WINDOW_OPTIONS.map((option) => (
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
            onClick={() => void refreshAnalytics(hours)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      }
    >
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Window Events"
          value={summary ? summary.total_events : '—'}
          hint={`Last ${hours} hours`}
          icon={<Activity className="h-4 w-4" />}
        />
        <StatCard
          label="Failure Rate"
          value={summary ? `${summary.failure_rate_pct}%` : '—'}
          hint={
            summary
              ? `${summary.failed_logins} failed / ${summary.successful_logins} succeeded`
              : 'Auth ratio'
          }
          tone={summary && summary.failure_rate_pct > 30 ? 'danger' : 'default'}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <StatCard
          label="Window Alerts"
          value={summary ? summary.total_alerts : '—'}
          hint={summary ? `${summary.resolved_alerts} resolved / dismissed` : 'Alert volume'}
          tone={summary && summary.total_alerts > 0 ? 'warning' : 'success'}
          icon={<Bell className="h-4 w-4" />}
        />
        <StatCard
          label="Avg Alert Response"
          value={
            summary && summary.avg_alert_response_minutes !== null
              ? `${summary.avg_alert_response_minutes}m`
              : '—'
          }
          hint="Mean time to resolution"
          icon={<Clock className="h-4 w-4" />}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <SecurityChartCard
          title="Failed Logins Over Time"
          subtitle={`LOGIN_FAILURE trend over the past ${hours} hours (UTC)`}
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={data?.auth_timeline ?? []}
                margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="label"
                  stroke="#64748b"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  minTickGap={16}
                />
                <YAxis
                  stroke="#64748b"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  allowDecimals={false}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
                <Line
                  type="monotone"
                  dataKey="failed_logins"
                  name="Failed Logins"
                  stroke="#f43f5e"
                  strokeWidth={2}
                  dot={{ r: 2 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </SecurityChartCard>

        <SecurityChartCard
          title="Successful vs. Failed Logins"
          subtitle={`Comparative authentication volume (${hours}h UTC)`}
        >
          <AuthTimelineChart data={data?.auth_timeline ?? []} />
        </SecurityChartCard>

        <SecurityChartCard
          title="Alert Severity Distribution"
          subtitle="Total and active alerts grouped by severity"
        >
          <AlertSeverityChart data={data?.alert_severity_breakdown ?? []} />
        </SecurityChartCard>

        <SecurityChartCard
          title="Most Common Alert Types"
          subtitle="Breakdown by detection rule / alert classification"
        >
          {data && data.alert_type_breakdown.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.alert_type_breakdown}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="alert_type"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 10 }}
                  />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
                  <Bar dataKey="count" name="Total" fill="#6366f1" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="open_count" name="Open" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
              No alert types recorded in this window.
            </div>
          )}
        </SecurityChartCard>

        <SecurityChartCard
          title="Top Targeted Accounts"
          subtitle="Accounts ranked by failed attempts and correlated alerts"
        >
          {data && data.top_targeted_accounts.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.top_targeted_accounts}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="account"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                  />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
                  <Bar
                    dataKey="failed_attempts"
                    name="Failed Attempts"
                    fill="#f43f5e"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar dataKey="alert_count" name="Alerts" fill="#fb923c" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
              No targeted accounts recorded in this window.
            </div>
          )}
        </SecurityChartCard>

        <SecurityChartCard
          title="Alert Response Time"
          subtitle="Average minutes from alert creation to resolution/dismissal"
        >
          {data && data.alert_response_breakdown.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.alert_response_breakdown}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="alert_type"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 10 }}
                  />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
                  <Bar
                    dataKey="avg_response_minutes"
                    name="Avg Minutes"
                    fill="#10b981"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
              No resolved or dismissed alerts in this window yet.
            </div>
          )}
        </SecurityChartCard>
      </div>
    </PageShell>
  )
}
