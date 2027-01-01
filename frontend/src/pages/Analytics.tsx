import { RefreshCw } from 'lucide-react'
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
import { AlertSeverityChart } from '../components/charts/AlertSeverityChart'
import { AuthTimelineChart } from '../components/charts/AuthTimelineChart'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  Button,
  ChartPanel,
  ErrorState,
  LoadingState,
  Stat,
} from '../components/ui'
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
  backgroundColor: 'var(--surface)',
  border: '1px solid var(--border)',
  borderRadius: '8px',
  color: 'var(--text)',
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
    const load = async () => {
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
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin, hours])

  if (authLoading) {
    return (
      <PageShell
        title="Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Historical security analytics are restricted to administrators."
          action={
            <Link
              to="/login"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[13px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Sign in
            </Link>
          }
        />
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="Analytics"
        description="Historical authentication trends, alert distributions, targeted accounts, and response times."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Security analytics are restricted to administrators.`}
          action={
            <Link
              to="/account-security"
              className="inline-flex h-8 items-center rounded-[6px] border border-line bg-surface px-3 text-[13px] font-medium text-fg hover:bg-surface-subtle"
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
      title="Analytics"
      description="Historical authentication patterns, alert volumes, targeted accounts, and response speed."
      actions={
        <>
          <div
            className="inline-flex rounded-[6px] border border-line bg-surface p-0.5"
            role="group"
            aria-label="Time window"
          >
            {WINDOW_OPTIONS.map((option) => (
              <button
                key={option.hours}
                type="button"
                onClick={() => setHours(option.hours)}
                className={`rounded-[4px] px-2.5 py-1 text-[12px] font-medium transition-colors duration-150 ease-out ${
                  hours === option.hours
                    ? 'bg-accent text-accent-fg'
                    : 'text-muted hover:text-fg'
                }`}
              >
                {option.label}
              </button>
            ))}
          </div>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void refreshAnalytics(hours)}
          >
            Refresh
          </Button>
        </>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void refreshAnalytics(hours)} />}

      <div className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 lg:grid-cols-4 lg:divide-x lg:divide-line">
        <Stat label="Window events" value={summary ? summary.total_events : '—'} hint={`Last ${hours}h`} />
        <Stat
          label="Failure rate"
          value={summary ? `${summary.failure_rate_pct}%` : '—'}
          hint={
            summary
              ? `${summary.failed_logins} failed / ${summary.successful_logins} ok`
              : undefined
          }
          tone={summary && summary.failure_rate_pct > 30 ? 'critical' : 'default'}
          className="lg:pl-5"
        />
        <Stat
          label="Window alerts"
          value={summary ? summary.total_alerts : '—'}
          hint={summary ? `${summary.resolved_alerts} resolved / dismissed` : undefined}
          tone={summary && summary.total_alerts > 0 ? 'medium' : 'success'}
          className="lg:pl-5"
        />
        <Stat
          label="Avg alert response"
          value={
            summary && summary.avg_alert_response_minutes !== null
              ? `${summary.avg_alert_response_minutes}m`
              : '—'
          }
          hint="Mean time to resolution"
          className="lg:pl-5"
        />
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <ChartPanel
          title="Failed logins over time"
          subtitle={`Trend over the past ${hours} hours (UTC)`}
          loading={!data && loading}
        >
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={data?.auth_timeline ?? []}
                margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis
                  dataKey="label"
                  stroke="var(--muted)"
                  tick={{ fill: 'var(--muted)', fontSize: 11 }}
                  minTickGap={16}
                />
                <YAxis
                  stroke="var(--muted)"
                  tick={{ fill: 'var(--muted)', fontSize: 11 }}
                  allowDecimals={false}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: '12px', color: 'var(--muted)' }} />
                <Line
                  type="monotone"
                  dataKey="failed_logins"
                  name="Failed logins"
                  stroke="var(--sev-critical)"
                  strokeWidth={2}
                  dot={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </ChartPanel>

        <ChartPanel
          title="Successful vs. failed logins"
          subtitle={`Comparative volume (${hours}h UTC)`}
          loading={!data && loading}
        >
          <AuthTimelineChart data={data?.auth_timeline ?? []} />
        </ChartPanel>

        <ChartPanel
          title="Severity distribution"
          subtitle="Total vs. open and investigating"
          loading={!data && loading}
        >
          <AlertSeverityChart data={data?.alert_severity_breakdown ?? []} />
        </ChartPanel>

        <ChartPanel
          title="Common alert types"
          subtitle="Breakdown by detection rule"
          loading={!data && loading}
        >
          {data && data.alert_type_breakdown.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.alert_type_breakdown}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="alert_type"
                    stroke="var(--muted)"
                    tick={{ fill: 'var(--muted)', fontSize: 10 }}
                  />
                  <YAxis
                    stroke="var(--muted)"
                    tick={{ fill: 'var(--muted)', fontSize: 11 }}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: 'var(--muted)' }} />
                  <Bar dataKey="count" name="Total" fill="var(--accent)" radius={[4, 4, 0, 0]} />
                  <Bar
                    dataKey="open_count"
                    name="Open"
                    fill="var(--sev-medium)"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-[6px] border border-dashed border-line text-[12px] text-muted">
              No alert types recorded in this window.
            </div>
          )}
        </ChartPanel>

        <ChartPanel
          title="Top targeted accounts"
          subtitle="Ranked by failed attempts and correlated alerts"
          loading={!data && loading}
        >
          {data && data.top_targeted_accounts.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.top_targeted_accounts}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="account"
                    stroke="var(--muted)"
                    tick={{ fill: 'var(--muted)', fontSize: 11 }}
                  />
                  <YAxis
                    stroke="var(--muted)"
                    tick={{ fill: 'var(--muted)', fontSize: 11 }}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: 'var(--muted)' }} />
                  <Bar
                    dataKey="failed_attempts"
                    name="Failed attempts"
                    fill="var(--sev-critical)"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="alert_count"
                    name="Alerts"
                    fill="var(--sev-high)"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-[6px] border border-dashed border-line text-[12px] text-muted">
              No targeted accounts recorded in this window.
            </div>
          )}
        </ChartPanel>

        <ChartPanel
          title="Alert response time"
          subtitle="Average minutes to resolution or dismissal"
          loading={!data && loading}
        >
          {data && data.alert_response_breakdown.length > 0 ? (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={data.alert_response_breakdown}
                  margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis
                    dataKey="alert_type"
                    stroke="var(--muted)"
                    tick={{ fill: 'var(--muted)', fontSize: 10 }}
                  />
                  <YAxis stroke="var(--muted)" tick={{ fill: 'var(--muted)', fontSize: 11 }} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: '12px', color: 'var(--muted)' }} />
                  <Bar
                    dataKey="avg_response_minutes"
                    name="Avg minutes"
                    fill="var(--success)"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-64 items-center justify-center rounded-[6px] border border-dashed border-line text-[12px] text-muted">
              No resolved or dismissed alerts in this window yet.
            </div>
          )}
        </ChartPanel>
      </div>
    </PageShell>
  )
}
