import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertSeverityChart } from '../components/charts/AlertSeverityChart'
import { AuthTimelineChart } from '../components/charts/AuthTimelineChart'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  AlertStatusBadge,
  Button,
  ChartPanel,
  ErrorState,
  LoadingState,
  OutcomeBadge,
  SeverityBadge,
  Skeleton,
  Stat,
  StatusBadge,
  Table,
  type ColumnDef,
} from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { useSecuritySocket } from '../hooks/useSecuritySocket'
import { dashboardApi, extractApiError } from '../services/api'
import type {
  AlertSeverity,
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

function formatCode(value: string): string {
  return value
    .toLowerCase()
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

const SEVERITY_ORDER: Array<{
  key: AlertSeverity
  label: string
  barClass: string
  textClass: string
}> = [
  {
    key: 'CRITICAL',
    label: 'Critical',
    barClass: 'bg-sev-critical',
    textClass: 'text-sev-critical',
  },
  { key: 'HIGH', label: 'High', barClass: 'bg-sev-high', textClass: 'text-sev-high' },
  { key: 'MEDIUM', label: 'Medium', barClass: 'bg-sev-medium', textClass: 'text-sev-medium' },
  { key: 'LOW', label: 'Low', barClass: 'bg-sev-low', textClass: 'text-sev-low' },
]

const TARGETED_ACCOUNT_COLUMNS: ColumnDef<TargetedAccountRow>[] = [
  {
    key: 'account',
    header: 'Account',
    render: (row) => <span className="font-mono text-[12px] text-fg">{row.account}</span>,
  },
  {
    key: 'failed_attempts',
    header: 'Failures',
    align: 'right',
    render: (row) => (
      <span className="font-semibold text-sev-critical tabular-nums">{row.failed_attempts}</span>
    ),
  },
  {
    key: 'alert_count',
    header: 'Alerts',
    align: 'right',
    render: (row) => <span className="text-muted tabular-nums">{row.alert_count}</span>,
  },
  {
    key: 'last_attempt',
    header: 'Last activity',
    render: (row) => (
      <span className="text-[12px] text-muted">{formatTimestamp(row.last_attempt)}</span>
    ),
  },
]

const SUSPICIOUS_IP_COLUMNS: ColumnDef<SuspiciousIpRow>[] = [
  {
    key: 'source_ip',
    header: 'Source IP',
    render: (row) => <span className="font-mono text-[12px] text-fg">{row.source_ip}</span>,
  },
  {
    key: 'failed_attempts',
    header: 'Failures',
    align: 'right',
    render: (row) => (
      <span className="font-semibold text-sev-high tabular-nums">{row.failed_attempts}</span>
    ),
  },
  {
    key: 'targeted_accounts',
    header: 'Accounts',
    align: 'right',
    render: (row) => <span className="text-muted tabular-nums">{row.targeted_accounts}</span>,
  },
  {
    key: 'alert_count',
    header: 'Alerts',
    align: 'right',
    render: (row) => <span className="text-muted tabular-nums">{row.alert_count}</span>,
  },
  {
    key: 'status',
    header: 'Status',
    render: (row) =>
      row.is_blocked ? (
        <StatusBadge label="Blocked" tone="critical" icon="ban" />
      ) : (
        <StatusBadge label="Monitoring" tone="neutral" icon="info" />
      ),
  },
]

const BLOCKED_IP_COLUMNS: ColumnDef<BlockedIpItem>[] = [
  {
    key: 'source_ip',
    header: 'IP address',
    render: (row) => <span className="font-mono text-[12px] text-fg">{row.source_ip}</span>,
  },
  {
    key: 'risk_score',
    header: 'Risk',
    align: 'right',
    render: (row) => (
      <span className="font-semibold text-sev-critical tabular-nums">{row.risk_score}</span>
    ),
  },
  {
    key: 'reason',
    header: 'Reason',
    render: (row) => (
      <span className="max-w-xs truncate text-[12px] text-muted" title={row.reason}>
        {row.reason}
      </span>
    ),
  },
  {
    key: 'expires_at',
    header: 'Expires',
    render: (row) => (
      <span className="text-[12px] text-muted">{formatTimestamp(row.expires_at)}</span>
    ),
  },
]

const RECENT_ALERT_COLUMNS: ColumnDef<DashboardAlertItem>[] = [
  {
    key: 'severity',
    header: 'Severity',
    render: (row) => <SeverityBadge severity={row.severity} />,
  },
  {
    key: 'alert_type',
    header: 'Type',
    render: (row) => <span className="font-medium text-fg">{formatCode(row.alert_type)}</span>,
  },
  {
    key: 'target',
    header: 'Target / IP',
    render: (row) => (
      <span className="font-mono text-[12px] text-muted">
        {row.target_username || row.source_ip || '—'}
      </span>
    ),
  },
  {
    key: 'risk_score',
    header: 'Risk',
    align: 'right',
    render: (row) => <span className="font-medium tabular-nums">{row.risk_score}</span>,
  },
  {
    key: 'status',
    header: 'Status',
    render: (row) => <AlertStatusBadge status={row.status} />,
  },
]

const RECENT_EVENT_COLUMNS: ColumnDef<DashboardEventItem>[] = [
  {
    key: 'timestamp',
    header: 'Time',
    render: (row) => (
      <span className="text-[12px] text-muted">{formatTimestamp(row.timestamp)}</span>
    ),
  },
  {
    key: 'event_type',
    header: 'Event',
    render: (row) => (
      <span className="font-mono text-[12px] font-medium text-fg">{row.event_type}</span>
    ),
  },
  {
    key: 'account',
    header: 'Account',
    render: (row) => (
      <span className="font-mono text-[12px] text-muted">
        {row.username || (row.user_id ? `user#${row.user_id}` : '—')}
      </span>
    ),
  },
  {
    key: 'source_ip',
    header: 'IP',
    render: (row) => (
      <span className="font-mono text-[12px] text-muted">{row.source_ip || '—'}</span>
    ),
  },
  {
    key: 'success',
    header: 'Result',
    render: (row) => <OutcomeBadge success={row.success} />,
  },
]

export function Overview() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [hours, setHours] = useState(24)
  const [data, setData] = useState<DashboardOverview | null>(null)
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const silentRefreshInFlight = useRef(false)
  const debounceTimerRef = useRef<number | null>(null)
  const hoursRef = useRef(hours)

  useEffect(() => {
    hoursRef.current = hours
  }, [hours])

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
    }, 800)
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
    return () => {
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current)
      }
    }
  }, [])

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
      } finally {
        if (!cancelled) {
          setLoading(false)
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
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Security Overview"
        description="Live authentication telemetry, threat detections, and automated response metrics."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Dashboard overview telemetry is loaded from protected administrator endpoints. Please sign in with an administrator account."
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
        title="Security Overview"
        description="Live authentication telemetry, threat detections, and automated response metrics."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Dashboard overview telemetry is restricted to administrators.`}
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

  const kpis = data?.kpis
  const mfaPercent =
    kpis && kpis.registered_users > 0
      ? Math.round((kpis.mfa_enabled_users / kpis.registered_users) * 100)
      : 0

  const severityMap = new Map(
    (data?.alert_severity_breakdown ?? []).map((item) => [item.severity, item]),
  )
  const totalOpenBySeverity = SEVERITY_ORDER.reduce(
    (sum, item) => sum + (severityMap.get(item.key)?.open_count ?? 0),
    0,
  )

  return (
    <PageShell
      title="Security Overview"
      description={
        data
          ? `Last updated ${formatTimestamp(data.generated_at)}`
          : 'Loading live operational telemetry from /api/dashboard/overview...'
      }
      actions={
        <>
          <div
            className="inline-flex rounded-[6px] border border-line bg-surface p-0.5"
            role="group"
            aria-label="Time window"
          >
            {TIME_WINDOWS.map((option) => (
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
            onClick={() => void refreshOverview(hours)}
          >
            Refresh
          </Button>
        </>
      }
    >
      {errorMsg && (
        <ErrorState
          title="Unable to Load Overview Data"
          message={errorMsg}
          onRetry={() => void refreshOverview(hours)}
        />
      )}

      {/* 1. Primary hero: Open alerts by severity (first & largest) */}
      <section className="rounded-[10px] border border-line bg-surface p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="text-[12px] font-medium text-muted">Open alerts by severity</p>
            {!data && loading ? (
              <Skeleton className="mt-2 h-8 w-20" />
            ) : (
              <div className="mt-1 flex items-baseline gap-2.5">
                <span className="text-[28px] leading-9 font-semibold tracking-tight text-fg tabular-nums">
                  {kpis ? kpis.open_alerts : '—'}
                </span>
                <span className="text-[13px] text-muted">
                  open or investigating requiring attention
                </span>
              </div>
            )}
          </div>
          <Link
            to="/alerts"
            className="text-[13px] font-medium text-accent transition-colors duration-150 ease-out hover:underline"
          >
            Investigate alerts →
          </Link>
        </div>

        {/* Proportional severity bar */}
        <div className="mt-4 flex h-2.5 w-full overflow-hidden rounded-[6px] border border-line bg-surface-subtle">
          {totalOpenBySeverity > 0 &&
            SEVERITY_ORDER.map(({ key, barClass }) => {
              const count = severityMap.get(key)?.open_count ?? 0
              if (count <= 0) {
                return null
              }
              return (
                <div
                  key={key}
                  className={`h-full transition-all duration-200 ease-out ${barClass}`}
                  style={{ width: `${(count / totalOpenBySeverity) * 100}%` }}
                />
              )
            })}
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {SEVERITY_ORDER.map(({ key, label }) => {
            const entry = severityMap.get(key)
            const openCount = entry?.open_count ?? 0
            const totalCount = entry?.count ?? 0
            return (
              <Link
                key={key}
                to="/alerts"
                className="flex flex-col gap-1.5 rounded-[8px] border border-line bg-canvas/60 px-3.5 py-2.5 transition-colors duration-150 ease-out hover:bg-surface-subtle"
              >
                <SeverityBadge severity={key} />
                <div className="flex items-baseline gap-1.5">
                  <span className="text-[20px] leading-7 font-semibold text-fg tabular-nums">
                    {data ? openCount : '—'}
                  </span>
                  <span className="text-[12px] text-muted tabular-nums">
                    open · {totalCount} total
                  </span>
                </div>
                <span className="sr-only">{label} alerts</span>
              </Link>
            )
          })}
        </div>
      </section>

      {/* 2. Compact horizontal stat strip (no grid of identical boxed cards) */}
      <section className="rounded-[10px] border border-line bg-surface px-5 py-4">
        <div className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-3 lg:grid-cols-7 lg:divide-x lg:divide-line">
          <Stat label="Users" value={kpis ? kpis.registered_users : '—'} />
          <Stat
            label="Successful logins"
            value={kpis ? kpis.successful_logins : '—'}
            tone="success"
            className="lg:pl-5"
          />
          <Stat
            label="Failed logins"
            value={kpis ? kpis.failed_logins : '—'}
            tone={kpis && kpis.failed_logins > 0 ? 'critical' : 'default'}
            className="lg:pl-5"
          />
          <Stat
            label="Active sessions"
            value={kpis ? kpis.active_sessions : '—'}
            className="lg:pl-5"
          />
          <Stat
            label="MFA-enabled users"
            value={kpis ? kpis.mfa_enabled_users : '—'}
            hint={kpis ? `${mfaPercent}% adoption` : undefined}
            tone={kpis && kpis.mfa_enabled_users > 0 ? 'success' : 'medium'}
            className="lg:pl-5"
          />
          <Stat
            label="Blocked IPs"
            value={kpis ? kpis.blocked_ips : '—'}
            tone={kpis && kpis.blocked_ips > 0 ? 'critical' : 'default'}
            className="lg:pl-5"
          />
          <Stat
            label="Temporarily Locked Users"
            value={kpis ? kpis.locked_users : '—'}
            tone={kpis && kpis.locked_users > 0 ? 'medium' : 'default'}
            className="lg:pl-5"
          />
        </div>
      </section>

      {/* 3. Login trend chart + severity breakdown */}
      <div className="grid gap-5 lg:grid-cols-3">
        <ChartPanel
          title="Login activity"
          subtitle={`Successful vs. failed logins over the last ${hours} hours (UTC)`}
          loading={!data && loading}
          className="lg:col-span-2"
        >
          <AuthTimelineChart data={data?.auth_timeline ?? []} />
        </ChartPanel>

        <ChartPanel
          title="Alert severity distribution"
          subtitle="Total vs. open and investigating"
          loading={!data && loading}
        >
          <AlertSeverityChart data={data?.alert_severity_breakdown ?? []} />
        </ChartPanel>
      </div>

      {/* 4. Most targeted accounts & most active suspicious IPs */}
      <div className="grid gap-5 lg:grid-cols-2">
        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-fg">Most targeted accounts</h2>
            <span className="text-[12px] text-muted">By failed attempts</span>
          </div>
          <Table
            columns={TARGETED_ACCOUNT_COLUMNS}
            rows={data?.top_targeted_accounts ?? []}
            getRowKey={(row) => `${row.account}-${row.user_id ?? 'anon'}`}
            loading={!data && loading}
            dense
            emptyMessage="No targeted accounts recorded."
          />
        </section>

        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-fg">Most active suspicious IPs</h2>
            <Link to="/ip-analysis" className="text-[12px] font-medium text-accent hover:underline">
              Open IP Analysis
            </Link>
          </div>
          <Table
            columns={SUSPICIOUS_IP_COLUMNS}
            rows={data?.top_suspicious_ips ?? []}
            getRowKey={(row) => row.source_ip}
            loading={!data && loading}
            dense
            emptyMessage="No suspicious source IPs recorded."
          />
        </section>
      </div>

      {/* 5. Active blocked IPs */}
      {(data?.blocked_ip_list?.length ?? 0) > 0 && (
        <section className="space-y-2.5">
          <h2 className="text-[14px] font-semibold text-fg">Active blocked IP addresses</h2>
          <Table
            columns={BLOCKED_IP_COLUMNS}
            rows={data?.blocked_ip_list ?? []}
            getRowKey={(row) => row.id}
            dense
            emptyMessage="No IP addresses are currently blocked."
          />
        </section>
      )}

      {/* 6. Recent activity */}
      <div className="grid gap-5 xl:grid-cols-2">
        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-fg">Recent alerts</h2>
            <Link to="/alerts" className="text-[12px] font-medium text-accent hover:underline">
              View all alerts
            </Link>
          </div>
          <Table
            columns={RECENT_ALERT_COLUMNS}
            rows={data?.recent_alerts ?? []}
            getRowKey={(row) => row.id}
            loading={!data && loading}
            dense
            emptyMessage="No security alerts recorded yet."
          />
        </section>

        <section className="space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-fg">Recent activity</h2>
            <div className="flex items-center gap-3">
              {kpis && (
                <span className="text-[12px] text-muted tabular-nums">
                  {kpis.total_events} total events
                </span>
              )}
              <Link to="/audit-logs" className="text-[12px] font-medium text-accent hover:underline">
                View audit logs
              </Link>
            </div>
          </div>
          <Table
            columns={RECENT_EVENT_COLUMNS}
            rows={data?.recent_events ?? []}
            getRowKey={(row) => row.id}
            loading={!data && loading}
            dense
            emptyMessage="No security events recorded yet."
          />
        </section>
      </div>
    </PageShell>
  )
}
