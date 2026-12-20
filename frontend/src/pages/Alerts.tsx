import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Eye,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { useSecuritySocket } from '../hooks/useSecuritySocket'
import { alertsApi, extractApiError } from '../services/api'
import type { AlertStatus, SecurityAlert } from '../types'

const SEVERITY_OPTIONS = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

const ALERT_TYPE_OPTIONS = [
  '',
  'BRUTE_FORCE',
  'PASSWORD_SPRAY',
  'CREDENTIAL_STUFFING',
  'MFA_FAILURE',
  'ANOMALY_DETECTED',
  'SUSPICIOUS_IP',
]

const STATUS_OPTIONS: AlertStatus[] = ['OPEN', 'INVESTIGATING', 'RESOLVED', 'DISMISSED']

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
}

const STATUS_BADGE: Record<string, string> = {
  OPEN: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  INVESTIGATING: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  RESOLVED: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
  DISMISSED: 'border-slate-600 bg-slate-800 text-slate-300',
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function Alerts() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [alerts, setAlerts] = useState<SecurityAlert[]>([])
  const [total, setTotal] = useState(0)
  const [selectedAlert, setSelectedAlert] = useState<SecurityAlert | null>(null)

  const [severityFilter, setSeverityFilter] = useState('')
  const [alertTypeFilter, setAlertTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')

  const [loading, setLoading] = useState(false)
  const [updatingStatus, setUpdatingStatus] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [statusMsg, setStatusMsg] = useState<string | null>(null)

  const fetchAlerts = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await alertsApi.listAlerts({
        severity: severityFilter || undefined,
        alert_type: alertTypeFilter || undefined,
        status: statusFilter || undefined,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        limit: 100,
      })
      const incoming = response.data.alerts
      setAlerts(incoming)
      setTotal(response.data.total)
      setSelectedAlert((prev) => {
        if (!incoming.length) {
          return null
        }
        if (prev) {
          return incoming.find((item) => item.id === prev.id) ?? incoming[0]
        }
        return incoming[0]
      })
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load security alerts.').message)
    } finally {
      setLoading(false)
    }
  }, [severityFilter, alertTypeFilter, statusFilter, dateFrom, dateTo])

  const handleLiveAlert = useCallback(
    (incoming: SecurityAlert) => {
      if (severityFilter && incoming.severity !== severityFilter) {
        return
      }
      if (alertTypeFilter && incoming.alert_type !== alertTypeFilter) {
        return
      }
      if (statusFilter && incoming.status !== statusFilter) {
        return
      }
      setAlerts((prev) => {
        const exists = prev.some((item) => item.id === incoming.id)
        if (exists) {
          return prev.map((item) =>
            item.id === incoming.id
              ? { ...incoming, target_username: item.target_username ?? incoming.target_username }
              : item,
          )
        }
        setTotal((t) => t + 1)
        return [incoming, ...prev]
      })
    },
    [severityFilter, alertTypeFilter, statusFilter],
  )

  const handleReconnectSync = useCallback(() => {
    void fetchAlerts()
  }, [fetchAlerts])

  const socketStatus = useSecuritySocket({
    enabled: isAdmin,
    onAlert: handleLiveAlert,
    onReconnectSync: handleReconnectSync,
  })

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const response = await alertsApi.listAlerts({
          severity: severityFilter || undefined,
          alert_type: alertTypeFilter || undefined,
          status: statusFilter || undefined,
          date_from: dateFrom || undefined,
          date_to: dateTo || undefined,
          limit: 100,
        })
        if (!cancelled) {
          const incoming = response.data.alerts
          setAlerts(incoming)
          setTotal(response.data.total)
          setSelectedAlert((prev) => {
            if (!incoming.length) {
              return null
            }
            if (prev) {
              return incoming.find((item) => item.id === prev.id) ?? incoming[0]
            }
            return incoming[0]
          })
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load security alerts.').message)
        }
      }
    }

    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [isAdmin, severityFilter, alertTypeFilter, statusFilter, dateFrom, dateTo])

  const handleStatusChange = async (alertId: number, nextStatus: AlertStatus) => {
    setUpdatingStatus(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const response = await alertsApi.updateAlertStatus(alertId, nextStatus)
      const updated = response.data.alert
      setAlerts((prev) =>
        prev.map((item) =>
          item.id === alertId
            ? { ...updated, target_username: item.target_username ?? updated.target_username }
            : item,
        ),
      )
      setSelectedAlert((prev) =>
        prev && prev.id === alertId
          ? { ...updated, target_username: prev.target_username ?? updated.target_username }
          : prev,
      )
      setStatusMsg(`Alert #${alertId} status updated to ${nextStatus}.`)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to update alert status.').message)
    } finally {
      setUpdatingStatus(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="Security Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
        badge="Step 6.6"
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
        title="Security Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
        badge="Step 6.6"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            Security alerts and supporting forensic evidence are loaded from{' '}
            <code className="text-indigo-300">/api/alerts</code>. Sign in with an administrator
            account to inspect incidents.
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
        title="Security Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
        badge="Step 6.6"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Threat alert investigation is restricted to administrators.`}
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

  const openCount = alerts.filter((a) => a.status === 'OPEN').length
  const investigatingCount = alerts.filter((a) => a.status === 'INVESTIGATING').length
  const highOrCriticalCount = alerts.filter(
    (a) => a.severity === 'CRITICAL' || a.severity === 'HIGH',
  ).length

  const columns: TableColumn<SecurityAlert>[] = [
    {
      key: 'id',
      header: 'ID',
      render: (alert) => <span className="font-mono text-xs text-slate-400">#{alert.id}</span>,
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (alert) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            SEVERITY_BADGE[alert.severity] ?? 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {alert.severity}
        </span>
      ),
    },
    {
      key: 'alert_type',
      header: 'Alert Type',
      render: (alert) => <span className="font-medium text-white">{alert.alert_type}</span>,
    },
    {
      key: 'risk_score',
      header: 'Risk',
      render: (alert) => <span className="font-semibold text-slate-200">{alert.risk_score}</span>,
    },
    {
      key: 'source_ip',
      header: 'Source IP',
      render: (alert) => (
        <span className="font-mono text-xs text-slate-300">{alert.source_ip || '—'}</span>
      ),
    },
    {
      key: 'target_account',
      header: 'Target Account',
      render: (alert) => (
        <span className="font-mono text-xs text-slate-200">
          {alert.target_username ||
            (alert.target_user_id ? `user#${alert.target_user_id}` : '—')}
        </span>
      ),
    },
    {
      key: 'created_at',
      header: 'Time Detected',
      render: (alert) => (
        <span className="text-xs text-slate-400">{formatTimestamp(alert.created_at)}</span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (alert) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            STATUS_BADGE[alert.status] ?? 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {alert.status}
        </span>
      ),
    },
    {
      key: 'inspect',
      header: 'Details',
      render: (alert) => (
        <button
          type="button"
          onClick={() => setSelectedAlert(alert)}
          className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
            selectedAlert?.id === alert.id
              ? 'border-indigo-500/50 bg-indigo-600/25 text-indigo-200'
              : 'border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
          }`}
        >
          <Eye className="h-3.5 w-3.5" />
          <span>Inspect</span>
        </button>
      ),
    },
  ]

  const hasActiveFilters = Boolean(
    severityFilter || alertTypeFilter || statusFilter || dateFrom || dateTo,
  )

  return (
    <PageShell
      title="Security Alerts"
      description="Inspect detected brute-force, password-spray, credential-stuffing, and behavioral alerts with full evidence."
      badge={socketStatus === 'connected' ? 'Live SocketIO' : 'Step 6.6'}
      actions={
        <button
          type="button"
          disabled={loading}
          onClick={() => void fetchAlerts()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      }
    >
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {statusMsg && <AlertBanner variant="success" message={statusMsg} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Matching Alerts"
          value={total}
          hint="Total matching current filters"
          icon={<Bell className="h-4 w-4" />}
        />
        <StatCard
          label="Open Alerts"
          value={openCount}
          hint="Awaiting analyst triage"
          tone={openCount > 0 ? 'danger' : 'success'}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <StatCard
          label="Investigating"
          value={investigatingCount}
          hint="Actively under review"
          tone={investigatingCount > 0 ? 'warning' : 'default'}
          icon={<Search className="h-4 w-4" />}
        />
        <StatCard
          label="Critical / High"
          value={highOrCriticalCount}
          hint="High-confidence findings"
          tone={highOrCriticalCount > 0 ? 'danger' : 'default'}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
      </div>

      <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-2 lg:grid-cols-6">
        <div className="space-y-1">
          <label htmlFor="filter-severity" className="block text-xs font-medium text-slate-400">
            Severity
          </label>
          <select
            id="filter-severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            {SEVERITY_OPTIONS.map((sev) => (
              <option key={sev || 'all'} value={sev}>
                {sev || 'All severities'}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="filter-alert-type" className="block text-xs font-medium text-slate-400">
            Alert Type
          </label>
          <select
            id="filter-alert-type"
            value={alertTypeFilter}
            onChange={(e) => setAlertTypeFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            {ALERT_TYPE_OPTIONS.map((type) => (
              <option key={type || 'all'} value={type}>
                {type || 'All alert types'}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="filter-status" className="block text-xs font-medium text-slate-400">
            Status
          </label>
          <select
            id="filter-status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All statuses</option>
            {STATUS_OPTIONS.map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="filter-date-from" className="block text-xs font-medium text-slate-400">
            From Date
          </label>
          <input
            id="filter-date-from"
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="filter-date-to" className="block text-xs font-medium text-slate-400">
            To Date
          </label>
          <input
            id="filter-date-to"
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="flex items-end">
          <button
            type="button"
            disabled={!hasActiveFilters}
            onClick={() => {
              setSeverityFilter('')
              setAlertTypeFilter('')
              setStatusFilter('')
              setDateFrom('')
              setDateTo('')
            }}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-40"
          >
            Clear Filters
          </button>
        </div>
      </div>

      <DataTable
        columns={columns}
        rows={alerts}
        getRowKey={(row) => row.id}
        emptyMessage="No security alerts match the current filters."
      />

      {selectedAlert && (
        <section className="space-y-5 rounded-xl border border-slate-800 bg-slate-950/70 p-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-base font-semibold text-white">
                  Alert #{selectedAlert.id} — {selectedAlert.alert_type}
                </h2>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                    SEVERITY_BADGE[selectedAlert.severity] ??
                    'border-slate-700 bg-slate-800 text-slate-300'
                  }`}
                >
                  {selectedAlert.severity} ({selectedAlert.risk_score}/100)
                </span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                    STATUS_BADGE[selectedAlert.status] ??
                    'border-slate-700 bg-slate-800 text-slate-300'
                  }`}
                >
                  {selectedAlert.status}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Detected {formatTimestamp(selectedAlert.created_at)} • Last seen{' '}
                {formatTimestamp(selectedAlert.last_seen)} • Events:{' '}
                {selectedAlert.event_count ?? 1}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {STATUS_OPTIONS.map((statusOption) => (
                <button
                  key={statusOption}
                  type="button"
                  disabled={updatingStatus || selectedAlert.status === statusOption}
                  onClick={() => void handleStatusChange(selectedAlert.id, statusOption)}
                  className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                    selectedAlert.status === statusOption
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800 disabled:opacity-50'
                  }`}
                >
                  {selectedAlert.status === statusOption && <CheckCircle2 className="h-3 w-3" />}
                  <span>{statusOption}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                Source IP
              </p>
              <p className="mt-1 font-mono text-sm text-white">
                {selectedAlert.source_ip || '—'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                Target Account
              </p>
              <p className="mt-1 font-mono text-sm text-white">
                {selectedAlert.target_username ||
                  (selectedAlert.target_user_id ? `user#${selectedAlert.target_user_id}` : '—')}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3.5">
              <p className="text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                Last Updated By
              </p>
              <p className="mt-1 text-sm text-white">
                {selectedAlert.updated_by
                  ? `${selectedAlert.updated_by} (${formatTimestamp(selectedAlert.updated_at)})`
                  : 'Automated Detector'}
              </p>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
              Explanation
            </h3>
            <p className="rounded-lg border border-slate-800 bg-slate-900/50 p-4 text-sm text-slate-200">
              {selectedAlert.description}
            </p>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
              Supporting Evidence
            </h3>
            <pre className="max-h-64 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-indigo-200">
              {JSON.stringify(selectedAlert.evidence ?? {}, null, 2)}
            </pre>
          </div>
        </section>
      )}
    </PageShell>
  )
}
