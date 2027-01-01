import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertInvestigationDrawer } from '../components/alerts/AlertInvestigationDrawer'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  AlertStatusBadge,
  Button,
  ErrorState,
  Input,
  LoadingState,
  Select,
  SeverityBadge,
  Stat,
  Table,
  useToast,
  type ColumnDef,
} from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { useSecuritySocket } from '../hooks/useSecuritySocket'
import { alertsApi, extractApiError } from '../services/api'
import type { AlertStatus, SecurityAlert } from '../types'

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
}

const SEVERITY_OPTIONS = [
  { value: '', label: 'All severities' },
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
]

const ALERT_TYPE_OPTIONS = [
  { value: '', label: 'All alert types' },
  { value: 'BRUTE_FORCE', label: 'Brute force' },
  { value: 'PASSWORD_SPRAY', label: 'Password spray' },
  { value: 'CREDENTIAL_STUFFING', label: 'Credential stuffing' },
  { value: 'MFA_FAILURE', label: 'MFA failure' },
  { value: 'ANOMALY_DETECTED', label: 'Anomaly detected' },
  { value: 'SUSPICIOUS_IP', label: 'Suspicious IP' },
]

const STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: '', label: 'All statuses' },
  { value: 'OPEN', label: 'Open' },
  { value: 'INVESTIGATING', label: 'Investigating' },
  { value: 'RESOLVED', label: 'Resolved' },
  { value: 'DISMISSED', label: 'Dismissed' },
]

function formatAlertType(type: string): string {
  return type
    .toLowerCase()
    .split('_')
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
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
  const { pushToast } = useToast()
  const isAdmin = user?.role === 'admin'

  const [alerts, setAlerts] = useState<SecurityAlert[]>([])
  const [total, setTotal] = useState(0)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [selectedAlertId, setSelectedAlertId] = useState<number | null>(null)

  const [severityFilter, setSeverityFilter] = useState('')
  const [alertTypeFilter, setAlertTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')

  const [loading, setLoading] = useState(false)
  const [updatingStatus, setUpdatingStatus] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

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
      setAlerts(response.data.alerts)
      setTotal(response.data.total)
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

  useSecuritySocket({
    enabled: isAdmin,
    onAlert: handleLiveAlert,
    onReconnectSync: () => {
      void fetchAlerts()
    },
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
          setAlerts(response.data.alerts)
          setTotal(response.data.total)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load security alerts.').message)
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
  }, [isAdmin, severityFilter, alertTypeFilter, statusFilter, dateFrom, dateTo])

  // Always sort by severity first, then recency
  const sortedAlerts = useMemo(() => {
    return [...alerts].sort((a, b) => {
      const rankDiff =
        (SEVERITY_RANK[String(b.severity).toUpperCase()] ?? 0) -
        (SEVERITY_RANK[String(a.severity).toUpperCase()] ?? 0)
      if (rankDiff !== 0) {
        return rankDiff
      }
      const timeA = new Date(a.last_seen ?? a.created_at ?? 0).getTime()
      const timeB = new Date(b.last_seen ?? b.created_at ?? 0).getTime()
      return timeB - timeA
    })
  }, [alerts])

  const selectedAlert = useMemo(
    () => sortedAlerts.find((item) => item.id === selectedAlertId) ?? null,
    [sortedAlerts, selectedAlertId],
  )

  const handleOpenAlert = (alert: SecurityAlert) => {
    setSelectedAlertId(alert.id)
    setDrawerOpen(true)
  }

  const handleStatusChange = async (alertId: number, nextStatus: AlertStatus) => {
    setUpdatingStatus(true)
    setErrorMsg(null)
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
      pushToast({ variant: 'success', title: `Alert #${alertId} status updated to ${nextStatus}.` })
    } catch (err) {
      const message = extractApiError(err, 'Failed to update alert status.').message
      setErrorMsg(message)
      pushToast({ variant: 'error', title: 'Status update failed', description: message })
    } finally {
      setUpdatingStatus(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Security alerts and supporting evidence are restricted to administrators."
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
        title="Alerts"
        description="Investigate detected threats, inspect evidence, and manage incident statuses."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Threat alert investigation is restricted to administrators.`}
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

  const openCount = alerts.filter((a) => a.status === 'OPEN').length
  const investigatingCount = alerts.filter((a) => a.status === 'INVESTIGATING').length
  const criticalCount = alerts.filter((a) => a.severity === 'CRITICAL').length
  const highCount = alerts.filter((a) => a.severity === 'HIGH').length

  const hasActiveFilters = Boolean(
    severityFilter || alertTypeFilter || statusFilter || dateFrom || dateTo,
  )

  const columns: ColumnDef<SecurityAlert>[] = [
    {
      key: 'severity',
      header: 'Severity',
      render: (alert) => <SeverityBadge severity={alert.severity} />,
    },
    {
      key: 'alert_type',
      header: 'Alert type',
      render: (alert) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-[12px] text-muted">#{alert.id}</span>
          <span className="font-medium text-fg">{formatAlertType(alert.alert_type)}</span>
        </div>
      ),
    },
    {
      key: 'risk_score',
      header: 'Risk',
      align: 'right',
      render: (alert) => <span className="font-semibold tabular-nums">{alert.risk_score}</span>,
    },
    {
      key: 'source_ip',
      header: 'Source IP',
      render: (alert) => (
        <span className="font-mono text-[12px] text-fg">{alert.source_ip || '—'}</span>
      ),
    },
    {
      key: 'target_account',
      header: 'Target account',
      render: (alert) => (
        <span className="font-mono text-[12px] text-muted">
          {alert.target_username ||
            (alert.target_user_id ? `user#${alert.target_user_id}` : '—')}
        </span>
      ),
    },
    {
      key: 'created_at',
      header: 'Last seen',
      render: (alert) => (
        <span className="text-[12px] text-muted">
          {formatTimestamp(alert.last_seen ?? alert.created_at)}
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      render: (alert) => <AlertStatusBadge status={alert.status} />,
    },
  ]

  return (
    <PageShell
      title="Alerts"
      description="Sorted by severity then recency. Select any row to open the investigation drawer."
      actions={
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void fetchAlerts()}
        >
          Refresh
        </Button>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchAlerts()} />}

      {/* Compact stat strip */}
      <div className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 lg:grid-cols-5">
        <Stat label="Matching alerts" value={total} />
        <Stat label="Open" value={openCount} tone={openCount > 0 ? 'critical' : 'success'} />
        <Stat label="Investigating" value={investigatingCount} tone={investigatingCount > 0 ? 'medium' : 'default'} />
        <Stat label="Critical" value={criticalCount} tone={criticalCount > 0 ? 'critical' : 'default'} />
        <Stat label="High" value={highCount} tone={highCount > 0 ? 'high' : 'default'} />
      </div>

      {/* Filters */}
      <div className="grid gap-3 rounded-[10px] border border-line bg-surface p-4 sm:grid-cols-2 lg:grid-cols-6">
        <Select
          id="filter-severity"
          label="Severity"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
        >
          {SEVERITY_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </Select>

        <Select
          id="filter-alert-type"
          label="Alert Type"
          value={alertTypeFilter}
          onChange={(e) => setAlertTypeFilter(e.target.value)}
        >
          {ALERT_TYPE_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </Select>

        <Select
          id="filter-status"
          label="Status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          {STATUS_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </Select>

        <Input
          id="filter-date-from"
          label="From date"
          type="date"
          value={dateFrom}
          onChange={(e) => setDateFrom(e.target.value)}
        />

        <Input
          id="filter-date-to"
          label="To date"
          type="date"
          value={dateTo}
          onChange={(e) => setDateTo(e.target.value)}
        />

        <div className="flex items-end">
          <Button
            variant="secondary"
            className="w-full"
            disabled={!hasActiveFilters}
            onClick={() => {
              setSeverityFilter('')
              setAlertTypeFilter('')
              setStatusFilter('')
              setDateFrom('')
              setDateTo('')
            }}
          >
            Clear filters
          </Button>
        </div>
      </div>

      {/* Table */}
      <Table
        caption="Security alerts sorted by severity then recency"
        columns={columns}
        rows={sortedAlerts}
        getRowKey={(row) => row.id}
        loading={loading}
        dense
        onRowClick={handleOpenAlert}
        selectedKey={drawerOpen ? selectedAlertId : null}
        emptyMessage="No security alerts match the current filters."
      />

      {/* Signature Alert Investigation Drawer */}
      <AlertInvestigationDrawer
        alert={selectedAlert}
        open={drawerOpen && selectedAlert !== null}
        onClose={() => setDrawerOpen(false)}
        onStatusChange={handleStatusChange}
        updatingStatus={updatingStatus}
      />
    </PageShell>
  )
}
