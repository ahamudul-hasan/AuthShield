import {
  Activity,
  Bell,
  CheckCircle2,
  Pause,
  Play,
  Radio,
  RefreshCw,
  XCircle,
} from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { useSecuritySocket } from '../hooks/useSecuritySocket'
import { adminApi, extractApiError } from '../services/api'
import type { SecurityEvent } from '../types'

const EVENT_TYPE_OPTIONS = [
  '',
  'LOGIN_FAILURE',
  'LOGIN_SUCCESS',
  'LOGIN_BLOCKED',
  'ACCOUNT_LOCKED',
  'MFA_FAILURE',
  'MFA_SUCCESS',
  'RATE_LIMITED',
  'IP_BLOCKED',
  'IP_UNBLOCKED',
  'USER_REGISTERED',
  'PASSWORD_RESET_REQUESTED',
  'PASSWORD_RESET_COMPLETED',
  'ADMIN_ACTION',
]

const POLL_INTERVAL_OPTIONS = [
  { label: '2s', ms: 2000 },
  { label: '5s', ms: 5000 },
  { label: '10s', ms: 10000 },
]

const ALERT_BADGE_CLASSES: Record<string, string> = {
  CRITICAL: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
}

function formatTimestamp(value: string | null): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function LiveMonitoring() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [total, setTotal] = useState(0)
  const [lastPolledAt, setLastPolledAt] = useState<string | null>(null)
  const [newEventIds, setNewEventIds] = useState<Set<number>>(() => new Set())
  const seenIdsRef = useRef<Set<number> | null>(null)

  const [pollingEnabled, setPollingEnabled] = useState(true)
  const [pollIntervalMs, setPollIntervalMs] = useState(3000)
  const [eventTypeFilter, setEventTypeFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'failure' | 'success'>('all')
  const [sourceIpInput, setSourceIpInput] = useState('')
  const [appliedIpFilter, setAppliedIpFilter] = useState('')

  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const fetchEvents = useCallback(
    async (manual = false) => {
      if (manual) {
        setLoading(true)
      }
      try {
        const successParam =
          outcomeFilter === 'failure'
            ? false
            : outcomeFilter === 'success'
              ? true
              : undefined

        const response = await adminApi.listEvents({
          event_type: eventTypeFilter || undefined,
          source_ip: appliedIpFilter || undefined,
          success: successParam,
          limit: 50,
        })
        const incoming = response.data.events
        if (seenIdsRef.current !== null) {
          const fresh = new Set<number>()
          for (const item of incoming) {
            if (!seenIdsRef.current.has(item.id)) {
              fresh.add(item.id)
            }
          }
          setNewEventIds(fresh)
        }
        seenIdsRef.current = new Set(incoming.map((item) => item.id))
        setEvents(incoming)
        setTotal(response.data.total)
        setLastPolledAt(response.data.server_time ?? new Date().toISOString())
        setErrorMsg(null)
      } catch (err) {
        setErrorMsg(extractApiError(err, 'Failed to poll live security events.').message)
      } finally {
        if (manual) {
          setLoading(false)
        }
      }
    },
    [eventTypeFilter, outcomeFilter, appliedIpFilter],
  )

  const handleLiveEvent = useCallback(
    (incoming: SecurityEvent) => {
      if (eventTypeFilter && incoming.event_type !== eventTypeFilter) {
        return
      }
      if (appliedIpFilter && incoming.source_ip !== appliedIpFilter) {
        return
      }
      if (outcomeFilter === 'failure' && incoming.success !== false) {
        return
      }
      if (outcomeFilter === 'success' && incoming.success !== true) {
        return
      }

      setEvents((prev) => {
        if (incoming.id != null && prev.some((item) => item.id === incoming.id)) {
          return prev
        }
        return [incoming, ...prev].slice(0, 50)
      })
      if (incoming.id != null) {
        seenIdsRef.current?.add(incoming.id)
        setNewEventIds((prev) => new Set(prev).add(incoming.id))
      }
      setTotal((prev) => prev + 1)
      setLastPolledAt(incoming.timestamp ?? new Date().toISOString())
    },
    [eventTypeFilter, appliedIpFilter, outcomeFilter],
  )

  const handleReconnectSync = useCallback(() => {
    void fetchEvents(false)
  }, [fetchEvents])

  const socketStatus = useSecuritySocket({
    enabled: isAdmin && pollingEnabled,
    onEvent: handleLiveEvent,
    onReconnectSync: handleReconnectSync,
  })

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const pollOnce = async () => {
      if (!cancelled) {
        await fetchEvents(false)
      }
    }

    void pollOnce()
    if (!pollingEnabled) {
      return () => {
        cancelled = true
      }
    }

    // Keep REST polling active as fallback (and slower periodic sync when WebSocket is connected)
    const effectiveInterval = socketStatus === 'connected' ? Math.max(pollIntervalMs, 15000) : pollIntervalMs
    const timer = window.setInterval(() => {
      void pollOnce()
    }, effectiveInterval)

    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [isAdmin, pollingEnabled, pollIntervalMs, socketStatus, fetchEvents])

  if (authLoading) {
    return (
      <PageShell
        title="Live Monitoring"
        description="Real-time security event feed via REST API polling."
        badge="Step 6.5"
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
        title="Live Monitoring"
        description="Real-time security event feed via REST API polling."
        badge="Step 6.5"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            Live event monitoring streams data from <code className="text-indigo-300">/api/events</code>.
            Please sign in with an administrator account to observe incoming activity.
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
        title="Live Monitoring"
        description="Real-time security event feed via REST API polling."
        badge="Step 6.5"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Live event monitoring is restricted to administrators.`}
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

  const failureCount = events.filter((e) => e.success === false).length
  const successCount = events.filter((e) => e.success === true).length
  const linkedAlertCount = events.filter((e) => Boolean(e.related_alert)).length

  const columns: TableColumn<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      render: (event) => (
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-300">{formatTimestamp(event.timestamp)}</span>
          {newEventIds.has(event.id) && (
            <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-indigo-300">
              NEW
            </span>
          )}
        </div>
      ),
    },
    {
      key: 'event_type',
      header: 'Event Type',
      render: (event) => (
        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-indigo-300">
          {event.event_type}
        </span>
      ),
    },
    {
      key: 'account',
      header: 'Account / Identifier',
      render: (event) => (
        <span className="font-mono text-xs text-slate-200">
          {event.username ||
            (event.attempted_identifier
              ? `unknown:${event.attempted_identifier.slice(0, 8)}`
              : '—')}
        </span>
      ),
    },
    {
      key: 'source_ip',
      header: 'Source IP',
      render: (event) => (
        <span className="font-mono text-xs text-slate-300">{event.source_ip || '—'}</span>
      ),
    },
    {
      key: 'outcome',
      header: 'Outcome',
      render: (event) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            event.success === true
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : event.success === false
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {event.success === true ? 'SUCCESS' : event.success === false ? 'FAILURE' : 'INFO'}
        </span>
      ),
    },
    {
      key: 'related_alert',
      header: 'Related Alert',
      render: (event) =>
        event.related_alert ? (
          <Link
            to="/alerts"
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition hover:opacity-80 ${
              ALERT_BADGE_CLASSES[event.related_alert.severity] ??
              'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            <span>#{event.related_alert.id}</span>
            <span>•</span>
            <span>{event.related_alert.alert_type}</span>
          </Link>
        ) : (
          <span className="text-xs text-slate-500">—</span>
        ),
    },
  ]

  return (
    <PageShell
      title="Live Monitoring"
      description={
        lastPolledAt
          ? `${
              !pollingEnabled
                ? 'Live updates paused'
                : socketStatus === 'connected'
                  ? 'WebSocket connected (live push + REST fallback)'
                  : `REST polling fallback (${pollIntervalMs / 1000}s)`
            } • Last update ${formatTimestamp(lastPolledAt)}`
          : 'Connecting to live security event stream...'
      }
      badge={
        !pollingEnabled
          ? 'Paused'
          : socketStatus === 'connected'
            ? 'WebSocket Live'
            : 'REST Fallback'
      }
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setPollingEnabled((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              pollingEnabled
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                : 'border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {pollingEnabled ? (
              <>
                <Pause className="h-3.5 w-3.5" />
                <span>Pause Feed</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" />
                <span>Resume Feed</span>
              </>
            )}
          </button>

          <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5">
            {POLL_INTERVAL_OPTIONS.map((option) => (
              <button
                key={option.ms}
                type="button"
                onClick={() => setPollIntervalMs(option.ms)}
                className={`rounded-md px-2 py-1 text-xs font-medium transition ${
                  pollIntervalMs === option.ms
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
            onClick={() => void fetchEvents(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      }
    >
      {errorMsg && <AlertBanner variant="error" title="Polling Error" message={errorMsg} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Matching Events"
          value={total}
          hint="Total matching records in DB"
          icon={<Radio className="h-4 w-4" />}
        />
        <StatCard
          label="Failures (Feed)"
          value={failureCount}
          hint="Latest 50 polled events"
          tone={failureCount > 0 ? 'danger' : 'default'}
          icon={<XCircle className="h-4 w-4" />}
        />
        <StatCard
          label="Successes (Feed)"
          value={successCount}
          hint="Latest 50 polled events"
          tone="success"
          icon={<CheckCircle2 className="h-4 w-4" />}
        />
        <StatCard
          label="Linked Alerts"
          value={linkedAlertCount}
          hint="Events correlated to alerts"
          tone={linkedAlertCount > 0 ? 'warning' : 'default'}
          icon={<Bell className="h-4 w-4" />}
        />
      </div>

      <div className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
        <div className="space-y-1">
          <label htmlFor="live-event-type" className="block text-xs font-medium text-slate-400">
            Event Type
          </label>
          <select
            id="live-event-type"
            value={eventTypeFilter}
            onChange={(e) => setEventTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            {EVENT_TYPE_OPTIONS.map((opt) => (
              <option key={opt || 'all'} value={opt}>
                {opt || 'All event types'}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="live-outcome" className="block text-xs font-medium text-slate-400">
            Outcome
          </label>
          <select
            id="live-outcome"
            value={outcomeFilter}
            onChange={(e) =>
              setOutcomeFilter(e.target.value as 'all' | 'failure' | 'success')
            }
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="all">All outcomes</option>
            <option value="failure">Failures only</option>
            <option value="success">Successes only</option>
          </select>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault()
            setAppliedIpFilter(sourceIpInput.trim())
          }}
          className="flex flex-wrap items-end gap-2"
        >
          <div className="space-y-1">
            <label htmlFor="live-source-ip" className="block text-xs font-medium text-slate-400">
              Source IP
            </label>
            <input
              id="live-source-ip"
              type="text"
              value={sourceIpInput}
              onChange={(e) => setSourceIpInput(e.target.value)}
              placeholder="e.g. 203.0.113.50"
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
          >
            Filter IP
          </button>
          {(eventTypeFilter || outcomeFilter !== 'all' || appliedIpFilter) && (
            <button
              type="button"
              onClick={() => {
                setEventTypeFilter('')
                setOutcomeFilter('all')
                setSourceIpInput('')
                setAppliedIpFilter('')
              }}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
            >
              Reset
            </button>
          )}
        </form>
      </div>

      <div className="space-y-2">
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <Activity className="h-3.5 w-3.5 text-indigo-400" />
          <span>Showing newest {events.length} security event(s)</span>
        </div>
        <DataTable
          columns={columns}
          rows={events}
          getRowKey={(event) => event.id}
          emptyMessage="No security events match the active filters."
        />
      </div>
    </PageShell>
  )
}
