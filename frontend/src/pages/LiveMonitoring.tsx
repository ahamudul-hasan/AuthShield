import { ArrowUp, Pause, Play, RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  Button,
  ErrorState,
  Input,
  LoadingState,
  OutcomeBadge,
  Select,
  SeverityBadge,
  Stat,
  StatusBadge,
  Table,
  type ColumnDef,
} from '../components/ui'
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
  const [pendingEvents, setPendingEvents] = useState<SecurityEvent[]>([])
  const [total, setTotal] = useState(0)
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null)
  const [highlightedKeys, setHighlightedKeys] = useState<Set<string | number>>(() => new Set())
  const seenIdsRef = useRef<Set<number> | null>(null)
  const highlightTimersRef = useRef<Map<number, number>>(new Map())

  const tableContainerRef = useRef<HTMLDivElement>(null)
  const [isScrolled, setIsScrolled] = useState(false)

  const [paused, setPaused] = useState(false)
  const [eventTypeFilter, setEventTypeFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'failure' | 'success'>('all')
  const [sourceIpInput, setSourceIpInput] = useState('')
  const [appliedIpFilter, setAppliedIpFilter] = useState('')

  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const markHighlighted = useCallback((id: number) => {
    setHighlightedKeys((prev) => {
      const next = new Set(prev)
      next.add(id)
      return next
    })
    const existing = highlightTimersRef.current.get(id)
    if (existing !== undefined) {
      window.clearTimeout(existing)
    }
    const timer = window.setTimeout(() => {
      highlightTimersRef.current.delete(id)
      setHighlightedKeys((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    }, 2000)
    highlightTimersRef.current.set(id, timer)
  }, [])

  useEffect(() => {
    const timers = highlightTimersRef.current
    return () => {
      timers.forEach((timer) => window.clearTimeout(timer))
      timers.clear()
    }
  }, [])

  useEffect(() => {
    const onScroll = () => {
      const el = tableContainerRef.current
      if (!el) {
        return
      }
      const rect = el.getBoundingClientRect()
      setIsScrolled(rect.top < 60)
    }
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  const matchesFilters = useCallback(
    (incoming: SecurityEvent) => {
      if (eventTypeFilter && incoming.event_type !== eventTypeFilter) {
        return false
      }
      if (appliedIpFilter && incoming.source_ip !== appliedIpFilter) {
        return false
      }
      if (outcomeFilter === 'failure' && incoming.success !== false) {
        return false
      }
      if (outcomeFilter === 'success' && incoming.success !== true) {
        return false
      }
      return true
    },
    [eventTypeFilter, appliedIpFilter, outcomeFilter],
  )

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
          for (const item of incoming) {
            if (!seenIdsRef.current.has(item.id)) {
              markHighlighted(item.id)
            }
          }
        }
        seenIdsRef.current = new Set(incoming.map((item) => item.id))
        setEvents(incoming)
        setPendingEvents([])
        setTotal(response.data.total)
        setLastUpdatedAt(response.data.server_time ?? new Date().toISOString())
        setErrorMsg(null)
      } catch (err) {
        setErrorMsg(extractApiError(err, 'Failed to load live security events.').message)
      } finally {
        if (manual) {
          setLoading(false)
        }
      }
    },
    [eventTypeFilter, outcomeFilter, appliedIpFilter, markHighlighted],
  )

  const handleLiveEvent = useCallback(
    (incoming: SecurityEvent) => {
      if (!matchesFilters(incoming)) {
        return
      }
      if (incoming.id != null && seenIdsRef.current?.has(incoming.id)) {
        return
      }
      if (incoming.id != null) {
        seenIdsRef.current?.add(incoming.id)
      }
      setTotal((prev) => prev + 1)
      setLastUpdatedAt(incoming.timestamp ?? new Date().toISOString())

      if (isScrolled) {
        setPendingEvents((prev) => [incoming, ...prev])
        return
      }

      setEvents((prev) => [incoming, ...prev].slice(0, 50))
      if (incoming.id != null) {
        markHighlighted(incoming.id)
      }
    },
    [matchesFilters, isScrolled, markHighlighted],
  )

  const socketStatus = useSecuritySocket({
    enabled: isAdmin && !paused,
    onEvent: handleLiveEvent,
    onReconnectSync: () => {
      void fetchEvents(false)
    },
  })

  // Initial load on mount / filter change
  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false
    const load = async () => {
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
        if (!cancelled) {
          const incoming = response.data.events
          seenIdsRef.current = new Set(incoming.map((item) => item.id))
          setEvents(incoming)
          setPendingEvents([])
          setTotal(response.data.total)
          setLastUpdatedAt(response.data.server_time ?? new Date().toISOString())
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load live security events.').message)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin, eventTypeFilter, outcomeFilter, appliedIpFilter])

  // Fallback polling ONLY when WebSocket is not connected (avoids burning API rate limits)
  useEffect(() => {
    if (!isAdmin || paused || socketStatus === 'connected') {
      return
    }
    const timer = window.setInterval(() => {
      void fetchEvents(false)
    }, 10000)
    return () => window.clearInterval(timer)
  }, [isAdmin, paused, socketStatus, fetchEvents])

  const flushPendingEvents = () => {
    if (pendingEvents.length === 0) {
      return
    }
    const queued = [...pendingEvents]
    setPendingEvents([])
    setEvents((prev) => {
      const existing = new Set(prev.map((item) => item.id))
      const fresh = queued.filter((item) => !existing.has(item.id))
      fresh.forEach((item) => {
        if (item.id != null) {
          markHighlighted(item.id)
        }
      })
      return [...fresh, ...prev].slice(0, 50)
    })
    tableContainerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  if (authLoading) {
    return (
      <PageShell
        title="Live Monitoring"
        description="Real-time stream of authentication and defense events."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Live Monitoring"
        description="Real-time stream of authentication and defense events."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Live event monitoring is restricted to administrators."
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
        title="Live Monitoring"
        description="Real-time stream of authentication and defense events."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Live event monitoring is restricted to administrators.`}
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

  const failureCount = events.filter((e) => e.success === false).length
  const successCount = events.filter((e) => e.success === true).length
  const linkedAlertCount = events.filter((e) => Boolean(e.related_alert)).length

  const feedStatusBadge = paused ? (
    <StatusBadge label="Paused" tone="neutral" icon="clock" />
  ) : socketStatus === 'connected' ? (
    <StatusBadge label="Live" tone="success" icon="dot" />
  ) : socketStatus === 'reconnecting' ? (
    <StatusBadge label="Reconnecting" tone="medium" icon="clock" />
  ) : (
    <StatusBadge label="Polling" tone="accent" icon="clock" />
  )

  const columns: ColumnDef<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Time',
      render: (event) => (
        <span className="text-[12px] text-muted">{formatTimestamp(event.timestamp)}</span>
      ),
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (event) => (
        <span className="font-mono text-[12px] font-medium text-fg">{event.event_type}</span>
      ),
    },
    {
      key: 'account',
      header: 'Account',
      render: (event) => (
        <span className="font-mono text-[12px] text-muted">
          {event.username ||
            (event.attempted_identifier
              ? `unknown:${event.attempted_identifier.slice(0, 8)}`
              : '—')}
        </span>
      ),
    },
    {
      key: 'source_ip',
      header: 'IP',
      render: (event) => (
        <span className="font-mono text-[12px] text-fg">{event.source_ip || '—'}</span>
      ),
    },
    {
      key: 'outcome',
      header: 'Result',
      render: (event) => <OutcomeBadge success={event.success} />,
    },
    {
      key: 'related_alert',
      header: 'Related alert',
      render: (event) =>
        event.related_alert ? (
          <Link to="/alerts" className="inline-flex items-center gap-1.5 hover:opacity-85">
            <SeverityBadge severity={event.related_alert.severity} />
            <span className="font-mono text-[12px] text-accent">#{event.related_alert.id}</span>
          </Link>
        ) : (
          <span className="text-[12px] text-muted">—</span>
        ),
    },
  ]

  return (
    <PageShell
      title="Live Monitoring"
      description={
        lastUpdatedAt
          ? `Last update ${formatTimestamp(lastUpdatedAt)}`
          : 'Connecting to live security event stream…'
      }
      actions={
        <>
          {feedStatusBadge}
          <Button
            variant={paused ? 'primary' : 'secondary'}
            size="sm"
            leftIcon={paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            onClick={() => setPaused((prev) => !prev)}
          >
            {paused ? 'Resume' : 'Pause'}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void fetchEvents(true)}
          >
            Refresh
          </Button>
        </>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchEvents(true)} />}

      <div className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 lg:grid-cols-4 lg:divide-x lg:divide-line">
        <Stat label="Matching events" value={total} />
        <Stat
          label="Failures in feed"
          value={failureCount}
          tone={failureCount > 0 ? 'critical' : 'default'}
          className="lg:pl-5"
        />
        <Stat
          label="Successes in feed"
          value={successCount}
          tone="success"
          className="lg:pl-5"
        />
        <Stat
          label="Linked alerts"
          value={linkedAlertCount}
          tone={linkedAlertCount > 0 ? 'medium' : 'default'}
          className="lg:pl-5"
        />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          setAppliedIpFilter(sourceIpInput.trim())
        }}
        className="grid gap-3 rounded-[10px] border border-line bg-surface p-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Select
          id="live-event-type"
          label="Event type"
          value={eventTypeFilter}
          onChange={(e) => setEventTypeFilter(e.target.value)}
        >
          {EVENT_TYPE_OPTIONS.map((evt) => (
            <option key={evt || 'all'} value={evt}>
              {evt || 'All event types'}
            </option>
          ))}
        </Select>

        <Select
          id="live-outcome"
          label="Result"
          value={outcomeFilter}
          onChange={(e) => setOutcomeFilter(e.target.value as 'all' | 'failure' | 'success')}
        >
          <option value="all">All results</option>
          <option value="failure">Failures only</option>
          <option value="success">Successes only</option>
        </Select>

        <Input
          id="live-ip"
          label="Source IP"
          mono
          value={sourceIpInput}
          onChange={(e) => setSourceIpInput(e.target.value)}
          placeholder="e.g. 203.0.113.50"
        />

        <div className="flex items-end gap-2">
          <Button type="submit" variant="primary" className="flex-1">
            Apply
          </Button>
          <Button
            type="button"
            variant="secondary"
            onClick={() => {
              setEventTypeFilter('')
              setOutcomeFilter('all')
              setSourceIpInput('')
              setAppliedIpFilter('')
            }}
          >
            Reset
          </Button>
        </div>
      </form>

      {pendingEvents.length > 0 && (
        <div className="sticky top-16 z-10 flex justify-center">
          <Button
            variant="primary"
            size="sm"
            leftIcon={<ArrowUp className="h-3.5 w-3.5" />}
            onClick={flushPendingEvents}
            className="shadow-[var(--shadow-overlay)]"
          >
            {pendingEvents.length} new {pendingEvents.length === 1 ? 'event' : 'events'}
          </Button>
        </div>
      )}

      <div ref={tableContainerRef}>
        <Table
          caption="Live authentication and security event feed"
          columns={columns}
          rows={events}
          getRowKey={(row) => row.id}
          loading={loading && events.length === 0}
          dense
          highlightedKeys={highlightedKeys}
          emptyMessage="No security events match your current filters."
        />
      </div>
    </PageShell>
  )
}
