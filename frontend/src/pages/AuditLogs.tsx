import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  FileText,
  RefreshCw,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { adminApi, extractApiError } from '../services/api'
import type { SecurityEvent } from '../types'

const PAGE_SIZE = 25

const EVENT_TYPE_OPTIONS = [
  '',
  'LOGIN_SUCCESS',
  'LOGIN_FAILURE',
  'LOGIN_BLOCKED',
  'ACCOUNT_LOCKED',
  'MFA_SUCCESS',
  'MFA_FAILURE',
  'MFA_ENABLED',
  'MFA_DISABLED',
  'RECOVERY_CODE_USED',
  'USER_REGISTERED',
  'PASSWORD_CHANGED',
  'PASSWORD_RESET_REQUESTED',
  'PASSWORD_RESET_COMPLETED',
  'SESSION_CREATED',
  'SESSION_REVOKED',
  'RATE_LIMITED',
  'IP_BLOCKED',
  'IP_UNBLOCKED',
  'ADMIN_ACTION',
]

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function downloadBlob(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.click()
  URL.revokeObjectURL(url)
}

export function AuditLogs() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(0)
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null)

  const [searchInput, setSearchInput] = useState('')
  const [appliedSearch, setAppliedSearch] = useState('')
  const [eventTypeFilter, setEventTypeFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'success' | 'failure'>('all')
  const [sourceIpInput, setSourceIpInput] = useState('')
  const [appliedIp, setAppliedIp] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')

  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const fetchAuditLogs = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const successParam =
        outcomeFilter === 'success' ? true : outcomeFilter === 'failure' ? false : undefined

      const response = await adminApi.listEvents({
        search: appliedSearch || undefined,
        event_type: eventTypeFilter || undefined,
        source_ip: appliedIp || undefined,
        success: successParam,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      })
      const incoming = response.data.events
      setEvents(incoming)
      setTotal(response.data.total)
      setSelectedEvent((prev) =>
        prev ? (incoming.find((item) => item.id === prev.id) ?? incoming[0] ?? null) : (incoming[0] ?? null),
      )
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to query audit logs.').message)
    } finally {
      setLoading(false)
    }
  }, [appliedSearch, eventTypeFilter, appliedIp, outcomeFilter, dateFrom, dateTo, page])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const successParam =
          outcomeFilter === 'success' ? true : outcomeFilter === 'failure' ? false : undefined
        const response = await adminApi.listEvents({
          search: appliedSearch || undefined,
          event_type: eventTypeFilter || undefined,
          source_ip: appliedIp || undefined,
          success: successParam,
          date_from: dateFrom || undefined,
          date_to: dateTo || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        })
        if (!cancelled) {
          const incoming = response.data.events
          setEvents(incoming)
          setTotal(response.data.total)
          setSelectedEvent((prev) =>
            prev
              ? (incoming.find((item) => item.id === prev.id) ?? incoming[0] ?? null)
              : (incoming[0] ?? null),
          )
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to query audit logs.').message)
        }
      }
    }

    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [isAdmin, appliedSearch, eventTypeFilter, appliedIp, outcomeFilter, dateFrom, dateTo, page])

  if (authLoading) {
    return (
      <PageShell
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and automated defense audit trail."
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
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and automated defense audit trail."
        badge="Step 6.9"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            Audit logs are served from <code className="text-indigo-300">/api/events</code> and
            require administrator authorization.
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
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and automated defense audit trail."
        badge="Step 6.9"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Audit logs are restricted to administrators.`}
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

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const hasFilters = Boolean(
    appliedSearch || eventTypeFilter || outcomeFilter !== 'all' || appliedIp || dateFrom || dateTo,
  )

  const handleExportCsv = () => {
    const header = ['id', 'timestamp', 'event_type', 'username', 'source_ip', 'success']
    const rows = events.map((ev) => [
      ev.id,
      ev.timestamp ?? '',
      ev.event_type,
      ev.username ?? '',
      ev.source_ip ?? '',
      ev.success === null ? '' : String(ev.success),
    ])
    const csv = [header, ...rows]
      .map((line) => line.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(','))
      .join('\n')
    downloadBlob('authshield_audit_logs.csv', csv, 'text/csv;charset=utf-8')
  }

  const columns: TableColumn<SecurityEvent>[] = [
    {
      key: 'id',
      header: 'ID',
      render: (ev) => <span className="font-mono text-xs text-slate-400">#{ev.id}</span>,
    },
    {
      key: 'timestamp',
      header: 'Timestamp',
      render: (ev) => <span className="text-xs text-slate-300">{formatTimestamp(ev.timestamp)}</span>,
    },
    {
      key: 'event_type',
      header: 'Event Type',
      render: (ev) => (
        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-indigo-300">
          {ev.event_type}
        </span>
      ),
    },
    {
      key: 'username',
      header: 'Account / Identifier',
      render: (ev) => (
        <span className="font-mono text-xs text-slate-200">
          {ev.username ||
            (ev.attempted_identifier ? `unknown:${ev.attempted_identifier.slice(0, 8)}` : '—')}
        </span>
      ),
    },
    {
      key: 'source_ip',
      header: 'IP Address',
      render: (ev) => <span className="font-mono text-xs text-slate-300">{ev.source_ip || '—'}</span>,
    },
    {
      key: 'success',
      header: 'Outcome',
      render: (ev) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            ev.success === true
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : ev.success === false
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {ev.success === true ? 'SUCCESS' : ev.success === false ? 'FAILURE' : 'INFO'}
        </span>
      ),
    },
    {
      key: 'inspect',
      header: 'Metadata',
      render: (ev) => (
        <button
          type="button"
          onClick={() => setSelectedEvent(ev)}
          className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium ${
            selectedEvent?.id === ev.id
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

  return (
    <PageShell
      title="Audit Logs"
      description="Search and filter immutable authentication, MFA, administrative, and defensive response events."
      badge="Step 6.9"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={events.length === 0}
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            disabled={events.length === 0}
            onClick={() =>
              downloadBlob(
                'authshield_audit_logs.json',
                JSON.stringify(events, null, 2),
                'application/json',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchAuditLogs()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      }
    >
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}

      <div className="grid gap-4 sm:grid-cols-3">
        <StatCard
          label="Matching Records"
          value={total}
          hint="Total rows matching query"
          icon={<FileText className="h-4 w-4" />}
        />
        <StatCard
          label="Current Page"
          value={`${page + 1} / ${totalPages}`}
          hint={`${events.length} record(s) displayed`}
        />
        <StatCard
          label="Active Filters"
          value={hasFilters ? 'Filtered' : 'All Records'}
          hint="PostgreSQL indexed query"
        />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          setPage(0)
          setAppliedSearch(searchInput.trim())
          setAppliedIp(sourceIpInput.trim())
        }}
        className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-2 lg:grid-cols-6"
      >
        <div className="space-y-1 lg:col-span-2">
          <label htmlFor="audit-search" className="block text-xs font-medium text-slate-400">
            Search (Username, Event, or IP)
          </label>
          <input
            id="audit-search"
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search audit records..."
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="audit-event-type" className="block text-xs font-medium text-slate-400">
            Event Type
          </label>
          <select
            id="audit-event-type"
            value={eventTypeFilter}
            onChange={(e) => {
              setPage(0)
              setEventTypeFilter(e.target.value)
            }}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            {EVENT_TYPE_OPTIONS.map((opt) => (
              <option key={opt || 'all'} value={opt}>
                {opt || 'All event types'}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="audit-outcome" className="block text-xs font-medium text-slate-400">
            Outcome
          </label>
          <select
            id="audit-outcome"
            value={outcomeFilter}
            onChange={(e) => {
              setPage(0)
              setOutcomeFilter(e.target.value as 'all' | 'success' | 'failure')
            }}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="all">All outcomes</option>
            <option value="success">Success only</option>
            <option value="failure">Failure only</option>
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="audit-date-from" className="block text-xs font-medium text-slate-400">
            From Date
          </label>
          <input
            id="audit-date-from"
            type="date"
            value={dateFrom}
            onChange={(e) => {
              setPage(0)
              setDateFrom(e.target.value)
            }}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="audit-date-to" className="block text-xs font-medium text-slate-400">
            To Date
          </label>
          <input
            id="audit-date-to"
            type="date"
            value={dateTo}
            onChange={(e) => {
              setPage(0)
              setDateTo(e.target.value)
            }}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1 lg:col-span-2">
          <label htmlFor="audit-source-ip" className="block text-xs font-medium text-slate-400">
            Exact Source IP
          </label>
          <input
            id="audit-source-ip"
            type="text"
            value={sourceIpInput}
            onChange={(e) => setSourceIpInput(e.target.value)}
            placeholder="e.g. 203.0.113.50"
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="flex items-end gap-2 lg:col-span-4">
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
          >
            Apply Search
          </button>
          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setPage(0)
                setSearchInput('')
                setAppliedSearch('')
                setEventTypeFilter('')
                setOutcomeFilter('all')
                setSourceIpInput('')
                setAppliedIp('')
                setDateFrom('')
                setDateTo('')
              }}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
            >
              Clear Filters
            </button>
          )}
        </div>
      </form>

      <DataTable
        columns={columns}
        rows={events}
        getRowKey={(row) => row.id}
        emptyMessage="No audit records match the current search and filters."
      />

      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>
          Showing {events.length === 0 ? 0 : page * PAGE_SIZE + 1}–
          {page * PAGE_SIZE + events.length} of {total}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={page === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            <span>Prev</span>
          </button>
          <button
            type="button"
            disabled={page + 1 >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 hover:bg-slate-800 disabled:opacity-40"
          >
            <span>Next</span>
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {selectedEvent && (
        <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/70 p-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <h2 className="text-sm font-semibold text-white">
              Audit Event #{selectedEvent.id} — {selectedEvent.event_type}
            </h2>
            <span className="text-xs text-slate-400">
              {formatTimestamp(selectedEvent.timestamp)}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            User-Agent: <code className="text-slate-200">{selectedEvent.user_agent || '—'}</code>
          </p>
          <pre className="max-h-56 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-indigo-200">
            {JSON.stringify(selectedEvent.details ?? {}, null, 2)}
          </pre>
        </section>
      )}
    </PageShell>
  )
}
