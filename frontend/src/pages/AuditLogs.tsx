import { ChevronDown, ChevronLeft, ChevronRight, Download, RefreshCw } from 'lucide-react'
import { Fragment, useCallback, useEffect, useState } from 'react'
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
  SkeletonRows,
  Stat,
} from '../components/ui'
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
  const [expandedId, setExpandedId] = useState<number | null>(null)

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
      setEvents(response.data.events)
      setTotal(response.data.total)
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
    const load = async () => {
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
          setEvents(response.data.events)
          setTotal(response.data.total)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to query audit logs.').message)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin, appliedSearch, eventTypeFilter, appliedIp, outcomeFilter, dateFrom, dateTo, page])

  if (authLoading) {
    return (
      <PageShell
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and defense audit trail."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and defense audit trail."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Audit logs are restricted to administrators."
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
        title="Audit Logs"
        description="Searchable authentication, MFA, administrative, and defense audit trail."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Audit logs are restricted to administrators.`}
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

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const activeFilterCount = [
    appliedSearch,
    eventTypeFilter,
    outcomeFilter !== 'all' ? outcomeFilter : '',
    appliedIp,
    dateFrom,
    dateTo,
  ].filter(Boolean).length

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

  return (
    <PageShell
      title="Audit Logs"
      description="Search, filter, paginate, and expand rows to inspect sanitized metadata."
      actions={
        <>
          <Button
            variant="secondary"
            size="sm"
            leftIcon={<Download className="h-3.5 w-3.5" />}
            onClick={handleExportCsv}
            disabled={events.length === 0}
          >
            Export CSV
          </Button>
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void fetchAuditLogs()}
          >
            Refresh
          </Button>
        </>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchAuditLogs()} />}

      <div className="grid grid-cols-3 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 divide-x divide-line">
        <Stat label="Matching records" value={total} />
        <Stat label="Page" value={`${page + 1} / ${totalPages}`} className="pl-5" />
        <Stat label="Active filters" value={activeFilterCount} className="pl-5" />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          setPage(0)
          setAppliedSearch(searchInput.trim())
          setAppliedIp(sourceIpInput.trim())
        }}
        className="grid gap-3 rounded-[10px] border border-line bg-surface p-4 sm:grid-cols-2 lg:grid-cols-6"
      >
        <Input
          id="audit-search"
          label="Search"
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          placeholder="Event or details…"
        />
        <Select
          id="audit-event-type"
          label="Event type"
          value={eventTypeFilter}
          onChange={(e) => {
            setPage(0)
            setEventTypeFilter(e.target.value)
          }}
        >
          {EVENT_TYPE_OPTIONS.map((evt) => (
            <option key={evt || 'all'} value={evt}>
              {evt || 'All event types'}
            </option>
          ))}
        </Select>
        <Select
          id="audit-outcome"
          label="Result"
          value={outcomeFilter}
          onChange={(e) => {
            setPage(0)
            setOutcomeFilter(e.target.value as 'all' | 'success' | 'failure')
          }}
        >
          <option value="all">All results</option>
          <option value="success">Success</option>
          <option value="failure">Failed</option>
        </Select>
        <Input
          id="audit-ip"
          label="Source IP"
          mono
          value={sourceIpInput}
          onChange={(e) => setSourceIpInput(e.target.value)}
          placeholder="e.g. 203.0.113.50"
        />
        <Input
          id="audit-from"
          label="From date"
          type="date"
          value={dateFrom}
          onChange={(e) => {
            setPage(0)
            setDateFrom(e.target.value)
          }}
        />
        <Input
          id="audit-to"
          label="To date"
          type="date"
          value={dateTo}
          onChange={(e) => {
            setPage(0)
            setDateTo(e.target.value)
          }}
        />

        <div className="flex flex-wrap items-center gap-2 sm:col-span-2 lg:col-span-6">
          <Button type="submit" variant="primary" size="sm">
            Apply filters
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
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
          >
            Clear filters
          </Button>
        </div>
      </form>

      {/* Expandable audit log table */}
      <div className="overflow-hidden rounded-[10px] border border-line bg-surface">
        <div className="overflow-x-auto">
          <table className="min-w-full border-collapse text-left text-[13px]">
            <thead className="border-b border-line bg-surface-subtle/70 text-[12px] font-medium text-muted">
              <tr>
                <th scope="col" className="w-8 px-3 py-2.5" aria-label="Expand row" />
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">ID</th>
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">Time</th>
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">Event</th>
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">Account</th>
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">IP</th>
                <th scope="col" className="px-3 py-2.5 whitespace-nowrap">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {loading && events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-0">
                    <SkeletonRows rows={6} columns={6} />
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-[13px] text-muted">
                    No audit records match your current filters.
                  </td>
                </tr>
              ) : (
                events.map((ev) => {
                  const isExpanded = expandedId === ev.id
                  return (
                    <Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                        aria-expanded={isExpanded}
                        className={`cursor-pointer transition-colors duration-150 ease-out ${
                          isExpanded ? 'bg-accent-soft/60' : 'hover:bg-surface-subtle/60'
                        }`}
                      >
                        <td className="px-3 py-2 text-muted">
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-4 w-4" aria-hidden="true" />
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-[12px] text-muted tabular-nums">
                          #{ev.id}
                        </td>
                        <td className="px-3 py-2 text-[12px] text-muted whitespace-nowrap">
                          {formatTimestamp(ev.timestamp)}
                        </td>
                        <td className="px-3 py-2 font-mono text-[12px] font-medium text-fg whitespace-nowrap">
                          {ev.event_type}
                        </td>
                        <td className="px-3 py-2 font-mono text-[12px] text-muted whitespace-nowrap">
                          {ev.username ||
                            (ev.attempted_identifier
                              ? `unknown:${ev.attempted_identifier.slice(0, 8)}`
                              : '—')}
                        </td>
                        <td className="px-3 py-2 font-mono text-[12px] text-fg whitespace-nowrap">
                          {ev.source_ip || '—'}
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap">
                          <OutcomeBadge success={ev.success} />
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="bg-surface-subtle/40">
                          <td colSpan={7} className="px-6 py-4">
                            <div className="grid gap-4 md:grid-cols-2">
                              <dl className="space-y-1.5 text-[12px]">
                                <div className="flex gap-2">
                                  <dt className="w-24 shrink-0 text-muted">User agent</dt>
                                  <dd className="break-all text-fg">{ev.user_agent || '—'}</dd>
                                </div>
                                <div className="flex gap-2">
                                  <dt className="w-24 shrink-0 text-muted">Identifier hash</dt>
                                  <dd className="break-all font-mono text-fg">
                                    {ev.attempted_identifier || '—'}
                                  </dd>
                                </div>
                              </dl>
                              <div>
                                <p className="mb-1 text-[11px] font-medium text-muted">Metadata</p>
                                <pre className="max-h-48 overflow-x-auto rounded-[6px] border border-line bg-surface p-3 font-mono text-[12px] text-fg">
                                  {JSON.stringify(ev.details ?? {}, null, 2)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="flex items-center justify-between border-t border-line px-4 py-3 text-[12px] text-muted">
          <span className="tabular-nums">
            Showing {events.length} of {total} records
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={page <= 0}
              leftIcon={<ChevronLeft className="h-3.5 w-3.5" />}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              Previous
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={page + 1 >= totalPages}
              rightIcon={<ChevronRight className="h-3.5 w-3.5" />}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
            >
              Next
            </Button>
          </div>
        </div>
      </div>
    </PageShell>
  )
}
