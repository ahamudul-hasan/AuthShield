import {
  Ban,
  Bell,
  Eye,
  Globe,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Users,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { adminApi, dashboardApi, defenseApi, extractApiError } from '../services/api'
import type { IpAnalysisEntry, SecurityEvent } from '../types'

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  HIGH: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  MEDIUM: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  LOW: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function IPAnalysis() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [ips, setIps] = useState<IpAnalysisEntry[]>([])
  const [total, setTotal] = useState(0)
  const [selectedIp, setSelectedIp] = useState<IpAnalysisEntry | null>(null)
  const [ipEvents, setIpEvents] = useState<SecurityEvent[]>([])
  const [eventsTotal, setEventsTotal] = useState(0)
  const [eventsLoading, setEventsLoading] = useState(false)

  const [ipInput, setIpInput] = useState('')
  const [appliedIp, setAppliedIp] = useState('')
  const [onlyBlocked, setOnlyBlocked] = useState(false)

  const [loading, setLoading] = useState(false)
  const [reversingId, setReversingId] = useState<number | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [actionMsg, setActionMsg] = useState<string | null>(null)

  const fetchIpAnalysis = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await dashboardApi.getIpAnalysis({
        ip: appliedIp || undefined,
        only_blocked: onlyBlocked || undefined,
        limit: 50,
      })
      const incoming = response.data.ips
      setIps(incoming)
      setTotal(response.data.total)
      setSelectedIp((prev) => {
        if (!incoming.length) {
          return null
        }
        if (prev) {
          return incoming.find((item) => item.source_ip === prev.source_ip) ?? incoming[0]
        }
        return incoming[0]
      })
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load IP analysis data.').message)
    } finally {
      setLoading(false)
    }
  }, [appliedIp, onlyBlocked])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const response = await dashboardApi.getIpAnalysis({
          ip: appliedIp || undefined,
          only_blocked: onlyBlocked || undefined,
          limit: 50,
        })
        if (!cancelled) {
          const incoming = response.data.ips
          setIps(incoming)
          setTotal(response.data.total)
          setSelectedIp((prev) => {
            if (!incoming.length) {
              return null
            }
            if (prev) {
              return incoming.find((item) => item.source_ip === prev.source_ip) ?? incoming[0]
            }
            return incoming[0]
          })
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load IP analysis data.').message)
        }
      }
    }

    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [isAdmin, appliedIp, onlyBlocked])

  const selectedSourceIp = selectedIp?.source_ip ?? null

  useEffect(() => {
    if (!isAdmin || !selectedSourceIp) {
      return
    }
    let cancelled = false

    const loadEventsForIp = async () => {
      try {
        const response = await adminApi.listEvents({
          source_ip: selectedSourceIp,
          limit: 25,
        })
        if (!cancelled) {
          setIpEvents(response.data.events)
          setEventsTotal(response.data.total)
        }
      } catch {
        if (!cancelled) {
          setIpEvents([])
          setEventsTotal(0)
        }
      }
    }

    void loadEventsForIp()
    return () => {
      cancelled = true
    }
  }, [isAdmin, selectedSourceIp])

  const refreshSelectedEvents = async (sourceIp: string) => {
    setEventsLoading(true)
    try {
      const response = await adminApi.listEvents({ source_ip: sourceIp, limit: 25 })
      setIpEvents(response.data.events)
      setEventsTotal(response.data.total)
    } finally {
      setEventsLoading(false)
    }
  }

  const handleReverseBlock = async (actionId: number, sourceIp: string) => {
    setReversingId(actionId)
    setErrorMsg(null)
    setActionMsg(null)
    try {
      await defenseApi.reverseAction(actionId, 'Reversed via IP Analysis console')
      setActionMsg(`Temporary block #${actionId} for ${sourceIp} has been reversed.`)
      await fetchIpAnalysis()
      await refreshSelectedEvents(sourceIp)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to reverse IP block.').message)
    } finally {
      setReversingId(null)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="IP Analysis & Defense"
        description="Authentication activity, targeted accounts, related alerts, and active blocks grouped by source IP."
        badge="Step 6.7"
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
        title="IP Analysis & Defense"
        description="Authentication activity, targeted accounts, related alerts, and active blocks grouped by source IP."
        badge="Step 6.7"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            Source IP analytics and automated defense controls are protected under{' '}
            <code className="text-indigo-300">/api/dashboard/ip-analysis</code>. Please sign in
            with an administrator account.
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
        title="IP Analysis & Defense"
        description="Authentication activity, targeted accounts, related alerts, and active blocks grouped by source IP."
        badge="Step 6.7"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). IP analysis and block controls are restricted to administrators.`}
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

  const blockedCount = ips.filter((item) => item.is_blocked).length
  const throttledCount = ips.filter((item) => item.is_throttled).length
  const withAlertsCount = ips.filter((item) => item.related_alerts_count > 0).length

  const ipColumns: TableColumn<IpAnalysisEntry>[] = [
    {
      key: 'source_ip',
      header: 'IP Address',
      render: (row) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs font-medium text-white">{row.source_ip}</span>
          {row.is_shared_or_allowlisted && (
            <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] text-sky-300">
              Protected
            </span>
          )}
        </div>
      ),
    },
    {
      key: 'failed_attempts',
      header: 'Failed Attempts',
      render: (row) => (
        <span className="font-semibold text-rose-300">
          {row.failed_attempts}{' '}
          <span className="text-xs font-normal text-slate-500">({row.total_events} total)</span>
        </span>
      ),
    },
    {
      key: 'targeted_accounts',
      header: 'Targeted Accounts',
      render: (row) => <span className="text-slate-200">{row.targeted_accounts}</span>,
    },
    {
      key: 'most_recent_activity',
      header: 'Most Recent Activity',
      render: (row) => (
        <span className="text-xs text-slate-400">
          {formatTimestamp(row.most_recent_activity)}
        </span>
      ),
    },
    {
      key: 'related_alerts',
      header: 'Related Alerts',
      render: (row) =>
        row.related_alerts_count > 0 ? (
          <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-medium text-amber-300">
            {row.related_alerts_count} alert(s)
          </span>
        ) : (
          <span className="text-xs text-slate-500">0</span>
        ),
    },
    {
      key: 'block_status',
      header: 'Configured Block',
      render: (row) =>
        row.is_blocked ? (
          <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-medium text-rose-300">
            Block Active
          </span>
        ) : row.is_throttled ? (
          <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-300">
            Throttled
          </span>
        ) : (
          <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-[11px] text-slate-300">
            None
          </span>
        ),
    },
    {
      key: 'inspect',
      header: 'Details',
      render: (row) => (
        <button
          type="button"
          onClick={() => setSelectedIp(row)}
          className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
            selectedIp?.source_ip === row.source_ip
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

  const eventColumns: TableColumn<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      render: (ev) => <span className="text-xs text-slate-400">{formatTimestamp(ev.timestamp)}</span>,
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (ev) => (
        <span className="font-mono text-xs text-indigo-300">{ev.event_type}</span>
      ),
    },
    {
      key: 'account',
      header: 'Account / Identifier',
      render: (ev) => (
        <span className="font-mono text-xs text-slate-200">
          {ev.username ||
            (ev.attempted_identifier ? `unknown:${ev.attempted_identifier.slice(0, 8)}` : '—')}
        </span>
      ),
    },
    {
      key: 'outcome',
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
  ]

  return (
    <PageShell
      title="IP Analysis & Defense"
      description="Inspect authentication activity grouped by source IP, targeted accounts, related alerts, and active automated restrictions."
      badge="Step 6.7"
      actions={
        <button
          type="button"
          disabled={loading}
          onClick={() => void fetchIpAnalysis()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      }
    >
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {actionMsg && <AlertBanner variant="success" message={actionMsg} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Observed Source IPs"
          value={total}
          hint="Unique IPs matching filter"
          icon={<Globe className="h-4 w-4" />}
        />
        <StatCard
          label="Active Blocked IPs"
          value={blockedCount}
          hint="Temporary block enforced"
          tone={blockedCount > 0 ? 'danger' : 'success'}
          icon={<Ban className="h-4 w-4" />}
        />
        <StatCard
          label="Rate-Throttled IPs"
          value={throttledCount}
          hint="Tightened cap active"
          tone={throttledCount > 0 ? 'warning' : 'default'}
          icon={<Users className="h-4 w-4" />}
        />
        <StatCard
          label="IPs with Alerts"
          value={withAlertsCount}
          hint="Correlated to SecurityAlert"
          tone={withAlertsCount > 0 ? 'warning' : 'default'}
          icon={<Bell className="h-4 w-4" />}
        />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          setAppliedIp(ipInput.trim())
        }}
        className="flex flex-wrap items-end gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4"
      >
        <div className="min-w-60 flex-1 space-y-1">
          <label htmlFor="ip-filter-input" className="block text-xs font-medium text-slate-400">
            Filter by Source IP
          </label>
          <input
            id="ip-filter-input"
            type="text"
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="e.g. 203.0.113.50"
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={onlyBlocked}
            onChange={(e) => setOnlyBlocked(e.target.checked)}
            className="rounded border-slate-600 bg-slate-950"
          />
          <span>Active blocks only</span>
        </label>

        <button
          type="submit"
          className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
        >
          Filter IP
        </button>

        {(appliedIp || onlyBlocked) && (
          <button
            type="button"
            onClick={() => {
              setIpInput('')
              setAppliedIp('')
              setOnlyBlocked(false)
            }}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            Reset
          </button>
        )}
      </form>

      <DataTable
        columns={ipColumns}
        rows={ips}
        getRowKey={(row) => row.source_ip}
        emptyMessage="No source IP records match the current filter."
      />

      {selectedIp && (
        <section className="space-y-5 rounded-xl border border-slate-800 bg-slate-950/70 p-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="font-mono text-base font-semibold text-white">
                  {selectedIp.source_ip}
                </h2>
                {selectedIp.is_blocked ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-xs font-medium text-rose-300">
                    <Ban className="h-3 w-3" />
                    <span>Temporary Block Active</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                    <ShieldCheck className="h-3 w-3" />
                    <span>No Active IP Ban</span>
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                {selectedIp.failed_attempts} failed attempt(s) • {selectedIp.successful_logins}{' '}
                successful login(s) • {selectedIp.targeted_accounts} targeted account(s) • Most
                recent: {formatTimestamp(selectedIp.most_recent_activity)}
              </p>
              {selectedIp.is_shared_or_allowlisted && (
                <p className="text-xs text-sky-300">
                  Protected / Shared-NAT guard active ({selectedIp.shared_reason}): automated IP
                  blocking falls back to rate throttling and account review.
                </p>
              )}
            </div>

            {selectedIp.active_block_action && (
              <button
                type="button"
                disabled={reversingId === selectedIp.active_block_action.id}
                onClick={() =>
                  selectedIp.active_block_action &&
                  void handleReverseBlock(
                    selectedIp.active_block_action.id,
                    selectedIp.source_ip,
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-600/20 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-600/30 disabled:opacity-50"
              >
                <ShieldOff className="h-3.5 w-3.5" />
                <span>
                  {reversingId === selectedIp.active_block_action.id
                    ? 'Reversing...'
                    : `Reverse Block #${selectedIp.active_block_action.id}`}
                </span>
              </button>
            )}
          </div>

          {selectedIp.active_block_action && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/20 p-4 text-xs text-rose-200">
              <p className="font-semibold">
                Active Defense Action #{selectedIp.active_block_action.id} (Risk Score:{' '}
                {selectedIp.active_block_action.risk_score})
              </p>
              <p className="mt-1">{selectedIp.active_block_action.reason}</p>
              <p className="mt-1 text-rose-300/80">
                Expires: {formatTimestamp(selectedIp.active_block_action.expires_at)}
              </p>
            </div>
          )}

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
                Related Security Alerts ({selectedIp.related_alerts_count})
              </h3>
              <Link to="/alerts" className="text-xs text-indigo-400 hover:text-indigo-300">
                Open Alerts Console
              </Link>
            </div>
            {selectedIp.related_alerts.length === 0 ? (
              <p className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-xs text-slate-400">
                No security alerts associated with this IP address.
              </p>
            ) : (
              <div className="grid gap-2 md:grid-cols-2">
                {selectedIp.related_alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        #{alert.id} • {alert.alert_type}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                          SEVERITY_BADGE[alert.severity] ??
                          'border-slate-700 bg-slate-800 text-slate-300'
                        }`}
                      >
                        {alert.severity} ({alert.risk_score})
                      </span>
                    </div>
                    <p className="mt-1 text-slate-300">{alert.description}</p>
                    <p className="mt-1 text-slate-500">
                      Status: {alert.status} • Last seen: {formatTimestamp(alert.last_seen)}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
                Recent Events from {selectedIp.source_ip} ({eventsTotal} total in database)
              </h3>
              {eventsLoading && <span className="text-xs text-slate-400">Refreshing...</span>}
            </div>
            <DataTable
              columns={eventColumns}
              rows={ipEvents}
              getRowKey={(ev) => ev.id}
              emptyMessage="No security events found for this source IP."
            />
          </div>
        </section>
      )}
    </PageShell>
  )
}
