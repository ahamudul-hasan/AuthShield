import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  Button,
  ConfirmModal,
  Drawer,
  ErrorState,
  Input,
  LoadingState,
  OutcomeBadge,
  SeverityBadge,
  Stat,
  StatusBadge,
  Table,
  useToast,
  type ColumnDef,
} from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { adminApi, dashboardApi, defenseApi, extractApiError } from '../services/api'
import type { IpAnalysisEntry, SecurityEvent } from '../types'

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function IPAnalysis() {
  const { user, loading: authLoading } = useAuth()
  const { pushToast } = useToast()
  const isAdmin = user?.role === 'admin'

  const [ips, setIps] = useState<IpAnalysisEntry[]>([])
  const [total, setTotal] = useState(0)
  const [selectedSourceIp, setSelectedSourceIp] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [ipEvents, setIpEvents] = useState<SecurityEvent[]>([])
  const [eventsTotal, setEventsTotal] = useState(0)
  const [eventsLoading, setEventsLoading] = useState(false)

  const [ipInput, setIpInput] = useState('')
  const [appliedIp, setAppliedIp] = useState('')
  const [onlyBlocked, setOnlyBlocked] = useState(false)

  const [loading, setLoading] = useState(false)
  const [confirmUnblock, setConfirmUnblock] = useState<{ actionId: number; ip: string } | null>(
    null,
  )
  const [reversing, setReversing] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const fetchIpAnalysis = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await dashboardApi.getIpAnalysis({
        ip: appliedIp || undefined,
        only_blocked: onlyBlocked || undefined,
        limit: 50,
      })
      setIps(response.data.ips)
      setTotal(response.data.total)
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
    const load = async () => {
      try {
        const response = await dashboardApi.getIpAnalysis({
          ip: appliedIp || undefined,
          only_blocked: onlyBlocked || undefined,
          limit: 50,
        })
        if (!cancelled) {
          setIps(response.data.ips)
          setTotal(response.data.total)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load IP analysis data.').message)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin, appliedIp, onlyBlocked])

  const loadEventsForIp = useCallback(async (sourceIp: string) => {
    setEventsLoading(true)
    try {
      const response = await adminApi.listEvents({ source_ip: sourceIp, limit: 30 })
      setIpEvents(response.data.events)
      setEventsTotal(response.data.total)
    } catch {
      setIpEvents([])
      setEventsTotal(0)
    } finally {
      setEventsLoading(false)
    }
  }, [])

  const handleSelectRow = (entry: IpAnalysisEntry) => {
    setSelectedSourceIp(entry.source_ip)
    setDrawerOpen(true)
    void loadEventsForIp(entry.source_ip)
  }

  const selectedIp = ips.find((item) => item.source_ip === selectedSourceIp) ?? null

  const handleConfirmUnblock = async () => {
    if (!confirmUnblock) {
      return
    }
    setReversing(true)
    setErrorMsg(null)
    try {
      await defenseApi.reverseAction(confirmUnblock.actionId, 'Reversed via IP Analysis console')
      pushToast({
        variant: 'success',
        title: `Unblocked ${confirmUnblock.ip}`,
        description: `Temporary block #${confirmUnblock.actionId} has been removed.`,
      })
      setConfirmUnblock(null)
      await fetchIpAnalysis()
      if (selectedSourceIp) {
        await loadEventsForIp(selectedSourceIp)
      }
    } catch (err) {
      const message = extractApiError(err, 'Failed to unblock IP address.').message
      setErrorMsg(message)
      pushToast({ variant: 'error', title: 'Could not unblock IP', description: message })
    } finally {
      setReversing(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="IP Analysis"
        description="Authentication activity, targeted accounts, related alerts, and block status by source IP."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="IP Analysis"
        description="Authentication activity, targeted accounts, related alerts, and block status by source IP."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Source IP analytics and block controls are restricted to administrators."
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
        title="IP Analysis"
        description="Authentication activity, targeted accounts, related alerts, and block status by source IP."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). IP analysis and block controls are restricted to administrators.`}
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

  const blockedCount = ips.filter((item) => item.is_blocked).length
  const throttledCount = ips.filter((item) => item.is_throttled).length
  const withAlertsCount = ips.filter((item) => item.related_alerts_count > 0).length

  const ipColumns: ColumnDef<IpAnalysisEntry>[] = [
    {
      key: 'source_ip',
      header: 'IP address',
      render: (row) => (
        <div className="flex items-center gap-2">
          <span className="font-mono text-[12px] font-medium text-fg">{row.source_ip}</span>
          {row.is_shared_or_allowlisted && (
            <StatusBadge label="Protected" tone="accent" icon="info" />
          )}
        </div>
      ),
    },
    {
      key: 'failed_attempts',
      header: 'Failed attempts',
      align: 'right',
      render: (row) => (
        <span className="tabular-nums">
          <span className="font-semibold text-sev-critical">{row.failed_attempts}</span>
          <span className="ml-1 text-[12px] text-muted">/ {row.total_events}</span>
        </span>
      ),
    },
    {
      key: 'targeted_accounts',
      header: 'Targeted accounts',
      align: 'right',
      render: (row) => <span className="tabular-nums">{row.targeted_accounts}</span>,
    },
    {
      key: 'most_recent_activity',
      header: 'Last activity',
      render: (row) => (
        <span className="text-[12px] text-muted">
          {formatTimestamp(row.most_recent_activity)}
        </span>
      ),
    },
    {
      key: 'related_alerts',
      header: 'Related alerts',
      align: 'right',
      render: (row) =>
        row.related_alerts_count > 0 ? (
          <StatusBadge
            label={`${row.related_alerts_count} ${row.related_alerts_count === 1 ? 'alert' : 'alerts'}`}
            tone="medium"
            icon="dot"
          />
        ) : (
          <span className="text-[12px] text-muted">0</span>
        ),
    },
    {
      key: 'block_status',
      header: 'Block status',
      render: (row) =>
        row.is_blocked ? (
          <StatusBadge label="Blocked" tone="critical" icon="ban" />
        ) : row.is_throttled ? (
          <StatusBadge label="Throttled" tone="medium" icon="clock" />
        ) : (
          <StatusBadge label="None" tone="neutral" icon="info" />
        ),
    },
  ]

  const eventColumns: ColumnDef<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Time',
      render: (ev) => <span className="text-[12px] text-muted">{formatTimestamp(ev.timestamp)}</span>,
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (ev) => <span className="font-mono text-[12px] text-fg">{ev.event_type}</span>,
    },
    {
      key: 'account',
      header: 'Account',
      render: (ev) => (
        <span className="font-mono text-[12px] text-muted">
          {ev.username || (ev.attempted_identifier ? `unknown:${ev.attempted_identifier.slice(0, 8)}` : '—')}
        </span>
      ),
    },
    {
      key: 'outcome',
      header: 'Result',
      render: (ev) => <OutcomeBadge success={ev.success} />,
    },
  ]

  return (
    <PageShell
      title="IP Analysis"
      description="Inspect failed attempts, targeted accounts, related alerts, and active blocks grouped by source IP."
      actions={
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void fetchIpAnalysis()}
        >
          Refresh
        </Button>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchIpAnalysis()} />}

      <div className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 lg:grid-cols-4 lg:divide-x lg:divide-line">
        <Stat label="Observed IPs" value={total} />
        <Stat
          label="Active blocks"
          value={blockedCount}
          tone={blockedCount > 0 ? 'critical' : 'default'}
          className="lg:pl-5"
        />
        <Stat
          label="Rate-throttled"
          value={throttledCount}
          tone={throttledCount > 0 ? 'medium' : 'default'}
          className="lg:pl-5"
        />
        <Stat
          label="IPs with alerts"
          value={withAlertsCount}
          tone={withAlertsCount > 0 ? 'high' : 'default'}
          className="lg:pl-5"
        />
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault()
          setAppliedIp(ipInput.trim())
        }}
        className="flex flex-wrap items-end gap-3 rounded-[10px] border border-line bg-surface p-4"
      >
        <div className="w-full sm:w-64">
          <Input
            id="ip-search"
            label="Filter by IP address"
            mono
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="e.g. 203.0.113.50"
          />
        </div>

        <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-[6px] border border-line bg-canvas px-3 text-[13px] text-fg">
          <input
            type="checkbox"
            checked={onlyBlocked}
            onChange={(e) => setOnlyBlocked(e.target.checked)}
            className="h-3.5 w-3.5 rounded accent-[var(--accent)]"
          />
          <span>Blocked IPs only</span>
        </label>

        <Button type="submit" variant="primary">
          Apply
        </Button>
        <Button
          type="button"
          variant="secondary"
          onClick={() => {
            setIpInput('')
            setAppliedIp('')
            setOnlyBlocked(false)
          }}
        >
          Reset
        </Button>
      </form>

      <Table
        caption="Observed source IP addresses"
        columns={ipColumns}
        rows={ips}
        getRowKey={(row) => row.source_ip}
        loading={loading && ips.length === 0}
        dense
        onRowClick={handleSelectRow}
        selectedKey={drawerOpen ? selectedSourceIp : null}
        emptyMessage="No source IP addresses match your current filters."
      />

      <Drawer
        open={drawerOpen && selectedIp !== null}
        onClose={() => setDrawerOpen(false)}
        title={
          selectedIp && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono">{selectedIp.source_ip}</span>
              {selectedIp.is_blocked && <StatusBadge label="Blocked" tone="critical" icon="ban" />}
              {selectedIp.is_throttled && !selectedIp.is_blocked && (
                <StatusBadge label="Throttled" tone="medium" icon="clock" />
              )}
              {selectedIp.is_shared_or_allowlisted && (
                <StatusBadge label="Protected" tone="accent" icon="info" />
              )}
            </div>
          )
        }
        subtitle={
          selectedIp
            ? `${selectedIp.failed_attempts} failed attempts across ${selectedIp.targeted_accounts} accounts`
            : undefined
        }
      >
        {selectedIp && (
          <div className="space-y-6">
            {selectedIp.active_block_action && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-sev-critical-border bg-sev-critical-bg p-4">
                <div className="min-w-0 space-y-1">
                  <p className="text-[13px] font-semibold text-sev-critical">
                    Active temporary block
                  </p>
                  <p className="text-[12px] text-fg">{selectedIp.active_block_action.reason}</p>
                  <p className="text-[12px] text-muted">
                    Expires {formatTimestamp(selectedIp.active_block_action.expires_at)}
                  </p>
                </div>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() =>
                    setConfirmUnblock({
                      actionId: selectedIp.active_block_action!.id,
                      ip: selectedIp.source_ip,
                    })
                  }
                >
                  Unblock IP
                </Button>
              </div>
            )}

            {selectedIp.related_alerts.length > 0 && (
              <section className="space-y-2">
                <h3 className="text-[12px] font-semibold text-muted">Related alerts</h3>
                <div className="space-y-2">
                  {selectedIp.related_alerts.map((alert) => (
                    <Link
                      key={alert.id}
                      to="/alerts"
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-line bg-surface-subtle/50 px-3 py-2 text-[12px] transition-colors duration-150 ease-out hover:bg-surface-subtle"
                    >
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={alert.severity} />
                        <span className="font-mono text-muted">#{alert.id}</span>
                        <span className="font-medium text-fg">{alert.alert_type}</span>
                      </div>
                      <span className="text-muted tabular-nums">Risk {alert.risk_score}</span>
                    </Link>
                  ))}
                </div>
              </section>
            )}

            <section className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-[12px] font-semibold text-muted">Event history</h3>
                <span className="text-[12px] text-muted tabular-nums">{eventsTotal} total</span>
              </div>
              <Table
                columns={eventColumns}
                rows={ipEvents}
                getRowKey={(ev) => ev.id}
                loading={eventsLoading}
                dense
                emptyMessage="No events recorded for this IP address."
              />
            </section>
          </div>
        )}
      </Drawer>

      <ConfirmModal
        open={confirmUnblock !== null}
        onClose={() => setConfirmUnblock(null)}
        onConfirm={handleConfirmUnblock}
        title="Unblock IP address"
        description="This immediately removes the active temporary restriction so this IP can reach authentication endpoints again."
        targetLabel={confirmUnblock?.ip}
        confirmLabel="Unblock IP"
        loading={reversing}
      />
    </PageShell>
  )
}
