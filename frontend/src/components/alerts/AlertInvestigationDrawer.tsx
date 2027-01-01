import { Clock, Code2, ShieldAlert } from 'lucide-react'
import { useState } from 'react'
import type { AlertStatus, SecurityAlert } from '../../types'
import { AlertStatusBadge, Button, Drawer, RiskBar, SeverityBadge } from '../ui'

interface AlertInvestigationDrawerProps {
  alert: SecurityAlert | null
  open: boolean
  onClose: () => void
  onStatusChange: (alertId: number, status: AlertStatus) => Promise<void>
  updatingStatus: boolean
}

const STATUS_BUTTONS: Array<{ value: AlertStatus; label: string }> = [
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

function formatKey(key: string): string {
  return key
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
}

interface SignalEntry {
  id: string
  label: string
  detail: string
  timestamp?: string
  points?: number
}

function extractEvidenceTimeline(alert: SecurityAlert): SignalEntry[] {
  const ev = alert.evidence
  if (!ev || typeof ev !== 'object') {
    return []
  }

  const entries: SignalEntry[] = []

  // Check if backend supplied explicit structured signal / rule arrays
  const arrayKeys = ['signals', 'contributing_rules', 'rules', 'factors', 'timeline', 'events']
  for (const key of arrayKeys) {
    const candidate = ev[key]
    if (Array.isArray(candidate) && candidate.length > 0) {
      candidate.forEach((raw, idx) => {
        if (raw && typeof raw === 'object') {
          const obj = raw as Record<string, unknown>
          const label = String(
            obj.rule_name ?? obj.name ?? obj.signal ?? obj.alert_type ?? obj.event_type ?? formatKey(key),
          )
          const detail = String(
            obj.description ?? obj.reason ?? obj.detail ?? obj.message ?? '',
          )
          const tsRaw = obj.timestamp ?? obj.time ?? obj.created_at ?? obj.last_seen
          const ptsRaw = obj.points ?? obj.base_points ?? obj.score ?? obj.weight
          entries.push({
            id: `${key}-${idx}`,
            label: formatAlertType(label),
            detail: detail || 'Signal recorded by detector',
            timestamp: typeof tsRaw === 'string' ? tsRaw : undefined,
            points: typeof ptsRaw === 'number' ? ptsRaw : undefined,
          })
        } else if (raw !== null && raw !== undefined) {
          entries.push({
            id: `${key}-${idx}`,
            label: formatKey(key),
            detail: String(raw),
          })
        }
      })
    }
  }

  // Extract score breakdown maps if present
  const breakdown = ev.score_breakdown ?? ev.rule_points
  if (breakdown && typeof breakdown === 'object' && !Array.isArray(breakdown)) {
    Object.entries(breakdown as Record<string, unknown>).forEach(([k, v]) => {
      if (typeof v === 'number') {
        entries.push({
          id: `breakdown-${k}`,
          label: formatAlertType(k),
          detail: 'Risk contribution from rule',
          points: v,
        })
      }
    })
  }

  // Surface remaining scalar / simple evidence facts in order
  const skipKeys = new Set([...arrayKeys, 'score_breakdown', 'rule_points'])
  Object.entries(ev).forEach(([key, value]) => {
    if (skipKeys.has(key) || value === null || value === undefined || value === '') {
      return
    }
    if (typeof value === 'object') {
      entries.push({
        id: `kv-${key}`,
        label: formatKey(key),
        detail: Array.isArray(value) ? value.join(', ') : JSON.stringify(value),
      })
      return
    }
    const isPointsField = key === 'base_points' || key === 'points' || key === 'points_added'
    entries.push({
      id: `kv-${key}`,
      label: formatKey(key),
      detail: String(value),
      points: isPointsField && typeof value === 'number' ? value : undefined,
    })
  })

  // Sort entries that have timestamps chronologically
  entries.sort((a, b) => {
    if (a.timestamp && b.timestamp) {
      return new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    }
    if (a.timestamp) return -1
    if (b.timestamp) return 1
    return 0
  })

  return entries
}

export function AlertInvestigationDrawer({
  alert,
  open,
  onClose,
  onStatusChange,
  updatingStatus,
}: AlertInvestigationDrawerProps) {
  const [showRaw, setShowRaw] = useState(false)

  if (!alert) {
    return null
  }

  const timeline = extractEvidenceTimeline(alert)
  const targetAccount =
    alert.target_username || (alert.target_user_id ? `user#${alert.target_user_id}` : 'Multiple / unknown')
  const normalizedStatus = String(alert.status).toUpperCase()

  return (
    <Drawer
      open={open}
      onClose={onClose}
      widthClass="max-w-2xl"
      title={
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[13px] font-medium text-muted">#{alert.id}</span>
          <span>{formatAlertType(alert.alert_type)}</span>
          <SeverityBadge severity={alert.severity} />
          <AlertStatusBadge status={alert.status} />
        </div>
      }
      subtitle={`Detected ${formatTimestamp(alert.first_seen ?? alert.created_at)}`}
    >
      <div className="space-y-6">
        {/* Top risk bar + status control */}
        <div className="space-y-4 rounded-[10px] border border-line bg-surface-subtle/50 p-4">
          <RiskBar score={alert.risk_score} />

          <div className="space-y-1.5 border-t border-line pt-3">
            <p className="text-[12px] font-medium text-muted">Alert status</p>
            <div className="flex flex-wrap gap-2" role="group" aria-label="Change alert status">
              {STATUS_BUTTONS.map((opt) => {
                const isActive = normalizedStatus === opt.value
                return (
                  <Button
                    key={opt.value}
                    variant={isActive ? 'primary' : 'secondary'}
                    size="sm"
                    disabled={updatingStatus || isActive}
                    onClick={() => void onStatusChange(alert.id, opt.value)}
                  >
                    {opt.label}
                  </Button>
                )
              })}
            </div>
          </div>
        </div>

        {/* Plain-language explanation */}
        <section className="space-y-2">
          <h3 className="text-[12px] font-semibold text-muted">Explanation</h3>
          <p className="rounded-[10px] border border-line bg-surface p-4 text-[14px] leading-relaxed text-fg">
            {alert.description}
          </p>
        </section>

        {/* Evidence timeline */}
        <section className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[12px] font-semibold text-muted">Evidence timeline</h3>
            <span className="text-[12px] text-muted tabular-nums">
              {timeline.length} {timeline.length === 1 ? 'signal' : 'signals'}
            </span>
          </div>

          {timeline.length === 0 ? (
            <div className="rounded-[10px] border border-line bg-surface px-4 py-6 text-center text-[13px] text-muted">
              No detailed evidence signals were returned for this alert.
            </div>
          ) : (
            <ol className="relative space-y-2.5 border-l border-line pl-5">
              {timeline.map((entry) => (
                <li key={entry.id} className="relative">
                  <span
                    aria-hidden="true"
                    className="absolute top-2 -left-[25px] flex h-2.5 w-2.5 items-center justify-center rounded-full border border-accent bg-surface"
                  />
                  <div className="flex flex-wrap items-start justify-between gap-2 rounded-[8px] border border-line bg-surface px-3.5 py-2.5">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden="true" />
                        <p className="text-[13px] font-medium text-fg">{entry.label}</p>
                      </div>
                      <p className="mt-0.5 break-words text-[12px] text-muted">{entry.detail}</p>
                      {entry.timestamp && (
                        <p className="mt-1 flex items-center gap-1 text-[11px] text-muted tabular-nums">
                          <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span>{formatTimestamp(entry.timestamp)}</span>
                        </p>
                      )}
                    </div>
                    {typeof entry.points === 'number' && (
                      <span className="shrink-0 rounded-[6px] border border-sev-high-border bg-sev-high-bg px-2 py-0.5 font-mono text-[12px] font-semibold text-sev-high tabular-nums">
                        +{entry.points} pts
                      </span>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>

        {/* Core metadata */}
        <section className="space-y-2">
          <h3 className="text-[12px] font-semibold text-muted">Alert details</h3>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded-[10px] border border-line bg-surface p-4 sm:grid-cols-2">
            <div>
              <dt className="text-[12px] text-muted">Source IP</dt>
              <dd className="mt-0.5 font-mono text-[13px] text-fg">{alert.source_ip || '—'}</dd>
            </div>
            <div>
              <dt className="text-[12px] text-muted">Target account</dt>
              <dd className="mt-0.5 font-mono text-[13px] text-fg">{targetAccount}</dd>
            </div>
            <div>
              <dt className="text-[12px] text-muted">First seen</dt>
              <dd className="mt-0.5 text-[13px] text-fg tabular-nums">
                {formatTimestamp(alert.first_seen ?? alert.created_at)}
              </dd>
            </div>
            <div>
              <dt className="text-[12px] text-muted">Last seen</dt>
              <dd className="mt-0.5 text-[13px] text-fg tabular-nums">
                {formatTimestamp(alert.last_seen ?? alert.created_at)}
              </dd>
            </div>
            <div>
              <dt className="text-[12px] text-muted">Event count</dt>
              <dd className="mt-0.5 text-[13px] font-medium text-fg tabular-nums">
                {alert.event_count ?? 1}
              </dd>
            </div>
            <div>
              <dt className="text-[12px] text-muted">Last updated by</dt>
              <dd className="mt-0.5 text-[13px] text-fg">
                {alert.updated_by
                  ? `${alert.updated_by}${alert.updated_at ? ` · ${formatTimestamp(alert.updated_at)}` : ''}`
                  : 'Automated detector'}
              </dd>
            </div>
          </dl>
        </section>

        {/* Optional raw JSON toggle for deep forensic inspection */}
        <section className="space-y-2">
          <button
            type="button"
            onClick={() => setShowRaw((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-[12px] font-medium text-accent hover:underline"
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{showRaw ? 'Hide raw evidence JSON' : 'Show raw evidence JSON'}</span>
          </button>
          {showRaw && (
            <pre className="max-h-60 overflow-x-auto rounded-[10px] border border-line bg-surface-subtle p-3.5 font-mono text-[12px] text-fg">
              {JSON.stringify(alert.evidence ?? {}, null, 2)}
            </pre>
          )}
        </section>
      </div>
    </Drawer>
  )
}
