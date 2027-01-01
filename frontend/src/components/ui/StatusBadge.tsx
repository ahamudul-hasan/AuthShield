import {
  Ban,
  CheckCircle2,
  CircleDot,
  Clock,
  Info,
  Lock,
  Search,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from 'lucide-react'

export type StatusTone = 'neutral' | 'accent' | 'success' | 'medium' | 'high' | 'critical'

interface StatusBadgeProps {
  label: string
  tone?: StatusTone
  icon?:
    | 'dot'
    | 'check'
    | 'search'
    | 'ban'
    | 'lock'
    | 'clock'
    | 'info'
    | 'error'
    | 'mfa-on'
    | 'mfa-off'
  className?: string
}

const TONE_CLASSES: Record<StatusTone, string> = {
  neutral: 'border-line bg-surface-subtle text-muted',
  accent: 'border-accent/35 bg-accent-soft text-accent',
  success: 'border-success-border bg-success-bg text-success',
  medium: 'border-sev-medium-border bg-sev-medium-bg text-sev-medium',
  high: 'border-sev-high-border bg-sev-high-bg text-sev-high',
  critical: 'border-sev-critical-border bg-sev-critical-bg text-sev-critical',
}

const ICONS = {
  dot: CircleDot,
  check: CheckCircle2,
  search: Search,
  ban: Ban,
  lock: Lock,
  clock: Clock,
  info: Info,
  error: XCircle,
  'mfa-on': ShieldCheck,
  'mfa-off': ShieldOff,
}

export function StatusBadge({
  label,
  tone = 'neutral',
  icon = 'dot',
  className = '',
}: StatusBadgeProps) {
  const Icon = ICONS[icon]
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[6px] border px-2 py-0.5 text-[12px] leading-4 font-medium whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  )
}

export function AlertStatusBadge({ status }: { status: string }) {
  const normalized = status.toUpperCase()
  switch (normalized) {
    case 'OPEN':
      return <StatusBadge label="Open" tone="critical" icon="dot" />
    case 'INVESTIGATING':
      return <StatusBadge label="Investigating" tone="medium" icon="search" />
    case 'RESOLVED':
      return <StatusBadge label="Resolved" tone="success" icon="check" />
    case 'DISMISSED':
      return <StatusBadge label="Dismissed" tone="neutral" icon="info" />
    default:
      return <StatusBadge label={status} tone="neutral" icon="dot" />
  }
}

export function OutcomeBadge({ success }: { success: boolean | null | undefined }) {
  if (success === true) {
    return <StatusBadge label="Success" tone="success" icon="check" />
  }
  if (success === false) {
    return <StatusBadge label="Failed" tone="critical" icon="error" />
  }
  return <StatusBadge label="Info" tone="neutral" icon="info" />
}
