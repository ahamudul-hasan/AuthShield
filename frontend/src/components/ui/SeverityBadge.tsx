import { AlertTriangle, Info, OctagonAlert, ShieldAlert } from 'lucide-react'
import type { AlertSeverity } from '../../types'

interface SeverityBadgeProps {
  severity: AlertSeverity | string
  className?: string
}

type SeverityMeta = {
  label: string
  classes: string
  Icon: typeof Info
}

const SEVERITY_MAP: Record<AlertSeverity, SeverityMeta> = {
  LOW: {
    label: 'Low',
    classes: 'border-sev-low-border bg-sev-low-bg text-sev-low',
    Icon: Info,
  },
  MEDIUM: {
    label: 'Medium',
    classes: 'border-sev-medium-border bg-sev-medium-bg text-sev-medium',
    Icon: AlertTriangle,
  },
  HIGH: {
    label: 'High',
    classes: 'border-sev-high-border bg-sev-high-bg text-sev-high',
    Icon: ShieldAlert,
  },
  CRITICAL: {
    label: 'Critical',
    classes: 'border-sev-critical-border bg-sev-critical-bg text-sev-critical',
    Icon: OctagonAlert,
  },
}

export function SeverityBadge({ severity, className = '' }: SeverityBadgeProps) {
  const normalized = String(severity || '').toUpperCase() as AlertSeverity
  const meta = SEVERITY_MAP[normalized] ?? {
    label: severity ? String(severity) : 'Unknown',
    classes: 'border-sev-low-border bg-sev-low-bg text-sev-low',
    Icon: Info,
  }
  const { Icon } = meta

  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[6px] border px-2 py-0.5 text-[12px] leading-4 font-medium whitespace-nowrap ${meta.classes} ${className}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  )
}
