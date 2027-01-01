import type { ReactNode } from 'react'

export type StatTone = 'default' | 'success' | 'medium' | 'high' | 'critical'

export interface StatProps {
  label: string
  value: string | number
  hint?: string
  tone?: StatTone
  icon?: ReactNode
  className?: string
}

const VALUE_TONE_CLASSES: Record<StatTone, string> = {
  default: 'text-fg',
  success: 'text-success',
  medium: 'text-sev-medium',
  high: 'text-sev-high',
  critical: 'text-sev-critical',
}

export function Stat({ label, value, hint, tone = 'default', icon, className = '' }: StatProps) {
  return (
    <div className={`min-w-0 ${className}`}>
      <div className="flex items-center gap-1.5 text-[12px] font-medium text-muted">
        {icon && (
          <span className="inline-flex shrink-0 text-muted" aria-hidden="true">
            {icon}
          </span>
        )}
        <span className="truncate">{label}</span>
      </div>
      <p
        className={`mt-1 text-[20px] leading-7 font-semibold tracking-tight tabular-nums ${VALUE_TONE_CLASSES[tone]}`}
      >
        {value}
      </p>
      {hint && <p className="mt-0.5 text-[12px] text-muted">{hint}</p>}
    </div>
  )
}
