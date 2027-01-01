import type { ReactNode } from 'react'

interface StatCardProps {
  label: string
  value: string | number
  hint?: string
  icon?: ReactNode
  tone?: 'default' | 'success' | 'warning' | 'danger'
}

const VALUE_TONE_CLASSES: Record<NonNullable<StatCardProps['tone']>, string> = {
  default: 'text-fg',
  success: 'text-success',
  warning: 'text-sev-medium',
  danger: 'text-sev-critical',
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = 'default',
}: StatCardProps) {
  return (
    <div className="rounded-[10px] border border-line bg-surface p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[12px] font-medium text-muted">{label}</p>
          <p className={`mt-1.5 text-[24px] leading-8 font-semibold tracking-tight tabular-nums ${VALUE_TONE_CLASSES[tone]}`}>
            {value}
          </p>
          {hint && <p className="mt-0.5 text-[12px] text-muted">{hint}</p>}
        </div>
        {icon && (
          <div className="rounded-[6px] border border-line bg-surface-subtle p-2 text-muted">
            {icon}
          </div>
        )}
      </div>
    </div>
  )
}
