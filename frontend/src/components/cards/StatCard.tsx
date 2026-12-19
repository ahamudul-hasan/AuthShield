import type { ReactNode } from 'react'

interface StatCardProps {
  label: string
  value: string | number
  hint?: string
  icon?: ReactNode
  tone?: 'default' | 'success' | 'warning' | 'danger'
}

const TONE_CLASSES: Record<NonNullable<StatCardProps['tone']>, string> = {
  default: 'border-slate-800 bg-slate-950/60',
  success: 'border-emerald-500/30 bg-emerald-950/20',
  warning: 'border-amber-500/30 bg-amber-950/20',
  danger: 'border-rose-500/30 bg-rose-950/20',
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = 'default',
}: StatCardProps) {
  return (
    <div className={`rounded-xl border p-5 ${TONE_CLASSES[tone]}`}>
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium tracking-wide text-slate-400 uppercase">{label}</p>
          <p className="mt-2 text-2xl font-semibold text-white">{value}</p>
          {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
        </div>
        {icon && (
          <div className="rounded-lg bg-slate-900 p-2.5 text-slate-300 ring-1 ring-slate-800">
            {icon}
          </div>
        )}
      </div>
    </div>
  )
}
