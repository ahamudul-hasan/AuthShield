import type { ReactNode } from 'react'
import { SkeletonChart } from './Skeleton'

interface ChartPanelProps {
  title: string
  subtitle?: string
  actions?: ReactNode
  loading?: boolean
  heightClass?: string
  children: ReactNode
  className?: string
}

export function ChartPanel({
  title,
  subtitle,
  actions,
  loading = false,
  heightClass = 'min-h-56',
  children,
  className = '',
}: ChartPanelProps) {
  return (
    <section
      className={`rounded-[10px] border border-line bg-surface p-5 ${className}`}
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-[14px] font-semibold text-fg">{title}</h2>
          {subtitle && <p className="mt-0.5 text-[12px] text-muted">{subtitle}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      <div className={heightClass}>{loading ? <SkeletonChart /> : children}</div>
    </section>
  )
}
