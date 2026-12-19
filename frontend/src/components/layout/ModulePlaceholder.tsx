import type { ReactNode } from 'react'
import { StatCard } from '../cards/StatCard'
import { PageShell } from './PageShell'

export interface PlaceholderMetric {
  label: string
  value: string | number
  hint?: string
  tone?: 'default' | 'success' | 'warning' | 'danger'
}

interface ModulePlaceholderProps {
  title: string
  description: string
  badge: string
  metrics: PlaceholderMetric[]
  panelTitle: string
  panelDescription: string
  children?: ReactNode
}

export function ModulePlaceholder({
  title,
  description,
  badge,
  metrics,
  panelTitle,
  panelDescription,
  children,
}: ModulePlaceholderProps) {
  return (
    <PageShell title={title} description={description} badge={badge}>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {metrics.map((metric) => (
          <StatCard
            key={metric.label}
            label={metric.label}
            value={metric.value}
            hint={metric.hint}
            tone={metric.tone}
          />
        ))}
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-950/60 p-6">
        <h2 className="text-base font-semibold text-white">{panelTitle}</h2>
        <p className="mt-1 text-sm text-slate-400">{panelDescription}</p>
        {children && <div className="mt-5">{children}</div>}
      </section>
    </PageShell>
  )
}
