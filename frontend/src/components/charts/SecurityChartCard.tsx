import type { ReactNode } from 'react'

interface SecurityChartCardProps {
  title: string
  subtitle?: string
  children: ReactNode
}

export function SecurityChartCard({ title, subtitle, children }: SecurityChartCardProps) {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-950/60 p-5">
      <div className="mb-4">
        <h2 className="text-sm font-semibold text-white">{title}</h2>
        {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
      </div>
      <div className="min-h-56">{children}</div>
    </section>
  )
}
