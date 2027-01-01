import type { ReactNode } from 'react'

interface SecurityChartCardProps {
  title: string
  subtitle?: string
  children: ReactNode
}

export function SecurityChartCard({ title, subtitle, children }: SecurityChartCardProps) {
  return (
    <section className="rounded-[10px] border border-line bg-surface p-5">
      <div className="mb-4">
        <h2 className="text-[14px] font-semibold text-fg">{title}</h2>
        {subtitle && <p className="mt-0.5 text-[12px] text-muted">{subtitle}</p>}
      </div>
      <div className="min-h-56">{children}</div>
    </section>
  )
}
