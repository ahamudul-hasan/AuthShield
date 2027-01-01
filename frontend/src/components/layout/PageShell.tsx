import type { ReactNode } from 'react'

interface PageShellProps {
  title: string
  description: string
  badge?: string
  actions?: ReactNode
  children: ReactNode
}

export function PageShell({ title, description, badge, actions, children }: PageShellProps) {
  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 border-b border-line pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-[20px] leading-7 font-semibold tracking-tight text-fg">{title}</h2>
            {badge && (
              <span className="rounded-[6px] border border-line bg-surface-subtle px-2 py-0.5 text-[11px] font-medium text-muted">
                {badge}
              </span>
            )}
          </div>
          <p className="text-[13px] text-muted">{description}</p>
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  )
}
