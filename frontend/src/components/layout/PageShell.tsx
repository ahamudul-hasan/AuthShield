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
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
            {badge && (
              <span className="rounded-full border border-indigo-500/30 bg-indigo-500/15 px-2.5 py-0.5 text-xs font-medium text-indigo-300">
                {badge}
              </span>
            )}
          </div>
          <p className="text-sm text-slate-400">{description}</p>
        </div>
        {actions && <div className="flex items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  )
}
