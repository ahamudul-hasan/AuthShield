import { AlertCircle, Inbox, Loader2, ShieldAlert } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from './Button'

export function LoadingState({
  label = 'Loading data…',
  className = '',
}: {
  label?: string
  className?: string
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex items-center justify-center gap-2 rounded-[10px] border border-line bg-surface px-4 py-10 text-[14px] text-muted ${className}`}
    >
      <Loader2 className="h-4 w-4 animate-spin text-accent" aria-hidden="true" />
      <span>{label}</span>
    </div>
  )
}

export function EmptyState({
  title,
  description,
  icon,
  action,
  className = '',
}: {
  title: string
  description?: string
  icon?: ReactNode
  action?: ReactNode
  className?: string
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center rounded-[10px] border border-line bg-surface px-6 py-10 text-center ${className}`}
    >
      <span className="mb-2.5 flex h-9 w-9 items-center justify-center rounded-[6px] border border-line bg-surface-subtle text-muted">
        {icon ?? <Inbox className="h-4 w-4" aria-hidden="true" />}
      </span>
      <p className="text-[14px] font-medium text-fg">{title}</p>
      {description && <p className="mt-1 max-w-md text-[12px] text-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function ErrorState({
  title = 'Could not load data',
  message,
  onRetry,
  className = '',
}: {
  title?: string
  message: string
  onRetry?: () => void
  className?: string
}) {
  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-[10px] border border-sev-critical-border bg-sev-critical-bg p-4 text-sev-critical ${className}`}
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-1">
        <p className="text-[14px] font-semibold">{title}</p>
        <p className="text-[12px] leading-relaxed">{message}</p>
        {onRetry && (
          <div className="pt-2">
            <Button variant="secondary" size="sm" onClick={onRetry}>
              Retry
            </Button>
          </div>
        )}
      </div>
    </div>
  )
}

export function AccessDeniedState({
  title = 'Access denied',
  message,
  action,
  className = '',
}: {
  title?: string
  message: string
  action?: ReactNode
  className?: string
}) {
  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-[10px] border border-sev-medium-border bg-sev-medium-bg p-5 text-sev-medium ${className}`}
    >
      <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-1.5">
        <p className="text-[16px] font-semibold text-fg">{title}</p>
        <p className="text-[14px] leading-relaxed text-muted">{message}</p>
        {action && <div className="pt-2">{action}</div>}
      </div>
    </div>
  )
}
