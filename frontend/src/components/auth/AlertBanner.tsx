import { AlertCircle, AlertTriangle, CheckCircle2, Info } from 'lucide-react'
import type { ReactNode } from 'react'

interface AlertBannerProps {
  variant: 'error' | 'success' | 'info' | 'warning'
  title?: string
  message: string
  details?: string[]
  action?: ReactNode
}

const STYLES: Record<AlertBannerProps['variant'], string> = {
  error: 'border-sev-critical-border bg-sev-critical-bg text-sev-critical',
  success: 'border-success-border bg-success-bg text-success',
  info: 'border-accent/35 bg-accent-soft text-accent',
  warning: 'border-sev-medium-border bg-sev-medium-bg text-sev-medium',
}

export function AlertBanner({ variant, title, message, details, action }: AlertBannerProps) {
  const Icon =
    variant === 'success'
      ? CheckCircle2
      : variant === 'info'
        ? Info
        : variant === 'warning'
          ? AlertTriangle
          : AlertCircle

  return (
    <div className={`rounded-[10px] border p-3.5 text-[13px] ${STYLES[variant]}`} role="alert">
      <div className="flex items-start gap-2.5">
        <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div className="min-w-0 flex-1 space-y-1">
          {title && <p className="font-semibold text-fg">{title}</p>}
          <p className="text-[12px] leading-relaxed">{message}</p>
          {details && details.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-4 text-[12px]">
              {details.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
          {action && <div className="pt-1.5">{action}</div>}
        </div>
      </div>
    </div>
  )
}
