import { AlertCircle, CheckCircle2, Info } from 'lucide-react'
import type { ReactNode } from 'react'

interface AlertBannerProps {
  variant: 'error' | 'success' | 'info' | 'warning'
  title?: string
  message: string
  details?: string[]
  action?: ReactNode
}

const STYLES: Record<AlertBannerProps['variant'], string> = {
  error: 'border-rose-500/40 bg-rose-950/40 text-rose-200',
  success: 'border-emerald-500/40 bg-emerald-950/40 text-emerald-200',
  info: 'border-indigo-500/40 bg-indigo-950/40 text-indigo-200',
  warning: 'border-amber-500/40 bg-amber-950/40 text-amber-200',
}

export function AlertBanner({ variant, title, message, details, action }: AlertBannerProps) {
  const Icon =
    variant === 'success' ? CheckCircle2 : variant === 'info' ? Info : AlertCircle

  return (
    <div className={`rounded-xl border p-3.5 text-sm ${STYLES[variant]}`} role="alert">
      <div className="flex items-start gap-2.5">
        <Icon className="mt-0.5 h-4 w-4 shrink-0" />
        <div className="min-w-0 flex-1 space-y-1">
          {title && <p className="font-semibold">{title}</p>}
          <p className="text-xs leading-relaxed">{message}</p>
          {details && details.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-4 text-xs opacity-90">
              {details.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
          {action && <div className="pt-1">{action}</div>}
        </div>
      </div>
    </div>
  )
}
