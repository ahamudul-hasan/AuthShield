import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { ToastContext, type ToastInput, type ToastVariant } from './useToast'

interface ToastItem extends Required<Pick<ToastInput, 'variant' | 'title'>> {
  id: string
  description?: string
  durationMs: number
}

const VARIANT_META: Record<
  ToastVariant,
  { icon: typeof Info; accentBorder: string; iconColor: string }
> = {
  info: {
    icon: Info,
    accentBorder: 'border-l-[3px] border-l-accent',
    iconColor: 'text-accent',
  },
  success: {
    icon: CheckCircle2,
    accentBorder: 'border-l-[3px] border-l-success',
    iconColor: 'text-success',
  },
  warning: {
    icon: AlertTriangle,
    accentBorder: 'border-l-[3px] border-l-sev-medium',
    iconColor: 'text-sev-medium',
  },
  error: {
    icon: AlertCircle,
    accentBorder: 'border-l-[3px] border-l-sev-critical',
    iconColor: 'text-sev-critical',
  },
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([])
  const timersRef = useRef<Map<string, number>>(new Map())

  const dismissToast = useCallback((id: string) => {
    const timer = timersRef.current.get(id)
    if (timer !== undefined) {
      window.clearTimeout(timer)
      timersRef.current.delete(id)
    }
    setItems((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const pushToast = useCallback(
    (input: ToastInput) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`
      const durationMs = input.durationMs ?? 4500
      const item: ToastItem = {
        id,
        variant: input.variant ?? 'info',
        title: input.title,
        description: input.description,
        durationMs,
      }
      setItems((prev) => [...prev.slice(-3), item])
      if (durationMs > 0) {
        const timer = window.setTimeout(() => {
          dismissToast(id)
        }, durationMs)
        timersRef.current.set(id, timer)
      }
      return id
    },
    [dismissToast],
  )

  useEffect(() => {
    const timers = timersRef.current
    return () => {
      timers.forEach((timer) => window.clearTimeout(timer))
      timers.clear()
    }
  }, [])

  return (
    <ToastContext.Provider value={{ pushToast, dismissToast }}>
      {children}
      <div
        aria-live="polite"
        aria-label="Notifications"
        className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-full max-w-sm flex-col gap-2"
      >
        {items.map((item) => {
          const meta = VARIANT_META[item.variant]
          const Icon = meta.icon
          return (
            <div
              key={item.id}
              role={item.variant === 'error' ? 'alert' : 'status'}
              className={`pointer-events-auto flex items-start gap-2.5 rounded-[10px] border border-line bg-surface p-3.5 text-fg shadow-[var(--shadow-overlay)] transition-opacity duration-150 ease-out ${meta.accentBorder}`}
            >
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${meta.iconColor}`} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="text-[14px] leading-snug font-medium text-fg">{item.title}</p>
                {item.description && (
                  <p className="mt-0.5 text-[12px] leading-relaxed text-muted">
                    {item.description}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismissToast(item.id)}
                className="rounded-[6px] p-1 text-muted transition-colors duration-150 ease-out hover:bg-surface-subtle hover:text-fg"
                aria-label="Dismiss notification"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          )
        })}
      </div>
    </ToastContext.Provider>
  )
}
