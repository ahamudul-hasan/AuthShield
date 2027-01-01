import { useEffect, useState } from 'react'
import { authApi } from '../../services/api'
import type { PasswordValidationResult } from '../../types'

interface PasswordStrengthMeterProps {
  password: string
  username?: string
  email?: string
}

const SCORE_COLORS: Record<number, string> = {
  0: 'bg-sev-critical',
  1: 'bg-sev-high',
  2: 'bg-sev-medium',
  3: 'bg-accent',
  4: 'bg-success',
}

const STRENGTH_LABELS: Record<string, string> = {
  very_weak: 'Very weak',
  weak: 'Weak',
  fair: 'Fair',
  good: 'Good',
  strong: 'Strong',
}

export function PasswordStrengthMeter({
  password,
  username,
  email,
}: PasswordStrengthMeterProps) {
  const [result, setResult] = useState<PasswordValidationResult | null>(null)

  useEffect(() => {
    if (!password) {
      return
    }

    let cancelled = false
    const timer = window.setTimeout(async () => {
      try {
        const res = await authApi.validatePassword({ password, username, email })
        if (!cancelled) {
          setResult(res.data)
        }
      } catch {
        if (!cancelled) {
          setResult(null)
        }
      }
    }, 200)

    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [password, username, email])

  if (!password || !result) {
    return null
  }

  const score = Math.max(0, Math.min(4, result.score))
  const barColor = SCORE_COLORS[score] ?? 'bg-muted'

  return (
    <div className="space-y-2 rounded-[6px] border border-line bg-surface-subtle/60 p-3 text-[12px]">
      <div className="flex items-center justify-between gap-2">
        <span className="text-muted">Password strength</span>
        <span className="font-medium text-fg">
          {STRENGTH_LABELS[result.strength] ?? result.strength}
          {result.is_passphrase ? ' · Passphrase' : ''}
        </span>
      </div>

      <div className="grid grid-cols-4 gap-1" aria-hidden="true">
        {[0, 1, 2, 3].map((step) => (
          <div
            key={step}
            className={`h-1.5 rounded-[4px] transition-colors duration-150 ease-out ${
              score > step || (score === 0 && step === 0) ? barColor : 'bg-line'
            }`}
          />
        ))}
      </div>

      {result.errors.length > 0 && (
        <ul className="space-y-0.5 text-sev-critical">
          {result.errors.map((err) => (
            <li key={err}>• {err}</li>
          ))}
        </ul>
      )}
      {result.suggestions.length > 0 && result.errors.length === 0 && (
        <ul className="space-y-0.5 text-muted">
          {result.suggestions.map((tip) => (
            <li key={tip}>• {tip}</li>
          ))}
        </ul>
      )}
    </div>
  )
}
