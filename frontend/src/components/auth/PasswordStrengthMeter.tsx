import { useEffect, useState } from 'react'
import { authApi } from '../../services/api'
import type { PasswordValidationResult } from '../../types'

interface PasswordStrengthMeterProps {
  password: string
  username?: string
  email?: string
}

const SCORE_COLORS: Record<number, string> = {
  0: 'bg-rose-500',
  1: 'bg-orange-500',
  2: 'bg-amber-400',
  3: 'bg-lime-400',
  4: 'bg-emerald-500',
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
  const barColor = SCORE_COLORS[score] ?? 'bg-slate-600'

  return (
    <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
      <div className="flex items-center justify-between">
        <span className="text-slate-400">Password strength</span>
        <span className="font-medium text-slate-200">
          {STRENGTH_LABELS[result.strength] ?? result.strength}
          {result.is_passphrase ? ' • Passphrase' : ''}
        </span>
      </div>

      <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
        {[0, 1, 2, 3].map((step) => (
          <div
            key={step}
            className={`h-1.5 rounded-full transition-colors ${
              score > step || (score === 0 && step === 0) ? barColor : 'bg-slate-800'
            }`}
          />
        ))}
      </div>

      {result.errors.length > 0 && (
        <ul className="space-y-1 text-rose-300">
          {result.errors.map((err) => (
            <li key={err}>• {err}</li>
          ))}
        </ul>
      )}

      {result.errors.length === 0 && result.suggestions.length > 0 && (
        <p className="text-slate-400">{result.suggestions[0]}</p>
      )}
    </div>
  )
}
