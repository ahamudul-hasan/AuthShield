interface RiskBarProps {
  score: number
  showLabels?: boolean
  className?: string
}

function getRiskColor(score: number): { fill: string; text: string; band: string } {
  if (score >= 80) {
    return { fill: 'bg-sev-critical', text: 'text-sev-critical', band: 'Critical' }
  }
  if (score >= 60) {
    return { fill: 'bg-sev-high', text: 'text-sev-high', band: 'High' }
  }
  if (score >= 30) {
    return { fill: 'bg-sev-medium', text: 'text-sev-medium', band: 'Medium' }
  }
  return { fill: 'bg-sev-low', text: 'text-sev-low', band: 'Low' }
}

const THRESHOLDS = [30, 60, 80]

export function RiskBar({ score, showLabels = true, className = '' }: RiskBarProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)))
  const { fill, text, band } = getRiskColor(clamped)

  return (
    <div className={`space-y-1.5 ${className}`}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-[12px] font-medium text-muted">Risk score</span>
        <span className="flex items-baseline gap-1.5">
          <span className={`text-[16px] font-semibold tabular-nums ${text}`}>{clamped}</span>
          <span className="text-[12px] text-muted tabular-nums">/ 100 · {band}</span>
        </span>
      </div>

      <div
        role="meter"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={clamped}
        aria-label={`Risk score ${clamped} out of 100 (${band})`}
        className="relative h-2.5 w-full overflow-hidden rounded-[6px] border border-line bg-surface-subtle"
      >
        <div
          className={`h-full transition-all duration-200 ease-out ${fill}`}
          style={{ width: `${clamped}%` }}
        />
        {THRESHOLDS.map((mark) => (
          <span
            key={mark}
            aria-hidden="true"
            className="absolute inset-y-0 w-px bg-surface/90"
            style={{ left: `${mark}%` }}
          />
        ))}
      </div>

      {showLabels && (
        <div className="relative h-4 text-[11px] text-muted tabular-nums">
          <span className="absolute left-0">0</span>
          {THRESHOLDS.map((mark) => (
            <span
              key={mark}
              className="absolute -translate-x-1/2"
              style={{ left: `${mark}%` }}
            >
              {mark}
            </span>
          ))}
          <span className="absolute right-0">100</span>
        </div>
      )}
    </div>
  )
}
