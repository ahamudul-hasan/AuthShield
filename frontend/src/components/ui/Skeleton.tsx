interface SkeletonProps {
  className?: string
}

export function Skeleton({ className = '' }: SkeletonProps) {
  return (
    <div
      aria-hidden="true"
      className={`animate-skeleton rounded-[6px] bg-surface-subtle ${className}`}
    />
  )
}

export function SkeletonRows({ rows = 5, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="divide-y divide-line" aria-hidden="true">
      {Array.from({ length: rows }).map((_, rowIdx) => (
        <div
          key={rowIdx}
          className="grid gap-4 px-4 py-3"
          style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}
        >
          {Array.from({ length: columns }).map((__, colIdx) => (
            <Skeleton
              key={colIdx}
              className={`h-4 ${colIdx === 0 ? 'w-3/4' : colIdx === columns - 1 ? 'w-1/2' : 'w-4/5'}`}
            />
          ))}
        </div>
      ))}
    </div>
  )
}

export function SkeletonChart({ heightClass = 'h-56' }: { heightClass?: string }) {
  return (
    <div
      aria-hidden="true"
      className={`flex ${heightClass} items-end gap-2 rounded-[6px] border border-line bg-surface-subtle/40 p-4`}
    >
      {[38, 62, 48, 76, 54, 84, 42, 68, 52, 72, 44, 60].map((pct, idx) => (
        <div
          key={idx}
          className="animate-skeleton flex-1 rounded-t-[4px] bg-surface-subtle"
          style={{ height: `${pct}%` }}
        />
      ))}
    </div>
  )
}
