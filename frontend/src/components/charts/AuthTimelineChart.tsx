import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { AuthTimelinePoint } from '../../types'

interface AuthTimelineChartProps {
  data: AuthTimelinePoint[]
}

export function AuthTimelineChart({ data }: AuthTimelineChartProps) {
  const hasActivity = data.some(
    (point) => point.successful_logins > 0 || point.failed_logins > 0,
  )

  if (data.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center rounded-[6px] border border-dashed border-line text-[12px] text-muted">
        No authentication timeline data returned.
      </div>
    )
  }

  return (
    <div className="space-y-2">
      <div className="h-64 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis
              dataKey="label"
              stroke="var(--muted)"
              tick={{ fill: 'var(--muted)', fontSize: 11 }}
              minTickGap={18}
            />
            <YAxis
              stroke="var(--muted)"
              tick={{ fill: 'var(--muted)', fontSize: 11 }}
              allowDecimals={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: 'var(--surface)',
                border: '1px solid var(--border)',
                borderRadius: '8px',
                color: 'var(--text)',
                fontSize: '12px',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '12px', color: 'var(--muted)' }} />
            <Line
              type="monotone"
              dataKey="successful_logins"
              name="Successful logins"
              stroke="var(--success)"
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4 }}
            />
            <Line
              type="monotone"
              dataKey="failed_logins"
              name="Failed logins"
              stroke="var(--sev-critical)"
              strokeWidth={2}
              dot={false}
              activeDot={{ r: 4 }}
            />
          </LineChart>
        </ResponsiveContainer>
      </div>
      {!hasActivity && (
        <p className="text-center text-[12px] text-muted">
          No login events recorded in this time window.
        </p>
      )}
    </div>
  )
}
