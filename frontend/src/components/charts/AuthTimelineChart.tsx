import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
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
      <div className="flex h-64 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
        No authentication timeline buckets returned.
      </div>
    )
  }

  return (
    <div className="space-y-2">
      <div className="h-64 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <defs>
              <linearGradient id="authSuccessFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id="authFailureFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis
              dataKey="label"
              stroke="#64748b"
              tick={{ fill: '#94a3b8', fontSize: 11 }}
              minTickGap={16}
            />
            <YAxis
              stroke="#64748b"
              tick={{ fill: '#94a3b8', fontSize: 11 }}
              allowDecimals={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: '#020617',
                border: '1px solid #334155',
                borderRadius: '0.5rem',
                color: '#e2e8f0',
                fontSize: '12px',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
            <Area
              type="monotone"
              dataKey="successful_logins"
              name="Successful Logins"
              stroke="#10b981"
              strokeWidth={2}
              fill="url(#authSuccessFill)"
            />
            <Area
              type="monotone"
              dataKey="failed_logins"
              name="Failed Logins"
              stroke="#f43f5e"
              strokeWidth={2}
              fill="url(#authFailureFill)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      {!hasActivity && (
        <p className="text-center text-xs text-slate-500">
          Zero login events recorded in this time window.
        </p>
      )}
    </div>
  )
}
