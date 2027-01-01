import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { AlertSeverityCount } from '../../types'

interface AlertSeverityChartProps {
  data: AlertSeverityCount[]
}

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'var(--sev-critical)',
  HIGH: 'var(--sev-high)',
  MEDIUM: 'var(--sev-medium)',
  LOW: 'var(--sev-low)',
}

const SEVERITY_LABELS: Record<string, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
}

export function AlertSeverityChart({ data }: AlertSeverityChartProps) {
  const totalAlerts = data.reduce((sum, item) => sum + item.count, 0)

  if (data.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center rounded-[6px] border border-dashed border-line text-[12px] text-muted">
        No alert severity data available.
      </div>
    )
  }

  const chartData = data.map((item) => ({
    ...item,
    label: SEVERITY_LABELS[item.severity] ?? item.severity,
  }))

  return (
    <div className="space-y-2">
      <div className="h-64 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
            <XAxis
              dataKey="label"
              stroke="var(--muted)"
              tick={{ fill: 'var(--muted)', fontSize: 12 }}
            />
            <YAxis
              stroke="var(--muted)"
              tick={{ fill: 'var(--muted)', fontSize: 12 }}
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
            <Bar dataKey="count" name="Total alerts" radius={[4, 4, 0, 0]}>
              {chartData.map((entry) => (
                <Cell
                  key={entry.severity}
                  fill={SEVERITY_COLORS[entry.severity] ?? 'var(--accent)'}
                />
              ))}
            </Bar>
            <Bar
              dataKey="open_count"
              name="Open / investigating"
              fill="var(--accent)"
              fillOpacity={0.35}
              radius={[4, 4, 0, 0]}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      {totalAlerts === 0 && (
        <p className="text-center text-[12px] text-muted">No security alerts recorded yet.</p>
      )}
    </div>
  )
}
