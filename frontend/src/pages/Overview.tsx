import { SecurityChartCard } from '../components/charts/SecurityChartCard'
import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function Overview() {
  return (
    <ModulePlaceholder
      title="Security Overview"
      description="High-level operational telemetry across users, authentication traffic, active alerts, and automated defense actions."
      badge="Step 6.4"
      metrics={[
        { label: 'Total Users', value: '—', hint: 'GET /api/dashboard/summary' },
        { label: 'Security Events', value: '—', hint: '24h authentication stream' },
        { label: 'Active Alerts', value: '—', hint: 'Open & investigating findings', tone: 'warning' },
        { label: 'Active Sessions', value: '—', hint: 'Currently valid user sessions', tone: 'success' },
      ]}
      panelTitle="Overview Telemetry & Recent Activity"
      panelDescription="Live KPI metrics, alert feed preview, and timeline charts will be connected in Step 6.4."
    >
      <SecurityChartCard
        title="Authentication Event Volume"
        subtitle="Timeline visualization slot configured with Recharts support"
      >
        <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
          Overview timeline chart placeholder (wired in Step 6.4)
        </div>
      </SecurityChartCard>
    </ModulePlaceholder>
  )
}
