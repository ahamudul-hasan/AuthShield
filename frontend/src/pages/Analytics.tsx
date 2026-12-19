import { SecurityChartCard } from '../components/charts/SecurityChartCard'
import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function Analytics() {
  return (
    <ModulePlaceholder
      title="Security Analytics"
      description="Explore authentication success vs. failure ratios, anomaly baselines, and detection rule breakdowns."
      badge="Step 6.8"
      metrics={[
        { label: 'Charts Engine', value: 'Recharts', hint: 'Responsive visualization ready' },
        { label: 'Attack Patterns', value: 'Rule Breakdown', hint: 'Brute force, spray, stuffing' },
        { label: 'Anomaly Model', value: 'IsolationForest', hint: 'Behavioral risk scoring' },
        { label: 'Export Ready', value: 'JSON / CSV', hint: 'Prepared in reporting flow' },
      ]}
      panelTitle="Threat Distribution & Trends"
      panelDescription="Interactive charts summarizing attack frequencies, risk distribution, and login velocity trends will be wired in Step 6.8."
    >
      <SecurityChartCard
        title="Detection Confidence Distribution"
        subtitle="LOW / MEDIUM / HIGH / CRITICAL volume visualization slot"
      >
        <div className="flex h-52 items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
          Analytics chart placeholder (wired in Step 6.8)
        </div>
      </SecurityChartCard>
    </ModulePlaceholder>
  )
}
