import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function Settings() {
  return (
    <ModulePlaceholder
      title="Security Settings"
      description="Inspect active Argon2id, rate-limiting, automated-response policy thresholds, and Fail2Ban integration settings."
      badge="Step 6.9"
      metrics={[
        { label: 'Auto-Response', value: 'Policy Driven', hint: 'GET /api/defense/policy' },
        { label: 'High Threshold', value: 'Score >= 60', hint: 'Throttle & account review' },
        { label: 'Critical Threshold', value: 'Score >= 80', hint: 'Temporary IP restriction' },
        { label: 'Backend Health', value: 'GET /api/health', hint: 'Database & service status' },
      ]}
      panelTitle="Platform Policy Overview"
      panelDescription="Read-only and configurable security policy views (thresholds, allowlists, Fail2Ban status) will be wired in Step 6.9."
    />
  )
}
