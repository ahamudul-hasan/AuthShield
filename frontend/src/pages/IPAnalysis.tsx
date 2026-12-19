import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function IPAnalysis() {
  return (
    <ModulePlaceholder
      title="IP Analysis & Defense"
      description="Inspect suspicious source IPs, Fail2Ban containment status, shared-NAT safeguards, and active rate-limit throttling."
      badge="Step 6.7"
      metrics={[
        { label: 'Containment', value: 'Fail2Ban + App', hint: 'POST /api/defense/actions/:id/reverse' },
        { label: 'Shared NAT Guard', value: '>= 2 Users', hint: 'Falls back to throttle + review' },
        { label: 'Ban Threshold', value: 'Score >= 80', hint: 'CRITICAL confidence threshold' },
        { label: 'Throttle Limit', value: '2 / minute', hint: 'Temporary rate tightening' },
      ]}
      panelTitle="Source IP Reputation & Actions"
      panelDescription="IP history breakdown, temporary restriction management, and manual ban/unban controls will be implemented in Step 6.7."
    />
  )
}
