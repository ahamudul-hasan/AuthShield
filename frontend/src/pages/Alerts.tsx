import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'
import type { SecurityAlert } from '../types'

const ALERT_COLUMNS: TableColumn<SecurityAlert>[] = [
  { key: 'id', header: 'ID', render: (alert) => `#${alert.id}` },
  { key: 'severity', header: 'Severity', render: (alert) => alert.severity },
  { key: 'title', header: 'Alert', render: (alert) => alert.title },
  { key: 'ip_address', header: 'Source IP', render: (alert) => alert.ip_address ?? '—' },
  { key: 'status', header: 'Status', render: (alert) => alert.status },
]

export function Alerts() {
  return (
    <ModulePlaceholder
      title="Security Alerts"
      description="Investigate rule-based and behavioral findings, review evidence payloads, and transition alert statuses."
      badge="Step 6.6"
      metrics={[
        { label: 'Workflow States', value: 5, hint: 'NEW to RESOLVED / FALSE_POSITIVE' },
        { label: 'Risk Scoring', value: '0 – 100', hint: 'Confidence-weighted severity' },
        { label: 'Rule Engine', value: 'Brute Force / Spray', hint: 'Credential stuffing & MFA' },
        { label: 'Admin Audit', value: 'Enabled', hint: 'Status changes logged' },
      ]}
      panelTitle="Alert Queue Schema"
      panelDescription="Interactive filters, detail inspection drawer, and status transitions will connect to /api/alerts in Step 6.6."
    >
      <DataTable
        columns={ALERT_COLUMNS}
        rows={[]}
        getRowKey={(row) => row.id}
        emptyMessage="Alert table structure ready — live alerts will load in Step 6.6."
      />
    </ModulePlaceholder>
  )
}
