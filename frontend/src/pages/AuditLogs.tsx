import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'
import type { SecurityEvent } from '../types'

const EVENT_COLUMNS: TableColumn<SecurityEvent>[] = [
  { key: 'timestamp', header: 'Timestamp', render: (event) => event.timestamp },
  { key: 'event_type', header: 'Event Type', render: (event) => event.event_type },
  { key: 'username', header: 'User', render: (event) => event.username ?? '—' },
  { key: 'ip_address', header: 'IP Address', render: (event) => event.ip_address ?? '—' },
  {
    key: 'success',
    header: 'Outcome',
    render: (event) => (event.success ? 'SUCCESS' : 'FAILED'),
  },
]

export function AuditLogs() {
  return (
    <ModulePlaceholder
      title="Audit Logs"
      description="Search immutable authentication, MFA, administrative, and automated-defense audit records."
      badge="Step 6.9"
      metrics={[
        { label: 'Audit Source', value: 'GET /api/admin/events', hint: 'Filter by event, user, or IP' },
        { label: 'Tracked Actions', value: 'Auth + Admin + Bans', hint: 'Full accountability trail' },
        { label: 'Retention', value: 'PostgreSQL', hint: 'Indexed event repository' },
        { label: 'Inspection', value: 'Structured Metadata', hint: 'Reason & IP context' },
      ]}
      panelTitle="Audit Trail Schema"
      panelDescription="Filterable audit log search, metadata inspection, and CSV/JSON export controls will be implemented in Step 6.9."
    >
      <DataTable
        columns={EVENT_COLUMNS}
        rows={[]}
        getRowKey={(row) => row.id}
        emptyMessage="Audit log table structure ready — events will load in Step 6.9."
      />
    </ModulePlaceholder>
  )
}
