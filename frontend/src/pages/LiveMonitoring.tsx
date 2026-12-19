import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function LiveMonitoring() {
  return (
    <ModulePlaceholder
      title="Live Monitoring"
      description="Real-time security event feed, active threats, and automated defense enforcement."
      badge="Step 6.5 / 6.10"
      metrics={[
        { label: 'Stream Transport', value: 'REST + WebSocket', hint: 'Socket.IO added in Step 6.10' },
        { label: 'Event Types', value: 'Login / MFA / Lockout', hint: 'Structured event collector' },
        { label: 'Rate Limiting', value: 'Dynamic Caps', hint: 'IP & account thresholds' },
        { label: 'Auto-Response', value: 'Active Policy', hint: 'GET /api/defense/actions' },
      ]}
      panelTitle="Live Authentication Feed"
      panelDescription="Streaming authentication events, real-time alert notifications, and active throttling/IP restrictions will be integrated in Steps 6.5 and 6.10."
    />
  )
}
