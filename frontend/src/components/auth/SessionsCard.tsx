import { MonitorSmartphone, RefreshCw, Trash2 } from 'lucide-react'
import type { UserSession } from '../../types'
import { DataTable, type TableColumn } from '../tables/DataTable'

interface SessionsCardProps {
  sessions: UserSession[]
  loading: boolean
  revokingId: number | null
  revokingAll: boolean
  onRefresh: () => Promise<void>
  onRevokeSession: (sessionId: number) => Promise<void>
  onRevokeOthers: () => Promise<void>
}

function formatTimestamp(value: string | null): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function SessionsCard({
  sessions,
  loading,
  revokingId,
  revokingAll,
  onRefresh,
  onRevokeSession,
  onRevokeOthers,
}: SessionsCardProps) {
  const columns: TableColumn<UserSession>[] = [
    {
      key: 'device',
      header: 'Session',
      render: (session) => (
        <div className="flex items-center gap-2">
          <MonitorSmartphone className="h-4 w-4 shrink-0 text-slate-400" />
          <span className="max-w-xs truncate text-xs text-slate-200">
            {session.user_agent || 'Unknown client'}
          </span>
          {session.is_current && (
            <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
              Current
            </span>
          )}
        </div>
      ),
    },
    {
      key: 'ip',
      header: 'IP Address',
      render: (session) => (
        <code className="font-mono text-xs text-slate-300">{session.ip_address || '—'}</code>
      ),
    },
    {
      key: 'last_active',
      header: 'Last Active',
      render: (session) => (
        <span className="text-xs text-slate-400">{formatTimestamp(session.last_active_at)}</span>
      ),
    },
    {
      key: 'expires',
      header: 'Expires',
      render: (session) => (
        <span className="text-xs text-slate-400">{formatTimestamp(session.expires_at)}</span>
      ),
    },
    {
      key: 'action',
      header: 'Action',
      render: (session) => (
        <button
          type="button"
          disabled={revokingId === session.id}
          onClick={() => void onRevokeSession(session.id)}
          className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-950/30 px-2.5 py-1 text-xs font-medium text-rose-200 transition hover:bg-rose-900/40 disabled:opacity-50"
        >
          <Trash2 className="h-3.5 w-3.5" />
          <span>{revokingId === session.id ? 'Revoking...' : 'Revoke'}</span>
        </button>
      ),
    },
  ]

  const hasOtherSessions = sessions.some((session) => !session.is_current)

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Active Sessions</h2>
          <p className="text-xs text-slate-400">
            Review signed-in sessions for your account and revoke any unrecognized access.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void onRefresh()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          {hasOtherSessions && (
            <button
              type="button"
              disabled={revokingAll}
              onClick={() => void onRevokeOthers()}
              className="rounded-lg border border-rose-500/40 bg-rose-600/20 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-600/30 disabled:opacity-50"
            >
              {revokingAll ? 'Revoking...' : 'Revoke Other Sessions'}
            </button>
          )}
        </div>
      </div>

      <DataTable
        columns={columns}
        rows={sessions}
        getRowKey={(session) => session.id}
        emptyMessage={loading ? 'Loading active sessions...' : 'No active sessions found.'}
      />
    </section>
  )
}
