import {
  AlertTriangle,
  Eye,
  KeyRound,
  LockOpen,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  UserCheck,
  UserX,
  Users,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { DataTable, type TableColumn } from '../components/tables/DataTable'
import { useAuth } from '../hooks/useAuth'
import { adminApi, extractApiError } from '../services/api'
import type { SecurityEvent, User } from '../types'

function formatTimestamp(value: string | null | undefined): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

export function UserSecurity() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [users, setUsers] = useState<User[]>([])
  const [selectedUser, setSelectedUser] = useState<User | null>(null)
  const [userEvents, setUserEvents] = useState<SecurityEvent[]>([])
  const [eventsTotal, setEventsTotal] = useState(0)

  const [searchQuery, setSearchQuery] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [mfaFilter, setMfaFilter] = useState<'all' | 'enabled' | 'disabled'>('all')
  const [postureFilter, setPostureFilter] = useState<'all' | 'locked' | 'inactive' | 'flagged'>(
    'all',
  )

  const [loading, setLoading] = useState(false)
  const [busyAction, setBusyAction] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [statusMsg, setStatusMsg] = useState<string | null>(null)

  const fetchUsers = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await adminApi.listUsers()
      const incoming = response.data.users
      setUsers(incoming)
      setSelectedUser((prev) => {
        if (!incoming.length) {
          return null
        }
        if (prev) {
          return incoming.find((item) => item.id === prev.id) ?? incoming[0]
        }
        return incoming[0]
      })
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load user security list.').message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false

    const loadInitial = async () => {
      try {
        const response = await adminApi.listUsers()
        if (!cancelled) {
          const incoming = response.data.users
          setUsers(incoming)
          setSelectedUser((prev) => {
            if (!incoming.length) {
              return null
            }
            if (prev) {
              return incoming.find((item) => item.id === prev.id) ?? incoming[0]
            }
            return incoming[0]
          })
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load user security list.').message)
        }
      }
    }

    void loadInitial()
    return () => {
      cancelled = true
    }
  }, [isAdmin])

  const selectedUserId = selectedUser?.id ?? null

  const refreshSelectedEvents = useCallback(async (userId: number) => {
    try {
      const response = await adminApi.listEvents({ user_id: userId, limit: 20 })
      setUserEvents(response.data.events)
      setEventsTotal(response.data.total)
    } catch {
      setUserEvents([])
      setEventsTotal(0)
    }
  }, [])

  useEffect(() => {
    if (!isAdmin || selectedUserId === null) {
      return
    }
    let cancelled = false

    const loadEvents = async () => {
      try {
        const response = await adminApi.listEvents({ user_id: selectedUserId, limit: 20 })
        if (!cancelled) {
          setUserEvents(response.data.events)
          setEventsTotal(response.data.total)
        }
      } catch {
        if (!cancelled) {
          setUserEvents([])
          setEventsTotal(0)
        }
      }
    }

    void loadEvents()
    return () => {
      cancelled = true
    }
  }, [isAdmin, selectedUserId])

  const handleRoleChange = async (target: User, nextRole: 'admin' | 'user') => {
    setBusyAction(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const response = await adminApi.updateUserRole(target.id, nextRole)
      setStatusMsg(response.data.message)
      await fetchUsers()
      await refreshSelectedEvents(target.id)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to update user role.').message)
    } finally {
      setBusyAction(false)
    }
  }

  const handleToggleStatus = async (target: User) => {
    setBusyAction(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const response = await adminApi.updateUserStatus(target.id, !target.is_active)
      setStatusMsg(response.data.message)
      await fetchUsers()
      await refreshSelectedEvents(target.id)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to update account status.').message)
    } finally {
      setBusyAction(false)
    }
  }

  const handleUnlock = async (target: User) => {
    setBusyAction(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const response = await adminApi.unlockUser(target.id)
      setStatusMsg(response.data.message)
      await fetchUsers()
      await refreshSelectedEvents(target.id)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to unlock account.').message)
    } finally {
      setBusyAction(false)
    }
  }

  const handleRevokeSessions = async (target: User) => {
    setBusyAction(true)
    setErrorMsg(null)
    setStatusMsg(null)
    try {
      const response = await adminApi.revokeUserSessions(target.id)
      setStatusMsg(response.data.message)
      await fetchUsers()
      await refreshSelectedEvents(target.id)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to revoke user sessions.').message)
    } finally {
      setBusyAction(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and per-user security events."
        badge="Step 6.8"
      >
        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-6 text-sm text-slate-400">
          Checking session status...
        </div>
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and per-user security events."
        badge="Step 6.8"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Administrator sign-in required</h2>
          <p className="text-sm text-slate-400">
            User security management endpoints (<code className="text-indigo-300">/api/users</code>)
            require administrator authorization.
          </p>
          <Link
            to="/login"
            className="inline-block rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
          >
            Sign In
          </Link>
        </div>
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and per-user security events."
        badge="Step 6.8"
      >
        <AlertBanner
          variant="warning"
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Normal users cannot access administrator user-management APIs.`}
          action={
            <Link
              to="/account-security"
              className="inline-block rounded-md border border-amber-500/40 bg-slate-900 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-slate-800"
            >
              Go to Account Security
            </Link>
          }
        />
      </PageShell>
    )
  }

  const filteredUsers = users.filter((u) => {
    const q = searchQuery.trim().toLowerCase()
    if (
      q &&
      !u.username.toLowerCase().includes(q) &&
      !u.email.toLowerCase().includes(q)
    ) {
      return false
    }
    if (roleFilter && u.role !== roleFilter) {
      return false
    }
    if (mfaFilter === 'enabled' && !u.mfa_enabled) {
      return false
    }
    if (mfaFilter === 'disabled' && u.mfa_enabled) {
      return false
    }
    if (postureFilter === 'locked' && !u.is_locked) {
      return false
    }
    if (postureFilter === 'inactive' && u.is_active) {
      return false
    }
    if (postureFilter === 'flagged' && !u.flagged_for_review) {
      return false
    }
    return true
  })

  const mfaEnabledCount = users.filter((u) => u.mfa_enabled).length
  const lockedOrFlaggedCount = users.filter(
    (u) => u.is_locked || u.flagged_for_review || !u.is_active,
  ).length
  const totalSessionsCount = users.reduce(
    (sum, u) => sum + (u.active_sessions_count ?? 0),
    0,
  )

  const userColumns: TableColumn<User>[] = [
    {
      key: 'username',
      header: 'Username',
      render: (row) => (
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <span className="font-medium text-white">{row.username}</span>
            {row.flagged_for_review && (
              <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                Review
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400">{row.email}</p>
        </div>
      ),
    },
    {
      key: 'role',
      header: 'Role',
      render: (row) => (
        <span
          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
            row.role === 'admin'
              ? 'border-indigo-500/40 bg-indigo-500/15 text-indigo-300'
              : 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {row.role}
        </span>
      ),
    },
    {
      key: 'mfa',
      header: 'MFA Status',
      render: (row) => (
        <span
          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
            row.mfa_enabled
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
          }`}
        >
          {row.mfa_enabled ? 'Enabled' : 'Disabled'}
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Account Status',
      render: (row) => {
        if (!row.is_active) {
          return (
            <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[11px] font-medium text-rose-300">
              Disabled
            </span>
          )
        }
        if (row.is_locked) {
          return (
            <span className="rounded-full border border-orange-500/40 bg-orange-500/15 px-2.5 py-0.5 text-[11px] font-medium text-orange-300">
              Locked
            </span>
          )
        }
        return (
          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
            Active
          </span>
        )
      },
    },
    {
      key: 'sessions',
      header: 'Active Sessions',
      render: (row) => (
        <span className="font-mono text-xs text-slate-200">
          {row.active_sessions_count ?? 0}
        </span>
      ),
    },
    {
      key: 'inspect',
      header: 'Inspect',
      render: (row) => (
        <button
          type="button"
          onClick={() => setSelectedUser(row)}
          className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition ${
            selectedUser?.id === row.id
              ? 'border-indigo-500/50 bg-indigo-600/25 text-indigo-200'
              : 'border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
          }`}
        >
          <Eye className="h-3.5 w-3.5" />
          <span>Manage</span>
        </button>
      ),
    },
  ]

  const eventColumns: TableColumn<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Timestamp',
      render: (ev) => <span className="text-xs text-slate-400">{formatTimestamp(ev.timestamp)}</span>,
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (ev) => <span className="font-mono text-xs text-indigo-300">{ev.event_type}</span>,
    },
    {
      key: 'source_ip',
      header: 'Source IP',
      render: (ev) => <span className="font-mono text-xs text-slate-300">{ev.source_ip || '—'}</span>,
    },
    {
      key: 'outcome',
      header: 'Outcome',
      render: (ev) => (
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            ev.success === true
              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
              : ev.success === false
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
          }`}
        >
          {ev.success === true ? 'SUCCESS' : ev.success === false ? 'FAILURE' : 'INFO'}
        </span>
      ),
    },
  ]

  return (
    <PageShell
      title="User Security"
      description="Monitor account posture, MFA enrollment, lockouts, active sessions, and audited administrative controls."
      badge="Step 6.8"
      actions={
        <button
          type="button"
          disabled={loading}
          onClick={() => void fetchUsers()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      }
    >
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {statusMsg && <AlertBanner variant="success" message={statusMsg} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Total Accounts"
          value={users.length}
          hint="Registered users"
          icon={<Users className="h-4 w-4" />}
        />
        <StatCard
          label="MFA Enabled"
          value={mfaEnabledCount}
          hint={
            users.length > 0
              ? `${Math.round((mfaEnabledCount / users.length) * 100)}% adoption`
              : 'TOTP coverage'
          }
          tone="success"
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Locked / Flagged"
          value={lockedOrFlaggedCount}
          hint="Needs admin attention"
          tone={lockedOrFlaggedCount > 0 ? 'warning' : 'default'}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <StatCard
          label="Active Sessions"
          value={totalSessionsCount}
          hint="Across all accounts"
          icon={<KeyRound className="h-4 w-4" />}
        />
      </div>

      <div className="grid gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="space-y-1">
          <label htmlFor="user-search" className="block text-xs font-medium text-slate-400">
            Search Username or Email
          </label>
          <input
            id="user-search"
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter accounts..."
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="user-role-filter" className="block text-xs font-medium text-slate-400">
            Role
          </label>
          <select
            id="user-role-filter"
            value={roleFilter}
            onChange={(e) => setRoleFilter(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All roles</option>
            <option value="admin">admin</option>
            <option value="user">user</option>
          </select>
        </div>

        <div className="space-y-1">
          <label htmlFor="user-mfa-filter" className="block text-xs font-medium text-slate-400">
            MFA Status
          </label>
          <select
            id="user-mfa-filter"
            value={mfaFilter}
            onChange={(e) => setMfaFilter(e.target.value as 'all' | 'enabled' | 'disabled')}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="all">All MFA states</option>
            <option value="enabled">MFA Enabled</option>
            <option value="disabled">MFA Disabled</option>
          </select>
        </div>

        <div className="space-y-1">
          <label
            htmlFor="user-posture-filter"
            className="block text-xs font-medium text-slate-400"
          >
            Account Posture
          </label>
          <select
            id="user-posture-filter"
            value={postureFilter}
            onChange={(e) =>
              setPostureFilter(e.target.value as 'all' | 'locked' | 'inactive' | 'flagged')
            }
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-indigo-500 focus:outline-none"
          >
            <option value="all">All statuses</option>
            <option value="locked">Temporarily Locked</option>
            <option value="inactive">Disabled Accounts</option>
            <option value="flagged">Flagged for Review</option>
          </select>
        </div>
      </div>

      <DataTable
        columns={userColumns}
        rows={filteredUsers}
        getRowKey={(row) => row.id}
        emptyMessage="No user accounts match the active filters."
      />

      {selectedUser && (
        <section className="space-y-5 rounded-xl border border-slate-800 bg-slate-950/70 p-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-base font-semibold text-white">
                  {selectedUser.username} (#{selectedUser.id})
                </h2>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-xs text-slate-300">
                  {selectedUser.email}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Algorithm: {selectedUser.password_algorithm ?? 'argon2id'} • Failed attempts:{' '}
                {selectedUser.failed_attempts ?? 0} • Last login:{' '}
                {formatTimestamp(selectedUser.last_login_at)}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={busyAction || selectedUser.id === user.id}
                onClick={() =>
                  void handleRoleChange(
                    selectedUser,
                    selectedUser.role === 'admin' ? 'user' : 'admin',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-600/30 disabled:opacity-40"
              >
                <UserCheck className="h-3.5 w-3.5" />
                <span>
                  {selectedUser.role === 'admin' ? 'Demote to User' : 'Promote to Admin'}
                </span>
              </button>

              <button
                type="button"
                disabled={busyAction || selectedUser.id === user.id}
                onClick={() => void handleToggleStatus(selectedUser)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium disabled:opacity-40 ${
                  selectedUser.is_active
                    ? 'border-rose-500/40 bg-rose-600/20 text-rose-200 hover:bg-rose-600/30'
                    : 'border-emerald-500/40 bg-emerald-600/20 text-emerald-200 hover:bg-emerald-600/30'
                }`}
              >
                {selectedUser.is_active ? (
                  <>
                    <UserX className="h-3.5 w-3.5" />
                    <span>Disable Account</span>
                  </>
                ) : (
                  <>
                    <UserCheck className="h-3.5 w-3.5" />
                    <span>Activate Account</span>
                  </>
                )}
              </button>

              {(selectedUser.is_locked || (selectedUser.failed_attempts ?? 0) > 0) && (
                <button
                  type="button"
                  disabled={busyAction}
                  onClick={() => void handleUnlock(selectedUser)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-600/20 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-600/30 disabled:opacity-40"
                >
                  <LockOpen className="h-3.5 w-3.5" />
                  <span>Unlock Account</span>
                </button>
              )}

              <button
                type="button"
                disabled={busyAction || (selectedUser.active_sessions_count ?? 0) === 0}
                onClick={() => void handleRevokeSessions(selectedUser)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
              >
                <ShieldOff className="h-3.5 w-3.5" />
                <span>Revoke Sessions</span>
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <h3 className="text-xs font-semibold tracking-wider text-slate-400 uppercase">
              Recent Security Events for {selectedUser.username} ({eventsTotal} total)
            </h3>
            <DataTable
              columns={eventColumns}
              rows={userEvents}
              getRowKey={(ev) => ev.id}
              emptyMessage="No security events recorded for this user yet."
            />
          </div>
        </section>
      )}
    </PageShell>
  )
}
