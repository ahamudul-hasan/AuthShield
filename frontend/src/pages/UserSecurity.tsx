import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  Button,
  ConfirmModal,
  Drawer,
  ErrorState,
  Input,
  LoadingState,
  OutcomeBadge,
  Select,
  Stat,
  StatusBadge,
  Table,
  useToast,
  type ColumnDef,
} from '../components/ui'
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

type PendingAction =
  | { kind: 'revoke_sessions'; user: User }
  | { kind: 'toggle_status'; user: User }
  | { kind: 'role_change'; user: User; nextRole: 'admin' | 'user' }
  | { kind: 'unlock'; user: User }

export function UserSecurity() {
  const { user, loading: authLoading } = useAuth()
  const { pushToast } = useToast()
  const isAdmin = user?.role === 'admin'

  const [users, setUsers] = useState<User[]>([])
  const [selectedUserId, setSelectedUserId] = useState<number | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [userEvents, setUserEvents] = useState<SecurityEvent[]>([])
  const [eventsTotal, setEventsTotal] = useState(0)
  const [eventsLoading, setEventsLoading] = useState(false)

  const [searchQuery, setSearchQuery] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [mfaFilter, setMfaFilter] = useState<'all' | 'enabled' | 'disabled'>('all')
  const [postureFilter, setPostureFilter] = useState<'all' | 'locked' | 'inactive' | 'flagged'>(
    'all',
  )

  const [loading, setLoading] = useState(false)
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null)
  const [busyAction, setBusyAction] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const fetchUsers = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const response = await adminApi.listUsers()
      setUsers(response.data.users)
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
    const load = async () => {
      try {
        const response = await adminApi.listUsers()
        if (!cancelled) {
          setUsers(response.data.users)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load user security list.').message)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin])

  const loadUserEvents = useCallback(async (userId: number) => {
    setEventsLoading(true)
    try {
      const response = await adminApi.listEvents({ user_id: userId, limit: 20 })
      setUserEvents(response.data.events)
      setEventsTotal(response.data.total)
    } catch {
      setUserEvents([])
      setEventsTotal(0)
    } finally {
      setEventsLoading(false)
    }
  }, [])

  const handleOpenUser = (target: User) => {
    setSelectedUserId(target.id)
    setDrawerOpen(true)
    void loadUserEvents(target.id)
  }

  const selectedUser = users.find((u) => u.id === selectedUserId) ?? null

  const executePendingAction = async () => {
    if (!pendingAction) {
      return
    }
    setBusyAction(true)
    setErrorMsg(null)
    try {
      let message = ''
      if (pendingAction.kind === 'revoke_sessions') {
        const res = await adminApi.revokeUserSessions(pendingAction.user.id)
        message = res.data.message
      } else if (pendingAction.kind === 'toggle_status') {
        const res = await adminApi.updateUserStatus(
          pendingAction.user.id,
          !pendingAction.user.is_active,
        )
        message = res.data.message
      } else if (pendingAction.kind === 'role_change') {
        const res = await adminApi.updateUserRole(pendingAction.user.id, pendingAction.nextRole)
        message = res.data.message
      } else if (pendingAction.kind === 'unlock') {
        const res = await adminApi.unlockUser(pendingAction.user.id)
        message = res.data.message
      }
      pushToast({ variant: 'success', title: message })
      setPendingAction(null)
      await fetchUsers()
      await loadUserEvents(pendingAction.user.id)
    } catch (err) {
      const message = extractApiError(err, 'Action failed.').message
      setErrorMsg(message)
      pushToast({ variant: 'error', title: 'Action failed', description: message })
    } finally {
      setBusyAction(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and recent events."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and recent events."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="User security management requires administrator authorization."
          action={
            <Link
              to="/login"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[13px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Sign in
            </Link>
          }
        />
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="User Security"
        description="Inspect account roles, MFA enrollment, lockouts, active sessions, and recent events."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Normal users cannot access administrator user-management APIs.`}
          action={
            <Link
              to="/account-security"
              className="inline-flex h-8 items-center rounded-[6px] border border-line bg-surface px-3 text-[13px] font-medium text-fg hover:bg-surface-subtle"
            >
              Go to Account Security
            </Link>
          }
        />
      </PageShell>
    )
  }

  const filteredUsers = users.filter((item) => {
    const q = searchQuery.trim().toLowerCase()
    if (q && !item.username.toLowerCase().includes(q) && !item.email.toLowerCase().includes(q)) {
      return false
    }
    if (roleFilter && item.role !== roleFilter) {
      return false
    }
    if (mfaFilter === 'enabled' && !item.mfa_enabled) {
      return false
    }
    if (mfaFilter === 'disabled' && item.mfa_enabled) {
      return false
    }
    if (postureFilter === 'locked' && !item.is_locked) {
      return false
    }
    if (postureFilter === 'inactive' && item.is_active) {
      return false
    }
    if (postureFilter === 'flagged' && !item.flagged_for_review) {
      return false
    }
    return true
  })

  const mfaEnabledCount = users.filter((u) => u.mfa_enabled).length
  const lockedOrFlaggedCount = users.filter((u) => u.is_locked || u.flagged_for_review).length
  const totalSessions = users.reduce((sum, u) => sum + (u.active_sessions_count ?? 0), 0)

  const columns: ColumnDef<User>[] = [
    {
      key: 'username',
      header: 'Username',
      render: (item) => (
        <div>
          <p className="font-mono text-[12px] font-medium text-fg">{item.username}</p>
          <p className="text-[11px] text-muted">{item.email}</p>
        </div>
      ),
    },
    {
      key: 'role',
      header: 'Role',
      render: (item) => (
        <StatusBadge
          label={item.role === 'admin' ? 'Admin' : 'User'}
          tone={item.role === 'admin' ? 'accent' : 'neutral'}
          icon="dot"
        />
      ),
    },
    {
      key: 'mfa',
      header: 'MFA',
      render: (item) =>
        item.mfa_enabled ? (
          <StatusBadge label="Enabled" tone="success" icon="mfa-on" />
        ) : (
          <StatusBadge label="Disabled" tone="medium" icon="mfa-off" />
        ),
    },
    {
      key: 'status',
      header: 'Account status',
      render: (item) =>
        !item.is_active ? (
          <StatusBadge label="Disabled" tone="critical" icon="ban" />
        ) : item.is_locked ? (
          <StatusBadge label="Locked" tone="high" icon="lock" />
        ) : item.flagged_for_review ? (
          <StatusBadge label="Review" tone="medium" icon="dot" />
        ) : (
          <StatusBadge label="Active" tone="success" icon="check" />
        ),
    },
    {
      key: 'sessions',
      header: 'Active sessions',
      align: 'right',
      render: (item) => <span className="tabular-nums">{item.active_sessions_count ?? 0}</span>,
    },
  ]

  const eventColumns: ColumnDef<SecurityEvent>[] = [
    {
      key: 'timestamp',
      header: 'Time',
      render: (ev) => <span className="text-[12px] text-muted">{formatTimestamp(ev.timestamp)}</span>,
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (ev) => <span className="font-mono text-[12px] text-fg">{ev.event_type}</span>,
    },
    {
      key: 'source_ip',
      header: 'IP',
      render: (ev) => <span className="font-mono text-[12px] text-muted">{ev.source_ip || '—'}</span>,
    },
    {
      key: 'outcome',
      header: 'Result',
      render: (ev) => <OutcomeBadge success={ev.success} />,
    },
  ]

  const modalCopy = pendingAction
    ? pendingAction.kind === 'revoke_sessions'
      ? {
          title: 'Revoke all sessions',
          description: 'Signs this user out from every active device immediately.',
          confirmLabel: 'Revoke sessions',
          danger: true,
        }
      : pendingAction.kind === 'toggle_status'
        ? {
            title: pendingAction.user.is_active ? 'Disable account' : 'Enable account',
            description: pendingAction.user.is_active
              ? 'Prevents this account from signing in until re-enabled.'
              : 'Allows this account to sign in again.',
            confirmLabel: pendingAction.user.is_active ? 'Disable account' : 'Enable account',
            danger: pendingAction.user.is_active,
          }
        : pendingAction.kind === 'unlock'
          ? {
              title: 'Unlock account',
              description: 'Clears the active temporary lockout and resets failed attempt counts.',
              confirmLabel: 'Unlock account',
              danger: false,
            }
          : {
              title: `Change role to ${pendingAction.nextRole}`,
              description: `Updates permissions for this account to ${pendingAction.nextRole}.`,
              confirmLabel: 'Change role',
              danger: pendingAction.nextRole === 'user',
            }
    : null

  return (
    <PageShell
      title="User Security"
      description="Monitor account posture, MFA enrollment, lockouts, active sessions, and recent events."
      actions={
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void fetchUsers()}
        >
          Refresh
        </Button>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchUsers()} />}

      <div className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 lg:grid-cols-4 lg:divide-x lg:divide-line">
        <Stat label="Total accounts" value={users.length} />
        <Stat
          label="MFA enabled"
          value={mfaEnabledCount}
          tone={mfaEnabledCount > 0 ? 'success' : 'medium'}
          className="lg:pl-5"
        />
        <Stat
          label="Locked / flagged"
          value={lockedOrFlaggedCount}
          tone={lockedOrFlaggedCount > 0 ? 'high' : 'default'}
          className="lg:pl-5"
        />
        <Stat label="Active sessions" value={totalSessions} className="lg:pl-5" />
      </div>

      <div className="grid gap-3 rounded-[10px] border border-line bg-surface p-4 sm:grid-cols-2 lg:grid-cols-4">
        <Input
          id="user-search"
          label="Search accounts"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Username or email"
        />
        <Select
          id="user-role-filter"
          label="Role"
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value)}
        >
          <option value="">All roles</option>
          <option value="admin">Admin</option>
          <option value="user">User</option>
        </Select>
        <Select
          id="user-mfa-filter"
          label="MFA"
          value={mfaFilter}
          onChange={(e) => setMfaFilter(e.target.value as 'all' | 'enabled' | 'disabled')}
        >
          <option value="all">All</option>
          <option value="enabled">Enabled</option>
          <option value="disabled">Disabled</option>
        </Select>
        <Select
          id="user-posture-filter"
          label="Status"
          value={postureFilter}
          onChange={(e) =>
            setPostureFilter(e.target.value as 'all' | 'locked' | 'inactive' | 'flagged')
          }
        >
          <option value="all">All statuses</option>
          <option value="locked">Locked</option>
          <option value="flagged">Flagged for review</option>
          <option value="inactive">Disabled</option>
        </Select>
      </div>

      <Table
        caption="Registered accounts and security posture"
        columns={columns}
        rows={filteredUsers}
        getRowKey={(item) => item.id}
        loading={loading && users.length === 0}
        dense
        onRowClick={handleOpenUser}
        selectedKey={drawerOpen ? selectedUserId : null}
        emptyMessage="No user accounts match your filters."
      />

      <Drawer
        open={drawerOpen && selectedUser !== null}
        onClose={() => setDrawerOpen(false)}
        title={selectedUser ? <span className="font-mono">{selectedUser.username}</span> : ''}
        subtitle={selectedUser?.email}
      >
        {selectedUser && (
          <div className="space-y-6">
            <dl className="grid grid-cols-2 gap-4 rounded-[10px] border border-line bg-surface-subtle/50 p-4 text-[13px]">
              <div>
                <dt className="text-[12px] text-muted">Role</dt>
                <dd className="mt-1 font-medium text-fg">{selectedUser.role}</dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">MFA</dt>
                <dd className="mt-1 font-medium text-fg">
                  {selectedUser.mfa_enabled ? 'Enabled' : 'Disabled'}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Active sessions</dt>
                <dd className="mt-1 font-medium text-fg tabular-nums">
                  {selectedUser.active_sessions_count ?? 0}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Failed attempts</dt>
                <dd className="mt-1 font-medium text-fg tabular-nums">
                  {selectedUser.failed_attempts ?? 0}
                </dd>
              </div>
            </dl>

            <section className="space-y-2.5">
              <h3 className="text-[12px] font-semibold text-muted">Actions</h3>
              <div className="flex flex-wrap gap-2">
                {selectedUser.is_locked && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setPendingAction({ kind: 'unlock', user: selectedUser })}
                  >
                    Unlock account
                  </Button>
                )}
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setPendingAction({ kind: 'revoke_sessions', user: selectedUser })}
                >
                  Revoke sessions
                </Button>
                <Button
                  variant={selectedUser.is_active ? 'danger' : 'secondary'}
                  size="sm"
                  onClick={() => setPendingAction({ kind: 'toggle_status', user: selectedUser })}
                >
                  {selectedUser.is_active ? 'Disable account' : 'Enable account'}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    setPendingAction({
                      kind: 'role_change',
                      user: selectedUser,
                      nextRole: selectedUser.role === 'admin' ? 'user' : 'admin',
                    })
                  }
                >
                  {selectedUser.role === 'admin' ? 'Change to user' : 'Change to admin'}
                </Button>
              </div>
            </section>

            <section className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-[12px] font-semibold text-muted">Recent events</h3>
                <span className="text-[12px] text-muted tabular-nums">{eventsTotal} total</span>
              </div>
              <Table
                columns={eventColumns}
                rows={userEvents}
                getRowKey={(ev) => ev.id}
                loading={eventsLoading}
                dense
                emptyMessage="No security events recorded for this account."
              />
            </section>
          </div>
        )}
      </Drawer>

      <ConfirmModal
        open={pendingAction !== null && modalCopy !== null}
        onClose={() => setPendingAction(null)}
        onConfirm={executePendingAction}
        title={modalCopy?.title ?? ''}
        description={modalCopy?.description ?? ''}
        targetLabel={pendingAction ? `${pendingAction.user.username} (${pendingAction.user.email})` : undefined}
        confirmLabel={modalCopy?.confirmLabel ?? 'Confirm'}
        danger={modalCopy?.danger ?? true}
        loading={busyAction}
      />
    </PageShell>
  )
}
