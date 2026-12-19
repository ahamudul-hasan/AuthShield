import { KeyRound, ShieldCheck, UserCheck } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { ChangePasswordCard } from '../components/auth/ChangePasswordCard'
import { MfaManagementCard } from '../components/auth/MfaManagementCard'
import { SessionsCard } from '../components/auth/SessionsCard'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { useAuth } from '../hooks/useAuth'
import { authApi, extractApiError } from '../services/api'
import type { UserSession } from '../types'

export function AccountSecurity() {
  const { user, loading: authLoading, refreshUser } = useAuth()
  const location = useLocation()
  const locationState = (location.state as { recoveryNotice?: string } | null) ?? null
  const username = user?.username ?? null
  const mfaEnabled = user?.mfa_enabled ?? false

  const [sessions, setSessions] = useState<UserSession[]>([])
  const [sessionsLoading, setSessionsLoading] = useState(false)
  const [remainingCodes, setRemainingCodes] = useState<number | null>(null)

  const [revokingId, setRevokingId] = useState<number | null>(null)
  const [revokingAll, setRevokingAll] = useState(false)
  const [sessionMsg, setSessionMsg] = useState<string | null>(null)
  const [sessionError, setSessionError] = useState<string | null>(null)

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true)
    setSessionError(null)
    try {
      const response = await authApi.getSessions()
      setSessions(response.data.sessions)
    } catch (err) {
      setSessionError(extractApiError(err, 'Failed to load sessions.').message)
    } finally {
      setSessionsLoading(false)
    }
  }, [])

  const loadCodesCount = useCallback(async () => {
    if (!username) {
      return
    }
    try {
      const response = await authApi.getRecoveryCodesStatus(username)
      setRemainingCodes(response.data.remaining_recovery_codes)
    } catch {
      setRemainingCodes(null)
    }
  }, [username])

  useEffect(() => {
    if (!username) {
      return
    }

    let cancelled = false

    const fetchAccountDetails = async () => {
      try {
        const sessionsRes = await authApi.getSessions()
        if (!cancelled) {
          setSessions(sessionsRes.data.sessions)
        }
      } catch (err) {
        if (!cancelled) {
          setSessionError(extractApiError(err, 'Failed to load sessions.').message)
        }
      }

      if (mfaEnabled) {
        try {
          const codesRes = await authApi.getRecoveryCodesStatus(username)
          if (!cancelled) {
            setRemainingCodes(codesRes.data.remaining_recovery_codes)
          }
        } catch {
          if (!cancelled) {
            setRemainingCodes(null)
          }
        }
      }
    }

    void fetchAccountDetails()
    return () => {
      cancelled = true
    }
  }, [username, mfaEnabled])

  const handleRevokeSession = async (sessionId: number) => {
    setRevokingId(sessionId)
    setSessionError(null)
    setSessionMsg(null)
    try {
      const response = await authApi.revokeSession(sessionId)
      setSessionMsg(response.data.message)
      const revokedCurrent = sessions.find((item) => item.id === sessionId)?.is_current
      if (revokedCurrent) {
        await refreshUser()
      } else {
        await loadSessions()
      }
    } catch (err) {
      setSessionError(extractApiError(err, 'Failed to revoke session.').message)
    } finally {
      setRevokingId(null)
    }
  }

  const handleRevokeOthers = async () => {
    setRevokingAll(true)
    setSessionError(null)
    setSessionMsg(null)
    try {
      const response = await authApi.revokeOtherSessions()
      setSessionMsg(response.data.message)
      await loadSessions()
    } catch (err) {
      setSessionError(extractApiError(err, 'Failed to revoke other sessions.').message)
    } finally {
      setRevokingAll(false)
    }
  }

  if (authLoading) {
    return (
      <PageShell
        title="Account Security"
        description="Manage TOTP MFA, recovery codes, password rotation, and active sessions."
        badge="Step 6.3"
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
        title="Account Security"
        description="Sign in to manage TOTP MFA, recovery codes, password changes, and active sessions."
        badge="Step 6.3"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Sign in required</h2>
          <p className="text-sm text-slate-400">
            Authentication is required to view or modify your personal MFA settings, recovery codes,
            and active sessions.
          </p>
          <div className="flex flex-wrap gap-3">
            <Link
              to="/login"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
            >
              Sign In
            </Link>
            <Link
              to="/register"
              className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800"
            >
              Create Account
            </Link>
          </div>
        </div>
      </PageShell>
    )
  }

  const displayedSessions = user ? sessions : []
  const displayedCodesCount = user.mfa_enabled ? (remainingCodes ?? '—') : 0

  return (
    <PageShell
      title="Account Security"
      description={`Signed in as ${user.username} (${user.email}). Configure TOTP MFA, recovery codes, credentials, and sessions.`}
      badge="Step 6.3"
    >
      {locationState?.recoveryNotice && (
        <AlertBanner
          variant="warning"
          title="Re-enroll Multi-Factor Authentication"
          message={locationState.recoveryNotice}
        />
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Account"
          value={user.username}
          hint={`Role: ${user.role}`}
          icon={<UserCheck className="h-4 w-4" />}
        />
        <StatCard
          label="MFA Status"
          value={user.mfa_enabled ? 'Enabled' : 'Disabled'}
          hint={user.mfa_enabled ? 'TOTP active' : 'Setup recommended'}
          tone={user.mfa_enabled ? 'success' : 'warning'}
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Backup Codes"
          value={displayedCodesCount}
          hint="Unused one-time codes"
          icon={<KeyRound className="h-4 w-4" />}
        />
        <StatCard
          label="Active Sessions"
          value={displayedSessions.length}
          hint="Valid sessions for this user"
        />
      </div>

      <MfaManagementCard
        user={user}
        onMfaChanged={refreshUser}
        remainingCodes={remainingCodes}
        onRefreshCodesCount={loadCodesCount}
      />

      <ChangePasswordCard username={user.username} onPasswordChanged={loadSessions} />

      {sessionError && <AlertBanner variant="error" message={sessionError} />}
      {sessionMsg && <AlertBanner variant="success" message={sessionMsg} />}

      <SessionsCard
        sessions={displayedSessions}
        loading={sessionsLoading}
        revokingId={revokingId}
        revokingAll={revokingAll}
        onRefresh={loadSessions}
        onRevokeSession={handleRevokeSession}
        onRevokeOthers={handleRevokeOthers}
      />
    </PageShell>
  )
}
