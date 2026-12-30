import { KeyRound, ShieldCheck, UserCheck } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { ChangePasswordCard } from '../components/auth/ChangePasswordCard'
import { MfaManagementCard } from '../components/auth/MfaManagementCard'
import { StatCard } from '../components/cards/StatCard'
import { PageShell } from '../components/layout/PageShell'
import { useAuth } from '../hooks/useAuth'
import { authApi } from '../services/api'

export function AccountSecurity() {
  const { user, loading: authLoading, refreshUser } = useAuth()
  const location = useLocation()
  const locationState = (location.state as { recoveryNotice?: string } | null) ?? null
  const username = user?.username ?? null
  const mfaEnabled = user?.mfa_enabled ?? false

  const [remainingCodes, setRemainingCodes] = useState<number | null>(null)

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
    if (!username || !mfaEnabled) {
      return
    }

    let cancelled = false

    const fetchCodesCount = async () => {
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

    void fetchCodesCount()
    return () => {
      cancelled = true
    }
  }, [username, mfaEnabled])

  if (authLoading) {
    return (
      <PageShell
        title="Account Security"
        description="Manage TOTP MFA, recovery codes, and password rotation."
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
        description="Sign in to manage TOTP MFA, recovery codes, and password changes."
        badge="Step 6.3"
      >
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
          <h2 className="text-base font-semibold text-white">Sign in required</h2>
          <p className="text-sm text-slate-400">
            Authentication is required to view or modify your personal MFA settings and recovery
            codes.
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

  const displayedCodesCount = user.mfa_enabled ? (remainingCodes ?? '—') : 0

  return (
    <PageShell
      title="Account Security"
      description={`Signed in as ${user.username} (${user.email}). Configure TOTP MFA, recovery codes, and credentials.`}
      badge="Step 6.3"
    >
      {locationState?.recoveryNotice && (
        <AlertBanner
          variant="warning"
          title="Re-enroll Multi-Factor Authentication"
          message={locationState.recoveryNotice}
        />
      )}

      <div className="grid gap-4 sm:grid-cols-3">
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
      </div>

      <MfaManagementCard
        user={user}
        onMfaChanged={refreshUser}
        remainingCodes={remainingCodes}
        onRefreshCodesCount={loadCodesCount}
      />

      <ChangePasswordCard username={user.username} onPasswordChanged={refreshUser} />
    </PageShell>
  )
}
