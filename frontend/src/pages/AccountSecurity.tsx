import { useCallback, useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { ChangePasswordCard } from '../components/auth/ChangePasswordCard'
import { MfaManagementCard } from '../components/auth/MfaManagementCard'
import { PageShell } from '../components/layout/PageShell'
import { AccessDeniedState, LoadingState, Stat } from '../components/ui'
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
        description="Manage TOTP MFA, recovery codes, and password changes."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Account Security"
        description="Sign in to manage TOTP MFA, recovery codes, and password changes."
      >
        <AccessDeniedState
          title="Sign in required"
          message="Authentication is required to view or modify your personal MFA settings and recovery codes."
          action={
            <div className="flex flex-wrap gap-2">
              <Link
                to="/login"
                className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[13px] font-medium text-accent-fg hover:bg-accent-hover"
              >
                Sign in
              </Link>
              <Link
                to="/register"
                className="inline-flex h-8 items-center rounded-[6px] border border-line bg-surface px-3 text-[13px] font-medium text-fg hover:bg-surface-subtle"
              >
                Create account
              </Link>
            </div>
          }
        />
      </PageShell>
    )
  }

  const displayedCodesCount = user.mfa_enabled ? (remainingCodes ?? '—') : 0

  return (
    <PageShell
      title="Account Security"
      description={`Signed in as ${user.username} (${user.email}).`}
    >
      {locationState?.recoveryNotice && (
        <AlertBanner
          variant="warning"
          title="Re-enroll multi-factor authentication"
          message={locationState.recoveryNotice}
        />
      )}

      <div className="grid grid-cols-1 gap-4 rounded-[10px] border border-line bg-surface px-5 py-4 sm:grid-cols-3 sm:divide-x sm:divide-line">
        <Stat label="Account" value={user.username} hint={`Role: ${user.role}`} />
        <Stat
          label="MFA status"
          value={user.mfa_enabled ? 'Enabled' : 'Disabled'}
          hint={user.mfa_enabled ? 'TOTP active' : 'Setup recommended'}
          tone={user.mfa_enabled ? 'success' : 'medium'}
          className="sm:pl-5"
        />
        <Stat
          label="Backup codes"
          value={displayedCodesCount}
          hint="Unused one-time codes"
          className="sm:pl-5"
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
