import { Check, Copy, Download, RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { authApi, extractApiError } from '../../services/api'
import type { MfaSetupResponse, User } from '../../types'
import { Button, ConfirmModal, Input, StatusBadge, useToast } from '../ui'
import { AlertBanner } from './AlertBanner'

interface MfaManagementCardProps {
  user: User
  onMfaChanged: () => Promise<void>
  remainingCodes: number | null
  onRefreshCodesCount: () => Promise<void>
}

export function MfaManagementCard({
  user,
  onMfaChanged,
  remainingCodes,
  onRefreshCodesCount,
}: MfaManagementCardProps) {
  const { pushToast } = useToast()

  const [setupPassword, setSetupPassword] = useState('')
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null)
  const [confirmCode, setConfirmCode] = useState('')

  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [recoveryWarning, setRecoveryWarning] = useState<string | null>(null)
  const [copiedCodes, setCopiedCodes] = useState(false)
  const [copiedSecret, setCopiedSecret] = useState(false)

  const [regenPassword, setRegenPassword] = useState('')
  const [disablePassword, setDisablePassword] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [confirmDisableOpen, setConfirmDisableOpen] = useState(false)

  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const copyText = useCallback(async (text: string, mode: 'codes' | 'secret') => {
    try {
      await navigator.clipboard.writeText(text)
      if (mode === 'codes') {
        setCopiedCodes(true)
        window.setTimeout(() => setCopiedCodes(false), 2000)
      } else {
        setCopiedSecret(true)
        window.setTimeout(() => setCopiedSecret(false), 2000)
      }
    } catch {
      // Clipboard API unavailable in headless/non-HTTPS environments
    }
  }, [])

  const downloadRecoveryCodes = () => {
    const content = [
      `AuthShield Recovery Codes (${user.username})`,
      'Each code can only be used once. Store them in a safe place.',
      '',
      ...recoveryCodes,
      '',
    ].join('\n')
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `authshield-recovery-codes-${user.username}.txt`
    link.click()
    URL.revokeObjectURL(url)
  }

  useEffect(() => {
    if (user.mfa_enabled) {
      void onRefreshCodesCount()
    }
  }, [user.mfa_enabled, onRefreshCodesCount])

  const handleStartSetup = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setSuccessMsg(null)

    if (!setupPassword) {
      setErrorMsg('Enter your current password to begin MFA enrollment.')
      return
    }

    setBusy(true)
    try {
      const response = await authApi.setupMfa({
        username: user.username,
        password: setupPassword,
      })
      setSetupData(response.data)
      setSetupPassword('')
      setConfirmCode('')
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to initialize MFA setup.').message)
    } finally {
      setBusy(false)
    }
  }

  const handleConfirmEnable = async (e: FormEvent) => {
    e.preventDefault()
    if (!setupData) {
      return
    }
    setErrorMsg(null)

    const cleanedCode = confirmCode.replace(/\s+/g, '')
    if (!/^\d{6}$/.test(cleanedCode)) {
      setErrorMsg('Enter the 6-digit code shown in your authenticator app.')
      return
    }

    setBusy(true)
    try {
      const response = await authApi.enableMfa({
        setup_token: setupData.setup_token,
        code: cleanedCode,
      })
      setSetupData(null)
      setConfirmCode('')
      setRecoveryCodes(response.data.recovery_codes)
      setRecoveryWarning(response.data.warning ?? null)
      setSuccessMsg(response.data.message)
      pushToast({ variant: 'success', title: 'MFA enabled', description: 'Save your recovery codes.' })
      await onMfaChanged()
      await onRefreshCodesCount()
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Could not verify TOTP code.').message)
    } finally {
      setBusy(false)
    }
  }

  const handleRegenerateCodes = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setSuccessMsg(null)

    if (!regenPassword) {
      setErrorMsg('Enter your password to regenerate backup recovery codes.')
      return
    }

    setBusy(true)
    try {
      const response = await authApi.regenerateRecoveryCodes({
        username: user.username,
        password: regenPassword,
      })
      setRegenPassword('')
      setRecoveryCodes(response.data.recovery_codes)
      setRecoveryWarning(response.data.warning ?? null)
      setSuccessMsg(response.data.message)
      pushToast({ variant: 'success', title: 'Recovery codes regenerated' })
      await onRefreshCodesCount()
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to regenerate recovery codes.').message)
    } finally {
      setBusy(false)
    }
  }

  const handleRequestDisableMfa = (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setSuccessMsg(null)

    const cleanedCode = disableCode.replace(/\s+/g, '')
    if (!disablePassword || !/^\d{6}$/.test(cleanedCode)) {
      setErrorMsg('Enter both your password and current 6-digit MFA code to disable MFA.')
      return
    }
    setConfirmDisableOpen(true)
  }

  const handleConfirmDisableMfa = async () => {
    const cleanedCode = disableCode.replace(/\s+/g, '')
    setBusy(true)
    try {
      const response = await authApi.disableMfa({
        username: user.username,
        password: disablePassword,
        code: cleanedCode,
      })
      setDisablePassword('')
      setDisableCode('')
      setRecoveryCodes([])
      setRecoveryWarning(null)
      setConfirmDisableOpen(false)
      setSuccessMsg(response.data.message)
      pushToast({ variant: 'warning', title: 'MFA disabled', description: 'Other sessions were revoked.' })
      await onMfaChanged()
      await onRefreshCodesCount()
    } catch (err) {
      setConfirmDisableOpen(false)
      setErrorMsg(extractApiError(err, 'Failed to disable MFA.').message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="space-y-5 rounded-[10px] border border-line bg-surface p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line pb-4">
        <div className="flex items-center gap-2.5">
          {user.mfa_enabled ? (
            <ShieldCheck className="h-5 w-5 text-success" aria-hidden="true" />
          ) : (
            <ShieldOff className="h-5 w-5 text-sev-medium" aria-hidden="true" />
          )}
          <div>
            <h2 className="text-[16px] font-semibold text-fg">Two-factor authentication (TOTP)</h2>
            <p className="text-[12px] text-muted">
              Protect your account with rotating 6-digit authenticator codes and backup recovery codes.
            </p>
          </div>
        </div>

        <StatusBadge
          label={
            user.mfa_enabled
              ? `Enabled${remainingCodes !== null ? ` · ${remainingCodes} backup codes` : ''}`
              : 'Not enabled'
          }
          tone={user.mfa_enabled ? 'success' : 'medium'}
          icon={user.mfa_enabled ? 'mfa-on' : 'mfa-off'}
        />
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {successMsg && <AlertBanner variant="success" message={successMsg} />}

      {recoveryCodes.length > 0 && (
        <div className="space-y-3 rounded-[10px] border border-sev-medium-border bg-sev-medium-bg p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-[13px] font-semibold text-fg">
                Save your one-time recovery codes
              </p>
              <p className="text-[12px] text-muted">
                These codes are shown only once. Store them safely offline.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                leftIcon={copiedCodes ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
                onClick={() => void copyText(recoveryCodes.join('\n'), 'codes')}
              >
                {copiedCodes ? 'Copied' : 'Copy all'}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                leftIcon={<Download className="h-3.5 w-3.5" />}
                onClick={downloadRecoveryCodes}
              >
                Download
              </Button>
            </div>
          </div>
          {recoveryWarning && <p className="text-[12px] text-sev-medium">{recoveryWarning}</p>}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {recoveryCodes.map((code) => (
              <code
                key={code}
                className="rounded-[6px] border border-line bg-surface px-2.5 py-1.5 text-center font-mono text-[12px] text-fg"
              >
                {code}
              </code>
            ))}
          </div>
        </div>
      )}

      {!user.mfa_enabled && !setupData && (
        <form onSubmit={handleStartSetup} className="max-w-md space-y-3" noValidate>
          <p className="text-[13px] text-muted">
            Re-enter your current password to generate a TOTP secret and enrollment QR code.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
            <div className="flex-1">
              <Input
                type="password"
                value={setupPassword}
                onChange={(e) => setSetupPassword(e.target.value)}
                placeholder="Current password"
                aria-label="Password to start MFA setup"
              />
            </div>
            <Button type="submit" variant="primary" loading={busy}>
              Setup MFA
            </Button>
          </div>
        </form>
      )}

      {!user.mfa_enabled && setupData && (
        <div className="grid gap-6 md:grid-cols-2">
          <div className="flex flex-col items-center justify-center space-y-3 rounded-[10px] border border-line bg-surface-subtle/50 p-4">
            <img
              src={setupData.qr_code}
              alt="TOTP MFA QR Code"
              className="h-44 w-44 rounded-[8px] border border-line bg-white p-2"
            />
            <div className="w-full space-y-1 text-center">
              <p className="text-[11px] font-medium text-muted">Manual setup key</p>
              <div className="flex items-center justify-center gap-2">
                <code className="rounded-[6px] border border-line bg-surface px-2.5 py-1 font-mono text-[12px] text-fg">
                  {setupData.secret}
                </code>
                <button
                  type="button"
                  onClick={() => void copyText(setupData.secret, 'secret')}
                  className="rounded-[6px] border border-line bg-surface p-1.5 text-muted hover:bg-surface-subtle hover:text-fg"
                  aria-label="Copy secret key"
                >
                  {copiedSecret ? (
                    <Check className="h-3.5 w-3.5 text-success" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>
          </div>

          <form onSubmit={handleConfirmEnable} className="space-y-4" noValidate>
            <div>
              <h3 className="text-[14px] font-semibold text-fg">Verify authenticator app</h3>
              <p className="mt-1 text-[12px] text-muted">{setupData.message}</p>
            </div>
            <Input
              id="mfa-confirm-code"
              label="6-Digit Confirmation Code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              mono
              value={confirmCode}
              onChange={(e) => setConfirmCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="000000"
              className="text-center text-[18px] tracking-[0.3em]"
            />
            <div className="flex items-center gap-2">
              <Button type="submit" variant="primary" loading={busy}>
                Enable MFA
              </Button>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setSetupData(null)
                  setConfirmCode('')
                  setErrorMsg(null)
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        </div>
      )}

      {user.mfa_enabled && (
        <div className="grid gap-5 pt-1 md:grid-cols-2">
          <form
            onSubmit={handleRegenerateCodes}
            className="space-y-3 rounded-[10px] border border-line bg-surface-subtle/40 p-4"
            noValidate
          >
            <div className="flex items-center gap-2 text-[14px] font-semibold text-fg">
              <RefreshCw className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Regenerate recovery codes</span>
            </div>
            <p className="text-[12px] text-muted">
              Invalidates previous codes and issues 8 fresh one-time backup codes.
            </p>
            <Input
              type="password"
              value={regenPassword}
              onChange={(e) => setRegenPassword(e.target.value)}
              placeholder="Confirm current password"
              aria-label="Password to regenerate recovery codes"
            />
            <Button type="submit" variant="secondary" size="sm" loading={busy}>
              Regenerate codes
            </Button>
          </form>

          <form
            onSubmit={handleRequestDisableMfa}
            className="space-y-3 rounded-[10px] border border-sev-critical-border bg-sev-critical-bg/40 p-4"
            noValidate
          >
            <div className="flex items-center gap-2 text-[14px] font-semibold text-sev-critical">
              <ShieldOff className="h-4 w-4" aria-hidden="true" />
              <span>Disable MFA</span>
            </div>
            <p className="text-[12px] text-muted">
              Requires password and a current 6-digit code. Other active sessions will be revoked.
            </p>
            <div className="grid gap-2 sm:grid-cols-2">
              <Input
                type="password"
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                placeholder="Current password"
                aria-label="Current password to disable MFA"
              />
              <Input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                mono
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="6-digit TOTP"
                aria-label="Current TOTP code to disable MFA"
              />
            </div>
            <Button type="submit" variant="danger" size="sm" loading={busy}>
              Disable MFA
            </Button>
          </form>
        </div>
      )}

      <ConfirmModal
        open={confirmDisableOpen}
        onClose={() => setConfirmDisableOpen(false)}
        onConfirm={handleConfirmDisableMfa}
        title="Disable multi-factor authentication"
        description="Removing MFA lowers protection for this account and revokes all other active sessions."
        targetLabel={user.username}
        confirmLabel="Disable MFA"
        loading={busy}
      />
    </section>
  )
}
