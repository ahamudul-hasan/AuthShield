import { Check, Copy, KeyRound, QrCode, RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { authApi, extractApiError } from '../../services/api'
import type { MfaSetupResponse, User } from '../../types'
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
      await onRefreshCodesCount()
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to regenerate recovery codes.').message)
    } finally {
      setBusy(false)
    }
  }

  const handleDisableMfa = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setSuccessMsg(null)

    const cleanedCode = disableCode.replace(/\s+/g, '')
    if (!disablePassword || !/^\d{6}$/.test(cleanedCode)) {
      setErrorMsg('Enter both your password and current 6-digit MFA code to disable MFA.')
      return
    }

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
      setSuccessMsg(response.data.message)
      await onMfaChanged()
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to disable MFA.').message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="space-y-5 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div
            className={`flex h-10 w-10 items-center justify-center rounded-lg ${
              user.mfa_enabled
                ? 'bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30'
                : 'bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30'
            }`}
          >
            {user.mfa_enabled ? (
              <ShieldCheck className="h-5 w-5" />
            ) : (
              <QrCode className="h-5 w-5" />
            )}
          </div>
          <div>
            <h2 className="text-base font-semibold text-white">
              Multi-Factor Authentication (TOTP) & Recovery Codes
            </h2>
            <p className="text-xs text-slate-400">
              {user.mfa_enabled
                ? `MFA active${remainingCodes !== null ? ` • ${remainingCodes} unused backup code(s)` : ''}`
                : 'Protect your account with an authenticator app and one-time backup codes.'}
            </p>
          </div>
        </div>
        <span
          className={`rounded-full px-2.5 py-1 text-xs font-medium ${
            user.mfa_enabled
              ? 'border border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
              : 'border border-amber-500/30 bg-amber-500/15 text-amber-300'
          }`}
        >
          {user.mfa_enabled ? 'Enabled' : 'Not Enabled'}
        </span>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {successMsg && <AlertBanner variant="success" message={successMsg} />}

      {recoveryCodes.length > 0 && (
        <div className="space-y-3 rounded-xl border border-amber-500/30 bg-amber-950/20 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-200">
              <KeyRound className="h-4 w-4 text-amber-400" />
              <span>One-Time Backup Recovery Codes</span>
            </div>
            <button
              type="button"
              onClick={() => void copyText(recoveryCodes.join('\n'), 'codes')}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-slate-900 px-2.5 py-1 text-xs text-amber-200 hover:bg-slate-800"
            >
              {copiedCodes ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedCodes ? 'Copied' : 'Copy All'}</span>
            </button>
          </div>
          {recoveryWarning && <p className="text-xs text-amber-300">{recoveryWarning}</p>}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            {recoveryCodes.map((code) => (
              <code
                key={code}
                className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-center font-mono text-xs text-white"
              >
                {code}
              </code>
            ))}
          </div>
        </div>
      )}

      {!user.mfa_enabled && !setupData && (
        <form onSubmit={handleStartSetup} className="max-w-md space-y-3" noValidate>
          <p className="text-xs text-slate-300">
            Re-enter your password to generate a TOTP secret and enrollment QR code.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="password"
              value={setupPassword}
              onChange={(e) => setSetupPassword(e.target.value)}
              placeholder="Current password"
              aria-label="Password to start MFA setup"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
            >
              {busy ? 'Generating...' : 'Setup MFA'}
            </button>
          </div>
        </form>
      )}

      {!user.mfa_enabled && setupData && (
        <div className="grid gap-6 md:grid-cols-2">
          <div className="flex flex-col items-center justify-center space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <img
              src={setupData.qr_code}
              alt="TOTP MFA QR Code"
              className="h-44 w-44 rounded-lg bg-white p-2"
            />
            <div className="w-full space-y-1 text-center">
              <p className="text-[11px] font-medium tracking-wider text-slate-400 uppercase">
                Manual Setup Key
              </p>
              <div className="flex items-center justify-center gap-2">
                <code className="rounded bg-slate-950 px-2.5 py-1 font-mono text-xs text-indigo-300">
                  {setupData.secret}
                </code>
                <button
                  type="button"
                  onClick={() => void copyText(setupData.secret, 'secret')}
                  className="rounded border border-slate-700 p-1 text-slate-300 hover:bg-slate-800"
                  aria-label="Copy secret key"
                >
                  {copiedSecret ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>
          </div>

          <form onSubmit={handleConfirmEnable} className="space-y-4" noValidate>
            <div>
              <h3 className="text-sm font-semibold text-white">Verify Authenticator App</h3>
              <p className="mt-1 text-xs text-slate-400">{setupData.message}</p>
            </div>
            <div className="space-y-1.5">
              <label htmlFor="mfa-confirm-code" className="block text-xs font-medium text-slate-300">
                6-Digit Confirmation Code
              </label>
              <input
                id="mfa-confirm-code"
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={confirmCode}
                onChange={(e) => setConfirmCode(e.target.value.replace(/\D/g, ''))}
                placeholder="123456"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-base tracking-widest text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div className="flex items-center gap-2">
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
              >
                {busy ? 'Enabling...' : 'Enable MFA'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSetupData(null)
                  setConfirmCode('')
                  setErrorMsg(null)
                }}
                className="rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      {user.mfa_enabled && (
        <div className="grid gap-6 pt-1 md:grid-cols-2">
          <form
            onSubmit={handleRegenerateCodes}
            className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-4"
            noValidate
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <RefreshCw className="h-4 w-4 text-indigo-400" />
              <span>Regenerate Recovery Codes</span>
            </div>
            <p className="text-xs text-slate-400">
              Invalidates all previously generated codes and issues 8 fresh one-time backup codes.
            </p>
            <input
              type="password"
              value={regenPassword}
              onChange={(e) => setRegenPassword(e.target.value)}
              placeholder="Confirm current password"
              aria-label="Password to regenerate recovery codes"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-xs font-medium text-indigo-200 transition hover:bg-indigo-600/30 disabled:opacity-50"
            >
              {busy ? 'Generating...' : 'Regenerate Codes'}
            </button>
          </form>

          <form
            onSubmit={handleDisableMfa}
            className="space-y-3 rounded-xl border border-rose-500/20 bg-rose-950/10 p-4"
            noValidate
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-rose-200">
              <ShieldOff className="h-4 w-4 text-rose-400" />
              <span>Disable MFA</span>
            </div>
            <p className="text-xs text-slate-400">
              Requires password and a valid TOTP code. Other active sessions will be revoked.
            </p>
            <div className="grid gap-2 sm:grid-cols-2">
              <input
                type="password"
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                placeholder="Current password"
                aria-label="Current password to disable MFA"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-rose-500 focus:outline-none"
              />
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, ''))}
                placeholder="6-digit TOTP"
                aria-label="Current TOTP code to disable MFA"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white placeholder:text-slate-500 focus:border-rose-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg border border-rose-500/40 bg-rose-600/20 px-3.5 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-600/30 disabled:opacity-50"
            >
              {busy ? 'Disabling...' : 'Disable MFA'}
            </button>
          </form>
        </div>
      )}
    </section>
  )
}
