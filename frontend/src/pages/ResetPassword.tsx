import { useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { PasswordStrengthMeter } from '../components/auth/PasswordStrengthMeter'
import { authApi, extractApiError } from '../services/api'

export function ResetPassword() {
  const [searchParams] = useSearchParams()
  const [token, setToken] = useState(searchParams.get('token') ?? '')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')

  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [errorDetails, setErrorDetails] = useState<string[]>([])
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setErrorDetails([])
    setSuccessMsg(null)

    if (!token.trim()) {
      setErrorMsg('Please enter the password reset token.')
      return
    }
    if (newPassword.length < 10) {
      setErrorMsg('New password must be at least 10 characters long.')
      return
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Passwords do not match.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.resetPassword({
        token: token.trim(),
        new_password: newPassword,
      })
      const mfaNote = response.data.mfa_required_on_next_login
        ? ' Your MFA protection remains active on next sign-in.'
        : ''
      setSuccessMsg(`${response.data.message}${mfaNote}`)
      setNewPassword('')
      setConfirmPassword('')
    } catch (err) {
      const parsed = extractApiError(err, 'Password reset failed.')
      setErrorMsg(parsed.message)
      setErrorDetails(parsed.errors)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Choose a new password</h1>
        <p className="mt-1 text-sm text-slate-400">
          Completing a password reset revokes all active sessions while preserving MFA settings.
        </p>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && (
        <AlertBanner
          variant="success"
          title="Password Updated"
          message={successMsg}
          action={
            <Link
              to="/login"
              className="inline-block rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Sign In with New Password
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="reset-token" className="block text-xs font-medium text-slate-300">
            Reset Token
          </label>
          <input
            id="reset-token"
            type="text"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="Paste reset token"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white placeholder:text-slate-600 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="reset-new-password" className="block text-xs font-medium text-slate-300">
            New Password
          </label>
          <input
            id="reset-new-password"
            type="password"
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <PasswordStrengthMeter password={newPassword} />

        <div className="space-y-1.5">
          <label htmlFor="reset-confirm-password" className="block text-xs font-medium text-slate-300">
            Confirm New Password
          </label>
          <input
            id="reset-confirm-password"
            type="password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
        >
          {submitting ? 'Resetting password...' : 'Reset Password'}
        </button>
      </form>

      <div className="flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
        <Link to="/forgot-password" className="text-indigo-400 hover:text-indigo-300">
          Request another token
        </Link>
        <Link to="/login" className="hover:text-slate-200">
          Back to Sign In
        </Link>
      </div>
    </div>
  )
}
