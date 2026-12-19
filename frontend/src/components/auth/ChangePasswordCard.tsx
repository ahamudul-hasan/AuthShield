import { Lock } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { authApi, extractApiError } from '../../services/api'
import { AlertBanner } from './AlertBanner'
import { PasswordStrengthMeter } from './PasswordStrengthMeter'

interface ChangePasswordCardProps {
  username: string
  onPasswordChanged: () => Promise<void>
}

export function ChangePasswordCard({ username, onPasswordChanged }: ChangePasswordCardProps) {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')

  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [errorDetails, setErrorDetails] = useState<string[]>([])
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setErrorDetails([])
    setSuccessMsg(null)

    if (!currentPassword || !newPassword) {
      setErrorMsg('Enter both your current password and a new password.')
      return
    }
    if (newPassword.length < 10) {
      setErrorMsg('New password must be at least 10 characters long.')
      return
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('New password and confirmation do not match.')
      return
    }

    setBusy(true)
    try {
      const response = await authApi.changePassword({
        username,
        current_password: currentPassword,
        new_password: newPassword,
      })
      setSuccessMsg(`${response.data.message} Other active sessions were revoked.`)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      await onPasswordChanged()
    } catch (err) {
      const parsed = extractApiError(err, 'Failed to change password.')
      setErrorMsg(parsed.message)
      setErrorDetails(parsed.errors)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-950/60 p-6">
      <div className="flex items-center gap-2.5 border-b border-slate-800 pb-4">
        <Lock className="h-4 w-4 text-indigo-400" />
        <div>
          <h2 className="text-base font-semibold text-white">Change Password</h2>
          <p className="text-xs text-slate-400">
            Rehashes credentials with Argon2id and revokes all other active sessions.
          </p>
        </div>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && <AlertBanner variant="success" message={successMsg} />}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="change-current-pwd" className="block text-xs font-medium text-slate-300">
            Current Password
          </label>
          <input
            id="change-current-pwd"
            type="password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="change-new-pwd" className="block text-xs font-medium text-slate-300">
            New Password
          </label>
          <input
            id="change-new-pwd"
            type="password"
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <PasswordStrengthMeter password={newPassword} username={username} />

        <div className="space-y-1.5">
          <label htmlFor="change-confirm-pwd" className="block text-xs font-medium text-slate-300">
            Confirm New Password
          </label>
          <input
            id="change-confirm-pwd"
            type="password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={busy}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
        >
          {busy ? 'Updating password...' : 'Update Password'}
        </button>
      </form>
    </section>
  )
}
