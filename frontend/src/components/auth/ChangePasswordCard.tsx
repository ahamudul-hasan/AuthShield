import { Eye, EyeOff, Lock } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { authApi, extractApiError } from '../../services/api'
import { Button, Input } from '../ui'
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
  const [showPasswords, setShowPasswords] = useState(false)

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
      setErrorMsg('New passwords do not match.')
      return
    }

    setBusy(true)
    try {
      const response = await authApi.changePassword({
        username,
        current_password: currentPassword,
        new_password: newPassword,
      })
      setSuccessMsg(response.data.message)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      await onPasswordChanged()
    } catch (err) {
      const parsed = extractApiError(err, 'Failed to update password.')
      setErrorMsg(parsed.message)
      setErrorDetails(parsed.errors)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="space-y-4 rounded-[10px] border border-line bg-surface p-5">
      <div className="flex items-center gap-2.5 border-b border-line pb-3">
        <Lock className="h-4 w-4 text-accent" aria-hidden="true" />
        <div>
          <h2 className="text-[16px] font-semibold text-fg">Change password</h2>
          <p className="text-[12px] text-muted">
            Validated against password strength policy and re-hashed with Argon2id.
          </p>
        </div>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && <AlertBanner variant="success" message={successMsg} />}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <div className="grid gap-3 md:grid-cols-3">
          <Input
            id="chg-current-pwd"
            label="Current password"
            type={showPasswords ? 'text' : 'password'}
            autoComplete="current-password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current password"
          />

          <Input
            id="chg-new-pwd"
            label="New password"
            type={showPasswords ? 'text' : 'password'}
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="Minimum 10 characters"
            rightSlot={
              <button
                type="button"
                onClick={() => setShowPasswords((prev) => !prev)}
                aria-label={showPasswords ? 'Hide passwords' : 'Show passwords'}
                className="rounded-[4px] p-1 text-muted hover:text-fg"
              >
                {showPasswords ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            }
          />

          <Input
            id="chg-confirm-pwd"
            label="Confirm new password"
            type={showPasswords ? 'text' : 'password'}
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder="Repeat new password"
          />
        </div>

        <PasswordStrengthMeter password={newPassword} username={username} />

        <Button type="submit" variant="primary" size="sm" loading={busy}>
          Update password
        </Button>
      </form>
    </section>
  )
}
