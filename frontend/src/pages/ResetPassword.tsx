import { Eye, EyeOff } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { PasswordStrengthMeter } from '../components/auth/PasswordStrengthMeter'
import { Button, Input } from '../components/ui'
import { authApi, extractApiError } from '../services/api'

export function ResetPassword() {
  const [searchParams] = useSearchParams()
  const [token, setToken] = useState(searchParams.get('token') ?? '')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)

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
        <h1 className="text-[20px] leading-7 font-semibold tracking-tight text-fg">
          Choose a new password
        </h1>
        <p className="mt-1 text-[13px] text-muted">
          Completing a password reset revokes active sessions while keeping MFA enabled.
        </p>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && (
        <AlertBanner
          variant="success"
          title="Password updated"
          message={successMsg}
          action={
            <Link
              to="/login"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[12px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Sign in with new password
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <Input
          id="reset-token"
          label="Reset token"
          type="text"
          mono
          value={token}
          onChange={(e) => setToken(e.target.value)}
          placeholder="Paste reset token"
        />

        <div className="space-y-2">
          <Input
            id="reset-new-password"
            label="New password"
            type={showPassword ? 'text' : 'password'}
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="Minimum 10 characters"
            rightSlot={
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="rounded-[4px] p-1 text-muted hover:text-fg"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            }
          />
          <PasswordStrengthMeter password={newPassword} />
        </div>

        <Input
          id="reset-confirm-password"
          label="Confirm new password"
          type={showPassword ? 'text' : 'password'}
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Repeat your new password"
        />

        <Button type="submit" variant="primary" loading={submitting} className="w-full">
          Update password
        </Button>
      </form>
    </div>
  )
}
