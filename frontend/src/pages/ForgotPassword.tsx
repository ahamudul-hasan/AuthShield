import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { Button, Input } from '../components/ui'
import { authApi, extractApiError } from '../services/api'

export function ForgotPassword() {
  const [email, setEmail] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setSuccessMsg(null)

    const trimmed = email.trim()
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setErrorMsg('Please enter a valid email address.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.forgotPassword(trimmed)
      setSuccessMsg(response.data.message)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Unable to process password reset request.').message)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-[20px] leading-7 font-semibold tracking-tight text-fg">
          Reset your password
        </h1>
        <p className="mt-1 text-[13px] text-muted">
          If an account matches this email address, a single-use reset token will be generated.
        </p>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}
      {successMsg && (
        <AlertBanner
          variant="success"
          message={successMsg}
          action={
            <Link
              to="/reset-password"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[12px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Enter reset token
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <Input
          id="forgot-email"
          label="Account email"
          type="email"
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@example.com"
        />

        <Button type="submit" variant="primary" loading={submitting} className="w-full">
          Request reset link
        </Button>
      </form>

      <div className="flex items-center justify-between border-t border-line pt-4 text-[12px] text-muted">
        <Link to="/reset-password" className="text-accent hover:underline">
          Already have a token?
        </Link>
        <Link to="/login" className="hover:text-fg">
          Back to sign in
        </Link>
      </div>
    </div>
  )
}
