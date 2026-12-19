import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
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
        <h1 className="text-xl font-semibold text-white">Reset your password</h1>
        <p className="mt-1 text-sm text-slate-400">
          Enter your email address to generate a single-use password reset token. In development,
          check the Flask backend console output for the token.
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
              className="inline-block rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Enter Reset Token
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="forgot-email" className="block text-xs font-medium text-slate-300">
            Account Email
          </label>
          <input
            id="forgot-email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alice@example.com"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
        >
          {submitting ? 'Sending request...' : 'Request Reset Link'}
        </button>
      </form>

      <div className="flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
        <Link to="/reset-password" className="text-indigo-400 hover:text-indigo-300">
          Already have a token?
        </Link>
        <Link to="/login" className="hover:text-slate-200">
          Back to Sign In
        </Link>
      </div>
    </div>
  )
}
