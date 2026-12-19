import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { PasswordStrengthMeter } from '../components/auth/PasswordStrengthMeter'
import { authApi, extractApiError } from '../services/api'

export function Register() {
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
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

    const trimmedUser = username.trim()
    const trimmedEmail = email.trim()

    if (trimmedUser.length < 3) {
      setErrorMsg('Username must be at least 3 characters.')
      return
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setErrorMsg('Please enter a valid email address.')
      return
    }
    if (password.length < 10) {
      setErrorMsg('Password must be at least 10 characters long (NIST SP 800-63B policy).')
      return
    }
    if (password !== confirmPassword) {
      setErrorMsg('Passwords do not match.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.register({
        username: trimmedUser,
        email: trimmedEmail,
        password,
      })
      setSuccessMsg(
        `${response.data.message} Hashed with ${response.data.password_algorithm}. You can now sign in.`,
      )
      setPassword('')
      setConfirmPassword('')
    } catch (err) {
      const parsed = extractApiError(err, 'Registration failed.')
      setErrorMsg(parsed.message)
      setErrorDetails(parsed.errors)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Create an AuthShield account</h1>
        <p className="mt-1 text-sm text-slate-400">
          Passwords are validated against NIST SP 800-63B rules and hashed with Argon2id.
        </p>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && (
        <AlertBanner
          variant="success"
          title="Registration Complete"
          message={successMsg}
          action={
            <Link
              to="/login"
              className="inline-block rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              Proceed to Sign In
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="register-username" className="block text-xs font-medium text-slate-300">
            Username
          </label>
          <input
            id="register-username"
            type="text"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="alice_sec"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="register-email" className="block text-xs font-medium text-slate-300">
            Email Address
          </label>
          <input
            id="register-email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alice@example.com"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1.5">
          <label htmlFor="register-password" className="block text-xs font-medium text-slate-300">
            Password (minimum 10 characters or passphrase)
          </label>
          <input
            id="register-password"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="purple tiger dances slowly"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <PasswordStrengthMeter password={password} username={username} email={email} />

        <div className="space-y-1.5">
          <label htmlFor="register-confirm" className="block text-xs font-medium text-slate-300">
            Confirm Password
          </label>
          <input
            id="register-confirm"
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
          {submitting ? 'Creating account...' : 'Create Account'}
        </button>
      </form>

      <div className="flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
        <Link to="/login" className="text-indigo-400 hover:text-indigo-300">
          Already registered? Sign in
        </Link>
        <Link to="/overview" className="hover:text-slate-200">
          Overview
        </Link>
      </div>
    </div>
  )
}
