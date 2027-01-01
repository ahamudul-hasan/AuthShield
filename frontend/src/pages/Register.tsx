import { Eye, EyeOff } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { PasswordStrengthMeter } from '../components/auth/PasswordStrengthMeter'
import { Button, Input } from '../components/ui'
import { authApi, extractApiError } from '../services/api'

export function Register() {
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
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
        <h1 className="text-[20px] leading-7 font-semibold tracking-tight text-fg">
          Create an account
        </h1>
        <p className="mt-1 text-[13px] text-muted">
          Passwords are checked against NIST SP 800-63B rules and hashed with Argon2id.
        </p>
      </div>

      {errorMsg && <AlertBanner variant="error" message={errorMsg} details={errorDetails} />}
      {successMsg && (
        <AlertBanner
          variant="success"
          title="Registration complete"
          message={successMsg}
          action={
            <Link
              to="/login"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[12px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Sign in
            </Link>
          }
        />
      )}

      <form onSubmit={handleSubmit} className="space-y-4" noValidate>
        <Input
          id="register-username"
          label="Username"
          type="text"
          autoComplete="username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="alice_sec"
        />

        <Input
          id="register-email"
          label="Email address"
          type="email"
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="alice@example.com"
        />

        <div className="space-y-2">
          <Input
            id="register-password"
            label="Password"
            type={showPassword ? 'text' : 'password'}
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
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
          <PasswordStrengthMeter password={password} username={username} email={email} />
        </div>

        <Input
          id="register-confirm-password"
          label="Confirm password"
          type={showPassword ? 'text' : 'password'}
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Repeat your password"
        />

        <Button type="submit" variant="primary" loading={submitting} className="w-full">
          Create account
        </Button>
      </form>
    </div>
  )
}
