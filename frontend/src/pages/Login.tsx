import { Eye, EyeOff, KeyRound, ShieldAlert, Smartphone } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { useAuth } from '../hooks/useAuth'
import { authApi, extractApiError } from '../services/api'

type LoginStep = 'credentials' | 'mfa' | 'recovery'

export function Login() {
  const navigate = useNavigate()
  const { setSessionState } = useAuth()

  const [step, setStep] = useState<LoginStep>('credentials')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)

  const [mfaToken, setMfaToken] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')

  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [infoMsg, setInfoMsg] = useState<string | null>(null)

  const handleCredentialsSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)
    setInfoMsg(null)

    const trimmedUser = username.trim()
    if (!trimmedUser) {
      setErrorMsg('Please enter your username or email.')
      return
    }
    if (!password) {
      setErrorMsg('Please enter your password.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.login({ username: trimmedUser, password })
      const data = response.data
      if (data.mfa_required && data.mfa_token) {
        setMfaToken(data.mfa_token)
        setMfaCode('')
        setStep('mfa')
        setInfoMsg(data.message)
        return
      }

      if (data.user) {
        setSessionState(data.user, data.session ?? null)
      }
      navigate(data.user?.role === 'admin' ? '/overview' : '/account-security')
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Login failed.').message)
    } finally {
      setSubmitting(false)
    }
  }

  const handleMfaSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)

    const cleanedCode = mfaCode.replace(/\s+/g, '')
    if (!/^\d{6}$/.test(cleanedCode)) {
      setErrorMsg('Enter a valid 6-digit authenticator code.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.verifyMfa({ mfa_token: mfaToken, code: cleanedCode })
      setSessionState(response.data.user, response.data.session ?? null)
      navigate(response.data.user?.role === 'admin' ? '/overview' : '/account-security')
    } catch (err) {
      setErrorMsg(extractApiError(err, 'MFA verification failed.').message)
    } finally {
      setSubmitting(false)
    }
  }

  const handleRecoverySubmit = async (e: FormEvent) => {
    e.preventDefault()
    setErrorMsg(null)

    const cleanedRecovery = recoveryCode.trim()
    if (!cleanedRecovery) {
      setErrorMsg('Please enter a backup recovery code.')
      return
    }
    if (!mfaToken && (!username.trim() || !password)) {
      setErrorMsg('Enter your username and password alongside the recovery code.')
      return
    }

    setSubmitting(true)
    try {
      const response = await authApi.verifyRecovery({
        mfa_token: mfaToken || undefined,
        username: mfaToken ? undefined : username.trim(),
        password: mfaToken ? undefined : password,
        recovery_code: cleanedRecovery,
      })
      setSessionState(response.data.user, response.data.session ?? null)
      navigate('/account-security', {
        state: { recoveryNotice: response.data.message },
      })
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Recovery verification failed.').message)
    } finally {
      setSubmitting(false)
    }
  }

  const resetToCredentials = () => {
    setStep('credentials')
    setMfaToken('')
    setMfaCode('')
    setRecoveryCode('')
    setErrorMsg(null)
    setInfoMsg(null)
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">
          {step === 'credentials' && 'Sign in to AuthShield'}
          {step === 'mfa' && 'Two-Factor Verification'}
          {step === 'recovery' && 'Use a Backup Recovery Code'}
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          {step === 'credentials' && 'Enter your account credentials to continue.'}
          {step === 'mfa' && 'Enter the 6-digit code from your authenticator app.'}
          {step === 'recovery' &&
            'Consume a one-time recovery code if you lost your authenticator device.'}
        </p>
      </div>

      {infoMsg && <AlertBanner variant="info" message={infoMsg} />}
      {errorMsg && <AlertBanner variant="error" message={errorMsg} />}

      {step === 'credentials' && (
        <form onSubmit={handleCredentialsSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="login-username" className="block text-xs font-medium text-slate-300">
              Username or Email
            </label>
            <input
              id="login-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="analyst or user@example.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
                Password
              </label>
              <Link to="/forgot-password" className="text-xs text-indigo-400 hover:text-indigo-300">
                Forgot password?
              </Link>
            </div>
            <div className="relative">
              <input
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 pr-10 text-sm text-white placeholder:text-slate-500 focus:border-indigo-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-slate-200"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
          >
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>

          <button
            type="button"
            onClick={() => {
              setErrorMsg(null)
              setInfoMsg(null)
              setStep('recovery')
            }}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>Lost your authenticator? Sign in with a recovery code</span>
          </button>
        </form>
      )}

      {step === 'mfa' && (
        <form onSubmit={handleMfaSubmit} className="space-y-4" noValidate>
          <div className="flex items-center gap-2.5 rounded-lg border border-indigo-500/30 bg-indigo-950/30 p-3 text-xs text-indigo-200">
            <Smartphone className="h-4 w-4 shrink-0 text-indigo-400" />
            <span>Open your authenticator app and enter the current 6-digit verification code.</span>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="mfa-code" className="block text-xs font-medium text-slate-300">
              6-Digit Verification Code
            </label>
            <input
              id="mfa-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, ''))}
              placeholder="123456"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 text-center font-mono text-lg tracking-widest text-white placeholder:text-slate-600 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
          >
            {submitting ? 'Verifying...' : 'Verify Code'}
          </button>

          <div className="flex items-center justify-between text-xs">
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null)
                setStep('recovery')
              }}
              className="text-indigo-400 hover:text-indigo-300"
            >
              Use a backup recovery code
            </button>
            <button
              type="button"
              onClick={resetToCredentials}
              className="text-slate-400 hover:text-slate-200"
            >
              Back to login
            </button>
          </div>
        </form>
      )}

      {step === 'recovery' && (
        <form onSubmit={handleRecoverySubmit} className="space-y-4" noValidate>
          <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-950/30 p-3 text-xs text-amber-200">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>
              Recovery login consumes the backup code and temporarily disables your lost MFA device so
              you can re-enroll a new authenticator.
            </span>
          </div>

          {!mfaToken && (
            <>
              <div className="space-y-1.5">
                <label
                  htmlFor="recovery-username"
                  className="block text-xs font-medium text-slate-300"
                >
                  Username or Email
                </label>
                <input
                  id="recovery-username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="recovery-password"
                  className="block text-xs font-medium text-slate-300"
                >
                  Password
                </label>
                <input
                  id="recovery-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </>
          )}

          <div className="space-y-1.5">
            <label htmlFor="recovery-code" className="block text-xs font-medium text-slate-300">
              One-Time Recovery Code
            </label>
            <input
              id="recovery-code"
              type="text"
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
              placeholder="XXXX-XXXX"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm tracking-wider text-white placeholder:text-slate-600 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-amber-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-amber-500 disabled:opacity-50"
          >
            {submitting ? 'Recovering access...' : 'Verify Recovery Code'}
          </button>

          <div className="flex items-center justify-between text-xs">
            {mfaToken ? (
              <button
                type="button"
                onClick={() => {
                  setErrorMsg(null)
                  setStep('mfa')
                }}
                className="text-indigo-400 hover:text-indigo-300"
              >
                Back to 6-digit MFA code
              </button>
            ) : (
              <span />
            )}
            <button
              type="button"
              onClick={resetToCredentials}
              className="text-slate-400 hover:text-slate-200"
            >
              Back to login
            </button>
          </div>
        </form>
      )}

      <div className="flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
        <Link to="/register" className="text-indigo-400 hover:text-indigo-300">
          Need an account? Register
        </Link>
        <Link to="/overview" className="hover:text-slate-200">
          Overview
        </Link>
      </div>
    </div>
  )
}
