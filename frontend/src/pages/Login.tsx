import { Eye, EyeOff, KeyRound, Smartphone } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { AlertBanner } from '../components/auth/AlertBanner'
import { Button, Input } from '../components/ui'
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
        <h1 className="text-[20px] leading-7 font-semibold tracking-tight text-fg">
          {step === 'credentials' && 'Sign in to AuthShield'}
          {step === 'mfa' && 'Two-Factor Verification'}
          {step === 'recovery' && 'Use a Backup Recovery Code'}
        </h1>
        <p className="mt-1 text-[13px] text-muted">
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
          <Input
            id="login-username"
            label="Username or Email"
            type="text"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="you@example.com"
          />

          <Input
            id="login-password"
            label="Password"
            type={showPassword ? 'text' : 'password'}
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••"
            rightSlot={
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="rounded-[4px] p-1 text-muted transition-colors duration-150 ease-out hover:text-fg"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            }
          />

          <div className="flex items-center justify-between text-[12px]">
            <Link to="/forgot-password" className="text-accent hover:underline">
              Forgot password?
            </Link>
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null)
                setInfoMsg(null)
                setStep('recovery')
              }}
              className="text-muted transition-colors duration-150 ease-out hover:text-fg"
            >
              Use recovery code
            </button>
          </div>

          <Button type="submit" variant="primary" loading={submitting} className="w-full">
            Sign In
          </Button>
        </form>
      )}

      {step === 'mfa' && (
        <form onSubmit={handleMfaSubmit} className="space-y-4" noValidate>
          <div className="flex items-center gap-2 rounded-[6px] border border-line bg-surface-subtle/60 px-3 py-2 text-[12px] text-muted">
            <Smartphone className="h-4 w-4 shrink-0 text-accent" aria-hidden="true" />
            <span>Supports paste and authenticator autofill.</span>
          </div>

          <Input
            id="mfa-code"
            label="6-Digit Verification Code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            mono
            value={mfaCode}
            onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
            placeholder="000000"
            className="text-center text-[20px] tracking-[0.35em]"
          />

          <Button type="submit" variant="primary" loading={submitting} className="w-full">
            Verify Code
          </Button>

          <div className="flex flex-col gap-2 border-t border-line pt-3 text-center text-[12px]">
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null)
                setStep('recovery')
              }}
              className="text-accent hover:underline"
            >
              Use a backup recovery code
            </button>
            <button
              type="button"
              onClick={resetToCredentials}
              className="text-muted hover:text-fg"
            >
              Back to sign in
            </button>
          </div>
        </form>
      )}

      {step === 'recovery' && (
        <form onSubmit={handleRecoverySubmit} className="space-y-4" noValidate>
          {!mfaToken && (
            <>
              <Input
                id="recovery-username"
                label="Username or Email"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="you@example.com"
              />
              <Input
                id="recovery-password"
                label="Password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••"
              />
            </>
          )}

          <div className="flex items-center gap-2 rounded-[6px] border border-line bg-surface-subtle/60 px-3 py-2 text-[12px] text-muted">
            <KeyRound className="h-4 w-4 shrink-0 text-sev-medium" aria-hidden="true" />
            <span>Each backup code can only be used once.</span>
          </div>

          <Input
            id="recovery-code"
            label="One-Time Recovery Code"
            type="text"
            mono
            value={recoveryCode}
            onChange={(e) => setRecoveryCode(e.target.value)}
            placeholder="XXXX-XXXX"
          />

          <Button type="submit" variant="primary" loading={submitting} className="w-full">
            Verify Recovery Code
          </Button>

          <button
            type="button"
            onClick={resetToCredentials}
            className="w-full text-center text-[12px] text-muted hover:text-fg"
          >
            Back to sign in
          </button>
        </form>
      )}
    </div>
  )
}
