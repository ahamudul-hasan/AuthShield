import { Link } from 'react-router-dom'

export function Login() {
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Sign in to AuthShield</h1>
        <p className="mt-1 text-sm text-slate-400">
          Authenticate with your username and password. MFA and recovery verification will be wired in Step 6.3.
        </p>
      </div>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-sm text-slate-300">
        <p className="font-medium text-white">Login route ready</p>
        <p className="text-xs text-slate-400">
          Connects to <code className="text-indigo-300">/api/auth/login</code>,{' '}
          <code className="text-indigo-300">/api/auth/verify-mfa</code>, and{' '}
          <code className="text-indigo-300">/api/auth/recovery</code>.
        </p>
      </div>

      <div className="flex items-center justify-between text-xs text-slate-400">
        <Link to="/register" className="text-indigo-400 hover:text-indigo-300">
          Need an account? Register
        </Link>
        <Link to="/overview" className="hover:text-slate-200">
          Go to Overview
        </Link>
      </div>
    </div>
  )
}
