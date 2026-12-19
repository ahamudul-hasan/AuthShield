import { Link } from 'react-router-dom'

export function Register() {
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-white">Create an AuthShield account</h1>
        <p className="mt-1 text-sm text-slate-400">
          Account registration with NIST SP 800-63B password validation will be built in Step 6.3.
        </p>
      </div>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-sm text-slate-300">
        <p className="font-medium text-white">Register route ready</p>
        <p className="text-xs text-slate-400">
          Connects to <code className="text-indigo-300">/api/auth/register</code> and{' '}
          <code className="text-indigo-300">/api/auth/validate-password</code>.
        </p>
      </div>

      <div className="flex items-center justify-between text-xs text-slate-400">
        <Link to="/login" className="text-indigo-400 hover:text-indigo-300">
          Already registered? Sign in
        </Link>
        <Link to="/overview" className="hover:text-slate-200">
          Go to Overview
        </Link>
      </div>
    </div>
  )
}
