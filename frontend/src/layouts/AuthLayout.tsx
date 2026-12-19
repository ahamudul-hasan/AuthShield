import { Shield } from 'lucide-react'
import { Link, Outlet } from 'react-router-dom'

export function AuthLayout() {
  return (
    <div className="flex min-h-screen flex-col justify-center bg-slate-950 px-4 py-12 text-slate-100">
      <div className="mx-auto w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <Link
            to="/overview"
            className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-400 ring-1 ring-indigo-500/40"
          >
            <Shield className="h-6 w-6" />
          </Link>
          <p className="text-lg font-semibold text-white">AuthShield</p>
          <p className="text-xs text-slate-400">Authentication & Defense Console</p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-xl">
          <Outlet />
        </div>

        <div className="flex items-center justify-center gap-4 text-xs text-slate-400">
          <Link to="/overview" className="hover:text-slate-200">
            Dashboard Overview
          </Link>
          <span>•</span>
          <Link to="/login" className="hover:text-slate-200">
            Login
          </Link>
          <span>•</span>
          <Link to="/register" className="hover:text-slate-200">
            Register
          </Link>
        </div>
      </div>
    </div>
  )
}
