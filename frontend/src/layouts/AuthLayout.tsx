import { Moon, Sun } from 'lucide-react'
import { Link, Outlet } from 'react-router-dom'
import { AuthShieldLogo } from '../components/brand/AuthShieldLogo'
import { useTheme } from '../hooks/useTheme'

export function AuthLayout() {
  const { theme, toggleTheme } = useTheme()

  return (
    <div className="flex min-h-screen flex-col bg-canvas text-fg">
      <div className="flex items-center justify-end p-4">
        <button
          type="button"
          onClick={toggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
          className="inline-flex h-8 w-8 items-center justify-center rounded-[6px] border border-line bg-surface text-muted transition-colors duration-150 ease-out hover:bg-surface-subtle hover:text-fg"
        >
          {theme === 'dark' ? (
            <Sun className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Moon className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>

      <main className="flex flex-1 flex-col items-center justify-center px-4 pb-12">
        <div className="w-full max-w-[400px] space-y-6">
          <div className="flex flex-col items-center text-center">
            <Link to="/login" className="mb-3 inline-flex">
              <AuthShieldLogo className="h-10 w-10 rounded-[8px]" />
            </Link>
            <p className="text-[20px] leading-7 font-semibold tracking-tight text-fg">AuthShield</p>
            <p className="mt-0.5 text-[12px] text-muted">
              Authentication security &amp; threat monitoring
            </p>
          </div>

          <div className="rounded-[10px] border border-line bg-surface p-6">
            <Outlet />
          </div>

          <div className="flex items-center justify-center gap-3 text-[12px] text-muted">
            <Link
              to="/login"
              className="transition-colors duration-150 ease-out hover:text-accent"
            >
              Sign in
            </Link>
            <span aria-hidden="true">·</span>
            <Link
              to="/register"
              className="transition-colors duration-150 ease-out hover:text-accent"
            >
              Create account
            </Link>
          </div>
        </div>
      </main>
    </div>
  )
}
