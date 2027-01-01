import { ChevronDown, LogOut, Menu, Moon, Sun, UserCheck } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../../hooks/useAuth'
import { useSecuritySocket, type SocketConnectionStatus } from '../../hooks/useSecuritySocket'
import { useTheme } from '../../hooks/useTheme'
import { StatusBadge } from '../ui/StatusBadge'

interface HeaderProps {
  onMenuClick: () => void
}

const ROUTE_TITLES: Record<string, string> = {
  '/overview': 'Overview',
  '/live-monitoring': 'Live Monitoring',
  '/alerts': 'Alerts',
  '/ip-analysis': 'IP Analysis',
  '/user-security': 'User Security',
  '/analytics': 'Analytics',
  '/audit-logs': 'Audit Logs',
  '/settings': 'Settings',
  '/account-security': 'Account Security',
}

function ConnectionPill({ status }: { status: SocketConnectionStatus }) {
  if (status === 'connected') {
    return <StatusBadge label="Live" tone="success" icon="dot" />
  }
  if (status === 'reconnecting') {
    return <StatusBadge label="Reconnecting" tone="medium" icon="clock" />
  }
  if (status === 'connecting') {
    return <StatusBadge label="Connecting" tone="neutral" icon="clock" />
  }
  return <StatusBadge label="Offline" tone="neutral" icon="info" />
}

export function Header({ onMenuClick }: HeaderProps) {
  const { user, logout } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const location = useLocation()
  const navigate = useNavigate()
  const isAdmin = user?.role === 'admin'

  const socketStatus = useSecuritySocket({ enabled: isAdmin })
  const [menuOpen, setMenuOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement>(null)

  const pageTitle = ROUTE_TITLES[location.pathname] ?? 'AuthShield'

  useEffect(() => {
    if (!menuOpen) {
      return
    }
    const handleClickOutside = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false)
      }
    }
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    document.addEventListener('keydown', handleKey)
    return () => {
      document.removeEventListener('mousedown', handleClickOutside)
      document.removeEventListener('keydown', handleKey)
    }
  }, [menuOpen])

  const handleLogout = async () => {
    setMenuOpen(false)
    await logout()
    navigate('/login')
  }

  return (
    <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-line bg-surface px-4 sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onMenuClick}
          className="rounded-[6px] p-1.5 text-muted transition-colors duration-150 ease-out hover:bg-surface-subtle hover:text-fg lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-5 w-5" aria-hidden="true" />
        </button>
        <h1 className="truncate text-[16px] leading-6 font-semibold tracking-tight text-fg">
          {pageTitle}
        </h1>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {isAdmin && (
          <div className="hidden sm:block" aria-live="polite">
            <ConnectionPill status={socketStatus} />
          </div>
        )}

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

        {user ? (
          <div ref={menuRef} className="relative">
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              className="inline-flex h-8 items-center gap-2 rounded-[6px] border border-line bg-surface px-2.5 text-[13px] font-medium text-fg transition-colors duration-150 ease-out hover:bg-surface-subtle"
            >
              <span className="max-w-[140px] truncate">{user.username}</span>
              <span className="hidden rounded-[4px] bg-surface-subtle px-1.5 py-0.5 text-[11px] font-medium text-muted sm:inline">
                {user.role}
              </span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-muted transition-transform duration-150 ease-out ${
                  menuOpen ? 'rotate-180' : ''
                }`}
                aria-hidden="true"
              />
            </button>

            {menuOpen && (
              <div
                role="menu"
                className="absolute right-0 mt-1.5 w-56 rounded-[10px] border border-line bg-surface p-1.5 shadow-[var(--shadow-overlay)]"
              >
                <div className="border-b border-line px-2.5 py-2">
                  <p className="truncate text-[13px] font-semibold text-fg">{user.username}</p>
                  <p className="truncate text-[12px] text-muted">{user.email}</p>
                </div>
                <div className="py-1">
                  <Link
                    to="/account-security"
                    role="menuitem"
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-2 rounded-[6px] px-2.5 py-1.5 text-[13px] text-fg transition-colors duration-150 ease-out hover:bg-surface-subtle"
                  >
                    <UserCheck className="h-4 w-4 text-muted" aria-hidden="true" />
                    <span>Account security</span>
                  </Link>
                </div>
                <div className="border-t border-line pt-1">
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => void handleLogout()}
                    className="flex w-full items-center gap-2 rounded-[6px] px-2.5 py-1.5 text-left text-[13px] text-sev-critical transition-colors duration-150 ease-out hover:bg-sev-critical-bg"
                  >
                    <LogOut className="h-4 w-4" aria-hidden="true" />
                    <span>Sign out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <Link
            to="/login"
            className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[13px] font-medium text-accent-fg transition-colors duration-150 ease-out hover:bg-accent-hover"
          >
            Sign in
          </Link>
        )}
      </div>
    </header>
  )
}
