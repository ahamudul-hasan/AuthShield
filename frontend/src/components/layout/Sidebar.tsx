import {
  Activity,
  BarChart3,
  Bell,
  FileText,
  Globe,
  LayoutDashboard,
  LogIn,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  UserCheck,
  UserPlus,
  Users,
} from 'lucide-react'
import type { ComponentType } from 'react'
import { NavLink } from 'react-router-dom'
import { useAuth } from '../../hooks/useAuth'
import { AuthShieldLogo } from '../brand/AuthShieldLogo'

interface NavEntry {
  label: string
  path: string
  icon: ComponentType<{ className?: string }>
  group: 'Security operations' | 'Account'
}

const NAV_ITEMS: NavEntry[] = [
  { label: 'Overview', path: '/overview', icon: LayoutDashboard, group: 'Security operations' },
  { label: 'Live Monitoring', path: '/live-monitoring', icon: Activity, group: 'Security operations' },
  { label: 'Alerts', path: '/alerts', icon: Bell, group: 'Security operations' },
  { label: 'IP Analysis', path: '/ip-analysis', icon: Globe, group: 'Security operations' },
  { label: 'User Security', path: '/user-security', icon: Users, group: 'Security operations' },
  { label: 'Analytics', path: '/analytics', icon: BarChart3, group: 'Security operations' },
  { label: 'Audit Logs', path: '/audit-logs', icon: FileText, group: 'Security operations' },
  { label: 'Settings', path: '/settings', icon: Settings, group: 'Security operations' },
  { label: 'Account Security', path: '/account-security', icon: UserCheck, group: 'Account' },
  { label: 'Login', path: '/login', icon: LogIn, group: 'Account' },
  { label: 'Register', path: '/register', icon: UserPlus, group: 'Account' },
]

interface SidebarProps {
  open: boolean
  onClose: () => void
  collapsed?: boolean
  onToggleCollapse?: () => void
}

export function Sidebar({
  open,
  onClose,
  collapsed = false,
  onToggleCollapse,
}: SidebarProps) {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const isAuthenticated = Boolean(user)

  const visibleItems = NAV_ITEMS.filter((item) => {
    if (item.group === 'Security operations') {
      return isAdmin
    }
    if (item.path === '/login' || item.path === '/register') {
      return !isAuthenticated
    }
    return true
  })

  const groups = (['Security operations', 'Account'] as const).filter((groupName) =>
    visibleItems.some((item) => item.group === groupName),
  )

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-[var(--overlay-backdrop)] lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-text transition-[width,transform] duration-200 ease-out lg:static lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        } ${collapsed ? 'lg:w-16 w-60' : 'w-60'}`}
      >
        <div
          className={`flex h-14 shrink-0 items-center border-b border-sidebar-border ${
            collapsed ? 'lg:justify-center px-4 lg:px-0' : 'gap-2.5 px-4'
          }`}
        >
          <AuthShieldLogo className="h-7 w-7 rounded-[6px]" />
          <div className={collapsed ? 'lg:hidden min-w-0' : 'min-w-0'}>
            <p className="truncate text-[14px] font-semibold tracking-tight text-white">
              AuthShield
            </p>
            <p className="truncate text-[11px] text-sidebar-muted">Security console</p>
          </div>
        </div>

        <nav
          className="flex-1 space-y-5 overflow-y-auto px-2 py-4"
          aria-label="Sidebar navigation"
        >
          {groups.map((groupName) => (
            <div key={groupName}>
              <p
                className={`mb-1.5 px-2.5 text-[11px] font-medium text-sidebar-muted ${
                  collapsed ? 'lg:sr-only' : ''
                }`}
              >
                {groupName}
              </p>
              <div className="space-y-0.5">
                {visibleItems
                  .filter((item) => item.group === groupName)
                  .map((item) => {
                    const Icon = item.icon
                    return (
                      <NavLink
                        key={item.path}
                        to={item.path}
                        onClick={onClose}
                        title={collapsed ? item.label : undefined}
                        aria-label={item.label}
                        className={({ isActive }) =>
                          `relative flex items-center rounded-[6px] text-[13px] font-medium transition-colors duration-150 ease-out focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[#7C9BFF] ${
                            collapsed
                              ? 'lg:justify-center lg:px-0 px-2.5 py-2 gap-2.5'
                              : 'gap-2.5 px-2.5 py-2'
                          } ${
                            isActive
                              ? 'bg-sidebar-active text-white before:absolute before:inset-y-1.5 before:left-0 before:w-[3px] before:rounded-r before:bg-[#7C9BFF]'
                              : 'text-sidebar-text/85 hover:bg-sidebar-hover hover:text-white'
                          }`
                        }
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span className={collapsed ? 'lg:sr-only truncate' : 'truncate'}>
                          {item.label}
                        </span>
                      </NavLink>
                    )
                  })}
              </div>
            </div>
          ))}
        </nav>

        {onToggleCollapse && (
          <div className="hidden shrink-0 border-t border-sidebar-border p-2 lg:block">
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className={`flex w-full items-center rounded-[6px] px-2.5 py-2 text-[12px] font-medium text-sidebar-muted transition-colors duration-150 ease-out hover:bg-sidebar-hover hover:text-white focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[#7C9BFF] ${
                collapsed ? 'justify-center px-0' : 'gap-2'
              }`}
            >
              {collapsed ? (
                <PanelLeftOpen className="h-4 w-4 shrink-0" aria-hidden="true" />
              ) : (
                <>
                  <PanelLeftClose className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>Collapse</span>
                </>
              )}
            </button>
          </div>
        )}
      </aside>
    </>
  )
}
