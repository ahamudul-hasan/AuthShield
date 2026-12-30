import {
  Activity,
  BarChart3,
  Bell,
  FileText,
  Globe,
  LayoutDashboard,
  Lock,
  LogIn,
  Settings,
  Shield,
  UserCheck,
  UserPlus,
  Users,
} from 'lucide-react'
import { NavLink } from 'react-router-dom'
import type { ComponentType } from 'react'
import { useAuth } from '../../hooks/useAuth'

interface NavEntry {
  label: string
  path: string
  icon: ComponentType<{ className?: string }>
  group: 'Security Operations' | 'Account & Access'
}

const NAV_ITEMS: NavEntry[] = [
  { label: 'Overview', path: '/overview', icon: LayoutDashboard, group: 'Security Operations' },
  { label: 'Live Monitoring', path: '/live-monitoring', icon: Activity, group: 'Security Operations' },
  { label: 'Alerts', path: '/alerts', icon: Bell, group: 'Security Operations' },
  { label: 'IP Analysis', path: '/ip-analysis', icon: Globe, group: 'Security Operations' },
  { label: 'User Security', path: '/user-security', icon: Users, group: 'Security Operations' },
  { label: 'Analytics', path: '/analytics', icon: BarChart3, group: 'Security Operations' },
  { label: 'Audit Logs', path: '/audit-logs', icon: FileText, group: 'Security Operations' },
  { label: 'Settings', path: '/settings', icon: Settings, group: 'Security Operations' },
  { label: 'Account Security', path: '/account-security', icon: UserCheck, group: 'Account & Access' },
  { label: 'Login', path: '/login', icon: LogIn, group: 'Account & Access' },
  { label: 'Register', path: '/register', icon: UserPlus, group: 'Account & Access' },
]

interface SidebarProps {
  open: boolean
  onClose: () => void
}

export function Sidebar({ open, onClose }: SidebarProps) {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const isAuthenticated = Boolean(user)

  const visibleItems = NAV_ITEMS.filter((item) => {
    if (item.group === 'Security Operations') {
      return isAdmin
    }
    if (item.path === '/login' || item.path === '/register') {
      return !isAuthenticated
    }
    return true
  })

  const groups = (['Security Operations', 'Account & Access'] as const).filter((groupName) =>
    visibleItems.some((item) => item.group === groupName),
  )

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-20 bg-slate-950/60 backdrop-blur-xs lg:hidden"
          onClick={onClose}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-30 flex w-64 flex-col border-r border-slate-800 bg-slate-950 text-slate-100 transition-transform duration-200 lg:static lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center gap-3 border-b border-slate-800 px-5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-500/20 text-indigo-400 ring-1 ring-indigo-500/40">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-semibold tracking-wide text-white">AuthShield</p>
            <p className="text-xs text-slate-400">Security Platform</p>
          </div>
        </div>

        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5" aria-label="Sidebar Navigation">
          {groups.map((groupName) => (
            <div key={groupName}>
              <p className="mb-2 px-3 text-[11px] font-semibold tracking-wider text-slate-500 uppercase">
                {groupName}
              </p>
              <div className="space-y-1">
                {visibleItems.filter((item) => item.group === groupName).map((item) => {
                  const Icon = item.icon
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      onClick={onClose}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                          isActive
                            ? 'bg-indigo-600/20 text-indigo-300 ring-1 ring-indigo-500/30'
                            : 'text-slate-300 hover:bg-slate-900 hover:text-white'
                        }`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </NavLink>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-slate-800 p-4">
          <div className="flex items-center gap-2 rounded-lg bg-slate-900 px-3 py-2 text-xs text-slate-400">
            <Lock className="h-3.5 w-3.5 text-emerald-400" />
            <span>Detection & Defense Ready</span>
          </div>
        </div>
      </aside>
    </>
  )
}
