import { createContext, useContext } from 'react'
import type { User, UserSession } from '../types'

export interface AuthContextValue {
  user: User | null
  session: UserSession | null
  loading: boolean
  setSessionState: (user: User | null, session?: UserSession | null) => void
  refreshUser: () => Promise<void>
  logout: () => Promise<void>
}

export const AuthContext = createContext<AuthContextValue | null>(null)

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider')
  }
  return ctx
}
