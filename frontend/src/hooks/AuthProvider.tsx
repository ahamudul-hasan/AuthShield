import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { authApi } from '../services/api'
import type { User, UserSession } from '../types'
import { AuthContext } from './useAuth'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [session, setSession] = useState<UserSession | null>(null)
  const [loading, setLoading] = useState(true)

  const setSessionState = useCallback(
    (nextUser: User | null, nextSession: UserSession | null = null) => {
      setUser(nextUser)
      setSession(nextSession)
      setLoading(false)
    },
    [],
  )

  const refreshUser = useCallback(async () => {
    try {
      const response = await authApi.getMe()
      setUser(response.data.user)
      setSession(response.data.session ?? null)
    } catch {
      setUser(null)
      setSession(null)
    } finally {
      setLoading(false)
    }
  }, [])

  const logout = useCallback(async () => {
    try {
      await authApi.logout()
    } finally {
      setUser(null)
      setSession(null)
    }
  }, [])

  useEffect(() => {
    let cancelled = false

    const loadSession = async () => {
      try {
        const response = await authApi.getMe()
        if (!cancelled) {
          setUser(response.data.user)
          setSession(response.data.session ?? null)
        }
      } catch {
        if (!cancelled) {
          setUser(null)
          setSession(null)
        }
      } finally {
        if (!cancelled) {
          setLoading(false)
        }
      }
    }

    void loadSession()
    return () => {
      cancelled = true
    }
  }, [])

  return (
    <AuthContext.Provider
      value={{
        user,
        session,
        loading,
        setSessionState,
        refreshUser,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}
