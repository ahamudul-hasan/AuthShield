import { useCallback, useEffect, useState } from 'react'
import { authApi } from '../services/api'
import type { User } from '../types'

interface UseAuthResult {
  user: User | null
  loading: boolean
  refreshUser: () => Promise<void>
  logout: () => Promise<void>
}

export function useAuth(): UseAuthResult {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)

  const refreshUser = useCallback(async () => {
    setLoading(true)
    try {
      const response = await authApi.getStatus()
      setUser(response.data.authenticated ? (response.data.user ?? null) : null)
    } catch {
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  const logout = useCallback(async () => {
    try {
      await authApi.logout()
    } finally {
      setUser(null)
    }
  }, [])

  useEffect(() => {
    let cancelled = false

    const loadSession = async () => {
      try {
        const response = await authApi.getStatus()
        if (!cancelled) {
          setUser(response.data.authenticated ? (response.data.user ?? null) : null)
        }
      } catch {
        if (!cancelled) {
          setUser(null)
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

  return { user, loading, refreshUser, logout }
}
