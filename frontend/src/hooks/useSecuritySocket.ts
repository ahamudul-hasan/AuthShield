import { useEffect, useRef, useState } from 'react'
import { io, type Socket } from 'socket.io-client'
import type { SecurityAlert, SecurityEvent } from '../types'

export type SocketConnectionStatus =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'reconnecting'

interface UseSecuritySocketOptions {
  enabled: boolean
  onEvent?: (event: SecurityEvent) => void
  onAlert?: (alert: SecurityAlert) => void
  onReconnectSync?: () => void
}

export function useSecuritySocket({
  enabled,
  onEvent,
  onAlert,
  onReconnectSync,
}: UseSecuritySocketOptions): SocketConnectionStatus {
  const [status, setStatus] = useState<SocketConnectionStatus>(
    enabled ? 'connecting' : 'disconnected',
  )
  const onEventRef = useRef(onEvent)
  const onAlertRef = useRef(onAlert)
  const onSyncRef = useRef(onReconnectSync)

  useEffect(() => {
    onEventRef.current = onEvent
    onAlertRef.current = onAlert
    onSyncRef.current = onReconnectSync
  }, [onEvent, onAlert, onReconnectSync])

  useEffect(() => {
    if (!enabled) {
      return
    }

    const socket: Socket = io('/', {
      withCredentials: true,
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionAttempts: Infinity,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 8000,
    })

    let hasConnectedOnce = false

    socket.on('connect', () => {
      setStatus('connected')
      if (hasConnectedOnce) {
        onSyncRef.current?.()
      }
      hasConnectedOnce = true
    })

    socket.on('disconnect', () => {
      setStatus('reconnecting')
    })

    socket.on('connect_error', () => {
      setStatus('reconnecting')
    })

    socket.io.on('reconnect_attempt', () => {
      setStatus('reconnecting')
    })

    socket.on('security_event', (payload: SecurityEvent) => {
      onEventRef.current?.(payload)
    })

    socket.on('security_alert', (payload: SecurityAlert) => {
      onAlertRef.current?.(payload)
    })

    return () => {
      socket.disconnect()
      setStatus('disconnected')
    }
  }, [enabled])

  return enabled ? status : 'disconnected'
}
