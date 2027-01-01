import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageShell } from '../components/layout/PageShell'
import {
  AccessDeniedState,
  Button,
  ErrorState,
  LoadingState,
  Skeleton,
  StatusBadge,
} from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { api, defenseApi, extractApiError } from '../services/api'
import type { DefensePolicy } from '../types'

interface HealthInfo {
  status: string
  database?: string
  service?: string
  version?: string
}

export function Settings() {
  const { user, loading: authLoading } = useAuth()
  const isAdmin = user?.role === 'admin'

  const [policy, setPolicy] = useState<DefensePolicy | null>(null)
  const [health, setHealth] = useState<HealthInfo | null>(null)
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const fetchSettings = useCallback(async () => {
    setLoading(true)
    setErrorMsg(null)
    try {
      const [policyRes, healthRes] = await Promise.all([
        defenseApi.getPolicy(),
        api.get<HealthInfo>('/health'),
      ])
      setPolicy(policyRes.data.policy)
      setHealth(healthRes.data)
    } catch (err) {
      setErrorMsg(extractApiError(err, 'Failed to load current security settings.').message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!isAdmin) {
      return
    }
    let cancelled = false
    const load = async () => {
      try {
        const [policyRes, healthRes] = await Promise.all([
          defenseApi.getPolicy(),
          api.get<HealthInfo>('/health'),
        ])
        if (!cancelled) {
          setPolicy(policyRes.data.policy)
          setHealth(healthRes.data)
          setErrorMsg(null)
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(extractApiError(err, 'Failed to load current security settings.').message)
        }
      }
    }
    void load()
    return () => {
      cancelled = true
    }
  }, [isAdmin])

  if (authLoading) {
    return (
      <PageShell
        title="Settings"
        description="Active automated response thresholds, allowlists, and backend service status."
      >
        <LoadingState label="Checking session status…" />
      </PageShell>
    )
  }

  if (!user) {
    return (
      <PageShell
        title="Settings"
        description="Active automated response thresholds, allowlists, and backend service status."
      >
        <AccessDeniedState
          title="Administrator sign-in required"
          message="Security policy settings are restricted to administrators."
          action={
            <Link
              to="/login"
              className="inline-flex h-8 items-center rounded-[6px] bg-accent px-3 text-[13px] font-medium text-accent-fg hover:bg-accent-hover"
            >
              Sign in
            </Link>
          }
        />
      </PageShell>
    )
  }

  if (!isAdmin) {
    return (
      <PageShell
        title="Settings"
        description="Active automated response thresholds, allowlists, and backend service status."
      >
        <AccessDeniedState
          title="Administrator Role Required"
          message={`Signed in as ${user.username} (${user.role}). Security policy settings are restricted to administrators.`}
          action={
            <Link
              to="/account-security"
              className="inline-flex h-8 items-center rounded-[6px] border border-line bg-surface px-3 text-[13px] font-medium text-fg hover:bg-surface-subtle"
            >
              Go to Account Security
            </Link>
          }
        />
      </PageShell>
    )
  }

  return (
    <PageShell
      title="Settings"
      description="Read-only view of active security policies returned by the backend configuration."
      actions={
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => void fetchSettings()}
        >
          Refresh
        </Button>
      }
    >
      {errorMsg && <ErrorState message={errorMsg} onRetry={() => void fetchSettings()} />}

      <div className="space-y-5">
        <section className="rounded-[10px] border border-line bg-surface p-5">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-[14px] font-semibold text-fg">Automated response policy</h3>
              <p className="text-[12px] text-muted">
                Loaded from <code className="font-mono">/api/defense/policy</code>.
              </p>
            </div>
            {policy && (
              <StatusBadge
                label={policy.enabled ? 'Enabled' : 'Disabled'}
                tone={policy.enabled ? 'success' : 'neutral'}
                icon={policy.enabled ? 'check' : 'info'}
              />
            )}
          </div>

          {!policy && loading ? (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {Array.from({ length: 6 }).map((_, idx) => (
                <Skeleton key={idx} className="h-12 w-full" />
              ))}
            </div>
          ) : policy ? (
            <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="text-[12px] text-muted">High-risk threshold</dt>
                <dd className="mt-0.5 text-[14px] font-semibold text-fg tabular-nums">
                  Score ≥ {policy.min_score}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Critical block threshold</dt>
                <dd className="mt-0.5 text-[14px] font-semibold text-fg tabular-nums">
                  Score ≥ {policy.critical_score}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">IP block duration</dt>
                <dd className="mt-0.5 text-[14px] font-semibold text-fg tabular-nums">
                  {policy.ip_ban_minutes} min
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Throttle duration</dt>
                <dd className="mt-0.5 text-[14px] font-semibold text-fg tabular-nums">
                  {policy.throttle_minutes} min
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Throttled rate limit</dt>
                <dd className="mt-0.5 font-mono text-[13px] font-medium text-fg">
                  {policy.throttled_limit}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Shared IP allowlist</dt>
                <dd className="mt-0.5 flex flex-wrap gap-1.5">
                  {policy.shared_ip_allowlist.length > 0 ? (
                    policy.shared_ip_allowlist.map((ip) => (
                      <span
                        key={ip}
                        className="rounded-[6px] border border-line bg-surface-subtle px-2 py-0.5 font-mono text-[12px] text-fg"
                      >
                        {ip}
                      </span>
                    ))
                  ) : (
                    <span className="text-[13px] text-muted">None</span>
                  )}
                </dd>
              </div>
            </dl>
          ) : null}
        </section>

        <section className="rounded-[10px] border border-line bg-surface p-5">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div>
              <h3 className="text-[14px] font-semibold text-fg">Service health</h3>
              <p className="text-[12px] text-muted">
                Loaded from <code className="font-mono">/api/health</code>.
              </p>
            </div>
            {health && (
              <StatusBadge
                label={health.status === 'ok' ? 'Healthy' : health.status}
                tone={health.status === 'ok' ? 'success' : 'medium'}
                icon={health.status === 'ok' ? 'check' : 'info'}
              />
            )}
          </div>

          {!health && loading ? (
            <Skeleton className="h-12 w-full" />
          ) : health ? (
            <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-3">
              <div>
                <dt className="text-[12px] text-muted">Service</dt>
                <dd className="mt-0.5 font-mono text-[13px] text-fg">{health.service || '—'}</dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Database</dt>
                <dd className="mt-0.5 text-[13px] font-medium text-fg">
                  {health.database || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-[12px] text-muted">Version</dt>
                <dd className="mt-0.5 font-mono text-[13px] text-fg">{health.version || '—'}</dd>
              </div>
            </dl>
          ) : null}
        </section>
      </div>
    </PageShell>
  )
}
