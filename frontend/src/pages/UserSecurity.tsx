import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function UserSecurity() {
  return (
    <ModulePlaceholder
      title="User Security"
      description="Review user roles, account lockouts, MFA adoption, and accounts flagged for administrative review."
      badge="Step 6.8"
      metrics={[
        { label: 'RBAC Roles', value: 'admin / analyst / user', hint: 'PATCH /api/admin/users/:id/role' },
        { label: 'Lockout Policy', value: '5 Attempts / 15m', hint: 'Automatic temporary protection' },
        { label: 'MFA Coverage', value: 'TOTP + Recovery', hint: 'Per-account status visibility' },
        { label: 'Account Control', value: 'Activate / Disable', hint: 'PATCH /api/admin/users/:id/status' },
      ]}
      panelTitle="User Directory & Risk Posture"
      panelDescription="User filtering, role management, account enable/disable actions, and review flags will be connected in Step 6.8."
    />
  )
}
