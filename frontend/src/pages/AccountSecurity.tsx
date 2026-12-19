import { ModulePlaceholder } from '../components/layout/ModulePlaceholder'

export function AccountSecurity() {
  return (
    <ModulePlaceholder
      title="Account Security"
      description="Manage TOTP multi-factor authentication, recovery codes, password changes, and active user sessions."
      badge="Step 6.3"
      metrics={[
        { label: 'MFA Status', value: 'Configured per user', hint: 'TOTP QR & recovery codes' },
        { label: 'Password Policy', value: 'Argon2id', hint: 'NIST SP 800-63B checks' },
        { label: 'Session Control', value: 'Per-session revoke', hint: 'DELETE /api/auth/sessions' },
        { label: 'Recovery Flow', value: 'One-time codes', hint: 'Hashed backup recovery' },
      ]}
      panelTitle="Self-Service Security Controls"
      panelDescription="Interactive MFA enrollment, recovery code regeneration, password change, and active session revocation controls will be implemented in Step 6.3."
    />
  )
}
