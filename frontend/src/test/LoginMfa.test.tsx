import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthContext, type AuthContextValue } from '../hooks/useAuth'
import { Login } from '../pages/Login'
import { authApi } from '../services/api'

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>()
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      login: vi.fn(),
      verifyMfa: vi.fn(),
      verifyRecovery: vi.fn(),
    },
  }
})

function renderLogin(authOverrides: Partial<AuthContextValue> = {}) {
  const setSessionState = vi.fn()
  const contextValue: AuthContextValue = {
    user: null,
    session: null,
    loading: false,
    setSessionState,
    refreshUser: vi.fn(async () => {}),
    logout: vi.fn(async () => {}),
    ...authOverrides,
  }

  render(
    <AuthContext.Provider value={contextValue}>
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/account-security" element={<div>Account Security Destination</div>} />
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>,
  )
  return { setSessionState }
}

describe('Login & MFA Flow (Step 7.2)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('validates empty username and password client-side before calling API', async () => {
    const user = userEvent.setup()
    renderLogin()

    await user.click(screen.getByRole('button', { name: 'Sign In' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Please enter your username or email.')
    expect(authApi.login).not.toHaveBeenCalled()

    await user.type(screen.getByLabelText('Username or Email'), 'alice')
    await user.click(screen.getByRole('button', { name: 'Sign In' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Please enter your password.')
    expect(authApi.login).not.toHaveBeenCalled()
  })

  it('transitions to MFA verification, validates 6-digit code, and completes login', async () => {
    const user = userEvent.setup()
    vi.mocked(authApi.login).mockResolvedValueOnce({
      data: {
        message: 'Password verified. Multi-factor authentication code required.',
        mfa_required: true,
        mfa_token: 'pending-mfa-jwt',
      },
    } as never)

    vi.mocked(authApi.verifyMfa).mockResolvedValueOnce({
      data: {
        message: 'MFA verification successful.',
        authenticated: true,
        user: {
          id: 7,
          username: 'alice_mfa',
          email: 'alice@example.com',
          role: 'user',
          is_active: true,
          mfa_enabled: true,
        },
      },
    } as never)

    const { setSessionState } = renderLogin()

    await user.type(screen.getByLabelText('Username or Email'), 'alice_mfa')
    await user.type(screen.getByLabelText('Password'), 'PurpleTiger!Dances2026')
    await user.click(screen.getByRole('button', { name: 'Sign In' }))

    expect(await screen.findByText('Two-Factor Verification')).toBeInTheDocument()

    // Reject short code client-side
    await user.type(screen.getByLabelText('6-Digit Verification Code'), '123')
    await user.click(screen.getByRole('button', { name: 'Verify Code' }))
    expect(screen.getByText('Enter a valid 6-digit authenticator code.')).toBeInTheDocument()
    expect(authApi.verifyMfa).not.toHaveBeenCalled()

    // Submit valid 6-digit code
    await user.clear(screen.getByLabelText('6-Digit Verification Code'))
    await user.type(screen.getByLabelText('6-Digit Verification Code'), '654321')
    await user.click(screen.getByRole('button', { name: 'Verify Code' }))

    await waitFor(() => {
      expect(authApi.verifyMfa).toHaveBeenCalledWith({
        mfa_token: 'pending-mfa-jwt',
        code: '654321',
      })
    })
    expect(setSessionState).toHaveBeenCalled()
    expect(await screen.findByText('Account Security Destination')).toBeInTheDocument()
  })

  it('allows switching from MFA challenge to backup recovery code mode', async () => {
    const user = userEvent.setup()
    vi.mocked(authApi.login).mockResolvedValueOnce({
      data: {
        message: 'MFA required',
        mfa_required: true,
        mfa_token: 'mfa-tok-2',
      },
    } as never)

    renderLogin()
    await user.type(screen.getByLabelText('Username or Email'), 'bob')
    await user.type(screen.getByLabelText('Password'), 'SomeStrongPassword!9')
    await user.click(screen.getByRole('button', { name: 'Sign In' }))

    expect(await screen.findByText('Two-Factor Verification')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Use a backup recovery code' }))

    expect(screen.getByText('Use a Backup Recovery Code')).toBeInTheDocument()
    expect(screen.getByLabelText('One-Time Recovery Code')).toBeInTheDocument()
  })
})
