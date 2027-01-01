import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import {
  AlertStatusBadge,
  Button,
  ConfirmModal,
  Drawer,
  OutcomeBadge,
  RiskBar,
  SeverityBadge,
  ToastProvider,
  useToast,
} from '../components/ui'
import { ThemeProvider } from '../hooks/ThemeProvider'
import { useTheme } from '../hooks/useTheme'

function ThemeHarness() {
  const { theme, toggleTheme } = useTheme()
  return (
    <Button onClick={toggleTheme} data-testid="theme-btn">
      Mode: {theme}
    </Button>
  )
}

function ToastHarness() {
  const { pushToast } = useToast()
  return (
    <Button
      onClick={() =>
        pushToast({ variant: 'success', title: 'Session revoked', description: 'Device signed out.' })
      }
    >
      Notify
    </Button>
  )
}

describe('Stage 1 Design System Primitives', () => {
  it('renders severity badges with accessible text labels and status badges in sentence case', () => {
    render(
      <div>
        <SeverityBadge severity="LOW" />
        <SeverityBadge severity="MEDIUM" />
        <SeverityBadge severity="HIGH" />
        <SeverityBadge severity="CRITICAL" />
        <AlertStatusBadge status="INVESTIGATING" />
        <OutcomeBadge success={false} />
      </div>,
    )

    expect(screen.getByText('Low')).toBeInTheDocument()
    expect(screen.getByText('Medium')).toBeInTheDocument()
    expect(screen.getByText('High')).toBeInTheDocument()
    expect(screen.getByText('Critical')).toBeInTheDocument()
    expect(screen.getByText('Investigating')).toBeInTheDocument()
    expect(screen.getByText('Failed')).toBeInTheDocument()
  })

  it('renders RiskBar clamped 0–100 with 30, 60, and 80 markers', () => {
    render(<RiskBar score={82} />)
    const meter = screen.getByRole('meter')
    expect(meter).toHaveAttribute('aria-valuenow', '82')
    expect(screen.getByText('30')).toBeInTheDocument()
    expect(screen.getByText('60')).toBeInTheDocument()
    expect(screen.getByText('80')).toBeInTheDocument()
  })

  it('closes Drawer on Escape key press', async () => {
    const user = userEvent.setup()
    const onClose = vi.fn()
    render(
      <Drawer open={true} onClose={onClose} title="Investigate alert">
        <p>Drawer body</p>
      </Drawer>,
    )

    expect(screen.getByRole('dialog')).toBeInTheDocument()
    await user.keyboard('{Escape}')
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('renders target identifier in ConfirmModal and calls onConfirm', async () => {
    const user = userEvent.setup()
    const onConfirm = vi.fn()
    render(
      <ConfirmModal
        open={true}
        onClose={vi.fn()}
        onConfirm={onConfirm}
        title="Unblock IP address"
        description="Remove the temporary restriction on this IP address."
        targetLabel="198.51.100.77"
        confirmLabel="Unblock IP"
      />,
    )

    expect(screen.getByText('198.51.100.77')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Unblock IP' }))
    expect(onConfirm).toHaveBeenCalledTimes(1)
  })

  it('toggles light and dark themes and persists data-theme', async () => {
    const user = userEvent.setup()
    window.localStorage.setItem('authshield-theme', 'dark')
    render(
      <ThemeProvider>
        <ThemeHarness />
      </ThemeProvider>,
    )

    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
    await user.click(screen.getByTestId('theme-btn'))
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    expect(window.localStorage.getItem('authshield-theme')).toBe('light')
  })

  it('pushes and dismisses accessible toast notifications', async () => {
    const user = userEvent.setup()
    render(
      <ToastProvider>
        <ToastHarness />
      </ToastProvider>,
    )

    await user.click(screen.getByRole('button', { name: 'Notify' }))
    expect(await screen.findByText('Session revoked')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Dismiss notification' }))
    expect(screen.queryByText('Session revoked')).not.toBeInTheDocument()
  })
})
