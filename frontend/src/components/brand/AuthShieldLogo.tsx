interface AuthShieldLogoProps {
  className?: string
  title?: string
}

export function AuthShieldLogo({
  className = 'h-9 w-9',
  title = 'AuthShield Logo',
}: AuthShieldLogoProps) {
  return (
    <img
      src="/authshield-logo.svg"
      alt={title}
      className={`shrink-0 select-none ${className}`}
      draggable={false}
    />
  )
}
