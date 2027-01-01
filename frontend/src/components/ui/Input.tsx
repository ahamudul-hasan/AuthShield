import { forwardRef, useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react'

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string
  hint?: string
  error?: string
  mono?: boolean
  leftSlot?: ReactNode
  rightSlot?: ReactNode
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { label, hint, error, mono = false, leftSlot, rightSlot, id, className = '', ...rest },
  ref,
) {
  const generatedId = useId()
  const inputId = id ?? generatedId
  const messageId = error || hint ? `${inputId}-desc` : undefined

  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={inputId} className="block text-[12px] font-medium text-fg">
          {label}
        </label>
      )}
      <div className="relative flex items-center">
        {leftSlot && (
          <span className="pointer-events-none absolute left-2.5 flex items-center text-muted">
            {leftSlot}
          </span>
        )}
        <input
          ref={ref}
          id={inputId}
          aria-invalid={error ? true : undefined}
          aria-describedby={messageId}
          className={`h-9 w-full rounded-[6px] border bg-surface px-3 text-[14px] text-fg placeholder:text-muted transition-colors duration-150 ease-out focus-visible:border-accent focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-60 ${
            error ? 'border-sev-critical' : 'border-line hover:border-muted/60'
          } ${mono ? 'font-mono text-[13px]' : ''} ${leftSlot ? 'pl-8' : ''} ${
            rightSlot ? 'pr-9' : ''
          } ${className}`}
          {...rest}
        />
        {rightSlot && (
          <span className="absolute right-1.5 flex items-center">{rightSlot}</span>
        )}
      </div>
      {error ? (
        <p id={messageId} role="alert" className="text-[12px] text-sev-critical">
          {error}
        </p>
      ) : (
        hint && (
          <p id={messageId} className="text-[12px] text-muted">
            {hint}
          </p>
        )
      )}
    </div>
  )
})

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string
  hint?: string
  error?: string
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { label, hint, error, id, className = '', children, ...rest },
  ref,
) {
  const generatedId = useId()
  const selectId = id ?? generatedId
  const messageId = error || hint ? `${selectId}-desc` : undefined

  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={selectId} className="block text-[12px] font-medium text-fg">
          {label}
        </label>
      )}
      <select
        ref={ref}
        id={selectId}
        aria-invalid={error ? true : undefined}
        aria-describedby={messageId}
        className={`h-9 w-full rounded-[6px] border bg-surface px-2.5 text-[14px] text-fg transition-colors duration-150 ease-out focus-visible:border-accent focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-60 ${
          error ? 'border-sev-critical' : 'border-line hover:border-muted/60'
        } ${className}`}
        {...rest}
      >
        {children}
      </select>
      {error ? (
        <p id={messageId} role="alert" className="text-[12px] text-sev-critical">
          {error}
        </p>
      ) : (
        hint && (
          <p id={messageId} className="text-[12px] text-muted">
            {hint}
          </p>
        )
      )}
    </div>
  )
})

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string
  hint?: string
  error?: string
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { label, hint, error, id, className = '', ...rest },
  ref,
) {
  const generatedId = useId()
  const areaId = id ?? generatedId
  const messageId = error || hint ? `${areaId}-desc` : undefined

  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={areaId} className="block text-[12px] font-medium text-fg">
          {label}
        </label>
      )}
      <textarea
        ref={ref}
        id={areaId}
        aria-invalid={error ? true : undefined}
        aria-describedby={messageId}
        className={`w-full rounded-[6px] border bg-surface px-3 py-2 text-[14px] text-fg placeholder:text-muted transition-colors duration-150 ease-out focus-visible:border-accent focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-60 ${
          error ? 'border-sev-critical' : 'border-line hover:border-muted/60'
        } ${className}`}
        {...rest}
      />
      {error ? (
        <p id={messageId} role="alert" className="text-[12px] text-sev-critical">
          {error}
        </p>
      ) : (
        hint && (
          <p id={messageId} className="text-[12px] text-muted">
            {hint}
          </p>
        )
      )}
    </div>
  )
})
