import type { JSX, ReactNode } from 'react'
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from '@ui-sdk/react/collapsible'

function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ')
}

export function UiCollapsible({
  open,
  defaultOpen,
  onOpenChange,
  className,
  children,
}: {
  open?: boolean
  defaultOpen?: boolean
  onOpenChange?: (open: boolean) => void
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <Collapsible
      open={open}
      defaultOpen={defaultOpen}
      onOpenChange={onOpenChange ? (nextOpen) => onOpenChange(nextOpen) : undefined}
      className={className}
    >
      {children}
    </Collapsible>
  )
}

export function UiCollapsibleTrigger({
  className,
  children,
}: {
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <CollapsibleTrigger
      className={cx(
        'inline-flex items-center gap-1.5 rounded-md text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 [&>svg]:transition-transform [&[aria-expanded=true]>svg]:rotate-180',
        className,
      )}
    >
      {children}
    </CollapsibleTrigger>
  )
}

export function UiCollapsiblePanel({
  className,
  children,
}: {
  className?: string
  children: ReactNode
}): JSX.Element {
  return <CollapsiblePanel className={cx('overflow-hidden', className)}>{children}</CollapsiblePanel>
}
