import type { JSX, ReactNode } from 'react'
import { Tabs, TabsList, TabsPanel, TabsTab } from '@ui-sdk/react/tabs'

function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ')
}

export function UiTabs({
  value,
  onValueChange,
  className,
  children,
}: {
  value: string
  onValueChange: (value: string) => void
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <Tabs
      value={value}
      onValueChange={(nextValue) => {
        if (nextValue !== null) onValueChange(nextValue)
      }}
      className={className}
    >
      {children}
    </Tabs>
  )
}

export function UiTabsList({
  'aria-label': ariaLabel,
  className,
  children,
}: {
  'aria-label'?: string
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <TabsList
      aria-label={ariaLabel}
      className={cx(
        'inline-flex items-center gap-0.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-1',
        className,
      )}
    >
      {children}
    </TabsList>
  )
}

export function UiTabsTrigger({
  value,
  className,
  children,
}: {
  value: string
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <TabsTab
      value={value}
      className={cx(
        'inline-flex h-8 items-center justify-center gap-1.5 rounded-md px-3 text-[12px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 data-[selected]:bg-[var(--surface)] data-[selected]:text-[var(--text)] data-[selected]:shadow-xs',
        className,
      )}
    >
      {children}
    </TabsTab>
  )
}

export function UiTabsPanel({
  value,
  className,
  children,
}: {
  value: string
  className?: string
  children: ReactNode
}): JSX.Element {
  return (
    <TabsPanel value={value} className={cx('focus-visible:outline-none', className)}>
      {children}
    </TabsPanel>
  )
}
