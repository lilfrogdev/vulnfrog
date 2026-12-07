import type { JSX, ReactNode } from 'react'
import {
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@ui-sdk/react/dialog'

function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ')
}

export function UiDialog({
  open,
  onOpenChange,
  modal = true,
  closeOnOutsidePress = true,
  dismissible = true,
  children,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  modal?: boolean
  closeOnOutsidePress?: boolean
  dismissible?: boolean
  children: ReactNode
}): JSX.Element {
  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => onOpenChange(nextOpen)}
      modal={modal}
      closeOnOutsidePress={closeOnOutsidePress}
      dismissible={dismissible}
    >
      {children}
    </Dialog>
  )
}

export function UiDialogBackdrop({ className }: { className?: string }): JSX.Element {
  return (
    <DialogBackdrop
      className={cx('fixed inset-0 z-40 bg-zinc-950/50 backdrop-blur-[1.5px]', className)}
    />
  )
}

export function UiDialogContent({ className, children }: { className?: string; children: ReactNode }): JSX.Element {
  return (
    <DialogContent
      className={cx(
        'fixed inset-0 z-50 m-auto flex h-fit max-h-[calc(100dvh-2rem)] w-[min(36rem,calc(100vw-2rem))] flex-col overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-0 text-[var(--text)] shadow-2xl outline-none',
        className,
      )}
    >
      {children}
    </DialogContent>
  )
}

export function UiDialogTitle({ className, children }: { className?: string; children: ReactNode }): JSX.Element {
  return (
    <DialogTitle className={cx('text-[14px] font-semibold tracking-[-0.01em] text-[var(--text)]', className)}>
      {children}
    </DialogTitle>
  )
}

export function UiDialogDescription({ className, children }: { className?: string; children: ReactNode }): JSX.Element {
  return (
    <DialogDescription className={cx('text-[12px] leading-snug text-[var(--text-secondary)]', className)}>
      {children}
    </DialogDescription>
  )
}

export function UiDialogClose({
  className,
  'aria-label': ariaLabel,
  children,
}: {
  className?: string
  'aria-label'?: string
  children: ReactNode
}): JSX.Element {
  return (
    <DialogClose
      aria-label={ariaLabel}
      className={cx(
        'inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
        className,
      )}
    >
      {children}
    </DialogClose>
  )
}
