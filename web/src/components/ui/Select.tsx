import type { JSX } from 'react'
import { Check, ChevronDown } from 'lucide-react'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectItemIndicator,
  SelectItemText,
  SelectTrigger,
  SelectValue,
} from '@ui-sdk/react/select'

function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ')
}

export function UiSelect({
  value,
  onValueChange,
  options,
  placeholder,
  'aria-label': ariaLabel,
  className,
}: {
  value: string
  onValueChange: (value: string) => void
  options: { value: string; label: string }[]
  placeholder?: string
  'aria-label'?: string
  className?: string
}): JSX.Element {
  return (
    <Select
      value={value}
      onValueChange={(nextValue) => {
        if (nextValue !== null) onValueChange(nextValue)
      }}
      items={options}
      placeholder={placeholder}
    >
      <SelectTrigger
        aria-label={ariaLabel}
        className={cx(
          'flex h-9 w-full items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 text-[12.5px] text-[var(--text)] outline-none transition focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20 data-[placeholder]:text-[var(--text-muted)]',
          className,
        )}
      >
        <SelectValue />
        <ChevronDown className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} />
      </SelectTrigger>
      <SelectContent className="z-50 max-h-64 min-w-[var(--anchor-width)] overflow-y-auto rounded-lg border border-[var(--border)] bg-[var(--surface)] p-1 shadow-lg">
        {options.map((option) => (
          <SelectItem
            key={option.value}
            value={option.value}
            className="flex cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] outline-none transition-colors data-[highlighted]:bg-[var(--surface-hover)] data-[selected]:bg-[var(--accent-soft)] data-[selected]:text-[var(--text)]"
          >
            <SelectItemText>{option.label}</SelectItemText>
            <SelectItemIndicator className="text-emerald-600 dark:text-emerald-400">
              <Check className="h-3.5 w-3.5" strokeWidth={2.25} />
            </SelectItemIndicator>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
