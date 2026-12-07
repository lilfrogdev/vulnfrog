import { useEffect, useRef, useState, type JSX } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { copyToClipboard } from '../lib/utils'

export function CopyButton({
  text,
  label,
  className,
}: {
  text: string
  label?: string
  className?: string
}): JSX.Element {
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | null>(null)

  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    },
    [],
  )

  const handleCopy = async () => {
    if (!(await copyToClipboard(text))) return
    setCopied(true)
    toast.success('Copied to clipboard')
    if (timer.current !== null) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setCopied(false), 1800)
  }

  const showText = Boolean(label) || copied
  const ariaLabel = copied
    ? 'Copied to clipboard'
    : label
      ? label.toLowerCase().startsWith('copy')
        ? label
        : `Copy ${label.toLowerCase()}`
      : 'Copy to clipboard'

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={ariaLabel}
      title={copied ? 'Copied' : label ?? 'Copy'}
      className={[
        'inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] text-[var(--text-muted)] transition-colors',
        'hover:bg-[var(--surface-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
        showText ? 'h-7 px-2 text-[11px] font-medium' : 'h-7 w-7',
        copied ? 'text-emerald-600 dark:text-emerald-400' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {copied ? <Check className="h-3.5 w-3.5" strokeWidth={2.25} /> : <Copy className="h-3.5 w-3.5" strokeWidth={1.75} />}
      {showText ? <span>{copied ? 'Copied' : label}</span> : null}
    </button>
  )
}
