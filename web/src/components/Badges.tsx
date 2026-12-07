import type { JSX } from 'react'
import { Route } from 'lucide-react'
import type { FindingCategory, FindingStatus, HostStatus, Severity } from '../lib/types'
import { categoryLabel } from '../lib/utils'

type Tone = { pill: string; dot: string }

const severityTones: Record<Severity, Tone> = {
  critical: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  high: {
    pill: 'border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-300',
    dot: 'bg-orange-500',
  },
  medium: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  low: {
    pill: 'border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-300',
    dot: 'bg-sky-500',
  },
  info: {
    pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
    dot: 'bg-zinc-400',
  },
}

const statusTones: Record<string, Tone> = {
  online: {
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    dot: 'bg-emerald-500',
  },
  sent: {
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    dot: 'bg-emerald-500',
  },
  open: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  degraded: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  offline: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  failed: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  suppressed: {
    pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
    dot: 'bg-zinc-400',
  },
  resolved: {
    pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
    dot: 'bg-zinc-400',
  },
}

const fallbackTone: Tone = {
  pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
  dot: 'bg-zinc-400',
}

function labelize(value: string): string {
  return value.replace(/_/g, ' ')
}

export function SeverityBadge({ severity }: { severity: Severity }): JSX.Element {
  const tone = severityTones[severity] ?? fallbackTone
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium capitalize leading-5 ${tone.pill}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} aria-hidden="true" />
      {severity}
    </span>
  )
}

export function StatusBadge({ status }: { status: HostStatus | FindingStatus | string }): JSX.Element {
  const tone = statusTones[status] ?? fallbackTone
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium capitalize leading-5 ${tone.pill}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} aria-hidden="true" />
      {labelize(status)}
    </span>
  )
}

export function CategoryBadge({ category }: { category: FindingCategory | string }): JSX.Element {
  const isAttackPath = category === 'toxic_combo'
  return (
    <span
      className={[
        'inline-flex items-center gap-1 rounded-md border px-1.5 py-[1px] text-[10px] font-semibold uppercase tracking-[0.06em] leading-5',
        isAttackPath
          ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
          : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]',
      ].join(' ')}
    >
      {isAttackPath ? <Route className="h-3 w-3" strokeWidth={2} aria-hidden="true" /> : null}
      {categoryLabel(category)}
    </span>
  )
}

export function PostureRing({ score, size = 52 }: { score: number; size?: number }): JSX.Element {
  const clamped = Math.max(0, Math.min(100, Math.round(Number.isFinite(score) ? score : 0)))
  const stroke = Math.max(3, Math.round(size / 11))
  const radius = (size - stroke) / 2
  const circumference = 2 * Math.PI * radius
  const offset = circumference * (1 - clamped / 100)
  const colorClass =
    clamped >= 80
      ? 'text-emerald-500 dark:text-emerald-400'
      : clamped >= 60
        ? 'text-amber-500 dark:text-amber-400'
        : 'text-rose-500 dark:text-rose-400'

  return (
    <div className={`relative inline-flex items-center justify-center ${colorClass}`} style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`Posture score ${clamped} of 100`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--border-strong)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <span
        className="absolute inset-0 grid place-items-center font-semibold tabular-nums text-[var(--text)]"
        style={{ fontSize: Math.max(10, Math.round(size * 0.29)) }}
      >
        {clamped}
      </span>
    </div>
  )
}
