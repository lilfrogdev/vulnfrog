import { useEffect, useState, type JSX, type ReactNode } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  Clock,
  ExternalLink,
  Loader2,
  ShieldAlert,
  ShieldOff,
  Undo2,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import type { Finding, SLAStatus } from '../lib/types'
import { api } from '../lib/api'
import { relativeTime } from '../lib/utils'
import { AttackPathGraph } from './AttackPathGraph'
import { CategoryBadge, SeverityBadge, StatusBadge } from './Badges'
import { CopyButton } from './CopyButton'

function absoluteTime(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

function isPrimitive(value: unknown): boolean {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value)
}

function isFlatEvidence(evidence: Record<string, unknown>): boolean {
  return Object.values(evidence).every(
    (value) => isPrimitive(value) || (Array.isArray(value) && value.every(isPrimitive)),
  )
}

function formatValue(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return value.map(formatValue).join(', ')
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function Section({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }): JSX.Element {
  return (
    <section className="px-5 py-4">
      <div className="mb-2.5 flex items-center justify-between gap-3">
        <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.09em] text-[var(--text-muted)]">{title}</h3>
        {action}
      </div>
      {children}
    </section>
  )
}

function Meta({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }): JSX.Element {
  return (
    <div className="min-w-0">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{label}</p>
      <div
        className={[
          'mt-1 truncate text-[12px] text-[var(--text)]',
          mono ? 'font-mono text-[11.5px]' : 'font-medium',
        ].join(' ')}
      >
        {children}
      </div>
    </div>
  )
}

function CommandBlock({ command }: { command: string }): JSX.Element {
  return (
    <div className="dark overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-zinc-500">shell</span>
        <CopyButton text={command} label="Copy" />
      </div>
      <pre className="code-scroll overflow-x-auto px-3 py-2.5 font-mono text-[12px] leading-relaxed text-zinc-200">
        <code>
          <span className="select-none text-emerald-400/90">$ </span>
          {command}
        </code>
      </pre>
    </div>
  )
}

function TimeCell({ label, iso }: { label: string; iso: string }): JSX.Element {
  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{label}</p>
      <p className="mt-1 text-[12px] font-medium text-[var(--text)]">{relativeTime(iso)}</p>
      <p className="mt-0.5 truncate text-[11px] text-[var(--text-muted)]">{absoluteTime(iso)}</p>
    </div>
  )
}

const SLA_TONES: Record<SLAStatus, { pill: string; dot: string }> = {
  kev_urgent: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  overdue: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  due_soon: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  on_track: {
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    dot: 'bg-emerald-500',
  },
}

const SLA_LABELS: Record<SLAStatus, string> = {
  kev_urgent: 'KEV',
  overdue: 'Overdue',
  due_soon: 'Due soon',
  on_track: 'On track',
}

function daysUntil(iso?: string): number | null {
  if (!iso) return null
  const due = new Date(iso).getTime()
  if (Number.isNaN(due)) return null
  const diff = due - Date.now()
  return diff >= 0 ? Math.ceil(diff / 86_400_000) : Math.floor(diff / 86_400_000)
}

function dueDate(iso?: string): string | null {
  if (!iso) return null
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return null
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
}

function slaCaption(finding: Finding): string | null {
  const remaining = daysUntil(finding.sla_due_at)
  if (remaining === null) return null
  if (remaining < 0) return `${Math.abs(remaining)}d overdue`
  if (remaining === 0) return 'Due today'
  return `${remaining}d remaining`
}

function SlaBadge({ finding, compact = false }: { finding: Finding; compact?: boolean }): JSX.Element | null {
  const status = finding.sla_status
  if (!status) return null
  const tone = SLA_TONES[status]
  const label = compact
    ? SLA_LABELS[status]
    : status === 'kev_urgent'
      ? `KEV · ${finding.sla_days ?? 15}d SLA`
      : SLA_LABELS[status]
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium leading-5 ${tone.pill}`}
      >
        <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} aria-hidden="true" />
        {label}
      </span>
      {finding.kev && status !== 'kev_urgent' ? (
        <span className="inline-flex items-center rounded-full border border-orange-500/30 bg-orange-500/10 px-1.5 py-[1px] text-[10px] font-semibold uppercase tracking-[0.04em] leading-5 text-orange-600 dark:text-orange-300">
          KEV 15d
        </span>
      ) : null}
    </span>
  )
}

export function FindingDrawer({
  finding,
  onClose,
  onChanged,
  onNavigateHost,
}: {
  finding: Finding | null
  onClose: () => void
  onChanged: () => void
  onNavigateHost?: (hostId: string) => void
}): JSX.Element | null {
  const [entered, setEntered] = useState(false)
  const [suppressOpen, setSuppressOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [ttl, setTtl] = useState(0)
  const [pending, setPending] = useState<'suppress' | 'unsuppress' | null>(null)
  const [error, setError] = useState<string | null>(null)

  const isOpen = finding !== null
  const findingId = finding?.id

  useEffect(() => {
    if (!isOpen) {
      setEntered(false)
      return
    }
    const frame = window.requestAnimationFrame(() => setEntered(true))
    return () => window.cancelAnimationFrame(frame)
  }, [isOpen])

  useEffect(() => {
    setSuppressOpen(false)
    setReason('')
    setTtl(0)
    setError(null)
    setPending(null)
  }, [findingId])

  useEffect(() => {
    if (!isOpen) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [isOpen, onClose])

  useEffect(() => {
    if (!isOpen) return
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.body.style.overflow = previous
    }
  }, [isOpen])

  if (!finding) return null

  const handleSuppress = async () => {
    const trimmed = reason.trim()
    if (!trimmed) {
      setError('Add a reason so your team knows why this was muted.')
      return
    }
    setPending('suppress')
    setError(null)
    try {
      await api.suppressFinding(finding.fingerprint, trimmed, finding.host_id, ttl || undefined)
      setSuppressOpen(false)
      setReason('')
      setTtl(0)
      toast.success('Finding suppressed')
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to suppress this finding.')
    } finally {
      setPending(null)
    }
  }

  const handleUnsuppress = async () => {
    setPending('unsuppress')
    setError(null)
    try {
      await api.unsuppressFinding(finding.fingerprint)
      toast.success('Finding unsuppressed')
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unsuppress this finding.')
    } finally {
      setPending(null)
    }
  }

  const hostLabel = finding.hostname ?? finding.host_id.slice(0, 8)
  const evidence = finding.evidence && Object.keys(finding.evidence).length > 0 ? finding.evidence : null
  const controls = finding.controls ?? []
  const hasCompliance = controls.length > 0 || Boolean(finding.sla_status)
  const slaDue = dueDate(finding.sla_due_at)
  const slaNote = slaCaption(finding)

  return (
    <div className="fixed inset-0 z-50">
      <div
        className={[
          'absolute inset-0 bg-zinc-950/40 backdrop-blur-[1.5px] transition-opacity duration-200',
          entered ? 'opacity-100' : 'opacity-0',
        ].join(' ')}
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="finding-drawer-title"
        className={[
          'absolute inset-y-0 right-0 flex w-full max-w-xl flex-col border-l border-[var(--border)] bg-[var(--surface)] shadow-2xl transition-transform duration-300 ease-out',
          entered ? 'translate-x-0' : 'translate-x-full',
        ].join(' ')}
      >
        <header className="flex items-start gap-3 border-b border-[var(--border)] px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={finding.severity} />
              <StatusBadge status={finding.status} />
              <CategoryBadge category={finding.category} />
              {finding.sla_status && finding.sla_status !== 'on_track' ? (
                <SlaBadge finding={finding} compact />
              ) : null}
            </div>
            <h2
              id="finding-drawer-title"
              className="mt-2 text-[15px] font-semibold leading-snug tracking-[-0.01em] text-[var(--text)]"
            >
              {finding.title}
            </h2>
            <p className="mt-1 flex flex-wrap items-center gap-x-1.5 text-[12px] text-[var(--text-muted)]">
              <span className="font-mono text-[11.5px]">{finding.rule_id}</span>
              <span aria-hidden="true">·</span>
              {onNavigateHost ? (
                <button
                  type="button"
                  onClick={() => {
                    onNavigateHost(finding.host_id)
                    onClose()
                  }}
                  className="inline-flex items-center gap-0.5 font-medium text-emerald-600 transition-colors hover:text-emerald-500 dark:text-emerald-400 dark:hover:text-emerald-300"
                >
                  {hostLabel}
                  <ArrowUpRight className="h-3 w-3" strokeWidth={2} />
                </button>
              ) : (
                <span className="font-medium text-[var(--text-secondary)]">{hostLabel}</span>
              )}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close finding details"
            className="mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </header>

        <div key={finding.id} className="flex-1 divide-y divide-[var(--border)] overflow-y-auto overscroll-contain">
          <section className="px-5 py-4">
            <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-3">
              <div className="grid grid-cols-2 gap-x-4 gap-y-3">
                <Meta label="Rule" mono>
                  {finding.rule_id}
                </Meta>
                <Meta label="Host">
                  {onNavigateHost ? (
                    <button
                      type="button"
                      onClick={() => {
                        onNavigateHost(finding.host_id)
                        onClose()
                      }}
                      className="inline-flex max-w-full items-center gap-0.5 text-emerald-600 hover:text-emerald-500 dark:text-emerald-400 dark:hover:text-emerald-300"
                    >
                      <span className="truncate">{hostLabel}</span>
                      <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} />
                    </button>
                  ) : (
                    <span className="block truncate">{hostLabel}</span>
                  )}
                </Meta>
                {finding.service ? (
                  <Meta label="Service" mono>
                    {finding.service}
                  </Meta>
                ) : null}
                {typeof finding.port === 'number' ? (
                  <Meta label="Port" mono>
                    {finding.port}
                  </Meta>
                ) : null}
              </div>
              <div className="mt-3 flex items-center gap-2 border-t border-[var(--border)] pt-2.5">
                <span className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  Fingerprint
                </span>
                <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-[var(--text-secondary)]">
                  {finding.fingerprint}
                </code>
                <CopyButton text={finding.fingerprint} />
              </div>
            </div>
          </section>

          <Section title="Description">
            <p className="whitespace-pre-line text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
              {finding.description}
            </p>
          </Section>

          {hasCompliance ? (
            <Section title="Compliance & SLA">
              <div className="space-y-3">
                {controls.length > 0 ? (
                  <div>
                    <p className="mb-1.5 text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      NIST SP 800-53 Rev 5
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {controls.map((control) => (
                        <span
                          key={control}
                          className="rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[10.5px] font-medium text-[var(--text-secondary)]"
                        >
                          {control}
                        </span>
                      ))}
                    </div>
                  </div>
                ) : null}

                {finding.sla_status ? (
                  <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
                        <ShieldAlert className="h-3 w-3" strokeWidth={2} />
                        FedRAMP ConMon SLA
                      </span>
                      <SlaBadge finding={finding} />
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-[var(--text-secondary)]">
                      {slaDue ? <span>Due {slaDue}</span> : null}
                      {slaNote ? <span className="text-[var(--text-muted)]">{slaNote}</span> : null}
                    </div>
                  </div>
                ) : null}
              </div>
            </Section>
          ) : null}

          {finding.category === 'toxic_combo' || (finding.toxic_factors && finding.toxic_factors.length > 0) ? (
            <Section title="Attack Path">
              <AttackPathGraph finding={finding} />
            </Section>
          ) : null}

          {finding.cve_ids && finding.cve_ids.length > 0 ? (
            <Section title="Known CVEs">
              <div className="flex flex-wrap gap-1.5">
                {finding.cve_ids.map((cve) => (
                  <a
                    key={cve}
                    href={`https://osv.dev/vulnerability/${encodeURIComponent(cve)}`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-1 font-mono text-[11px] text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text)]"
                  >
                    {cve}
                    <ExternalLink className="h-3 w-3" strokeWidth={1.75} />
                  </a>
                ))}
              </div>
            </Section>
          ) : null}

          <Section title="Remediation">
            <p className="whitespace-pre-line text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
              {finding.remediation}
            </p>
            {finding.remediation_cmd ? (
              <div className="mt-3">
                <CommandBlock command={finding.remediation_cmd} />
              </div>
            ) : null}
          </Section>

          {evidence ? (
            <Section title="Evidence">
              {isFlatEvidence(evidence) ? (
                <dl className="divide-y divide-[var(--border)] overflow-hidden rounded-lg border border-[var(--border)]">
                  {Object.entries(evidence).map(([key, value]) => (
                    <div key={key} className="grid grid-cols-[minmax(0,150px)_1fr] gap-3 px-3 py-2">
                      <dt className="truncate font-mono text-[11px] text-[var(--text-muted)]">{key}</dt>
                      <dd className="break-words font-mono text-[11.5px] text-[var(--text)]">{formatValue(value)}</dd>
                    </div>
                  ))}
                </dl>
              ) : (
                <pre className="max-h-72 overflow-auto rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)]">
                  {JSON.stringify(evidence, null, 2)}
                </pre>
              )}
            </Section>
          ) : null}

          <Section title="Timeline">
            <div className="grid grid-cols-2 gap-2.5">
              <TimeCell label="First seen" iso={finding.first_seen_at} />
              <TimeCell label="Last seen" iso={finding.last_seen_at} />
            </div>
          </Section>
        </div>

        <footer className="border-t border-[var(--border)] bg-[var(--surface)] px-5 py-3">
          {error ? (
            <div className="mb-2.5 flex items-start gap-1.5 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-1.5 text-[11.5px] text-rose-600 dark:text-rose-300">
              <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
              <span>{error}</span>
            </div>
          ) : null}

          {finding.status === 'suppressed' ? (
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="flex items-center gap-1.5 text-[12px] font-medium text-[var(--text)]">
                  <ShieldOff className="h-3.5 w-3.5 text-zinc-500" strokeWidth={1.75} />
                  Suppressed
                </p>
                <p className="mt-0.5 line-clamp-2 text-[11.5px] text-[var(--text-secondary)]">
                  {finding.suppression?.reason || 'No reason recorded.'}
                </p>
                <p className="mt-0.5 flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
                  <Clock className="h-3 w-3" strokeWidth={1.75} />
                  {finding.suppression?.expires_at
                    ? `Expires ${absoluteTime(finding.suppression.expires_at)}`
                    : 'Does not expire'}
                </p>
              </div>
              <button
                type="button"
                onClick={handleUnsuppress}
                disabled={pending !== null}
                className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
              >
                {pending === 'unsuppress' ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.75} />
                ) : (
                  <Undo2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                )}
                Unsuppress
              </button>
            </div>
          ) : finding.status === 'resolved' ? (
            <div className="flex items-center gap-2 text-[12px] text-[var(--text-secondary)]">
              <CheckCircle2 className="h-4 w-4 text-emerald-500" strokeWidth={1.75} />
              Resolved{finding.resolved_at ? ` ${relativeTime(finding.resolved_at)}` : ''}. No action needed.
            </div>
          ) : suppressOpen ? (
            <form
              onSubmit={(event) => {
                event.preventDefault()
                void handleSuppress()
              }}
              className="space-y-2.5"
            >
              <div className="flex items-center justify-between">
                <p className="text-[12px] font-medium text-[var(--text)]">Suppress finding</p>
                <button
                  type="button"
                  onClick={() => setSuppressOpen(false)}
                  className="text-[11px] text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
                >
                  Cancel
                </button>
              </div>
              <input
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                placeholder="Reason, e.g. accepted risk for internal staging"
                autoFocus
                className="h-8 w-full rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 text-[12px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
              />
              <div className="flex items-center gap-2">
                <div className="relative flex-1">
                  <select
                    value={ttl}
                    onChange={(event) => setTtl(Number(event.target.value))}
                    aria-label="Suppression expiry"
                    className="h-8 w-full appearance-none rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] pl-2.5 pr-7 text-[12px] text-[var(--text)] outline-none focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
                  >
                    <option value={0}>Never expires</option>
                    <option value={24}>24 hours</option>
                    <option value={168}>7 days</option>
                    <option value={720}>30 days</option>
                  </select>
                  <ChevronDown
                    className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                    strokeWidth={1.75}
                  />
                </div>
                <button
                  type="submit"
                  disabled={pending !== null || reason.trim().length === 0}
                  className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
                >
                  {pending === 'suppress' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                  ) : null}
                  Confirm
                </button>
              </div>
            </form>
          ) : (
            <div className="flex items-center justify-between gap-3">
              <p className="text-[11.5px] text-[var(--text-muted)]">Mute alerts for this fingerprint without fixing it.</p>
              <button
                type="button"
                onClick={() => {
                  setError(null)
                  setSuppressOpen(true)
                }}
                className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
              >
                <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                Suppress Finding
              </button>
            </div>
          )}
        </footer>
      </div>
    </div>
  )
}
