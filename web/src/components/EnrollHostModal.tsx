import { useEffect, useState, type FormEvent, type JSX } from 'react'
import { AlertCircle, ArrowRight, CheckCircle2, ChevronDown, Loader2, Plus, Server, X } from 'lucide-react'
import { api } from '../lib/api'
import type { CreateEnrollmentTokenResponse } from '../lib/types'
import { CopyButton } from './CopyButton'

const TTL_OPTIONS = [
  { value: 1, label: '1 hour' },
  { value: 24, label: '24 hours' },
  { value: 168, label: '7 days' },
] as const

const SYSTEMD_HINT = 'sudo systemctl enable --now vulnfrog-agent'

function formatExpiry(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

function TerminalBlock({ command }: { command: string }): JSX.Element {
  return (
    <div className="dark overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-zinc-500">terminal</span>
        <CopyButton text={command} label="Copy" />
      </div>
      <pre className="whitespace-pre-wrap px-3 py-2.5 font-mono text-[12px] leading-relaxed text-zinc-200 [overflow-wrap:anywhere]">
        <code>
          <span className="select-none text-emerald-400/90">$ </span>
          {command}
        </code>
      </pre>
    </div>
  )
}

function Meta({ label, value, mono }: { label: string; value: string; mono?: boolean }): JSX.Element {
  return (
    <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2">
      <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{label}</p>
      <p className={`mt-1 truncate text-[12px] text-[var(--text)] ${mono ? 'font-mono text-[11.5px]' : 'font-medium'}`}>
        {value}
      </p>
    </div>
  )
}

export function EnrollHostModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated?: () => void
}): JSX.Element | null {
  const [label, setLabel] = useState('')
  const [ttl, setTtl] = useState<number>(24)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<CreateEnrollmentTokenResponse | null>(null)

  useEffect(() => {
    if (open) return
    setLabel('')
    setTtl(24)
    setPending(false)
    setError(null)
    setResult(null)
  }, [open])

  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  useEffect(() => {
    if (!open) return
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.body.style.overflow = previous
    }
  }, [open])

  if (!open) return null

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    const trimmed = label.trim()
    if (!trimmed) {
      setError('Give this host a recognizable label.')
      return
    }
    setPending(true)
    setError(null)
    try {
      const response = await api.createEnrollmentToken(trimmed, ttl)
      setResult(response)
      onCreated?.()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create an enrollment token.')
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center px-4 py-6">
      <div
        className="absolute inset-0 bg-zinc-950/50 backdrop-blur-[1.5px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="enroll-host-title"
        className="relative z-10 flex max-h-[calc(100vh-3rem)] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--surface)] shadow-2xl"
      >
        <header className="flex items-start gap-3 border-b border-[var(--border)] px-5 py-4">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
            <Server className="h-[18px] w-[18px]" strokeWidth={1.75} />
          </div>
          <div className="min-w-0 flex-1">
            <h2 id="enroll-host-title" className="text-[14px] font-semibold tracking-[-0.01em] text-[var(--text)]">
              Enroll a host
            </h2>
            <p className="mt-0.5 text-[12px] leading-snug text-[var(--text-secondary)]">
              {result ? 'Token ready. Run the command on your server.' : 'Connect an Ubuntu VPS to this workspace.'}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close enrollment dialog"
            className="mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto px-5 py-4">
          {result ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2 text-[12px] text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" strokeWidth={1.75} />
                <span className="font-medium">Enrollment token generated</span>
              </div>

              <div>
                <p className="mb-1.5 text-[11px] font-medium text-[var(--text-secondary)]">Install on the host</p>
                <TerminalBlock command={result.install_command} />
                <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--text-muted)]">
                  This enrolls the host and saves its agent token to{' '}
                  <code className="font-mono text-[10.5px] text-[var(--text-secondary)]">/var/lib/vulnfrog/agent.token</code>.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <Meta label="Token prefix" value={result.token.token_prefix} mono />
                <Meta label="Expires" value={formatExpiry(result.token.expires_at)} />
              </div>

              <div>
                <p className="mb-1.5 text-[11px] font-medium text-[var(--text-secondary)]">Run as a service</p>
                <p className="mb-1.5 text-[11px] leading-relaxed text-[var(--text-muted)]">
                  For a persistent systemd service, set <code className="font-mono text-[10.5px] text-[var(--text-secondary)]">hub_url</code> in{' '}
                  <code className="font-mono text-[10.5px] text-[var(--text-secondary)]">/etc/vulnfrog/agent.yaml</code>, then run:
                </p>
                <TerminalBlock command={SYSTEMD_HINT} />
              </div>

              <p className="text-[11px] leading-relaxed text-[var(--text-muted)]">
                The command embeds a single-use token that cannot be recovered after you close this dialog.
              </p>
            </div>
          ) : (
            <form id="enroll-host-form" onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="enroll-host-label"
                  className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]"
                >
                  Host label
                </label>
                <input
                  id="enroll-host-label"
                  autoFocus
                  value={label}
                  onChange={(event) => setLabel(event.target.value)}
                  placeholder="prod-eu-1"
                  autoComplete="off"
                  spellCheck={false}
                  className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 font-mono text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
                />
                <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                  A short, recognizable name. You can rename the host later.
                </p>
              </div>

              <div>
                <label
                  htmlFor="enroll-host-ttl"
                  className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]"
                >
                  Token lifetime
                </label>
                <div className="relative">
                  <select
                    id="enroll-host-ttl"
                    value={ttl}
                    onChange={(event) => setTtl(Number(event.target.value))}
                    className="h-9 w-full appearance-none rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-3 pr-8 text-[12.5px] text-[var(--text)] outline-none transition focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
                  >
                    {TTL_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--text-muted)]"
                    strokeWidth={1.75}
                  />
                </div>
              </div>

              {error ? (
                <div className="flex items-start gap-1.5 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
                  <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
                  <span>{error}</span>
                </div>
              ) : null}
            </form>
          )}
        </div>

        <footer className="flex items-center justify-end gap-2 border-t border-[var(--border)] bg-[var(--surface)] px-5 py-3">
          {result ? (
            <>
              <button
                type="button"
                onClick={() => {
                  setResult(null)
                  setLabel('')
                  setError(null)
                }}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
              >
                Enroll another
              </button>
              <button
                type="button"
                onClick={onClose}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                Done
                <ArrowRight className="h-3.5 w-3.5" strokeWidth={2} />
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={onClose}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
              >
                Cancel
              </button>
              <button
                type="submit"
                form="enroll-host-form"
                disabled={pending}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                {pending ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                ) : (
                  <Plus className="h-3.5 w-3.5" strokeWidth={2} />
                )}
                Generate command
              </button>
            </>
          )}
        </footer>
      </div>
    </div>
  )
}
