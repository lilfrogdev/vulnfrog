import { useEffect, useRef, useState, type FormEvent, type JSX } from 'react'
import { AlertCircle, CheckCircle2, ChevronDown, Loader2, Plus, Server, Sparkles, Terminal, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '../lib/api'
import type { CreateEnrollmentTokenResponse } from '../lib/types'
import { CopyButton } from './CopyButton'
import { UiDialog, UiDialogBackdrop, UiDialogClose, UiDialogContent, UiDialogDescription, UiDialogTitle } from './ui/Dialog'
import { UiTabs, UiTabsList, UiTabsPanel, UiTabsTrigger } from './ui/Tabs'
import { UiCollapsible, UiCollapsiblePanel, UiCollapsibleTrigger } from './ui/Collapsible'
import { UiSelect } from './ui/Select'

const TTL_OPTIONS = [
  { value: '1', label: '1 hour' },
  { value: '24', label: '24 hours' },
  { value: '168', label: '7 days' },
]

type ResultTab = 'run' | 'agent'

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

function buildAgentPrompt(result: CreateEnrollmentTokenResponse): string {
  return [
    'Install and enroll vulnfrog-agent on my Linux server by running exactly this one command:',
    result.install_command,
    'Then confirm the host appears online in Vulnfrog (use journalctl -u vulnfrog-agent if you need to debug).',
  ].join('\n')
}

function CodeBlock({
  header,
  content,
  copyLabel = 'Copy',
  prefix,
}: {
  header: string
  content: string
  copyLabel?: string
  prefix?: string
}): JSX.Element {
  return (
    <div className="dark overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-zinc-400">{header}</span>
        <CopyButton text={content} label={copyLabel} />
      </div>
      <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap px-3 py-2.5 font-mono text-[11.5px] leading-relaxed text-zinc-200 [overflow-wrap:anywhere]">
        <code>
          {prefix ? <span className="select-none text-emerald-400/90">{prefix}</span> : null}
          {content}
        </code>
      </pre>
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
}): JSX.Element {
  const [label, setLabel] = useState('')
  const [ttl, setTtl] = useState('24')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<CreateEnrollmentTokenResponse | null>(null)
  const [tab, setTab] = useState<ResultTab>('run')
  const openRef = useRef(open)
  const reqSeqRef = useRef(0)

  useEffect(() => {
    openRef.current = open
    if (open) return
    reqSeqRef.current += 1
    setLabel('')
    setTtl('24')
    setPending(false)
    setError(null)
    setResult(null)
    setTab('run')
  }, [open])

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    const trimmed = label.trim()
    if (!trimmed) {
      setError('Give this host a recognizable label.')
      return
    }
    const seq = reqSeqRef.current + 1
    reqSeqRef.current = seq
    setPending(true)
    setError(null)
    try {
      const response = await api.createEnrollmentToken(trimmed, Number(ttl))
      if (!openRef.current || reqSeqRef.current !== seq) return
      setResult(response)
      setTab('run')
      toast.success('Invite created — run the command on your server.')
      onCreated?.()
    } catch (err) {
      if (!openRef.current || reqSeqRef.current !== seq) return
      setError(err instanceof Error ? err.message : 'Unable to create an enrollment token.')
    } finally {
      if (reqSeqRef.current === seq) setPending(false)
    }
  }

  const agentPrompt = result ? buildAgentPrompt(result) : ''

  return (
    <UiDialog open={open} onOpenChange={(next) => (!next ? onClose() : undefined)}>
      <UiDialogBackdrop />
      <UiDialogContent>
        <header className="flex items-start gap-3 border-b border-[var(--border)] px-5 py-4">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
            <Server className="h-[18px] w-[18px]" strokeWidth={1.75} />
          </div>
          <div className="min-w-0 flex-1">
            <UiDialogTitle>Enroll a host</UiDialogTitle>
            <UiDialogDescription className="mt-0.5">
              {result
                ? 'Run one command on your server, or hand the prompt to your AI agent.'
                : 'Connect any Linux server to this workspace with a one-time invite.'}
            </UiDialogDescription>
          </div>
          <UiDialogClose aria-label="Close enrollment dialog">
            <X className="h-4 w-4" strokeWidth={1.75} />
          </UiDialogClose>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          {result ? (
            <div className="space-y-4">
              <div className="flex items-start gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2.5 text-[12px]">
                <CheckCircle2
                  className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                  strokeWidth={1.75}
                />
                <div>
                  <p className="font-medium text-emerald-700 dark:text-emerald-300">One-time invite ready</p>
                  <p className="mt-0.5 text-[11px] text-emerald-700/85 dark:text-emerald-300/80">
                    Only this invite expires ({formatExpiry(result.token.expires_at)} if unused). Once enrolled, the
                    host receives a permanent agent token that never expires.
                  </p>
                </div>
              </div>

              <UiTabs value={tab} onValueChange={(value) => setTab(value as ResultTab)}>
                <UiTabsList aria-label="Enrollment instructions" className="grid w-full grid-cols-2">
                  <UiTabsTrigger value="run">
                    <Terminal className="h-3.5 w-3.5" strokeWidth={1.9} />
                    Run on server
                  </UiTabsTrigger>
                  <UiTabsTrigger value="agent">
                    <Sparkles className="h-3.5 w-3.5" strokeWidth={1.9} />
                    Ask your agent
                  </UiTabsTrigger>
                </UiTabsList>

                <UiTabsPanel value="run" className="mt-3 space-y-3">
                  <p className="text-[12px] leading-relaxed text-[var(--text-secondary)]">
                    Paste this single command into your server&apos;s shell. It installs and enrolls the agent in one
                    step.
                  </p>
                  <CodeBlock header="shell · one line" content={result.install_command} prefix="$ " />
                  <UiCollapsible>
                    <UiCollapsibleTrigger>
                      <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.9} />
                      What does this script do?
                    </UiCollapsibleTrigger>
                    <UiCollapsiblePanel>
                      <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                        <li>Detects your CPU architecture (<code className="font-mono text-[11px]">amd64</code> or <code className="font-mono text-[11px]">arm64</code>).</li>
                        <li>Installs the agent binary at <code className="font-mono text-[11px]">/usr/local/bin/vulnfrog-agent</code>.</li>
                        <li>Writes a sandboxed systemd service and <code className="font-mono text-[11px]">/etc/vulnfrog/agent.yaml</code>.</li>
                        <li>Enrolls with this one-time token, then removes the token once <code className="font-mono text-[11px]">/var/lib/vulnfrog-agent/agent.token</code> exists.</li>
                      </ol>
                    </UiCollapsiblePanel>
                  </UiCollapsible>
                </UiTabsPanel>

                <UiTabsPanel value="agent" className="mt-3 space-y-2.5">
                  <p className="text-[12px] leading-relaxed text-[var(--text-secondary)]">
                    Paste this into Claude Code, Codex, or OpenCode and let your agent install and verify the host.
                  </p>
                  <CodeBlock header="agent prompt" content={agentPrompt} copyLabel="Copy prompt" />
                </UiTabsPanel>
              </UiTabs>

              <p className="text-[11px] leading-relaxed text-[var(--text-muted)]">
                Invite prefix{' '}
                <code className="font-mono text-[10.5px] text-[var(--text-secondary)]">{result.token.token_prefix}</code> ·
                this secret is shown once and cannot be recovered after closing this dialog.
              </p>
            </div>
          ) : (
            <form id="enroll-host-form" onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor="enroll-host-label" className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]">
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
                  A short name to identify this invite in the audit list.
                </p>
              </div>

              <div>
                <span className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]">
                  Invite expires in
                </span>
                <UiSelect
                  aria-label="Invite expiration"
                  value={ttl}
                  onValueChange={setTtl}
                  options={TTL_OPTIONS}
                  placeholder="Select expiry"
                />
                <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                  One-time invite only. Enrolled hosts receive a permanent token that does not expire.
                </p>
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
                  setTab('run')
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
                {pending ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} /> : <Plus className="h-3.5 w-3.5" strokeWidth={2} />}
                Create invite
              </button>
            </>
          )}
        </footer>
      </UiDialogContent>
    </UiDialog>
  )
}
