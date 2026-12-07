import { useCallback, useEffect, useState, type FormEvent, type JSX } from 'react'
import {
  AlertCircle,
  Braces,
  CheckCircle2,
  Globe,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import type { APIKey, AuthStatus, CreateAPIKeyResponse } from '../lib/types'
import { relativeTime } from '../lib/utils'
import { CopyButton } from '../components/CopyButton'
import { EmptyState } from '../components/EmptyState'

type SnippetId = 'claude' | 'codex' | 'antigravity' | 'opencode'

const SCOPES: { id: string; label: string; description: string }[] = [
  { id: 'read', label: 'Read', description: 'Hosts, findings, drift, attack surface, policy' },
  { id: 'write', label: 'Write', description: 'Suppress findings, manage alert channels and policy' },
  { id: 'admin', label: 'Admin', description: 'Full control including API key management' },
]

const SNIPPETS: { id: SnippetId; label: string; icon: LucideIcon; language: string; hint: string }[] = [
  {
    id: 'claude',
    label: 'Claude Code',
    icon: Terminal,
    language: 'shell',
    hint: 'Adds a project-scoped Streamable HTTP MCP server to Claude Code, written to .mcp.json.',
  },
  {
    id: 'codex',
    label: 'Codex',
    icon: Braces,
    language: 'toml · ~/.codex/config.toml',
    hint: 'Add or merge this block into your global Codex config.',
  },
  {
    id: 'antigravity',
    label: 'Antigravity / MCP JSON',
    icon: Globe,
    language: 'json · mcp_config.json',
    hint: 'Works with Antigravity and any client that accepts mcpServers JSON.',
  },
  {
    id: 'opencode',
    label: 'OpenCode',
    icon: Terminal,
    language: 'json · opencode.json',
    hint: 'Add this remote MCP entry to your OpenCode project or global config.',
  },
]

const MCP_TOOLS: { name: string; scope: 'read' | 'write' }[] = [
  { name: 'list_hosts', scope: 'read' },
  { name: 'get_host_detail', scope: 'read' },
  { name: 'get_attack_surface', scope: 'read' },
  { name: 'list_findings', scope: 'read' },
  { name: 'search_inventory', scope: 'read' },
  { name: 'assess_cve', scope: 'read' },
  { name: 'get_host_drift', scope: 'read' },
  { name: 'list_alert_channels', scope: 'read' },
  { name: 'get_policy', scope: 'read' },
  { name: 'get_compliance_summary', scope: 'read' },
  { name: 'export_poam', scope: 'read' },
  { name: 'query_security_logs', scope: 'read' },
  { name: 'get_fim_status', scope: 'read' },
  { name: 'get_runtime_summary', scope: 'read' },
  { name: 'query_runtime_events', scope: 'read' },
  { name: 'create_enrollment_token', scope: 'write' },
  { name: 'suppress_finding', scope: 'write' },
  { name: 'unsuppress_finding', scope: 'write' },
  { name: 'upsert_alert_channel', scope: 'write' },
  { name: 'update_policy', scope: 'write' },
]

const KEY_PLACEHOLDER = '${VULNFROG_API_KEY}'

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]'
}

function resolveBaseUrl(configured: string | undefined): string {
  const origin = window.location.origin
  const raw = configured?.trim()
  if (!raw) return origin
  try {
    const parsed = new URL(raw, origin)
    if (isLoopbackHost(parsed.hostname) && !isLoopbackHost(window.location.hostname)) return origin
    return raw.replace(/\/+$/, '')
  } catch {
    return raw.replace(/\/+$/, '')
  }
}

function scopeTone(scope: string): string {
  switch (scope) {
    case 'read':
      return 'border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-300'
    case 'write':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300'
    case 'admin':
      return 'border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-300'
    default:
      return 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300'
  }
}

function SnippetBlock({ language, code }: { language: string; code: string }): JSX.Element {
  return (
    <div className="dark overflow-hidden rounded-lg border border-zinc-800 bg-zinc-950">
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.06] px-3 py-1.5">
        <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-zinc-500">{language}</span>
        <CopyButton text={code} label="Copy" />
      </div>
      <pre className="code-scroll overflow-x-auto px-3 py-2.5 font-mono text-[11.5px] leading-relaxed text-zinc-200">
        <code>{code}</code>
      </pre>
    </div>
  )
}

function KeyRow({
  apiKey,
  confirming,
  deleting,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  apiKey: APIKey
  confirming: boolean
  deleting: boolean
  onRequestDelete: () => void
  onCancelDelete: () => void
  onConfirmDelete: () => void
}): JSX.Element {
  return (
    <div className="flex flex-wrap items-center gap-3 px-4 py-3">
      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
        <KeyRound className="h-4 w-4" strokeWidth={1.75} />
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <p className="truncate text-[12.5px] font-semibold text-[var(--text)]">{apiKey.name}</p>
          <div className="flex flex-wrap gap-1">
            {apiKey.scopes.map((scope) => (
              <span
                key={scope}
                className={`rounded border px-1.5 py-[1px] text-[9.5px] font-semibold uppercase tracking-[0.04em] ${scopeTone(scope)}`}
              >
                {scope}
              </span>
            ))}
          </div>
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-[var(--text-muted)]">
          <code className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
            {apiKey.key_prefix}…
          </code>
          <span>created {relativeTime(apiKey.created_at)}</span>
          <span>last used {relativeTime(apiKey.last_used_at)}</span>
        </div>
      </div>

      {confirming ? (
        <span className="flex shrink-0 items-center gap-1.5">
          <span className="text-[10.5px] font-medium text-[var(--text-secondary)]">Revoke key?</span>
          <button
            type="button"
            onClick={onConfirmDelete}
            disabled={deleting}
            className="inline-flex h-6 items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 text-[10.5px] font-medium text-rose-600 transition-colors hover:bg-rose-500/20 disabled:opacity-60 dark:text-rose-300"
          >
            {deleting ? <Loader2 className="h-3 w-3 animate-spin" strokeWidth={2} /> : null}
            Revoke
          </button>
          <button
            type="button"
            onClick={onCancelDelete}
            className="inline-flex h-6 items-center rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 text-[10.5px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text)]"
          >
            Cancel
          </button>
        </span>
      ) : (
        <button
          type="button"
          onClick={onRequestDelete}
          aria-label={`Revoke ${apiKey.name}`}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-300"
        >
          <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
        </button>
      )}
    </div>
  )
}

export function McpPage({ authStatus }: { authStatus: AuthStatus }): JSX.Element {
  const [keys, setKeys] = useState<APIKey[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['read'])
  const [creating, setCreating] = useState(false)
  const [keyError, setKeyError] = useState<string | null>(null)
  const [minted, setMinted] = useState<CreateAPIKeyResponse | null>(null)
  const [calloutDismissed, setCalloutDismissed] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)
  const [snippet, setSnippet] = useState<SnippetId>('claude')

  const loadKeys = useCallback(async () => {
    setLoadError(null)
    try {
      const { api_keys: next } = await api.listAPIKeys()
      setKeys(next)
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load API keys.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadKeys()
  }, [loadKeys])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4500)
    return () => window.clearTimeout(timer)
  }, [notice])

  const toggleScope = (scope: string) => {
    setScopes((current) => (current.includes(scope) ? current.filter((item) => item !== scope) : [...current, scope]))
  }

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault()
    const name = keyName.trim()
    if (!name) {
      setKeyError('Give this key a recognizable name.')
      return
    }
    if (scopes.length === 0) {
      setKeyError('Select at least one scope.')
      return
    }
    setCreating(true)
    setKeyError(null)
    try {
      const response = await api.createAPIKey(name, scopes)
      setMinted(response)
      setCalloutDismissed(false)
      setKeys((current) => [response.api_key, ...current])
      setCreateOpen(false)
      setKeyName('')
      setScopes(['read'])
      setNotice({ tone: 'success', text: 'API key created. Copy it now — it will not be shown again.' })
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : 'Unable to create API key.')
    } finally {
      setCreating(false)
    }
  }

  const handleDelete = async (apiKey: APIKey) => {
    setDeletingId(apiKey.id)
    try {
      await api.deleteAPIKey(apiKey.id)
      setKeys((current) => current.filter((item) => item.id !== apiKey.id))
      if (minted?.api_key.id === apiKey.id) setMinted(null)
      setConfirmDelete(null)
      setNotice({ tone: 'success', text: `${apiKey.name} revoked.` })
    } catch (err) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Unable to revoke API key.' })
    } finally {
      setDeletingId(null)
    }
  }

  const baseUrl = resolveBaseUrl(authStatus.base_url)
  const endpoint = `${baseUrl}/mcp`
  const sessionKey = minted?.raw_key ?? ''
  const bearer = sessionKey || KEY_PLACEHOLDER
  const opencodeBearer = sessionKey ? `Bearer ${sessionKey}` : 'Bearer {env:VULNFROG_API_KEY}'

  const codexSnippet = sessionKey
    ? `[mcp_servers.vulnfrog]\nurl = "${endpoint}"\nhttp_headers = { Authorization = "Bearer ${sessionKey}" }`
    : `[mcp_servers.vulnfrog]\nurl = "${endpoint}"\nbearer_token_env_var = "VULNFROG_API_KEY"`

  const snippets: Record<SnippetId, string> = {
    claude: `claude mcp add --transport http --scope project vulnfrog ${endpoint} \\\n  --header "Authorization: Bearer ${bearer}"`,
    codex: codexSnippet,
    antigravity: JSON.stringify(
      {
        mcpServers: {
          vulnfrog: {
            serverUrl: endpoint,
            headers: { Authorization: `Bearer ${bearer}` },
          },
        },
      },
      null,
      2,
    ),
    opencode: JSON.stringify(
      {
        $schema: 'https://opencode.ai/config.json',
        mcp: {
          vulnfrog: {
            type: 'remote',
            url: endpoint,
            enabled: true,
            headers: { Authorization: opencodeBearer },
          },
        },
      },
      null,
      2,
    ),
  }

  const activeSnippet = SNIPPETS.find((item) => item.id === snippet) ?? SNIPPETS[0]

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">MCP &amp; API Keys</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Scope programmatic access and connect Claude Code, Codex, Antigravity, or OpenCode to this hub.
        </p>
      </div>

      <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <header className="flex flex-wrap items-center gap-2.5 border-b border-[var(--border)] px-4 py-3">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
            <KeyRound className="h-4 w-4" strokeWidth={1.75} />
          </span>
          <div className="min-w-0 flex-1">
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">API Keys</h3>
            <p className="text-[11.5px] text-[var(--text-muted)]">
              {keys.length} key{keys.length === 1 ? '' : 's'} · keys are shown in full only once
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setLoading(true)
              void loadKeys()
            }}
            aria-label="Refresh API keys"
            className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-[var(--border)] bg-[var(--surface)] text-[var(--text-muted)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text)]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
          </button>
          <button
            type="button"
            onClick={() => {
              setCreateOpen((value) => !value)
              setKeyError(null)
            }}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
          >
            {createOpen ? <X className="h-3.5 w-3.5" strokeWidth={2} /> : <Plus className="h-3.5 w-3.5" strokeWidth={2} />}
            {createOpen ? 'Close' : 'Create key'}
          </button>
        </header>

        {minted && !calloutDismissed ? (
          <div className="border-b border-[var(--border)] bg-amber-500/[0.06] p-4">
            <div className="flex items-start gap-2.5">
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300">
                <KeyRound className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div className="min-w-0 flex-1">
                <p className="text-[12.5px] font-semibold text-[var(--text)]">Copy your key now</p>
                <p className="mt-0.5 text-[11.5px] text-[var(--text-secondary)]">
                  This is the only time the full key will be shown. It has been inserted into the MCP snippets below.
                </p>
                <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
                  <code className="min-w-0 flex-1 break-all font-mono text-[11.5px] text-[var(--text)]">{minted.raw_key}</code>
                  <CopyButton text={minted.raw_key} label="Copy key" />
                </div>
              </div>
              <button
                type="button"
                onClick={() => setCalloutDismissed(true)}
                aria-label="Dismiss key callout"
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)]"
              >
                <X className="h-4 w-4" strokeWidth={1.75} />
              </button>
            </div>
          </div>
        ) : null}

        {createOpen ? (
          <form onSubmit={handleCreate} className="border-b border-[var(--border)] p-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Key name</span>
                <input
                  autoFocus
                  value={keyName}
                  onChange={(event) => setKeyName(event.target.value)}
                  placeholder="Triage agent"
                  autoComplete="off"
                  spellCheck={false}
                  className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 text-[12px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
                />
              </label>
              <div>
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Scopes</span>
                <div className="flex flex-wrap gap-1.5">
                  {SCOPES.map((scope) => {
                    const checked = scopes.includes(scope.id)
                    return (
                      <label
                        key={scope.id}
                        className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2 py-1.5 transition-colors ${
                          checked
                            ? 'border-emerald-500/40 bg-emerald-500/[0.08]'
                            : 'border-[var(--border)] bg-[var(--bg-subtle)] hover:border-[var(--border-strong)]'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleScope(scope.id)}
                          className="h-3 w-3 accent-emerald-500"
                        />
                        <span className="text-[11.5px] font-medium capitalize text-[var(--text)]">{scope.label}</span>
                      </label>
                    )
                  })}
                </div>
              </div>
            </div>
            <div className="mt-2 grid gap-1 sm:grid-cols-3">
              {SCOPES.map((scope) => (
                <p key={scope.id} className="text-[10px] leading-relaxed text-[var(--text-muted)]">
                  <span className="font-medium text-[var(--text-secondary)]">{scope.label}:</span> {scope.description}
                </p>
              ))}
            </div>

            {keyError ? (
              <div className="mt-3 flex items-start gap-1.5 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
                <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
                <span>{keyError}</span>
              </div>
            ) : null}

            <div className="mt-3 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setCreateOpen(false)
                  setKeyError(null)
                }}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creating}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                {creating ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} /> : <Plus className="h-3.5 w-3.5" strokeWidth={2} />}
                Create API key
              </button>
            </div>
          </form>
        ) : null}

        {loadError ? (
          <div className="flex items-center justify-between gap-3 border-b border-[var(--border)] bg-rose-500/[0.06] px-4 py-2.5 text-[11.5px] text-rose-600 dark:text-rose-300">
            <span>{loadError}</span>
            <button
              type="button"
              onClick={() => {
                setLoading(true)
                void loadKeys()
              }}
              className="shrink-0 rounded-md border border-rose-500/30 px-2 py-1 text-[10.5px] font-medium transition-colors hover:bg-rose-500/10"
            >
              Retry
            </button>
          </div>
        ) : null}

        {loading ? (
          <div className="space-y-1 p-3">
            {Array.from({ length: 3 }).map((_, index) => (
              <div key={index} className="h-12 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
            ))}
          </div>
        ) : keys.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={<KeyRound className="h-5 w-5" strokeWidth={1.75} />}
              title="No API keys yet"
              description="Mint a scoped key to give an AI agent read-only triage access or write access for suppressions and policy changes."
              action={
                <button
                  type="button"
                  onClick={() => setCreateOpen(true)}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
                >
                  <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
                  Create API key
                </button>
              }
            />
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)]">
            {keys.map((apiKey) => (
              <KeyRow
                key={apiKey.id}
                apiKey={apiKey}
                confirming={confirmDelete === apiKey.id}
                deleting={deletingId === apiKey.id}
                onRequestDelete={() => setConfirmDelete(apiKey.id)}
                onCancelDelete={() => setConfirmDelete(null)}
                onConfirmDelete={() => void handleDelete(apiKey)}
              />
            ))}
          </div>
        )}
      </section>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <header className="flex flex-wrap items-center gap-2.5 border-b border-[var(--border)] px-4 py-3">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
              <Terminal className="h-4 w-4" strokeWidth={1.75} />
            </span>
            <div className="min-w-0 flex-1">
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Connect your AI agent</h3>
              <p className="text-[11.5px] text-[var(--text-muted)]">Streamable HTTP MCP · bearer token auth</p>
            </div>
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-[1px] text-[10px] font-medium text-emerald-600 dark:text-emerald-300">
              <ShieldCheck className="h-3 w-3" strokeWidth={2} />
              scoped
            </span>
          </header>

          <div className="flex gap-0.5 overflow-x-auto border-b border-[var(--border)] px-3">
            {SNIPPETS.map((item) => {
              const Icon = item.icon
              const active = snippet === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSnippet(item.id)}
                  aria-pressed={active}
                  className={`inline-flex h-9 shrink-0 items-center gap-1.5 border-b-2 px-2 text-[11.5px] font-medium transition-colors ${
                    active
                      ? 'border-emerald-500 text-[var(--text)]'
                      : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text)]'
                  }`}
                >
                  <Icon
                    className={`h-3.5 w-3.5 ${active ? 'text-emerald-600 dark:text-emerald-400' : 'text-[var(--text-muted)]'}`}
                    strokeWidth={1.75}
                  />
                  {item.label}
                </button>
              )
            })}
          </div>

          <div className="space-y-3 p-4">
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1.5">
              <Globe className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} />
              <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-[var(--text-secondary)]">{endpoint}</code>
              <CopyButton text={endpoint} />
            </div>

            {sessionKey ? (
              <div className="flex items-start gap-1.5 rounded-md border border-amber-500/25 bg-amber-500/[0.06] px-2.5 py-2 text-[11px] text-amber-700 dark:text-amber-300">
                <ShieldCheck className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
                <span>
                  These snippets embed the key you just created. Store it in your agent config and avoid committing it to source
                  control.
                </span>
              </div>
            ) : (
              <div className="flex items-start gap-1.5 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-2 text-[11px] text-[var(--text-secondary)]">
                <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={2} />
                <span>
                  Replace <code className="font-mono text-[10.5px] text-[var(--text)]">{KEY_PLACEHOLDER}</code> with a key you
                  create above.
                </span>
              </div>
            )}

            <SnippetBlock language={activeSnippet.language} code={snippets[activeSnippet.id]} />
            <p className="text-[10.5px] leading-relaxed text-[var(--text-muted)]">{activeSnippet.hint}</p>
          </div>
        </section>

        <aside className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <header className="flex items-center gap-2.5 border-b border-[var(--border)] px-4 py-3">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
              <Braces className="h-3.5 w-3.5" strokeWidth={1.75} />
            </span>
            <div>
              <h3 className="text-[12.5px] font-semibold text-[var(--text)]">{MCP_TOOLS.length} MCP tools</h3>
              <p className="text-[10.5px] text-[var(--text-muted)]">
                {MCP_TOOLS.filter((tool) => tool.scope === 'read').length} read ·{' '}
                {MCP_TOOLS.filter((tool) => tool.scope === 'write').length} write
              </p>
            </div>
          </header>

          <ul className="divide-y divide-[var(--border)]">
            {MCP_TOOLS.map((tool) => (
              <li key={tool.name} className="flex items-center justify-between gap-2 px-4 py-1.5">
                <code className="truncate font-mono text-[10.5px] text-[var(--text-secondary)]">{tool.name}</code>
                <span
                  className={`shrink-0 rounded border px-1.5 py-[1px] text-[9px] font-semibold uppercase tracking-[0.04em] ${scopeTone(tool.scope)}`}
                >
                  {tool.scope}
                </span>
              </li>
            ))}
          </ul>

          <div className="border-t border-[var(--border)] bg-[var(--bg-subtle)] p-4">
            <p className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text)]">
              <Sparkles className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
              Bundled SKILL.md
            </p>
            <p className="mt-1 text-[10.5px] leading-relaxed text-[var(--text-muted)]">
              Copy the repository&apos;s <code className="font-mono text-[10px] text-[var(--text-secondary)]">SKILL.md</code> into
              your agent&apos;s skills directory for triage workflows, attack-path checks, and lockout-safe SSH and firewall
              remediation.
            </p>
          </div>
        </aside>
      </div>

      {notice ? (
        <div className="fixed bottom-4 right-4 z-50 max-w-sm">
          <div
            role="status"
            className={`flex items-start gap-2 rounded-lg border bg-[var(--surface)] px-3 py-2 text-[12px] shadow-lg ${
              notice.tone === 'success'
                ? 'border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                : 'border-rose-500/30 text-rose-600 dark:text-rose-300'
            }`}
          >
            {notice.tone === 'success' ? (
              <CheckCircle2 className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
            ) : (
              <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
            )}
            <span className="min-w-0 flex-1">{notice.text}</span>
            <button
              type="button"
              onClick={() => setNotice(null)}
              aria-label="Dismiss notice"
              className="shrink-0 text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
            >
              <X className="h-3.5 w-3.5" strokeWidth={2} />
            </button>
          </div>
        </div>
      ) : null}
    </div>
  )
}
