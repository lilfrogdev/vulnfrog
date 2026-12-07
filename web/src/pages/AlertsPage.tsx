import { useCallback, useEffect, useState, type FormEvent, type JSX } from 'react'
import {
  AlertCircle,
  Bell,
  BellOff,
  CheckCircle2,
  ChevronDown,
  Clock,
  Hash,
  Loader2,
  Mail,
  MessageCircle,
  Pencil,
  Plus,
  RefreshCw,
  ScrollText,
  Send,
  Settings2,
  Trash2,
  Webhook,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import type { AlertChannel, AlertChannelType, AlertEvent, Policy, Severity } from '../lib/types'
import { relativeTime } from '../lib/utils'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

type SectionId = 'channels' | 'policy' | 'log'

type FieldSpec = {
  key: string
  label: string
  placeholder: string
  required?: boolean
  type?: 'text' | 'password' | 'number'
  hint?: string
}

type ChannelDraft = {
  id?: string
  name: string
  type: AlertChannelType
  enabled: boolean
  min_severity: Severity
  config: Record<string, string>
}

const SECTIONS: { id: SectionId; label: string; icon: LucideIcon }[] = [
  { id: 'channels', label: 'Alert Channels', icon: Bell },
  { id: 'policy', label: 'Security Policy', icon: Settings2 },
  { id: 'log', label: 'Delivery Log', icon: ScrollText },
]

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const CHANNEL_TYPES: { id: AlertChannelType; label: string; icon: LucideIcon }[] = [
  { id: 'discord', label: 'Discord', icon: MessageCircle },
  { id: 'slack', label: 'Slack', icon: Hash },
  { id: 'telegram', label: 'Telegram', icon: Send },
  { id: 'email', label: 'Email', icon: Mail },
  { id: 'webhook', label: 'Webhook', icon: Webhook },
]

const CHANNEL_FIELDS: Record<AlertChannelType, FieldSpec[]> = {
  discord: [
    { key: 'webhook_url', label: 'Webhook URL', placeholder: 'https://discord.com/api/webhooks/…', required: true },
  ],
  slack: [
    { key: 'webhook_url', label: 'Webhook URL', placeholder: 'https://hooks.slack.com/services/…', required: true },
  ],
  telegram: [
    { key: 'bot_token', label: 'Bot token', placeholder: '123456:ABC-DEF…', required: true, type: 'password' },
    { key: 'chat_id', label: 'Chat ID', placeholder: '-1001234567890', required: true },
  ],
  email: [
    { key: 'smtp_host', label: 'SMTP host', placeholder: 'smtp.example.com', required: true },
    { key: 'smtp_port', label: 'SMTP port', placeholder: '587', required: true, type: 'number' },
    { key: 'username', label: 'SMTP username', placeholder: 'alerts@example.com' },
    { key: 'password', label: 'SMTP password', placeholder: '••••••••', type: 'password' },
    { key: 'from', label: 'From address', placeholder: 'alerts@example.com', required: true },
    { key: 'to', label: 'To addresses', placeholder: 'security@example.com, ops@example.com', required: true, hint: 'Comma separated' },
  ],
  webhook: [
    { key: 'url', label: 'Endpoint URL', placeholder: 'https://example.com/hooks/vulnfrog', required: true },
    { key: 'secret', label: 'HMAC secret', placeholder: 'Optional signing secret', type: 'password', hint: 'Signs the request body' },
    { key: 'auth_header', label: 'Authorization header', placeholder: 'Bearer …', type: 'password' },
  ],
}

function emptyDraft(): ChannelDraft {
  return { name: '', type: 'discord', enabled: true, min_severity: 'high', config: {} }
}

function typeLabel(type: AlertChannelType): string {
  return CHANNEL_TYPES.find((item) => item.id === type)?.label ?? type
}

function typeIcon(type: AlertChannelType): LucideIcon {
  return CHANNEL_TYPES.find((item) => item.id === type)?.icon ?? Bell
}

function channelTarget(channel: AlertChannel): string {
  const config = channel.config
  switch (channel.type) {
    case 'discord':
    case 'slack':
      return config.webhook_url || 'Webhook URL not set'
    case 'telegram':
      return config.chat_id ? `chat ${config.chat_id}` : 'Chat ID not set'
    case 'email':
      return [config.from, config.to].filter(Boolean).join(' → ') || 'Recipients not set'
    case 'webhook':
      return config.url || 'Endpoint not set'
  }
}

function absoluteTime(iso?: string | null): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
}

function Toggle({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean
  onChange: () => void
  disabled?: boolean
  label: string
}): JSX.Element {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onChange}
      disabled={disabled}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-60 ${
        checked
          ? 'border-emerald-500/40 bg-emerald-500/80'
          : 'border-[var(--border-strong)] bg-[var(--bg-subtle)]'
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-sm transition-transform ${
          checked ? 'translate-x-[18px]' : 'translate-x-[3px]'
        }`}
      />
    </button>
  )
}

function SelectShell({ children }: { children: JSX.Element }): JSX.Element {
  return (
    <span className="relative block">
      {children}
      <ChevronDown
        className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
        strokeWidth={1.75}
      />
    </span>
  )
}

const SELECT_CLASS =
  'h-8 w-full appearance-none rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-2.5 pr-7 text-[12px] text-[var(--text)] outline-none transition focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20'

const INPUT_CLASS =
  'h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 text-[12px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20'

function ChannelCard({
  channel,
  toggling,
  testing,
  testResult,
  confirming,
  deleting,
  onToggle,
  onTest,
  onEdit,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  channel: AlertChannel
  toggling: boolean
  testing: boolean
  testResult?: { ok: boolean; message: string }
  confirming: boolean
  deleting: boolean
  onToggle: () => void
  onTest: () => void
  onEdit: () => void
  onRequestDelete: () => void
  onCancelDelete: () => void
  onConfirmDelete: () => void
}): JSX.Element {
  const Icon = typeIcon(channel.type)

  return (
    <div className="flex flex-col rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="flex items-start gap-2.5">
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
          <Icon className="h-4 w-4" strokeWidth={1.75} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-[13px] font-semibold text-[var(--text)]">{channel.name}</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            <span className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium text-[var(--text-secondary)]">
              {typeLabel(channel.type)}
            </span>
            <span className="flex items-center gap-1 text-[10px] text-[var(--text-muted)]">
              min <SeverityBadge severity={channel.min_severity} />
            </span>
          </div>
        </div>
        <Toggle checked={channel.enabled} onChange={onToggle} disabled={toggling} label={`Toggle ${channel.name}`} />
      </div>

      <div className="mt-3 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-2">
        <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Delivery target</p>
        <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-secondary)]" title={channelTarget(channel)}>
          {channelTarget(channel)}
        </p>
      </div>

      {testResult ? (
        <div
          className={`mt-2.5 flex items-start gap-1.5 rounded-md border px-2.5 py-1.5 text-[11px] ${
            testResult.ok
              ? 'border-emerald-500/25 bg-emerald-500/[0.06] text-emerald-700 dark:text-emerald-300'
              : 'border-rose-500/25 bg-rose-500/[0.06] text-rose-600 dark:text-rose-300'
          }`}
        >
          {testResult.ok ? (
            <CheckCircle2 className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
          ) : (
            <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
          )}
          <span className="min-w-0 flex-1 break-words">{testResult.message}</span>
        </div>
      ) : null}

      <div className="mt-3 flex items-center justify-between gap-2 border-t border-[var(--border)] pt-2.5">
        <span className="flex items-center gap-1 text-[10px] text-[var(--text-muted)]">
          <Clock className="h-2.5 w-2.5" strokeWidth={2} />
          {relativeTime(channel.updated_at)}
        </span>

        {confirming ? (
          <span className="flex items-center gap-1.5">
            <span className="text-[10.5px] font-medium text-[var(--text-secondary)]">Delete channel?</span>
            <button
              type="button"
              onClick={onConfirmDelete}
              disabled={deleting}
              className="inline-flex h-6 items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 text-[10.5px] font-medium text-rose-600 transition-colors hover:bg-rose-500/20 disabled:opacity-60 dark:text-rose-300"
            >
              {deleting ? <Loader2 className="h-3 w-3 animate-spin" strokeWidth={2} /> : null}
              Delete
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
          <span className="flex items-center gap-1">
            <button
              type="button"
              onClick={onTest}
              disabled={testing}
              className="inline-flex h-6 items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface)] px-1.5 text-[10.5px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {testing ? <Loader2 className="h-3 w-3 animate-spin" strokeWidth={2} /> : <Send className="h-3 w-3" strokeWidth={1.75} />}
              Test
            </button>
            <button
              type="button"
              onClick={onEdit}
              aria-label={`Edit ${channel.name}`}
              className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)]"
            >
              <Pencil className="h-3 w-3" strokeWidth={1.75} />
            </button>
            <button
              type="button"
              onClick={onRequestDelete}
              aria-label={`Delete ${channel.name}`}
              className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" strokeWidth={1.75} />
            </button>
          </span>
        )}
      </div>
    </div>
  )
}

export function AlertsPage({ refreshKey }: { refreshKey: number }): JSX.Element {
  const [section, setSection] = useState<SectionId>('channels')
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [policy, setPolicy] = useState<Policy | null>(null)
  const [policyDraft, setPolicyDraft] = useState<Policy | null>(null)
  const [events, setEvents] = useState<AlertEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)

  const [draft, setDraft] = useState<ChannelDraft | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [testingId, setTestingId] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, { ok: boolean; message: string }>>({})
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [savingPolicy, setSavingPolicy] = useState(false)
  const [policyError, setPolicyError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    const [channelsResult, policyResult, eventsResult] = await Promise.allSettled([
      api.listAlertChannels(),
      api.getPolicy(),
      api.listAlertEvents(),
    ])
    const errors: string[] = []
    if (channelsResult.status === 'fulfilled') setChannels(channelsResult.value.channels)
    else errors.push(channelsResult.reason instanceof Error ? channelsResult.reason.message : 'Unable to load alert channels.')
    if (policyResult.status === 'fulfilled') {
      setPolicy(policyResult.value.policy)
      setPolicyDraft(policyResult.value.policy)
    } else {
      errors.push(policyResult.reason instanceof Error ? policyResult.reason.message : 'Unable to load policy.')
    }
    if (eventsResult.status === 'fulfilled') setEvents(eventsResult.value.events)
    else errors.push(eventsResult.reason instanceof Error ? eventsResult.reason.message : 'Unable to load delivery log.')
    if (errors.length > 0) setLoadError(errors[0])
    setLoading(false)
  }, [])

  useEffect(() => {
    void load()
  }, [load, refreshKey])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4500)
    return () => window.clearTimeout(timer)
  }, [notice])

  useEffect(() => {
    if (Object.keys(testResults).length === 0) return
    const timer = window.setTimeout(() => setTestResults({}), 7000)
    return () => window.clearTimeout(timer)
  }, [testResults])

  const startCreate = () => {
    setSection('channels')
    setDraft(emptyDraft())
    setFormError(null)
  }

  const startEdit = (channel: AlertChannel) => {
    setDraft({
      id: channel.id,
      name: channel.name,
      type: channel.type,
      enabled: channel.enabled,
      min_severity: channel.min_severity,
      config: { ...channel.config },
    })
    setFormError(null)
  }

  const closeForm = () => {
    setDraft(null)
    setFormError(null)
  }

  const updateDraftConfig = (key: string, value: string) => {
    setDraft((current) => (current ? { ...current, config: { ...current.config, [key]: value } } : current))
  }

  const handleTypeChange = (type: AlertChannelType) => {
    setDraft((current) =>
      current
        ? {
            ...current,
            type,
            config: type === 'email' && !current.config.smtp_port ? { ...current.config, smtp_port: '587' } : current.config,
          }
        : current,
    )
  }

  const handleSubmitChannel = async (event: FormEvent) => {
    event.preventDefault()
    if (!draft) return
    const name = draft.name.trim()
    if (!name) {
      setFormError('Give this channel a recognizable name.')
      return
    }
    const fields = CHANNEL_FIELDS[draft.type]
    const config: Record<string, string> = {}
    for (const field of fields) {
      const raw = draft.config[field.key] ?? ''
      const value = field.type === 'password' ? raw : raw.trim()
      if (field.required && !value) {
        setFormError(`${field.label} is required for ${typeLabel(draft.type)}.`)
        return
      }
      if (value) config[field.key] = value
    }
    setSaving(true)
    setFormError(null)
    try {
      const { channel } = await api.upsertAlertChannel({
        id: draft.id,
        name,
        type: draft.type,
        enabled: draft.enabled,
        min_severity: draft.min_severity,
        config,
      })
      setChannels((current) =>
        current.some((item) => item.id === channel.id)
          ? current.map((item) => (item.id === channel.id ? channel : item))
          : [channel, ...current],
      )
      setDraft(null)
      setNotice({ tone: 'success', text: draft.id ? 'Alert channel updated.' : 'Alert channel created.' })
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save this channel.')
    } finally {
      setSaving(false)
    }
  }

  const handleToggle = async (channel: AlertChannel) => {
    setTogglingId(channel.id)
    try {
      const { channel: updated } = await api.upsertAlertChannel({
        id: channel.id,
        name: channel.name,
        type: channel.type,
        enabled: !channel.enabled,
        min_severity: channel.min_severity,
        config: channel.config,
      })
      setChannels((current) => current.map((item) => (item.id === updated.id ? updated : item)))
    } catch (err) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Unable to update channel.' })
    } finally {
      setTogglingId(null)
    }
  }

  const handleTest = async (channel: AlertChannel) => {
    setTestingId(channel.id)
    try {
      const result = await api.testAlertChannel(channel.id)
      setTestResults((current) => ({
        ...current,
        [channel.id]: {
          ok: result.ok,
          message: result.ok ? 'Test notification delivered successfully.' : result.error || 'Test delivery failed.',
        },
      }))
      try {
        const { events: next } = await api.listAlertEvents()
        setEvents(next)
      } catch {
        // Delivery log refresh is best-effort; the test result is already known.
      }
    } catch (err) {
      setTestResults((current) => ({
        ...current,
        [channel.id]: { ok: false, message: err instanceof Error ? err.message : 'Test delivery failed.' },
      }))
    } finally {
      setTestingId(null)
    }
  }

  const handleDelete = async (channel: AlertChannel) => {
    setDeletingId(channel.id)
    try {
      await api.deleteAlertChannel(channel.id)
      setChannels((current) => current.filter((item) => item.id !== channel.id))
      setConfirmDelete(null)
      setNotice({ tone: 'success', text: `${channel.name} deleted.` })
    } catch (err) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Unable to delete channel.' })
    } finally {
      setDeletingId(null)
    }
  }

  const updatePolicyDraft = (patch: Partial<Policy>) => {
    setPolicyDraft((current) => (current ? { ...current, ...patch } : current))
  }

  const handleSavePolicy = async (event: FormEvent) => {
    event.preventDefault()
    if (!policyDraft) return
    const numbers = [
      policyDraft.alert_cooldown_minutes,
      policyDraft.cert_warn_days,
      policyDraft.cert_high_days,
      policyDraft.heartbeat_offline_mins,
    ]
    if (numbers.some((value) => !Number.isFinite(value) || value < 0)) {
      setPolicyError('All thresholds must be zero or a positive number.')
      return
    }
    setSavingPolicy(true)
    setPolicyError(null)
    try {
      const { policy: updated } = await api.updatePolicy({
        min_alert_severity: policyDraft.min_alert_severity,
        alert_cooldown_minutes: policyDraft.alert_cooldown_minutes,
        cert_warn_days: policyDraft.cert_warn_days,
        cert_high_days: policyDraft.cert_high_days,
        heartbeat_offline_mins: policyDraft.heartbeat_offline_mins,
        enable_osv: policyDraft.enable_osv,
      })
      setPolicy(updated)
      setPolicyDraft(updated)
      setNotice({ tone: 'success', text: 'Security policy saved.' })
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : 'Unable to save the policy.')
    } finally {
      setSavingPolicy(false)
    }
  }

  const draftFields = draft ? CHANNEL_FIELDS[draft.type] : []
  const failedEvents = events.filter((event) => event.status === 'failed').length

  const renderChannels = (): JSX.Element => (
    <div className="space-y-4">
      {draft ? (
        <form
          onSubmit={handleSubmitChannel}
          className="overflow-hidden rounded-xl border border-emerald-500/25 bg-[var(--surface)]"
        >
          <header className="flex items-center gap-2.5 border-b border-[var(--border)] px-4 py-3">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
              <Bell className="h-3.5 w-3.5" strokeWidth={1.75} />
            </span>
            <div className="min-w-0 flex-1">
              <h3 className="text-[12.5px] font-semibold text-[var(--text)]">
                {draft.id ? 'Edit alert channel' : 'New alert channel'}
              </h3>
              <p className="text-[11px] text-[var(--text-muted)]">Route findings above your minimum severity to a destination.</p>
            </div>
            <button
              type="button"
              onClick={closeForm}
              aria-label="Close channel form"
              className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)]"
            >
              <X className="h-4 w-4" strokeWidth={1.75} />
            </button>
          </header>

          <div className="space-y-4 p-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="block sm:col-span-2">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Name</span>
                <input
                  autoFocus
                  value={draft.name}
                  onChange={(event) => setDraft((current) => (current ? { ...current, name: event.target.value } : current))}
                  placeholder="Security team Slack"
                  className={INPUT_CLASS}
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Type</span>
                <SelectShell>
                  <select
                    value={draft.type}
                    onChange={(event) => handleTypeChange(event.target.value as AlertChannelType)}
                    className={SELECT_CLASS}
                  >
                    {CHANNEL_TYPES.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </SelectShell>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Minimum severity</span>
                <SelectShell>
                  <select
                    value={draft.min_severity}
                    onChange={(event) =>
                      setDraft((current) =>
                        current ? { ...current, min_severity: event.target.value as Severity } : current,
                      )
                    }
                    className={SELECT_CLASS}
                  >
                    {SEVERITIES.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </select>
                </SelectShell>
              </label>
            </div>

            <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-3">
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  {typeLabel(draft.type)} configuration
                </p>
                <label className="flex items-center gap-1.5 text-[11px] text-[var(--text-secondary)]">
                  <Toggle
                    checked={draft.enabled}
                    onChange={() => setDraft((current) => (current ? { ...current, enabled: !current.enabled } : current))}
                    label="Channel enabled"
                  />
                  Enabled
                </label>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {draftFields.map((field) => (
                  <label key={field.key} className={field.key === 'to' ? 'block sm:col-span-2' : 'block'}>
                    <span className="mb-1 flex items-center gap-1 text-[11px] font-medium text-[var(--text-secondary)]">
                      {field.label}
                      {field.required ? (
                        <span className="text-rose-500">*</span>
                      ) : (
                        <span className="text-[10px] font-normal text-[var(--text-muted)]">optional</span>
                      )}
                    </span>
                    <input
                      type={field.type ?? 'text'}
                      value={draft.config[field.key] ?? ''}
                      onChange={(event) => updateDraftConfig(field.key, event.target.value)}
                      placeholder={field.placeholder}
                      autoComplete="off"
                      spellCheck={false}
                      className={INPUT_CLASS}
                    />
                    {field.hint ? <span className="mt-1 block text-[10px] text-[var(--text-muted)]">{field.hint}</span> : null}
                  </label>
                ))}
              </div>
            </div>

            {formError ? (
              <div className="flex items-start gap-1.5 rounded-md border border-rose-500/25 bg-rose-500/10 px-2.5 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
                <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
                <span>{formError}</span>
              </div>
            ) : null}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={closeForm}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} /> : null}
                {draft.id ? 'Save changes' : 'Create channel'}
              </button>
            </div>
          </div>
        </form>
      ) : null}

      {channels.length === 0 && !loading ? (
        <EmptyState
          icon={<Bell className="h-5 w-5" strokeWidth={1.75} />}
          title="No alert channels"
          description="Add Discord, Slack, Telegram, email, or a generic webhook to route findings to your team."
          action={
            <button
              type="button"
              onClick={startCreate}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
            >
              <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
              Add channel
            </button>
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {channels.map((channel) => (
            <ChannelCard
              key={channel.id}
              channel={channel}
              toggling={togglingId === channel.id}
              testing={testingId === channel.id}
              testResult={testResults[channel.id]}
              confirming={confirmDelete === channel.id}
              deleting={deletingId === channel.id}
              onToggle={() => void handleToggle(channel)}
              onTest={() => void handleTest(channel)}
              onEdit={() => startEdit(channel)}
              onRequestDelete={() => setConfirmDelete(channel.id)}
              onCancelDelete={() => setConfirmDelete(null)}
              onConfirmDelete={() => void handleDelete(channel)}
            />
          ))}
        </div>
      )}
    </div>
  )

  const renderPolicy = (): JSX.Element => {
    if (!policyDraft) {
      return <div className="h-64 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
    }
    return (
      <form onSubmit={handleSavePolicy} className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <div className="grid gap-0 divide-y divide-[var(--border)] lg:grid-cols-2 lg:divide-y-0">
          <section className="p-4">
            <h3 className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text)]">
              <Bell className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.75} />
              Alert routing
            </h3>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">Only findings at or above this severity are delivered.</p>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Minimum severity</span>
                <SelectShell>
                  <select
                    value={policyDraft.min_alert_severity}
                    onChange={(event) => updatePolicyDraft({ min_alert_severity: event.target.value as Severity })}
                    className={SELECT_CLASS}
                  >
                    {SEVERITIES.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </select>
                </SelectShell>
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Cooldown (minutes)</span>
                <input
                  type="number"
                  min={0}
                  value={policyDraft.alert_cooldown_minutes}
                  onChange={(event) =>
                    updatePolicyDraft({ alert_cooldown_minutes: Number.parseInt(event.target.value, 10) || 0 })
                  }
                  className={INPUT_CLASS}
                />
                <span className="mt-1 block text-[10px] text-[var(--text-muted)]">Suppress repeat alerts for the same fingerprint.</span>
              </label>
            </div>
          </section>

          <section className="p-4">
            <h3 className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text)]">
              <Clock className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.75} />
              Heartbeat watchdog
            </h3>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">Mark hosts offline and alert when heartbeats stop.</p>
            <div className="mt-3">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Offline after (minutes)</span>
                <input
                  type="number"
                  min={0}
                  value={policyDraft.heartbeat_offline_mins}
                  onChange={(event) =>
                    updatePolicyDraft({ heartbeat_offline_mins: Number.parseInt(event.target.value, 10) || 0 })
                  }
                  className={INPUT_CLASS}
                />
              </label>
            </div>
          </section>

          <section className="border-t border-[var(--border)] p-4 lg:border-t-0 lg:border-r">
            <h3 className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text)]">
              <RefreshCw className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.75} />
              Certificate thresholds
            </h3>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">Escalate TLS findings as expiry approaches.</p>
            <div className="mt-3 grid grid-cols-2 gap-3">
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">Warning (days)</span>
                <input
                  type="number"
                  min={0}
                  value={policyDraft.cert_warn_days}
                  onChange={(event) => updatePolicyDraft({ cert_warn_days: Number.parseInt(event.target.value, 10) || 0 })}
                  className={INPUT_CLASS}
                />
              </label>
              <label className="block">
                <span className="mb-1 block text-[11px] font-medium text-[var(--text-secondary)]">High (days)</span>
                <input
                  type="number"
                  min={0}
                  value={policyDraft.cert_high_days}
                  onChange={(event) => updatePolicyDraft({ cert_high_days: Number.parseInt(event.target.value, 10) || 0 })}
                  className={INPUT_CLASS}
                />
              </label>
            </div>
          </section>

          <section className="border-t border-[var(--border)] p-4 lg:border-t-0">
            <h3 className="flex items-center gap-1.5 text-[12px] font-semibold text-[var(--text)]">
              <Settings2 className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.75} />
              CVE enrichment
            </h3>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">Query OSV for installed package versions during analysis.</p>
            <div className="mt-3 flex items-center justify-between gap-3 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 py-2.5">
              <div>
                <p className="text-[11.5px] font-medium text-[var(--text)]">Enable OSV lookups</p>
                <p className="text-[10px] text-[var(--text-muted)]">Adds CVE findings to snapshots when enable_osv is on.</p>
              </div>
              <Toggle
                checked={policyDraft.enable_osv}
                onChange={() => updatePolicyDraft({ enable_osv: !policyDraft.enable_osv })}
                label="Enable OSV lookups"
              />
            </div>
          </section>
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border)] bg-[var(--bg-subtle)] px-4 py-3">
          <p className="text-[10.5px] text-[var(--text-muted)]">
            {policy ? `Updated ${relativeTime(policy.updated_at)} · ${absoluteTime(policy.updated_at)}` : 'Workspace policy'}
          </p>
          <div className="flex items-center gap-2">
            {policyError ? (
              <span className="flex items-center gap-1 text-[11px] text-rose-600 dark:text-rose-300">
                <AlertCircle className="h-3.5 w-3.5" strokeWidth={2} />
                {policyError}
              </span>
            ) : null}
            <button
              type="submit"
              disabled={savingPolicy}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
            >
              {savingPolicy ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} /> : null}
              Save policy
            </button>
          </div>
        </footer>
      </form>
    )
  }

  const renderLog = (): JSX.Element => {
    if (events.length === 0) {
      return (
        <EmptyState
          icon={<BellOff className="h-5 w-5" strokeWidth={1.75} />}
          title="No alert deliveries yet"
          description="When a channel fires for a finding or an offline host, the delivery result will appear here."
        />
      )
    }
    return (
      <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-2.5">
          <p className="text-[11.5px] text-[var(--text-secondary)]">
            {events.length} deliveries · {failedEvents} failed
          </p>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text)]"
          >
            <RefreshCw className="h-3 w-3" strokeWidth={2} />
            Refresh
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] border-collapse text-left">
            <thead>
              <tr className="border-b border-[var(--border)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                <th className="px-4 py-2 font-semibold">Sent</th>
                <th className="px-3 py-2 font-semibold">Status</th>
                <th className="px-3 py-2 font-semibold">Severity</th>
                <th className="px-3 py-2 font-semibold">Channel</th>
                <th className="px-3 py-2 font-semibold">Host</th>
                <th className="px-3 py-2 font-semibold">Title</th>
                <th className="px-3 py-2 font-semibold">Error</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr
                  key={event.id}
                  className="border-b border-[var(--border)] text-[11.5px] text-[var(--text-secondary)] last:border-b-0 hover:bg-[var(--bg-subtle)]"
                >
                  <td className="whitespace-nowrap px-4 py-2" title={absoluteTime(event.sent_at)}>
                    {relativeTime(event.sent_at)}
                  </td>
                  <td className="px-3 py-2">
                    <StatusBadge status={event.status} />
                  </td>
                  <td className="px-3 py-2">
                    <SeverityBadge severity={event.severity} />
                  </td>
                  <td className="px-3 py-2 font-medium text-[var(--text)]">{event.channel_name || event.channel_id}</td>
                  <td className="px-3 py-2 font-mono text-[10.5px]">{event.hostname || event.host_id || '—'}</td>
                  <td className="max-w-[280px] px-3 py-2">
                    <p className="truncate text-[var(--text)]" title={event.title}>
                      {event.title}
                    </p>
                  </td>
                  <td className="max-w-[240px] px-3 py-2">
                    {event.error ? (
                      <p className="break-words font-mono text-[10px] text-rose-600 dark:text-rose-400">{event.error}</p>
                    ) : (
                      <span className="text-[var(--text-muted)]">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Alerts &amp; Policy</h2>
          <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
            Route findings to your team, tune escalation thresholds, and audit delivery.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} /> : <RefreshCw className="h-3.5 w-3.5" strokeWidth={2} />}
            Refresh
          </button>
          {!draft ? (
            <button
              type="button"
              onClick={startCreate}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
            >
              <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
              Add channel
            </button>
          ) : null}
        </div>
      </div>

      <div className="overflow-x-auto border-b border-[var(--border)]">
        <div className="flex min-w-max gap-0.5">
          {SECTIONS.map((item) => {
            const Icon = item.icon
            const active = section === item.id
            const count = item.id === 'channels' ? channels.length : item.id === 'log' ? events.length : null
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                aria-pressed={active}
                className={`inline-flex h-9 items-center gap-1.5 border-b-2 px-2.5 text-[12px] font-medium transition-colors ${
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
                {count !== null ? (
                  <span
                    className={`rounded-full px-1.5 py-[1px] font-mono text-[9.5px] tabular-nums ${
                      active
                        ? 'bg-[var(--accent-soft)] text-emerald-700 dark:text-emerald-300'
                        : 'bg-[var(--bg-subtle)] text-[var(--text-muted)]'
                    }`}
                  >
                    {count}
                  </span>
                ) : null}
              </button>
            )
          })}
        </div>
      </div>

      {loadError ? (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/25 bg-rose-500/[0.06] px-3.5 py-2.5 text-[12px] text-rose-600 dark:text-rose-300">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => void load()}
            className="shrink-0 rounded-md border border-rose-500/30 px-2 py-1 text-[11px] font-medium transition-colors hover:bg-rose-500/10"
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading && channels.length === 0 ? (
        <div className="space-y-3">
          <div className="h-40 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
          <div className="grid gap-3 md:grid-cols-2">
            <div className="h-44 animate-pulse rounded-xl bg-[var(--surface)]" />
            <div className="h-44 animate-pulse rounded-xl bg-[var(--surface)]" />
          </div>
        </div>
      ) : section === 'channels' ? (
        renderChannels()
      ) : section === 'policy' ? (
        renderPolicy()
      ) : (
        renderLog()
      )}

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
            <span
              className={`mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full ${
                notice.tone === 'success' ? 'bg-emerald-500' : 'bg-rose-500'
              }`}
              aria-hidden="true"
            />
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
