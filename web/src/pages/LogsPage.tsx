import { useEffect, useMemo, useState, type JSX, type ReactNode } from 'react'
import {
  Activity,
  AlertCircle,
  ArrowUpRight,
  ChevronRight,
  Database,
  FileSearch,
  KeyRound,
  RefreshCw,
  ScrollText,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react'
import { api } from '../lib/api'
import type {
  FIMFileStatus,
  FIMStatusResponse,
  Host,
  LogQueryResult,
  SecurityLogEvent,
  Severity,
} from '../lib/types'
import { formatBytes, relativeTime } from '../lib/utils'
import { SeverityBadge } from '../components/Badges'
import { CopyButton } from '../components/CopyButton'
import { EmptyState } from '../components/EmptyState'
import { UiSelect } from '../components/ui/Select'
import { UiTabs, UiTabsList, UiTabsPanel, UiTabsTrigger } from '../components/ui/Tabs'

type Tab = 'logs' | 'fim'
type StatusFilter = 'all' | 'issues' | 'verified' | 'missing'

const SEVERITY_OPTIONS = [
  { value: 'all', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
]

const SOURCE_OPTIONS = [
  { value: 'all', label: 'All sources' },
  { value: 'auth', label: 'Auth' },
  { value: 'auditd', label: 'Auditd' },
  { value: 'firewall', label: 'Firewall' },
  { value: 'journald', label: 'Journald' },
  { value: 'fim', label: 'FIM' },
]

const STATUS_FILTERS: { value: StatusFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'issues', label: 'Alert / Modified' },
  { value: 'verified', label: 'Verified' },
  { value: 'missing', label: 'Missing' },
]

const DRIVER_LABELS: Record<string, string> = {
  parquet: 'Parquet Archive',
  s3_parquet: 'S3 Parquet',
  clickhouse: 'ClickHouse',
}

const CATEGORY_LABELS: Record<string, string> = {
  ssh_failed: 'SSH Failed',
  ssh_accepted: 'SSH Accepted',
  sudo: 'Sudo',
  firewall_block: 'Firewall Block',
  audit_event: 'Audit Event',
  user_change: 'User Change',
  fim_change: 'FIM Change',
  docker_event: 'Docker Event',
}

const FIM_STATUS_TONES: Record<string, string> = {
  verified: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
  modified: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
  alert: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
  missing: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
}

const FIM_STATUS_LABELS: Record<string, string> = {
  verified: 'Verified',
  modified: 'Modified',
  alert: 'Alert',
  missing: 'Missing',
}

const FIM_CHANGE_LABELS: Record<string, string> = {
  fim_modified: 'Hash modified',
  fim_added: 'File added',
  fim_removed: 'File removed',
  fim_mode_changed: 'Mode / owner changed',
  modified: 'Hash modified',
}

function formatFIMChange(kind: string): string {
  return FIM_CHANGE_LABELS[kind] ?? humanize(kind)
}

const TOOLBAR_BUTTON =
  'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30'

function humanize(value: string): string {
  const words = value.replace(/_/g, ' ').trim()
  if (!words) return 'Unknown'
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function driverLabel(driver: string): string {
  return DRIVER_LABELS[driver] ?? humanize(driver)
}

function categoryLabelFor(category: string): string {
  return CATEGORY_LABELS[category] ?? humanize(category)
}

function absoluteTime(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  })
}

function KpiCard({
  label,
  value,
  subtitle,
  tone,
  icon,
}: {
  label: string
  value: string
  subtitle: string
  tone?: string
  icon: ReactNode
}): JSX.Element {
  return (
    <div className="flex flex-col rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[10px] font-semibold uppercase tracking-[0.1em] text-[var(--text-muted)]">{label}</p>
        <span className="text-[var(--text-muted)]">{icon}</span>
      </div>
      <p
        className={`mt-2 text-[26px] font-semibold leading-none tabular-nums tracking-[-0.03em] ${tone ?? 'text-[var(--text)]'}`}
      >
        {value}
      </p>
      <p className="mt-2 text-[11px] leading-snug text-[var(--text-muted)]">{subtitle}</p>
    </div>
  )
}

function FimStatusPill({ status }: { status: string }): JSX.Element {
  const tone = FIM_STATUS_TONES[status] ?? 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]'
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium leading-5 ${tone}`}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
      {FIM_STATUS_LABELS[status] ?? humanize(status)}
    </span>
  )
}

function DetailItem({ label, value, mono }: { label: string; value: string; mono?: boolean }): JSX.Element {
  return (
    <div className="min-w-0">
      <dt className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">{label}</dt>
      <dd
        className={`mt-0.5 break-words text-[11.5px] text-[var(--text-secondary)] ${mono ? 'font-mono text-[11px]' : ''}`}
        title={value}
      >
        {value}
      </dd>
    </div>
  )
}

function PageSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-[104px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
      <div className="h-14 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="h-64 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
    </div>
  )
}

function LogsTable({
  events,
  expandedId,
  onToggle,
  onNavigateHost,
}: {
  events: SecurityLogEvent[]
  expandedId: string | null
  onToggle: (id: string) => void
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  return (
    <table className="w-full min-w-[1080px] border-collapse text-left">
      <thead>
        <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
          <th className="w-7 px-2 py-2" aria-hidden="true" />
          <th className="px-3 py-2 font-semibold">Time</th>
          <th className="px-3 py-2 font-semibold">Host</th>
          <th className="px-3 py-2 font-semibold">Source / Category</th>
          <th className="px-3 py-2 font-semibold">Severity</th>
          <th className="px-3 py-2 font-semibold">Actor / Source IP</th>
          <th className="px-3 py-2 font-semibold">Message</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-[var(--border)]">
        {events.map((event) => {
          const open = expandedId === event.id
          const fields = event.fields ? Object.entries(event.fields) : []
          return (
            <EventRows
              key={event.id}
              event={event}
              open={open}
              fields={fields}
              onToggle={onToggle}
              onNavigateHost={onNavigateHost}
            />
          )
        })}
      </tbody>
    </table>
  )
}

function EventRows({
  event,
  open,
  fields,
  onToggle,
  onNavigateHost,
}: {
  event: SecurityLogEvent
  open: boolean
  fields: [string, string][]
  onToggle: (id: string) => void
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  return (
    <>
      <tr
        tabIndex={0}
        onClick={() => onToggle(event.id)}
        onKeyDown={(keyboardEvent) => {
          if (keyboardEvent.target !== keyboardEvent.currentTarget) return
          if (keyboardEvent.key === 'Enter' || keyboardEvent.key === ' ') {
            keyboardEvent.preventDefault()
            onToggle(event.id)
          }
        }}
        className={`cursor-pointer transition-colors hover:bg-[var(--surface-hover)] focus-visible:bg-[var(--surface-hover)] focus-visible:outline-none ${open ? 'bg-[var(--surface-hover)]' : ''}`}
      >
        <td className="px-2 py-2.5 align-top">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={`log-detail-${event.id}`}
            aria-label={open ? 'Collapse event detail' : 'Expand event detail'}
            onClick={(clickEvent) => {
              clickEvent.stopPropagation()
              onToggle(event.id)
            }}
            className="flex h-5 w-5 items-center justify-center rounded text-[var(--text-muted)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
          >
            <ChevronRight
              className={`h-3.5 w-3.5 transition-transform ${open ? 'rotate-90' : ''}`}
              strokeWidth={1.75}
              aria-hidden="true"
            />
          </button>
        </td>

        <td className="px-3 py-2.5 align-top">
          <p
            className="whitespace-nowrap text-[11.5px] tabular-nums text-[var(--text-secondary)]"
            title={absoluteTime(event.timestamp)}
          >
            {relativeTime(event.timestamp)}
          </p>
          <p className="mt-0.5 text-[10px] tabular-nums text-[var(--text-muted)]">
            {new Date(event.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}
          </p>
        </td>

        <td className="px-3 py-2.5 align-top">
          <button
            type="button"
            onClick={(clickEvent) => {
              clickEvent.stopPropagation()
              onNavigateHost(event.host_id)
            }}
            className="inline-flex max-w-[170px] items-center gap-1 text-[12px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
          >
            <span className="truncate">{event.hostname}</span>
            <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} aria-hidden="true" />
          </button>
        </td>

        <td className="px-3 py-2.5 align-top">
          <span className="inline-flex items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-semibold uppercase tracking-[0.06em] leading-5 text-[var(--text-secondary)]">
            {event.source}
          </span>
          <p className="mt-1 truncate text-[10.5px] text-[var(--text-muted)]">{categoryLabelFor(event.category)}</p>
        </td>

        <td className="px-3 py-2.5 align-top">
          <SeverityBadge severity={event.severity} />
        </td>

        <td className="px-3 py-2.5 align-top">
          <div className="max-w-[180px]">
            {event.actor ? (
              <p className="truncate font-mono text-[11px] text-[var(--text-secondary)]" title={event.actor}>
                {event.actor}
              </p>
            ) : null}
            {event.src_ip ? (
              <p className="truncate font-mono text-[10.5px] text-[var(--text-muted)]" title={event.src_ip}>
                {event.src_ip}
              </p>
            ) : null}
            {!event.actor && !event.src_ip ? <span className="text-[11px] text-[var(--text-muted)]">—</span> : null}
          </div>
        </td>

        <td className="px-3 py-2.5 align-top">
          <p className="line-clamp-1 max-w-[380px] text-[12px] text-[var(--text)]" title={event.message}>
            {event.message}
          </p>
        </td>
      </tr>

      {open ? (
        <tr id={`log-detail-${event.id}`} className="bg-[var(--bg-subtle)]">
          <td colSpan={7} className="px-4 py-3.5">
            <div className="space-y-3">
              <p className="whitespace-pre-wrap break-words text-[12px] leading-relaxed text-[var(--text-secondary)]">
                {event.message}
              </p>

              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <DetailItem label="Source" value={humanize(event.source)} />
                <DetailItem label="Category" value={categoryLabelFor(event.category)} />
                {event.process ? <DetailItem label="Process" value={event.process} mono /> : null}
                {event.actor ? <DetailItem label="Actor" value={event.actor} mono /> : null}
                {event.src_ip ? <DetailItem label="Source IP" value={event.src_ip} mono /> : null}
                <DetailItem label="Timestamp (ISO)" value={event.timestamp} mono />
                <div className="min-w-0">
                  <dt className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Event ID
                  </dt>
                  <dd className="mt-0.5 flex items-center gap-1.5">
                    <span className="truncate font-mono text-[11px] text-[var(--text-secondary)]" title={event.id}>
                      {event.id}
                    </span>
                    <CopyButton text={event.id} label="Copy" />
                  </dd>
                </div>
              </dl>

              {fields.length > 0 ? (
                <div className="flex flex-wrap items-center gap-1 border-t border-[var(--border)] pt-2.5">
                  <span className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Fields
                  </span>
                  {fields.map(([key, value]) => (
                    <span
                      key={key}
                      className="inline-flex max-w-full items-center gap-1 rounded border border-[var(--border)] bg-[var(--surface)] px-1.5 py-[1px] font-mono text-[10px] text-[var(--text-secondary)]"
                      title={`${key}: ${value}`}
                    >
                      <span className="text-[var(--text-muted)]">{key}:</span>
                      <span className="truncate">{value}</span>
                    </span>
                  ))}
                </div>
              ) : null}
            </div>
          </td>
        </tr>
      ) : null}
    </>
  )
}

export function LogsPage({
  onNavigateHost,
  refreshKey,
}: {
  onNavigateHost: (hostId: string) => void
  refreshKey: number
}): JSX.Element {
  const [tab, setTab] = useState<Tab>('logs')
  const [hosts, setHosts] = useState<Host[]>([])
  const [logData, setLogData] = useState<LogQueryResult | null>(null)
  const [logsLoading, setLogsLoading] = useState(true)
  const [logsError, setLogsError] = useState<string | null>(null)
  const [fimData, setFimData] = useState<FIMStatusResponse | null>(null)
  const [fimLoading, setFimLoading] = useState(true)
  const [fimError, setFimError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)

  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [hostFilter, setHostFilter] = useState('all')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const [fimHostFilter, setFimHostFilter] = useState('all')
  const [fimStatusFilter, setFimStatusFilter] = useState<StatusFilter>('all')
  const [fimPathQuery, setFimPathQuery] = useState('')

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchInput.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  useEffect(() => {
    let cancelled = false
    api
      .listHosts()
      .then((result) => {
        if (!cancelled) setHosts(result.hosts)
      })
      .catch(() => {
        if (!cancelled) setHosts([])
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  useEffect(() => {
    let cancelled = false
    setLogsLoading(true)
    api
      .queryLogs({
        host_id: hostFilter === 'all' ? undefined : hostFilter,
        source: sourceFilter === 'all' ? undefined : sourceFilter,
        severity: severityFilter === 'all' ? undefined : severityFilter,
        q: search || undefined,
        limit: 250,
      })
      .then((result) => {
        if (cancelled) return
        setLogData(result)
        setLogsError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setLogsError(err instanceof Error ? err.message : 'Unable to load security logs.')
      })
      .finally(() => {
        if (!cancelled) setLogsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [hostFilter, sourceFilter, severityFilter, search, refreshKey, reloadToken])

  useEffect(() => {
    let cancelled = false
    setFimLoading(true)
    api
      .getFIMStatus()
      .then((result) => {
        if (cancelled) return
        setFimData(result)
        setFimError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setFimError(err instanceof Error ? err.message : 'Unable to load file integrity status.')
      })
      .finally(() => {
        if (!cancelled) setFimLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  const refresh = () => setReloadToken((token) => token + 1)

  const stats = logData?.stats
  const events = logData?.events ?? []
  const totalEvents = logData?.total ?? 0

  const authFailures = events.filter((event) => event.category === 'ssh_failed').length
  const firewallBlocks = events.filter((event) => event.category === 'firewall_block').length
  const sudoAudit = events.filter((event) =>
    ['sudo', 'audit_event', 'user_change', 'fim_change'].includes(event.category),
  ).length

  const logsFiltersActive =
    search !== '' || hostFilter !== 'all' || sourceFilter !== 'all' || severityFilter !== 'all'

  const resetLogFilters = () => {
    setSearchInput('')
    setSearch('')
    setHostFilter('all')
    setSourceFilter('all')
    setSeverityFilter('all')
  }

  const hostOptions = useMemo(
    () => [
      { value: 'all', label: 'All hosts' },
      ...hosts.map((host) => ({ value: host.id, label: host.hostname })),
    ],
    [hosts],
  )

  const fimHostOptions = useMemo(
    () => [
      { value: 'all', label: 'All hosts' },
      ...(fimData?.hosts ?? []).map((host) => ({ value: host.host_id, label: host.hostname })),
    ],
    [fimData],
  )

  const fimEntries = useMemo(() => {
    const query = fimPathQuery.trim().toLowerCase()
    return (fimData?.entries ?? []).filter((entry) => {
      if (fimHostFilter !== 'all' && entry.host_id !== fimHostFilter) return false
      if (fimStatusFilter === 'issues' && entry.status !== 'alert' && entry.status !== 'modified') return false
      if (fimStatusFilter === 'verified' && entry.status !== 'verified') return false
      if (fimStatusFilter === 'missing' && entry.status !== 'missing') return false
      if (query && !entry.path.toLowerCase().includes(query)) return false
      return true
    })
  }, [fimData, fimHostFilter, fimStatusFilter, fimPathQuery])

  const summary = fimData?.summary
  const driftTotal = summary ? summary.changed_files + summary.alert_files : 0
  const recentChanges = fimData?.recent_changes ?? []
  const fimFiltersActive = fimHostFilter !== 'all' || fimStatusFilter !== 'all' || fimPathQuery.trim() !== ''

  const resetFimFilters = () => {
    setFimHostFilter('all')
    setFimStatusFilter('all')
    setFimPathQuery('')
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">
          Security Logs &amp; File Integrity
        </h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Partitioned event archive for auth, audit, and firewall telemetry, plus read-only SHA-256 file integrity
          checks across the fleet.
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {stats ? (
          <div className="flex min-h-8 flex-wrap items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1">
            <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text)]">
              <Database className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
              {driverLabel(stats.driver)}
            </span>
            <span className="text-[var(--text-muted)]" aria-hidden="true">
              ·
            </span>
            <span className="text-[11px] tabular-nums text-[var(--text-secondary)]">
              {stats.partition_count} {stats.partition_count === 1 ? 'partition' : 'partitions'}
            </span>
            <span className="text-[var(--text-muted)]" aria-hidden="true">
              ·
            </span>
            <span className="text-[11px] tabular-nums text-[var(--text-secondary)]">
              {formatBytes(stats.disk_bytes)}
            </span>
          </div>
        ) : null}
        <button
          type="button"
          onClick={refresh}
          disabled={logsLoading || fimLoading}
          className={TOOLBAR_BUTTON}
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${logsLoading || fimLoading ? 'animate-spin' : ''}`}
            strokeWidth={1.75}
            aria-hidden="true"
          />
          Refresh
        </button>
      </div>
    </div>
  )

  const errorBanner = (message: string | null): JSX.Element | null =>
    message ? (
      <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
        <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
        <span className="min-w-0 flex-1 truncate">{message}</span>
        <button type="button" onClick={refresh} className="font-medium underline-offset-2 hover:underline">
          Retry
        </button>
      </div>
    ) : null

  const logsPanel = (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Events"
          value={(logsFiltersActive ? totalEvents : (stats?.total_events ?? totalEvents)).toLocaleString()}
          subtitle={`${events.length.toLocaleString()} shown in this view`}
          icon={<Activity className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
        <KpiCard
          label="Auth & SSH Failures"
          value={String(authFailures)}
          subtitle="Failed authentication attempts"
          tone={authFailures > 0 ? 'text-rose-600 dark:text-rose-400' : undefined}
          icon={<KeyRound className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
        <KpiCard
          label="Firewall Blocks"
          value={String(firewallBlocks)}
          subtitle="Denied inbound and outbound traffic"
          tone={firewallBlocks > 0 ? 'text-amber-600 dark:text-amber-400' : undefined}
          icon={<ShieldX className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
        <KpiCard
          label="Sudo & Audit"
          value={String(sudoAudit)}
          subtitle="Privilege, user, and integrity changes"
          icon={<ScrollText className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5">
        <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <input
            value={searchInput}
            onChange={(inputEvent) => setSearchInput(inputEvent.target.value)}
            placeholder="Search message, actor, IP, process…"
            aria-label="Search security logs"
            className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15"
          />
        </div>

        <div className="flex items-center gap-1.5">
          <Server className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} aria-hidden="true" />
          <div className="w-[168px]">
            <UiSelect
              aria-label="Filter by host"
              value={hostFilter}
              onValueChange={setHostFilter}
              options={hostOptions}
            />
          </div>
        </div>

        <div className="w-[150px]">
          <UiSelect
            aria-label="Filter by source"
            value={sourceFilter}
            onValueChange={setSourceFilter}
            options={SOURCE_OPTIONS}
          />
        </div>

        <div className="w-[156px]">
          <UiSelect
            aria-label="Filter by severity"
            value={severityFilter}
            onValueChange={(value) => setSeverityFilter(value as Severity | 'all')}
            options={SEVERITY_OPTIONS}
          />
        </div>

        {logsFiltersActive ? (
          <button
            type="button"
            onClick={resetLogFilters}
            className="h-9 rounded-lg px-2 text-[11.5px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
          >
            Clear
          </button>
        ) : null}
      </div>

      <section className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${logsLoading ? 'opacity-60' : ''}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Event Stream</h3>
              <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                {events.length} of {totalEvents.toLocaleString()}
              </span>
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              Newest first. Select a row to inspect structured event detail.
            </p>
          </div>
          {stats?.oldest_timestamp ? (
            <p className="text-[10.5px] text-[var(--text-muted)]">
              Retained since {absoluteTime(stats.oldest_timestamp)}
            </p>
          ) : null}
        </div>

        {events.length === 0 ? (
          <div className="p-4">
            {logsLoading ? (
              <div className="space-y-2" aria-hidden="true">
                {Array.from({ length: 6 }).map((_, index) => (
                  <div key={index} className="h-11 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
                ))}
              </div>
            ) : logsError ? (
              <p className="text-center text-[11.5px] text-[var(--text-muted)]">
                Unable to load events. Use Retry above.
              </p>
            ) : (
              <EmptyState
                icon={<ScrollText className="h-5 w-5" strokeWidth={1.75} />}
                title={logsFiltersActive ? 'No events match these filters' : 'No security events archived'}
                description={
                  logsFiltersActive
                    ? 'Try widening the host, source, or severity filters, or clear the search.'
                    : 'Log collection is enabled by the agent. Events appear here once hosts report auth, audit, or firewall activity.'
                }
                action={
                  logsFiltersActive ? (
                    <button type="button" onClick={resetLogFilters} className={TOOLBAR_BUTTON}>
                      Clear filters
                    </button>
                  ) : undefined
                }
              />
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <LogsTable
              events={events}
              expandedId={expandedId}
              onToggle={(id) => setExpandedId((current) => (current === id ? null : id))}
              onNavigateHost={onNavigateHost}
            />
          </div>
        )}
      </section>
    </div>
  )

  const fimPanel = (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <KpiCard
          label="Monitored Files"
          value={(summary?.monitored_files ?? 0).toLocaleString()}
          subtitle={`Across ${summary?.total_hosts ?? 0} ${summary?.total_hosts === 1 ? 'host' : 'hosts'}`}
          icon={<FileSearch className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
        <KpiCard
          label="Verified"
          value={(summary?.verified_files ?? 0).toLocaleString()}
          subtitle="SHA-256 matches the recorded baseline"
          tone="text-emerald-600 dark:text-emerald-400"
          icon={<ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
        <KpiCard
          label="Drift & Alerts"
          value={driftTotal.toLocaleString()}
          subtitle={`${summary?.changed_files ?? 0} changed · ${summary?.alert_files ?? 0} alerting`}
          tone={driftTotal > 0 ? 'text-rose-600 dark:text-rose-400' : undefined}
          icon={<ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />}
        />
      </div>

      {recentChanges.length > 0 ? (
        <section className="overflow-hidden rounded-xl border border-amber-500/25 bg-amber-500/[0.04]">
          <div className="flex flex-wrap items-center gap-2 border-b border-amber-500/15 px-4 py-3">
            <ShieldAlert className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" strokeWidth={1.75} />
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Recent FIM Changes</h3>
            <span className="rounded-full border border-[var(--border)] bg-[var(--surface)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
              {recentChanges.length}
            </span>
          </div>
          <ul className="divide-y divide-amber-500/10">
            {recentChanges.map((change) => (
              <li key={change.id} className="flex flex-wrap items-start gap-2 px-4 py-2.5">
                <SeverityBadge severity={change.severity} />
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[12px] font-medium text-[var(--text)]" title={change.title}>
                    {change.title}
                  </p>
                  <p className="mt-0.5 line-clamp-1 text-[11px] text-[var(--text-secondary)]" title={change.detail}>
                    {change.detail}
                  </p>
                  <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[10.5px] text-[var(--text-muted)]">
                    <span className="font-mono">{change.hostname}</span>
                    <span aria-hidden="true">·</span>
                    <span>{relativeTime(change.created_at)}</span>
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5">
        <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <input
            value={fimPathQuery}
            onChange={(inputEvent) => setFimPathQuery(inputEvent.target.value)}
            placeholder="Filter by file path…"
            aria-label="Filter monitored files"
            className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15"
          />
        </div>

        <div className="w-[176px]">
          <UiSelect
            aria-label="Filter monitored files by host"
            value={fimHostFilter}
            onValueChange={setFimHostFilter}
            options={fimHostOptions}
          />
        </div>

        <div className="inline-flex flex-wrap rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
          {STATUS_FILTERS.map((option) => {
            const active = fimStatusFilter === option.value
            return (
              <button
                key={option.value}
                type="button"
                onClick={() => setFimStatusFilter(option.value)}
                aria-pressed={active}
                className={[
                  'rounded-md px-2.5 py-[5px] text-[11.5px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                  active
                    ? 'border border-[var(--border)] bg-[var(--surface)] text-[var(--text)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text)]',
                ].join(' ')}
              >
                {option.label}
              </button>
            )
          })}
        </div>

        {fimFiltersActive ? (
          <button
            type="button"
            onClick={resetFimFilters}
            className="h-9 rounded-lg px-2 text-[11.5px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
          >
            Clear
          </button>
        ) : null}
      </div>

      <section className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${fimLoading ? 'opacity-60' : ''}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Monitored Files</h3>
              <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                {fimEntries.length} of {(fimData?.entries ?? []).length}
              </span>
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              Read-only SHA-256 baselines for critical system, auth, and audit paths.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-[var(--text-muted)]">
            {(['verified', 'modified', 'alert', 'missing'] as const).map((status) => (
              <span key={status} className="inline-flex items-center gap-1">
                <span className={`h-1.5 w-1.5 rounded-full ${status === 'verified' ? 'bg-emerald-500' : status === 'modified' ? 'bg-amber-500' : status === 'alert' ? 'bg-rose-500' : 'bg-zinc-400'}`} aria-hidden="true" />
                {FIM_STATUS_LABELS[status]}
              </span>
            ))}
          </div>
        </div>

        {fimEntries.length === 0 ? (
          <div className="p-4">
            {fimLoading ? (
              <div className="space-y-2" aria-hidden="true">
                {Array.from({ length: 6 }).map((_, index) => (
                  <div key={index} className="h-11 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
                ))}
              </div>
            ) : fimError ? (
              <p className="text-center text-[11.5px] text-[var(--text-muted)]">
                Unable to load file integrity status. Use Retry above.
              </p>
            ) : (
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
                title={fimFiltersActive ? 'No monitored files match these filters' : 'No file integrity baselines yet'}
                description={
                  fimFiltersActive
                    ? 'Clear the host, status, or path filters to see every monitored file.'
                    : 'The agent records SHA-256 baselines on its next snapshot. Monitored files then appear here.'
                }
                action={
                  fimFiltersActive ? (
                    <button type="button" onClick={resetFimFilters} className={TOOLBAR_BUTTON}>
                      Clear filters
                    </button>
                  ) : undefined
                }
              />
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[1040px] border-collapse text-left">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  <th className="px-3 py-2 font-semibold">Host</th>
                  <th className="px-3 py-2 font-semibold">Path</th>
                  <th className="px-3 py-2 font-semibold">SHA-256</th>
                  <th className="px-3 py-2 font-semibold">Mode &amp; Owner</th>
                  <th className="px-3 py-2 font-semibold">Size</th>
                  <th className="px-3 py-2 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {fimEntries.map((entry) => (
                  <FimRow
                    key={`${entry.host_id}-${entry.path}`}
                    entry={entry}
                    onNavigateHost={onNavigateHost}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )

  return (
    <div className="space-y-5">
      {header}

      {errorBanner(tab === 'logs' ? logsError : fimError)}

      {logsLoading && !logData && fimLoading && !fimData ? (
        <PageSkeleton />
      ) : (
        <UiTabs value={tab} onValueChange={(value) => setTab(value === 'fim' ? 'fim' : 'logs')}>
          <UiTabsList aria-label="Security logs and file integrity">
            <UiTabsTrigger value="logs">
              Security Logs
              <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] tabular-nums text-[var(--text-muted)]">
                {totalEvents.toLocaleString()}
              </span>
            </UiTabsTrigger>
            <UiTabsTrigger value="fim">
              File Integrity (FIM)
              <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] tabular-nums text-[var(--text-muted)]">
                {(summary?.monitored_files ?? 0).toLocaleString()}
              </span>
            </UiTabsTrigger>
          </UiTabsList>

          <UiTabsPanel value="logs" className="mt-4">
            {logsPanel}
          </UiTabsPanel>
          <UiTabsPanel value="fim" className="mt-4">
            {fimPanel}
          </UiTabsPanel>
        </UiTabs>
      )}
    </div>
  )
}

function FimRow({
  entry,
  onNavigateHost,
}: {
  entry: FIMFileStatus
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  const shortHash = entry.sha256 ? entry.sha256.slice(0, 12) : ''
  const modeOwner = `${entry.mode ?? '—'} · ${entry.uid}:${entry.gid}`

  return (
    <tr className="transition-colors hover:bg-[var(--surface-hover)]">
      <td className="px-3 py-2.5 align-top">
        <button
          type="button"
          onClick={() => onNavigateHost(entry.host_id)}
          className="inline-flex max-w-[180px] items-center gap-1 text-[12.5px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
        >
          <span className="truncate">{entry.hostname}</span>
          <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} aria-hidden="true" />
        </button>
        {entry.last_change ? (
          <p className="mt-0.5 text-[10px] text-[var(--text-muted)]">{formatFIMChange(entry.last_change)}</p>
        ) : null}
      </td>

      <td className="px-3 py-2.5 align-top">
        <p className="max-w-[340px] truncate font-mono text-[11px] text-[var(--text)]" title={entry.path}>
          {entry.path}
        </p>
        {!entry.exists && entry.missing_reason ? (
          <p className="mt-0.5 max-w-[340px] truncate text-[10px] text-[var(--text-muted)]" title={entry.missing_reason}>
            {entry.missing_reason}
          </p>
        ) : null}
      </td>

      <td className="px-3 py-2.5 align-top">
        {entry.sha256 ? (
          <div className="flex items-center gap-1.5">
            <span className="font-mono text-[10.5px] text-[var(--text-secondary)]" title={entry.sha256}>
              {shortHash}
            </span>
            <CopyButton text={entry.sha256} />
          </div>
        ) : (
          <span className="text-[11px] text-[var(--text-muted)]">—</span>
        )}
      </td>

      <td className="px-3 py-2.5 align-top">
        <span className="whitespace-nowrap font-mono text-[11px] text-[var(--text-secondary)]">{modeOwner}</span>
      </td>

      <td className="px-3 py-2.5 align-top">
        <span className="whitespace-nowrap text-[11px] tabular-nums text-[var(--text-secondary)]">
          {formatBytes(entry.size)}
        </span>
      </td>

      <td className="px-3 py-2.5 align-top">
        <FimStatusPill status={entry.status} />
      </td>
    </tr>
  )
}
