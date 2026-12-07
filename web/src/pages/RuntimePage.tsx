import { useEffect, useMemo, useState, type JSX, type ReactNode } from 'react'
import {
  Activity,
  AlertCircle,
  ArrowUpRight,
  ChevronRight,
  Crosshair,
  Cpu,
  Database,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import type {
  RuntimeEvent,
  RuntimeEventsResponse,
  RuntimeHostSensorSummary,
  RuntimeSummaryResponse,
  Severity,
} from '../lib/types'
import { formatBytes, relativeTime } from '../lib/utils'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { CopyButton } from '../components/CopyButton'
import { EmptyState } from '../components/EmptyState'
import { UiSelect } from '../components/ui/Select'

const TOOLBAR_BUTTON =
  'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30'

const DRIVER_LABELS: Record<string, string> = {
  parquet: 'Parquet Archive',
  s3_parquet: 'S3 Parquet',
  clickhouse: 'ClickHouse',
}

const KIND_OPTIONS = [
  { value: 'all', label: 'All kinds' },
  { value: 'exec', label: 'Exec' },
  { value: 'net_connect', label: 'Net Connect' },
  { value: 'file_open', label: 'File Open' },
  { value: 'priv_esc', label: 'Priv Esc' },
]

const SEVERITY_OPTIONS = [
  { value: 'all', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
]

const MODE_META: Record<string, { label: string; tone: string }> = {
  core_ebpf: {
    label: 'CO-RE eBPF',
    tone: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
  },
  disabled: {
    label: 'Disabled',
    tone: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
  },
  unavailable: {
    label: 'Unavailable',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
  },
  unsupported_os: {
    label: 'Unsupported OS',
    tone: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
  },
}

const KIND_LABELS: Record<string, string> = {
  exec: 'Process exec',
  net_connect: 'Network connect',
  file_open: 'File open',
  priv_esc: 'Privilege escalation',
}

function humanize(value: string): string {
  const words = value.replace(/_/g, ' ').trim()
  if (!words) return 'Unknown'
  return words.charAt(0).toUpperCase() + words.slice(1)
}

function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? humanize(kind)
}

function driverLabel(driver: string): string {
  return DRIVER_LABELS[driver] ?? humanize(driver)
}

function modeMeta(mode: string): { label: string; tone: string } {
  return MODE_META[mode] ?? { label: humanize(mode), tone: 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]' }
}

function probeLabel(probe: string): string {
  const parts = probe.split(/[:/]/)
  return parts[parts.length - 1] || probe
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

function ModePill({ sensor }: { sensor: RuntimeHostSensorSummary['sensor'] }): JSX.Element {
  const meta = modeMeta(sensor.mode)
  return (
    <div className="min-w-0">
      <span
        className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium leading-5 ${meta.tone}`}
      >
        <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
        {meta.label}
      </span>
      {!sensor.active && sensor.reason ? (
        <p className="mt-1 max-w-[210px] truncate text-[10px] text-[var(--text-muted)]" title={sensor.reason}>
          {sensor.reason}
        </p>
      ) : null}
    </div>
  )
}

function DetailItem({
  label,
  value,
  mono,
  copy,
}: {
  label: string
  value: string
  mono?: boolean
  copy?: boolean
}): JSX.Element {
  return (
    <div className="min-w-0">
      <dt className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">{label}</dt>
      <dd
        className={`mt-0.5 flex items-start gap-1.5 break-words text-[11.5px] text-[var(--text-secondary)] ${mono ? 'font-mono text-[11px]' : ''}`}
        title={value}
      >
        <span className="min-w-0 break-words">{value}</span>
        {copy ? <CopyButton text={value} /> : null}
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

function FleetSensorRow({
  row,
  onNavigateHost,
}: {
  row: RuntimeHostSensorSummary
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  const probes = row.sensor.probes_attached ?? []
  const shownProbes = probes.slice(0, 4)
  const hiddenProbes = probes.length - shownProbes.length
  const dropped = row.sensor.events_dropped

  return (
    <tr className="transition-colors hover:bg-[var(--surface-hover)]">
      <td className="px-3 py-2.5 align-top">
        <button
          type="button"
          onClick={() => onNavigateHost(row.host_id)}
          className="inline-flex max-w-[180px] items-center gap-1 text-[12.5px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
        >
          <span className="truncate">{row.hostname}</span>
          <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} aria-hidden="true" />
        </button>
        <div className="mt-1">
          <StatusBadge status={row.host_status} />
        </div>
      </td>

      <td className="px-3 py-2.5 align-top">
        <ModePill sensor={row.sensor} />
      </td>

      <td className="px-3 py-2.5 align-top">
        <p className="whitespace-nowrap font-mono text-[11px] text-[var(--text-secondary)]" title={row.kernel}>
          {row.kernel || '—'}
        </p>
        <div className="mt-1">
          {row.sensor.btf_available ? (
            <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-[1px] font-mono text-[10px] font-medium leading-5 text-emerald-600 dark:text-emerald-300">
              BTF
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded border border-zinc-500/30 bg-zinc-500/10 px-1.5 py-[1px] font-mono text-[10px] font-medium leading-5 text-zinc-600 dark:text-zinc-300">
              No BTF
            </span>
          )}
        </div>
      </td>

      <td className="px-3 py-2.5 align-top">
        {shownProbes.length > 0 ? (
          <div className="flex max-w-[240px] flex-wrap items-center gap-1">
            {shownProbes.map((probe) => (
              <span
                key={probe}
                className="inline-flex max-w-full items-center rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[10px] leading-5 text-[var(--text-secondary)]"
                title={probe}
              >
                <span className="truncate">{probeLabel(probe)}</span>
              </span>
            ))}
            {hiddenProbes > 0 ? (
              <span className="text-[10px] tabular-nums text-[var(--text-muted)]">+{hiddenProbes}</span>
            ) : null}
          </div>
        ) : (
          <span className="text-[11px] text-[var(--text-muted)]">—</span>
        )}
      </td>

      <td className="px-3 py-2.5 align-top">
        <p className="whitespace-nowrap text-[11.5px] tabular-nums text-[var(--text-secondary)]">
          <span className="text-[var(--text)]">{row.sensor.events_captured.toLocaleString()}</span>
          <span className="px-1 text-[var(--text-muted)]">/</span>
          <span className={dropped > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-[var(--text-muted)]'}>
            {dropped.toLocaleString()}
          </span>
        </p>
      </td>

      <td className="px-3 py-2.5 align-top">
        <span
          className={`text-[12px] font-semibold tabular-nums ${row.open_detections > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-[var(--text-secondary)]'}`}
        >
          {row.open_detections.toLocaleString()}
        </span>
      </td>
    </tr>
  )
}

function RuntimeEventRow({
  event,
  open,
  onToggle,
  onNavigateHost,
}: {
  event: RuntimeEvent
  open: boolean
  onToggle: (id: string) => void
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  const contextBits: string[] = []
  if (event.file_path) contextBits.push(event.file_path)
  if (event.dest_ip) contextBits.push(`${event.dest_ip}${event.dest_port ? `:${event.dest_port}` : ''}`)
  if (event.args) contextBits.push(event.args)
  const contextText = contextBits.join(' · ')
  const destination = event.dest_ip ? `${event.dest_ip}:${event.dest_port ?? '—'}` : 'Not applicable'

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
            aria-controls={`runtime-detail-${event.id}`}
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
          <SeverityBadge severity={event.severity} />
        </td>

        <td className="px-3 py-2.5 align-top">
          <div className="max-w-[240px]">
            {event.rule_title ? (
              <p className="line-clamp-1 text-[12px] font-medium text-[var(--text)]" title={event.rule_title}>
                {event.rule_title}
              </p>
            ) : (
              <p className="text-[12px] text-[var(--text-secondary)]">{kindLabel(event.kind)}</p>
            )}
            {event.mitre_technique ? (
              <span className="mt-1 inline-flex items-center rounded border border-violet-500/30 bg-violet-500/10 px-1.5 py-[1px] font-mono text-[10px] font-medium leading-5 text-violet-600 dark:text-violet-300">
                {event.mitre_technique}
              </span>
            ) : null}
          </div>
        </td>

        <td className="px-3 py-2.5 align-top">
          <div className="max-w-[300px]">
            <p className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11.5px]">
              <span className="font-mono text-[var(--text)]">{event.comm || '—'}</span>
              <span className="tabular-nums text-[var(--text-muted)]">pid:{event.pid}</span>
              <span className="tabular-nums text-[var(--text-muted)]">uid:{event.uid}</span>
              {event.container_id ? (
                <span
                  className="inline-flex max-w-[140px] items-center rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[9.5px] leading-5 text-[var(--text-secondary)]"
                  title={event.container_id}
                >
                  <span className="truncate">{event.container_id.slice(0, 12)}</span>
                </span>
              ) : null}
            </p>
            {contextText ? (
              <p className="mt-0.5 line-clamp-1 font-mono text-[10.5px] text-[var(--text-muted)]" title={contextText}>
                {contextText}
              </p>
            ) : null}
          </div>
        </td>
      </tr>

      {open ? (
        <tr id={`runtime-detail-${event.id}`} className="bg-[var(--bg-subtle)]">
          <td colSpan={6} className="px-4 py-3.5">
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <DetailItem label="Event ID" value={event.id} mono copy />
              <DetailItem label="Rule ID" value={event.rule_id || '—'} mono />
              <DetailItem label="MITRE Technique" value={event.mitre_technique || '—'} mono />
              <DetailItem label="Kind" value={kindLabel(event.kind)} />
              <DetailItem label="PID / PPID / UID" value={`${event.pid} / ${event.ppid} / ${event.uid}`} mono />
              <DetailItem label="Sensor Mode" value={event.sensor_mode || '—'} mono />
              <DetailItem label="Executable" value={event.exe || '—'} mono copy={Boolean(event.exe)} />
              <DetailItem label="Command Args" value={event.args || '—'} mono />
              <DetailItem label="File Path" value={event.file_path || '—'} mono copy={Boolean(event.file_path)} />
              <DetailItem label="Destination" value={destination} mono />
              <DetailItem label="Container ID" value={event.container_id || 'Not containerized'} mono />
              <DetailItem label="Timestamp (ISO)" value={event.timestamp} mono />
            </dl>
          </td>
        </tr>
      ) : null}
    </>
  )
}

export function RuntimePage({
  onNavigateHost,
  refreshKey,
}: {
  onNavigateHost: (hostId: string) => void
  refreshKey: number
}): JSX.Element {
  const [summary, setSummary] = useState<RuntimeSummaryResponse | null>(null)
  const [summaryLoading, setSummaryLoading] = useState(true)
  const [summaryError, setSummaryError] = useState<string | null>(null)

  const [eventsData, setEventsData] = useState<RuntimeEventsResponse | null>(null)
  const [eventsLoading, setEventsLoading] = useState(true)
  const [eventsError, setEventsError] = useState<string | null>(null)

  const [reloadToken, setReloadToken] = useState(0)

  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [hostFilter, setHostFilter] = useState('all')
  const [kindFilter, setKindFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [ruleFilter, setRuleFilter] = useState('')
  const [expandedId, setExpandedId] = useState<string | null>(null)

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchInput.trim()), 250)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  useEffect(() => {
    let cancelled = false
    setSummaryLoading(true)
    api
      .runtimeSummary()
      .then((result) => {
        if (cancelled) return
        setSummary(result)
        setSummaryError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setSummaryError(err instanceof Error ? err.message : 'Unable to load runtime sensor summary.')
      })
      .finally(() => {
        if (!cancelled) setSummaryLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  useEffect(() => {
    let cancelled = false
    setEventsLoading(true)
    api
      .runtimeEvents({
        host_id: hostFilter === 'all' ? undefined : hostFilter,
        kind: kindFilter === 'all' ? undefined : kindFilter,
        severity: severityFilter === 'all' ? undefined : severityFilter,
        rule_id: ruleFilter || undefined,
        q: search || undefined,
        limit: 200,
      })
      .then((result) => {
        if (cancelled) return
        setEventsData(result)
        setEventsError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setEventsError(err instanceof Error ? err.message : 'Unable to load runtime events.')
      })
      .finally(() => {
        if (!cancelled) setEventsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [hostFilter, kindFilter, severityFilter, ruleFilter, search, refreshKey, reloadToken])

  const refresh = () => setReloadToken((token) => token + 1)

  const events = eventsData?.events ?? []
  const totalEvents = eventsData?.total ?? 0
  const eventsStats = eventsData?.stats

  const filtersActive =
    search !== '' || hostFilter !== 'all' || kindFilter !== 'all' || severityFilter !== 'all' || ruleFilter !== ''

  const resetFilters = () => {
    setSearchInput('')
    setSearch('')
    setHostFilter('all')
    setKindFilter('all')
    setSeverityFilter('all')
    setRuleFilter('')
  }

  const hostOptions = useMemo(
    () => [
      { value: 'all', label: 'All hosts' },
      ...(summary?.hosts ?? []).map((host) => ({ value: host.host_id, label: host.hostname })),
    ],
    [summary],
  )

  const activeRule = summary?.mitre_breakdown.find((item) => item.rule_id === ruleFilter)

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Runtime Detection (eBPF)</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Linux CO-RE eBPF kernel tracepoint telemetry across the fleet, with live process, network, file, and
          privilege-escalation detections mapped to MITRE ATT&amp;CK.
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <div
          className={`flex min-h-8 items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11.5px] font-medium ${
            (summary?.active_sensors ?? 0) > 0
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
              : 'border-[var(--border)] bg-[var(--surface)] text-[var(--text-secondary)]'
          }`}
        >
          <Radar className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
          {summary ? `${summary.active_sensors}/${summary.total_hosts} CO-RE eBPF Active` : 'CO-RE eBPF'}
        </div>
        <div className="flex min-h-8 items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 text-[11.5px] text-[var(--text)]">
          <Database className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} aria-hidden="true" />
          {driverLabel(summary?.log_driver || eventsStats?.driver || 'parquet')}
        </div>
        <button type="button" onClick={refresh} disabled={summaryLoading || eventsLoading} className={TOOLBAR_BUTTON}>
          <RefreshCw
            className={`h-3.5 w-3.5 ${summaryLoading || eventsLoading ? 'animate-spin' : ''}`}
            strokeWidth={1.75}
            aria-hidden="true"
          />
          Refresh
        </button>
      </div>
    </div>
  )

  const errorMessage = summaryError ?? eventsError
  const errorBanner = errorMessage ? (
    <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
      <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
      <span className="min-w-0 flex-1 truncate">{errorMessage}</span>
      <button type="button" onClick={refresh} className="font-medium underline-offset-2 hover:underline">
        Retry
      </button>
    </div>
  ) : null

  return (
    <div className="space-y-5">
      {header}
      {errorBanner}

      {summaryLoading && !summary ? (
        <PageSkeleton />
      ) : (
        <div className="space-y-4">
          {summary ? (
          <>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <KpiCard
                label="Active eBPF Sensors"
                value={`${summary.active_sensors}/${summary.total_hosts}`}
                subtitle={`${summary.hosts.filter((host) => host.sensor.btf_available).length} hosts BTF-ready · CO-RE probes attached`}
                tone={summary.active_sensors > 0 ? 'text-emerald-600 dark:text-emerald-400' : undefined}
                icon={<Cpu className="h-3.5 w-3.5" strokeWidth={1.75} />}
              />
              <KpiCard
                label="High / Crit Detections"
                value={String(summary.severity_counts.critical + summary.severity_counts.high)}
                subtitle={`${summary.severity_counts.critical} critical · ${summary.severity_counts.high} high`}
                tone={
                  summary.severity_counts.critical + summary.severity_counts.high > 0
                    ? 'text-rose-600 dark:text-rose-400'
                    : undefined
                }
                icon={<ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />}
              />
              <KpiCard
                label="MITRE Techniques"
                value={String(summary.mitre_breakdown.length)}
                subtitle={
                  summary.mitre_breakdown.length > 0
                    ? summary.mitre_breakdown
                        .slice(0, 3)
                        .map((item) => item.technique)
                        .join(' · ')
                    : 'No ATT&CK techniques triggered'
                }
                icon={<Crosshair className="h-3.5 w-3.5" strokeWidth={1.75} />}
              />
              <KpiCard
                label="Runtime Events"
                value={summary.total_events.toLocaleString()}
                subtitle={`${driverLabel(eventsStats?.driver || summary.log_driver || 'parquet')}${
                  eventsStats ? ` · ${formatBytes(eventsStats.disk_bytes)} log store` : ''
                }`}
                icon={<Activity className="h-3.5 w-3.5" strokeWidth={1.75} />}
              />
            </div>
  
            {summary.mitre_breakdown.length > 0 ? (
              <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.1em] text-[var(--text-muted)]">
                    <Crosshair className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
                    MITRE ATT&amp;CK
                  </span>
                  {summary.mitre_breakdown.map((item) => {
                    const active = ruleFilter === item.rule_id
                    return (
                      <button
                        key={item.rule_id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setRuleFilter(active ? '' : item.rule_id)}
                        className={[
                          'inline-flex max-w-full items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                          active
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                            : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text)]',
                        ].join(' ')}
                      >
                        <span className="font-mono text-[10.5px]">{item.technique}</span>
                        <span className="text-[var(--text-muted)]" aria-hidden="true">
                          ·
                        </span>
                        <span className="max-w-[220px] truncate">{item.rule_title}</span>
                        <span className="tabular-nums text-[var(--text-muted)]">({item.count})</span>
                      </button>
                    )
                  })}
                </div>
              </section>
            ) : null}
  
            <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Fleet Sensor Status</h3>
                    <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                      {summary.hosts.length}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
                    CO-RE eBPF probe attachment, BTF availability, and event throughput per server.
                  </p>
                </div>
              </div>
  
              {summary.hosts.length === 0 ? (
                <div className="p-4">
                  <EmptyState
                    icon={<Radar className="h-5 w-5" strokeWidth={1.75} />}
                    title="No servers reporting runtime sensors"
                    description="Enroll a Linux server and enable the runtime sensor to stream eBPF telemetry here."
                  />
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[980px] border-collapse text-left">
                    <thead>
                      <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                        <th className="px-3 py-2 font-semibold">Server</th>
                        <th className="px-3 py-2 font-semibold">Sensor Mode</th>
                        <th className="px-3 py-2 font-semibold">Kernel &amp; BTF</th>
                        <th className="px-3 py-2 font-semibold">Attached Probes</th>
                        <th className="px-3 py-2 font-semibold">Captured / Dropped</th>
                        <th className="px-3 py-2 font-semibold">Open Detections</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border)]">
                      {summary.hosts.map((row) => (
                        <FleetSensorRow key={row.host_id} row={row} onNavigateHost={onNavigateHost} />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
          ) : null}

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
                placeholder="Search rule, process, exe, IP…"
                aria-label="Search runtime events"
                className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15"
              />
            </div>

            <div className="flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} aria-hidden="true" />
              <div className="w-[168px]">
                <UiSelect aria-label="Filter by host" value={hostFilter} onValueChange={setHostFilter} options={hostOptions} />
              </div>
            </div>

            <div className="w-[150px]">
              <UiSelect aria-label="Filter by kind" value={kindFilter} onValueChange={setKindFilter} options={KIND_OPTIONS} />
            </div>

            <div className="w-[156px]">
              <UiSelect
                aria-label="Filter by severity"
                value={severityFilter}
                onValueChange={(value) => setSeverityFilter(value as Severity | 'all')}
                options={SEVERITY_OPTIONS}
              />
            </div>

            {ruleFilter ? (
              <button
                type="button"
                onClick={() => setRuleFilter('')}
                className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-600 transition-colors hover:bg-emerald-500/15 dark:text-emerald-300"
              >
                <span className="font-mono text-[10.5px]">{activeRule?.technique ?? ruleFilter}</span>
                {activeRule ? <span className="max-w-[180px] truncate">{activeRule.rule_title}</span> : null}
                <X className="h-3 w-3" strokeWidth={2} aria-hidden="true" />
              </button>
            ) : null}

            {filtersActive ? (
              <button
                type="button"
                onClick={resetFilters}
                className="h-9 rounded-lg px-2 text-[11.5px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
              >
                Reset
              </button>
            ) : null}
          </div>

          <section
            className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${eventsLoading ? 'opacity-60' : ''}`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
                    Runtime Detections &amp; Telemetry
                  </h3>
                  <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                    {events.length} of {totalEvents.toLocaleString()}
                  </span>
                </div>
                <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
                  Newest first. Select a row to inspect kernel event context and detection detail.
                </p>
              </div>
              {eventsStats?.oldest_timestamp ? (
                <p className="text-[10.5px] text-[var(--text-muted)]">
                  Archive since {absoluteTime(eventsStats.oldest_timestamp)}
                </p>
              ) : null}
            </div>

            {events.length === 0 ? (
              <div className="p-4">
                {eventsLoading ? (
                  <div className="space-y-2" aria-hidden="true">
                    {Array.from({ length: 6 }).map((_, index) => (
                      <div key={index} className="h-11 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
                    ))}
                  </div>
                ) : eventsError ? (
                  <p className="text-center text-[11.5px] text-[var(--text-muted)]">
                    Unable to load runtime events. Use Retry above.
                  </p>
                ) : (
                  <EmptyState
                    icon={<Radar className="h-5 w-5" strokeWidth={1.75} />}
                    title={filtersActive ? 'No runtime events match these filters' : 'No runtime telemetry captured yet'}
                    description={
                      filtersActive
                        ? 'Try widening the host, kind, or severity filters, or clear the search.'
                        : 'The CO-RE eBPF sensor streams process, network, and file telemetry once it is attached on a Linux server.'
                    }
                    action={
                      filtersActive ? (
                        <button type="button" onClick={resetFilters} className={TOOLBAR_BUTTON}>
                          Clear filters
                        </button>
                      ) : undefined
                    }
                  />
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[1080px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      <th className="w-7 px-2 py-2" aria-hidden="true" />
                      <th className="px-3 py-2 font-semibold">Time</th>
                      <th className="px-3 py-2 font-semibold">Host</th>
                      <th className="px-3 py-2 font-semibold">Severity</th>
                      <th className="px-3 py-2 font-semibold">Rule &amp; MITRE</th>
                      <th className="px-3 py-2 font-semibold">Process &amp; Context</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {events.map((event) => (
                      <RuntimeEventRow
                        key={event.id}
                        event={event}
                        open={expandedId === event.id}
                        onToggle={(id) => setExpandedId((current) => (current === id ? null : id))}
                        onNavigateHost={onNavigateHost}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  )
}
