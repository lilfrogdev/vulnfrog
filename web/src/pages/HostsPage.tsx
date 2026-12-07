import { useCallback, useEffect, useMemo, useState, type JSX } from 'react'
import {
  Activity,
  ChevronDown,
  Clock,
  KeyRound,
  Loader2,
  Plus,
  Search,
  Server,
  ShieldAlert,
  Trash2,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import type { EnrollmentToken, Host, HostStatus, SeverityCounts } from '../lib/types'
import { formatUptime, relativeTime } from '../lib/utils'
import { PostureRing, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

type StatusFilter = 'all' | 'online' | 'offline'

const STATUS_FILTERS: { id: StatusFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'online', label: 'Online' },
  { id: 'offline', label: 'Offline' },
]

const SEVERITY_KEYS: { key: keyof SeverityCounts; label: string; dot: string }[] = [
  { key: 'critical', label: 'C', dot: 'bg-rose-500' },
  { key: 'high', label: 'H', dot: 'bg-orange-500' },
  { key: 'medium', label: 'M', dot: 'bg-amber-500' },
  { key: 'low', label: 'L', dot: 'bg-sky-500' },
  { key: 'info', label: 'I', dot: 'bg-zinc-400' },
]

function absoluteDate(iso?: string | null): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

function tokenState(token: EnrollmentToken): 'active' | 'used' | 'expired' {
  if (token.used_at) return 'used'
  const expires = new Date(token.expires_at).getTime()
  if (!Number.isNaN(expires) && expires < Date.now()) return 'expired'
  return 'active'
}

function StatusPill({ status }: { status: HostStatus }): JSX.Element {
  return <StatusBadge status={status} />
}

function SeverityStrip({ counts }: { counts: SeverityCounts }): JSX.Element {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {SEVERITY_KEYS.map(({ key, dot }) => {
        const value = counts[key] ?? 0
        return (
          <span
            key={key}
            className={`inline-flex items-center gap-1.5 text-[11.5px] tabular-nums ${
              value > 0 ? 'text-[var(--text)]' : 'text-[var(--text-muted)]/70'
            }`}
            title={`${value} ${key}`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${value > 0 ? dot : 'bg-[var(--border-strong)]'}`} aria-hidden="true" />
            {value}
          </span>
        )
      })}
    </div>
  )
}

function HostCard({
  host,
  confirming,
  deleting,
  onOpen,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  host: Host
  confirming: boolean
  deleting: boolean
  onOpen: () => void
  onRequestDelete: () => void
  onCancelDelete: () => void
  onConfirmDelete: () => void
}): JSX.Element {
  const ips = host.ips ?? []
  const visibleIps = ips.slice(0, 3)
  const extraIps = ips.length - visibleIps.length

  return (
    <article
      role="link"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(event) => {
        if (event.target !== event.currentTarget) return
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          onOpen()
        }
      }}
      aria-label={`Open ${host.hostname}`}
      className="group flex cursor-pointer flex-col rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
    >
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusPill status={host.status} />
            {host.status === 'degraded' ? (
              <span className="inline-flex items-center gap-1 text-[10.5px] text-amber-600 dark:text-amber-400">
                <Activity className="h-3 w-3" strokeWidth={2} />
                stale heartbeat
              </span>
            ) : null}
          </div>
          <h3 className="mt-2 truncate text-[15px] font-semibold tracking-[-0.01em] text-[var(--text)]">
            {host.hostname}
          </h3>
          <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">
            {[host.distro, host.distro_version, host.kernel, host.arch].filter(Boolean).join(' · ')}
          </p>
        </div>
        <div className="shrink-0" title={`Posture score ${host.posture_score}`}>
          <PostureRing score={host.posture_score} size={50} />
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {visibleIps.map((ip) => (
          <span
            key={ip}
            className="rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]"
          >
            {ip}
          </span>
        ))}
        {extraIps > 0 ? (
          <span className="rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
            +{extraIps}
          </span>
        ) : null}
        {ips.length === 0 ? <span className="text-[11px] text-[var(--text-muted)]">No addresses reported</span> : null}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-2">
        <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1.5">
          <p className="flex items-center gap-1 text-[9.5px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
            <Activity className="h-2.5 w-2.5" strokeWidth={2} />
            Uptime
          </p>
          <p className="mt-0.5 font-mono text-[11.5px] tabular-nums text-[var(--text)]">{formatUptime(host.uptime_seconds)}</p>
        </div>
        <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1.5">
          <p className="flex items-center gap-1 text-[9.5px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">
            <Clock className="h-2.5 w-2.5" strokeWidth={2} />
            Heartbeat
          </p>
          <p className="mt-0.5 font-mono text-[11.5px] tabular-nums text-[var(--text)]">{relativeTime(host.last_heartbeat_at)}</p>
        </div>
      </div>

      <div className="mt-3 flex items-center justify-between gap-2">
        <SeverityStrip counts={host.finding_counts} />
        <span className="flex items-center gap-1 text-[10.5px] text-[var(--text-muted)]">
          <ShieldAlert className="h-3 w-3" strokeWidth={1.75} />
          {host.finding_counts.critical + host.finding_counts.high + host.finding_counts.medium + host.finding_counts.low + host.finding_counts.info} open
        </span>
      </div>

      <div className="mt-3 flex min-h-[28px] items-center justify-between gap-2 border-t border-[var(--border)] pt-2.5">
        <span className="text-[10.5px] text-[var(--text-muted)]">
          Snapshot {relativeTime(host.last_snapshot_at)}
        </span>
        {confirming ? (
          <span className="flex items-center gap-1.5" onClick={(event) => event.stopPropagation()}>
            <span className="text-[10.5px] font-medium text-[var(--text-secondary)]">Delete host?</span>
            <button
              type="button"
              onClick={onConfirmDelete}
              disabled={deleting}
              className="inline-flex h-6 items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 text-[10.5px] font-medium text-rose-600 transition-colors hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-60 dark:text-rose-300"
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
          <button
            type="button"
            onClick={(event) => {
              event.stopPropagation()
              onRequestDelete()
            }}
            aria-label={`Delete ${host.hostname}`}
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] opacity-0 transition-all hover:bg-rose-500/10 hover:text-rose-600 focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/30 group-hover:opacity-100 dark:hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
          </button>
        )}
      </div>
    </article>
  )
}

function TokenPill({ state }: { state: 'active' | 'used' | 'expired' }): JSX.Element {
  const tone =
    state === 'active'
      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
      : state === 'used'
        ? 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300'
        : 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300'
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10px] font-medium capitalize leading-5 ${tone}`}>
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          state === 'active' ? 'bg-emerald-500' : state === 'used' ? 'bg-zinc-400' : 'bg-amber-500'
        }`}
        aria-hidden="true"
      />
      {state}
    </span>
  )
}

export function HostsPage({
  onNavigateHost,
  onEnrollClick,
  refreshKey,
}: {
  onNavigateHost: (hostId: string) => void
  onEnrollClick: () => void
  refreshKey: number
}): JSX.Element {
  const [hosts, setHosts] = useState<Host[]>([])
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [loading, setLoading] = useState(true)
  const [tokensLoading, setTokensLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [tokensOpen, setTokensOpen] = useState(true)
  const [tokenFilter, setTokenFilter] = useState<'all' | 'active' | 'used' | 'expired'>('all')
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)

  const loadHosts = useCallback(async () => {
    setLoadError(null)
    try {
      const { hosts: next } = await api.listHosts()
      setHosts(next)
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load hosts.')
    } finally {
      setLoading(false)
    }
  }, [])

  const loadTokens = useCallback(async () => {
    try {
      const { tokens: next } = await api.listEnrollmentTokens()
      setTokens(next)
    } catch {
      setTokens([])
    } finally {
      setTokensLoading(false)
    }
  }, [])

  useEffect(() => {
    setLoading(true)
    setTokensLoading(true)
    void loadHosts()
    void loadTokens()
  }, [loadHosts, loadTokens, refreshKey])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4500)
    return () => window.clearTimeout(timer)
  }, [notice])

  const counts = useMemo(() => {
    const online = hosts.filter((host) => host.status === 'online').length
    const offline = hosts.filter((host) => host.status === 'offline').length
    const degraded = hosts.filter((host) => host.status === 'degraded').length
    const avgPosture =
      hosts.length > 0 ? Math.round(hosts.reduce((sum, host) => sum + host.posture_score, 0) / hosts.length) : 0
    return { online, offline, degraded, avgPosture }
  }, [hosts])

  const filteredHosts = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const matches = hosts.filter((host) => {
      if (statusFilter === 'online' && host.status !== 'online') return false
      if (statusFilter === 'offline' && host.status !== 'offline') return false
      if (!needle) return true
      const haystack = [
        host.hostname,
        host.os,
        host.distro,
        host.distro_version,
        host.kernel,
        host.arch,
        host.agent_version,
        ...(host.ips ?? []),
        ...Object.values(host.tags ?? {}),
      ]
        .join(' ')
        .toLowerCase()
      return haystack.includes(needle)
    })
    const rank: Record<HostStatus, number> = { online: 0, degraded: 1, offline: 2 }
    return matches.sort((a, b) => {
      if (a.status !== b.status) return rank[a.status] - rank[b.status]
      return a.hostname.localeCompare(b.hostname)
    })
  }, [hosts, query, statusFilter])

  const tokenCounts = useMemo(() => {
    return tokens.reduce(
      (acc, token) => {
        acc[tokenState(token)] += 1
        return acc
      },
      { active: 0, used: 0, expired: 0 },
    )
  }, [tokens])

  const filteredTokens = useMemo(() => {
    const matches = tokenFilter === 'all' ? tokens : tokens.filter((token) => tokenState(token) === tokenFilter)
    return [...matches].sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
  }, [tokenFilter, tokens])

  const handleDelete = async (host: Host) => {
    setDeletingId(host.id)
    try {
      await api.deleteHost(host.id)
      setHosts((current) => current.filter((item) => item.id !== host.id))
      setConfirmDelete(null)
      setNotice({ tone: 'success', text: `${host.hostname} removed from the workspace.` })
    } catch (err) {
      setNotice({ tone: 'error', text: err instanceof Error ? err.message : 'Unable to delete host.' })
    } finally {
      setDeletingId(null)
    }
  }

  const tokenFilterCounts: Record<'all' | 'active' | 'used' | 'expired', number> = {
    all: tokens.length,
    active: tokenCounts.active,
    used: tokenCounts.used,
    expired: tokenCounts.expired,
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Hosts</h2>
          <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
            {hosts.length} enrolled · {counts.online} online
            {counts.degraded > 0 ? ` · ${counts.degraded} degraded` : ''} · {counts.offline} offline
          </p>
        </div>
        <button
          type="button"
          onClick={onEnrollClick}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 self-start rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400 sm:self-auto"
        >
          <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
          Enroll Host
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[
          { label: 'Hosts', value: hosts.length, icon: Server, tone: 'text-[var(--text)]' },
          { label: 'Online', value: counts.online, icon: Wifi, tone: 'text-emerald-600 dark:text-emerald-400' },
          { label: 'Offline', value: counts.offline, icon: WifiOff, tone: 'text-rose-600 dark:text-rose-400' },
          { label: 'Avg posture', value: counts.avgPosture, icon: Activity, tone: 'text-[var(--text)]' },
        ].map((stat) => {
          const Icon = stat.icon
          return (
            <div
              key={stat.label}
              className="flex items-center gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-3"
            >
              <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
                <Icon className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <div>
                <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{stat.label}</p>
                <p className={`mt-0.5 font-mono text-[16px] font-semibold tabular-nums ${stat.tone}`}>{stat.value}</p>
              </div>
            </div>
          )
        })}
      </div>

      <div className="flex flex-col gap-2.5 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
            strokeWidth={1.75}
          />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search hostname, IP, distro, kernel…"
            className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-2.5 text-[12px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
          />
        </div>
        <div className="flex items-center gap-0.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
          {STATUS_FILTERS.map((filter) => {
            const active = statusFilter === filter.id
            return (
              <button
                key={filter.id}
                type="button"
                onClick={() => setStatusFilter(filter.id)}
                aria-pressed={active}
                className={`inline-flex h-7 items-center rounded-md px-2.5 text-[11.5px] font-medium transition-colors ${
                  active
                    ? 'bg-[var(--surface)] text-[var(--text)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text)]'
                }`}
              >
                {filter.label}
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
            onClick={() => {
              setLoading(true)
              void loadHosts()
            }}
            className="shrink-0 rounded-md border border-rose-500/30 px-2 py-1 text-[11px] font-medium transition-colors hover:bg-rose-500/10"
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading ? (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 6 }).map((_, index) => (
            <div
              key={index}
              className="h-[224px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]"
            />
          ))}
        </div>
      ) : loadError && hosts.length === 0 ? null : filteredHosts.length === 0 ? (
        <EmptyState
          icon={<Server className="h-5 w-5" strokeWidth={1.75} />}
          title={hosts.length === 0 ? 'No hosts enrolled yet' : 'No hosts match this view'}
          description={
            hosts.length === 0
              ? 'Generate an enrollment token and install the agent on your first Ubuntu host to start collecting posture.'
              : 'Adjust your search or status filter to see more of your fleet.'
          }
          action={
            hosts.length === 0 ? (
              <button
                type="button"
                onClick={onEnrollClick}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
                Enroll Host
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setQuery('')
                  setStatusFilter('all')
                }}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
              >
                Clear filters
              </button>
            )
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filteredHosts.map((host) => (
            <HostCard
              key={host.id}
              host={host}
              confirming={confirmDelete === host.id}
              deleting={deletingId === host.id}
              onOpen={() => onNavigateHost(host.id)}
              onRequestDelete={() => setConfirmDelete(host.id)}
              onCancelDelete={() => setConfirmDelete(null)}
              onConfirmDelete={() => void handleDelete(host)}
            />
          ))}
        </div>
      )}

      <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <div className="flex flex-wrap items-center gap-2.5 px-4 py-3">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
            <KeyRound className="h-4 w-4" strokeWidth={1.75} />
          </span>
          <div className="min-w-0 flex-1">
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Enrollment Tokens</h3>
            <p className="text-[11.5px] text-[var(--text-muted)]">
              {tokenCounts.active} active · {tokenCounts.used} used · {tokenCounts.expired} expired
            </p>
          </div>
          <button
            type="button"
            onClick={onEnrollClick}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
          >
            <Plus className="h-3.5 w-3.5" strokeWidth={2} />
            New Token
          </button>
          <button
            type="button"
            onClick={() => setTokensOpen((value) => !value)}
            aria-expanded={tokensOpen}
            aria-label={tokensOpen ? 'Collapse enrollment tokens' : 'Expand enrollment tokens'}
            className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)]"
          >
            <ChevronDown className={`h-4 w-4 transition-transform ${tokensOpen ? '' : '-rotate-90'}`} strokeWidth={1.75} />
          </button>
        </div>

        {tokensOpen ? (
          <div className="border-t border-[var(--border)]">
            <div className="flex flex-wrap items-center gap-0.5 border-b border-[var(--border)] px-3 py-2">
              {(['all', 'active', 'used', 'expired'] as const).map((filter) => {
                const active = tokenFilter === filter
                return (
                  <button
                    key={filter}
                    type="button"
                    onClick={() => setTokenFilter(filter)}
                    aria-pressed={active}
                    className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[11px] font-medium capitalize transition-colors ${
                      active
                        ? 'bg-[var(--bg-subtle)] text-[var(--text)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text)]'
                    }`}
                  >
                    {filter}
                    <span className="font-mono text-[10px] tabular-nums text-[var(--text-muted)]">{tokenFilterCounts[filter]}</span>
                  </button>
                )
              })}
            </div>

            {tokensLoading ? (
              <div className="space-y-1 p-3">
                {Array.from({ length: 3 }).map((_, index) => (
                  <div key={index} className="h-10 animate-pulse rounded-md bg-[var(--bg-subtle)]" />
                ))}
              </div>
            ) : filteredTokens.length === 0 ? (
              <p className="px-4 py-6 text-center text-[12px] text-[var(--text-muted)]">
                {tokens.length === 0 ? 'No enrollment tokens yet. Generate one to connect a host.' : 'No tokens in this state.'}
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[640px] border-collapse text-left">
                  <thead>
                    <tr className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      <th className="px-4 py-2 font-semibold">Label</th>
                      <th className="px-3 py-2 font-semibold">Prefix</th>
                      <th className="px-3 py-2 font-semibold">Status</th>
                      <th className="px-3 py-2 font-semibold">Expires</th>
                      <th className="px-3 py-2 font-semibold">Created</th>
                      <th className="px-3 py-2 font-semibold">Used by</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredTokens.map((token) => {
                      const state = tokenState(token)
                      return (
                        <tr
                          key={token.id}
                          className="border-t border-[var(--border)] text-[12px] text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-subtle)]"
                        >
                          <td className="px-4 py-2.5 font-medium text-[var(--text)]">{token.label}</td>
                          <td className="px-3 py-2.5">
                            <code className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                              {token.token_prefix}…
                            </code>
                          </td>
                          <td className="px-3 py-2.5">
                            <TokenPill state={state} />
                          </td>
                          <td className="px-3 py-2.5" title={absoluteDate(token.expires_at)}>
                            <span className="tabular-nums">{absoluteDate(token.expires_at)}</span>
                          </td>
                          <td className="px-3 py-2.5 tabular-nums">{relativeTime(token.created_at)}</td>
                          <td className="px-3 py-2.5 font-mono text-[11px]">{token.used_by_host ?? '—'}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ) : null}
      </section>

      {notice ? (
        <div className="fixed bottom-4 right-4 z-50 max-w-sm">
          <div
            role="status"
            className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-[12px] shadow-lg ${
              notice.tone === 'success'
                ? 'border-emerald-500/30 bg-[var(--surface)] text-emerald-700 dark:text-emerald-300'
                : 'border-rose-500/30 bg-[var(--surface)] text-rose-600 dark:text-rose-300'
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
