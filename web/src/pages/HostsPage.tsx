import { useCallback, useEffect, useMemo, useState, type JSX } from 'react'
import {
  Activity,
  ChevronDown,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  Route,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import type { AttackSurfaceEntry, EnrollmentToken, Host, HostStatus } from '../lib/types'
import { relativeTime } from '../lib/utils'
import { PostureRing, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'
import { FleetTopologyMap, classifyIP } from '../components/FleetTopologyMap'

type HostFilter = 'all' | 'public' | 'internal' | 'at_risk' | 'offline'

const HOST_FILTERS: { id: HostFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'public', label: 'Public' },
  { id: 'internal', label: 'Internal' },
  { id: 'at_risk', label: 'At Risk' },
  { id: 'offline', label: 'Offline' },
]

type HostSecuritySummary = {
  host: Host
  publicIps: string[]
  meshIps: string[]
  privateIps: string[]
  openPublicPorts: AttackSurfaceEntry[]
  blockedPublicPorts: AttackSurfaceEntry[]
  hasAttackPath: boolean
  isPublicFacing: boolean
  critHighCount: number
  totalFindings: number
}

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

function HostSecurityRow({
  summary,
  confirming,
  deleting,
  onOpen,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  summary: HostSecuritySummary
  confirming: boolean
  deleting: boolean
  onOpen: () => void
  onRequestDelete: () => void
  onCancelDelete: () => void
  onConfirmDelete: () => void
}): JSX.Element {
  const {
    host,
    publicIps,
    meshIps,
    privateIps,
    openPublicPorts,
    blockedPublicPorts,
    hasAttackPath,
    isPublicFacing,
    critHighCount,
    totalFindings,
  } = summary

  const uniquePorts = Array.from(new Set(openPublicPorts.map((p) => p.port))).sort((a, b) => a - b)
  const visiblePorts = uniquePorts.slice(0, 4)
  const extraPorts = uniquePorts.length - visiblePorts.length
  const osLabel = [host.distro, host.distro_version].filter(Boolean).join(' ') || host.os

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
      className="group grid cursor-pointer grid-cols-1 items-center gap-3 px-4 py-3.5 transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-500/30 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1.35fr)_minmax(0,1.15fr)_auto]"
    >
      {/* 1. Host identity & health */}
      <div className="flex min-w-0 items-center gap-3">
        <div className="shrink-0" title={`Posture score ${host.posture_score}`}>
          <PostureRing score={host.posture_score} size={42} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-[14px] font-semibold tracking-[-0.01em] text-[var(--text)]">
              {host.hostname}
            </h3>
            <StatusBadge status={host.status} />
          </div>
          <p className="mt-0.5 truncate text-[11.5px] text-[var(--text-muted)]">
            {osLabel}
            {host.arch ? ` · ${host.arch}` : ''} · seen {relativeTime(host.last_heartbeat_at)}
          </p>
        </div>
      </div>

      {/* 2. Network Boundaries */}
      <div className="flex flex-wrap items-center gap-1.5">
        {publicIps.slice(0, 1).map((ip) => (
          <span
            key={ip}
            title="Publicly routable IP"
            className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/[0.08] px-1.5 py-0.5 font-mono text-[10.5px] text-amber-700 dark:text-amber-300"
          >
            <Globe className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
            <span>Public</span>
            <span className="opacity-85">{ip}</span>
          </span>
        ))}
        {meshIps.slice(0, 1).map((ip) => (
          <span
            key={ip}
            title="Overlay / Mesh VPN (100.64.0.0/10)"
            className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/[0.08] px-1.5 py-0.5 font-mono text-[10.5px] text-emerald-700 dark:text-emerald-300"
          >
            <ShieldCheck className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
            <span>Mesh</span>
            <span className="opacity-85">{ip}</span>
          </span>
        ))}
        {privateIps.slice(0, 1).map((ip) => (
          <span
            key={ip}
            title="Private VPC / LAN subnet"
            className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/[0.08] px-1.5 py-0.5 font-mono text-[10.5px] text-sky-700 dark:text-sky-300"
          >
            <Lock className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
            <span>LAN</span>
            <span className="opacity-85">{ip}</span>
          </span>
        ))}
        {publicIps.length === 0 && meshIps.length === 0 && privateIps.length === 0 ? (
          <span className="text-[11px] text-[var(--text-muted)]">No routable IPs</span>
        ) : null}
      </div>

      {/* 3. External Exposure & Attack Paths */}
      <div className="flex flex-wrap items-center gap-1.5">
        {hasAttackPath ? (
          <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/35 bg-rose-500/12 px-2 py-0.5 text-[10.5px] font-semibold text-rose-600 dark:text-rose-300">
            <Route className="h-3 w-3" strokeWidth={2} />
            Attack path
          </span>
        ) : null}
        {openPublicPorts.length > 0 ? (
          <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-2 py-0.5 font-mono text-[10.5px] text-amber-700 dark:text-amber-300">
            Open :{visiblePorts.join(', :')}
            {extraPorts > 0 ? ` +${extraPorts}` : ''}
          </span>
        ) : !isPublicFacing ? (
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-emerald-500/[0.07] px-2 py-0.5 text-[10.5px] font-medium text-emerald-700 dark:text-emerald-300">
            <Lock className="h-3 w-3" strokeWidth={2} />
            Internal only
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-emerald-500/[0.07] px-2 py-0.5 text-[10.5px] font-medium text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="h-3 w-3" strokeWidth={2} />
            {blockedPublicPorts.length > 0 ? 'Firewall blocked' : 'Perimeter locked'}
          </span>
        )}
      </div>

      {/* 4. Risk counts & delete action */}
      <div className="flex items-center justify-between gap-3 lg:justify-end">
        <div className="flex items-center gap-1.5 text-[11.5px] tabular-nums">
          {host.finding_counts.critical > 0 ? (
            <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-rose-600 dark:text-rose-300">
              {host.finding_counts.critical} Crit
            </span>
          ) : null}
          {host.finding_counts.high > 0 ? (
            <span className="rounded-md border border-orange-500/30 bg-orange-500/10 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-orange-600 dark:text-orange-300">
              {host.finding_counts.high} High
            </span>
          ) : null}
          {critHighCount === 0 ? (
            <span className="text-[11px] text-[var(--text-muted)]">
              {totalFindings > 0 ? `${totalFindings} low/med` : 'No open risks'}
            </span>
          ) : null}
        </div>

        {confirming ? (
          <span className="flex items-center gap-1.5" onClick={(event) => event.stopPropagation()}>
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
            className="inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--text-muted)] opacity-0 transition-all hover:bg-rose-500/10 hover:text-rose-600 focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/30 group-hover:opacity-100 dark:hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
          </button>
        )}
      </div>
    </article>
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
  const [surface, setSurface] = useState<AttackSurfaceEntry[]>([])
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [loading, setLoading] = useState(true)
  const [tokensLoading, setTokensLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [hostFilter, setHostFilter] = useState<HostFilter>('all')
  const [tokensOpen, setTokensOpen] = useState(false)
  const [tokenFilter, setTokenFilter] = useState<'all' | 'active' | 'used' | 'expired'>('all')
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'error'; text: string } | null>(null)

  const loadFleet = useCallback(async () => {
    setLoadError(null)
    try {
      const [hostsRes, surfaceRes] = await Promise.all([
        api.listHosts(),
        api.attackSurface().catch(() => ({ entries: [] as AttackSurfaceEntry[] })),
      ])
      setHosts(hostsRes.hosts)
      setSurface(surfaceRes.entries)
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
    void loadFleet()
    void loadTokens()
  }, [loadFleet, loadTokens, refreshKey])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4500)
    return () => window.clearTimeout(timer)
  }, [notice])

  const summaries = useMemo<HostSecuritySummary[]>(() => {
    const surfaceByHost = new Map<string, AttackSurfaceEntry[]>()
    for (const entry of surface) {
      const list = surfaceByHost.get(entry.host_id) ?? []
      list.push(entry)
      surfaceByHost.set(entry.host_id, list)
    }

    return hosts.map((host) => {
      const publicIps: string[] = []
      const meshIps: string[] = []
      const privateIps: string[] = []
      for (const ip of host.ips ?? []) {
        const cls = classifyIP(ip)
        if (cls.kind === 'public') publicIps.push(ip)
        else if (cls.kind === 'mesh') meshIps.push(ip)
        else if (cls.kind === 'private') privateIps.push(ip)
      }

      const entries = surfaceByHost.get(host.id) ?? []
      const publicEntries = entries.filter((e) => e.public)
      const openPublicPorts = publicEntries.filter((e) => e.firewall_status !== 'blocked')
      const blockedPublicPorts = publicEntries.filter((e) => e.firewall_status === 'blocked')
      const hasAttackPath = openPublicPorts.some((e) => e.toxic)
      const isPublicFacing = publicIps.length > 0 || publicEntries.length > 0
      const critHighCount = host.finding_counts.critical + host.finding_counts.high
      const totalFindings =
        host.finding_counts.critical +
        host.finding_counts.high +
        host.finding_counts.medium +
        host.finding_counts.low +
        host.finding_counts.info

      return {
        host,
        publicIps,
        meshIps,
        privateIps,
        openPublicPorts,
        blockedPublicPorts,
        hasAttackPath,
        isPublicFacing,
        critHighCount,
        totalFindings,
      }
    })
  }, [hosts, surface])

  const fleetStats = useMemo(() => {
    const online = hosts.filter((h) => h.status === 'online').length
    const degraded = hosts.filter((h) => h.status === 'degraded').length
    const offline = hosts.filter((h) => h.status === 'offline').length
    const publicFacing = summaries.filter((s) => s.isPublicFacing).length
    const exposedPorts = summaries.reduce((sum, s) => sum + s.openPublicPorts.length, 0)
    const attackPaths = summaries.reduce((sum, s) => sum + s.openPublicPorts.filter((p) => p.toxic).length, 0)
    const avgPosture =
      hosts.length > 0 ? Math.round(hosts.reduce((sum, h) => sum + h.posture_score, 0) / hosts.length) : 0
    return { online, degraded, offline, publicFacing, exposedPorts, attackPaths, avgPosture }
  }, [hosts, summaries])

  const filteredSummaries = useMemo(() => {
    const needle = query.trim().toLowerCase()
    const matches = summaries.filter((item) => {
      if (hostFilter === 'public' && !item.isPublicFacing) return false
      if (hostFilter === 'internal' && item.isPublicFacing) return false
      if (hostFilter === 'at_risk' && !item.hasAttackPath && item.critHighCount === 0) return false
      if (hostFilter === 'offline' && item.host.status !== 'offline') return false
      if (!needle) return true
      const haystack = [
        item.host.hostname,
        item.host.os,
        item.host.distro,
        item.host.distro_version,
        item.host.arch,
        ...(item.host.ips ?? []),
        ...item.openPublicPorts.map((p) => `:${p.port} ${p.process}`),
        ...Object.values(item.host.tags ?? {}),
      ]
        .join(' ')
        .toLowerCase()
      return haystack.includes(needle)
    })
    const rank: Record<HostStatus, number> = { online: 0, degraded: 1, offline: 2 }
    return matches.sort((a, b) => {
      if (a.hasAttackPath !== b.hasAttackPath) return a.hasAttackPath ? -1 : 1
      if (a.critHighCount !== b.critHighCount) return b.critHighCount - a.critHighCount
      if (a.host.status !== b.host.status) return rank[a.host.status] - rank[b.host.status]
      return a.host.hostname.localeCompare(b.host.hostname)
    })
  }, [summaries, query, hostFilter])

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
      setSurface((current) => current.filter((item) => item.host_id !== host.id))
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
            {hosts.length} enrolled · {fleetStats.online} online
            {fleetStats.degraded > 0 ? ` · ${fleetStats.degraded} degraded` : ''} · {fleetStats.offline} offline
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

      {/* Security-focused Fleet KPI Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[
          {
            label: 'Public-facing',
            value: `${fleetStats.publicFacing}/${hosts.length}`,
            icon: Globe,
            tone: fleetStats.publicFacing > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: 'Open public ports',
            value: fleetStats.exposedPorts,
            icon: ShieldAlert,
            tone: fleetStats.exposedPorts > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: 'Attack paths',
            value: fleetStats.attackPaths,
            icon: Route,
            tone: fleetStats.attackPaths > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: 'Avg posture',
            value: fleetStats.avgPosture,
            icon: Activity,
            tone:
              fleetStats.avgPosture >= 80
                ? 'text-emerald-600 dark:text-emerald-400'
                : fleetStats.avgPosture >= 60
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-rose-600 dark:text-rose-400',
          },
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

      {/* Live Network Topology & Boundary Map */}
      {!loading && hosts.length > 0 ? (
        <FleetTopologyMap hosts={hosts} surface={surface} onNavigateHost={onNavigateHost} />
      ) : null}

      {/* Search & Boundary/Risk Filters */}
      <div className="flex flex-col gap-2.5 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5 sm:flex-row sm:items-center">
        <div className="relative min-w-0 flex-1">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
            strokeWidth={1.75}
          />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search hostname, IP, exposed port, service…"
            className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-2.5 text-[12px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
          />
        </div>
        <div className="flex flex-wrap items-center gap-0.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
          {HOST_FILTERS.map((filter) => {
            const active = hostFilter === filter.id
            return (
              <button
                key={filter.id}
                type="button"
                onClick={() => setHostFilter(filter.id)}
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
              void loadFleet()
            }}
            className="shrink-0 rounded-md border border-rose-500/30 px-2 py-1 text-[11px] font-medium transition-colors hover:bg-rose-500/10"
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading ? (
        <div className="space-y-2">
          {Array.from({ length: 4 }).map((_, index) => (
            <div
              key={index}
              className="h-[74px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]"
            />
          ))}
        </div>
      ) : loadError && hosts.length === 0 ? null : filteredSummaries.length === 0 ? (
        <EmptyState
          icon={<Server className="h-5 w-5" strokeWidth={1.75} />}
          title={hosts.length === 0 ? 'No hosts enrolled yet' : 'No hosts match this view'}
          description={
            hosts.length === 0
              ? 'Generate an enrollment token and install the agent on your first Linux host to start mapping posture and network boundaries.'
              : 'Adjust your search or boundary filter to see more of your fleet.'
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
                  setHostFilter('all')
                }}
                className="inline-flex h-8 items-center rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
              >
                Clear filters
              </button>
            )
          }
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <div className="hidden grid-cols-[minmax(0,1.25fr)_minmax(0,1.35fr)_minmax(0,1.15fr)_auto] items-center gap-3 border-b border-[var(--border)] bg-[var(--bg-subtle)]/70 px-4 py-2 text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)] lg:grid">
            <span>Host &amp; Posture</span>
            <span>Network Boundaries</span>
            <span>External Exposure</span>
            <span className="text-right">Critical / High</span>
          </div>
          <div className="divide-y divide-[var(--border)]">
            {filteredSummaries.map((summary) => (
              <HostSecurityRow
                key={summary.host.id}
                summary={summary}
                confirming={confirmDelete === summary.host.id}
                deleting={deletingId === summary.host.id}
                onOpen={() => onNavigateHost(summary.host.id)}
                onRequestDelete={() => setConfirmDelete(summary.host.id)}
                onCancelDelete={() => setConfirmDelete(null)}
                onConfirmDelete={() => void handleDelete(summary.host)}
              />
            ))}
          </div>
        </div>
      )}

      {/* Enrollment tokens (collapsed by default to keep fleet view focused) */}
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
