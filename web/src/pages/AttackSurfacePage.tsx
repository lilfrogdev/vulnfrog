import { useEffect, useMemo, useState, type JSX } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  Box,
  ChevronDown,
  Route,
  Globe,
  Lock,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react'
import { api } from '../lib/api'
import type { AttackSurfaceEntry, Host, Severity } from '../lib/types'
import { severityOrder } from '../lib/utils'
import { SeverityBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

type ExposureFilter = 'all' | 'exposed' | 'toxic'

const HOST_DOT: Record<Host['status'], string> = {
  online: 'bg-emerald-500',
  degraded: 'bg-amber-500',
  offline: 'bg-rose-500',
}

const FIREWALL_TONE: Record<string, { pill: string; dot: string; label: string }> = {
  exposed: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
    label: 'Exposed',
  },
  restricted: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
    label: 'Restricted',
  },
  blocked: {
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    dot: 'bg-emerald-500',
    label: 'Blocked',
  },
  loopback: {
    pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
    dot: 'bg-zinc-400',
    label: 'Loopback',
  },
}

const FIREWALL_FALLBACK = {
  pill: 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300',
  dot: 'bg-zinc-400',
  label: 'Unknown',
}

function matchesSearch(entry: AttackSurfaceEntry, rawTerm: string): boolean {
  const term = rawTerm.trim().toLowerCase()
  if (!term) return true
  return (
    String(entry.port).includes(term) ||
    entry.bind_address.toLowerCase().includes(term) ||
    entry.process.toLowerCase().includes(term) ||
    entry.hostname.toLowerCase().includes(term) ||
    entry.summary.toLowerCase().includes(term) ||
    entry.protocol.toLowerCase().includes(term) ||
    (entry.container_name?.toLowerCase().includes(term) ?? false) ||
    (entry.container_image?.toLowerCase().includes(term) ?? false)
  )
}

function Stat({ label, value, tone }: { label: string; value: number; tone: string }): JSX.Element {
  return (
    <div className="bg-[var(--surface)] px-4 py-3">
      <p className="text-[10px] font-semibold uppercase tracking-[0.09em] text-[var(--text-muted)]">{label}</p>
      <p className={`mt-1 text-[20px] font-semibold leading-none tabular-nums tracking-[-0.02em] ${tone}`}>{value}</p>
    </div>
  )
}

function TableSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="h-[74px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="h-[72px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="space-y-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
        {Array.from({ length: 7 }).map((_, index) => (
          <div key={index} className="h-11 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
        ))}
      </div>
    </div>
  )
}

export function AttackSurfacePage({
  onNavigateHost,
  onSelectFindingById,
  refreshKey,
}: {
  onNavigateHost: (hostId: string) => void
  onSelectFindingById: (findingId: string) => void
  refreshKey: number
}): JSX.Element {
  const [entries, setEntries] = useState<AttackSurfaceEntry[]>([])
  const [hosts, setHosts] = useState<Host[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)

  const [search, setSearch] = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [exposureFilter, setExposureFilter] = useState<ExposureFilter>('all')
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('')

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    Promise.all([api.attackSurface(), api.listHosts()])
      .then(([surface, hostList]) => {
        if (cancelled) return
        setEntries(surface.entries)
        setHosts(hostList.hosts)
        setError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : 'Unable to load the attack surface.')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  const scoped = useMemo(
    () =>
      entries.filter(
        (entry) =>
          (hostFilter === '' || entry.host_id === hostFilter) && matchesSearch(entry, search),
      ),
    [entries, hostFilter, search],
  )

  const filtered = useMemo(
    () =>
      scoped.filter((entry) => {
        if (exposureFilter === 'exposed' && entry.firewall_status !== 'exposed') return false
        if (exposureFilter === 'toxic' && !entry.toxic) return false
        if (severityFilter !== '' && severityOrder(entry.exposure_risk) < severityOrder(severityFilter)) return false
        return true
      }),
    [scoped, exposureFilter, severityFilter],
  )

  const stats = useMemo(
    () => ({
      total: scoped.length,
      exposed: scoped.filter((entry) => entry.firewall_status === 'exposed').length,
      blocked: scoped.filter((entry) => entry.firewall_status === 'blocked').length,
      toxic: scoped.filter((entry) => entry.toxic).length,
    }),
    [scoped],
  )

  const refresh = () => setReloadToken((token) => token + 1)
  const filtersActive =
    search.trim() !== '' || hostFilter !== '' || exposureFilter !== 'all' || severityFilter !== ''

  const resetFilters = () => {
    setSearch('')
    setHostFilter('')
    setExposureFilter('all')
    setSeverityFilter('')
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Attack Surface</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Every listening socket, its firewall posture, and the findings it carries.
        </p>
      </div>
      <button
        type="button"
        onClick={refresh}
        disabled={loading}
        className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
      >
        <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} />
        Refresh
      </button>
    </div>
  )

  return (
    <div className="space-y-5">
      {header}

      {error ? (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
          <span className="min-w-0 flex-1 truncate">{error}</span>
          <button type="button" onClick={refresh} className="font-medium underline-offset-2 hover:underline">
            Retry
          </button>
        </div>
      ) : null}

      {loading && entries.length === 0 ? (
        <TableSkeleton />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5">
            <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                strokeWidth={1.75}
              />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search port, process, container, host…"
                aria-label="Search attack surface"
                className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15"
              />
            </div>

            <div className="relative">
              <Server
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                strokeWidth={1.75}
              />
              <select
                value={hostFilter}
                onChange={(event) => setHostFilter(event.target.value)}
                aria-label="Filter by host"
                className="h-9 appearance-none rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-8 text-[12px] text-[var(--text)] outline-none transition focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/15"
              >
                <option value="">All hosts</option>
                {hosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.hostname}
                  </option>
                ))}
              </select>
              <ChevronDown
                className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                strokeWidth={1.75}
              />
            </div>

            <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
              {(
                [
                  { value: 'all', label: 'All' },
                  { value: 'exposed', label: 'Exposed Only' },
                  { value: 'toxic', label: 'Attack Paths' },
                ] as { value: ExposureFilter; label: string }[]
              ).map((option) => {
                const active = exposureFilter === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => setExposureFilter(option.value)}
                    aria-pressed={active}
                    className={[
                      'rounded-md px-2.5 py-[5px] text-[11.5px] font-medium transition-colors',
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

            <div className="relative">
              <select
                value={severityFilter}
                onChange={(event) => setSeverityFilter(event.target.value as Severity | '')}
                aria-label="Filter by minimum severity"
                className="h-9 appearance-none rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-3 pr-8 text-[12px] text-[var(--text)] outline-none transition focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/15"
              >
                <option value="">Any severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <ChevronDown
                className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                strokeWidth={1.75}
              />
            </div>

            {filtersActive ? (
              <button
                type="button"
                onClick={resetFilters}
                className="h-9 rounded-lg px-2 text-[11.5px] font-medium text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
              >
                Clear
              </button>
            ) : null}
          </div>

          <div className="grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--border)] md:grid-cols-4">
            <Stat label="Total Listeners" value={stats.total} tone="text-[var(--text)]" />
            <Stat label="Internet-Exposed" value={stats.exposed} tone="text-rose-600 dark:text-rose-400" />
            <Stat label="Blocked by Firewall" value={stats.blocked} tone="text-emerald-600 dark:text-emerald-400" />
            <Stat label="Attack Path Listeners" value={stats.toxic} tone="text-rose-600 dark:text-rose-400" />
          </div>

          {filtered.length === 0 && !(error && entries.length === 0) ? (
            <EmptyState
              icon={<Radar className="h-5 w-5" strokeWidth={1.75} />}
              title={entries.length === 0 ? 'No listening services' : 'No listeners match these filters'}
              description={
                entries.length === 0
                  ? 'Once an agent reports its first snapshot, every open port will show up here.'
                  : 'Try widening the exposure or severity filter, or clearing the search.'
              }
              action={
                filtersActive ? (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
                  >
                    Clear filters
                  </button>
                ) : undefined
              }
            />
          ) : filtered.length === 0 ? null : (
            <div className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${loading ? 'opacity-60' : ''}`}>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[920px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      <th className="px-3 py-2 font-semibold">Endpoint</th>
                      <th className="px-3 py-2 font-semibold">Host</th>
                      <th className="px-3 py-2 font-semibold">Process / Container</th>
                      <th className="px-3 py-2 font-semibold">Firewall</th>
                      <th className="px-3 py-2 font-semibold">Risk</th>
                      <th className="px-3 py-2 font-semibold">Findings</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {filtered.map((entry) => {
                      const tone = FIREWALL_TONE[entry.firewall_status] ?? FIREWALL_FALLBACK
                      return (
                        <tr
                          key={`${entry.host_id}-${entry.protocol}-${entry.bind_address}-${entry.port}`}
                          className="transition-colors hover:bg-[var(--surface-hover)]"
                        >
                          <td className="px-3 py-2.5 align-top">
                            <div className="flex items-center gap-1.5">
                              <span className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1 py-[1px] font-mono text-[9.5px] uppercase text-[var(--text-muted)]">
                                {entry.protocol}
                              </span>
                              <span className="font-mono text-[12px] font-medium text-[var(--text)]">
                                {entry.bind_address}:{entry.port}
                              </span>
                            </div>
                            <div className="mt-1 flex items-center gap-1.5">
                              {entry.public ? (
                                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-rose-500/25 bg-rose-500/10 px-1.5 py-[1px] text-[9.5px] font-medium text-rose-600 dark:text-rose-300">
                                  <Globe className="h-2.5 w-2.5" strokeWidth={2} />
                                  Public
                                </span>
                              ) : (
                                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[9.5px] font-medium text-[var(--text-muted)]">
                                  <Lock className="h-2.5 w-2.5" strokeWidth={2} />
                                  Loopback
                                </span>
                              )}
                              <span className="max-w-[240px] truncate text-[10.5px] text-[var(--text-muted)]" title={entry.summary}>
                                {entry.summary}
                              </span>
                            </div>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <button
                              type="button"
                              onClick={() => onNavigateHost(entry.host_id)}
                              className="group inline-flex max-w-[170px] items-center gap-1.5 text-[12.5px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
                            >
                              <span
                                className={`h-1.5 w-1.5 shrink-0 rounded-full ${HOST_DOT[entry.host_status]}`}
                                aria-hidden="true"
                              />
                              <span className="truncate">{entry.hostname}</span>
                              <ArrowUpRight
                                className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100"
                                strokeWidth={2}
                              />
                            </button>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <p className="truncate font-mono text-[11.5px] font-medium text-[var(--text)]" title={entry.process}>
                              {entry.process || 'unknown'}
                            </p>
                            <p className="mt-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                              {typeof entry.pid === 'number' ? `pid ${entry.pid}` : 'no pid'}
                            </p>
                            {entry.container_name ? (
                              <div className="mt-1 flex flex-wrap items-center gap-1">
                                <span className="inline-flex max-w-[150px] items-center gap-1 rounded-md border border-sky-500/25 bg-sky-500/10 px-1.5 py-[1px] font-mono text-[10px] font-medium text-sky-600 dark:text-sky-300">
                                  <Box className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
                                  <span className="truncate">{entry.container_name}</span>
                                </span>
                                {entry.container_image ? (
                                  <span
                                    className="max-w-[140px] truncate font-mono text-[9.5px] text-[var(--text-muted)]"
                                    title={entry.container_image}
                                  >
                                    {entry.container_image}
                                  </span>
                                ) : null}
                              </div>
                            ) : null}
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <span
                              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium leading-5 ${tone.pill}`}
                            >
                              <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} aria-hidden="true" />
                              {tone.label}
                            </span>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <SeverityBadge severity={entry.exposure_risk} />
                              {entry.toxic ? (
                                <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-[1px] text-[10.5px] font-medium leading-5 text-rose-600 dark:text-rose-300">
                                  <Route className="h-3 w-3" strokeWidth={2} />
                                  Attack Path
                                </span>
                              ) : null}
                            </div>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            {entry.finding_ids.length > 0 ? (
                              <button
                                type="button"
                                onClick={() => onSelectFindingById(entry.finding_ids[0])}
                                className="inline-flex items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 py-[3px] text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-emerald-500/40 hover:bg-emerald-500/10 hover:text-emerald-600 dark:hover:text-emerald-300"
                              >
                                {entry.finding_count} {entry.finding_count === 1 ? 'finding' : 'findings'}
                                <ArrowUpRight className="h-3 w-3" strokeWidth={2} />
                              </button>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)]">
                                <ShieldCheck className="h-3 w-3 text-emerald-500 dark:text-emerald-400" strokeWidth={1.75} />
                                Clear
                              </span>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
