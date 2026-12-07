import { useEffect, useState, type JSX } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  ChevronDown,
  Route,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react'
import { api } from '../lib/api'
import type { Finding, FindingCategory, FindingStatus, Host, Severity } from '../lib/types'
import { categoryLabel, relativeTime } from '../lib/utils'
import { CategoryBadge, SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

type StatusFilter = FindingStatus | 'all'

const STATUS_OPTIONS: { value: StatusFilter; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'suppressed', label: 'Suppressed' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'all', label: 'All' },
]

const SEVERITY_OPTIONS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const SEVERITY_DOT: Record<Severity, string> = {
  critical: 'bg-rose-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-sky-500',
  info: 'bg-zinc-400',
}

const CATEGORY_OPTIONS: FindingCategory[] = [
  'exposure',
  'toxic_combo',
  'ssh',
  'firewall',
  'docker',
  'cve',
  'tls',
  'compliance',
  'fim',
  'logs',
  'runtime',
]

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

function TableSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="h-[104px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="space-y-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
        {Array.from({ length: 8 }).map((_, index) => (
          <div key={index} className="h-12 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
        ))}
      </div>
    </div>
  )
}

export function FindingsPage({
  onSelectFinding,
  onNavigateHost,
  refreshKey,
}: {
  onSelectFinding: (f: Finding) => void
  onNavigateHost: (hostId: string) => void
  refreshKey: number
}): JSX.Element {
  const [findings, setFindings] = useState<Finding[]>([])
  const [hosts, setHosts] = useState<Host[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)

  const [searchInput, setSearchInput] = useState('')
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('open')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [categoryFilter, setCategoryFilter] = useState<FindingCategory | 'all'>('all')
  const [hostFilter, setHostFilter] = useState('')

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
    setLoading(true)
    api
      .listFindings({
        host_id: hostFilter || undefined,
        severity: severityFilter === 'all' ? undefined : severityFilter,
        status: statusFilter === 'all' ? undefined : statusFilter,
        category: categoryFilter === 'all' ? undefined : categoryFilter,
        q: search || undefined,
      })
      .then((result) => {
        if (cancelled) return
        setFindings(result.findings)
        setError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : 'Unable to load findings.')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [hostFilter, severityFilter, statusFilter, categoryFilter, search, refreshKey, reloadToken])

  const refresh = () => setReloadToken((token) => token + 1)
  const filtersActive =
    search.trim() !== '' ||
    statusFilter !== 'open' ||
    severityFilter !== 'all' ||
    categoryFilter !== 'all' ||
    hostFilter !== ''

  const resetFilters = () => {
    setSearchInput('')
    setSearch('')
    setStatusFilter('open')
    setSeverityFilter('all')
    setCategoryFilter('all')
    setHostFilter('')
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Findings</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Triage exposures, misconfigurations, and attack paths across the fleet.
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

      <>
        <div className="space-y-2.5 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                  strokeWidth={1.75}
                />
                <input
                  value={searchInput}
                  onChange={(event) => setSearchInput(event.target.value)}
                  placeholder="Search title, rule, CVE, service…"
                  aria-label="Search findings"
                  className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15"
                />
              </div>

              <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
                {STATUS_OPTIONS.map((option) => {
                  const active = statusFilter === option.value
                  return (
                    <button
                      key={option.value}
                      type="button"
                      onClick={() => setStatusFilter(option.value)}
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
                  value={categoryFilter}
                  onChange={(event) => setCategoryFilter(event.target.value as FindingCategory | 'all')}
                  aria-label="Filter by category"
                  className="h-9 appearance-none rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] pl-3 pr-8 text-[12px] text-[var(--text)] outline-none transition focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/15"
                >
                  <option value="all">All categories</option>
                  {CATEGORY_OPTIONS.map((category) => (
                    <option key={category} value={category}>
                      {categoryLabel(category)}
                    </option>
                  ))}
                </select>
                <ChevronDown
                  className="pointer-events-none absolute right-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                  strokeWidth={1.75}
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

            <div className="flex flex-wrap items-center gap-2 border-t border-[var(--border)] pt-2.5">
              <span className="text-[10px] font-semibold uppercase tracking-[0.09em] text-[var(--text-muted)]">
                Severity
              </span>
              <div className="inline-flex flex-wrap items-center gap-0.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
                <button
                  type="button"
                  onClick={() => setSeverityFilter('all')}
                  aria-pressed={severityFilter === 'all'}
                  className={[
                    'rounded-md px-2 py-[4px] text-[11px] font-medium capitalize transition-colors',
                    severityFilter === 'all'
                      ? 'border border-[var(--border)] bg-[var(--surface)] text-[var(--text)] shadow-sm'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text)]',
                  ].join(' ')}
                >
                  All
                </button>
                {SEVERITY_OPTIONS.map((severity) => {
                  const active = severityFilter === severity
                  return (
                    <button
                      key={severity}
                      type="button"
                      onClick={() => setSeverityFilter(severity)}
                      aria-pressed={active}
                      className={[
                        'inline-flex items-center gap-1 rounded-md px-2 py-[4px] text-[11px] font-medium capitalize transition-colors',
                        active
                          ? 'border border-[var(--border)] bg-[var(--surface)] text-[var(--text)] shadow-sm'
                          : 'text-[var(--text-secondary)] hover:text-[var(--text)]',
                      ].join(' ')}
                    >
                      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[severity]}`} aria-hidden="true" />
                      {severity}
                    </button>
                  )
                })}
              </div>
              <span className="ml-auto text-[11px] tabular-nums text-[var(--text-muted)]">
                Showing <span className="font-medium text-[var(--text-secondary)]">{findings.length}</span>{' '}
                {findings.length === 1 ? 'finding' : 'findings'}
              </span>
            </div>
          </div>

          {loading && findings.length === 0 ? (
            <TableSkeleton />
          ) : findings.length === 0 && !error ? (
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
              title={filtersActive ? 'No findings match these filters' : 'No open findings'}
              description={
                filtersActive
                  ? 'Widen the status, severity, or host filters, or clear the search to see more.'
                  : 'Your fleet is clean. New exposures and attack paths will surface here automatically.'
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
          ) : findings.length === 0 ? null : (
            <div
              className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${loading ? 'opacity-60' : ''}`}
            >
              <div className="overflow-x-auto">
                <table className="w-full min-w-[1000px] border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      <th className="px-3 py-2 font-semibold">Severity</th>
                      <th className="px-3 py-2 font-semibold">Finding</th>
                      <th className="px-3 py-2 font-semibold">Category</th>
                      <th className="px-3 py-2 font-semibold">Host</th>
                      <th className="px-3 py-2 font-semibold">Surface</th>
                      <th className="px-3 py-2 font-semibold">Status</th>
                      <th className="px-3 py-2 font-semibold">Last Seen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border)]">
                    {findings.map((finding) => {
                      const hostLabel = finding.hostname ?? finding.host_id.slice(0, 8)
                      return (
                        <tr
                          key={finding.id}
                          tabIndex={0}
                          onClick={() => onSelectFinding(finding)}
                          onKeyDown={(event) => {
                            if (event.target !== event.currentTarget) return
                            if (event.key === 'Enter' || event.key === ' ') {
                              event.preventDefault()
                              onSelectFinding(finding)
                            }
                          }}
                          className="group cursor-pointer transition-colors hover:bg-[var(--surface-hover)] focus-visible:bg-[var(--surface-hover)] focus-visible:outline-none"
                        >
                          <td className="px-3 py-2.5 align-top">
                            <SeverityBadge severity={finding.severity} />
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <div className="max-w-[420px]">
                              <p className="truncate text-[13px] font-medium text-[var(--text)]">{finding.title}</p>
                              <div className="mt-1 flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                                  {finding.rule_id}
                                </span>
                                {finding.toxic_factors && finding.toxic_factors.length > 0
                                  ? finding.toxic_factors.slice(0, 2).map((factor, index) => (
                                      <span
                                        key={`${factor}-${index}`}
                                        className="inline-flex max-w-[180px] items-center gap-1 rounded-md border border-rose-500/25 bg-rose-500/[0.07] px-1.5 py-[1px] text-[10px] font-medium text-rose-600 dark:text-rose-300"
                                      >
                                        <Route className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
                                        <span className="truncate">{factor}</span>
                                      </span>
                                    ))
                                  : null}
                                {(!finding.toxic_factors || finding.toxic_factors.length === 0) &&
                                finding.cve_ids &&
                                finding.cve_ids.length > 0
                                  ? finding.cve_ids.slice(0, 2).map((cve) => (
                                      <span
                                        key={cve}
                                        className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[9.5px] text-[var(--text-secondary)]"
                                      >
                                        {cve}
                                      </span>
                                    ))
                                  : null}
                                {(!finding.toxic_factors || finding.toxic_factors.length === 0) &&
                                finding.cve_ids &&
                                finding.cve_ids.length > 2 ? (
                                  <span className="text-[10px] text-[var(--text-muted)]">
                                    +{finding.cve_ids.length - 2} CVE
                                  </span>
                                ) : null}
                              </div>
                            </div>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <CategoryBadge category={finding.category} />
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <button
                              type="button"
                              onClick={(event) => {
                                event.stopPropagation()
                                onNavigateHost(finding.host_id)
                              }}
                              className="inline-flex max-w-[160px] items-center gap-1 text-[12px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
                            >
                              <span className="truncate">{hostLabel}</span>
                              <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} />
                            </button>
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            {typeof finding.port === 'number' ? (
                              <>
                                {finding.service ? (
                                  <p className="truncate font-mono text-[11px] font-medium text-[var(--text)]">{finding.service}</p>
                                ) : null}
                                <p className="font-mono text-[10.5px] text-[var(--text-muted)]">:{finding.port}</p>
                              </>
                            ) : (
                              <span className="text-[11px] text-[var(--text-muted)]">—</span>
                            )}
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <StatusBadge status={finding.status} />
                          </td>

                          <td className="px-3 py-2.5 align-top">
                            <span
                              className="whitespace-nowrap text-[11px] tabular-nums text-[var(--text-secondary)]"
                              title={absoluteTime(finding.last_seen_at)}
                            >
                              {relativeTime(finding.last_seen_at)}
                            </span>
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
    </div>
  )
}
