import { useEffect, useState, type JSX, type ReactNode } from 'react'
import {
  Activity,
  AlertCircle,
  ArrowUpRight,
  ChevronRight,
  Clock,
  Route,
  Plus,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react'
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from 'recharts'
import { api } from '../lib/api'
import type {
  Finding,
  FleetOverview,
  HostStatus,
  PosturePoint,
  Severity,
  TrendRange,
} from '../lib/types'
import { relativeTime } from '../lib/utils'
import { CategoryBadge, PostureRing, SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

const SEVERITY_SEGMENTS: { key: Severity; color: string; dot: string }[] = [
  { key: 'critical', color: 'bg-rose-500', dot: 'bg-rose-500' },
  { key: 'high', color: 'bg-orange-500', dot: 'bg-orange-500' },
  { key: 'medium', color: 'bg-amber-500', dot: 'bg-amber-500' },
  { key: 'low', color: 'bg-sky-500', dot: 'bg-sky-500' },
  { key: 'info', color: 'bg-zinc-400', dot: 'bg-zinc-400' },
]

const HOST_DOT: Record<HostStatus, string> = {
  online: 'bg-emerald-500',
  degraded: 'bg-amber-500',
  offline: 'bg-rose-500',
}

const DRIFT_DOT: Record<Severity, string> = {
  critical: 'bg-rose-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-sky-500',
  info: 'bg-zinc-400',
}

const MICRO_COUNTS: { key: Severity; dot: string }[] = [
  { key: 'critical', dot: 'bg-rose-500' },
  { key: 'high', dot: 'bg-orange-500' },
  { key: 'medium', dot: 'bg-amber-500' },
  { key: 'low', dot: 'bg-sky-500' },
]

function postureLabel(score: number): { label: string; tone: string } {
  if (score >= 80) return { label: 'Strong posture', tone: 'text-emerald-600 dark:text-emerald-400' }
  if (score >= 60) return { label: 'Needs attention', tone: 'text-amber-600 dark:text-amber-400' }
  return { label: 'At risk', tone: 'text-rose-600 dark:text-rose-400' }
}

const TREND_RANGES: TrendRange[] = ['7d', '30d', '90d']

const TREND_LEGEND = [
  { key: 'posture', label: 'Posture score', dot: 'bg-emerald-500' },
  { key: 'critical', label: 'Critical', dot: 'bg-rose-500' },
  { key: 'high', label: 'High', dot: 'bg-orange-500' },
]

function shortDate(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
}

function TrendTooltip({ active, payload, label }: TooltipContentProps): JSX.Element | null {
  if (!active || !payload || payload.length === 0) return null
  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 py-2 shadow-lg">
      <p className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
        {String(label ?? '')}
      </p>
      <div className="mt-1 space-y-0.5">
        {payload.map((entry) => (
          <div key={String(entry.dataKey)} className="flex items-center justify-between gap-5 text-[11.5px]">
            <span className="inline-flex items-center gap-1.5 text-[var(--text-secondary)]">
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{ backgroundColor: entry.color }}
                aria-hidden="true"
              />
              {entry.name}
            </span>
            <span className="font-medium tabular-nums text-[var(--text)]">{String(entry.value ?? '')}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

function TrendCard({ refreshKey, reloadToken }: { refreshKey: number; reloadToken: number }): JSX.Element {
  const [range, setRange] = useState<TrendRange>('30d')
  const [points, setPoints] = useState<PosturePoint[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    api
      .trends(range)
      .then((response) => {
        if (!cancelled) setPoints(response.points ?? [])
      })
      .catch(() => {
        // Trend history is supplementary; a failure must never break the overview.
        if (!cancelled) setPoints([])
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [range, refreshKey, reloadToken])

  const chartData = points.map((point) => ({
    label: shortDate(point.recorded_at),
    posture: point.posture_score,
    critical: point.critical_count,
    high: point.high_count,
  }))

  return (
    <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--border)] px-4 py-3">
        <div>
          <div className="flex items-center gap-2">
            <TrendingUp className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
              Findings &amp; Posture Trend
            </h3>
          </div>
          <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
            Posture score against critical and high findings over time.
          </p>
        </div>
        <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
          {TREND_RANGES.map((option) => {
            const active = range === option
            return (
              <button
                key={option}
                type="button"
                onClick={() => setRange(option)}
                aria-pressed={active}
                className={[
                  'rounded-md px-2.5 py-[5px] text-[11.5px] font-medium tabular-nums transition-colors',
                  active
                    ? 'border border-[var(--border)] bg-[var(--surface)] text-[var(--text)] shadow-sm'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text)]',
                ].join(' ')}
              >
                {option}
              </button>
            )
          })}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 px-4 pt-3">
        {TREND_LEGEND.map((item) => (
          <span key={item.key} className="inline-flex items-center gap-1.5 text-[10.5px] text-[var(--text-muted)]">
            <span className={`h-1.5 w-1.5 rounded-full ${item.dot}`} aria-hidden="true" />
            {item.label}
          </span>
        ))}
      </div>

      <div className="w-full min-w-0 px-2 pb-3 pt-2 sm:px-3">
        {points.length === 0 ? (
          <div className="flex h-[220px] flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border)] bg-[var(--bg-subtle)]/50 text-center">
            <TrendingUp className="h-5 w-5 text-[var(--text-muted)]" strokeWidth={1.5} />
            <p className="mt-2 text-[12px] font-medium text-[var(--text-secondary)]">
              {loading ? 'Loading trend history…' : 'No trend history yet'}
            </p>
            <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
              {loading ? 'Fetching posture snapshots.' : 'Trend history will populate as snapshots arrive.'}
            </p>
          </div>
        ) : (
          <div className={loading ? 'opacity-60 transition-opacity' : 'transition-opacity'}>
            <ResponsiveContainer width="100%" height={220} minWidth={0}>
              <ComposedChart data={chartData} margin={{ top: 8, right: 8, bottom: 0, left: -14 }}>
                <defs>
                  <linearGradient id="postureTrendFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#10b981" stopOpacity={0.32} />
                    <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  tickLine={false}
                  axisLine={false}
                  minTickGap={28}
                  tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
                  dy={4}
                />
                <YAxis
                  yAxisId="left"
                  domain={[0, 100]}
                  tickLine={false}
                  axisLine={false}
                  width={40}
                  tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  allowDecimals={false}
                  tickLine={false}
                  axisLine={false}
                  width={30}
                  tick={{ fill: 'var(--text-muted)', fontSize: 10 }}
                />
                <Tooltip
                  content={(props) => <TrendTooltip {...props} />}
                  cursor={{ stroke: 'var(--border-strong)', strokeWidth: 1 }}
                />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="posture"
                  name="Posture score"
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#postureTrendFill)"
                  dot={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#f43f5e"
                  strokeWidth={1.75}
                  dot={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stroke="#f97316"
                  strokeWidth={1.75}
                  dot={false}
                  activeDot={{ r: 3, strokeWidth: 0 }}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </section>
  )
}

function MetricCard({ label, icon, children }: { label: string; icon: ReactNode; children: ReactNode }): JSX.Element {
  return (
    <div className="flex flex-col rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[10px] font-semibold uppercase tracking-[0.1em] text-[var(--text-muted)]">{label}</p>
        <span className="text-[var(--text-muted)]">{icon}</span>
      </div>
      <div className="mt-3 flex flex-1 flex-col justify-center">{children}</div>
    </div>
  )
}

function OverviewSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-[132px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <div className="h-64 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
          <div className="h-44 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        </div>
        <div className="h-80 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      </div>
    </div>
  )
}

export function OverviewPage({
  onSelectFinding,
  onNavigateHost,
  onNavigate,
  onEnrollClick,
  refreshKey,
}: {
  onSelectFinding: (f: Finding) => void
  onNavigateHost: (hostId: string) => void
  onNavigate: (to: string) => void
  onEnrollClick: () => void
  refreshKey: number
}): JSX.Element {
  const [data, setData] = useState<FleetOverview | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    api
      .overview()
      .then((result) => {
        if (cancelled) return
        setData(result)
        setError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : 'Unable to load the fleet overview.')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  const refresh = () => setReloadToken((token) => token + 1)

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Fleet Overview</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Live posture, exposure, and drift across every enrolled host.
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

  if (!data) {
    return (
      <div className="space-y-5">
        {header}
        {error ? (
          <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/25 bg-rose-500/[0.06] px-4 py-3 text-[12.5px] text-rose-600 dark:text-rose-300">
            <AlertCircle className="mt-[1px] h-4 w-4 shrink-0" strokeWidth={1.75} />
            <div className="min-w-0 flex-1">
              <p className="font-medium">Could not load the fleet overview</p>
              <p className="mt-0.5 text-rose-600/80 dark:text-rose-300/80">{error}</p>
            </div>
            <button
              type="button"
              onClick={refresh}
              className="shrink-0 rounded-md border border-rose-500/30 px-2 py-1 text-[11.5px] font-medium transition-colors hover:bg-rose-500/10"
            >
              Retry
            </button>
          </div>
        ) : (
          <OverviewSkeleton />
        )}
      </div>
    )
  }

  const counts = data.finding_counts
  const totalFindings = counts.critical + counts.high + counts.medium + counts.low + counts.info
  const posture = postureLabel(data.posture_score)
  const onlinePct = data.host_count > 0 ? Math.round((data.online_hosts / data.host_count) * 100) : 0
  const healthyHosts = data.offline_hosts === 0

  return (
    <div className="space-y-5">
      {header}

      {error ? (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
          <span className="min-w-0 flex-1 truncate">Showing the last successful refresh · {error}</span>
          <button type="button" onClick={refresh} className="font-medium underline-offset-2 hover:underline">
            Retry
          </button>
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Fleet Posture Score"
          icon={<ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />}
        >
          <div className="flex items-center gap-3.5">
            <PostureRing score={data.posture_score} size={56} />
            <div className="min-w-0">
              <p className={`text-[13px] font-semibold ${posture.tone}`}>{posture.label}</p>
              <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">Weighted 0–100 · higher is safer</p>
            </div>
          </div>
        </MetricCard>

        <MetricCard label="Active Findings" icon={<ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.75} />}>
          <div className="flex items-baseline justify-between gap-2">
            <p className="text-[26px] font-semibold leading-none tabular-nums tracking-[-0.03em] text-[var(--text)]">
              {totalFindings}
            </p>
            <p className="text-[10.5px] text-[var(--text-muted)]">
              {counts.critical > 0 ? `${counts.critical} critical` : 'No critical'}
            </p>
          </div>
          <div className="mt-2.5 flex h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
            {totalFindings > 0
              ? SEVERITY_SEGMENTS.map((segment) =>
                  counts[segment.key] > 0 ? (
                    <span
                      key={segment.key}
                      className={segment.color}
                      style={{ width: `${(counts[segment.key] / totalFindings) * 100}%` }}
                    />
                  ) : null,
                )
              : null}
          </div>
          <div className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1">
            {SEVERITY_SEGMENTS.slice(0, 4).map((segment) => (
              <div key={segment.key} className="flex items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1 text-[10.5px] capitalize text-[var(--text-muted)]">
                  <span className={`h-1.5 w-1.5 rounded-full ${segment.dot}`} aria-hidden="true" />
                  {segment.key}
                </span>
                <span className="text-[11px] font-medium tabular-nums text-[var(--text-secondary)]">
                  {counts[segment.key]}
                </span>
              </div>
            ))}
          </div>
        </MetricCard>

        <MetricCard label="Hosts Online" icon={<Activity className="h-3.5 w-3.5" strokeWidth={1.75} />}>
          <div className="flex items-baseline gap-1.5">
            <p className="text-[26px] font-semibold leading-none tabular-nums tracking-[-0.03em] text-[var(--text)]">
              {data.online_hosts}
            </p>
            <p className="text-[12.5px] text-[var(--text-muted)]">/ {data.host_count} online</p>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
            <div
              className="h-full rounded-full bg-emerald-500 transition-[width] duration-500"
              style={{ width: `${onlinePct}%` }}
            />
          </div>
          <p className="mt-2 inline-flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
            <span
              className={`h-1.5 w-1.5 rounded-full ${healthyHosts ? 'bg-emerald-500' : 'bg-rose-500'}`}
              aria-hidden="true"
            />
            {healthyHosts ? 'All hosts reporting' : `${data.offline_hosts} offline`}
          </p>
        </MetricCard>

        <MetricCard label="Exposed Surface" icon={<Radar className="h-3.5 w-3.5" strokeWidth={1.75} />}>
          <div className="flex items-baseline gap-1.5">
            <p className="text-[26px] font-semibold leading-none tabular-nums tracking-[-0.03em] text-[var(--text)]">
              {data.exposed_port_count}
            </p>
            <p className="text-[12.5px] text-[var(--text-muted)]">exposed ports</p>
          </div>
          <div className="mt-2.5">
            {data.toxic_combo_count > 0 ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-[2px] text-[10.5px] font-medium text-rose-600 dark:text-rose-300">
                <Route className="h-3 w-3" strokeWidth={2} />
                {data.toxic_combo_count} attack {data.toxic_combo_count === 1 ? 'path' : 'paths'}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-[2px] text-[10.5px] font-medium text-emerald-600 dark:text-emerald-300">
                <ShieldCheck className="h-3 w-3" strokeWidth={2} />
                No attack paths
              </span>
            )}
          </div>
        </MetricCard>
      </div>

      <TrendCard refreshKey={refreshKey} reloadToken={reloadToken} />

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Priority Findings</h3>
                  <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                    {data.top_toxic_findings.length}
                  </span>
                </div>
                <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
                  Attack paths first, then highest severity.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('/findings')}
                className="inline-flex items-center gap-0.5 text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
              >
                View all
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </button>
            </div>

            {data.top_toxic_findings.length === 0 ? (
              <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
                <span className="mb-3 flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                  <ShieldCheck className="h-4 w-4" strokeWidth={1.75} />
                </span>
                <p className="text-[13px] font-medium text-[var(--text)]">No priority findings</p>
                <p className="mt-1 max-w-xs text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                  No attack paths or high-severity issues are open across the fleet.
                </p>
              </div>
            ) : (
              <ul className="divide-y divide-[var(--border)]">
                {data.top_toxic_findings.map((finding) => {
                  const hostLabel = finding.hostname ?? finding.host_id.slice(0, 8)
                  return (
                    <li key={finding.id}>
                      <button
                        type="button"
                        onClick={() => onSelectFinding(finding)}
                        className="group flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-[var(--surface-hover)] focus-visible:bg-[var(--surface-hover)] focus-visible:outline-none"
                      >
                        <span className="mt-[2px] shrink-0">
                          <SeverityBadge severity={finding.severity} />
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                            <p className="truncate text-[13px] font-medium text-[var(--text)]">{finding.title}</p>
                            <CategoryBadge category={finding.category} />
                          </div>
                          <p className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px] text-[var(--text-muted)]">
                            <span className="font-mono text-[10.5px]">{finding.rule_id}</span>
                            <span aria-hidden="true">·</span>
                            <span className="font-medium text-[var(--text-secondary)]">{hostLabel}</span>
                            {typeof finding.port === 'number' ? (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="font-mono">
                                  {finding.service ? `${finding.service}:${finding.port}` : `:${finding.port}`}
                                </span>
                              </>
                            ) : null}
                          </p>
                          {finding.toxic_factors && finding.toxic_factors.length > 0 ? (
                            <div className="mt-1.5 flex flex-wrap gap-1">
                              {finding.toxic_factors.slice(0, 2).map((factor, index) => (
                                <span
                                  key={`${factor}-${index}`}
                                  className="inline-flex max-w-[240px] items-center gap-1 rounded-md border border-rose-500/25 bg-rose-500/[0.07] px-1.5 py-[1px] text-[10px] font-medium text-rose-600 dark:text-rose-300"
                                >
                                  <Route className="h-2.5 w-2.5 shrink-0" strokeWidth={2} />
                                  <span className="truncate">{factor}</span>
                                </span>
                              ))}
                              {finding.toxic_factors.length > 2 ? (
                                <span className="inline-flex items-center rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium text-[var(--text-muted)]">
                                  +{finding.toxic_factors.length - 2}
                                </span>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                        <ChevronRight
                          className="mt-1 h-4 w-4 shrink-0 text-[var(--text-muted)] opacity-0 transition-opacity group-hover:opacity-100"
                          strokeWidth={1.75}
                        />
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}
          </section>

          <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Fleet Hosts</h3>
                  <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                    {data.host_count}
                  </span>
                </div>
                <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">Posture and heartbeat per host.</p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('/hosts')}
                className="inline-flex items-center gap-0.5 text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
              >
                View all
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.75} />
              </button>
            </div>

            {data.hosts.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={<Server className="h-5 w-5" strokeWidth={1.75} />}
                  title="No hosts enrolled"
                  description="Install the agent on your first host to start mapping its attack surface."
                  action={
                    <button
                      type="button"
                      onClick={onEnrollClick}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white shadow-sm transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
                    >
                      <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
                      Enroll Host
                    </button>
                  }
                />
              </div>
            ) : (
              <div className="grid gap-2.5 p-4 sm:grid-cols-2">
                {data.hosts.map((host) => (
                  <button
                    key={host.id}
                    type="button"
                    onClick={() => onNavigateHost(host.id)}
                    className="group flex flex-col rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${HOST_DOT[host.status]}`}
                            aria-hidden="true"
                          />
                          <p className="truncate text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
                            {host.hostname}
                          </p>
                        </div>
                        <p className="mt-1 truncate text-[11px] text-[var(--text-muted)]">
                          {host.distro ? `${host.distro} ${host.distro_version}`.trim() : host.os || 'Unknown OS'}
                        </p>
                        <div className="mt-1.5">
                          <StatusBadge status={host.status} />
                        </div>
                      </div>
                      <PostureRing score={host.posture_score} size={42} />
                    </div>
                    <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-[var(--border)] pt-2.5">
                      <div className="flex items-center gap-2">
                        {MICRO_COUNTS.map((micro) => (
                          <span
                            key={micro.key}
                            className="inline-flex items-center gap-1 text-[10.5px] tabular-nums text-[var(--text-secondary)]"
                          >
                            <span className={`h-1.5 w-1.5 rounded-full ${micro.dot}`} aria-hidden="true" />
                            {host.finding_counts[micro.key]}
                          </span>
                        ))}
                      </div>
                      <span className="inline-flex shrink-0 items-center gap-1 text-[10.5px] text-[var(--text-muted)]">
                        <Clock className="h-3 w-3" strokeWidth={1.75} />
                        {relativeTime(host.last_heartbeat_at)}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>

        <aside className="rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Recent Drift</h3>
                <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                  {data.recent_drift.length}
                </span>
              </div>
              <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">Snapshot-to-snapshot changes.</p>
            </div>
          </div>

          {data.recent_drift.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-5 py-12 text-center">
              <span className="mb-3 flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
                <Clock className="h-4 w-4" strokeWidth={1.75} />
              </span>
              <p className="text-[12.5px] font-medium text-[var(--text)]">No drift detected</p>
              <p className="mt-1 max-w-[200px] text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                Changes between snapshots will appear here.
              </p>
            </div>
          ) : (
            <ol className="px-4 py-4">
              {data.recent_drift.map((event, index) => (
                <li key={event.id} className="relative flex gap-3 pb-4 last:pb-0">
                  {index < data.recent_drift.length - 1 ? (
                    <span
                      className="absolute left-[5px] top-3 h-full w-px bg-[var(--border)]"
                      aria-hidden="true"
                    />
                  ) : null}
                  <span
                    className={`relative z-10 mt-[5px] h-2.5 w-2.5 shrink-0 rounded-full ring-4 ring-[var(--surface)] ${DRIFT_DOT[event.severity]}`}
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-[12.5px] font-medium leading-snug text-[var(--text)]">{event.title}</p>
                      <span className="shrink-0 pt-[1px] text-[10.5px] tabular-nums text-[var(--text-muted)]">
                        {relativeTime(event.created_at)}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => onNavigateHost(event.host_id)}
                      className="mt-0.5 inline-flex max-w-full items-center gap-0.5 text-[11px] font-medium text-emerald-600 transition-colors hover:text-emerald-500 dark:text-emerald-400 dark:hover:text-emerald-300"
                    >
                      <span className="truncate">{event.hostname ?? event.host_id.slice(0, 8)}</span>
                      <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} />
                    </button>
                    <p className="mt-1 line-clamp-3 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                      {event.detail}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </aside>
      </div>
    </div>
  )
}
