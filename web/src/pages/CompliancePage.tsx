import { useCallback, useEffect, useMemo, useRef, useState, type JSX, type ReactNode } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  Clock,
  Download,
  FileJson,
  Flame,
  RefreshCw,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import { api } from '../lib/api'
import type {
  ComplianceBaseline,
  ComplianceControlFamilySummary,
  ComplianceHostMatrixRow,
  ComplianceSLAItem,
  ComplianceSummary,
  SLAStatus,
} from '../lib/types'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'
import { UiSelect } from '../components/ui/Select'

const BASELINE_OPTIONS: { value: ComplianceBaseline; label: string }[] = [
  { value: 'standard', label: 'Standard' },
  { value: 'fedramp_moderate', label: 'FedRAMP Moderate' },
  { value: 'fedramp_high', label: 'FedRAMP High' },
  { value: 'stig', label: 'DISA STIG' },
]

const BASELINE_LABELS: Record<ComplianceBaseline, string> = {
  standard: 'Standard',
  fedramp_moderate: 'FedRAMP Moderate',
  fedramp_high: 'FedRAMP High',
  stig: 'DISA STIG',
}

const FAMILY_ORDER = ['AC', 'AU', 'CM', 'IA', 'RA', 'SC', 'SI']

const FAMILY_NAMES: Record<string, string> = {
  AC: 'Access Control',
  AU: 'Audit and Accountability',
  CM: 'Configuration Management',
  IA: 'Identification and Authentication',
  RA: 'Risk Assessment',
  SC: 'System and Communications Protection',
  SI: 'System and Information Integrity',
}

const FAMILY_STATUS_LABEL: Record<string, string> = {
  pass: 'Pass',
  warn: 'Warn',
  fail: 'Fail',
}

const FAMILY_STATUS_TONE: Record<string, string> = {
  pass: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
  warn: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
  fail: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
}

const SLA_BADGE_TONE: Record<SLAStatus, string> = {
  kev_urgent: 'border-rose-500/40 bg-rose-500/[0.12] text-rose-600 dark:text-rose-300',
  overdue: 'border-rose-500/35 bg-rose-500/10 text-rose-600 dark:text-rose-300',
  due_soon: 'border-amber-500/35 bg-amber-500/10 text-amber-600 dark:text-amber-300',
  on_track: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
}

type SlaFilter = 'all' | 'kev' | 'overdue' | 'due_soon' | 'on_track'

const SLA_FILTERS: { value: SlaFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'kev', label: 'KEV' },
  { value: 'overdue', label: 'Overdue' },
  { value: 'due_soon', label: 'Due ≤ 7d' },
  { value: 'on_track', label: 'On track' },
]

type MatrixTone = 'emerald' | 'amber' | 'rose' | 'muted'

const MATRIX_TONES: Record<MatrixTone, { pill: string; dot: string }> = {
  emerald: {
    pill: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    dot: 'bg-emerald-500',
  },
  amber: {
    pill: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    dot: 'bg-amber-500',
  },
  rose: {
    pill: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    dot: 'bg-rose-500',
  },
  muted: {
    pill: 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]',
    dot: 'bg-zinc-400',
  },
}

const TOOLBAR_BUTTON =
  'inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-2.5 text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30'

function formatSlaDate(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

function prettyMac(value: string): string {
  const normalized = value.trim().toLowerCase()
  if (normalized === 'selinux') return 'SELinux'
  if (normalized === 'apparmor') return 'AppArmor'
  if (!normalized) return 'Unknown'
  return normalized.charAt(0).toUpperCase() + normalized.slice(1)
}

function macPresentation(row: ComplianceHostMatrixRow): { tone: MatrixTone; label: string } {
  const framework = (row.mac_framework ?? '').trim().toLowerCase()
  const mode = (row.mac_mode ?? '').trim().toLowerCase()
  if (!framework || framework === 'none' || framework === 'unknown' || mode === 'disabled' || mode === 'none') {
    return { tone: 'rose', label: 'Disabled' }
  }
  const label = `${prettyMac(framework)} · ${prettyMac(mode)}`
  if (mode === 'enforcing') return { tone: 'emerald', label }
  if (mode === 'permissive' || mode === 'complain') return { tone: 'amber', label }
  return { tone: 'muted', label }
}

function aslrPresentation(aslr?: number): { tone: MatrixTone; label: string } {
  if (typeof aslr !== 'number') return { tone: 'muted', label: '—' }
  if (aslr >= 2) return { tone: 'emerald', label: 'Full (2)' }
  if (aslr === 1) return { tone: 'amber', label: 'Partial (1)' }
  return { tone: 'rose', label: 'Off (0)' }
}

function FamilyStatusPill({ status }: { status: string }): JSX.Element {
  const normalized = status.toLowerCase()
  const label = FAMILY_STATUS_LABEL[normalized] ?? status
  const tone = FAMILY_STATUS_TONE[normalized] ?? 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]'
  return (
    <span className={`inline-flex shrink-0 items-center rounded-full border px-1.5 py-[1px] text-[9.5px] font-semibold leading-4 ${tone}`}>
      {label}
    </span>
  )
}

function MatrixBadge({
  tone,
  label,
  sub,
  title,
}: {
  tone: MatrixTone
  label: string
  sub?: string
  title?: string
}): JSX.Element {
  const styles = MATRIX_TONES[tone]
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span
        className={`inline-flex w-fit items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10px] font-medium leading-5 ${styles.pill}`}
      >
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${styles.dot}`} aria-hidden="true" />
        {label}
      </span>
      {sub ? (
        <span className="max-w-[160px] truncate text-[10px] text-[var(--text-muted)]" title={title ?? sub}>
          {sub}
        </span>
      ) : null}
    </div>
  )
}

function SlaBadge({ item }: { item: ComplianceSLAItem }): JSX.Element {
  const tone = SLA_BADGE_TONE[item.sla_status] ?? SLA_BADGE_TONE.on_track
  const pill = `inline-flex items-center gap-1 rounded-full border px-2 py-[1px] text-[10.5px] font-semibold leading-5 ${tone}`

  if (item.sla_status === 'kev_urgent') {
    return (
      <div className="flex flex-col items-start gap-1">
        <span className={`${pill} uppercase tracking-[0.04em]`}>
          <Flame className="h-2.5 w-2.5" strokeWidth={2.5} aria-hidden="true" />
          KEV 15d
        </span>
        <span className="whitespace-nowrap text-[10px] tabular-nums text-[var(--text-muted)]">
          {item.days_remaining}d left
        </span>
      </div>
    )
  }

  if (item.sla_status === 'overdue') {
    return (
      <div className="flex flex-col items-start gap-1">
        <span className={pill}>Overdue {Math.abs(item.days_remaining)}d</span>
        {item.kev ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-orange-500/30 bg-orange-500/10 px-1.5 py-[1px] text-[9.5px] font-semibold uppercase tracking-[0.04em] text-orange-600 dark:text-orange-300">
            <Flame className="h-2.5 w-2.5" strokeWidth={2.5} aria-hidden="true" />
            KEV 15d
          </span>
        ) : null}
      </div>
    )
  }

  if (item.sla_status === 'due_soon') {
    return <span className={pill}>Due in {item.days_remaining}d</span>
  }

  return <span className={pill}>On track · {item.days_remaining}d</span>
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

function ComplianceSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-[104px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-7">
        {Array.from({ length: 7 }).map((_, index) => (
          <div key={index} className="h-[118px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
      <div className="h-64 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="h-56 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
    </div>
  )
}

export function CompliancePage({
  onSelectFindingById,
  onNavigateHost,
  refreshKey,
}: {
  onSelectFindingById: (findingId: string) => void
  onNavigateHost: (hostId: string) => void
  refreshKey: number
}): JSX.Element {
  const [summary, setSummary] = useState<ComplianceSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)
  const [baseline, setBaseline] = useState<ComplianceBaseline>('standard')
  const [savingBaseline, setSavingBaseline] = useState(false)
  const [selectedFamily, setSelectedFamily] = useState<string | null>(null)
  const [slaFilter, setSlaFilter] = useState<SlaFilter>('all')
  const loadSeqRef = useRef(0)

  const loadSummary = useCallback(async () => {
    const seq = ++loadSeqRef.current
    setLoading(true)
    try {
      const result = await api.complianceSummary()
      if (seq !== loadSeqRef.current) return
      setSummary(result)
      setBaseline(result.baseline)
      setError(null)
    } catch (err) {
      if (seq !== loadSeqRef.current) return
      setError(err instanceof Error ? err.message : 'Unable to load compliance posture.')
    } finally {
      if (seq === loadSeqRef.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadSummary()
  }, [loadSummary, refreshKey, reloadToken])

  const refresh = () => setReloadToken((token) => token + 1)

  const handleBaselineChange = async (next: string) => {
    if (savingBaseline) return
    const value = next as ComplianceBaseline
    const previous = summary?.baseline ?? baseline
    setBaseline(value)
    setSavingBaseline(true)
    try {
      const fedrampMode = value !== 'standard'
      await api.updatePolicy({ compliance_baseline: value, fedramp_mode: fedrampMode })
      toast.success(
        `Compliance baseline set to ${BASELINE_LABELS[value] ?? value}${fedrampMode ? ' (FedRAMP mode on)' : ' (FedRAMP mode off)'}.`,
      )
    } catch (err) {
      setBaseline(previous)
      toast.error(err instanceof Error ? err.message : 'Unable to update the compliance baseline.')
      setSavingBaseline(false)
      return
    }
    try {
      await loadSummary()
    } finally {
      setSavingBaseline(false)
    }
  }

  const families = useMemo(() => {
    const all = summary?.control_families ?? []
    const known = FAMILY_ORDER.map((code) => all.find((family) => family.family === code)).filter(
      (family): family is ComplianceControlFamilySummary => Boolean(family),
    )
    const extras = all.filter((family) => !FAMILY_ORDER.includes(family.family))
    return [...known, ...extras]
  }, [summary])

  const filteredItems = useMemo(() => {
    const items = summary?.sla_items ?? []
    return items.filter((item) => {
      const controls = item.controls ?? []
      if (selectedFamily && !controls.some((control) => control.startsWith(`${selectedFamily}-`))) return false
      switch (slaFilter) {
        case 'kev':
          return item.kev || item.sla_status === 'kev_urgent'
        case 'overdue':
          return item.sla_status === 'overdue'
        case 'due_soon':
          return item.sla_status === 'due_soon' || (item.sla_status === 'kev_urgent' && item.days_remaining <= 7)
        case 'on_track':
          return item.sla_status === 'on_track'
        default:
          return true
      }
    })
  }, [summary, selectedFamily, slaFilter])

  const slaTotal = summary?.sla_items?.length ?? 0
  const filtersActive = selectedFamily !== null || slaFilter !== 'all'
  const resetFilters = () => {
    setSelectedFamily(null)
    setSlaFilter('all')
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Compliance &amp; ConMon</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          NIST SP 800-53 Rev 5 control coverage, FedRAMP ConMon remediation SLAs, and host hardening posture.
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <div className={savingBaseline ? 'pointer-events-none opacity-60' : ''}>
          <UiSelect
            aria-label="Compliance baseline"
            value={baseline}
            onValueChange={(value) => void handleBaselineChange(value)}
            options={BASELINE_OPTIONS}
            className="w-[176px]"
          />
        </div>
        <a href="/api/v1/compliance/poam.csv" download="vulnfrog-poam.csv" className={TOOLBAR_BUTTON}>
          <Download className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
          Export POA&amp;M (CSV)
        </a>
        <a
          href="/api/v1/compliance/oscal.json"
          download="vulnfrog-oscal-assessment-results.json"
          className={TOOLBAR_BUTTON}
        >
          <FileJson className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
          Export OSCAL (JSON)
        </a>
        <button
          type="button"
          onClick={refresh}
          disabled={loading || savingBaseline}
          className={`${TOOLBAR_BUTTON} disabled:cursor-not-allowed disabled:opacity-60`}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.75} aria-hidden="true" />
          Refresh
        </button>
      </div>
    </div>
  )

  const errorBanner = error ? (
    <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
      <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
      <span className="min-w-0 flex-1 truncate">{error}</span>
      <button type="button" onClick={refresh} className="font-medium underline-offset-2 hover:underline">
        Retry
      </button>
    </div>
  ) : null

  if (!summary) {
    return (
      <div className="space-y-5">
        {header}
        {errorBanner}
        {loading ? (
          <ComplianceSkeleton />
        ) : (
          <EmptyState
            icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
            title="Compliance posture unavailable"
            description="Vulnfrog could not load the compliance summary for this workspace."
            action={
              <button type="button" onClick={refresh} className={TOOLBAR_BUTTON}>
                <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.75} />
                Retry
              </button>
            }
          />
        )}
      </div>
    )
  }

  const dueOrKev = (summary.sla_items ?? []).filter(
    (item) => item.kev || item.sla_status === 'due_soon' || (item.sla_status === 'kev_urgent' && item.days_remaining <= 7),
  ).length
  const hosts = summary.host_matrix ?? []

  return (
    <div className="space-y-5">
      {header}

      {errorBanner}

      <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <KpiCard
            label="Control Pass Rate"
            value={`${summary.control_pass_rate}%`}
            subtitle={`Readiness score ${summary.readiness_score}/100`}
            icon={<ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} />}
          />
          <KpiCard
            label="SLA Overdue"
            value={`${summary.sla.overdue}`}
            subtitle={`of ${summary.sla.total_open} open SLA items`}
            tone={
              summary.sla.overdue > 0
                ? 'text-rose-600 dark:text-rose-400'
                : 'text-emerald-600 dark:text-emerald-400'
            }
            icon={<Clock className="h-3.5 w-3.5" strokeWidth={1.75} />}
          />
          <KpiCard
            label="Due ≤ 7d & KEV"
            value={`${dueOrKev}`}
            subtitle={`${summary.sla.kev_open} CISA KEV (15d clock)`}
            tone={dueOrKev > 0 ? 'text-amber-600 dark:text-amber-400' : undefined}
            icon={<Flame className="h-3.5 w-3.5" strokeWidth={1.75} />}
          />
          <KpiCard
            label="Fleet FIPS & Auditd"
            value={`${summary.fleet_fips_ready}/${summary.total_hosts} FIPS`}
            subtitle={`${summary.fleet_auditd_ready}/${summary.total_hosts} Auditd active`}
            icon={<Server className="h-3.5 w-3.5" strokeWidth={1.75} />}
          />
        </div>

        <section className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
              NIST SP 800-53 Rev 5 Families
            </h3>
            <p className="text-[10.5px] text-[var(--text-muted)]">Select a family to filter the ConMon table.</p>
          </div>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-7">
            {families.map((family) => {
              const active = selectedFamily === family.family
              const controls = family.controls ?? []
              const name = family.name || FAMILY_NAMES[family.family] || family.family
              return (
                <button
                  key={family.family}
                  type="button"
                  onClick={() => setSelectedFamily((current) => (current === family.family ? null : family.family))}
                  aria-pressed={active}
                  aria-label={`Filter by ${family.family} controls`}
                  title={`Filter by ${family.family} controls`}
                  className={[
                    'flex flex-col gap-1.5 rounded-xl border p-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                    active
                      ? 'border-emerald-500/50 bg-emerald-500/[0.06] ring-1 ring-emerald-500/20'
                      : 'border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)]',
                  ].join(' ')}
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="font-mono text-[12px] font-semibold tracking-[-0.01em] text-[var(--text)]">
                      {family.family}
                    </span>
                    <FamilyStatusPill status={family.status} />
                  </div>
                  <p className="line-clamp-2 text-[10.5px] font-medium leading-tight text-[var(--text-secondary)]">
                    {name}
                  </p>
                  <p className="text-[10.5px] tabular-nums text-[var(--text-muted)]">
                    {family.open_findings === 0 ? '0 open' : `${family.open_findings} open`}
                  </p>
                  <div className="flex flex-wrap gap-1">
                    {controls.length > 0 ? (
                      controls.slice(0, 3).map((control) => (
                        <span
                          key={control}
                          className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1 py-[1px] font-mono text-[9px] text-[var(--text-secondary)]"
                        >
                          {control}
                        </span>
                      ))
                    ) : (
                      <span className="text-[10px] text-[var(--text-muted)]">—</span>
                    )}
                    {controls.length > 3 ? (
                      <span className="text-[9px] text-[var(--text-muted)]">+{controls.length - 3}</span>
                    ) : null}
                  </div>
                </button>
              )
            })}
          </div>
        </section>

        <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
                  ConMon Remediation SLA
                </h3>
                <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                  {filteredItems.length} of {slaTotal}
                </span>
                {selectedFamily ? (
                  <button
                    type="button"
                    onClick={() => setSelectedFamily(null)}
                    className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-[1px] text-[10px] font-medium text-emerald-700 transition-colors hover:bg-emerald-500/20 dark:text-emerald-300"
                  >
                    Family: {selectedFamily}
                    <X className="h-2.5 w-2.5" strokeWidth={2.5} aria-hidden="true" />
                  </button>
                ) : null}
              </div>
              <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
                FedRAMP ConMon countdown for every open finding and deviation.
              </p>
            </div>
            <div className="inline-flex flex-wrap rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
              {SLA_FILTERS.map((option) => {
                const active = slaFilter === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => setSlaFilter(option.value)}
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
          </div>

          {filteredItems.length === 0 ? (
            <div className="p-4">
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" strokeWidth={1.75} />}
                title="No SLA items match these filters"
                description={
                  filtersActive
                    ? 'Clear the control family or SLA filter to see the full remediation backlog.'
                    : 'No open findings carry a remediation SLA in this baseline.'
                }
                action={
                  filtersActive ? (
                    <button type="button" onClick={resetFilters} className={TOOLBAR_BUTTON}>
                      Clear filters
                    </button>
                  ) : undefined
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[1080px] border-collapse text-left">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    <th className="px-3 py-2 font-semibold">SLA</th>
                    <th className="px-3 py-2 font-semibold">Finding</th>
                    <th className="px-3 py-2 font-semibold">NIST Controls</th>
                    <th className="px-3 py-2 font-semibold">Host</th>
                    <th className="px-3 py-2 font-semibold">Severity</th>
                    <th className="px-3 py-2 font-semibold">Due</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {filteredItems.map((item) => (
                    <tr
                      key={item.poam_id}
                      tabIndex={0}
                      onClick={() => onSelectFindingById(item.finding_id)}
                      onKeyDown={(event) => {
                        if (event.target !== event.currentTarget) return
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          onSelectFindingById(item.finding_id)
                        }
                      }}
                      className="cursor-pointer transition-colors hover:bg-[var(--surface-hover)] focus-visible:bg-[var(--surface-hover)] focus-visible:outline-none"
                    >
                      <td className="px-3 py-2.5 align-top">
                        <SlaBadge item={item} />
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <div className="max-w-[360px]">
                          <p className="truncate text-[12.5px] font-medium text-[var(--text)]" title={item.title}>
                            {item.title}
                          </p>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[10px] text-[var(--text-muted)]">
                            <span>{item.poam_id}</span>
                            <span className="text-[var(--border-strong)]" aria-hidden="true">
                              ·
                            </span>
                            <span className="truncate">{item.rule_id}</span>
                          </div>
                          {item.deviation_note ? (
                            <p className="mt-1 truncate text-[10px] text-amber-600 dark:text-amber-300" title={item.deviation_note}>
                              {item.deviation_note}
                            </p>
                          ) : null}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap gap-1">
                          {(item.controls ?? []).length > 0 ? (
                            (item.controls ?? []).map((control) => (
                              <span
                                key={control}
                                className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[9.5px] text-[var(--text-secondary)]"
                              >
                                {control}
                              </span>
                            ))
                          ) : (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <button
                          type="button"
                          onClick={(event) => {
                            event.stopPropagation()
                            onNavigateHost(item.host_id)
                          }}
                          className="inline-flex max-w-[170px] items-center gap-1 text-[12px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
                        >
                          <span className="truncate">{item.hostname}</span>
                          <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} aria-hidden="true" />
                        </button>
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <SeverityBadge severity={item.severity} />
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <p className="whitespace-nowrap text-[11px] tabular-nums text-[var(--text-secondary)]">
                          {formatSlaDate(item.sla_due_at)}
                        </p>
                        <p className="mt-0.5 text-[10px] text-[var(--text-muted)]">{item.sla_days}d SLA</p>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          <div className="border-b border-[var(--border)] px-4 py-3">
            <div className="flex items-center gap-2">
              <Server className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
                Host Compliance Matrix
              </h3>
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              FIPS 140-3, auditd, MAC, ASLR, time sync, and patching posture per server.
            </p>
          </div>

          {hosts.length === 0 ? (
            <div className="p-4">
              <EmptyState
                icon={<Server className="h-5 w-5" strokeWidth={1.75} />}
                title="No hosts enrolled"
                description="Enroll a Linux server and wait for its first snapshot to see compliance posture."
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] border-collapse text-left">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    <th className="px-3 py-2 font-semibold">Host</th>
                    <th className="px-3 py-2 font-semibold">FIPS 140-3</th>
                    <th className="px-3 py-2 font-semibold">Auditd</th>
                    <th className="px-3 py-2 font-semibold">MAC</th>
                    <th className="px-3 py-2 font-semibold">ASLR</th>
                    <th className="px-3 py-2 font-semibold">Time Sync</th>
                    <th className="px-3 py-2 font-semibold">Auto-Updates</th>
                    <th className="px-3 py-2 font-semibold">Checks</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {hosts.map((row) => {
                    const mac = macPresentation(row)
                    const aslr = aslrPresentation(row.aslr)
                    const checksPct = row.total_checks > 0 ? Math.round((row.pass_count / row.total_checks) * 100) : 0
                    const checksTone =
                      checksPct >= 80 ? 'bg-emerald-500' : checksPct >= 50 ? 'bg-amber-500' : 'bg-rose-500'
                    return (
                      <tr key={row.host_id} className="transition-colors hover:bg-[var(--surface-hover)]">
                        <td className="px-3 py-2.5 align-top">
                          <button
                            type="button"
                            onClick={() => onNavigateHost(row.host_id)}
                            className="inline-flex max-w-[190px] items-center gap-1 text-[12.5px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
                          >
                            <span className="truncate">{row.hostname}</span>
                            <ArrowUpRight className="h-3 w-3 shrink-0" strokeWidth={2} aria-hidden="true" />
                          </button>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            <StatusBadge status={row.host_status} />
                            {row.distro ? (
                              <span className="max-w-[120px] truncate text-[10px] text-[var(--text-muted)]">
                                {row.distro}
                              </span>
                            ) : null}
                          </div>
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">Pending</span>
                          ) : row.fips_enabled ? (
                            <MatrixBadge
                              tone="emerald"
                              label="Enabled"
                              sub={row.crypto_policy || 'FIPS crypto policy'}
                              title={row.crypto_policy}
                            />
                          ) : (
                            <MatrixBadge tone="muted" label="Off" sub="FIPS not enforced" />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          ) : row.auditd_active ? (
                            <MatrixBadge tone="emerald" label={`Active (${row.audit_rule_count} rules)`} />
                          ) : (
                            <MatrixBadge tone="rose" label="Inactive" />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          ) : (
                            <MatrixBadge tone={mac.tone} label={mac.label} />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          ) : (
                            <MatrixBadge tone={aslr.tone} label={aslr.label} />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          ) : row.time_sync_active ? (
                            <MatrixBadge
                              tone="emerald"
                              label="Active"
                              sub={row.time_sync_service || 'NTP'}
                              title={row.time_sync_service}
                            />
                          ) : (
                            <MatrixBadge tone="amber" label="Missing" />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">—</span>
                          ) : row.auto_updates_enabled ? (
                            <MatrixBadge tone="emerald" label="Enabled" />
                          ) : (
                            <MatrixBadge tone="muted" label="Off" />
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-top">
                          {!row.collected ? (
                            <span className="text-[11px] text-[var(--text-muted)]">Pending</span>
                          ) : (
                            <div className="min-w-[72px]">
                              <p className="text-[11.5px] font-medium tabular-nums text-[var(--text)]">
                                {row.pass_count}/{row.total_checks}
                              </p>
                              <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                                <div className={`h-full rounded-full ${checksTone}`} style={{ width: `${checksPct}%` }} />
                              </div>
                            </div>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
