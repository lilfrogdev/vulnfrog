import { useCallback, useEffect, useRef, useState, type FormEvent, type JSX } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  Bug,
  Flame,
  Globe,
  Loader2,
  Lock,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Siren,
  Sparkles,
  Terminal,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import type {
  TriageAdvisory,
  TriageHostResult,
  TriageMatchedAsset,
  TriageRequest,
  TriageResponse,
  TriageVerdict,
} from '../lib/types'
import type { TriageInitialQuery } from '../lib/router'
import { relativeTime } from '../lib/utils'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { CopyButton } from '../components/CopyButton'
import { EmptyState } from '../components/EmptyState'

type Mode = 'cve' | 'zero_day'

const MODES: { value: Mode; label: string }[] = [
  { value: 'cve', label: 'CVE / GHSA ID' },
  { value: 'zero_day', label: 'Zero-Day / Package' },
]

const PRESETS: { label: string; mode: Mode; cve?: string; pkg?: string }[] = [
  { label: 'CVE-2024-6387', mode: 'cve', cve: 'CVE-2024-6387' },
  { label: 'CVE-2024-3094', mode: 'cve', cve: 'CVE-2024-3094' },
  { label: 'CVE-2024-21626', mode: 'cve', cve: 'CVE-2024-21626' },
  { label: 'openssl', mode: 'zero_day', pkg: 'openssl' },
  { label: 'postgresql-15', mode: 'zero_day', pkg: 'postgresql-15' },
]

const VERDICTS: {
  key: TriageVerdict
  label: string
  Icon: LucideIcon
  pill: string
  count: string
  dot: string
  activeCard: string
}[] = [
  {
    key: 'exploitable_now',
    label: 'Exploitable Now',
    Icon: Siren,
    pill: 'border-rose-500/35 bg-rose-500/10 text-rose-600 dark:text-rose-300',
    count: 'text-rose-600 dark:text-rose-400',
    dot: 'bg-rose-500',
    activeCard: 'border-rose-500/50 bg-rose-500/[0.06] ring-1 ring-rose-500/20',
  },
  {
    key: 'internal_only',
    label: 'Internal Only',
    Icon: Lock,
    pill: 'border-amber-500/35 bg-amber-500/10 text-amber-600 dark:text-amber-300',
    count: 'text-amber-600 dark:text-amber-400',
    dot: 'bg-amber-500',
    activeCard: 'border-amber-500/50 bg-amber-500/[0.06] ring-1 ring-amber-500/20',
  },
  {
    key: 'present_mitigated',
    label: 'Present, Mitigated',
    Icon: ShieldCheck,
    pill: 'border-sky-500/35 bg-sky-500/10 text-sky-600 dark:text-sky-300',
    count: 'text-sky-600 dark:text-sky-400',
    dot: 'bg-sky-500',
    activeCard: 'border-sky-500/50 bg-sky-500/[0.06] ring-1 ring-sky-500/20',
  },
  {
    key: 'not_affected',
    label: 'Not Affected',
    Icon: ShieldX,
    pill: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300',
    count: 'text-emerald-600 dark:text-emerald-400',
    dot: 'bg-emerald-500',
    activeCard: 'border-emerald-500/50 bg-emerald-500/[0.06] ring-1 ring-emerald-500/20',
  },
]

const VERDICT_BY_KEY = new Map(VERDICTS.map((verdict) => [verdict.key, verdict]))

const INPUT_CLASS =
  'h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 text-[12.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/50 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/15'

function epssPercent(score?: number): string | null {
  if (typeof score !== 'number' || Number.isNaN(score)) return null
  const pct = score <= 1 ? score * 100 : score
  return `${pct.toFixed(1)}%`
}

function cvssTone(score: number): string {
  if (score >= 9) return 'border-rose-500/35 bg-rose-500/10 text-rose-600 dark:text-rose-300'
  if (score >= 7) return 'border-orange-500/35 bg-orange-500/10 text-orange-600 dark:text-orange-300'
  if (score >= 4) return 'border-amber-500/35 bg-amber-500/10 text-amber-600 dark:text-amber-300'
  return 'border-sky-500/35 bg-sky-500/10 text-sky-600 dark:text-sky-300'
}

function amplifierTone(label: string): string {
  const normalized = label.toLowerCase()
  if (normalized.includes('kev') || normalized.includes('public')) {
    return 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
  }
  if (normalized.includes('epss') || normalized.includes('root')) {
    return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300'
  }
  if (normalized.includes('privileged')) {
    return 'border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-300'
  }
  return 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]'
}

function matchedAssetLabel(asset: TriageMatchedAsset): string {
  if (asset.kind === 'port' || typeof asset.port === 'number') {
    const endpoint = asset.bind_address ? `${asset.bind_address}:${asset.port}` : `:${asset.port}`
    const suffix = asset.firewall ? ` (${asset.firewall})` : ''
    return `${endpoint}${suffix}`
  }
  const base = [asset.name, asset.version].filter(Boolean).join('@')
  if (asset.container_name) return `ctr: ${asset.container_name} · ${base}`
  return base
}

function AdvisoryCard({ advisory }: { advisory: TriageAdvisory }): JSX.Element {
  const fixedVersions = Array.from(
    new Set([
      ...(advisory.fixed_versions ?? []),
      ...(advisory.affected_packages ?? [])
        .map((pkg) => pkg.fixed)
        .filter((version): version is string => Boolean(version)),
    ]),
  )
  const epss = epssPercent(advisory.epss_score)

  return (
    <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
            <Bug className="h-3.5 w-3.5" strokeWidth={1.75} />
          </span>
          <span className="font-mono text-[14px] font-semibold tracking-[-0.01em] text-[var(--text)]">{advisory.id}</span>
          <SeverityBadge severity={advisory.severity} />
          {typeof advisory.cvss_score === 'number' ? (
            <span
              className={`inline-flex items-center rounded-full border px-2 py-[1px] text-[10px] font-semibold tabular-nums leading-5 ${cvssTone(advisory.cvss_score)}`}
            >
              CVSS {advisory.cvss_score.toFixed(1)}
            </span>
          ) : null}
          {advisory.kev ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2 py-[1px] text-[10px] font-bold uppercase tracking-[0.05em] leading-5 text-rose-600 dark:text-rose-300">
              <Flame className="h-2.5 w-2.5" strokeWidth={2.5} />
              CISA KEV
            </span>
          ) : null}
          {epss ? (
            <span className="inline-flex items-center rounded-full border border-amber-500/25 bg-amber-500/10 px-2 py-[1px] text-[10px] font-medium tabular-nums leading-5 text-amber-600 dark:text-amber-300">
              EPSS {epss}
            </span>
          ) : null}
          {advisory.attack_vector ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-[1px] text-[10px] font-medium capitalize leading-5 text-[var(--text-secondary)]">
              <Globe className="h-2.5 w-2.5" strokeWidth={2} />
              {advisory.attack_vector.replace(/_/g, ' ')}
            </span>
          ) : null}
          {advisory.auth_gated ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-[1px] text-[10px] font-medium leading-5 text-[var(--text-muted)]">
              Auth-gated
            </span>
          ) : null}
        </div>
        {advisory.source ? (
          <span className="shrink-0 font-mono text-[10px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
            {advisory.source}
          </span>
        ) : null}
      </div>
      <div className="px-4 py-3">
        <p className="text-[12.5px] leading-relaxed text-[var(--text-secondary)]">{advisory.summary}</p>
        {fixedVersions.length > 0 ? (
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
              Fixed in
            </span>
            {fixedVersions.map((version) => (
              <span
                key={version}
                className="rounded-md border border-emerald-500/25 bg-emerald-500/[0.07] px-1.5 py-[1px] font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-300"
              >
                {version}
              </span>
            ))}
          </div>
        ) : null}
        {advisory.aliases && advisory.aliases.length > 0 ? (
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Aliases</span>
            {advisory.aliases.map((alias) => (
              <span
                key={alias}
                className="rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[10px] text-[var(--text-secondary)]"
              >
                {alias}
              </span>
            ))}
          </div>
        ) : null}
      </div>
    </section>
  )
}

function HostVerdictCard({
  host,
  onNavigateHost,
}: {
  host: TriageHostResult
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  const verdict = VERDICT_BY_KEY.get(host.verdict) ?? VERDICT_BY_KEY.get('not_affected')

  return (
    <article className="flex flex-col rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
        <div className="min-w-0">
          <button
            type="button"
            onClick={() => onNavigateHost(host.host_id)}
            className="group inline-flex max-w-full items-center gap-1.5 text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
          >
            <span className="truncate">{host.hostname}</span>
            <ArrowUpRight
              className="h-3.5 w-3.5 shrink-0 opacity-0 transition-opacity group-hover:opacity-100"
              strokeWidth={2}
            />
          </button>
          <p className="mt-0.5 truncate text-[11px] text-[var(--text-muted)]">{host.distro || 'Unknown distro'}</p>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            <StatusBadge status={host.host_status} />
            {verdict ? (
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-semibold leading-5 ${verdict.pill}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${verdict.dot}`} aria-hidden="true" />
                {verdict.label}
              </span>
            ) : null}
          </div>
        </div>
      </div>

      <div className="flex-1 space-y-3 px-4 py-3">
        {host.amplifiers && host.amplifiers.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1">
            {host.amplifiers.map((amplifier) => (
              <span
                key={amplifier}
                className={`inline-flex items-center gap-1 rounded-full border px-2 py-[1px] text-[10px] font-medium leading-5 ${amplifierTone(amplifier)}`}
              >
                {amplifier}
              </span>
            ))}
          </div>
        ) : null}

        {host.matched_assets.length > 0 ? (
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Matched assets</p>
            <div className="mt-1 flex flex-wrap gap-1">
              {host.matched_assets.map((asset, index) => (
                <span
                  key={`${asset.kind}-${asset.name}-${index}`}
                  className="max-w-full truncate rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[10px] text-[var(--text-secondary)]"
                  title={matchedAssetLabel(asset)}
                >
                  {matchedAssetLabel(asset)}
                </span>
              ))}
            </div>
          </div>
        ) : null}

        {host.reasons.length > 0 ? (
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Evidence / Proof</p>
            <ul className="mt-1 space-y-1">
              {host.reasons.map((reason, index) => (
                <li key={`${reason}-${index}`} className="flex items-start gap-1.5 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                  <span className={`mt-[6px] h-1 w-1 shrink-0 rounded-full ${verdict?.dot ?? 'bg-zinc-400'}`} aria-hidden="true" />
                  <span className="min-w-0 flex-1">{reason}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>

      {host.remediation ? (
        <div className="border-t border-[var(--border)] px-4 py-3">
          <p className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Patch command</p>
          <div className="dark mt-1 flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-2">
            <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" strokeWidth={1.75} />
            <code className="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono text-[11px] text-zinc-100">
              {host.remediation}
            </code>
            <CopyButton text={host.remediation} />
          </div>
        </div>
      ) : null}
    </article>
  )
}

function ResultsSkeleton(): JSX.Element {
  return (
    <div className="space-y-4" aria-hidden="true">
      <div className="h-[92px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="h-[84px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
      <div className="grid gap-3 xl:grid-cols-2">
        {Array.from({ length: 2 }).map((_, index) => (
          <div key={index} className="h-56 animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        ))}
      </div>
    </div>
  )
}

export function TriagePage({
  initialQuery,
  demoMode,
  onNavigateHost,
}: {
  initialQuery?: TriageInitialQuery
  demoMode: boolean
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  const [mode, setMode] = useState<Mode>(initialQuery?.cve_id ? 'cve' : initialQuery ? 'zero_day' : 'cve')
  const [cveId, setCveId] = useState(initialQuery?.cve_id ?? '')
  const [pkg, setPkg] = useState(initialQuery?.package ?? '')
  const [versionLt, setVersionLt] = useState('')
  const [image, setImage] = useState(initialQuery?.image ?? '')
  const [service, setService] = useState(initialQuery?.service ?? '')
  const [port, setPort] = useState(initialQuery?.port ? String(initialQuery.port) : '')

  const [result, setResult] = useState<TriageResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [verdictFilter, setVerdictFilter] = useState<TriageVerdict | null>(null)

  const requestId = useRef(0)
  const lastPayload = useRef<TriageRequest | null>(null)

  const runTriage = useCallback(async (payload: TriageRequest) => {
    const id = requestId.current + 1
    requestId.current = id
    lastPayload.current = payload
    setLoading(true)
    setError(null)
    setVerdictFilter(null)
    try {
      const response = await api.triage(payload)
      if (requestId.current !== id) return
      setResult(response)
    } catch (err) {
      if (requestId.current !== id) return
      setResult(null)
      setError(err instanceof Error ? err.message : 'Triage failed. Try again in a moment.')
    } finally {
      if (requestId.current === id) setLoading(false)
    }
  }, [])

  const initialKey = initialQuery ? JSON.stringify(initialQuery) : ''

  useEffect(() => {
    if (!initialQuery) return
    if (initialQuery.cve_id) {
      setMode('cve')
      setCveId(initialQuery.cve_id)
      void runTriage({ cve_id: initialQuery.cve_id })
      return
    }
    const payload: TriageRequest = {}
    if (initialQuery.package) payload.package = initialQuery.package
    if (initialQuery.image) payload.image = initialQuery.image
    if (initialQuery.service) payload.service = initialQuery.service
    if (typeof initialQuery.port === 'number') payload.port = initialQuery.port
    setMode('zero_day')
    setPkg(initialQuery.package ?? '')
    setVersionLt('')
    setImage(initialQuery.image ?? '')
    setService(initialQuery.service ?? '')
    setPort(initialQuery.port ? String(initialQuery.port) : '')
    if (Object.keys(payload).length > 0) void runTriage(payload)
    // Re-run only when the incoming query content changes, not on every parent render.
  }, [initialKey, runTriage])

  const buildPayload = (): TriageRequest | null => {
    if (mode === 'cve') {
      const id = cveId.trim()
      return id ? { cve_id: id } : null
    }
    const payload: TriageRequest = {}
    const packageName = pkg.trim()
    if (packageName) {
      payload.package = packageName
      if (versionLt.trim()) payload.version_lt = versionLt.trim()
    }
    if (image.trim()) payload.image = image.trim()
    if (service.trim()) payload.service = service.trim()
    const parsedPort = Number.parseInt(port, 10)
    if (Number.isFinite(parsedPort) && parsedPort > 0) payload.port = parsedPort
    return Object.keys(payload).length > 0 ? payload : null
  }

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (mode === 'zero_day' && versionLt.trim() && !pkg.trim() && !image.trim() && !service.trim() && !port.trim()) {
      setError('Enter a package name when specifying Version <.')
      return
    }
    const payload = buildPayload()
    if (!payload) {
      setError(
        mode === 'cve'
          ? 'Enter a CVE or GHSA ID to triage.'
          : 'Enter a package, image, service, or port to triage.',
      )
      return
    }
    void runTriage(payload)
  }

  const runPreset = (preset: (typeof PRESETS)[number]) => {
    if (preset.mode === 'cve' && preset.cve) {
      setMode('cve')
      setCveId(preset.cve)
      void runTriage({ cve_id: preset.cve })
      return
    }
    if (preset.pkg) {
      setMode('zero_day')
      setPkg(preset.pkg)
      setVersionLt('')
      setImage('')
      setService('')
      setPort('')
      void runTriage({ package: preset.pkg })
    }
  }

  const retry = () => {
    const payload = lastPayload.current ?? buildPayload()
    if (payload) void runTriage(payload)
  }

  const advisory = result?.advisory
  const filteredHosts = result
    ? verdictFilter
      ? result.hosts.filter((host) => host.verdict === verdictFilter)
      : result.hosts
    : []
  const activeVerdict = verdictFilter ? VERDICT_BY_KEY.get(verdictFilter) : null

  const header = (
    <div>
      <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">CVE &amp; Zero-Day Triage</h2>
      <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
        Ask Vulnfrog: Are we vulnerable — and actually exploitable right now?
      </p>
    </div>
  )

  return (
    <div className="space-y-5">
      {header}

      <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
          <div>
            <div className="flex items-center gap-2">
              <ScanSearch className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Query Console</h3>
            </div>
            <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
              Map a CVE or package to every affected host, asset, and patch.
            </p>
          </div>
          <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5">
            {MODES.map((option) => {
              const active = mode === option.value
              return (
                <button
                  key={option.value}
                  type="button"
                  onClick={() => setMode(option.value)}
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

        <form onSubmit={handleSubmit} className="space-y-3 px-4 py-4">
          {mode === 'cve' ? (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <div className="min-w-0 flex-1">
                <label htmlFor="triage-cve" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  CVE / GHSA ID
                </label>
                <input
                  id="triage-cve"
                  value={cveId}
                  onChange={(event) => setCveId(event.target.value)}
                  placeholder="CVE-2024-6387 or GHSA-xxxx-xxxx-xxxx"
                  autoComplete="off"
                  spellCheck={false}
                  className={`${INPUT_CLASS} font-mono`}
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="inline-flex h-9 shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-4 text-[12px] font-medium text-white shadow-sm transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
              >
                {loading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                ) : (
                  <ScanSearch className="h-3.5 w-3.5" strokeWidth={2} />
                )}
                {loading ? 'Triaging…' : 'Run Triage'}
              </button>
            </div>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <label htmlFor="triage-package" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Package
                  </label>
                  <input
                    id="triage-package"
                    value={pkg}
                    onChange={(event) => setPkg(event.target.value)}
                    placeholder="openssl"
                    autoComplete="off"
                    spellCheck={false}
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
                <div>
                  <label htmlFor="triage-version" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Version &lt;
                  </label>
                  <input
                    id="triage-version"
                    value={versionLt}
                    onChange={(event) => setVersionLt(event.target.value)}
                    placeholder="3.0.13"
                    autoComplete="off"
                    spellCheck={false}
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
                <div>
                  <label htmlFor="triage-image" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Container Image
                  </label>
                  <input
                    id="triage-image"
                    value={image}
                    onChange={(event) => setImage(event.target.value)}
                    placeholder="nginx:1.25"
                    autoComplete="off"
                    spellCheck={false}
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
                <div>
                  <label htmlFor="triage-service" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Service
                  </label>
                  <input
                    id="triage-service"
                    value={service}
                    onChange={(event) => setService(event.target.value)}
                    placeholder="sshd"
                    autoComplete="off"
                    spellCheck={false}
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
                <div>
                  <label htmlFor="triage-port" className="mb-1 block text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Port
                  </label>
                  <input
                    id="triage-port"
                    value={port}
                    onChange={(event) => setPort(event.target.value.replace(/[^0-9]/g, ''))}
                    placeholder="22"
                    inputMode="numeric"
                    autoComplete="off"
                    className={`${INPUT_CLASS} font-mono`}
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-emerald-600 px-4 text-[12px] font-medium text-white shadow-sm transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
                >
                  {loading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                  ) : (
                    <ScanSearch className="h-3.5 w-3.5" strokeWidth={2} />
                  )}
                  {loading ? 'Triaging…' : 'Run Triage'}
                </button>
              </div>
            </>
          )}
        </form>

        <div
          className={[
            'flex flex-wrap items-center gap-1.5 border-t border-[var(--border)] px-4 py-3',
            demoMode ? 'bg-emerald-500/[0.04]' : '',
          ].join(' ')}
        >
          <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
            {demoMode ? (
              <Sparkles className="h-3 w-3 text-emerald-600 dark:text-emerald-400" strokeWidth={2} />
            ) : null}
            {demoMode ? 'Demo examples' : 'Try an example'}
          </span>
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => runPreset(preset)}
              className={[
                'rounded-full border px-2 py-[3px] font-mono text-[10.5px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                demoMode
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-300'
                  : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text)]',
              ].join(' ')}
            >
              {preset.label}
            </button>
          ))}
        </div>
      </section>

      {error ? (
        <div className="flex items-center gap-2.5 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
          <span className="min-w-0 flex-1">{error}</span>
          <button type="button" onClick={retry} className="font-medium underline-offset-2 hover:underline">
            Retry
          </button>
        </div>
      ) : null}

      {loading && !result ? <ResultsSkeleton /> : null}

      {result ? (
        <div className={`space-y-4 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          {result.warnings && result.warnings.length > 0 ? (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-[11.5px] text-amber-700 dark:text-amber-300">
              <ShieldAlert className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
              <div className="min-w-0 flex-1 space-y-0.5">
                {result.warnings.map((warning) => (
                  <p key={warning}>{warning}</p>
                ))}
              </div>
            </div>
          ) : null}

          {advisory ? <AdvisoryCard advisory={advisory} /> : null}

          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
            {VERDICTS.map((verdict) => {
              const count = result.summary[verdict.key]
              const pct = result.summary.total_hosts > 0 ? Math.round((count / result.summary.total_hosts) * 100) : 0
              const active = verdictFilter === verdict.key
              const Icon = verdict.Icon
              return (
                <button
                  key={verdict.key}
                  type="button"
                  onClick={() => setVerdictFilter((current) => (current === verdict.key ? null : verdict.key))}
                  aria-pressed={active}
                  className={[
                    'flex flex-col rounded-xl border p-3 text-left transition-colors hover:bg-[var(--surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                    active ? verdict.activeCard : 'border-[var(--border)] bg-[var(--surface)]',
                  ].join(' ')}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      {verdict.label}
                    </span>
                    <Icon className={`h-3.5 w-3.5 ${verdict.count}`} strokeWidth={1.75} />
                  </div>
                  <p className={`mt-1.5 text-[22px] font-semibold leading-none tabular-nums tracking-[-0.02em] ${verdict.count}`}>
                    {count}
                  </p>
                  <p className="mt-1 text-[10.5px] text-[var(--text-muted)]">
                    {pct}% of {result.summary.total_hosts} hosts
                  </p>
                </button>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">Per-host verdicts</h3>
              <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                {filteredHosts.length}
              </span>
              {activeVerdict ? (
                <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10px] font-medium leading-5 ${activeVerdict.pill}`}>
                  <span className={`h-1.5 w-1.5 rounded-full ${activeVerdict.dot}`} aria-hidden="true" />
                  {activeVerdict.label} only
                </span>
              ) : null}
            </div>
            <div className="flex items-center gap-2 text-[10.5px] text-[var(--text-muted)]">
              <span>Evaluated {relativeTime(result.evaluated_at)}</span>
              {verdictFilter ? (
                <button
                  type="button"
                  onClick={() => setVerdictFilter(null)}
                  className="font-medium text-[var(--text-secondary)] underline-offset-2 transition-colors hover:text-[var(--text)] hover:underline"
                >
                  Clear filter
                </button>
              ) : null}
            </div>
          </div>

          {filteredHosts.length === 0 ? (
            <EmptyState
              icon={<ShieldX className="h-5 w-5" strokeWidth={1.75} />}
              title={result.hosts.length === 0 ? 'No hosts evaluated' : 'No hosts with this verdict'}
              description={
                result.hosts.length === 0
                  ? 'Enroll a host and wait for its first snapshot, then run triage again.'
                  : 'Clear the verdict filter to see the full host breakdown.'
              }
              action={
                verdictFilter ? (
                  <button
                    type="button"
                    onClick={() => setVerdictFilter(null)}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
                  >
                    Show all hosts
                  </button>
                ) : undefined
              }
            />
          ) : (
            <div className="grid gap-3 xl:grid-cols-2">
              {filteredHosts.map((host) => (
                <HostVerdictCard key={host.host_id} host={host} onNavigateHost={onNavigateHost} />
              ))}
            </div>
          )}
        </div>
      ) : null}
    </div>
  )
}
