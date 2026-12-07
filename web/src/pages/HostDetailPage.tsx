import { useCallback, useEffect, useRef, useState, type JSX, type ReactNode } from 'react'
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  Boxes,
  ChevronRight,
  Clock,
  Container,
  Cpu,
  FileKey,
  HardDrive,
  Loader2,
  Lock,
  Network,
  Package,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import type {
  DockerContainer,
  DriftEvent,
  Finding,
  HostDetailResponse,
  PackageInfo,
  Severity,
  TLSCertInfo,
} from '../lib/types'
import { formatUptime, relativeTime, severityOrder } from '../lib/utils'
import { CategoryBadge, PostureRing, SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState } from '../components/EmptyState'

type TabId = 'overview' | 'ports' | 'docker' | 'packages' | 'tls' | 'drift'
type Tone = 'ok' | 'warn' | 'bad' | 'neutral'

const TABS: { id: TabId; label: string; icon: LucideIcon }[] = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'ports', label: 'Ports & Firewall', icon: Network },
  { id: 'docker', label: 'Docker', icon: Container },
  { id: 'packages', label: 'Packages & CVEs', icon: Package },
  { id: 'tls', label: 'TLS Certificates', icon: FileKey },
  { id: 'drift', label: 'Drift', icon: Boxes },
]

const TONE_TEXT: Record<Tone, string> = {
  ok: 'text-emerald-600 dark:text-emerald-400',
  warn: 'text-amber-600 dark:text-amber-400',
  bad: 'text-rose-600 dark:text-rose-400',
  neutral: 'text-[var(--text)]',
}

const DRIFT_DOT: Record<Severity, string> = {
  critical: 'bg-rose-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-sky-500',
  info: 'bg-zinc-400',
}

function absoluteTime(iso?: string | null): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

function absoluteDate(iso?: string | null): string {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
}

function Panel({
  icon: Icon,
  title,
  description,
  actions,
  children,
  className,
}: {
  icon: LucideIcon
  title: string
  description?: string
  actions?: ReactNode
  children: ReactNode
  className?: string
}): JSX.Element {
  return (
    <section
      className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] ${className ?? ''}`}
    >
      <header className="flex flex-wrap items-center gap-2.5 border-b border-[var(--border)] px-4 py-3">
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]">
          <Icon className="h-3.5 w-3.5" strokeWidth={1.75} />
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="text-[12.5px] font-semibold tracking-[-0.01em] text-[var(--text)]">{title}</h3>
          {description ? <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">{description}</p> : null}
        </div>
        {actions}
      </header>
      {children}
    </section>
  )
}

function MetaChip({
  icon: Icon,
  children,
  mono = true,
}: {
  icon: LucideIcon
  children: ReactNode
  mono?: boolean
}): JSX.Element {
  return (
    <span className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-1 text-[11px] text-[var(--text-secondary)]">
      <Icon className="h-3 w-3 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} />
      <span className={`truncate ${mono ? 'font-mono text-[10.5px]' : ''}`}>{children}</span>
    </span>
  )
}

function KVRow({ label, value, tone = 'neutral' }: { label: string; value: ReactNode; tone?: Tone }): JSX.Element {
  return (
    <div className="flex items-center justify-between gap-3 px-4 py-2">
      <span className="min-w-0 truncate text-[11.5px] text-[var(--text-muted)]">{label}</span>
      <span className={`block max-w-[62%] shrink truncate text-right font-mono text-[11.5px] tabular-nums ${TONE_TEXT[tone]}`}>{value}</span>
    </div>
  )
}

function InlineNote({
  tone,
  children,
}: {
  tone: 'ok' | 'warn' | 'muted'
  children: ReactNode
}): JSX.Element {
  const styles =
    tone === 'ok'
      ? 'border-emerald-500/25 bg-emerald-500/[0.06] text-emerald-700 dark:text-emerald-300'
      : tone === 'warn'
        ? 'border-amber-500/25 bg-amber-500/[0.06] text-amber-700 dark:text-amber-300'
        : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-muted)]'
  return <div className={`rounded-lg border px-3 py-2 text-[11.5px] leading-relaxed ${styles}`}>{children}</div>
}

function FindingRow({ finding, onSelect }: { finding: Finding; onSelect: (finding: Finding) => void }): JSX.Element {
  return (
    <button
      type="button"
      onClick={() => onSelect(finding)}
      className="flex w-full items-start gap-2.5 px-4 py-2.5 text-left transition-colors hover:bg-[var(--bg-subtle)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-500/30"
    >
      <span className="mt-[1px] shrink-0">
        <SeverityBadge severity={finding.severity} />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[12.5px] font-medium text-[var(--text)]">{finding.title}</span>
        <span className="mt-1 flex flex-wrap items-center gap-1.5">
          <CategoryBadge category={finding.category} />
          <StatusBadge status={finding.status} />
          <span className="text-[10.5px] text-[var(--text-muted)]">seen {relativeTime(finding.last_seen_at)}</span>
        </span>
      </span>
      <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.75} />
    </button>
  )
}

function stateTone(state: string): string {
  switch (state.toLowerCase()) {
    case 'running':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
    case 'restarting':
    case 'paused':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300'
    case 'exited':
    case 'dead':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
    default:
      return 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300'
  }
}

function riskFlags(container: DockerContainer): string[] {
  const flags: string[] = []
  if (container.privileged) flags.push('Privileged')
  if (container.docker_sock) flags.push('Docker Socket')
  if (container.running_as_root) flags.push('Root User')
  if (container.host_network) flags.push('Host Network')
  if (container.host_pid) flags.push('Host PID')
  if (container.host_ipc) flags.push('Host IPC')
  return flags
}

function ContainerCard({ container }: { container: DockerContainer }): JSX.Element {
  const flags = riskFlags(container)

  return (
    <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-3.5">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <p className="truncate text-[13px] font-semibold text-[var(--text)]">{container.name}</p>
          <p className="mt-0.5 truncate font-mono text-[10.5px] text-[var(--text-muted)]">{container.image}</p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10px] font-medium capitalize leading-5 ${stateTone(container.state)}`}
        >
          <span className="h-1.5 w-1.5 rounded-full bg-current opacity-70" aria-hidden="true" />
          {container.state}
        </span>
      </div>

      <div className="mt-2.5 flex flex-wrap items-center gap-1">
        {flags.length > 0 ? (
          flags.map((flag) => (
            <span
              key={flag}
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-1.5 py-[1px] text-[10px] font-medium text-rose-600 dark:text-rose-300"
            >
              <ShieldAlert className="h-2.5 w-2.5" strokeWidth={2} />
              {flag}
            </span>
          ))
        ) : (
          <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-emerald-500/[0.06] px-1.5 py-[1px] text-[10px] font-medium text-emerald-600 dark:text-emerald-400">
            <ShieldCheck className="h-2.5 w-2.5" strokeWidth={2} />
            No risky flags
          </span>
        )}
        <span className="ml-auto font-mono text-[10px] text-[var(--text-muted)]">user {container.user || 'root'}</span>
      </div>

      <div className="mt-3 border-t border-[var(--border)] pt-2.5">
        <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Published ports</p>
        {container.ports && container.ports.length > 0 ? (
          <div className="mt-1 flex flex-wrap gap-1">
            {container.ports.map((port) => (
              <span
                key={`${port.host_ip}-${port.host_port}-${port.container_port}`}
                className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
              >
                {port.host_ip || '0.0.0.0'}:{port.host_port} → {port.container_port}/{port.protocol}
              </span>
            ))}
          </div>
        ) : (
          <p className="mt-1 text-[11px] text-[var(--text-muted)]">None published</p>
        )}
      </div>

      {container.mounts && container.mounts.length > 0 ? (
        <div className="mt-2.5 border-t border-[var(--border)] pt-2.5">
          <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Mounts</p>
          <ul className="mt-1 space-y-0.5">
            {container.mounts.slice(0, 4).map((mount) => (
              <li key={mount} className="truncate font-mono text-[10px] text-[var(--text-secondary)]" title={mount}>
                {mount}
              </li>
            ))}
            {container.mounts.length > 4 ? (
              <li className="text-[10px] text-[var(--text-muted)]">+{container.mounts.length - 4} more</li>
            ) : null}
          </ul>
        </div>
      ) : null}
    </div>
  )
}

function DaysPill({ cert, highDays, warnDays }: { cert: TLSCertInfo; highDays: number; warnDays: number }): JSX.Element {
  const days = cert.days_remaining
  const tone =
    cert.expired || days < 0
      ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
      : days <= highDays
        ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
        : days <= warnDays
          ? 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300'
          : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
  const label = cert.expired || days < 0 ? 'expired' : `${days}d`
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] font-mono text-[10.5px] tabular-nums leading-5 ${tone}`}>
      {label}
    </span>
  )
}

function DriftItem({ event }: { event: DriftEvent }): JSX.Element {
  return (
    <li className="relative pb-5 pl-6 last:pb-0">
      <span
        className={`absolute left-0 top-1.5 h-3 w-3 rounded-full border-2 border-[var(--surface)] ${DRIFT_DOT[event.severity]}`}
        aria-hidden="true"
      />
      <div className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={event.severity} />
        <span className="inline-flex items-center rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] font-mono text-[10px] uppercase tracking-[0.05em] text-[var(--text-secondary)]">
          {event.kind.replace(/_/g, ' ')}
        </span>
        <span className="text-[10.5px] text-[var(--text-muted)]" title={absoluteTime(event.created_at)}>
          {relativeTime(event.created_at)}
        </span>
      </div>
      <p className="mt-1 text-[12.5px] font-medium text-[var(--text)]">{event.title}</p>
      <p className="mt-0.5 whitespace-pre-line text-[11.5px] leading-relaxed text-[var(--text-secondary)]">{event.detail}</p>
    </li>
  )
}

export function HostDetailPage({
  hostId,
  onSelectFinding,
  onBack,
  refreshKey,
}: {
  hostId: string
  onSelectFinding: (finding: Finding) => void
  onBack: () => void
  refreshKey: number
}): JSX.Element {
  const [data, setData] = useState<HostDetailResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [tab, setTab] = useState<TabId>('overview')
  const [packageQuery, setPackageQuery] = useState('')
  const [certPolicy, setCertPolicy] = useState<{ warnDays: number; highDays: number }>({ warnDays: 14, highDays: 7 })
  const reqSeqRef = useRef(0)

  const load = useCallback(async () => {
    const seq = ++reqSeqRef.current
    setError(null)
    try {
      const [detail, policy] = await Promise.all([
        api.getHostDetail(hostId),
        api
          .getPolicy()
          .then((response) => response.policy)
          .catch(() => null),
      ])
      if (seq !== reqSeqRef.current) return
      setData(detail)
      if (policy) {
        const highDays = policy.cert_high_days > 0 ? policy.cert_high_days : 7
        const warnDays = Math.max(policy.cert_warn_days > 0 ? policy.cert_warn_days : 14, highDays)
        setCertPolicy({ warnDays, highDays })
      }
    } catch (err) {
      if (seq !== reqSeqRef.current) return
      setError(err instanceof Error ? err.message : 'Unable to load this host.')
    } finally {
      if (seq === reqSeqRef.current) setLoading(false)
    }
  }, [hostId])

  useEffect(() => {
    setData(null)
    setTab('overview')
    setPackageQuery('')
  }, [hostId])

  useEffect(() => {
    setLoading(true)
    void load()
  }, [load, refreshKey])

  if (loading && !data) {
    return (
      <div className="space-y-4">
        <div className="h-7 w-32 animate-pulse rounded-md bg-[var(--bg-subtle)]" />
        <div className="h-[132px] animate-pulse rounded-xl border border-[var(--border)] bg-[var(--surface)]" />
        <div className="h-10 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="h-72 animate-pulse rounded-xl bg-[var(--surface)] lg:col-span-2" />
          <div className="h-72 animate-pulse rounded-xl bg-[var(--surface)]" />
        </div>
      </div>
    )
  }

  if (error && !data) {
    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)]"
        >
          <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
          Back to Hosts
        </button>
        <div className="flex flex-col items-center justify-center rounded-xl border border-rose-500/25 bg-[var(--surface)] px-6 py-14 text-center">
          <AlertCircle className="h-6 w-6 text-rose-500" strokeWidth={1.75} />
          <h3 className="mt-3 text-[14px] font-semibold text-[var(--text)]">Host unavailable</h3>
          <p className="mt-1.5 max-w-sm text-[12.5px] text-[var(--text-secondary)]">{error}</p>
          <button
            type="button"
            onClick={() => {
              setLoading(true)
              void load()
            }}
            className="mt-4 inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={2} />
            Retry
          </button>
        </div>
      </div>
    )
  }

  if (!data) return <div />

  const { host } = data
  const snapshot = data.latest_snapshot
  const facts = snapshot?.facts
  const findings = [...data.findings].sort(
    (a, b) => severityOrder(b.severity) - severityOrder(a.severity) || b.last_seen_at.localeCompare(a.last_seen_at),
  )
  const cveFindings = findings.filter((finding) => finding.category === 'cve')
  const openCount = findings.filter((finding) => finding.status === 'open').length
  const countsByTab: Record<TabId, number> = {
    overview: findings.length,
    ports: data.attack_surface.length || facts?.ports.length || 0,
    docker: facts?.docker.containers.length ?? 0,
    packages: facts?.packages.length ?? 0,
    tls: facts?.tls_certs.length ?? 0,
    drift: data.drift.length,
  }

  const ssh = facts?.ssh
  const rootValue = (ssh?.permit_root_login ?? '').toLowerCase()
  const passwordValue = (ssh?.password_authentication ?? '').toLowerCase()
  const pubkeyValue = (ssh?.pubkey_authentication ?? '').toLowerCase()
  const emptyPasswordValue = (ssh?.permit_empty_passwords ?? '').toLowerCase()
  const x11Value = (ssh?.x11_forwarding ?? '').toLowerCase()
  const collectors = facts?.collectors ?? []
  const healthyCollectors = collectors.filter((collector) => collector.ok).length

  const firewall = facts?.firewall
  const ports = facts?.ports ?? []
  const docker = facts?.docker
  const containers = docker?.containers ?? []
  const riskyContainers = containers.filter((container) => riskFlags(container).length > 0).length
  const runningContainers = containers.filter((container) => container.state.toLowerCase() === 'running').length

  const packageNeedle = packageQuery.trim().toLowerCase()
  const filteredPackages = (facts?.packages ?? [])
    .filter((pkg) =>
      packageNeedle
        ? [pkg.name, pkg.version, pkg.arch ?? '', pkg.ecosystem, pkg.manager].join(' ').toLowerCase().includes(packageNeedle)
        : true,
    )
    .sort((a, b) => a.name.localeCompare(b.name))
  const visiblePackages = filteredPackages.slice(0, 400)

  const certs = facts?.tls_certs ?? []
  const expiringCerts = certs.filter((cert) => !cert.expired && cert.days_remaining <= certPolicy.warnDays).length
  const expiredCerts = certs.filter((cert) => cert.expired || cert.days_remaining < 0).length

  const drift = [...data.drift].sort((a, b) => b.created_at.localeCompare(a.created_at))

  const socketRows =
    data.attack_surface.length > 0
      ? data.attack_surface.map((entry, index) => ({
          key: `${entry.protocol}-${entry.bind_address}-${entry.port}-${index}`,
          port: entry.port,
          protocol: entry.protocol,
          bind: entry.bind_address,
          process: entry.process || '—',
          exposure: entry.exposure_risk as Severity | null,
          firewall: entry.firewall_status,
          public: entry.public,
          container: entry.container_name,
          toxic: entry.toxic,
        }))
      : ports.map((socket, index) => ({
          key: `${socket.protocol}-${socket.bind_address}-${socket.port}-${index}`,
          port: socket.port,
          protocol: socket.protocol,
          bind: socket.bind_address,
          process: socket.process || '—',
          exposure: null,
          firewall: '',
          public: socket.public,
          container: socket.container_name,
          toxic: false,
        }))

  const firewallLabel = firewall?.active ? 'active' : 'inactive'

  const renderOverview = (): JSX.Element => (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
      <Panel
        icon={ShieldAlert}
        title="Findings"
        description={`${openCount} open of ${findings.length} tracked`}
        actions={
          findings.length > 0 ? (
            <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-0.5 font-mono text-[10px] tabular-nums text-[var(--text-muted)]">
              {findings.length}
            </span>
          ) : undefined
        }
      >
        {findings.length === 0 ? (
          <div className="p-4">
            <InlineNote tone="ok">
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5" strokeWidth={2} />
                No findings recorded for this host.
              </span>
            </InlineNote>
          </div>
        ) : (
          <div className="max-h-[540px] divide-y divide-[var(--border)] overflow-y-auto">
            {findings.map((finding) => (
              <FindingRow key={finding.id} finding={finding} onSelect={onSelectFinding} />
            ))}
          </div>
        )}
      </Panel>

      <div className="space-y-4">
        <Panel icon={Lock} title="SSH Hardening" description="Collector-reported sshd_config values">
          {!ssh || !ssh.present ? (
            <div className="p-4">
              <InlineNote tone="warn">
                sshd_config was not found on this host, so SSH posture could not be evaluated.
              </InlineNote>
            </div>
          ) : (
            <div className="divide-y divide-[var(--border)]">
              <KVRow label="Port" value={ssh.port} />
              <KVRow
                label="PermitRootLogin"
                value={ssh.permit_root_login || '—'}
                tone={rootValue === 'yes' ? 'bad' : rootValue === 'no' || rootValue === 'prohibit-password' ? 'ok' : 'warn'}
              />
              <KVRow
                label="PasswordAuthentication"
                value={ssh.password_authentication || '—'}
                tone={passwordValue === 'yes' ? 'bad' : passwordValue === 'no' ? 'ok' : 'warn'}
              />
              <KVRow
                label="PubkeyAuthentication"
                value={ssh.pubkey_authentication || '—'}
                tone={pubkeyValue === 'no' ? 'bad' : pubkeyValue === 'yes' ? 'ok' : 'warn'}
              />
              <KVRow
                label="PermitEmptyPasswords"
                value={ssh.permit_empty_passwords || '—'}
                tone={emptyPasswordValue === 'yes' ? 'bad' : emptyPasswordValue === 'no' ? 'ok' : 'warn'}
              />
              <KVRow
                label="MaxAuthTries"
                value={ssh.max_auth_tries}
                tone={ssh.max_auth_tries > 6 ? 'warn' : ssh.max_auth_tries > 0 ? 'ok' : 'neutral'}
              />
              <KVRow label="X11Forwarding" value={ssh.x11_forwarding || '—'} tone={x11Value === 'yes' ? 'warn' : 'ok'} />
              {ssh.allow_users && ssh.allow_users.length > 0 ? (
                <KVRow label="AllowUsers" value={ssh.allow_users.join(', ')} tone="neutral" />
              ) : null}
              {ssh.config_files && ssh.config_files.length > 0 ? (
                <div className="px-4 py-2.5">
                  <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    Config files
                  </p>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {ssh.config_files.map((file) => (
                      <span
                        key={file}
                        className="rounded border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
                      >
                        {file}
                      </span>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </Panel>

        <Panel
          icon={Activity}
          title="Collector Health"
          description={collectors.length > 0 ? `${healthyCollectors}/${collectors.length} collectors healthy` : undefined}
        >
          {collectors.length === 0 ? (
            <div className="p-4">
              <InlineNote tone="muted">No collector telemetry in the latest snapshot.</InlineNote>
            </div>
          ) : (
            <div className="divide-y divide-[var(--border)]">
              {collectors.map((collector) => (
                <div key={collector.name} className="flex items-start gap-2 px-4 py-2">
                  <span
                    className={`mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full ${collector.ok ? 'bg-emerald-500' : 'bg-rose-500'}`}
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] text-[var(--text)]">{collector.name}</span>
                      <span className="shrink-0 font-mono text-[10px] tabular-nums text-[var(--text-muted)]">
                        {collector.duration_ms}ms
                      </span>
                    </div>
                    {collector.error ? (
                      <p className="mt-0.5 break-words text-[10.5px] text-rose-600 dark:text-rose-400">{collector.error}</p>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  )

  const renderPorts = (): JSX.Element => (
    <div className="space-y-4">
      <Panel
        icon={firewall?.active ? ShieldCheck : ShieldOff}
        title="Firewall Posture"
        description={firewall ? `${firewall.backend || 'unknown backend'} · ${firewallLabel}` : 'No firewall data'}
        actions={
          firewall ? (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium leading-5 ${
                firewall.active
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300'
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${firewall.active ? 'bg-emerald-500' : 'bg-rose-500'}`} aria-hidden="true" />
              {firewallLabel}
            </span>
          ) : undefined
        }
      >
        {!firewall ? (
          <div className="p-4">
            <InlineNote tone="warn">No firewall posture was reported in the latest snapshot.</InlineNote>
          </div>
        ) : (
          <>
            {!firewall.active ? (
              <div className="border-b border-[var(--border)] bg-rose-500/[0.06] px-4 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
                Firewall is inactive — every listening socket is reachable from the network.
              </div>
            ) : null}
            <div className="grid grid-cols-2 divide-x divide-[var(--border)] border-b border-[var(--border)] sm:grid-cols-4">
              <div className="px-4 py-2.5">
                <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Backend</p>
                <p className="mt-0.5 font-mono text-[12px] uppercase text-[var(--text)]">{firewall.backend || '—'}</p>
              </div>
              <div className="px-4 py-2.5">
                <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Default inbound</p>
                <p className="mt-0.5 font-mono text-[12px] text-[var(--text)]">{firewall.default_inbound || '—'}</p>
              </div>
              <div className="px-4 py-2.5">
                <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Default outbound</p>
                <p className="mt-0.5 font-mono text-[12px] text-[var(--text)]">{firewall.default_outbound || '—'}</p>
              </div>
              <div className="px-4 py-2.5">
                <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Rules</p>
                <p className="mt-0.5 font-mono text-[12px] tabular-nums text-[var(--text)]">{firewall.rules.length}</p>
              </div>
            </div>
            {firewall.rules.length === 0 ? (
              <p className="px-4 py-3 text-[11.5px] text-[var(--text-muted)]">No firewall rules reported.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[640px] border-collapse text-left">
                  <thead>
                    <tr className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                      <th className="px-4 py-2 font-semibold">Action</th>
                      <th className="px-3 py-2 font-semibold">Direction</th>
                      <th className="px-3 py-2 font-semibold">Protocol</th>
                      <th className="px-3 py-2 font-semibold">Port</th>
                      <th className="px-3 py-2 font-semibold">From</th>
                      <th className="px-3 py-2 font-semibold">Raw</th>
                    </tr>
                  </thead>
                  <tbody>
                    {firewall.rules.map((rule, index) => (
                      <tr
                        key={`${rule.action}-${rule.port}-${index}`}
                        className="border-t border-[var(--border)] text-[11.5px] text-[var(--text-secondary)]"
                      >
                        <td className="px-4 py-2">
                          <span
                            className={`inline-flex rounded border px-1.5 py-[1px] font-mono text-[10px] uppercase ${
                              rule.action.toLowerCase() === 'allow' || rule.action.toLowerCase() === 'accept'
                                ? 'border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-300'
                                : 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-300'
                            }`}
                          >
                            {rule.action || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-2">{rule.direction || '—'}</td>
                        <td className="px-3 py-2 font-mono text-[11px]">{rule.protocol || '—'}</td>
                        <td className="px-3 py-2 font-mono text-[11px]">{rule.port || '—'}</td>
                        <td className="px-3 py-2 font-mono text-[11px]">{rule.from || '—'}</td>
                        <td className="max-w-[240px] truncate px-3 py-2 font-mono text-[10.5px] text-[var(--text-muted)]" title={rule.raw}>
                          {rule.raw || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </Panel>

      <Panel
        icon={Network}
        title="Listening Sockets"
        description={`${socketRows.length} exposed services · attack surface merged with collector ports`}
      >
        {socketRows.length === 0 ? (
          <div className="p-4">
            <InlineNote tone="muted">No listening sockets were reported in the latest snapshot.</InlineNote>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse text-left">
              <thead>
                <tr className="border-b border-[var(--border)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  <th className="px-4 py-2 font-semibold">Port</th>
                  <th className="px-3 py-2 font-semibold">Bind</th>
                  <th className="px-3 py-2 font-semibold">Process</th>
                  <th className="px-3 py-2 font-semibold">Exposure</th>
                  <th className="px-3 py-2 font-semibold">Firewall</th>
                  <th className="px-3 py-2 font-semibold">Public</th>
                  <th className="px-3 py-2 font-semibold">Container</th>
                </tr>
              </thead>
              <tbody>
                {socketRows.map((row) => (
                  <tr
                    key={row.key}
                    className="border-b border-[var(--border)] text-[11.5px] text-[var(--text-secondary)] last:border-b-0 hover:bg-[var(--bg-subtle)]"
                  >
                    <td className="px-4 py-2 font-mono text-[11px] tabular-nums text-[var(--text)]">
                      {row.port}
                      <span className="text-[var(--text-muted)]">/{row.protocol}</span>
                      {row.toxic ? (
                        <span className="ml-1.5 rounded border border-violet-500/30 bg-violet-500/10 px-1 py-0.5 text-[9px] uppercase text-violet-600 dark:text-violet-300">
                          toxic
                        </span>
                      ) : null}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px]">{row.bind || '—'}</td>
                    <td className="px-3 py-2">{row.process || '—'}</td>
                    <td className="px-3 py-2">
                      {row.exposure ? <SeverityBadge severity={row.exposure} /> : <span className="text-[var(--text-muted)]">—</span>}
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px]">{row.firewall || '—'}</td>
                    <td className="px-3 py-2">
                      <span
                        className={`inline-flex rounded-full border px-2 py-[1px] text-[10px] font-medium leading-5 ${
                          row.public
                            ? 'border-orange-500/30 bg-orange-500/10 text-orange-600 dark:text-orange-300'
                            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
                        }`}
                      >
                        {row.public ? 'public' : 'internal'}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px]">{row.container ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  )

  const renderDocker = (): JSX.Element => {
    if (!docker || !docker.available) {
      return (
        <EmptyState
          icon={<Container className="h-5 w-5" strokeWidth={1.75} />}
          title="Docker not detected"
          description="The Docker daemon was not reachable on this host, so container posture could not be collected."
        />
      )
    }

    return (
      <div className="space-y-4">
        <div className="grid grid-cols-3 gap-3">
          {[
            { label: 'Containers', value: containers.length, tone: 'text-[var(--text)]' },
            { label: 'Running', value: runningContainers, tone: 'text-emerald-600 dark:text-emerald-400' },
            { label: 'Risky', value: riskyContainers, tone: riskyContainers > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-[var(--text)]' },
          ].map((stat) => (
            <div key={stat.label} className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3">
              <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{stat.label}</p>
              <p className={`mt-0.5 font-mono text-[18px] font-semibold tabular-nums ${stat.tone}`}>{stat.value}</p>
            </div>
          ))}
        </div>

        {containers.length === 0 ? (
          <EmptyState
            icon={<Container className="h-5 w-5" strokeWidth={1.75} />}
            title="No containers running"
            description="Docker is available on this host but no containers were reported by the collector."
          />
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {containers.map((container) => (
              <ContainerCard key={container.id} container={container} />
            ))}
          </div>
        )}
      </div>
    )
  }

  const renderPackages = (): JSX.Element => (
    <div className="space-y-4">
      <Panel
        icon={ShieldAlert}
        title="CVE Findings"
        description={cveFindings.length > 0 ? `${cveFindings.length} vulnerable package findings` : 'No known CVEs'}
      >
        {cveFindings.length === 0 ? (
          <div className="p-4">
            <InlineNote tone="ok">
              <span className="inline-flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5" strokeWidth={2} />
                No CVE findings are recorded for this host.
              </span>
            </InlineNote>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)]">
            {cveFindings.map((finding) => (
              <FindingRow key={finding.id} finding={finding} onSelect={onSelectFinding} />
            ))}
          </div>
        )}
      </Panel>

      <Panel
        icon={Package}
        title="Installed Packages"
        description={`${visiblePackages.length} of ${filteredPackages.length} packages`}
        actions={
          <div className="relative w-full sm:w-64">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
              strokeWidth={1.75}
            />
            <input
              value={packageQuery}
              onChange={(event) => setPackageQuery(event.target.value)}
              placeholder="Search packages…"
              className="h-7 w-full rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] pl-8 pr-2.5 text-[11.5px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:ring-2 focus:ring-emerald-500/20"
            />
          </div>
        }
      >
        {filteredPackages.length === 0 ? (
          <p className="px-4 py-6 text-center text-[12px] text-[var(--text-muted)]">
            {(facts?.packages ?? []).length === 0 ? 'No packages reported in the latest snapshot.' : 'No packages match this search.'}
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[600px] border-collapse text-left">
                <thead>
                  <tr className="border-b border-[var(--border)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                    <th className="px-4 py-2 font-semibold">Name</th>
                    <th className="px-3 py-2 font-semibold">Version</th>
                    <th className="px-3 py-2 font-semibold">Arch</th>
                    <th className="px-3 py-2 font-semibold">Ecosystem</th>
                    <th className="px-3 py-2 font-semibold">Manager</th>
                  </tr>
                </thead>
                <tbody>
                  {visiblePackages.map((pkg: PackageInfo, index) => (
                    <tr
                      key={`${pkg.name}-${pkg.version}-${index}`}
                      className="border-b border-[var(--border)] text-[11.5px] text-[var(--text-secondary)] last:border-b-0 hover:bg-[var(--bg-subtle)]"
                    >
                      <td className="px-4 py-1.5 font-mono text-[11px] text-[var(--text)]">{pkg.name}</td>
                      <td className="px-3 py-1.5 font-mono text-[11px] tabular-nums">{pkg.version}</td>
                      <td className="px-3 py-1.5 font-mono text-[10.5px]">{pkg.arch || '—'}</td>
                      <td className="px-3 py-1.5">{pkg.ecosystem || '—'}</td>
                      <td className="px-3 py-1.5 font-mono text-[10.5px]">{pkg.manager || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {filteredPackages.length > visiblePackages.length ? (
              <p className="border-t border-[var(--border)] px-4 py-2 text-[11px] text-[var(--text-muted)]">
                Showing first {visiblePackages.length} of {filteredPackages.length}. Refine the search to narrow results.
              </p>
            ) : null}
          </>
        )}
      </Panel>
    </div>
  )

  const renderTls = (): JSX.Element => (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        {[
          { label: 'Certificates', value: certs.length, tone: 'text-[var(--text)]' },
          { label: `Expiring ≤${certPolicy.warnDays}d`, value: expiringCerts, tone: expiringCerts > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-[var(--text)]' },
          { label: 'Expired', value: expiredCerts, tone: expiredCerts > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-[var(--text)]' },
        ].map((stat) => (
          <div key={stat.label} className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3">
            <p className="text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--text-muted)]">{stat.label}</p>
            <p className={`mt-0.5 font-mono text-[18px] font-semibold tabular-nums ${stat.tone}`}>{stat.value}</p>
          </div>
        ))}
      </div>

      <Panel icon={FileKey} title="TLS Certificates" description="Endpoints scanned by the TLS collector">
        {certs.length === 0 ? (
          <div className="p-4">
            <InlineNote tone="muted">No TLS certificates were discovered on this host.</InlineNote>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse text-left">
              <thead>
                <tr className="border-b border-[var(--border)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                  <th className="px-4 py-2 font-semibold">Target</th>
                  <th className="px-3 py-2 font-semibold">Subject / Issuer</th>
                  <th className="px-3 py-2 font-semibold">SANs</th>
                  <th className="px-3 py-2 font-semibold">Expires</th>
                  <th className="px-3 py-2 font-semibold">Remaining</th>
                  <th className="px-3 py-2 font-semibold">Flags</th>
                </tr>
              </thead>
              <tbody>
                {certs.map((cert, index) => {
                  const sans = cert.sans ?? []
                  return (
                    <tr
                      key={`${cert.target}-${cert.source}-${index}`}
                      className="border-b border-[var(--border)] text-[11.5px] text-[var(--text-secondary)] last:border-b-0"
                    >
                      <td className="max-w-[220px] px-4 py-2">
                        <p className="truncate font-mono text-[11px] text-[var(--text)]" title={cert.target}>
                          {cert.target}
                        </p>
                        <p className="text-[10px] text-[var(--text-muted)]">{cert.source}</p>
                        {cert.error ? <p className="mt-0.5 text-[10px] text-rose-600 dark:text-rose-400">{cert.error}</p> : null}
                      </td>
                      <td className="max-w-[260px] px-3 py-2">
                        <p className="truncate" title={cert.subject}>
                          {cert.subject || '—'}
                        </p>
                        <p className="truncate text-[10.5px] text-[var(--text-muted)]" title={cert.issuer}>
                          {cert.issuer || '—'}
                        </p>
                      </td>
                      <td className="max-w-[220px] px-3 py-2">
                        {sans.length > 0 ? (
                          <span className="font-mono text-[10.5px]" title={sans.join(', ')}>
                            {sans.slice(0, 3).join(', ')}
                            {sans.length > 3 ? ` +${sans.length - 3}` : ''}
                          </span>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                      <td className="px-3 py-2 font-mono text-[10.5px] tabular-nums">{absoluteDate(cert.not_after)}</td>
                      <td className="px-3 py-2">
                        <DaysPill cert={cert} highDays={certPolicy.highDays} warnDays={certPolicy.warnDays} />
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap gap-1">
                          {cert.self_signed ? (
                            <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-[1px] text-[9.5px] font-medium uppercase text-amber-600 dark:text-amber-300">
                              self-signed
                            </span>
                          ) : null}
                          {cert.expired ? (
                            <span className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-[1px] text-[9.5px] font-medium uppercase text-rose-600 dark:text-rose-300">
                              expired
                            </span>
                          ) : null}
                          {!cert.self_signed && !cert.expired ? <span className="text-[10px] text-[var(--text-muted)]">—</span> : null}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  )

  const renderDrift = (): JSX.Element => (
    <Panel icon={Boxes} title="Drift Timeline" description={`${drift.length} changes between snapshots`}>
      {drift.length === 0 ? (
        <div className="p-4">
          <InlineNote tone="muted">No drift detected. Posture has been stable across snapshots.</InlineNote>
        </div>
      ) : (
        <ol className="relative px-4 py-4">
          <span className="absolute bottom-4 left-[21px] top-4 w-px bg-[var(--border)]" aria-hidden="true" />
          {drift.map((event) => (
            <DriftItem key={event.id} event={event} />
          ))}
        </ol>
      )}
    </Panel>
  )

  const renderTab = (): JSX.Element => {
    switch (tab) {
      case 'overview':
        return renderOverview()
      case 'ports':
        return renderPorts()
      case 'docker':
        return renderDocker()
      case 'packages':
        return renderPackages()
      case 'tls':
        return renderTls()
      case 'drift':
        return renderDrift()
    }
  }

  return (
    <div className="space-y-4">
      <button
        type="button"
        onClick={onBack}
        className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)]"
      >
        <ArrowLeft className="h-3.5 w-3.5" strokeWidth={1.75} />
        Back to Hosts
      </button>

      {error ? (
        <div className="flex items-start justify-between gap-3 rounded-lg border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
          <span className="flex min-w-0 items-start gap-1.5">
            <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
            <span className="min-w-0 break-words">{error}</span>
          </span>
          <button
            type="button"
            onClick={() => setError(null)}
            aria-label="Dismiss load error"
            className="shrink-0 text-rose-600/80 transition-colors hover:text-rose-600 dark:text-rose-300/80 dark:hover:text-rose-300"
          >
            <X className="h-3.5 w-3.5" strokeWidth={2} />
          </button>
        </div>
      ) : null}

      <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
          <div className="shrink-0">
            <PostureRing score={host.posture_score} size={64} />
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">{host.hostname}</h2>
              <StatusBadge status={host.status} />
              <span className="rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[9.5px] text-[var(--text-muted)]">
                agent {host.agent_version || 'unknown'}
              </span>
            </div>

            <div className="mt-2.5 flex flex-wrap gap-1.5">
              <MetaChip icon={Server}>{host.os || 'linux'}</MetaChip>
              <MetaChip icon={Boxes}>
                {[host.distro, host.distro_version].filter(Boolean).join(' ') || host.os}
              </MetaChip>
              <MetaChip icon={Cpu}>{host.kernel || 'kernel unknown'}</MetaChip>
              <MetaChip icon={HardDrive}>{host.arch || 'arch unknown'}</MetaChip>
              <MetaChip icon={Activity}>{formatUptime(host.uptime_seconds)}</MetaChip>
              {(host.ips ?? []).map((ip) => (
                <MetaChip key={ip} icon={Network}>
                  {ip}
                </MetaChip>
              ))}
            </div>

            <div className="mt-3 flex flex-wrap gap-2">
              {(['critical', 'high', 'medium', 'low', 'info'] as const).map((severity) => {
                const counts = host.finding_counts
                const value = counts[severity] ?? 0
                const dot =
                  severity === 'critical'
                    ? 'bg-rose-500'
                    : severity === 'high'
                      ? 'bg-orange-500'
                      : severity === 'medium'
                        ? 'bg-amber-500'
                        : severity === 'low'
                          ? 'bg-sky-500'
                          : 'bg-zinc-400'
                return (
                  <span
                    key={severity}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-1 text-[10.5px] capitalize text-[var(--text-secondary)]"
                    title={`${value} ${severity} findings`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${value > 0 ? dot : 'bg-[var(--border-strong)]'}`} aria-hidden="true" />
                    <span className="tabular-nums">{value}</span>
                    <span className="text-[var(--text-muted)]">{severity}</span>
                  </span>
                )
              })}
            </div>
          </div>

          <div className="flex shrink-0 flex-col gap-1 lg:items-end lg:text-right">
            <p className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">Last snapshot</p>
            <p className="text-[12px] font-medium text-[var(--text)]" title={absoluteTime(host.last_snapshot_at)}>
              {relativeTime(host.last_snapshot_at)}
            </p>
            <p className="font-mono text-[10.5px] text-[var(--text-muted)]">{absoluteTime(host.last_snapshot_at)}</p>
            <p className="mt-1 flex items-center gap-1 text-[10.5px] text-[var(--text-muted)]">
              <Clock className="h-3 w-3" strokeWidth={1.75} />
              heartbeat {relativeTime(host.last_heartbeat_at)}
            </p>
          </div>
        </div>
      </section>

      <div className="overflow-x-auto border-b border-[var(--border)]">
        <div className="flex min-w-max gap-0.5">
          {TABS.map((item) => {
            const Icon = item.icon
            const active = tab === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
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
                <span
                  className={`rounded-full px-1.5 py-[1px] font-mono text-[9.5px] tabular-nums ${
                    active ? 'bg-[var(--accent-soft)] text-emerald-700 dark:text-emerald-300' : 'bg-[var(--bg-subtle)] text-[var(--text-muted)]'
                  }`}
                >
                  {countsByTab[item.id]}
                </span>
              </button>
            )
          })}
        </div>
      </div>

      <div>{renderTab()}</div>

      {loading ? (
        <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
          <Loader2 className="h-3 w-3 animate-spin" strokeWidth={2} />
          Refreshing host posture…
        </div>
      ) : null}
    </div>
  )
}
