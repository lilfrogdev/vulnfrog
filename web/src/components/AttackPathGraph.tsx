import { useMemo, useState, type JSX } from 'react'
import {
  Bug,
  Container,
  Globe,
  KeyRound,
  Network,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { Finding } from '../lib/types'

type PathTone = 'entry' | 'exposure' | 'asset' | 'impact'

type PathNode = {
  id: string
  stage: string
  title: string
  subtitle: string
  detail: string
  tone: PathTone
  icon: LucideIcon
}

const TONE_STYLES: Record<PathTone, { card: string; icon: string; badge: string }> = {
  entry: {
    card: 'border-amber-500/35 bg-amber-500/[0.06]',
    icon: 'border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400',
    badge: 'text-amber-700 dark:text-amber-300',
  },
  exposure: {
    card: 'border-orange-500/35 bg-orange-500/[0.06]',
    icon: 'border-orange-500/30 bg-orange-500/15 text-orange-600 dark:text-orange-400',
    badge: 'text-orange-700 dark:text-orange-300',
  },
  asset: {
    card: 'border-rose-500/35 bg-rose-500/[0.06]',
    icon: 'border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-400',
    badge: 'text-rose-700 dark:text-rose-300',
  },
  impact: {
    card: 'border-rose-600/45 bg-rose-600/[0.1]',
    icon: 'border-rose-600/35 bg-rose-600/20 text-rose-600 dark:text-rose-300',
    badge: 'text-rose-700 dark:text-rose-300',
  },
}

function strVal(ev: Record<string, unknown> | undefined, key: string): string {
  if (!ev) return ''
  const v = ev[key]
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  if (Array.isArray(v)) return v.map((x) => String(x)).join(', ')
  return ''
}

function buildAttackPathNodes(finding: Finding): PathNode[] {
  const ev = finding.evidence
  const host = finding.hostname || finding.host_id.slice(0, 8)
  const port = typeof finding.port === 'number' ? finding.port : undefined
  const proto = strVal(ev, 'protocol') || 'tcp'
  const bind = strVal(ev, 'bind_address') || '0.0.0.0'
  const factors = finding.toxic_factors ?? []

  const entryNode: PathNode = {
    id: 'entry',
    stage: '1 · Entry',
    title: 'Public Internet',
    subtitle: `${bind}${port ? `:${port}` : ''}`,
    detail: `Listener is externally reachable on ${host} (${bind}${port ? `:${port}/${proto}` : ''}) with no network boundary blocking inbound traffic.`,
    tone: 'entry',
    icon: Globe,
  }

  if (finding.rule_id === 'toxic-public-docker-root-or-priv') {
    const container = strVal(ev, 'container') || finding.service || 'container'
    const image = strVal(ev, 'image') || finding.service || 'docker container'
    const privFlags = factors.filter((f) =>
      ['privileged', 'docker_sock', 'running_as_root', 'host_network', 'host_pid'].some((k) => f.includes(k)),
    )
    const flagSummary = privFlags.length > 0 ? privFlags.join(' · ') : 'elevated privileges'
    const hasEscape = factors.some((f) => f.includes('privileged') || f.includes('docker_sock'))
    return [
      entryNode,
      {
        id: 'exposure',
        stage: '2 · Exposure',
        title: port ? `Port ${port}/${proto}` : 'Exposed Socket',
        subtitle: 'Firewall allows',
        detail: `Host firewall permits inbound connections to ${bind}${port ? `:${port}/${proto}` : ''}, forwarding traffic directly into container "${container}".`,
        tone: 'exposure',
        icon: Network,
      },
      {
        id: 'asset',
        stage: '3 · Workload',
        title: container,
        subtitle: flagSummary,
        detail: `Container "${container}" (${image}) runs with risky privileges: ${flagSummary}.`,
        tone: 'asset',
        icon: Container,
      },
      {
        id: 'impact',
        stage: '4 · Impact',
        title: hasEscape ? 'Host Takeover' : 'Root Container Shell',
        subtitle: host,
        detail: hasEscape
          ? `Compromising "${container}" provides a direct container-escape path to full root control on ${host}.`
          : `Compromising "${container}" grants immediate root execution inside the workload on ${host}.`,
        tone: 'impact',
        icon: ShieldAlert,
      },
    ]
  }

  if (finding.rule_id === 'toxic-public-service-cve') {
    const svc = finding.service || strVal(ev, 'package') || 'service'
    const cves = finding.cve_ids && finding.cve_ids.length > 0 ? finding.cve_ids : []
    const cveLabel = cves.length > 0 ? `${cves[0]}${cves.length > 1 ? ` +${cves.length - 1}` : ''}` : 'High/Critical CVE'
    return [
      entryNode,
      {
        id: 'exposure',
        stage: '2 · Exposure',
        title: port ? `${svc}:${port}` : svc,
        subtitle: `Public ${proto.toUpperCase()}`,
        detail: `Service "${svc}" listens publicly on ${host} (${bind}${port ? `:${port}/${proto}` : ''}) and is reachable without firewall restriction.`,
        tone: 'exposure',
        icon: Server,
      },
      {
        id: 'asset',
        stage: '3 · Vulnerability',
        title: cveLabel,
        subtitle: strVal(ev, 'version') || 'Unpatched package',
        detail: `Known high/critical advisory (${cves.join(', ') || cveLabel}) affects the package backing "${svc}".`,
        tone: 'asset',
        icon: Bug,
      },
      {
        id: 'impact',
        stage: '4 · Impact',
        title: 'Remote Exploit',
        subtitle: host,
        detail: `An external attacker can reach the vulnerable service directly over the network on ${host}.`,
        tone: 'impact',
        icon: ShieldAlert,
      },
    ]
  }

  if (finding.rule_id === 'toxic-public-ssh-root-password') {
    return [
      entryNode,
      {
        id: 'exposure',
        stage: '2 · Exposure',
        title: `SSH :${port ?? 22}`,
        subtitle: 'Open to Internet',
        detail: `OpenSSH daemon on ${host} accepts inbound connections from the public internet on port ${port ?? 22}.`,
        tone: 'exposure',
        icon: Network,
      },
      {
        id: 'asset',
        stage: '3 · Misconfig',
        title: 'Root + Password Auth',
        subtitle: 'sshd_config weak',
        detail: 'Both PermitRootLogin and PasswordAuthentication are enabled, permitting direct credential stuffing against root.',
        tone: 'asset',
        icon: KeyRound,
      },
      {
        id: 'impact',
        stage: '4 · Impact',
        title: 'Root Shell Access',
        subtitle: host,
        detail: `A single guessed or leaked password yields immediate root SSH access to ${host}.`,
        tone: 'impact',
        icon: Terminal,
      },
    ]
  }

  // Fallback chain derived directly from correlated factors.
  const middleNodes: PathNode[] = factors.slice(0, 2).map((factor, idx) => ({
    id: `factor-${idx}`,
    stage: `${idx + 2} · Signal`,
    title: factor.replace(/_/g, ' '),
    subtitle: finding.service || host,
    detail: `Correlated risk factor "${factor}" detected on ${host}.`,
    tone: idx === 0 ? 'exposure' : 'asset',
    icon: idx === 0 ? Network : Server,
  }))

  return [
    entryNode,
    ...middleNodes,
    {
      id: 'impact',
      stage: `${middleNodes.length + 2} · Impact`,
      title: 'Host Risk',
      subtitle: host,
      detail: finding.title,
      tone: 'impact',
      icon: ShieldAlert,
    },
  ]
}

export function AttackPathGraph({ finding }: { finding: Finding }): JSX.Element {
  const nodes = useMemo(() => buildAttackPathNodes(finding), [finding])
  const [selectedId, setSelectedId] = useState<string>(nodes[nodes.length - 1]?.id ?? 'entry')
  const selected = nodes.find((n) => n.id === selectedId) ?? nodes[0]

  return (
    <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--bg-subtle)] p-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-[var(--text-secondary)]">
          Exploit chain · click a stage to inspect
        </span>
        <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-rose-600 dark:text-rose-400">
          {nodes.length} hops
        </span>
      </div>

      <div className="overflow-x-auto pb-1">
        <div className="flex min-w-[460px] items-stretch gap-1">
          {nodes.map((node, index) => {
            const Icon = node.icon
            const style = TONE_STYLES[node.tone]
            const active = selected?.id === node.id
            return (
              <div key={node.id} className="flex min-w-0 flex-1 items-center gap-1">
                <button
                  type="button"
                  onClick={() => setSelectedId(node.id)}
                  className={[
                    'flex h-full min-w-0 flex-1 flex-col items-start rounded-lg border p-2.5 text-left transition-all',
                    style.card,
                    active
                      ? 'ring-2 ring-rose-500/40 dark:ring-rose-400/35'
                      : 'opacity-85 hover:opacity-100',
                  ].join(' ')}
                >
                  <div className="flex w-full items-center justify-between gap-1.5">
                    <span className={`font-mono text-[9.5px] font-semibold uppercase tracking-[0.06em] ${style.badge}`}>
                      {node.stage}
                    </span>
                    <span className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-md border ${style.icon}`}>
                      <Icon className="h-3 w-3" strokeWidth={2} />
                    </span>
                  </div>
                  <p className="mt-1.5 w-full truncate text-[11.5px] font-semibold text-[var(--text)]" title={node.title}>
                    {node.title}
                  </p>
                  <p
                    className="mt-0.5 w-full truncate font-mono text-[10px] text-[var(--text-muted)]"
                    title={node.subtitle}
                  >
                    {node.subtitle}
                  </p>
                </button>

                {index < nodes.length - 1 ? (
                  <svg
                    width="18"
                    height="14"
                    viewBox="0 0 18 14"
                    fill="none"
                    aria-hidden="true"
                    className="shrink-0 text-[var(--text-muted)]"
                  >
                    <path
                      d="M1 7H15M15 7L10.5 2.5M15 7L10.5 11.5"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                ) : null}
              </div>
            )
          })}
        </div>
      </div>

      {selected ? (
        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-2 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
          <span className="font-semibold text-[var(--text)]">{selected.title}: </span>
          {selected.detail}
        </div>
      ) : null}

      {finding.toxic_factors && finding.toxic_factors.length > 0 ? (
        <div className="flex flex-wrap gap-1.5 pt-0.5">
          {finding.toxic_factors.map((factor, idx) => (
            <span
              key={`${factor}-${idx}`}
              className="inline-flex items-center rounded-md border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]"
            >
              {factor}
            </span>
          ))}
        </div>
      ) : null}
    </div>
  )
}
