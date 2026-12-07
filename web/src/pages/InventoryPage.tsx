import { useEffect, useMemo, useState, type JSX, type ReactNode } from 'react'
import {
  AlertCircle,
  ArrowUpRight,
  Box,
  ChevronDown,
  Cog,
  Globe,
  Lock,
  Package,
  RefreshCw,
  ScanSearch,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react'
import { Tabs, TabsList, TabsPanel, TabsTab } from '@ui-sdk/react/tabs'
import { api } from '../lib/api'
import type {
  Host,
  InventoryContainer,
  InventoryPackage,
  InventoryService,
  InventoryType,
} from '../lib/types'
import type { TriageInitialQuery } from '../lib/router'
import { EmptyState } from '../components/EmptyState'

type Counts = Record<InventoryType, number>

interface PackageGroup {
  key: string
  name: string
  version: string
  arch?: string
  ecosystem: string
  manager: string
  source: string
  containerName?: string
  hosts: { id: string; hostname: string }[]
}

const TABS: { value: InventoryType; label: string }[] = [
  { value: 'packages', label: 'Packages' },
  { value: 'containers', label: 'Containers' },
  { value: 'services', label: 'Services' },
]

const HOST_DOT: Record<Host['status'], string> = {
  online: 'bg-emerald-500',
  degraded: 'bg-amber-500',
  offline: 'bg-rose-500',
}

const RISK_TONES = {
  rose: 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300',
  amber: 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300',
  violet: 'border-violet-500/30 bg-violet-500/10 text-violet-600 dark:text-violet-300',
  sky: 'border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-300',
  zinc: 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]',
} as const

const SEARCH_PLACEHOLDER: Record<InventoryType, string> = {
  packages: 'Search packages, versions, ecosystems…',
  containers: 'Search containers, images, hosts…',
  services: 'Search units, processes, users…',
}

function TableSkeleton(): JSX.Element {
  return (
    <div className="space-y-5" aria-hidden="true">
      <div className="space-y-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
        {Array.from({ length: 8 }).map((_, index) => (
          <div key={index} className="h-11 animate-pulse rounded-lg bg-[var(--bg-subtle)]" />
        ))}
      </div>
    </div>
  )
}

function FilterChip({ label, tone }: { label: string; tone: keyof typeof RISK_TONES }): JSX.Element {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-[1px] text-[10px] font-medium leading-5 ${RISK_TONES[tone]}`}
    >
      {label}
    </span>
  )
}

function PublicBadge({ isPublic }: { isPublic: boolean }): JSX.Element {
  return isPublic ? (
    <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/25 bg-rose-500/10 px-2 py-[1px] text-[10px] font-medium leading-5 text-rose-600 dark:text-rose-300">
      <Globe className="h-2.5 w-2.5" strokeWidth={2} />
      Public
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-2 py-[1px] text-[10px] font-medium leading-5 text-[var(--text-muted)]">
      <Lock className="h-2.5 w-2.5" strokeWidth={2} />
      Internal
    </span>
  )
}

function ContainerStateBadge({ state }: { state: string }): JSX.Element {
  const normalized = state.toLowerCase()
  const tone: keyof typeof RISK_TONES =
    normalized === 'running' ? 'zinc' : normalized === 'paused' || normalized === 'restarting' ? 'amber' : 'zinc'
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-[1px] text-[10.5px] font-medium capitalize leading-5 ${RISK_TONES[tone]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          normalized === 'running' ? 'bg-emerald-500' : normalized === 'dead' ? 'bg-rose-500' : 'bg-amber-500'
        }`}
        aria-hidden="true"
      />
      {state || 'unknown'}
    </span>
  )
}

function HostLink({
  hostId,
  hostname,
  status,
  onNavigateHost,
}: {
  hostId: string
  hostname: string
  status?: Host['status']
  onNavigateHost: (hostId: string) => void
}): JSX.Element {
  return (
    <button
      type="button"
      onClick={() => onNavigateHost(hostId)}
      className="group inline-flex max-w-full items-center gap-1.5 text-[12px] font-medium text-[var(--text)] transition-colors hover:text-emerald-600 dark:hover:text-emerald-400"
    >
      {status ? (
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${HOST_DOT[status]}`} aria-hidden="true" />
      ) : null}
      <span className="truncate">{hostname}</span>
      <ArrowUpRight className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" strokeWidth={2} />
    </button>
  )
}

function TriageButton({ onClick, label = 'Triage' }: { onClick: () => void; label?: string }): JSX.Element {
  return (
    <button
      type="button"
      onClick={onClick}
      className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/[0.08] px-2 text-[11px] font-medium text-emerald-700 transition-colors hover:border-emerald-500/50 hover:bg-emerald-500/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 dark:text-emerald-300"
    >
      <ScanSearch className="h-3 w-3" strokeWidth={2} />
      {label}
    </button>
  )
}

function Th({ children, className }: { children: ReactNode; className?: string }): JSX.Element {
  return <th className={`px-3 py-2 font-semibold ${className ?? ''}`}>{children}</th>
}

export function InventoryPage({
  onNavigateHost,
  onNavigateTriage,
  refreshKey,
}: {
  onNavigateHost: (hostId: string) => void
  onNavigateTriage: (query: TriageInitialQuery) => void
  refreshKey: number
}): JSX.Element {
  const [tab, setTab] = useState<InventoryType>('packages')
  const [packages, setPackages] = useState<InventoryPackage[]>([])
  const [containers, setContainers] = useState<InventoryContainer[]>([])
  const [services, setServices] = useState<InventoryService[]>([])
  const [counts, setCounts] = useState<Counts>({ packages: 0, containers: 0, services: 0 })
  const [hosts, setHosts] = useState<Host[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadToken, setReloadToken] = useState(0)

  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [hostFilter, setHostFilter] = useState('')
  const [publicOnly, setPublicOnly] = useState(false)

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 200)
    return () => window.clearTimeout(timer)
  }, [search])

  useEffect(() => {
    let cancelled = false
    api
      .listHosts()
      .then((response) => {
        if (!cancelled) setHosts(response.hosts)
      })
      .catch(() => {
        // Host filter is optional; inventory still works without it.
        if (!cancelled) setHosts([])
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey, reloadToken])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    const q = debouncedSearch || undefined
    const hostId = hostFilter || undefined
    Promise.all([
      api.inventory({ type: 'packages', q, host_id: hostId, limit: 500 }),
      api.inventory({ type: 'containers', q, host_id: hostId, public_only: publicOnly, limit: 500 }),
      api.inventory({ type: 'services', q, host_id: hostId, public_only: publicOnly, limit: 500 }),
    ])
      .then(([packageRes, containerRes, serviceRes]) => {
        if (cancelled) return
        setPackages(packageRes.items)
        setContainers(containerRes.items)
        setServices(serviceRes.items)
        setCounts({
          packages: packageRes.total,
          containers: containerRes.total,
          services: serviceRes.total,
        })
        setError(null)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : 'Unable to load the fleet inventory.')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [debouncedSearch, hostFilter, publicOnly, refreshKey, reloadToken])

  const hostById = useMemo(() => new Map(hosts.map((host) => [host.id, host])), [hosts])

  const packageGroups = useMemo(() => {
    const groups = new Map<string, PackageGroup>()
    for (const pkg of packages) {
      const key = [pkg.name, pkg.version, pkg.ecosystem, pkg.source, pkg.container_name ?? ''].join('|')
      const existing = groups.get(key)
      if (existing) {
        if (!existing.hosts.some((host) => host.id === pkg.host_id)) {
          existing.hosts.push({ id: pkg.host_id, hostname: pkg.hostname })
        }
        continue
      }
      groups.set(key, {
        key,
        name: pkg.name,
        version: pkg.version,
        arch: pkg.arch,
        ecosystem: pkg.ecosystem,
        manager: pkg.manager,
        source: pkg.source,
        containerName: pkg.container_name,
        hosts: [{ id: pkg.host_id, hostname: pkg.hostname }],
      })
    }
    return Array.from(groups.values()).sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
  }, [packages])

  const refresh = () => setReloadToken((token) => token + 1)
  const filtersActive = search.trim() !== '' || hostFilter !== '' || publicOnly

  const resetFilters = () => {
    setSearch('')
    setHostFilter('')
    setPublicOnly(false)
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--text)]">Fleet Inventory</h2>
        <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
          Search installed packages, running containers, and active services across every host.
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

  const emptyAction = filtersActive ? (
    <button
      type="button"
      onClick={resetFilters}
      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[12px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)]"
    >
      Clear filters
    </button>
  ) : undefined

  const packagesPanel =
    packageGroups.length === 0 ? (
      <EmptyState
        icon={<Package className="h-5 w-5" strokeWidth={1.75} />}
        title={packages.length === 0 && filtersActive ? 'No packages match these filters' : 'No packages reported'}
        description={
          packages.length === 0 && filtersActive
            ? 'Try widening the host filter or clearing the search.'
            : 'Installed packages appear here after the agent reports its first snapshot.'
        }
        action={emptyAction}
      />
    ) : (
      <div className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] border-collapse text-left">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                <Th>Package</Th>
                <Th>Source</Th>
                <Th>Ecosystem</Th>
                <Th>Hosts</Th>
                <Th className="text-right">Action</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {packageGroups.map((group) => {
                const isContainer = Boolean(group.containerName) || group.source === 'container'
                return (
                  <tr key={group.key} className="transition-colors hover:bg-[var(--surface-hover)]">
                    <td className="px-3 py-2.5 align-top">
                      <p className="font-mono text-[12px] font-medium text-[var(--text)]">{group.name}</p>
                      <p className="mt-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                        {group.version}
                        {group.arch ? ` · ${group.arch}` : ''}
                      </p>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      {isContainer ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <FilterChip label="Container" tone="sky" />
                          {group.containerName ? (
                            <span className="max-w-[180px] truncate font-mono text-[10.5px] text-[var(--text-muted)]">
                              {group.containerName}
                            </span>
                          ) : null}
                        </div>
                      ) : (
                        <FilterChip label="Host" tone="zinc" />
                      )}
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <p className="text-[11.5px] text-[var(--text-secondary)]">{group.ecosystem}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-[var(--text-muted)]">{group.manager}</p>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] font-medium tabular-nums text-[var(--text-muted)]">
                          {group.hosts.length} {group.hosts.length === 1 ? 'host' : 'hosts'}
                        </span>
                        {group.hosts.slice(0, 2).map((host) => (
                          <HostLink
                            key={host.id}
                            hostId={host.id}
                            hostname={host.hostname}
                            status={hostById.get(host.id)?.status}
                            onNavigateHost={onNavigateHost}
                          />
                        ))}
                        {group.hosts.length > 2 ? (
                          <span className="text-[10.5px] text-[var(--text-muted)]">+{group.hosts.length - 2}</span>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      <TriageButton onClick={() => onNavigateTriage({ package: group.name })} label="Check CVE" />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>
    )

  const containersPanel =
    containers.length === 0 ? (
      <EmptyState
        icon={<Box className="h-5 w-5" strokeWidth={1.75} />}
        title={filtersActive ? 'No containers match these filters' : 'No containers reported'}
        description={
          filtersActive
            ? 'Try clearing the public-only toggle, host filter, or search.'
            : 'Running and stopped containers appear here once Docker inventory is collected.'
        }
        action={emptyAction}
      />
    ) : (
      <div className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] border-collapse text-left">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                <Th>Container</Th>
                <Th>Host</Th>
                <Th>State</Th>
                <Th>Risk</Th>
                <Th>Ports</Th>
                <Th className="text-right">Action</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {containers.map((container) => {
                const risks: { label: string; tone: keyof typeof RISK_TONES }[] = []
                if (container.privileged) risks.push({ label: 'Privileged', tone: 'rose' })
                if (container.docker_sock) risks.push({ label: 'Docker Socket', tone: 'rose' })
                if (container.running_as_root) risks.push({ label: 'Root', tone: 'amber' })
                if (container.host_network) risks.push({ label: 'Host Net', tone: 'violet' })
                return (
                  <tr key={`${container.host_id}-${container.container_id}`} className="transition-colors hover:bg-[var(--surface-hover)]">
                    <td className="px-3 py-2.5 align-top">
                      <p className="font-mono text-[12px] font-medium text-[var(--text)]">{container.name}</p>
                      <p className="mt-0.5 max-w-[260px] truncate font-mono text-[10.5px] text-[var(--text-muted)]" title={container.image}>
                        {container.image}
                      </p>
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <HostLink
                        hostId={container.host_id}
                        hostname={container.hostname}
                        status={hostById.get(container.host_id)?.status}
                        onNavigateHost={onNavigateHost}
                      />
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <ContainerStateBadge state={container.state} />
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      {risks.length === 0 ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2 py-[1px] text-[10px] font-medium leading-5 text-emerald-600 dark:text-emerald-300">
                          <ShieldCheck className="h-2.5 w-2.5" strokeWidth={2} />
                          Hardened
                        </span>
                      ) : (
                        <div className="flex max-w-[220px] flex-wrap gap-1">
                          {risks.map((risk) => (
                            <FilterChip key={risk.label} label={risk.label} tone={risk.tone} />
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 align-top">
                      <div className="flex flex-col items-start gap-1">
                        <PublicBadge isPublic={container.public} />
                        {container.ports.length > 0 ? (
                          <span className="font-mono text-[10px] text-[var(--text-muted)]">
                            {container.ports
                              .slice(0, 3)
                              .map((port) => `${port.host_port}→${port.container_port}/${port.protocol}`)
                              .join(', ')}
                            {container.ports.length > 3 ? ` +${container.ports.length - 3}` : ''}
                          </span>
                        ) : (
                          <span className="text-[10px] text-[var(--text-muted)]">No published ports</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right align-top">
                      <TriageButton onClick={() => onNavigateTriage({ image: container.image })} />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>
    )

  const servicesPanel =
    services.length === 0 ? (
      <EmptyState
        icon={<Cog className="h-5 w-5" strokeWidth={1.75} />}
        title={filtersActive ? 'No services match these filters' : 'No services reported'}
        description={
          filtersActive
            ? 'Try clearing the public-only toggle, host filter, or search.'
            : 'Active system services appear here after a snapshot with service inventory.'
        }
        action={emptyAction}
      />
    ) : (
      <div className={`overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] transition-opacity ${loading ? 'opacity-60' : ''}`}>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[920px] border-collapse text-left">
            <thead>
              <tr className="border-b border-[var(--border)] bg-[var(--bg-subtle)] text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--text-muted)]">
                <Th>Service</Th>
                <Th>Host</Th>
                <Th>Status</Th>
                <Th>Ports</Th>
                <Th className="text-right">Action</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border)]">
              {services.map((service) => (
                <tr key={`${service.host_id}-${service.unit_name}`} className="transition-colors hover:bg-[var(--surface-hover)]">
                  <td className="px-3 py-2.5 align-top">
                    <p className="font-mono text-[12px] font-medium text-[var(--text)]">{service.unit_name}</p>
                    <p className="mt-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                      {service.process_name || 'unknown process'}
                      {service.user_name ? ` · ${service.user_name}` : ''}
                    </p>
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    <HostLink
                      hostId={service.host_id}
                      hostname={service.hostname}
                      status={hostById.get(service.host_id)?.status}
                      onNavigateHost={onNavigateHost}
                    />
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    {service.active ? (
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-[1px] text-[10.5px] font-medium leading-5 text-emerald-600 dark:text-emerald-300">
                        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                        Active
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-zinc-500/30 bg-zinc-500/10 px-2 py-[1px] text-[10.5px] font-medium leading-5 text-zinc-600 dark:text-zinc-300">
                        <span className="h-1.5 w-1.5 rounded-full bg-zinc-400" aria-hidden="true" />
                        Inactive
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-top">
                    <div className="flex flex-col items-start gap-1">
                      <PublicBadge isPublic={service.public} />
                      {service.ports.length > 0 ? (
                        <span className="font-mono text-[10px] text-[var(--text-muted)]">
                          {service.ports
                            .slice(0, 4)
                            .map((port) => `:${port}`)
                            .join(', ')}
                          {service.ports.length > 4 ? ` +${service.ports.length - 4}` : ''}
                        </span>
                      ) : (
                        <span className="text-[10px] text-[var(--text-muted)]">No listening ports</span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-right align-top">
                    <TriageButton
                      onClick={() => onNavigateTriage({ service: service.process_name || service.unit_name })}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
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

      {loading && packages.length === 0 && containers.length === 0 && services.length === 0 ? (
        <TableSkeleton />
      ) : (
        <Tabs value={tab} onValueChange={(value) => { if (value) setTab(value as InventoryType) }}>
          <TabsList
            aria-label="Inventory categories"
            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] p-0.5"
          >
            {TABS.map((item) => (
              <TabsTab
                key={item.value}
                value={item.value}
                className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-[5px] text-[11.5px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30 data-[selected]:border data-[selected]:border-[var(--border)] data-[selected]:bg-[var(--surface)] data-[selected]:text-[var(--text)] data-[selected]:shadow-sm"
              >
                {item.label}
                <span className="rounded-full border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-[1px] text-[10px] tabular-nums text-[var(--text-muted)]">
                  {counts[item.value]}
                </span>
              </TabsTab>
            ))}
          </TabsList>

          <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-2.5">
            <div className="relative min-w-[200px] flex-1 sm:max-w-sm">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
                strokeWidth={1.75}
              />
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder={SEARCH_PLACEHOLDER[tab]}
                aria-label="Search inventory"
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

            {tab !== 'packages' ? (
              <button
                type="button"
                onClick={() => setPublicOnly((value) => !value)}
                aria-pressed={publicOnly}
                className={[
                  'inline-flex h-9 items-center gap-1.5 rounded-lg border px-3 text-[11.5px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                  publicOnly
                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-600 dark:text-rose-300'
                    : 'border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:text-[var(--text)]',
                ].join(' ')}
              >
                <Globe className="h-3.5 w-3.5" strokeWidth={1.75} />
                Public only
              </button>
            ) : null}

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

          <div className="mt-3">
            <TabsPanel value="packages">{packagesPanel}</TabsPanel>
            <TabsPanel value="containers">{containersPanel}</TabsPanel>
            <TabsPanel value="services">{servicesPanel}</TabsPanel>
          </div>
        </Tabs>
      )}
    </div>
  )
}
