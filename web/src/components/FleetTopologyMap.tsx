import { useMemo, useState, type JSX } from 'react'
import { ArrowUpRight, ChevronDown, ChevronUp, Globe, Lock, Network, ShieldCheck } from 'lucide-react'
import type { AttackSurfaceEntry, Host } from '../lib/types'

type BoundaryKind = 'public' | 'mesh' | 'private'

type NetworkBoundary = {
  id: string
  kind: BoundaryKind
  label: string
  cidr: string
  members: { hostId: string; hostname: string; ip: string }[]
}

type HostTopologyMeta = {
  host: Host
  publicIps: string[]
  meshIps: string[]
  privateIps: string[]
  publicPorts: AttackSurfaceEntry[]
  blockedPublicPorts: AttackSurfaceEntry[]
  hasAttackPath: boolean
  isInternetExposed: boolean
  isPublicFacing: boolean
  boundaryIds: string[]
}

type Selection =
  | { type: 'host'; id: string }
  | { type: 'boundary'; id: string }
  | null

function parseIPv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  const nums = parts.map((p) => Number(p))
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return [nums[0], nums[1], nums[2], nums[3]]
}

export function classifyIP(raw: string): { kind: 'loopback' | 'docker' | 'mesh' | 'private' | 'public'; cidr?: string } {
  const ip = raw.trim().toLowerCase()
  if (!ip || ip === '::1' || ip.startsWith('127.') || ip.startsWith('fe80:')) {
    return { kind: 'loopback' }
  }
  const v4 = parseIPv4(ip)
  if (v4) {
    const [a, b, c] = v4
    // RFC 6598 CGNAT (overlay / mesh VPN)
    if (a === 100 && b >= 64 && b <= 127) {
      return { kind: 'mesh', cidr: '100.64.0.0/10' }
    }
    // Common local Docker bridge ranges are host-local, not peer LANs
    if (a === 172 && (b === 17 || b === 18)) {
      return { kind: 'docker' }
    }
    if (a === 10) {
      return { kind: 'private', cidr: `${a}.${b}.${c}.0/24` }
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return { kind: 'private', cidr: `${a}.${b}.${c}.0/24` }
    }
    if (a === 192 && b === 168) {
      return { kind: 'private', cidr: `${a}.${b}.${c}.0/24` }
    }
    if (a === 169 && b === 254) {
      return { kind: 'loopback' }
    }
    return { kind: 'public' }
  }
  // IPv6 ULA (fc00::/7)
  if (ip.startsWith('fc') || ip.startsWith('fd')) {
    return { kind: 'private', cidr: 'fc00::/7' }
  }
  return { kind: 'public' }
}

function truncateText(text: string, max: number): string {
  if (text.length <= max) return text
  return `${text.slice(0, Math.max(1, max - 1))}…`
}

function postureStroke(score: number): string {
  if (score >= 80) return '#10b981'
  if (score >= 60) return '#f59e0b'
  return '#f43f5e'
}

export function FleetTopologyMap({
  hosts,
  surface,
  onNavigateHost,
}: {
  hosts: Host[]
  surface: AttackSurfaceEntry[]
  onNavigateHost: (hostId: string) => void
}): JSX.Element | null {
  const [expanded, setExpanded] = useState(true)
  const [selection, setSelection] = useState<Selection>(null)

  const topology = useMemo(() => {
    const surfaceByHost = new Map<string, AttackSurfaceEntry[]>()
    for (const entry of surface) {
      const list = surfaceByHost.get(entry.host_id) ?? []
      list.push(entry)
      surfaceByHost.set(entry.host_id, list)
    }

    const boundaryMap = new Map<string, NetworkBoundary>()
    const addMember = (id: string, kind: BoundaryKind, label: string, cidr: string, host: Host, ip: string) => {
      let boundary = boundaryMap.get(id)
      if (!boundary) {
        boundary = { id, kind, label, cidr, members: [] }
        boundaryMap.set(id, boundary)
      }
      if (!boundary.members.some((m) => m.hostId === host.id && m.ip === ip)) {
        boundary.members.push({ hostId: host.id, hostname: host.hostname, ip })
      }
    }

    const hostMetas: HostTopologyMeta[] = hosts.map((host) => {
      const publicIps: string[] = []
      const meshIps: string[] = []
      const privateIps: string[] = []
      const boundaryIds = new Set<string>()

      for (const ip of host.ips ?? []) {
        const cls = classifyIP(ip)
        if (cls.kind === 'public') {
          publicIps.push(ip)
        } else if (cls.kind === 'mesh') {
          meshIps.push(ip)
          const id = 'mesh:overlay'
          boundaryIds.add(id)
          addMember(id, 'mesh', 'Overlay / Mesh VPN', '100.64.0.0/10', host, ip)
        } else if (cls.kind === 'private' && cls.cidr) {
          privateIps.push(ip)
          const id = `private:${cls.cidr}`
          boundaryIds.add(id)
          addMember(id, 'private', 'Private Subnet', cls.cidr, host, ip)
        }
      }

      const entries = surfaceByHost.get(host.id) ?? []
      const publicEntries = entries.filter((e) => e.public)
      const publicPorts = publicEntries.filter((e) => e.firewall_status !== 'blocked')
      const blockedPublicPorts = publicEntries.filter((e) => e.firewall_status === 'blocked')
      const hasAttackPath = publicPorts.some((e) => e.toxic)
      const isInternetExposed = publicPorts.length > 0
      const isPublicFacing = publicIps.length > 0 || publicEntries.length > 0

      if (isPublicFacing) {
        boundaryIds.add('public:internet')
      }

      return {
        host,
        publicIps,
        meshIps,
        privateIps,
        publicPorts,
        blockedPublicPorts,
        hasAttackPath,
        isInternetExposed,
        isPublicFacing,
        boundaryIds: Array.from(boundaryIds),
      }
    })

    const lowerBoundaries = Array.from(boundaryMap.values()).sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'mesh' ? -1 : 1
      if (b.members.length !== a.members.length) return b.members.length - a.members.length
      return a.cidr.localeCompare(b.cidr)
    })

    const totalExposedPorts = hostMetas.reduce((sum, m) => sum + m.publicPorts.length, 0)
    const totalAttackPaths = hostMetas.reduce((sum, m) => sum + m.publicPorts.filter((p) => p.toxic).length, 0)
    const publicFacingCount = hostMetas.filter((m) => m.isPublicFacing).length
    const internalOnlyCount = hostMetas.length - publicFacingCount

    return {
      hostMetas,
      lowerBoundaries,
      totalExposedPorts,
      totalAttackPaths,
      publicFacingCount,
      internalOnlyCount,
    }
  }, [hosts, surface])

  if (hosts.length === 0) return null

  const { hostMetas, lowerBoundaries, totalExposedPorts, totalAttackPaths, publicFacingCount, internalOnlyCount } = topology

  // Compute deterministic SVG geometry so edges and labels never collide.
  const padX = 28
  const cardW = 176
  const cardGap = 20
  const hostRowW = hostMetas.length * cardW + Math.max(0, hostMetas.length - 1) * cardGap
  const boundW = 196
  const boundGap = 22
  const boundRowW = lowerBoundaries.length * boundW + Math.max(0, lowerBoundaries.length - 1) * boundGap
  const svgW = Math.max(700, Math.max(hostRowW, boundRowW) + padX * 2)

  const internetW = 248
  const internetH = 52
  const internetX = (svgW - internetW) / 2
  const internetY = 14

  const hostY = 128
  const hostH = 96
  const hostStartX = (svgW - hostRowW) / 2
  const hostPos = new Map<string, { x: number; y: number; cx: number }>()
  hostMetas.forEach((meta, idx) => {
    const x = hostStartX + idx * (cardW + cardGap)
    hostPos.set(meta.host.id, { x, y: hostY, cx: x + cardW / 2 })
  })

  const hasLower = lowerBoundaries.length > 0
  const boundY = 280
  const boundH = 52
  const boundStartX = (svgW - boundRowW) / 2
  const boundPos = new Map<string, { x: number; y: number; cx: number }>()
  lowerBoundaries.forEach((b, idx) => {
    const x = boundStartX + idx * (boundW + boundGap)
    boundPos.set(b.id, { x, y: boundY, cx: x + boundW / 2 })
  })

  const svgH = hasLower ? boundY + boundH + 16 : hostY + hostH + 20

  const isHostHighlighted = (hostId: string): boolean => {
    if (!selection) return true
    if (selection.type === 'host') {
      if (selection.id === hostId) return true
      const selMeta = hostMetas.find((m) => m.host.id === selection.id)
      const targetMeta = hostMetas.find((m) => m.host.id === hostId)
      if (!selMeta || !targetMeta) return false
      return selMeta.boundaryIds.some((bid) => bid !== 'public:internet' && targetMeta.boundaryIds.includes(bid))
    }
    if (selection.id === 'public:internet') {
      return Boolean(hostMetas.find((m) => m.host.id === hostId)?.isPublicFacing)
    }
    const boundary = lowerBoundaries.find((b) => b.id === selection.id)
    return Boolean(boundary?.members.some((m) => m.hostId === hostId))
  }

  const isBoundaryHighlighted = (boundaryId: string): boolean => {
    if (!selection) return true
    if (selection.type === 'boundary') return selection.id === boundaryId
    const selMeta = hostMetas.find((m) => m.host.id === selection.id)
    return Boolean(selMeta?.boundaryIds.includes(boundaryId))
  }

  const selectedHostMeta = selection?.type === 'host' ? hostMetas.find((m) => m.host.id === selection.id) ?? null : null
  const selectedBoundary =
    selection?.type === 'boundary' && selection.id !== 'public:internet'
      ? lowerBoundaries.find((b) => b.id === selection.id) ?? null
      : null
  const selectedPublic = selection?.type === 'boundary' && selection.id === 'public:internet'

  const toggleSelect = (next: Selection) => {
    setSelection((curr) => {
      if (curr && next && curr.type === next.type && curr.id === next.id) return null
      return next
    })
  }

  const peerHostsForSelected = useMemo(() => {
    if (!selectedHostMeta) return []
    const peers = new Map<string, { hostId: string; hostname: string; via: string[] }>()
    for (const boundary of lowerBoundaries) {
      if (!boundary.members.some((m) => m.hostId === selectedHostMeta.host.id)) continue
      for (const m of boundary.members) {
        if (m.hostId === selectedHostMeta.host.id) continue
        const existing = peers.get(m.hostId) ?? { hostId: m.hostId, hostname: m.hostname, via: [] }
        existing.via.push(`${boundary.kind === 'mesh' ? 'Mesh' : boundary.cidr} (${m.ip})`)
        peers.set(m.hostId, existing)
      }
    }
    return Array.from(peers.values())
  }, [selectedHostMeta, lowerBoundaries])

  return (
    <section className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] px-4 py-3">
        <div className="flex items-center gap-2.5">
          <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            <Network className="h-3.5 w-3.5" strokeWidth={1.75} />
          </span>
          <div>
            <h3 className="text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">
              Fleet Network Topology &amp; Boundaries
            </h3>
            <p className="text-[11px] text-[var(--text-muted)]">
              {publicFacingCount} public-facing · {internalOnlyCount} internal-only · {lowerBoundaries.length}{' '}
              {lowerBoundaries.length === 1 ? 'private/mesh boundary' : 'private/mesh boundaries'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="hidden items-center gap-3 text-[10.5px] text-[var(--text-muted)] sm:flex">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-rose-500" />
              Attack path
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-amber-500" />
              Public port
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-emerald-500" />
              Mesh / Firewalled
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-3 rounded-full bg-sky-500" />
              Private LAN
            </span>
          </div>

          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex h-7 items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-2 text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text)]"
          >
            {expanded ? 'Hide map' : 'Show map'}
            {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      {expanded ? (
        <div>
          <div className="overflow-x-auto bg-[var(--bg-subtle)]/55 px-2 py-2">
            <svg
              viewBox={`0 0 ${svgW} ${svgH}`}
              className="mx-auto block h-auto w-full"
              style={{ minWidth: `${Math.min(svgW, 680)}px`, maxHeight: '360px' }}
              role="img"
              aria-label="Fleet network topology and trust boundaries"
            >
              {/* Internet -> Host edges */}
              {hostMetas.map((meta) => {
                if (!meta.isPublicFacing) return null
                const pos = hostPos.get(meta.host.id)
                if (!pos) return null
                const startX = svgW / 2
                const startY = internetY + internetH
                const endX = pos.cx
                const endY = pos.y
                const midY = (startY + endY) / 2
                const d = `M ${startX} ${startY} C ${startX} ${midY}, ${endX} ${midY}, ${endX} ${endY}`

                const active =
                  !selection ||
                  (selection.type === 'host' && selection.id === meta.host.id) ||
                  (selection.type === 'boundary' && selection.id === 'public:internet')

                const stroke = meta.hasAttackPath
                  ? '#f43f5e'
                  : meta.isInternetExposed
                    ? '#f59e0b'
                    : '#10b981'

                const portList = Array.from(new Set(meta.publicPorts.map((p) => p.port)))
                  .sort((a, b) => a - b)
                  .slice(0, 3)
                const portSuffix =
                  meta.publicPorts.length > portList.length ? ` +${meta.publicPorts.length - portList.length}` : ''
                const label = meta.isInternetExposed
                  ? `:${portList.join(', :')}${portSuffix}`
                  : meta.blockedPublicPorts.length > 0
                    ? 'Firewall blocked'
                    : 'No open ports'

                const labelX = endX
                const labelY = endY - 14
                const pillW = Math.min(138, Math.max(76, label.length * 6.2 + 16))

                return (
                  <g key={`pub-${meta.host.id}`} style={{ opacity: active ? 1 : 0.2, transition: 'opacity 150ms' }}>
                    <path
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={meta.hasAttackPath ? 2 : 1.5}
                      strokeDasharray={meta.isInternetExposed ? undefined : '4 3'}
                      strokeOpacity={active ? 0.85 : 0.4}
                    />
                    <circle cx={endX} cy={endY} r={3} fill={stroke} />
                    <rect
                      x={labelX - pillW / 2}
                      y={labelY - 10}
                      width={pillW}
                      height={18}
                      rx={9}
                      fill="var(--surface)"
                      stroke={stroke}
                      strokeOpacity={0.5}
                      strokeWidth={1}
                    />
                    <text
                      x={labelX}
                      y={labelY + 2.5}
                      textAnchor="middle"
                      fontSize="9.5"
                      fontFamily="var(--font-mono)"
                      fontWeight="500"
                      fill={stroke}
                    >
                      {label}
                    </text>
                  </g>
                )
              })}

              {/* Host -> Lower Private / Mesh Boundary edges */}
              {lowerBoundaries.map((boundary) => {
                const bPos = boundPos.get(boundary.id)
                if (!bPos) return null
                const color = boundary.kind === 'mesh' ? '#10b981' : '#0ea5e9'
                return boundary.members.map((member) => {
                  const hPos = hostPos.get(member.hostId)
                  if (!hPos) return null
                  const startX = hPos.cx
                  const startY = hPos.y + hostH
                  const endX = bPos.cx
                  const endY = bPos.y
                  const midY = (startY + endY) / 2
                  const d = `M ${startX} ${startY} C ${startX} ${midY}, ${endX} ${midY}, ${endX} ${endY}`
                  const active =
                    !selection ||
                    (selection.type === 'host' && selection.id === member.hostId) ||
                    (selection.type === 'boundary' && selection.id === boundary.id)
                  const showIpLabel =
                    (selection?.type === 'host' && selection.id === member.hostId) ||
                    (selection?.type === 'boundary' && selection.id === boundary.id) ||
                    hosts.length <= 4
                  const lblX = startX + (endX - startX) * 0.34
                  const lblY = startY + (endY - startY) * 0.42
                  const ipPillW = Math.min(116, Math.max(70, member.ip.length * 6.2 + 12))

                  return (
                    <g
                      key={`edge-${boundary.id}-${member.hostId}-${member.ip}`}
                      style={{ opacity: active ? 1 : 0.18, transition: 'opacity 150ms' }}
                    >
                      <path
                        d={d}
                        fill="none"
                        stroke={color}
                        strokeWidth={active && selection ? 2 : 1.5}
                        strokeOpacity={0.8}
                      />
                      <circle cx={startX} cy={startY} r={2.5} fill={color} />
                      <circle cx={endX} cy={endY} r={2.5} fill={color} />
                      {showIpLabel ? (
                        <g>
                          <rect
                            x={lblX - ipPillW / 2}
                            y={lblY - 8.5}
                            width={ipPillW}
                            height={16}
                            rx={4}
                            fill="var(--surface)"
                            stroke="var(--border-strong)"
                            strokeWidth={0.8}
                          />
                          <text
                            x={lblX}
                            y={lblY + 3}
                            textAnchor="middle"
                            fontSize="9"
                            fontFamily="var(--font-mono)"
                            fill="var(--text-secondary)"
                          >
                            {member.ip}
                          </text>
                        </g>
                      ) : null}
                    </g>
                  )
                })
              })}

              {/* Top Node: Public Internet */}
              <g
                onClick={() => toggleSelect({ type: 'boundary', id: 'public:internet' })}
                className="cursor-pointer"
                style={{ opacity: isBoundaryHighlighted('public:internet') ? 1 : 0.45, transition: 'opacity 150ms' }}
              >
                <rect
                  x={internetX}
                  y={internetY}
                  width={internetW}
                  height={internetH}
                  rx={10}
                  fill="var(--surface)"
                  stroke={
                    selectedPublic
                      ? '#f59e0b'
                      : totalAttackPaths > 0
                        ? 'rgba(244, 63, 94, 0.55)'
                        : totalExposedPorts > 0
                          ? 'rgba(245, 158, 11, 0.55)'
                          : publicFacingCount === 0
                            ? 'rgba(16, 185, 129, 0.45)'
                            : 'var(--border-strong)'
                  }
                  strokeWidth={selectedPublic ? 2 : 1.2}
                />
                <circle
                  cx={internetX + 20}
                  cy={internetY + 26}
                  r={10}
                  fill={
                    totalAttackPaths > 0
                      ? 'rgba(244,63,94,0.14)'
                      : totalExposedPorts > 0
                        ? 'rgba(245,158,11,0.14)'
                        : 'rgba(16,185,129,0.14)'
                  }
                />
                <circle
                  cx={internetX + 20}
                  cy={internetY + 26}
                  r={3.5}
                  fill={totalAttackPaths > 0 ? '#f43f5e' : totalExposedPorts > 0 ? '#f59e0b' : '#10b981'}
                />
                <text
                  x={internetX + 38}
                  y={internetY + 23}
                  fontSize="12"
                  fontWeight="600"
                  fontFamily="var(--font-sans)"
                  fill="var(--text)"
                >
                  Public Internet
                </text>
                <text
                  x={internetX + 38}
                  y={internetY + 39}
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                  fill="var(--text-muted)"
                >
                  {publicFacingCount === 0
                    ? '0.0.0.0/0 · No public ingress'
                    : `0.0.0.0/0 · ${totalExposedPorts} exposed${totalAttackPaths > 0 ? ` · ${totalAttackPaths} path` : ''}`}
                </text>
              </g>

              {/* Middle Nodes: Hosts */}
              {hostMetas.map((meta) => {
                const pos = hostPos.get(meta.host.id)
                if (!pos) return null
                const isSelected = selection?.type === 'host' && selection.id === meta.host.id
                const highlighted = isHostHighlighted(meta.host.id)
                const statusColor =
                  meta.host.status === 'online'
                    ? '#10b981'
                    : meta.host.status === 'degraded'
                      ? '#f59e0b'
                      : '#71717a'
                const primaryIp = meta.publicIps[0] ?? meta.meshIps[0] ?? meta.privateIps[0] ?? 'no IP'
                const critHigh = meta.host.finding_counts.critical + meta.host.finding_counts.high
                const borderStroke = isSelected
                  ? '#10b981'
                  : meta.hasAttackPath
                    ? 'rgba(244, 63, 94, 0.55)'
                    : 'var(--border-strong)'

                return (
                  <g
                    key={meta.host.id}
                    onClick={() => toggleSelect({ type: 'host', id: meta.host.id })}
                    className="cursor-pointer"
                    style={{ opacity: highlighted ? 1 : 0.35, transition: 'opacity 150ms' }}
                  >
                    <rect
                      x={pos.x}
                      y={pos.y}
                      width={cardW}
                      height={hostH}
                      rx={10}
                      fill="var(--surface)"
                      stroke={borderStroke}
                      strokeWidth={isSelected ? 2 : 1.15}
                    />
                    {/* Status dot + hostname */}
                    <circle cx={pos.x + 15} cy={pos.y + 21} r={3.5} fill={statusColor} />
                    <text
                      x={pos.x + 25}
                      y={pos.y + 25}
                      fontSize="12"
                      fontWeight="600"
                      fontFamily="var(--font-sans)"
                      fill="var(--text)"
                    >
                      {truncateText(meta.host.hostname, 14)}
                    </text>

                    {/* Posture pill */}
                    <rect
                      x={pos.x + cardW - 38}
                      y={pos.y + 11}
                      width={28}
                      height={19}
                      rx={6}
                      fill="var(--bg-subtle)"
                      stroke={postureStroke(meta.host.posture_score)}
                      strokeOpacity={0.55}
                      strokeWidth={1}
                    />
                    <text
                      x={pos.x + cardW - 24}
                      y={pos.y + 24}
                      textAnchor="middle"
                      fontSize="10"
                      fontWeight="600"
                      fontFamily="var(--font-mono)"
                      fill={postureStroke(meta.host.posture_score)}
                    >
                      {meta.host.posture_score}
                    </text>

                    {/* Primary IP & distro */}
                    <text
                      x={pos.x + 13}
                      y={pos.y + 45}
                      fontSize="10"
                      fontFamily="var(--font-mono)"
                      fill="var(--text-secondary)"
                    >
                      {truncateText(primaryIp, 22)}
                    </text>
                    <text
                      x={pos.x + 13}
                      y={pos.y + 60}
                      fontSize="9.5"
                      fontFamily="var(--font-sans)"
                      fill="var(--text-muted)"
                    >
                      {truncateText([meta.host.distro, meta.host.distro_version].filter(Boolean).join(' ') || meta.host.os, 24)}
                    </text>

                    {/* Bottom divider + zone tags */}
                    <line
                      x1={pos.x + 10}
                      y1={pos.y + 70}
                      x2={pos.x + cardW - 10}
                      y2={pos.y + 70}
                      stroke="var(--border)"
                      strokeWidth={1}
                    />
                    <text
                      x={pos.x + 13}
                      y={pos.y + 85}
                      fontSize="9.5"
                      fontFamily="var(--font-mono)"
                      fill={!meta.isPublicFacing ? '#10b981' : meta.isInternetExposed ? '#f59e0b' : '#10b981'}
                    >
                      {!meta.isPublicFacing
                        ? 'Internal only'
                        : meta.isInternetExposed
                          ? `${meta.publicPorts.length} open port${meta.publicPorts.length === 1 ? '' : 's'}`
                          : 'Perimeter locked'}
                    </text>
                    <text
                      x={pos.x + cardW - 13}
                      y={pos.y + 85}
                      textAnchor="end"
                      fontSize="9.5"
                      fontFamily="var(--font-mono)"
                      fill={critHigh > 0 ? '#f43f5e' : 'var(--text-muted)'}
                    >
                      {critHigh > 0 ? `${critHigh} C/H` : 'Clean'}
                    </text>
                  </g>
                )
              })}

              {/* Bottom Nodes: Shared Private / Mesh Boundaries */}
              {lowerBoundaries.map((boundary) => {
                const pos = boundPos.get(boundary.id)
                if (!pos) return null
                const isSelected = selection?.type === 'boundary' && selection.id === boundary.id
                const highlighted = isBoundaryHighlighted(boundary.id)
                const color = boundary.kind === 'mesh' ? '#10b981' : '#0ea5e9'
                const bgTint = boundary.kind === 'mesh' ? 'rgba(16,185,129,0.12)' : 'rgba(14,165,233,0.12)'

                return (
                  <g
                    key={boundary.id}
                    onClick={() => toggleSelect({ type: 'boundary', id: boundary.id })}
                    className="cursor-pointer"
                    style={{ opacity: highlighted ? 1 : 0.35, transition: 'opacity 150ms' }}
                  >
                    <rect
                      x={pos.x}
                      y={pos.y}
                      width={boundW}
                      height={boundH}
                      rx={10}
                      fill="var(--surface)"
                      stroke={isSelected ? color : `${color}80`}
                      strokeWidth={isSelected ? 2 : 1.15}
                    />
                    <circle cx={pos.x + 20} cy={pos.y + 26} r={9.5} fill={bgTint} />
                    <circle cx={pos.x + 20} cy={pos.y + 26} r={3.5} fill={color} />
                    <text
                      x={pos.x + 36}
                      y={pos.y + 23}
                      fontSize="11.5"
                      fontWeight="600"
                      fontFamily="var(--font-sans)"
                      fill="var(--text)"
                    >
                      {truncateText(boundary.label, 21)}
                    </text>
                    <text
                      x={pos.x + 36}
                      y={pos.y + 39}
                      fontSize="9.5"
                      fontFamily="var(--font-mono)"
                      fill="var(--text-muted)"
                    >
                      {boundary.cidr} · {boundary.members.length} {boundary.members.length === 1 ? 'host' : 'peers'}
                    </text>
                  </g>
                )
              })}
            </svg>
          </div>

          {/* Interactive detail strip */}
          <div className="border-t border-[var(--border)] bg-[var(--surface)] px-4 py-2.5 text-[11.5px] text-[var(--text-secondary)]">
            {selectedHostMeta ? (
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[var(--text)]">{selectedHostMeta.host.hostname}</span>
                    {selectedHostMeta.isPublicFacing ? (
                      <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-600 dark:text-amber-300">
                        <Globe className="h-2.5 w-2.5" />
                        {selectedHostMeta.publicIps[0] ?? 'Public listener'}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-600 dark:text-emerald-300">
                        <Lock className="h-2.5 w-2.5" />
                        No public ingress
                      </span>
                    )}
                    {selectedHostMeta.meshIps.map((ip) => (
                      <span
                        key={ip}
                        className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-600 dark:text-emerald-300"
                      >
                        <ShieldCheck className="h-2.5 w-2.5" />
                        Mesh {ip}
                      </span>
                    ))}
                  </div>
                  <p className="text-[11px] text-[var(--text-muted)]">
                    {peerHostsForSelected.length > 0 ? (
                      <>
                        Peer reachability:{' '}
                        {peerHostsForSelected.map((peer, idx) => (
                          <span key={peer.hostId}>
                            {idx > 0 ? ', ' : ''}
                            <button
                              type="button"
                              onClick={() => setSelection({ type: 'host', id: peer.hostId })}
                              className="font-medium text-[var(--text)] underline decoration-[var(--border-strong)] underline-offset-2 hover:text-emerald-500"
                            >
                              {peer.hostname}
                            </button>{' '}
                            <span className="font-mono text-[10.5px]">via {peer.via.join(', ')}</span>
                          </span>
                        ))}
                      </>
                    ) : (
                      'No shared private or mesh peers detected with other enrolled hosts.'
                    )}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigateHost(selectedHostMeta.host.id)}
                  className="inline-flex h-7 shrink-0 items-center gap-1 self-start rounded-md border border-[var(--border-strong)] bg-[var(--bg-subtle)] px-2.5 text-[11px] font-medium text-[var(--text)] transition-colors hover:bg-[var(--surface-hover)] sm:self-auto"
                >
                  Inspect host
                  <ArrowUpRight className="h-3 w-3" />
                </button>
              </div>
            ) : selectedPublic ? (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-[var(--text)]">Public Internet boundary (0.0.0.0/0):</strong>{' '}
                  {publicFacingCount} of {hosts.length} hosts have public IPs or external listeners ({totalExposedPorts}{' '}
                  reachable {totalExposedPorts === 1 ? 'port' : 'ports'}, {totalAttackPaths} active attack{' '}
                  {totalAttackPaths === 1 ? 'path' : 'paths'}).
                </span>
                <button
                  type="button"
                  onClick={() => setSelection(null)}
                  className="text-[11px] font-medium text-[var(--text-muted)] hover:text-[var(--text)]"
                >
                  Clear selection
                </button>
              </div>
            ) : selectedBoundary ? (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-[var(--text)]">
                    {selectedBoundary.label} ({selectedBoundary.cidr}):
                  </strong>{' '}
                  {selectedBoundary.members.map((m, idx) => (
                    <span key={`${m.hostId}-${m.ip}`}>
                      {idx > 0 ? ' · ' : ''}
                      <button
                        type="button"
                        onClick={() => setSelection({ type: 'host', id: m.hostId })}
                        className="font-medium text-[var(--text)] underline decoration-[var(--border-strong)] underline-offset-2 hover:text-emerald-500"
                      >
                        {m.hostname}
                      </button>{' '}
                      <span className="font-mono text-[10.5px] text-[var(--text-muted)]">({m.ip})</span>
                    </span>
                  ))}
                  {selectedBoundary.members.length > 1
                    ? ' — hosts on this boundary can communicate directly across the shared trust zone.'
                    : ' — isolated single-host boundary.'}
                </span>
                <button
                  type="button"
                  onClick={() => setSelection(null)}
                  className="text-[11px] font-medium text-[var(--text-muted)] hover:text-[var(--text)]"
                >
                  Clear selection
                </button>
              </div>
            ) : (
              <span className="text-[var(--text-muted)]">
                Click any host or network boundary above to inspect peer reachability, shared subnets, and internet ingress.
              </span>
            )}
          </div>
        </div>
      ) : null}
    </section>
  )
}
