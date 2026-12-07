export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'suppressed' | 'resolved'
export type FindingCategory =
  | 'exposure'
  | 'toxic_combo'
  | 'ssh'
  | 'firewall'
  | 'docker'
  | 'cve'
  | 'tls'
export type HostStatus = 'online' | 'degraded' | 'offline'
export type AlertChannelType = 'discord' | 'slack' | 'telegram' | 'email' | 'webhook'

export interface SeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface AuthStatus {
  needs_setup: boolean
  authenticated: boolean
  demo_mode: boolean
  base_url: string
  version: string
  user?: {
    id: string
    email: string
    workspace_id: string
    role: string
  }
}

export interface Host {
  id: string
  workspace_id: string
  hostname: string
  os: string
  distro: string
  distro_version: string
  kernel: string
  arch: string
  uptime_seconds: number
  ips: string[]
  agent_version: string
  tags?: Record<string, string>
  status: HostStatus
  posture_score: number
  finding_counts: SeverityCounts
  latest_snapshot_id?: string
  last_heartbeat_at: string
  last_snapshot_at?: string
  created_at: string
}

export interface ListeningSocket {
  protocol: string
  bind_address: string
  port: number
  pid?: number
  process?: string
  user?: string
  public: boolean
  container_id?: string
  container_name?: string
}

export interface FirewallRule {
  action: string
  direction: string
  protocol: string
  port: string
  from: string
  raw?: string
}

export interface FirewallPosture {
  backend: string
  active: boolean
  default_inbound: string
  default_outbound?: string
  rules: FirewallRule[]
}

export interface SSHConfig {
  present: boolean
  port: number
  permit_root_login: string
  password_authentication: string
  pubkey_authentication: string
  permit_empty_passwords: string
  max_auth_tries: number
  x11_forwarding: string
  allow_users?: string[]
  config_files?: string[]
}

export interface DockerPortBinding {
  host_ip: string
  host_port: number
  container_port: number
  protocol: string
}

export interface DockerContainer {
  id: string
  name: string
  image: string
  state: string
  user: string
  running_as_root: boolean
  privileged: boolean
  docker_sock: boolean
  host_network: boolean
  host_pid: boolean
  host_ipc: boolean
  mounts?: string[]
  ports?: DockerPortBinding[]
}

export interface DockerPosture {
  available: boolean
  containers: DockerContainer[]
}

export interface PackageInfo {
  name: string
  version: string
  arch?: string
  ecosystem: string
  manager: string
}

export interface TLSCertInfo {
  source: string
  target: string
  subject: string
  issuer: string
  sans?: string[]
  not_before: string
  not_after: string
  days_remaining: number
  self_signed: boolean
  expired: boolean
  error?: string
}

export interface CollectorStatus {
  name: string
  ok: boolean
  error?: string
  duration_ms: number
}

export interface SnapshotFacts {
  host: {
    hostname: string
    os: string
    distro: string
    distro_version: string
    kernel: string
    arch: string
    uptime_seconds: number
    ips: string[]
    agent_version: string
  }
  ports: ListeningSocket[]
  firewall: FirewallPosture
  ssh: SSHConfig
  docker: DockerPosture
  packages: PackageInfo[]
  tls_certs: TLSCertInfo[]
  collectors?: CollectorStatus[]
}

export interface Snapshot {
  id: string
  workspace_id: string
  host_id: string
  collected_at: string
  created_at: string
  facts: SnapshotFacts
}

export interface Suppression {
  id: string
  workspace_id: string
  host_id?: string
  fingerprint: string
  reason: string
  created_by: string
  expires_at?: string
  created_at: string
}

export interface Finding {
  id: string
  workspace_id: string
  host_id: string
  hostname?: string
  snapshot_id: string
  fingerprint: string
  rule_id: string
  category: FindingCategory
  severity: Severity
  status: FindingStatus
  title: string
  description: string
  evidence?: Record<string, unknown>
  remediation: string
  remediation_cmd?: string
  toxic_factors?: string[]
  cve_ids?: string[]
  port?: number
  service?: string
  first_seen_at: string
  last_seen_at: string
  resolved_at?: string
  suppression?: Suppression
}

export interface AttackSurfaceEntry {
  host_id: string
  hostname: string
  host_status: HostStatus
  protocol: string
  bind_address: string
  port: number
  process: string
  pid?: number
  container_name?: string
  container_image?: string
  public: boolean
  firewall_status: string
  exposure_risk: Severity
  toxic: boolean
  finding_ids: string[]
  finding_count: number
  summary: string
}

export interface DriftEvent {
  id: string
  workspace_id: string
  host_id: string
  hostname?: string
  prev_snapshot_id?: string
  curr_snapshot_id?: string
  kind: string
  severity: Severity
  title: string
  detail: string
  metadata?: Record<string, unknown>
  created_at: string
}

export interface FleetOverview {
  posture_score: number
  host_count: number
  online_hosts: number
  offline_hosts: number
  finding_counts: SeverityCounts
  exposed_port_count: number
  toxic_combo_count: number
  hosts: Host[]
  top_toxic_findings: Finding[]
  recent_drift: DriftEvent[]
  demo_mode: boolean
}

export interface HostDetailResponse {
  host: Host
  latest_snapshot?: Snapshot
  previous_snapshot?: Snapshot
  findings: Finding[]
  attack_surface: AttackSurfaceEntry[]
  drift: DriftEvent[]
}

export interface EnrollmentToken {
  id: string
  workspace_id: string
  label: string
  token_prefix: string
  expires_at: string
  used_at?: string
  used_by_host?: string
  created_at: string
}

export interface CreateEnrollmentTokenResponse {
  token: EnrollmentToken
  raw_token: string
  install_command: string
  hub_url: string
}

export interface AlertChannel {
  id: string
  workspace_id: string
  name: string
  type: AlertChannelType
  enabled: boolean
  min_severity: Severity
  config: Record<string, string>
  created_at: string
  updated_at: string
}

export interface AlertEvent {
  id: string
  workspace_id: string
  channel_id: string
  channel_name?: string
  host_id?: string
  hostname?: string
  fingerprint: string
  severity: Severity
  title: string
  status: string
  error?: string
  sent_at: string
}

export interface Policy {
  workspace_id: string
  min_alert_severity: Severity
  alert_cooldown_minutes: number
  cert_warn_days: number
  cert_high_days: number
  heartbeat_offline_mins: number
  enable_osv: boolean
  updated_at: string
}

export interface APIKey {
  id: string
  workspace_id: string
  name: string
  key_prefix: string
  scopes: string[]
  last_used_at?: string
  expires_at?: string
  created_at: string
}

export interface CreateAPIKeyResponse {
  api_key: APIKey
  raw_key: string
}
