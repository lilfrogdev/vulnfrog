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
  | 'compliance'
  | 'fim'
  | 'logs'
  | 'runtime'
export type HostStatus = 'online' | 'degraded' | 'offline'
export type AlertChannelType = 'discord' | 'slack' | 'telegram' | 'email' | 'webhook'
export type ComplianceBaseline = 'standard' | 'fedramp_moderate' | 'fedramp_high' | 'stig'
export type SLAStatus = 'on_track' | 'due_soon' | 'overdue' | 'kev_urgent'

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

export interface ProcessInfo {
  pid: number
  ppid: number
  user: string
  comm: string
  args: string
}

export interface ServiceInfo {
  unit: string
  active_state: string
  sub_state?: string
  description?: string
  pid?: number
  process?: string
  user?: string
}

export interface ContainerPackageInfo {
  container_id: string
  container_name: string
  image: string
  name: string
  version: string
  arch?: string
  ecosystem: string
  manager: string
}

export interface SysctlHardening {
  aslr?: number
  ip_forward?: number
  rp_filter?: number
  accept_redirects?: number
  tcp_syncookies?: number
  suid_dumpable?: number
  dmesg_restrict?: number
}

export interface CompliancePosture {
  fips_enabled: boolean
  crypto_policy?: string
  weak_ssh_crypto?: string[]
  auditd_active: boolean
  audit_rule_count: number
  audit_max_log_action?: string
  audit_space_left_action?: string
  mac_framework: string
  mac_mode: string
  sysctls: SysctlHardening
  extra_uid0_accounts?: string[]
  empty_password_accounts: number
  pass_max_days?: number
  pass_min_len?: number
  time_sync_active: boolean
  time_sync_service?: string
  auto_updates_enabled: boolean
  auto_updates_service?: string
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
  processes?: ProcessInfo[]
  services?: ServiceInfo[]
  container_packages?: ContainerPackageInfo[]
  compliance?: CompliancePosture
  fim?: FIMEntry[]
  runtime_sensor?: RuntimeSensorStatus
  snapshot_mode?: string
  inventory_hash?: string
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
  controls?: string[]
  sla_days?: number
  sla_due_at?: string
  sla_status?: SLAStatus | ''
  kev?: boolean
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
  fedramp_mode: boolean
  compliance_baseline: ComplianceBaseline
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

export type InventoryType = 'packages' | 'containers' | 'services'

export interface InventoryPackage {
  workspace_id: string
  host_id: string
  hostname: string
  source: string
  container_name?: string
  name: string
  version: string
  arch?: string
  ecosystem: string
  manager: string
  updated_at: string
}

export interface InventoryContainer {
  workspace_id: string
  host_id: string
  hostname: string
  container_id: string
  name: string
  image: string
  state: string
  running_as_root: boolean
  privileged: boolean
  docker_sock: boolean
  host_network: boolean
  ports: DockerPortBinding[]
  public: boolean
  updated_at: string
}

export interface InventoryService {
  workspace_id: string
  host_id: string
  hostname: string
  unit_name: string
  process_name: string
  user_name: string
  active: boolean
  public: boolean
  ports: number[]
  updated_at: string
}

export interface InventoryResponseMap {
  packages: { type: 'packages'; items: InventoryPackage[]; total: number }
  containers: { type: 'containers'; items: InventoryContainer[]; total: number }
  services: { type: 'services'; items: InventoryService[]; total: number }
}

export type TrendRange = '7d' | '30d' | '90d'

export interface PosturePoint {
  id: string
  workspace_id: string
  recorded_at: string
  posture_score: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  hosts_online: number
  hosts_total: number
  toxic_count: number
}

export interface TrendsResponse {
  range: TrendRange
  points: PosturePoint[]
}

export type TriageVerdict = 'exploitable_now' | 'internal_only' | 'present_mitigated' | 'not_affected'

export interface TriageRequest {
  cve_id?: string
  package?: string
  version_lt?: string
  image?: string
  service?: string
  port?: number
}

export interface AdvisoryAffectedPackage {
  name: string
  ecosystem?: string
  introduced?: string
  fixed?: string
  last_affected?: string
  versions?: string[]
}

export interface TriageAdvisory {
  id: string
  aliases?: string[]
  summary: string
  severity: Severity
  cvss_score?: number
  cvss_vector?: string
  attack_vector?: string
  kev: boolean
  kev_date_added?: string
  epss_score?: number
  epss_percentile?: number
  fixed_versions?: string[]
  affected_packages?: AdvisoryAffectedPackage[]
  source?: string
  auth_gated?: boolean
}

export interface TriageMatchedAsset {
  kind: string
  name: string
  version?: string
  fixed_version?: string
  container_name?: string
  image?: string
  port?: number
  bind_address?: string
  firewall?: string
}

export interface TriageHostResult {
  host_id: string
  hostname: string
  host_status: HostStatus
  distro?: string
  verdict: TriageVerdict
  reasons: string[]
  matched_assets: TriageMatchedAsset[]
  amplifiers?: string[]
  remediation?: string
}

export interface TriageSummary {
  total_hosts: number
  exploitable_now: number
  internal_only: number
  present_mitigated: number
  not_affected: number
}

export interface TriageResponse {
  mode: 'cve' | 'zero_day'
  query: TriageRequest
  advisory?: TriageAdvisory
  summary: TriageSummary
  hosts: TriageHostResult[]
  evaluated_at: string
  warnings?: string[]
}

export interface ComplianceControlFamilySummary {
  family: string
  name: string
  open_findings: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
  status: 'pass' | 'warn' | 'fail'
  controls: string[]
}

export interface ComplianceSLABreakdown {
  total_open: number
  overdue: number
  due_soon: number
  on_track: number
  kev_open: number
}

export interface ComplianceSLAItem {
  poam_id: string
  finding_id: string
  host_id: string
  hostname: string
  rule_id: string
  category: FindingCategory
  severity: Severity
  status: FindingStatus
  title: string
  controls: string[]
  kev: boolean
  first_seen_at: string
  sla_days: number
  sla_due_at: string
  days_remaining: number
  sla_status: SLAStatus
  remediation: string
  deviation_note?: string
}

export interface ComplianceHostMatrixRow {
  host_id: string
  hostname: string
  host_status: HostStatus
  distro?: string
  collected: boolean
  fips_enabled: boolean
  crypto_policy?: string
  auditd_active: boolean
  audit_rule_count: number
  mac_framework: string
  mac_mode: string
  aslr?: number
  time_sync_active: boolean
  time_sync_service?: string
  auto_updates_enabled: boolean
  open_findings: number
  overdue_findings: number
  pass_count: number
  total_checks: number
}

export interface ComplianceSummary {
  baseline: ComplianceBaseline
  fedramp_mode: boolean
  readiness_score: number
  control_pass_rate: number
  fleet_fips_ready: number
  fleet_auditd_ready: number
  total_hosts: number
  control_families: ComplianceControlFamilySummary[]
  sla: ComplianceSLABreakdown
  sla_items: ComplianceSLAItem[]
  host_matrix: ComplianceHostMatrixRow[]
  generated_at: string
}

export type LogSource = 'auth' | 'auditd' | 'firewall' | 'journald' | 'fim' | 'ebpf'

export type LogCategory =
  | 'ssh_failed'
  | 'ssh_accepted'
  | 'sudo'
  | 'firewall_block'
  | 'audit_event'
  | 'user_change'
  | 'fim_change'
  | 'docker_event'

export interface FIMEntry {
  path: string
  sha256?: string
  size: number
  mode?: string
  uid: number
  gid: number
  mod_time?: string
  exists: boolean
  missing_reason?: string
}

export interface SecurityLogEvent {
  id: string
  workspace_id: string
  host_id: string
  hostname: string
  timestamp: string
  source: LogSource | string
  category: LogCategory | string
  severity: Severity
  actor?: string
  src_ip?: string
  process?: string
  message: string
  fields?: Record<string, string>
}

export interface LogStoreStats {
  driver: string
  total_events: number
  partition_count: number
  disk_bytes: number
  oldest_timestamp?: string
  newest_timestamp?: string
}

export interface LogQueryResult {
  events: SecurityLogEvent[]
  total: number
  stats: LogStoreStats
}

export interface FIMFileStatus {
  host_id: string
  hostname: string
  path: string
  sha256?: string
  size: number
  mode?: string
  uid: number
  gid: number
  mod_time?: string
  exists: boolean
  missing_reason?: string
  status: 'verified' | 'modified' | 'alert' | 'missing' | string
  last_change?: string
}

export interface FIMHostSummary {
  host_id: string
  hostname: string
  host_status: HostStatus
  monitored_files: number
  verified_files: number
  changed_files: number
  alert_files: number
  missing_files: number
  last_checked_at?: string
}

export interface FIMSummary {
  total_hosts: number
  monitored_files: number
  verified_files: number
  changed_files: number
  alert_files: number
  recent_changes: number
}

export interface FIMStatusResponse {
  summary: FIMSummary
  hosts: FIMHostSummary[]
  entries: FIMFileStatus[]
  recent_changes: DriftEvent[]
}

export type RuntimeSensorMode = 'core_ebpf' | 'disabled' | 'unavailable' | 'unsupported_os'
export type RuntimeEventKind = 'exec' | 'net_connect' | 'file_open' | 'priv_esc'

export interface RuntimeSensorStatus {
  enabled: boolean
  active: boolean
  mode: RuntimeSensorMode | string
  kernel_version?: string
  btf_available: boolean
  probes_attached?: string[]
  events_captured: number
  events_dropped: number
  reason?: string
  updated_at?: string
}

export interface RuntimeEvent {
  id: string
  workspace_id: string
  host_id: string
  hostname: string
  timestamp: string
  kind: RuntimeEventKind | string
  severity: Severity
  rule_id?: string
  rule_title?: string
  mitre_technique?: string
  pid: number
  ppid: number
  uid: number
  comm: string
  exe?: string
  args?: string
  container_id?: string
  dest_ip?: string
  dest_port?: number
  file_path?: string
  sensor_mode?: string
}

export interface RuntimeHostSensorSummary {
  host_id: string
  hostname: string
  host_status: HostStatus
  os: string
  kernel: string
  sensor: RuntimeSensorStatus
  open_detections: number
}

export interface RuntimeMITRECount {
  technique: string
  rule_id: string
  rule_title: string
  count: number
  severity: Severity
}

export interface RuntimeSummaryResponse {
  total_hosts: number
  active_sensors: number
  log_driver: string
  total_events: number
  severity_counts: SeverityCounts
  mitre_breakdown: RuntimeMITRECount[]
  hosts: RuntimeHostSensorSummary[]
  recent_detections: RuntimeEvent[]
}

export interface RuntimeEventsResponse {
  events: RuntimeEvent[]
  total: number
  stats: LogStoreStats
}
