import type {
  AlertChannel,
  AlertEvent,
  APIKey,
  AttackSurfaceEntry,
  AuthStatus,
  ComplianceSummary,
  CreateAPIKeyResponse,
  CreateEnrollmentTokenResponse,
  DriftEvent,
  EnrollmentToken,
  FIMStatusResponse,
  Finding,
  FleetOverview,
  Host,
  HostDetailResponse,
  InventoryResponseMap,
  InventoryType,
  LogQueryResult,
  Policy,
  Severity,
  FindingStatus,
  FindingCategory,
  AlertChannelType,
  TrendRange,
  TrendsResponse,
  TriageRequest,
  TriageResponse,
  RuntimeSummaryResponse,
  RuntimeEventsResponse,
} from './types'

export class APIError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      credentials: 'include',
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
    })
  } catch {
    throw new APIError(0, 'Cannot reach Vulnfrog hub — make sure vulnfrog-hub is running.')
  }
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      throw new APIError(
        res.status,
        res.ok ? 'Received an unreadable response from the server.' : `Request failed (${res.status})`,
      )
    }
  }
  if (!res.ok) {
    const body = (typeof data === 'object' && data !== null ? data : {}) as Record<string, unknown>
    const msg =
      (typeof body.error === 'string' && body.error) ||
      (typeof body.message === 'string' && body.message) ||
      `Request failed (${res.status})`
    throw new APIError(res.status, msg)
  }
  return data as T
}

export const api = {
  authStatus: () => request<AuthStatus>('/api/v1/auth/status'),
  setupAdmin: (email: string, password: string) =>
    request<{ user: AuthStatus['user'] }>('/api/v1/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  login: (email: string, password: string) =>
    request<{ user: AuthStatus['user'] }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () => request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),

  overview: () => request<FleetOverview>('/api/v1/overview'),

  listHosts: () => request<{ hosts: Host[] }>('/api/v1/hosts'),
  getHostDetail: (id: string) => request<HostDetailResponse>(`/api/v1/hosts/${encodeURIComponent(id)}`),
  getHostDrift: (id: string) => request<{ drift: DriftEvent[] }>(`/api/v1/hosts/${encodeURIComponent(id)}/drift`),
  deleteHost: (id: string) =>
    request<{ ok: boolean }>(`/api/v1/hosts/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  attackSurface: (params?: { host_id?: string; severity?: string; q?: string }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<{ entries: AttackSurfaceEntry[] }>(`/api/v1/attack-surface${suffix}`)
  },

  listFindings: (params?: {
    host_id?: string
    severity?: Severity | ''
    status?: FindingStatus | ''
    category?: FindingCategory | ''
    q?: string
  }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.status) qs.set('status', params.status)
    if (params?.category) qs.set('category', params.category)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<{ findings: Finding[] }>(`/api/v1/findings${suffix}`)
  },

  suppressFinding: (fingerprint: string, reason: string, hostId?: string, expiresHours?: number) =>
    request<{ ok: boolean }>('/api/v1/findings/suppress', {
      method: 'POST',
      body: JSON.stringify({
        fingerprint,
        reason,
        host_id: hostId || '',
        expires_hours: expiresHours || 0,
      }),
    }),

  unsuppressFinding: (fingerprint: string) =>
    request<{ ok: boolean }>('/api/v1/findings/unsuppress', {
      method: 'POST',
      body: JSON.stringify({ fingerprint }),
    }),

  listEnrollmentTokens: () => request<{ tokens: EnrollmentToken[] }>('/api/v1/enrollment-tokens'),
  createEnrollmentToken: (label: string, ttlHours = 24) =>
    request<CreateEnrollmentTokenResponse>('/api/v1/enrollment-tokens', {
      method: 'POST',
      body: JSON.stringify({ label, ttl_hours: ttlHours }),
    }),

  listAlertChannels: () => request<{ channels: AlertChannel[] }>('/api/v1/alert-channels'),
  upsertAlertChannel: (channel: {
    id?: string
    name: string
    type: AlertChannelType
    enabled: boolean
    min_severity: Severity
    config: Record<string, string>
  }) =>
    request<{ channel: AlertChannel }>('/api/v1/alert-channels', {
      method: 'POST',
      body: JSON.stringify(channel),
    }),
  deleteAlertChannel: (id: string) =>
    request<{ ok: boolean }>(`/api/v1/alert-channels/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testAlertChannel: (id: string) =>
    request<{ ok: boolean; error?: string }>(`/api/v1/alert-channels/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  listAlertEvents: () => request<{ events: AlertEvent[] }>('/api/v1/alert-events'),

  getPolicy: () => request<{ policy: Policy }>('/api/v1/policy'),
  updatePolicy: (policy: Partial<Policy>) =>
    request<{ policy: Policy }>('/api/v1/policy', {
      method: 'PUT',
      body: JSON.stringify(policy),
    }),

  listAPIKeys: () => request<{ api_keys: APIKey[] }>('/api/v1/api-keys'),
  createAPIKey: (name: string, scopes: string[]) =>
    request<CreateAPIKeyResponse>('/api/v1/api-keys', {
      method: 'POST',
      body: JSON.stringify({ name, scopes }),
    }),
  deleteAPIKey: (id: string) =>
    request<{ ok: boolean }>(`/api/v1/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  inventory: <T extends InventoryType>(params: {
    type: T
    q?: string
    host_id?: string
    public_only?: boolean
    limit?: number
  }) => {
    const qs = new URLSearchParams()
    qs.set('type', params.type)
    if (params.q) qs.set('q', params.q)
    if (params.host_id) qs.set('host_id', params.host_id)
    if (params.public_only) qs.set('public_only', 'true')
    if (params.limit) qs.set('limit', String(params.limit))
    return request<InventoryResponseMap[T]>(`/api/v1/inventory?${qs.toString()}`)
  },

  triage: (payload: TriageRequest) =>
    request<TriageResponse>('/api/v1/triage', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  trends: (range: TrendRange = '30d') =>
    request<TrendsResponse>(`/api/v1/trends?range=${encodeURIComponent(range)}`),

  complianceSummary: () => request<ComplianceSummary>('/api/v1/compliance/summary'),

  queryLogs: (params?: {
    host_id?: string
    source?: string
    category?: string
    severity?: Severity | ''
    q?: string
    since?: string
    limit?: number
  }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    if (params?.source) qs.set('source', params.source)
    if (params?.category) qs.set('category', params.category)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.q) qs.set('q', params.q)
    if (params?.since) qs.set('since', params.since)
    if (params?.limit) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<LogQueryResult>(`/api/v1/logs${suffix}`)
  },

  getFIMStatus: (params?: { host_id?: string }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<FIMStatusResponse>(`/api/v1/fim${suffix}`)
  },

  runtimeSummary: (params?: { host_id?: string }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<RuntimeSummaryResponse>(`/api/v1/runtime/summary${suffix}`)
  },

  runtimeEvents: (params?: {
    host_id?: string
    kind?: string
    severity?: Severity | ''
    rule_id?: string
    q?: string
    since?: string
    limit?: number
  }) => {
    const qs = new URLSearchParams()
    if (params?.host_id) qs.set('host_id', params.host_id)
    if (params?.kind) qs.set('kind', params.kind)
    if (params?.severity) qs.set('severity', params.severity)
    if (params?.rule_id) qs.set('rule_id', params.rule_id)
    if (params?.q) qs.set('q', params.q)
    if (params?.since) qs.set('since', params.since)
    if (params?.limit) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<RuntimeEventsResponse>(`/api/v1/runtime/events${suffix}`)
  },
}
