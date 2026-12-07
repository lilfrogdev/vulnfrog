import { useCallback, useEffect, useRef, useState, type JSX } from 'react'
import { AlertCircle, Loader2, RefreshCw } from 'lucide-react'
import { Toaster } from 'sonner'
import { api, APIError } from './lib/api'
import type { AuthStatus, Finding } from './lib/types'
import { useRouter, type TriageInitialQuery } from './lib/router'
import { useTheme } from './hooks/useTheme'
import { AuthScreen } from './components/AuthScreen'
import { BrandMark } from './components/BrandMark'
import { Layout } from './components/Layout'
import { FindingDrawer } from './components/FindingDrawer'
import { EnrollHostModal } from './components/EnrollHostModal'
import { OverviewPage } from './pages/OverviewPage'
import { InventoryPage } from './pages/InventoryPage'
import { TriagePage } from './pages/TriagePage'
import { AttackSurfacePage } from './pages/AttackSurfacePage'
import { FindingsPage } from './pages/FindingsPage'
import { CompliancePage } from './pages/CompliancePage'
import { HostsPage } from './pages/HostsPage'
import { HostDetailPage } from './pages/HostDetailPage'
import { AlertsPage } from './pages/AlertsPage'
import { McpPage } from './pages/McpPage'
import { LogsPage } from './pages/LogsPage'
import { RuntimePage } from './pages/RuntimePage'

function BootScreen(): JSX.Element {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-[var(--bg)] px-4">
      <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        <BrandMark size={30} />
      </div>
      <div className="flex items-center gap-1.5 text-[12px] text-[var(--text-secondary)]">
        <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
        Connecting to the Vulnfrog hub…
      </div>
    </div>
  )
}

function FatalScreen({ message, onRetry }: { message: string; onRetry: () => void }): JSX.Element {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[var(--bg)] px-4">
      <div className="w-full max-w-sm rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-5 text-center shadow-sm">
        <span className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg border border-rose-500/25 bg-rose-500/10 text-rose-600 dark:text-rose-400">
          <AlertCircle className="h-5 w-5" strokeWidth={1.75} />
        </span>
        <h1 className="mt-3 text-[14px] font-semibold text-[var(--text)]">Cannot reach Vulnfrog</h1>
        <p className="mt-1.5 break-words text-[12px] leading-relaxed text-[var(--text-secondary)]">{message}</p>
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white transition-colors hover:bg-emerald-500 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={2} />
          Retry
        </button>
      </div>
    </div>
  )
}

export function App(): JSX.Element {
  const { theme, toggleTheme } = useTheme()
  const { route, navigate } = useRouter()
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null)
  const [authLoading, setAuthLoading] = useState(true)
  const [authError, setAuthError] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [lookupError, setLookupError] = useState<string | null>(null)
  const authRefreshInFlight = useRef(false)

  const refreshAuth = useCallback(async () => {
    if (authRefreshInFlight.current) return
    authRefreshInFlight.current = true
    setAuthLoading(true)
    try {
      const status = await api.authStatus()
      setAuthStatus(status)
      setAuthError(null)
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to reach the Vulnfrog hub.')
    } finally {
      authRefreshInFlight.current = false
      setAuthLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshAuth()
  }, [refreshAuth])

  useEffect(() => {
    const originalFetch = window.fetch
    window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const response = await originalFetch(input, init)
      if (response.status === 401) {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
        if (url.includes('/api/') && !url.includes('/api/v1/auth/')) {
          void refreshAuth()
        }
      }
      return response
    }
    return () => {
      window.fetch = originalFetch
    }
  }, [refreshAuth])

  const handleAuthenticated = useCallback(() => {
    setSelectedFinding(null)
    void refreshAuth()
  }, [refreshAuth])

  const handleLogout = useCallback(async () => {
    try {
      await api.logout()
    } catch {
      // Clearing local auth state is still the right outcome if the session already expired.
    }
    setSelectedFinding(null)
    await refreshAuth()
  }, [refreshAuth])

  const handleSelectFindingById = useCallback(
    async (findingId: string) => {
      setLookupError(null)
      try {
        const { findings } = await api.listFindings()
        const found = findings.find((finding) => finding.id === findingId)
        if (found) setSelectedFinding(found)
        else setLookupError('That finding is no longer available.')
      } catch (err) {
        if (err instanceof APIError && err.status === 401) {
          await refreshAuth()
          return
        }
        setLookupError(err instanceof Error ? err.message : 'Unable to open that finding.')
      }
    },
    [refreshAuth],
  )

  const handleFindingChanged = useCallback(async () => {
    setRefreshKey((value) => value + 1)
    if (!selectedFinding) return
    try {
      const { findings } = await api.listFindings()
      const updated = findings.find((finding) => finding.id === selectedFinding.id)
      setSelectedFinding(updated ?? null)
    } catch (err) {
      if (err instanceof APIError && err.status === 401) await refreshAuth()
    }
  }, [refreshAuth, selectedFinding])

  const navigateHost = useCallback((hostId: string) => navigate(`/hosts/${encodeURIComponent(hostId)}`), [navigate])
  const navigateTriage = useCallback(
    (query: TriageInitialQuery) => {
      const params = new URLSearchParams()
      if (query.cve_id) params.set('cve', query.cve_id)
      if (query.package) params.set('package', query.package)
      if (query.image) params.set('image', query.image)
      if (query.service) params.set('service', query.service)
      if (typeof query.port === 'number') params.set('port', String(query.port))
      const search = params.toString()
      navigate(search ? `/triage?${search}` : '/triage')
    },
    [navigate],
  )

  if (!authStatus) {
    if (authLoading) return <BootScreen />
    return <FatalScreen message={authError ?? 'The hub did not return an authentication status.'} onRetry={() => void refreshAuth()} />
  }

  if (!authStatus.authenticated) {
    return <AuthScreen status={authStatus} onAuthenticated={handleAuthenticated} />
  }

  const renderRoute = (): JSX.Element => {
    switch (route.name) {
      case 'overview':
        return (
          <OverviewPage
            onSelectFinding={setSelectedFinding}
            onNavigateHost={navigateHost}
            onNavigate={navigate}
            onEnrollClick={() => setEnrollOpen(true)}
            refreshKey={refreshKey}
          />
        )
      case 'inventory':
        return (
          <InventoryPage
            onNavigateHost={navigateHost}
            onNavigateTriage={navigateTriage}
            refreshKey={refreshKey}
          />
        )
      case 'triage':
        return (
          <TriagePage
            key={JSON.stringify(route.initialQuery ?? {})}
            initialQuery={route.initialQuery}
            demoMode={authStatus.demo_mode}
            onNavigateHost={navigateHost}
          />
        )
      case 'attack-surface':
        return (
          <AttackSurfacePage
            onNavigateHost={navigateHost}
            onSelectFindingById={handleSelectFindingById}
            refreshKey={refreshKey}
          />
        )
      case 'findings':
        return (
          <FindingsPage
            onSelectFinding={setSelectedFinding}
            onNavigateHost={navigateHost}
            refreshKey={refreshKey}
          />
        )
      case 'compliance':
        return (
          <CompliancePage
            onSelectFindingById={handleSelectFindingById}
            onNavigateHost={navigateHost}
            refreshKey={refreshKey}
          />
        )
      case 'hosts':
        return <HostsPage onNavigateHost={navigateHost} onEnrollClick={() => setEnrollOpen(true)} refreshKey={refreshKey} />
      case 'host-detail':
        return (
          <HostDetailPage
            key={route.hostId}
            hostId={route.hostId}
            onSelectFinding={setSelectedFinding}
            onBack={() => navigate('/hosts')}
            refreshKey={refreshKey}
          />
        )
      case 'alerts':
        return <AlertsPage refreshKey={refreshKey} />
      case 'logs':
        return <LogsPage onNavigateHost={navigateHost} refreshKey={refreshKey} />
      case 'runtime':
        return <RuntimePage onNavigateHost={navigateHost} refreshKey={refreshKey} />
      case 'mcp':
        return <McpPage authStatus={authStatus} />
      default:
        return (
          <OverviewPage
            onSelectFinding={setSelectedFinding}
            onNavigateHost={navigateHost}
            onNavigate={navigate}
            onEnrollClick={() => setEnrollOpen(true)}
            refreshKey={refreshKey}
          />
        )
    }
  }

  return (
    <>
      <Layout
        route={route}
        navigate={navigate}
        authStatus={authStatus}
        theme={theme}
        onToggleTheme={toggleTheme}
        onLogout={() => void handleLogout()}
        onEnrollClick={() => setEnrollOpen(true)}
      >
        {renderRoute()}
      </Layout>

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onChanged={() => void handleFindingChanged()}
        onNavigateHost={navigateHost}
      />

      <EnrollHostModal
        open={enrollOpen}
        onClose={() => setEnrollOpen(false)}
        onCreated={() => setRefreshKey((value) => value + 1)}
      />

      <Toaster theme={theme} position="bottom-right" richColors closeButton />

      {lookupError ? (
        <div className="fixed bottom-4 left-1/2 z-50 w-[min(92vw,380px)] -translate-x-1/2">
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-[var(--surface)] px-3 py-2 text-[12px] text-rose-600 shadow-lg dark:text-rose-300"
          >
            <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
            <span className="min-w-0 flex-1">{lookupError}</span>
            <button
              type="button"
              onClick={() => setLookupError(null)}
              aria-label="Dismiss error"
              className="shrink-0 text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
            >
              <RefreshCw className="h-3.5 w-3.5 rotate-45" strokeWidth={2} />
            </button>
          </div>
        </div>
      ) : null}
    </>
  )
}
