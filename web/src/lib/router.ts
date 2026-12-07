import { useCallback, useEffect, useState } from 'react'

export interface TriageInitialQuery {
  cve_id?: string
  package?: string
  image?: string
  service?: string
  port?: number
}

export type Route =
  | { name: 'overview' }
  | { name: 'attack-surface' }
  | { name: 'findings' }
  | { name: 'inventory' }
  | { name: 'triage'; initialQuery?: TriageInitialQuery }
  | { name: 'hosts' }
  | { name: 'host-detail'; hostId: string }
  | { name: 'alerts' }
  | { name: 'mcp' }
  | { name: 'compliance' }
  | { name: 'logs' }
  | { name: 'runtime' }

export function parseRoute(pathname: string, search = ''): Route {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/' || clean === '/overview') return { name: 'overview' }
  if (clean === '/attack-surface') return { name: 'attack-surface' }
  if (clean === '/findings') return { name: 'findings' }
  if (clean === '/inventory') return { name: 'inventory' }
  if (clean === '/triage') {
    const params = new URLSearchParams(search)
    const initialQuery: TriageInitialQuery = {}
    const cve = params.get('cve') || params.get('cve_id')
    const pkg = params.get('package')
    const img = params.get('image')
    const svc = params.get('service')
    const portStr = params.get('port')
    if (cve) initialQuery.cve_id = cve
    if (pkg) initialQuery.package = pkg
    if (img) initialQuery.image = img
    if (svc) initialQuery.service = svc
    if (portStr) {
      const parsed = Number.parseInt(portStr, 10)
      if (Number.isFinite(parsed) && parsed > 0) initialQuery.port = parsed
    }
    const hasInitial = Object.keys(initialQuery).length > 0
    return hasInitial ? { name: 'triage', initialQuery } : { name: 'triage' }
  }
  if (clean === '/hosts') return { name: 'hosts' }
  if (clean.startsWith('/hosts/')) {
    try {
      const hostId = decodeURIComponent(clean.slice('/hosts/'.length))
      if (hostId) return { name: 'host-detail', hostId }
    } catch {
      return { name: 'hosts' }
    }
  }
  if (clean === '/alerts') return { name: 'alerts' }
  if (clean === '/mcp') return { name: 'mcp' }
  if (clean === '/compliance') return { name: 'compliance' }
  if (clean === '/logs') return { name: 'logs' }
  if (clean === '/runtime') return { name: 'runtime' }
  return { name: 'overview' }
}

export function useRouter() {
  const [location, setLocation] = useState(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }))

  useEffect(() => {
    const onPop = () =>
      setLocation({
        pathname: window.location.pathname,
        search: window.location.search,
      })
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const navigate = useCallback((to: string) => {
    const url = new URL(to, window.location.origin)
    const next = `${url.pathname}${url.search}`
    const curr = `${window.location.pathname}${window.location.search}`
    if (next === curr) return
    window.history.pushState(null, '', next)
    setLocation({ pathname: url.pathname, search: url.search })
    window.scrollTo({ top: 0 })
  }, [])

  return {
    pathname: location.pathname,
    search: location.search,
    route: parseRoute(location.pathname, location.search),
    navigate,
  }
}
