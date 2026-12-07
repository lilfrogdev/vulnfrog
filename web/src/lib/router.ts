import { useCallback, useEffect, useState } from 'react'

export type Route =
  | { name: 'overview' }
  | { name: 'attack-surface' }
  | { name: 'findings' }
  | { name: 'hosts' }
  | { name: 'host-detail'; hostId: string }
  | { name: 'alerts' }
  | { name: 'mcp' }

export function parseRoute(pathname: string): Route {
  const clean = pathname.replace(/\/+$/, '') || '/'
  if (clean === '/' || clean === '/overview') return { name: 'overview' }
  if (clean === '/attack-surface') return { name: 'attack-surface' }
  if (clean === '/findings') return { name: 'findings' }
  if (clean === '/hosts') return { name: 'hosts' }
  if (clean.startsWith('/hosts/')) {
    const hostId = decodeURIComponent(clean.slice('/hosts/'.length))
    if (hostId) return { name: 'host-detail', hostId }
  }
  if (clean === '/alerts') return { name: 'alerts' }
  if (clean === '/mcp') return { name: 'mcp' }
  return { name: 'overview' }
}

export function useRouter() {
  const [pathname, setPathname] = useState(() => window.location.pathname)

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname)
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const navigate = useCallback((to: string) => {
    if (to === window.location.pathname) return
    window.history.pushState(null, '', to)
    setPathname(to)
    window.scrollTo({ top: 0 })
  }, [])

  return { pathname, route: parseRoute(pathname), navigate }
}
