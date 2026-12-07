import { useEffect, useState, type JSX, type ReactNode } from 'react'
import {
  Bell,
  Boxes,
  ChevronRight,
  Crosshair,
  Gauge,
  LogOut,
  Menu,
  Moon,
  Plus,
  Radar,
  ScrollText,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Terminal,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { AuthStatus } from '../lib/types'
import type { Route } from '../lib/router'
import { BrandMark } from './BrandMark'

type NavName =
  | 'overview'
  | 'inventory'
  | 'attack-surface'
  | 'triage'
  | 'findings'
  | 'compliance'
  | 'logs'
  | 'runtime'
  | 'hosts'
  | 'alerts'
  | 'mcp'

type NavItem = { name: NavName; label: string; to: string; icon: LucideIcon }

const NAV_GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: 'Monitor',
    items: [
      { name: 'overview', label: 'Overview', to: '/', icon: Gauge },
      { name: 'inventory', label: 'Inventory', to: '/inventory', icon: Boxes },
      { name: 'attack-surface', label: 'Attack Surface', to: '/attack-surface', icon: Radar },
      { name: 'triage', label: 'CVE Triage', to: '/triage', icon: Crosshair },
      { name: 'findings', label: 'Findings', to: '/findings', icon: ShieldAlert },
      { name: 'compliance', label: 'Compliance', to: '/compliance', icon: ShieldCheck },
      { name: 'logs', label: 'Logs & FIM', to: '/logs', icon: ScrollText },
      { name: 'runtime', label: 'Runtime', to: '/runtime', icon: Radar },
      { name: 'hosts', label: 'Hosts', to: '/hosts', icon: Server },
    ],
  },
  {
    label: 'Configure',
    items: [
      { name: 'alerts', label: 'Alerts & Policy', to: '/alerts', icon: Bell },
      { name: 'mcp', label: 'MCP & API Keys', to: '/mcp', icon: Terminal },
    ],
  },
]

function routeTitle(route: Route): string {
  switch (route.name) {
    case 'overview':
      return 'Overview'
    case 'inventory':
      return 'Inventory'
    case 'attack-surface':
      return 'Attack Surface'
    case 'triage':
      return 'CVE Triage'
    case 'findings':
      return 'Findings'
    case 'compliance':
      return 'Compliance'
    case 'logs':
      return 'Logs & FIM'
    case 'runtime':
      return 'Runtime'
    case 'hosts':
      return 'Hosts'
    case 'host-detail':
      return 'Host Detail'
    case 'alerts':
      return 'Alerts & Policy'
    case 'mcp':
      return 'MCP & API Keys'
  }
}

function versionLabel(version: string): string {
  return version.startsWith('v') ? version : `v${version}`
}

export function Layout({
  route,
  navigate,
  authStatus,
  theme,
  onToggleTheme,
  onLogout,
  onEnrollClick,
  children,
}: {
  route: Route
  navigate: (to: string) => void
  authStatus: AuthStatus
  theme: 'dark' | 'light'
  onToggleTheme: () => void
  onLogout: () => void
  onEnrollClick: () => void
  children: ReactNode
}): JSX.Element {
  const [mobileOpen, setMobileOpen] = useState(false)
  const [isDesktop, setIsDesktop] = useState(() => window.matchMedia('(min-width: 1024px)').matches)

  const activeName: NavName = route.name === 'host-detail' ? 'hosts' : route.name
  const email = authStatus.user?.email ?? 'local@workspace'
  const role = authStatus.user?.role ?? 'member'
  const initial = (email.trim()[0] ?? 'v').toUpperCase()

  useEffect(() => {
    setMobileOpen(false)
  }, [route.name])

  useEffect(() => {
    const query = window.matchMedia('(min-width: 1024px)')
    const onChange = () => setIsDesktop(query.matches)
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  }, [])

  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mobileOpen])

  useEffect(() => {
    if (!mobileOpen) return
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.body.style.overflow = previous
    }
  }, [mobileOpen])

  const go = (to: string) => {
    navigate(to)
    setMobileOpen(false)
  }

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      {mobileOpen ? (
        <div
          className="fixed inset-0 z-40 bg-zinc-950/50 backdrop-blur-[1px] lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      <aside
        aria-hidden={!mobileOpen && !isDesktop}
        inert={!isDesktop && !mobileOpen}
        className={[
          'fixed inset-y-0 left-0 z-50 flex w-[232px] flex-col border-r border-[var(--border)] bg-[var(--surface)] transition-transform duration-300 ease-out lg:translate-x-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full',
        ].join(' ')}
      >
        <div className="flex h-14 items-center gap-2.5 px-4">
          <BrandMark />
          <span className="text-[14px] font-semibold tracking-[-0.015em] text-[var(--text)]">Vulnfrog</span>
          <span className="max-w-[74px] truncate rounded-md border border-[var(--border)] bg-[var(--bg-subtle)] px-1.5 py-0.5 font-mono text-[9.5px] text-[var(--text-muted)]">
            {versionLabel(authStatus.version)}
          </span>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
            className="ml-auto inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text)] lg:hidden"
          >
            <X className="h-4 w-4" strokeWidth={1.75} />
          </button>
        </div>

        <nav aria-label="Primary" className="flex-1 overflow-y-auto px-2.5 pb-3 pt-2">
          {NAV_GROUPS.map((group) => (
            <div key={group.label} className="pb-3">
              <p className="px-2 pb-1.5 pt-1 text-[10px] font-semibold uppercase tracking-[0.1em] text-[var(--text-muted)]">
                {group.label}
              </p>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const active = item.name === activeName
                  const Icon = item.icon
                  return (
                    <a
                      key={item.name}
                      href={item.to}
                      onClick={(event) => {
                        event.preventDefault()
                        go(item.to)
                      }}
                      aria-current={active ? 'page' : undefined}
                      className={[
                        'relative flex items-center gap-2.5 rounded-lg px-2.5 py-[7px] text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30',
                        active
                          ? 'bg-[var(--accent-soft)] text-[var(--text)]'
                          : 'text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text)]',
                      ].join(' ')}
                    >
                      {active ? (
                        <span
                          className="absolute left-0 top-1/2 h-4 w-[2px] -translate-y-1/2 rounded-full bg-emerald-500"
                          aria-hidden="true"
                        />
                      ) : null}
                      <Icon
                        className={`h-4 w-4 shrink-0 ${active ? 'text-emerald-600 dark:text-emerald-400' : 'text-[var(--text-muted)]'}`}
                        strokeWidth={1.75}
                      />
                      <span className="truncate">{item.label}</span>
                    </a>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-[var(--border)] p-3">
          <div className="flex items-center gap-2.5 px-1">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--accent-soft)] text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
              {initial}
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[12px] font-medium text-[var(--text)]">{email}</p>
              <p className="truncate text-[10px] uppercase tracking-[0.06em] text-[var(--text-muted)]">{role}</p>
            </div>
          </div>
          <div className="mt-2 grid grid-cols-2 gap-1.5">
            <button
              type="button"
              onClick={onToggleTheme}
              className="inline-flex h-7 items-center justify-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" strokeWidth={1.75} /> : <Moon className="h-3.5 w-3.5" strokeWidth={1.75} />}
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex h-7 items-center justify-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:border-rose-500/30 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
            >
              <LogOut className="h-3.5 w-3.5" strokeWidth={1.75} />
              Sign out
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-h-screen flex-col lg:pl-[232px]">
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-3 border-b border-[var(--border)] bg-[var(--bg)] px-4 sm:px-6">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-[var(--border)] bg-[var(--surface)] text-[var(--text-secondary)] transition-colors hover:text-[var(--text)] lg:hidden"
          >
            <Menu className="h-4 w-4" strokeWidth={1.75} />
          </button>

          <div className="flex min-w-0 items-center gap-1.5">
            <span className="hidden text-[12px] text-[var(--text-muted)] sm:inline">Workspace</span>
            <ChevronRight className="hidden h-3.5 w-3.5 text-[var(--text-muted)] sm:inline" strokeWidth={1.75} />
            <h1 className="truncate text-[13px] font-semibold tracking-[-0.01em] text-[var(--text)]">{routeTitle(route)}</h1>
          </div>

          <div className="ml-auto flex items-center gap-2">
            <button
              type="button"
              onClick={onEnrollClick}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-[12px] font-medium text-white shadow-sm transition-colors hover:bg-emerald-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
            >
              <Plus className="h-3.5 w-3.5" strokeWidth={2.25} />
              Enroll Host
            </button>
          </div>
        </header>

        {authStatus.demo_mode ? (
          <div className="flex shrink-0 items-center gap-1.5 border-b border-emerald-500/15 bg-emerald-500/[0.06] px-4 py-1.5 text-[11.5px] text-emerald-700 dark:text-emerald-300 sm:px-6">
            <Sparkles className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
            <span className="font-medium">Demo Mode</span>
            <span className="text-emerald-600/70 dark:text-emerald-300/70" aria-hidden="true">
              ·
            </span>
            <span className="min-w-0 flex-1 truncate">Sample Linux fleet with simulated drift &amp; CVEs</span>
          </div>
        ) : null}

        <main className="flex-1 px-4 py-5 sm:px-6 lg:px-8 lg:py-6">
          <div className="mx-auto w-full max-w-[1440px]">{children}</div>
        </main>
      </div>
    </div>
  )
}
