import { useState, type FormEvent, type JSX } from 'react'
import { AlertCircle, ArrowRight, Eye, EyeOff, Loader2, ShieldCheck, Sparkles } from 'lucide-react'
import { api } from '../lib/api'
import type { AuthStatus } from '../lib/types'

const DEMO_EMAIL = 'admin@vulnfrog.local'
const DEMO_PASSWORD = 'vulnfrog-demo'

function BrandMark({ size = 40 }: { size?: number }): JSX.Element {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true" className="shrink-0">
      <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="8.75" fill="var(--accent)" />
      <rect
        x="0.75"
        y="0.75"
        width="30.5"
        height="30.5"
        rx="8.75"
        stroke="rgba(255,255,255,0.16)"
        strokeWidth="1.5"
      />
      <circle cx="10.6" cy="12.2" r="3.15" stroke="var(--bg)" strokeWidth="1.8" />
      <circle cx="21.4" cy="12.2" r="3.15" stroke="var(--bg)" strokeWidth="1.8" />
      <circle cx="10.6" cy="12.2" r="0.95" fill="var(--bg)" />
      <circle cx="21.4" cy="12.2" r="0.95" fill="var(--bg)" />
      <path
        d="M9 19.4c2 3.35 12 3.35 14 0"
        stroke="var(--bg)"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
    </svg>
  )
}

function versionLabel(version: string): string {
  return version.startsWith('v') ? version : `v${version}`
}

export function AuthScreen({
  status,
  onAuthenticated,
}: {
  status: AuthStatus
  onAuthenticated: () => void
}): JSX.Element {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [pending, setPending] = useState<'form' | 'demo' | null>(null)
  const [error, setError] = useState<string | null>(null)

  const needsSetup = status.needs_setup
  const showDemo = status.demo_mode && !needsSetup

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending) return
    const trimmed = email.trim()
    if (!trimmed || !password) {
      setError('Enter both your email and password.')
      return
    }
    setPending('form')
    setError(null)
    try {
      if (needsSetup) await api.setupAdmin(trimmed, password)
      else await api.login(trimmed, password)
      onAuthenticated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in. Try again.')
    } finally {
      setPending(null)
    }
  }

  const enterDemo = async () => {
    if (pending) return
    setPending('demo')
    setError(null)
    try {
      await api.login(DEMO_EMAIL, DEMO_PASSWORD)
      onAuthenticated()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start the demo session.')
    } finally {
      setPending(null)
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-[var(--bg)] px-4 py-12">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-[440px]"
        style={{
          background: 'radial-gradient(58% 100% at 50% 0%, var(--accent-soft), transparent 72%)',
        }}
      />

      <div className="relative w-full max-w-[400px]">
        <div className="mb-7 flex flex-col items-center text-center">
          <BrandMark size={44} />
          <h1 className="mt-5 text-[22px] font-semibold tracking-[-0.025em] text-[var(--text)]">
            {needsSetup ? 'Set up Vulnfrog' : 'Sign in to Vulnfrog'}
          </h1>
          <p className="mt-1.5 max-w-[330px] text-[13px] leading-relaxed text-[var(--text-secondary)]">
            {needsSetup
              ? 'Create the first administrator account for this workspace.'
              : 'Continuous attack-surface monitoring for your Ubuntu fleet.'}
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[0_1px_2px_rgba(0,0,0,0.04),0_16px_40px_-20px_rgba(0,0,0,0.25)]">
          {needsSetup ? (
            <div className="mb-4 flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-2.5 py-1.5 text-[11.5px] text-[var(--text-secondary)]">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" strokeWidth={1.75} />
              First-run setup · this account becomes the workspace owner
            </div>
          ) : null}

          {error ? (
            <div className="mb-4 flex items-start gap-1.5 rounded-lg border border-rose-500/25 bg-rose-500/10 px-2.5 py-2 text-[11.5px] text-rose-600 dark:text-rose-300">
              <AlertCircle className="mt-[1px] h-3.5 w-3.5 shrink-0" strokeWidth={2} />
              <span>{error}</span>
            </div>
          ) : null}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <label className="block">
              <span className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]">Email</span>
              <input
                type="email"
                required
                autoComplete="email"
                autoFocus
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="you@company.com"
                className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 text-[13px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/20"
              />
            </label>

            <label className="block">
              <span className="mb-1.5 block text-[12px] font-medium text-[var(--text-secondary)]">Password</span>
              <span className="relative block">
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  autoComplete={needsSetup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder={needsSetup ? 'Create a strong password' : '••••••••'}
                  className="h-9 w-full rounded-lg border border-[var(--border)] bg-[var(--bg-subtle)] px-3 pr-9 text-[13px] text-[var(--text)] outline-none transition placeholder:text-[var(--text-muted)] focus:border-emerald-500/60 focus:bg-[var(--surface)] focus:ring-2 focus:ring-emerald-500/20"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((value) => !value)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-1 top-1/2 inline-flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-md text-[var(--text-muted)] transition-colors hover:text-[var(--text)]"
                >
                  {showPassword ? (
                    <EyeOff className="h-3.5 w-3.5" strokeWidth={1.75} />
                  ) : (
                    <Eye className="h-3.5 w-3.5" strokeWidth={1.75} />
                  )}
                </button>
              </span>
              {needsSetup ? (
                <span className="mt-1 block text-[11px] text-[var(--text-muted)]">Use at least 8 characters.</span>
              ) : null}
            </label>

            <button
              type="submit"
              disabled={pending !== null}
              className="mt-1 inline-flex h-9 w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 text-[13px] font-medium text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/40 dark:bg-emerald-500 dark:text-emerald-950 dark:hover:bg-emerald-400"
            >
              {pending === 'form' ? <Loader2 className="h-4 w-4 animate-spin" strokeWidth={2} /> : null}
              {needsSetup ? 'Create admin account' : 'Sign in'}
              {pending !== 'form' ? <ArrowRight className="h-4 w-4" strokeWidth={2} /> : null}
            </button>
          </form>

          {showDemo ? (
            <div className="mt-4 border-t border-[var(--border)] pt-4">
              <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.05] p-3">
                <p className="flex items-center gap-1.5 text-[12px] font-medium text-emerald-700 dark:text-emerald-300">
                  <Sparkles className="h-3.5 w-3.5" strokeWidth={1.75} />
                  Demo fleet is available
                </p>
                <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                  Explore a sample Ubuntu fleet with simulated drift and CVEs.
                </p>
                <div className="mt-2.5 flex flex-wrap gap-1.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                  <code className="rounded border border-[var(--border)] bg-[var(--surface)] px-1.5 py-0.5">
                    {DEMO_EMAIL}
                  </code>
                  <code className="rounded border border-[var(--border)] bg-[var(--surface)] px-1.5 py-0.5">
                    {DEMO_PASSWORD}
                  </code>
                </div>
                <button
                  type="button"
                  onClick={enterDemo}
                  disabled={pending !== null}
                  className="mt-3 inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-[12px] font-medium text-emerald-700 transition-colors hover:bg-emerald-500/15 disabled:cursor-not-allowed disabled:opacity-60 dark:text-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/30"
                >
                  {pending === 'demo' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                  ) : (
                    <ArrowRight className="h-3.5 w-3.5" strokeWidth={2} />
                  )}
                  Enter Demo Fleet
                </button>
              </div>
            </div>
          ) : null}
        </div>

        <p className="mt-5 text-center text-[11px] text-[var(--text-muted)]">
          Vulnfrog {versionLabel(status.version)} · self-hosted security posture
        </p>
      </div>
    </div>
  )
}
