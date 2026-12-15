// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState, type ReactNode } from 'react'
import { ApiError, post } from './api'

/** Split sign-in layout, as on the TunnelLB server: the brand stage on the
 * left (this agent highlighted), the form on the right. Also used by the
 * "set your own password" step. */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="auth">
      <aside className="auth-stage" aria-hidden="true">
        <div className="auth-brand">
          <img src="/logo.svg" alt="" />
          <div>
            TLB Agent
            <small>by Data in Peta</small>
          </div>
        </div>
        <TunnelArt />
      </aside>
      <main className="auth-main">
        <div className="auth-compact-brand">
          <img src="/logo.svg" alt="" />
          <span>TLB Agent</span>
        </div>
        <div className="auth-card">{children}</div>
        <footer className="auth-foot">© {new Date().getFullYear()} Data in Peta. All rights reserved.</footer>
      </main>
    </div>
  )
}

/** Agents in private sites dial out through NAT / firewall to the public
 * TunnelLB server, which balances users across them. */
function TunnelArt() {
  const agents = [88, 182, 290]
  const users = [112, 190, 268]
  const ends = [172, 186, 208]
  const tunnel = (y: number, i: number) => `M118 ${y} C 190 ${y}, 196 ${ends[i]}, 250 ${ends[i]}`
  const fan = (y: number) => `M350 190 C 400 190, 408 ${y}, 462 ${y}`
  return (
    <svg className="auth-art" viewBox="0 0 560 400" role="presentation">
      <defs>
        <pattern id="tlb-dots" width="20" height="20" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r="1" className="art-dot" />
        </pattern>
        <radialGradient id="tlb-glow">
          <stop offset="0" stopColor="#a5b4fc" stopOpacity=".4" />
          <stop offset="1" stopColor="#a5b4fc" stopOpacity="0" />
        </radialGradient>
      </defs>
      <rect width="560" height="400" fill="url(#tlb-dots)" />

      {/* private side, behind NAT / firewall */}
      <rect x="18" y="22" width="132" height="336" rx="16" className="art-zone" />
      <text x="84" y="44" className="art-label" textAnchor="middle">PRIVATE SITES</text>
      <line x1="176" y1="40" x2="176" y2="340" className="art-wall" />
      <text x="176" y="362" className="art-label" textAnchor="middle">NAT / FIREWALL</text>
      <text x="84" y="236" className="art-label me" textAnchor="middle">THIS AGENT</text>

      {agents.map((y, i) => (
        <g key={y}>
          <path d={tunnel(y, i)} className={i === 1 ? 'art-tube me' : 'art-tube'} />
          <path d={tunnel(y, i)} className="art-flow" style={{ animationDelay: `${i * -0.7}s` }} />
          <g transform={`translate(50 ${y - 22})`}>
            {i === 1 && <rect x="-6" y="-6" width="80" height="56" rx="14" className="art-me" />}
            <rect width="68" height="44" rx="10" className={i === 1 ? 'art-node me' : 'art-node'} />
            <rect x="14" y="12" width="40" height="7" rx="2" className="art-glyph" />
            <rect x="14" y="25" width="40" height="7" rx="2" className="art-glyph" />
            <circle cx="48" cy="15.5" r="2.4" className="art-led" style={{ animationDelay: `${i * 0.4}s` }} />
            <circle cx="48" cy="28.5" r="2.4" className="art-led" style={{ animationDelay: `${i * 0.4 + 0.2}s` }} />
          </g>
        </g>
      ))}

      {users.map((y, i) => (
        <g key={y}>
          <path d={fan(y)} className="art-link" />
          <path d={fan(y)} className="art-flow out" style={{ animationDelay: `${i * -0.5}s` }} />
          <g transform={`translate(484 ${y})`}>
            <circle r="22" className="art-node" />
            <circle cy="-6" r="6" className="art-glyph" />
            <path d="M-11 12 a11 9 0 0 1 22 0z" className="art-glyph" />
          </g>
        </g>
      ))}

      {/* the public TunnelLB server */}
      <circle cx="300" cy="190" r="104" fill="url(#tlb-glow)" />
      <g transform="translate(250 128)">
        <rect width="100" height="124" rx="14" className="art-server" />
        <g transform="translate(50 46)">
          <circle r="26" className="art-gw" />
          <circle r="26" className="art-gw-ring" />
          <path d="M-12 0 H-1 M-1 0 L9 -9 M-1 0 H11 M-1 0 L9 9" className="art-gw-mark" />
          <circle cx="-12" r="2.8" className="art-gw-dot" />
          <circle cx="9" cy="-9" r="2" className="art-gw-dot" />
          <circle cx="11" r="2" className="art-gw-dot" />
          <circle cx="9" cy="9" r="2" className="art-gw-dot" />
        </g>
        <rect x="16" y="88" width="68" height="7" rx="2" className="art-glyph" />
        <rect x="16" y="101" width="68" height="7" rx="2" className="art-glyph" />
        <circle cx="76" cy="91.5" r="2.4" className="art-led" />
        <circle cx="76" cy="104.5" r="2.4" className="art-led" style={{ animationDelay: '.3s' }} />
      </g>
      <text x="300" y="276" className="art-label strong" textAnchor="middle">TLB SERVER</text>
      <g transform="translate(300 294)">
        <rect x="-50" y="-11" width="100" height="22" rx="11" className="art-pill" />
        <circle cx="-36" r="3" className="art-pill-dot" />
        <text x="7" y="3.5" className="art-pill-text" textAnchor="middle">PUBLIC IP</text>
      </g>
      <text x="484" y="44" className="art-label" textAnchor="middle">USERS</text>
    </svg>
  )
}

const UserIcon = () => (
  <svg viewBox="0 0 24 24" aria-hidden="true">
    <circle cx="12" cy="8" r="4" />
    <path d="M4 20c1.5-4 4.5-6 8-6s6.5 2 8 6" />
  </svg>
)
const LockIcon = () => (
  <svg viewBox="0 0 24 24" aria-hidden="true">
    <rect x="5" y="11" width="14" height="9" rx="2" />
    <path d="M8 11V8a4 4 0 0 1 8 0v3" />
  </svg>
)
const KeyIcon = () => (
  <svg viewBox="0 0 24 24" aria-hidden="true">
    <circle cx="8" cy="15" r="4" />
    <path d="M11 12l9-9M16 7l3 3M14 9l2 2" />
  </svg>
)
const EyeIcon = ({ off }: { off?: boolean }) => (
  <svg viewBox="0 0 24 24" aria-hidden="true">
    <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" />
    <circle cx="12" cy="12" r="3" />
    {off && <path d="M4 4l16 16" />}
  </svg>
)

/** The server's own words for a refused sign-in (wrong password, locked
 * out); a plain explanation when the agent could not be reached. */
function signInError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status >= 500) return 'The agent is not responding. Try again in a moment.'
    return err.message || 'Sign-in failed.'
  }
  return 'Cannot reach the agent on this machine. Check that tunnellb-agent is running.'
}

export interface SessionInfo {
  csrf: string
  user?: string
  must_change?: boolean
}

export default function Login({ error: initial, onLogin }: { error?: string; onLogin: (r: SessionInfo) => void }) {
  const [useToken, setUseToken] = useState(false)
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [token, setToken] = useState('')
  const [show, setShow] = useState(false)
  const [caps, setCaps] = useState(false)
  const [error, setError] = useState(initial ?? '')
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const body = useToken ? { token: token.trim() } : { username: username.trim(), password }
      onLogin(await post<SessionInfo>('/gui/login', body))
    } catch (err) {
      setError(signInError(err))
      if (!useToken) {
        setPassword('')
        document.querySelector<HTMLInputElement>('.auth-form input[autocomplete="current-password"]')?.focus()
      }
    } finally {
      setBusy(false)
    }
  }

  const keys = (e: React.KeyboardEvent) => setCaps(e.getModifierState?.('CapsLock') ?? false)
  const ready = useToken ? !!token.trim() : !!username.trim() && !!password

  return (
    <AuthLayout>
      <form className="auth-form" onSubmit={submit} onKeyDown={keys} onKeyUp={keys}>
        <div>
          <h1>Sign In</h1>
          <p className="auth-sub">to the TLB Agent console</p>
        </div>
        {error && (
          <div className="auth-error" role="alert">
            {error}
          </div>
        )}
        {useToken ? (
          <div className="auth-field">
            <span className="auth-input">
              <KeyIcon />
              <input
                autoFocus
                spellCheck={false}
                autoComplete="off"
                placeholder="Login token"
                aria-label="Login token"
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
            </span>
            <span className="auth-hint">
              Run <code>tunnellb-agent gui</code> as root / Administrator on this machine to get one.
            </span>
          </div>
        ) : (
          <>
            <div className="auth-field">
              <span className="auth-input">
                <UserIcon />
                <input
                  autoComplete="username"
                  placeholder="User name"
                  aria-label="User name"
                  spellCheck={false}
                  autoCapitalize="none"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </span>
            </div>
            <div className="auth-field">
              <span className="auth-input">
                <LockIcon />
                <input
                  autoFocus
                  type={show ? 'text' : 'password'}
                  autoComplete="current-password"
                  placeholder="Password"
                  aria-label="Password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="auth-eye"
                  onClick={() => setShow((s) => !s)}
                  aria-label={show ? 'Hide password' : 'Show password'}
                  title={show ? 'Hide password' : 'Show password'}
                >
                  <EyeIcon off={show} />
                </button>
              </span>
              {caps && <span className="auth-caps">Caps Lock is on</span>}
            </div>
          </>
        )}
        <button className="primary auth-submit" disabled={busy || !ready}>
          {busy && <span className="auth-spinner" aria-hidden="true" />}
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <button
          type="button"
          className="auth-link"
          onClick={() => {
            setUseToken(!useToken)
            setError('')
          }}
        >
          {useToken ? 'Sign in with user name and password' : 'Use a login token instead'}
        </button>
      </form>
    </AuthLayout>
  )
}
