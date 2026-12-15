// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useCallback, useEffect, useState, type ReactNode } from 'react'
import Login, { AuthLayout, type SessionInfo } from './Login'
import { useIdleSignOut, IDLE_MINUTES } from './idle'
import { DialogHost, Modal, confirmDialog, copyText, errorDialog, infoDialog } from './Dialog'
import { EncryptionPanel, FastPathPanel, type CryptoInfo } from './FastPath'
import { ApiError, SECURITY, del, get, post, put, securityLabel, setCSRF, setUnauthorizedHandler, type Check, type Protocol, type Service, type ServerStatus, type ServerView, type Settings, type Status } from './api'
import PageSearch from './components/pageSearch/PageSearch'
import { info, type SearchItem } from './components/pageSearch/pageSearchEngine'
import './components/pageSearch/PageSearch.css'

// ---- shared bits ----

function usePoll<T>(path: string | null, ms = 3000) {
  const [data, setData] = useState<T | null>(null)
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])
  useEffect(() => {
    if (!path) return
    let live = true
    const load = () => get<T>(path).then((d) => live && setData(d)).catch(() => {})
    load()
    const id = setInterval(() => !document.hidden && load(), ms)
    return () => {
      live = false
      clearInterval(id)
    }
  }, [path, ms, tick])
  return { data, reload }
}

function Badge({ kind, children }: { kind: 'good' | 'warn' | 'bad' | 'neutral' | 'info'; children: ReactNode }) {
  return <span className={'badge ' + kind}>{children}</span>
}

type Toast = (msg: string, err?: boolean) => void

// ---- app ----

export default function App() {
  const [state, setState] = useState<'checking' | 'out' | 'change' | 'in'>('checking')
  const [error, setError] = useState('')
  const enter = (r: SessionInfo) => (setCSRF(r.csrf), setState(r.must_change ? 'change' : 'in'))

  useEffect(() => {
    setUnauthorizedHandler(() => setState('out'))
    const m = location.hash.match(/login=([0-9a-f]+)/)
    const start = m
      ? post<SessionInfo>('/gui/login', { token: m[1] }).finally(() => history.replaceState(null, '', location.pathname))
      : get<SessionInfo>('/gui/session')
    start.then(enter).catch((e) => (m && setError(e.message), setState('out')))
  }, [])

  if (state === 'checking') return null
  if (state === 'out') return <Login error={error} onLogin={enter} />
  if (state === 'change')
    return (
      <AuthLayout>
        <div className="auth-form">
          <div>
            <h1>Set Your Password</h1>
            <p className="auth-sub">One more step before the agent console opens</p>
          </div>
          <p className="notice">You signed in with the default password. Choose your own before continuing.</p>
          <PasswordForm onDone={() => setState('in')} />
        </div>
      </AuthLayout>
    )
  return <Main onOut={(why?: string) => (setError(why ?? ''), setState('out'))} />
}

function strongEnough(pw: string) {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  return pw.length >= 10 && pw.length <= 256 && classes >= 3 && pw !== '12345678'
}

function PasswordForm({ onDone }: { onDone?: () => void }) {
  const [cur, setCur] = useState('')
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  const [err, setErr] = useState('')
  const [ok, setOk] = useState(false)
  return (
    <div className="stack">
      {err && <div className="error">{err}</div>}
      {ok && <div className="notice">Password changed.</div>}
      <label>
        Current password
        <input type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" />
      </label>
      <label>
        New password
        <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
        <span className="help">10+ characters with three of: lower case, upper case, digits, symbols.</span>
      </label>
      <label>
        Repeat new password
        <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" />
      </label>
      <div className="row end">
        <button
          className="primary"
          disabled={!strongEnough(pw) || pw !== pw2}
          onClick={() =>
            post('/gui/password', { current_password: cur, new_password: pw })
              .then(() => (setErr(''), setOk(true), setCur(''), setPw(''), setPw2(''), onDone?.()))
              .catch((e) => (setOk(false), setErr(e.message)))
          }
        >
          Change password
        </button>
      </div>
    </div>
  )
}

// ---- console shell ----

const ICONS: Record<string, string> = {
  view: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  overview: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z',
  services: 'M4 6h16M4 12h16M4 18h16M7 6v0M7 12v0M7 18v0',
  enrollment: 'M8 15a4 4 0 1 1 0-.01M11 12l9-9M16 7l3 3M14 9l2 2',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  logs: 'M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6M8 13h8M8 17h6',
  diagnostics: 'M22 12h-4l-3 9L9 3l-3 9H2',
  power: 'M18.4 6.6a9 9 0 1 1-12.8 0M12 2v10',
  refresh: 'M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6',
  logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9',
  theme: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
  arrow: 'M5 12h14M13 6l6 6-6 6',
  id: 'M3 5h18v14H3zM7 9h4M7 13h6M15 9.5a1.5 1.5 0 1 0 3 0 1.5 1.5 0 1 0-3 0M14 15c.4-1.2 1.3-1.8 2.5-1.8s2.1.6 2.5 1.8',
  servers: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18',
  plus: 'M12 5v14M5 12h14',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z',
  trash: 'M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6',
  key: 'M8 15a4 4 0 1 1 0-.01M11 12l9-9M16 7l3 3M14 9l2 2',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4'
}

/** IconBtn is a small square icon button for table rows (view, edit). */
function IconBtn({ icon, label, onClick, on }: { icon: string; label: string; onClick: () => void; on?: boolean }) {
  return (
    <button type="button" className={'icon-btn' + (icon === 'trash' ? ' danger' : '') + (on ? ' on' : '')} title={label} aria-label={label} onClick={onClick}>
      <Icon name={icon} />
    </button>
  )
}

function Icon({ name }: { name: string }) {
  return (
    <svg className="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  )
}

const PAGES = [
  { id: 'overview', label: 'Overview' },
  { id: 'servers', label: 'Servers' },
  { id: 'services', label: 'Services' },
  { id: 'settings', label: 'Settings' },
  { id: 'logs', label: 'Logs' },
  { id: 'diagnostics', label: 'Diagnostics' }
] as const
type PageId = (typeof PAGES)[number]['id']

/** Header page search: what each page is for. */
const PAGE_INFO: Record<PageId, ReturnType<typeof info>> = {
  overview: info('Connection state, tunnels to each server and traffic', 'overview, dashboard, home, status, tunnel, connection'),
  servers: info('TunnelLB servers this agent connects to; enrol and tokens', 'server, enrol, join, token, connect, multi server'),
  services: info('Local services published through the tunnels', 'service, publish, backend, port, share'),
  settings: info('Agent name, password and options', 'settings, configuration, name, password, options'),
  logs: info('Agent log lines', 'logs, log, history, events, debug'),
  diagnostics: info('Connectivity checks and fast-path details', 'diagnostics, test, ping, troubleshoot, fast path')
}

const pageFromHash = (): PageId => {
  const h = location.hash.replace(/^#\/?/, '').replace(/^enrollment$/, 'servers')
  return (PAGES.find((p) => p.id === h)?.id ?? 'overview') as PageId
}

type Tone = 'good' | 'warn' | 'bad' | 'neutral'
const stateTone = (s?: string): Tone =>
  s === 'connected' ? 'good' : s === 'degraded' || s === 'awaiting_approval' ? 'warn' : s === 'paused' || s === 'unconfigured' || s === 'starting' ? 'neutral' : s ? 'bad' : 'neutral'
const STATE_TEXT: Record<string, string> = {
  connected: 'Connected', degraded: 'Degraded', paused: 'Paused', connecting: 'Connecting', starting: 'Starting',
  backoff: 'Reconnecting', stopped: 'Stopped', unconfigured: 'No server', awaiting_approval: 'Waiting for approval', rejected: 'Rejected'
}
const stateText = (s?: string) => (s ? STATE_TEXT[s] ?? s[0].toUpperCase() + s.slice(1) : 'Checking')
const upCount = (st: Status | null) => (st?.servers ?? []).filter((s) => s.state === 'connected').length
const svcTone = (v?: string): 'good' | 'bad' | 'warn' | 'neutral' =>
  !v ? 'neutral' : v.startsWith('accepted') ? 'good' : v.startsWith('pending') || v.startsWith('token required') ? 'warn' : 'bad'
const svcText = (v?: string) =>
  !v ? 'not registered' : v.startsWith('accepted') ? 'published' : v.startsWith('token required') ? 'needs its service token' : v.startsWith('pending') ? 'waiting for approval' : v

function dur(sec: number) {
  if (!Number.isFinite(sec) || sec < 0) return '—'
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60)
  if (d) return `${d}d ${h}h`
  if (h) return `${h}h ${m}m`
  if (m) return `${m}m`
  return `${Math.floor(sec)}s`
}

function ThemeToggle() {
  // One click always flips what is on screen (light <-> dark). Choosing the
  // same as the system setting goes back to "auto" (follow the system).
  const media = window.matchMedia('(prefers-color-scheme: dark)')
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? '')
  const [sysDark, setSysDark] = useState(media.matches)
  useEffect(() => {
    const f = () => setSysDark(media.matches)
    media.addEventListener('change', f)
    return () => media.removeEventListener('change', f)
  }, [media])
  const shown = theme || (sysDark ? 'dark' : 'light')
  const next = shown === 'dark' ? 'light' : 'dark'
  return (
    <button
      type="button"
      className="icon-only"
      style={{ position: 'relative' }}
      title={`Switch to ${next} mode${theme ? '' : ' (now following the system)'}`}
      aria-label={`Switch to ${next} mode`}
      onClick={() => {
        const auto = next === (sysDark ? 'dark' : 'light')
        if (auto) delete document.documentElement.dataset.theme
        else document.documentElement.dataset.theme = next
        try {
          if (auto) localStorage.removeItem('tlb-agent-theme')
          else localStorage.setItem('tlb-agent-theme', next)
        } catch {
          /* storage unavailable */
        }
        setTheme(auto ? '' : next)
      }}
    >
      <Icon name={shown === 'dark' ? 'sun' : 'theme'} />
      {theme === '' && <span className="auto-badge">A</span>}
    </button>
  )
}

function Main({ onOut }: { onOut: (why?: string) => void }) {
  useIdleSignOut(() => post('/gui/logout').finally(() => onOut(`Signed out after ${IDLE_MINUTES} minutes without activity.`)))
  const [page, setPage] = useState<PageId>(pageFromHash)
  useEffect(() => {
    const h = () => setPage(pageFromHash())
    window.addEventListener('hashchange', h)
    return () => window.removeEventListener('hashchange', h)
  }, [])
  const go = (id: PageId) => {
    history.replaceState(null, '', id === 'overview' ? location.pathname : `#/${id}`)
    setPage(id)
  }
  const [toasts, setToasts] = useState<{ id: number; msg: string; err?: boolean }[]>([])
  const toast: Toast = useCallback((msg, err) => {
    if (err) {
      errorDialog(msg)
      return
    }
    const id = Date.now() + Math.random()
    setToasts((t) => [...t, { id, msg, err }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), err ? 7000 : 3500)
  }, [])
  const status = usePoll<Status>('/tlb_api/v1/status', 2000)
  const st = status.data
  const [busy, setBusy] = useState(false)
  const run = (f: () => Promise<unknown>, ok: string) => {
    setBusy(true)
    f()
      .then(() => (toast(ok), status.reload()))
      .catch((e) => toast(e.message, true))
      .finally(() => setBusy(false))
  }
  const meta = PAGES.find((p) => p.id === page)!
  const tone = stateTone(st?.state)

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <img src="/logo.svg" alt="" />
          <div>
            TLB Agent
            <small>Data in Peta</small>
          </div>
        </div>
        <nav className="nav" aria-label="Agent">
          {PAGES.map((p) => (
            <a
              key={p.id}
              href={p.id === 'overview' ? '#' : `#/${p.id}`}
              className={page === p.id ? 'active' : ''}
              aria-current={page === p.id ? 'page' : undefined}
              onClick={(e) => (e.preventDefault(), go(p.id))}
            >
              <Icon name={p.id} />
              {p.label}
            </a>
          ))}
        </nav>
        <div className="spacer" />
        <ClientChip servers={st?.servers ?? []} />
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-lead">
            <PageSearch
              items={PAGES.map(
                (p): SearchItem => ({
                  id: p.id,
                  title: p.label,
                  trail: [],
                  ...PAGE_INFO[p.id],
                  group: 'Pages',
                  icon: <Icon name={p.id} />,
                  run: () => go(p.id)
                })
              )}
            />
            <div>
              <h1>{meta.label}</h1>
            </div>
          </div>
          <div className="top-actions">
            <span
              className={'conn-pill ' + tone}
              title={[
                st?.servers?.length ? (st.servers.length === 1 ? st.servers[0].server : `${upCount(st)} of ${st.servers.length} servers up`) : 'no server',
                st?.version ? `agent v${st.version}` : '',
                st?.last_error ?? ''
              ]
                .filter(Boolean)
                .join('\n')}
            >
              <span className={'dot ' + tone} />
              {stateText(st?.state)}
              {(st?.servers?.length ?? 0) > 1 && <span className="conn-count">{`${upCount(st!)}/${st!.servers.length}`}</span>}
            </span>
            {st?.state === 'paused' ? (
              <button className="primary" disabled={busy} title="Connect to every server" onClick={() => run(() => post('/tlb_api/v1/connect'), 'Connecting')}>
                <Icon name="power" /> Connect
              </button>
            ) : (
              <button className="icon-btn" disabled={busy || !st?.servers?.length} title="Disconnect: pause the tunnels to every server" aria-label="Disconnect" onClick={() => run(() => post('/tlb_api/v1/disconnect'), 'Tunnels paused')}>
                <Icon name="power" />
              </button>
            )}
            <button className="icon-btn" disabled={busy || !st?.servers?.length} title="Reconnect: re-establish every tunnel now" aria-label="Reconnect" onClick={() => run(() => post('/tlb_api/v1/reconnect'), 'Reconnecting')}>
              <Icon name="refresh" />
            </button>
            <span className="top-sep" aria-hidden="true" />
            <ThemeToggle />
            <button className="icon-only" title="Sign out" aria-label="Sign out" onClick={() => post('/gui/logout').finally(() => onOut())}>
              <Icon name="logout" />
            </button>
          </div>
        </header>

        {page === 'overview' && <Overview st={st} go={go} />}
        {page === 'servers' && <ServersPage st={st} toast={toast} reload={status.reload} />}
        {page === 'services' && <ServicesTab st={st} toast={toast} />}
        {page === 'settings' && <SettingsTab toast={toast} />}
        {page === 'logs' && <LogsTab />}
        {page === 'diagnostics' && <DiagTab />}
      </main>

      <DialogHost />
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={'toast' + (t.err ? ' err' : '')}>
            {t.msg}
          </div>
        ))}
      </div>
    </div>
  )
}

// ---- overview ----

/** This agent -> one tunnel per TunnelLB server, drawn; a tunnel flows while it is up. */
/** ClientChip shows this agent's client name and ID (one per server). */
function ClientChip({ servers }: { servers: ServerStatus[] }) {
  const ids = servers.filter((s) => s.client_id || s.client_name)
  if (!ids.length) return null
  const first = ids[0]
  const distinct = new Set(ids.map((s) => s.client_id)).size
  const title = ids.map((s) => `${s.name}: ${s.client_name ?? '?'} (${s.client_id ?? 'not enrolled'})`).join('\n')
  return (
    <span className="client-chip" title={'Client identity per server\n' + title}>
      <Icon name="id" />
      <span className="ident">
        <span className="name">{first.client_name || 'client'}</span>
        <span className="id">{first.client_id}</span>
      </span>
      {distinct > 1 && <span className="more">+{distinct - 1}</span>}
    </span>
  )
}

function PathArt({ agent, servers }: { agent: string; servers: ServerStatus[] }) {
  const n = Math.max(servers.length, 1)
  const rowH = 92
  const h = Math.max(156, n * rowH + 40)
  const ay = h / 2 - 14
  const ys = servers.map((_, i) => 20 + rowH / 2 + i * rowH - 14 + (n === 1 ? ay - (20 + rowH / 2 - 14) : 0))
  return (
    <svg className="path-art" viewBox={`-30 0 740 ${h}`} role="img" aria-label={`${agent}: ${servers.length} server(s)`}>
      <defs>
        <linearGradient id="pa-tube" x1="0" x2="1">
          <stop offset="0" stopColor="#6366f1" />
          <stop offset="1" stopColor="#a5b4fc" />
        </linearGradient>
      </defs>
      <line x1="290" y1="14" x2="290" y2={h - 34} className="pa-wall" />
      <text x="290" y={h - 18} className="pa-label" textAnchor="middle">NAT / FIREWALL</text>
      {servers.map((s, i) => {
        const up = s.state === 'connected'
        const d = `M104 ${ay} C 250 ${ay}, 300 ${ys[i]}, 478 ${ys[i]}`
        return (
          <g key={s.name} className={up ? 'up' : s.paused ? 'paused' : 'down'}>
            <path d={d} className="pa-tube" />
            <path d={d} className="pa-flow" />
            <g transform={`translate(514 ${ys[i]})`}>
              <circle r="36" className="pa-node server" />
              <path d="M-12 0 H-2 M-2 0 L8 -9 M-2 0 H10 M-2 0 L8 9" className="pa-mark" />
              <circle cx="-12" r="2.6" className="pa-dot" />
              <circle cx="8" cy="-9" r="2" className="pa-dot" />
              <circle cx="10" r="2" className="pa-dot" />
              <circle cx="8" cy="9" r="2" className="pa-dot" />
              <circle cx="26" cy="-26" r="6" className={'pa-state ' + (up ? 'good' : s.paused ? 'neutral' : 'bad')} />
            </g>
            <text x="562" y={ys[i] - 4} className="pa-name">{s.name}</text>
            <text x="562" y={ys[i] + 14} className="pa-sub mono">{s.server}</text>
          </g>
        )
      })}
      <g transform={`translate(60 ${ay})`}>
        <circle r="44" className="pa-node agent" />
        <rect x="-18" y="-13" width="36" height="9" rx="2.5" className="pa-glyph" />
        <rect x="-18" y="4" width="36" height="9" rx="2.5" className="pa-glyph" />
        <circle cx="11" cy="-8.5" r="2.4" className={'pa-led' + (servers.some((s) => s.state === 'connected') ? ' on' : '')} />
        <circle cx="11" cy="8.5" r="2.4" className={'pa-led' + (servers.some((s) => s.state === 'connected') ? ' on' : '')} />
      </g>
      <text x="60" y={ay + 70} className="pa-name" textAnchor="middle">This agent</text>
      <text x="60" y={ay + 88} className="pa-sub" textAnchor="middle">{agent}</text>
    </svg>
  )
}

function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: Tone }) {
  return (
    <div className={'panel stat' + (tone ? ' ' + tone : '')}>
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {hint && <div className="hint">{hint}</div>}
    </div>
  )
}

/** One chip per server a service is published through, coloured by what that server said. */
function ServerChips({ svc, servers }: { svc: Service; servers: ServerStatus[] }) {
  const on = servers.filter((s) => !svc.servers?.length || svc.servers.includes(s.name))
  if (!on.length) return <Badge kind="neutral">no server</Badge>
  return (
    <span className="srv-chips">
      {on.map((s) => {
        const v = s.services?.[svc.name]
        const tone = s.state !== 'connected' ? 'neutral' : svcTone(v)
        return (
          <span key={s.name} className={'srv-chip ' + tone} title={`${s.name} (${s.server}): ${s.state !== 'connected' ? stateText(s.state).toLowerCase() : svcText(v)}`}>
            <span className="dot" />
            {s.name}
          </span>
        )
      })}
    </span>
  )
}

function Overview({ st, go }: { st: Status | null; go: (p: PageId) => void }) {
  const svcs = usePoll<Service[]>('/tlb_api/v1/services', 5000).data
  if (!st) return <div className="panel empty">Loading the agent status…</div>
  const servers = st.servers ?? []
  const now = Date.now() / 1000
  const up = servers.filter((s) => s.state === 'connected')
  const client = st.agent_name || servers.find((s) => s.client_name)?.client_name || 'this machine'
  const rtts = up.map((s) => s.rtt_ms ?? 0).filter((x) => x > 0)
  const best = rtts.length ? Math.min(...rtts) : null
  const certs = servers.filter((s) => s.cert_not_after).sort((x, y) => (x.cert_not_after ?? 0) - (y.cert_not_after ?? 0))
  const soonest = certs[0]
  const certDays = soonest?.cert_not_after ? Math.floor((soonest.cert_not_after - now) / 86400) : null
  const line =
    servers.length === 0
      ? 'No TLB server yet. Add one with its address; its administrator approves this machine.'
      : st.state === 'connected'
        ? `Tunnels up to all ${servers.length === 1 ? '' : servers.length + ' '}server${servers.length === 1 ? '' : 's'}.`
        : st.state === 'degraded'
          ? `${up.length} of ${servers.length} servers connected. Services published through the others are reachable only where they are up.`
          : st.state === 'paused'
            ? 'Every tunnel is paused. Published services are not reachable until you connect.'
            : servers.find((s) => s.last_error)?.last_error || 'Trying to reach the TLB servers…'

  return (
    <div className="stack">
      <section className={'panel hero ' + stateTone(st.state)}>
        <div className="hero-text">
          <div className="hero-state">
            <span className="dot" />
            {stateText(st.state)}
          </div>
          <div className="hero-line">{line}</div>
          <div className="chips">
            {servers.length > 0 && (
              <span className="chip">
                {up.length} / {servers.length} server{servers.length === 1 ? '' : 's'} up
              </span>
            )}
            {[...new Set(up.map((s) => s.transport).filter(Boolean))].map((t) => (
              <span key={t} className="chip">
                {t!.toUpperCase()}
              </span>
            ))}
            {up.length > 0 && <span className="chip">Encrypted</span>}
            {servers.some((s) => s.draining) && <span className="chip warn">A server is draining this client</span>}
          </div>
          {servers.length === 0 && (
            <button className="primary" style={{ marginTop: 16 }} onClick={() => go('servers')}>
              <Icon name="plus" /> Add a server
            </button>
          )}
        </div>
        <div className="hero-path">
          <PathArt agent={client} servers={servers} />
        </div>
      </section>

      <div className="grid cols-4">
        <Stat
          label="Servers Up"
          value={`${up.length} / ${servers.length}`}
          hint={servers.length > 1 ? 'one tunnel per server' : servers.length ? servers[0].server : 'none configured'}
          tone={servers.length && up.length < servers.length ? 'warn' : undefined}
        />
        <Stat label="Active Streams" value={st.active_streams} hint="connections being relayed now" />
        <Stat label="Round Trip" value={best !== null ? `${best.toFixed(1)} ms` : '—'} hint={up.length > 1 ? 'fastest server' : 'to the server'} />
        <Stat
          label="Certificate"
          value={certDays === null ? '—' : certDays < 0 ? 'Expired' : `${certDays} days`}
          hint={soonest ? `${servers.length > 1 ? soonest.name + ', ' : ''}until ${new Date(soonest.cert_not_after! * 1000).toLocaleDateString()}` : 'not enrolled'}
          tone={certDays !== null && certDays < 14 ? 'warn' : undefined}
        />
      </div>

      <div className="grid cols-2">
        <div className="panel">
          <div className="between card-head">
            <h2>Published Services</h2>
            <button className="small" onClick={() => go('services')}>
              Manage <Icon name="arrow" />
            </button>
          </div>
          {svcs?.length ? (
            <ul className="svc-list">
              {svcs.map((r) => {
                const on = servers.filter((s) => !r.servers?.length || r.servers.includes(s.name))
                const okN = on.filter((s) => s.state === 'connected' && s.services?.[r.name]?.startsWith('accepted')).length
                return (
                  <li key={r.name}>
                    <span className={'svc-ico ' + (okN ? (okN === on.length ? 'good' : 'warn') : on.length ? 'bad' : 'neutral')}>
                      <Icon name="services" />
                    </span>
                    <div className="svc-main">
                      <b>{r.name}</b>
                      <span className="mono">{r.target}</span>
                    </div>
                    <ServerChips svc={r} servers={servers} />
                  </li>
                )
              })}
            </ul>
          ) : (
            <div className="empty">
              No services published yet.{' '}
              <button className="small" onClick={() => go('services')}>
                Add a service
              </button>
            </div>
          )}
        </div>
        <div className="panel">
          <div className="between card-head">
            <h2>Servers</h2>
            <button className="small" onClick={() => go('servers')}>
              Manage <Icon name="arrow" />
            </button>
          </div>
          {servers.length ? (
            <ul className="svc-list">
              {servers.map((s) => (
                <li key={s.name}>
                  <span className={'svc-ico ' + stateTone(s.paused ? 'paused' : s.state)}>
                    <Icon name="servers" />
                  </span>
                  <div className="svc-main">
                    <b>{s.name}</b>
                    <span className="mono">{s.server}</span>
                  </div>
                  <div className="srv-meta">
                    <Badge kind={stateTone(s.state) === 'warn' ? 'warn' : stateTone(s.state)}>{stateText(s.state)}</Badge>
                    <span>
                      {s.state === 'connected'
                        ? `${s.rtt_ms ? s.rtt_ms.toFixed(0) + ' ms · ' : ''}${s.connected_at ? dur(now - s.connected_at) : ''}`
                        : s.enrolled
                          ? ''
                          : 'not enrolled'}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <div className="empty">No server configured.</div>
          )}
        </div>
      </div>
    </div>
  )
}

// ---- servers ----

function ServersPage({ st, toast, reload }: { st: Status | null; toast: Toast; reload: () => void }) {
  const views = usePoll<ServerView[]>('/tlb_api/v1/servers', 5000)
  const [modal, setModal] = useState<{ kind: 'add' } | { kind: 'edit' | 'token'; v: ServerView } | null>(null)
  const byName = Object.fromEntries((st?.servers ?? []).map((s) => [s.name, s]))
  const now = Date.now() / 1000
  const act = (name: string, action: string, msg: string) =>
    post(`/tlb_api/v1/servers/${encodeURIComponent(name)}/${action}`)
      .then(() => (toast(msg), reload()))
      .catch((e) => toast(e.message, true))
  const remove = async (v: ServerView) => {
    const path = `/tlb_api/v1/servers/${encodeURIComponent(v.name)}`
    const gone = () => (toast(`${v.name} removed`), views.reload(), reload())
    if (!(await confirmDialog(`Remove ${v.name}?`, `Remove server ${v.name} (${v.address})? Its tunnel closes and this machine's identity with that server is deleted.`, { ok: 'Remove', danger: true })))
      return
    try {
      await del(path)
      gone()
    } catch (e) {
      const orphans = e instanceof ApiError && e.status === 409 ? ((e.data?.orphans as string[]) ?? []) : []
      if (!orphans.length) return errorDialog((e as Error).message, `Could not remove ${v.name}`)
      const yes = await confirmDialog(
        `Services only on ${v.name}`,
        <>
          These services are published only through {v.name}:
          <ul>
            {orphans.map((n) => (
              <li key={n}>
                <b>{n}</b>
              </li>
            ))}
          </ul>
          Remove the server anyway and <b>disable</b> them? They keep their settings; choose servers for them and enable them again later.
        </>,
        { ok: 'Remove and disable', danger: true }
      )
      if (!yes) return
      try {
        await del(path + '?disable_services=1')
        gone()
      } catch (e2) {
        errorDialog((e2 as Error).message, `Could not remove ${v.name}`)
      }
    }
  }
  const done = () => (views.reload(), reload())

  return (
    <div className="stack">
      <div className="row end">
        <button className="primary" onClick={() => setModal({ kind: 'add' })}>
          <Icon name="plus" /> Add server
        </button>
      </div>

      {views.data && views.data.length === 0 && (
        <div className="panel empty">No server yet. Add one with its address; its administrator then approves this machine under Requests.</div>
      )}

      <div className="grid cols-2">
        {views.data?.map((v) => {
          const s = byName[v.name]
          const tone = stateTone(s?.paused ? 'paused' : s?.state)
          const days = v.not_after ? Math.floor((v.not_after - now) / 86400) : null
          return (
            <section key={v.name} className={'panel srv-card ' + tone}>
              <header className="srv-head">
                <span className={'svc-ico ' + tone}>
                  <Icon name="servers" />
                </span>
                <div className="svc-main">
                  <b className="srv-name">{v.name}</b>
                  <span className="mono">{v.address}</span>
                </div>
                <span className={'conn-pill ' + tone}>
                  <span className="dot" />
                  {stateText(s?.state)}
                </span>
              </header>
              {s?.join === 'waiting' && s.pair_code && (
                <p className="notice" style={{ margin: 0 }}>
                  Waiting for the server administrator to approve this machine (Requests on that server). Pairing code{' '}
                  <b className="mono" style={{ fontSize: '1.15em', letterSpacing: '.08em' }}>{s.pair_code}</b>: it must match the code they see.
                </p>
              )}
              {s?.last_error && s.state !== 'connected' && <p className="srv-err">{s.last_error}</p>}
              <dl className="kv">
                <dt>Transport</dt>
                <dd>
                  {s?.transport ? s.transport.toUpperCase() : '—'} <span className="help">({v.transport || 'agent default'})</span>
                </dd>
                <dt>Data encryption</dt>
                <dd title={s?.cipher ? `Key exchange ${s.key_exchange} · cipher ${s.cipher} · ${s.offload}` : undefined}>
                  {securityLabel(s?.security || v.security)}
                  {s?.key_exchange && <span className="help"> · {s.key_exchange}</span>}
                </dd>
                <dt>Connected</dt>
                <dd>{s?.state === 'connected' && s.connected_at ? `${dur(now - s.connected_at)} · ${s.rtt_ms ? s.rtt_ms.toFixed(1) + ' ms' : ''}` : '—'}</dd>
                <dt>Client</dt>
                <dd>{s?.client_name || (v.enrolled ? v.client_id : <Badge kind="warn">not enrolled</Badge>)}</dd>
                <dt>Certificate</dt>
                <dd>{days === null ? '—' : days < 0 ? <Badge kind="bad">expired</Badge> : `${days} days (until ${new Date(v.not_after! * 1000).toLocaleDateString()})`}</dd>
                <dt>Services</dt>
                <dd>
                  {v.services.length ? (
                    <span className="srv-chips">
                      {v.services.map((n) => (
                        <span key={n} className={'srv-chip ' + (s?.state === 'connected' ? svcTone(s.services?.[n]) : 'neutral')} title={svcText(s?.services?.[n])}>
                          <span className="dot" />
                          {n}
                        </span>
                      ))}
                    </span>
                  ) : (
                    <span className="help">none published through this server</span>
                  )}
                </dd>
              </dl>
              <footer className="srv-actions">
                {s?.paused ? (
                  <button className="small primary" onClick={() => act(v.name, 'connect', `Connecting to ${v.name}`)}>
                    <Icon name="power" /> Connect
                  </button>
                ) : (
                  <button className="small" onClick={() => act(v.name, 'disconnect', `${v.name} paused`)}>
                    <Icon name="power" /> Disconnect
                  </button>
                )}
                <button className="small" onClick={() => act(v.name, 'reconnect', `Reconnecting to ${v.name}`)}>
                  <Icon name="refresh" /> Reconnect
                </button>
                <button className="small" onClick={() => setModal({ kind: 'edit', v })}>
                  <Icon name="edit" /> Edit
                </button>
                <button className="small" onClick={() => setModal({ kind: 'token', v })}>
                  <Icon name="key" /> Re-enroll
                </button>
                <button className="small danger" onClick={() => remove(v)}>
                  <Icon name="trash" /> Remove
                </button>
              </footer>
            </section>
          )
        })}
      </div>
      {modal?.kind === 'add' && <ServerForm toast={toast} onClose={() => setModal(null)} onSaved={done} />}
      {modal?.kind === 'edit' && <ServerForm v={modal.v} toast={toast} onClose={() => setModal(null)} onSaved={done} />}
      {modal?.kind === 'token' && <TokenForm v={modal.v} toast={toast} onClose={() => setModal(null)} onSaved={done} />}
    </div>
  )
}

const TOKEN_RE = /^tlb1\.[^.]+\.[^.]+\.[0-9a-f]{64}$/

function ServerForm({ v, toast, onClose, onSaved }: { v?: ServerView; toast: Toast; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(v?.name ?? '')
  const [address, setAddress] = useState(v?.address ?? '')
  const [transport, setTransport] = useState(v?.transport ?? '')
  const [security, setSecurity] = useState(v?.security ?? 'none')
  const [token, setToken] = useState('')
  const [useToken, setUseToken] = useState(false)
  const [busy, setBusy] = useState(false)
  const nameOK = v ? /^[a-z0-9][a-z0-9-]{0,31}$/.test(name) : name === '' || /^[a-z0-9][a-z0-9-]{0,31}$/.test(name)
  const addrOK = /^[^\s:]+:\d{1,5}$|^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(address.trim())
  const valid = nameOK && addrOK && (!!v || !useToken || TOKEN_RE.test(token.trim()))
  const save = () => {
    setBusy(true)
    const req = v
      ? put(`/tlb_api/v1/servers/${encodeURIComponent(v.name)}`, { name, address: address.trim(), transport, security })
      : post<JoinReply>('/tlb_api/v1/servers', { name, address: address.trim(), transport, security, token: useToken ? token.trim() : '' })
    req
      .then((r) => {
        const j = r as JoinReply
        if (v) toast(`${name !== v.name ? `${v.name} renamed to ${name}` : `${v.name} saved`}; reconnecting`)
        else if (j.pending && !j.code) toast(`${j.name} added. Its join queue is full right now; the agent keeps asking and shows the pairing code under Servers.`)
        else if (j.pending) pairingInfo(j.name, j.code ?? '')
        else toast(`Enrolled with ${j.name} as ${j.client_name}; connecting`)
        onSaved()
        onClose()
      })
      .catch((e) => toast(e.message, true))
      .finally(() => setBusy(false))
  }
  return (
    <Modal
      title={v ? `Edit server ${v.name}` : 'Add a TLB server'}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!valid || busy} onClick={save}>
            {busy ? (v ? 'Saving…' : 'Sending…') : v ? 'Save and reconnect' : useToken ? 'Enroll and connect' : 'Ask to join'}
          </button>
        </>
      }
    >
      <div className="form">
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value.toLowerCase())} placeholder="from the address" />
          <span className="help">
            {v && name !== v.name
              ? 'Renaming keeps the enrollment; services published through it follow the new name.'
              : 'A short label used on this agent, e.g. primary, dr, mumbai.'}
          </span>
        </label>
        <label>
          Transport
          <select value={transport} onChange={(e) => setTransport(e.target.value)}>
            <option value="">Agent default (Settings)</option>
            <option value="auto">Automatic: QUIC, falling back to TLS</option>
            <option value="quic">QUIC only (UDP)</option>
            <option value="tls">TLS over TCP only</option>
          </select>
        </label>
        <label className="full" title={SECURITY.find((x) => x.id === security)?.note}>
          Data Encryption
          <select value={security} onChange={(e) => setSecurity(e.target.value)}>
            {SECURITY.map((x) => (
              <option key={x.id} value={x.id} disabled={x.disabled} title={x.note}>
                {x.label}
              </option>
            ))}
          </select>
        </label>
        <label className="full">
          Server address (host:port of its tunnel listener)
          <input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="tunnel2.example.com:7443" className="mono" />
        </label>
        {!v && !useToken && (
          <p className="help full" style={{ margin: 0 }}>
            The server's administrator approves this machine under <b>Requests</b>; it connects by itself once approved. You will see a pairing code to
            compare with theirs.{' '}
            <a href="#" onClick={(e) => (e.preventDefault(), setUseToken(true))}>
              I have an enrollment token
            </a>
          </p>
        )}
        {!v && useToken && (
          <label className="full">
            One-time enrollment token
            <textarea rows={4} value={token} onChange={(e) => setToken(e.target.value)} placeholder="tlb1.en_…" className="mono" />
            <span className="help">
              Created on that server (Clients → Enroll); no approval needed.{' '}
              <a href="#" onClick={(e) => (e.preventDefault(), setUseToken(false), setToken(''))}>
                Ask to join instead
              </a>
            </span>
          </label>
        )}
      </div>
    </Modal>
  )
}

/** pairingInfo tells the operator what happens after asking to join. */
const pairingInfo = (server: string, code: string) =>
  infoDialog(
    <>
      The request was sent to <b>{server}</b>. Its administrator approves this machine on that server under <b>Requests → Agents asking to join</b>.
      <br />
      <br />
      Pairing code: <b className="mono" style={{ fontSize: '1.25em', letterSpacing: '.08em' }}>{code}</b>
      <br />
      It must match the code they see. The agent connects by itself once approved.
    </>,
    'Waiting For Approval'
  )

type JoinReply = { name: string; client_name: string; pending?: boolean; code?: string }

function TokenForm({ v, toast, onClose, onSaved }: { v: ServerView; toast: Toast; onClose: () => void; onSaved: () => void }) {
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)
  const save = () => {
    setBusy(true)
    post<JoinReply>(`/tlb_api/v1/servers/${encodeURIComponent(v.name)}/enroll`, { token: token.trim() })
      .then((r) =>
        (r.pending ? pairingInfo(v.name, r.code ?? '') : toast(`Re-enrolled with ${v.name} as ${r.client_name}; reconnecting`),
        onSaved(),
        onClose())
      )
      .catch((e) => toast(e.message, true))
      .finally(() => setBusy(false))
  }
  return (
    <Modal
      title={`Re-Enroll With ${v.name}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={(token.trim() !== '' && !TOKEN_RE.test(token.trim())) || busy} onClick={save}>
            {busy ? 'Sending…' : token.trim() ? 'Enroll and reconnect' : 'Ask to join again'}
          </button>
        </>
      }
    >
      <div className="stack" style={{ gap: 12 }}>
        <p className="notice" style={{ margin: 0 }}>
          This replaces this machine's identity with <b>{v.name}</b> only ({v.address}); the other servers are not affected. Without a token,
          this server stays disconnected until its administrator approves the new request.
        </p>
        <label>
          One-time token (optional)
          <textarea rows={4} value={token} onChange={(e) => setToken(e.target.value)} placeholder="tlb1.en_…" className="mono" autoFocus />
        </label>
        {v.ca_pin && (
          <span className="help">
            Current server CA fingerprint: <code style={{ wordBreak: 'break-all' }}>{v.ca_pin}</code>
          </span>
        )}
      </div>
    </Modal>
  )
}

/** hostOf: the host part of "host:port" or "[v6]:port". */
const hostOf = (a: string) => {
  const i = a.lastIndexOf(':')
  return i > 0 ? a.slice(0, i) : a
}

/** PublicAddrs: where users reach a service: each publishing server's host
 * with each public port (protocol, copy button). */
function PublicAddrs({ svc, servers, toast }: { svc: Service; servers: ServerStatus[]; toast: Toast }) {
  if (!svc.endpoints?.length) return <span className="help">ports as on the server</span>
  const via = servers.filter((x) => !svc.servers?.length || svc.servers.includes(x.name))
  if (!via.length) return <span className="help">no server</span>
  return (
    <div className="pub-addrs">
      {via.flatMap((x) =>
        svc.endpoints!.map((e) => {
          const a = `${hostOf(x.server)}:${e.port}`
          const ok = x.services?.[svc.name]?.startsWith('accepted')
          return (
            <span key={x.name + e.port} className={'pub-addr' + (ok ? '' : ' off')} title={`${e.protocol} on ${x.name}${ok ? '' : ' (not published yet)'}`}>
              <span className="pa-proto">{e.protocol}</span>
              <code>{a}</code>
              <button
                type="button"
                className="pa-copy"
                aria-label={'Copy ' + a}
                title={'Copy ' + a}
                onClick={() => copyText(a).then((done) => (done ? toast(`${a} copied`) : toast(`Copy failed: select and copy ${a}`, true)))}
              >
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <rect x="9" y="9" width="11" height="11" rx="2" />
                  <path d="M5 15V5a2 2 0 0 1 2-2h8" />
                </svg>
              </button>
              {via.length > 1 && <span className="pa-srv">{x.name}</span>}
            </span>
          )
        })
      )}
    </div>
  )
}

const modeLabel = (m?: string) => (m === 'none' ? 'unencrypted' : m === 'encrypt' || m === 'integrity' ? 'encrypted' : 'default')

function ServicesTab({ st, toast }: { st: Status | null; toast: Toast }) {
  const { data, reload } = usePoll<Service[]>('/tlb_api/v1/services', 5000)
  const [edit, setEdit] = useState<Service | 'new' | null>(null)
  const remove = async (s: Service) =>
    (await confirmDialog(`Remove ${s.name}?`, `Remove ${s.name}? It is unregistered from the server at once.`, { ok: 'Remove', danger: true })) &&
    del(`/tlb_api/v1/services/${encodeURIComponent(s.name)}`)
      .then(() => (toast(`${s.name} removed`), reload()))
      .catch((e) => toast(e.message, true))
  const [disabling, setDisabling] = useState<Service | null>(null)
  const [view, setView] = useState<Service | null>(null)
  const setEnabled = (s: Service, on: boolean) =>
    post(`/tlb_api/v1/services/${encodeURIComponent(s.name)}/${on ? 'enable' : 'disable'}`)
      .then(() => (toast(`${s.name} ${on ? 'enabled' : 'disabled'}`), reload()))
      .catch((e) => toast(e.message, true))
  const toggle = (s: Service) => (s.disabled ? setEnabled(s, true) : setDisabling(s))
  const test = (s: Service) =>
    post<{ ok: boolean; error?: string; ms: number }>(`/tlb_api/v1/services/${encodeURIComponent(s.name)}/test`)
      .then((r) => toast(r.ok ? `${s.name}: ${s.target} answers (${r.ms.toFixed(1)} ms)` : `${s.name}: ${s.target} does not answer: ${r.error}`, !r.ok))
      .catch((e) => toast(e.message, true))
  return (
    <div className="panel stack">
      <div className="panel-head">
        <div>
          <h2>Services</h2>
          <span className="sub">{data ? `${data.length} on this agent` : ''}</span>
        </div>
        <button className="primary" onClick={() => setEdit('new')}>
          <Icon name="plus" /> Add service
        </button>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Service</th>
              <th>Public address</th>
              <th>Servers</th>
              <th>Health</th>
              <th>Token</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((s) => (
              <tr key={s.name} className={s.disabled ? 'svc-off' : ''}>
                <td>
                  <div className="ident">
                    <b>
                      {s.name} {s.disabled && <Badge kind="neutral">disabled</Badge>}
                      {s.data_mode === 'none' && <Badge kind="warn">unencrypted</Badge>}
                    </b>
                    <span className="id">{s.target}</span>
                  </div>
                </td>
                <td>
                  <PublicAddrs svc={s} servers={st?.servers ?? []} toast={toast} />
                </td>
                <td>
                  <ServerChips svc={s} servers={st?.servers ?? []} />
                </td>
                <td>{s.disabled ? <span className="help">—</span> : <ServiceHealth h={s.health} />}</td>
                <td>{s.disabled ? <span className="help">—</span> : <TokenHealth svc={s} servers={st?.servers ?? []} />}</td>
                <td>
                  <div className="row-icons">
                    <IconBtn icon="diagnostics" label={`Test: does ${s.target} answer?`} onClick={() => test(s)} />
                    <IconBtn
                      icon="power"
                      on={!s.disabled}
                      label={s.disabled ? 'Enable: publish this service again' : 'Disable: stop publishing (kept in the list; open connections finish)'}
                      onClick={() => toggle(s)}
                    />
                    <IconBtn icon="view" label={`View ${s.name}`} onClick={() => setView(s)} />
                    <IconBtn icon="edit" label={`Edit ${s.name}`} onClick={() => setEdit(s)} />
                    <IconBtn icon="trash" label={`Remove ${s.name}`} onClick={() => remove(s)} />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <div className="empty">No services yet: add the local port to publish.</div>}
      </div>
      {view && (
        <ServiceView
          toast={toast}
          svc={data?.find((x) => x.name === view.name) ?? view}
          servers={st?.servers ?? []}
          onClose={() => setView(null)}
          onEdit={() => (setEdit(data?.find((x) => x.name === view.name) ?? view), setView(null))}
        />
      )}
      {disabling && (
        <Modal
          title={`Disable ${disabling.name}`}
          onClose={() => setDisabling(null)}
          actions={
            <>
              <button onClick={() => setDisabling(null)}>Cancel</button>
              <button className="danger" onClick={() => (setEnabled(disabling, false), setDisabling(null))}>
                Disable
              </button>
            </>
          }
        >
          <p style={{ margin: 0 }}>
            {disabling.name} is unregistered from every server at once: this machine takes no new connections for it (other clients of the same
            service keep serving it; connections already open finish). Its settings and service tokens are kept; Enable publishes it again.
          </p>
        </Modal>
      )}
      {edit && <ServiceForm svc={edit === 'new' ? null : edit} servers={st?.servers ?? []} toast={toast} onClose={() => setEdit(null)} onSaved={reload} />}
    </div>
  )
}

/** ServiceHealth: is the local target answering (the agent checks every 10 s)? */
function ServiceHealth({ h }: { h?: Service['health'] }) {
  if (!h) return <Badge kind="neutral">checking…</Badge>
  const since = dur(Date.now() / 1000 - h.since)
  return h.ok ? (
    <span title={`Local target answers · up for ${since} · checked ${dur(Date.now() / 1000 - h.checked)} ago`}>
      <Badge kind="good">up · {h.ms.toFixed(1)} ms</Badge>
    </span>
  ) : (
    <span title={`${h.error} · down for ${since}`}>
      <Badge kind="bad">down</Badge>
    </span>
  )
}

const TOKEN_STATE: Record<string, { kind: 'good' | 'warn' | 'bad' | 'neutral'; text: string; tip: string }> = {
  verified: { kind: 'good', text: 'verified', tip: 'Agent and server proved the same service token in this session' },
  missing: { kind: 'bad', text: 'missing', tip: 'No service token for this server: get it from the server administrator (Edit → Service token)' },
  mismatch: { kind: 'bad', text: 'does not match', tip: 'The server rejected the token: it was renewed or belongs to another client or service' },
  server_unproven: { kind: 'bad', text: 'server failed check', tip: 'The server could not prove the token: nothing is served through it' },
  pending: { kind: 'warn', text: 'after approval', tip: 'The server creates the token when it approves the service' },
  'n/a': { kind: 'neutral', text: 'n/a', tip: 'The service is not registered with this server' }
}

/** TokenHealth: the service-token check with each server publishing it. */
function TokenHealth({ svc, servers }: { svc: Service; servers: ServerStatus[] }) {
  const on = servers.filter((x) => !svc.servers?.length || svc.servers.includes(x.name))
  if (!on.length) return <span className="help">—</span>
  return (
    <div className="tok-list">
      {on.map((x) => {
        const has = !!svc.tokens_set?.includes(x.name)
        const state = x.state === 'connected' ? x.token_states?.[svc.name] : undefined
        const t = state
          ? TOKEN_STATE[state] ?? { kind: 'neutral' as const, text: state, tip: '' }
          : { kind: 'neutral' as const, text: has ? 'set · not checked' : 'missing', tip: x.state === 'connected' ? '' : `${x.name} is not connected` }
        return (
          <div key={x.name} title={`${x.name}: ${t.tip}`}>
            {on.length > 1 && <span className="help">{x.name} </span>}
            <Badge kind={t.kind}>{t.text}</Badge>
          </div>
        )
      })}
    </div>
  )
}

/** ServiceView is the read-only summary of one service on this agent. */
function ServiceView({ svc, servers, toast, onClose, onEdit }: { svc: Service; servers: ServerStatus[]; toast: Toast; onClose: () => void; onEdit: () => void }) {
  const on = servers.filter((x) => !svc.servers?.length || svc.servers.includes(x.name))
  return (
    <Modal
      title={svc.name}
      sub={svc.disabled ? 'Disabled: not published' : `Local ${svc.target}`}
      wide
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Close</button>
          <button className="primary" onClick={onEdit}>
            Edit
          </button>
        </>
      }
    >
      <div className="grid cols-2">
        <div className="stack" style={{ gap: 6 }}>
          <h3 style={{ margin: 0 }}>Local Target</h3>
          <div className="mono">{svc.target}</div>
          {svc.disabled ? <Badge kind="neutral">disabled</Badge> : <ServiceHealth h={svc.health} />}
        </div>
        <div className="stack" style={{ gap: 6 }}>
          <h3 style={{ margin: 0 }}>Public Address</h3>
          <PublicAddrs svc={svc} servers={servers} toast={toast} />
          {svc.ssh_user && <span className="help">SSH gateway user: {svc.ssh_user}</span>}
          <span className="help">Encryption: {modeLabel(svc.data_mode)}</span>
        </div>
      </div>
      <div className="srv-rows">
        {on.map((x) => {
          const v = x.services?.[svc.name]
          return (
            <div key={x.name} className="srv-row">
              <div className="srv-top">
                <span className="srv-name">{x.name}</span>
                <span className="mono help">{x.server}</span>
                <span style={{ marginLeft: 'auto' }}>
                  <Badge kind={x.state === 'connected' ? 'good' : 'warn'}>{stateText(x.state).toLowerCase()}</Badge>
                </span>
              </div>
              <div className="srv-meta">
                <span>
                  Client <b>{x.client_name || '—'}</b>
                </span>
                <span>
                  Client ID <b className="mono">{x.client_id || 'not enrolled'}</b>
                </span>
                <span>
                  Service <b className={svcTone(v) === 'bad' ? 'warn-text' : ''}>{svc.disabled ? 'disabled' : svcText(v)}</b>
                </span>
              </div>
              {!svc.disabled && v && !v.startsWith('accepted') && <div className="help">{v}</div>}
              <div className="row" style={{ gap: 8 }}>
                <span className="help">Service token</span>
                {svc.disabled ? <span className="help">—</span> : <TokenHealth svc={{ ...svc, servers: [x.name] }} servers={[x]} />}
              </div>
            </div>
          )
        })}
      </div>
    </Modal>
  )
}

function ServiceForm({ svc, servers, toast, onClose, onSaved }: { svc: Service | null; servers: ServerStatus[]; toast: Toast; onClose: () => void; onSaved: () => void }) {
  const [on, setOn] = useState<string[]>(svc?.servers ?? [])
  const [host0, port0] = svc ? [svc.target.slice(0, svc.target.lastIndexOf(':')), svc.target.slice(svc.target.lastIndexOf(':') + 1)] : ['127.0.0.1', '']
  const [name, setName] = useState(svc?.name ?? '')
  const [host, setHost] = useState(host0.replace(/^\[|\]$/g, ''))
  const [port, setPort] = useState(port0)
  const [mode, setMode] = useState(svc?.data_mode ?? '')
  const [weight, setWeight] = useState(svc?.weight ? String(svc.weight) : '')
  const [health, setHealth] = useState(!!svc?.health_report)
  const protocols = usePoll<Protocol[]>('/tlb_api/v1/protocols', 3600000).data ?? []
  const [eps, setEps] = useState<{ protocol: string; port: string }[]>((svc?.endpoints ?? []).map((e) => ({ protocol: e.protocol, port: String(e.port) })))
  const [sshUser, setSshUser] = useState(svc?.ssh_user ?? '')
  const [sshPw, setSshPw] = useState('')
  const kindOf = (p: string) => protocols.find((x) => x.name === p)?.kind
  const hasSSH = eps.some((e) => kindOf(e.protocol) === 'ssh')
  const portOk = (p: string) => /^\d{1,5}$/.test(p) && Number(p) > 0 && Number(p) < 65536
  const epPorts = eps.map((e) => e.port)
  const epErr = eps.some((e) => !e.protocol || !portOk(e.port))
    ? 'Choose a protocol and a public port (1-65535) for every row.'
    : new Set(epPorts).size !== epPorts.length
      ? 'Each public port can be used once.'
      : hasSSH && !/^[a-zA-Z0-9._-]{1,32}$/.test(sshUser)
        ? 'SSH needs a gateway user name (letters, digits, . _ -).'
        : hasSSH && !svc?.ssh_password_set && sshPw.length < 8
          ? 'SSH needs a gateway password of at least 8 characters.'
          : hasSSH && sshPw && sshPw.length < 8
            ? 'The gateway password needs at least 8 characters.'
            : ''
  // Service tokens per server: undefined = unchanged, '' = remove, else new.
  const [tokens, setTokens] = useState<Record<string, string>>({})
  const tokenRe = new RegExp('^tlbs1\\.' + name.replace(/[.]/g, '\\.') + '\\.[0-9a-f]{64}$')
  const badToken = Object.entries(tokens).find(([, t]) => t !== '' && !tokenRe.test(t.trim()))
  const names = servers.map((x) => x.name)
  const published = (n: string) => on.length === 0 || on.includes(n)
  const togglePub = (n: string) => {
    const cur = on.length ? on : names
    const next = cur.includes(n) ? cur.filter((x) => x !== n) : [...cur, n]
    if (next.length === 0) return // at least one server
    setOn(next.length === names.length ? [] : next)
  }
  const valid = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(name) && host && portOk(port) && !epErr && !badToken
  const save = () => {
    const target = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`
    const endpoints = eps.map((e) => ({ protocol: e.protocol, port: Number(e.port) }))
    const ssh = hasSSH ? { ssh_user: sshUser, ssh_password: sshPw || undefined } : { ssh_user: '', ssh_password: undefined }
    const tok = Object.fromEntries(Object.entries(tokens).map(([k, v]) => [k, v.trim()]))
    post('/tlb_api/v1/services', {
      ...(svc ?? {}),
      name,
      target,
      data_mode: mode,
      weight: Number(weight || 0),
      health_report: health,
      servers: on,
      endpoints,
      ...ssh,
      tokens: Object.keys(tok).length ? tok : undefined
    })
      .then(() => (toast(`${name} saved and registered`), onSaved(), onClose()))
      .catch((e) => toast(e.message, true))
  }
  return (
    <Modal
      title={svc ? `Edit ${svc.name}` : 'Add a local service'}
      wide
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!valid} onClick={save}>
            Save
          </button>
        </>
      }
    >
      <div className="form">
        <label className="full" title="A new name asks the server for a new service; an existing name joins it">
          Service name
          <input value={name} onChange={(e) => setName(e.target.value)} disabled={!!svc} placeholder="web" />
        </label>
        <label title="Usually 127.0.0.1: the service runs on this machine">
          Local host
          <input value={host} onChange={(e) => setHost(e.target.value)} />
        </label>
        <label>
          Local port
          <input value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="8080" />
        </label>
        <fieldset className="full publish">
          <legend>Public ports on the server</legend>
          {eps.length === 0 && <span className="help">None: this machine joins the service as the server defines it.</span>}
          {eps.map((e, i) => {
            const p = protocols.find((x) => x.name === e.protocol)
            const set = (v: Partial<{ protocol: string; port: string }>) => setEps(eps.map((x, j) => (j === i ? { ...x, ...v } : x)))
            return (
              <div key={i} className="ep-row">
                <select value={e.protocol} onChange={(ev) => set({ protocol: ev.target.value })} aria-label="Protocol" title={p?.note}>
                  <option value="" disabled>
                    Protocol…
                  </option>
                  {protocols.map((x) => (
                    <option key={x.name} value={x.name} disabled={!x.supported} title={x.note}>
                      {x.label}
                      {x.supported ? '' : ' (not supported: ' + x.note + ')'}
                    </option>
                  ))}
                </select>
                <input
                  value={e.port}
                  onChange={(ev) => set({ port: ev.target.value.replace(/\D/g, '') })}
                  inputMode="numeric"
                  placeholder={p?.default_port ? String(p.default_port) : 'port'}
                  aria-label="Public port"
                />
                <IconBtn icon="trash" label="Remove this public port" onClick={() => setEps(eps.filter((_, j) => j !== i))} />

              </div>
            )
          })}
          <div className="row">
            <button className="small" onClick={() => setEps([...eps, { protocol: '', port: '' }])}>
              Add public port
            </button>
          </div>
          {hasSSH && (
            <div className="form" style={{ marginTop: 6 }}>
              <label>
                SSH gateway user
                <input value={sshUser} onChange={(e) => setSshUser(e.target.value.trim())} autoComplete="off" placeholder="jump" />
              </label>
              <label>
                SSH gateway password
                <input
                  type="password"
                  value={sshPw}
                  onChange={(e) => setSshPw(e.target.value)}
                  autoComplete="new-password"
                  placeholder={svc?.ssh_password_set ? 'unchanged' : 'at least 8 characters'}
                />
              </label>
              <span className="help full">
                Users first log in to the server with this user and password, then to this machine's SSH server with their own account:{' '}
                <code>ssh -J {sshUser || 'user'}@SERVER:PORT you@{name || 'service'}</code>. Only a hash leaves this machine.
              </span>
            </div>
          )}
          {epErr && eps.length > 0 && <span className="help warn-text">{epErr}</span>}
        </fieldset>
        <fieldset className="full publish">
          <legend>Servers</legend>
          {servers.length === 0 && <span className="help">No server yet: add one on the Servers page first.</span>}
          <div className="srv-rows">
            {servers.map((sv) => {
              const pub = published(sv.name)
              const here = svc ? sv.services?.[svc.name] : undefined
              const hasTok = !!svc?.tokens_set?.includes(sv.name)
              const t = tokens[sv.name]
              const tone = sv.state === 'connected' ? 'good' : sv.state === 'paused' ? 'neutral' : 'warn'
              return (
                <div key={sv.name} className={'srv-row' + (pub ? '' : ' off')}>
                  <div className="srv-top">
                    {servers.length > 1 && (
                      <input type="checkbox" checked={pub} onChange={() => togglePub(sv.name)} aria-label={`Publish through ${sv.name}`} title="Publish through this server" />
                    )}
                    <span className="srv-name">{sv.name}</span>
                    <span className="mono help">{sv.server}</span>
                    <span style={{ marginLeft: 'auto' }}>
                      <Badge kind={tone}>{stateText(sv.state).toLowerCase()}</Badge>
                    </span>
                  </div>
                  <div className="srv-meta">
                    <span>
                      Client <b>{sv.client_name || '—'}</b>
                    </span>
                    <span>
                      Client ID <b className="mono">{sv.client_id || 'not enrolled'}</b>
                    </span>
                    {sv.transport && (
                      <span>
                        Tunnel <b>{sv.transport}</b>
                      </span>
                    )}
                    {here && (
                      <span>
                        This service <b className={svcTone(here) === 'bad' ? 'warn-text' : ''}>{svcText(here)}</b>
                      </span>
                    )}
                    {!pub && <span>not published here</span>}
                  </div>
                  {pub && (
                    <label>
                      <span className="between">
                        <span>Service token</span>
                        {t === '' ? <Badge kind="warn">will be removed</Badge> : t ? <Badge kind="info">new</Badge> : hasTok ? <Badge kind="good">set</Badge> : <Badge kind="bad">required</Badge>}
                      </span>
                      <span className="token-in">
                        <input
                          value={t ?? ''}
                          onChange={(e) => setTokens({ ...tokens, [sv.name]: e.target.value })}
                          placeholder={hasTok ? 'Set. Paste a new token to replace it' : `tlbs1.${name || 'service'}.… from the server administrator`}
                          autoComplete="off"
                          spellCheck={false}
                        />
                        {hasTok && t === undefined ? (
                          <button className="small danger" onClick={() => setTokens({ ...tokens, [sv.name]: '' })}>
                            Clear
                          </button>
                        ) : t !== undefined ? (
                          <button className="small" onClick={() => setTokens(Object.fromEntries(Object.entries(tokens).filter(([k]) => k !== sv.name)))}>
                            Undo
                          </button>
                        ) : (
                          <span />
                        )}
                      </span>
                      {t && !tokenRe.test(t.trim()) && <span className="help warn-text">Not a token for {name || 'this service'} (tlbs1.{name || 'service'}.&lt;64 hex digits&gt;).</span>}
                    </label>
                  )}
                </div>
              )
            })}
          </div>
        </fieldset>
        <label className="full">
          Data Encryption
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="">As the server</option>
            <option value="none">Off</option>
            <option value="encrypt">On</option>
          </select>
        </label>
        <label>
          Weight hint
          <input value={weight} onChange={(e) => setWeight(e.target.value.replace(/\D/g, ''))} placeholder="server decides" />
        </label>
        <label className="check" style={{ alignSelf: 'end' }}>
          <input type="checkbox" checked={health} onChange={(e) => setHealth(e.target.checked)} />
          Agent reports health (service health type "agent")
        </label>
      </div>
    </Modal>
  )
}

function AgentNameCard({ current, toast, onSaved }: { current: string; toast: Toast; onSaved: () => void }) {
  const st = usePoll<Status>('/tlb_api/v1/status', 30000).data
  const [name, setName] = useState(current)
  const [busy, setBusy] = useState(false)
  const host = st?.agent_name && !current ? st.agent_name : ''
  const save = () => {
    setBusy(true)
    put('/tlb_api/v1/settings', { name: name.trim() })
      .then(() => (toast(name.trim() ? `Agent name set to ${name.trim()}` : 'Agent name back to the host name'), onSaved()))
      .catch((e) => toast(e.message, true))
      .finally(() => setBusy(false))
  }
  return (
    <div className="panel stack">
      <h2 style={{ margin: 0 }}>This Agent</h2>
      <label
        title={`Shown in this console; empty = the host name. Client name on each server: ${
          (st?.servers ?? [])
            .filter((s) => s.client_name)
            .map((s) => `${s.name}: ${s.client_name}`)
            .join(', ') || 'none yet'
        }`}
      >
        Agent name
        <input value={name} maxLength={64} onChange={(e) => setName(e.target.value)} placeholder={host || 'host name'} />
      </label>
      <div className="row end">
        <button className="primary" disabled={busy || name.trim() === current} onClick={save}>
          {busy ? 'Saving…' : 'Save name'}
        </button>
      </div>
    </div>
  )
}

function SettingsTab({ toast }: { toast: Toast }) {
  const { data, reload } = usePoll<Settings>('/tlb_api/v1/settings', 60000)
  const [v, setV] = useState<Settings | null>(null)
  useEffect(() => {
    if (data && !v) setV(data)
  }, [data, v])
  if (!v) return null
  return (
    <div className="grid cols-2">
    <AgentNameCard current={data?.name ?? ''} toast={toast} onSaved={reload} />
    <div className="panel stack">
      <h2 style={{ margin: 0 }}>Password</h2>
      <PasswordForm />
    </div>
    <div className="panel stack">
      <h2 style={{ margin: 0 }}>Connection Defaults</h2>
      <label>
        Default transport
        <select value={v.transport || 'auto'} onChange={(e) => setV({ ...v, transport: e.target.value })}>
          <option value="auto">Automatic: QUIC, falling back to TLS over TCP</option>
          <option value="quic">QUIC only (UDP)</option>
          <option value="tls">TLS over TCP only</option>
        </select>
      </label>
      <label>
        Default Data Encryption
        <select title="For servers and services without their own setting" value={v.data_mode || 'encrypt'} onChange={(e) => setV({ ...v, data_mode: e.target.value })}>
          <option value="none">Off · handshake only (fastest)</option>
          <option value="encrypt">On · fast cipher</option>
        </select>
      </label>
      <div className="row end">
        {data && (v.transport !== data.transport || v.data_mode !== data.data_mode) && (
          <button className="ghost" onClick={() => setV(data)}>
            Undo
          </button>
        )}
        <button
          className="primary"
          onClick={() =>
            put('/tlb_api/v1/settings', { transport: v.transport, data_mode: v.data_mode })
              .then(() => (toast('Saved; reconnecting'), reload()))
              .catch((e) => toast(e.message, true))
          }
        >
          Save and reconnect
        </button>
      </div>
    </div>
    <div style={{ gridColumn: '1 / -1' }}>
      <FastPathPanel toast={toast} />
    </div>
    </div>
  )
}

function LogsTab() {
  const { data } = usePoll<string[]>('/tlb_api/v1/logs?tail=300', 3000)
  const rows = (data ?? [])
    .map((l) => {
      try {
        return JSON.parse(l) as Record<string, unknown>
      } catch {
        return { msg: l }
      }
    })
    .reverse()
  return (
    <div className="panel table-wrap" style={{ maxHeight: 640, overflowY: 'auto' }}>
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Level</th>
            <th>Message</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const { time, level, msg, ...rest } = r
            return (
              <tr key={i} className="logline">
                <td style={{ whiteSpace: 'nowrap' }}>{time ? new Date(String(time)).toLocaleTimeString() : ''}</td>
                <td>{level === 'ERROR' ? <Badge kind="bad">error</Badge> : level === 'WARN' ? <Badge kind="warn">warn</Badge> : String(level ?? '').toLowerCase()}</td>
                <td>{String(msg ?? '')}</td>
                <td className="help">
                  {Object.entries(rest)
                    .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`)
                    .join('  ')}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function DiagTab() {
  const [checks, setChecks] = useState<Check[] | null>(null)
  const [busy, setBusy] = useState(false)
  const runChecks = () => {
    setBusy(true)
    get<Check[]>('/tlb_api/v1/diagnostics')
      .then(setChecks)
      .finally(() => setBusy(false))
  }
  useEffect(runChecks, [])
  const [crypto, setCrypto] = useState<CryptoInfo | null>(null)
  useEffect(() => {
    get<{ crypto?: CryptoInfo }>('/tlb_api/v1/fastpath')
      .then((v) => setCrypto(v.crypto ?? null))
      .catch(() => {})
  }, [])
  return (
    <div className="stack">
    {crypto && <EncryptionPanel c={crypto} />}
    <div className="panel">
      <div className="between">
        <h2 style={{ margin: 0 }}>Checks</h2>
        <button onClick={runChecks} disabled={busy}>
          {busy ? 'Checking…' : 'Run again'}
        </button>
      </div>
      <table style={{ marginTop: 10 }}>
        <tbody>
          {checks?.map((c) => (
            <tr key={c.name}>
              <td>{c.ok ? <Badge kind="good">ok</Badge> : <Badge kind="bad">fail</Badge>}</td>
              <td>{c.name}</td>
              <td className="help">{c.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    </div>
  )
}
