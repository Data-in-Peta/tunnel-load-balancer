// Organization: Data in Peta
// Author: Arpana Shrivastva

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { NavLink } from 'react-router-dom'
import { get, type Me, type Role, rank } from '../api'
import { CopyField, Modal, copyText } from './Dialog'

// ---- auth context ----

export const AuthCtx = createContext<{ me: Me | null; logout: () => void }>({ me: null, logout: () => {} })
export const useMe = () => useContext(AuthCtx).me
export function useCan(role: Role): boolean {
  const me = useMe()
  return !!me && rank[me.role] >= rank[role]
}

// ---- polling ----

export function usePoll<T>(path: string | null, intervalMs = 5000) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string>('')
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])
  useEffect(() => {
    if (!path) return
    let live = true
    const load = () =>
      get<T>(path)
        .then((d) => live && (setData(d), setError('')))
        .catch((e) => live && setError(e.message))
    load()
    const id = window.setInterval(() => {
      if (!document.hidden) load()
    }, intervalMs)
    return () => {
      live = false
      window.clearInterval(id)
    }
  }, [path, intervalMs, tick])
  return { data, error, reload }
}

// ---- toasts ----

interface Toast {
  id: number
  text: string
  err?: boolean
}
const ToastCtx = createContext<(text: string, err?: boolean) => void>(() => {})
export const useToast = () => useContext(ToastCtx)

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([])
  const seq = useRef(0)
  const push = useCallback((text: string, err?: boolean) => {
    const id = ++seq.current
    setItems((x) => [...x, { id, text, err }])
    window.setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), err ? 7000 : 3500)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {items.map((t) => (
          <div key={t.id} className={'toast' + (t.err ? ' err' : '')}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  )
}

// run wraps an action with toast feedback.
export function useAction() {
  const toast = useToast()
  return useCallback(
    async (f: () => Promise<unknown>, ok?: string, after?: () => void) => {
      try {
        await f()
        if (ok) toast(ok)
        after?.()
        return true
      } catch (e) {
        toast((e as Error).message, true)
        return false
      }
    },
    [toast]
  )
}

// ---- modal / confirm ----

export { Modal, CopyField, copyText }

/** Ident shows a client (or other object) name with its ID under it. */
export function Ident({ name, id }: { name?: string; id: string }) {
  return (
    <span className="ident">
      <span className="name">{name || id}</span>
      {name && <span className="id">{id}</span>}
    </span>
  )
}

/** TokenDialog shows a service token once, for the agent's operator. */
export function TokenDialog({ token, service, client, renewed, onClose }: { token: string; service: string; client: string; renewed?: boolean; onClose: () => void }) {
  return (
    <Modal
      title="Service token"
      sub={`${service} · ${client}`}
      onClose={onClose}
      sticky
      actions={
        <button className="primary" onClick={onClose}>
          Done
        </button>
      }
    >
      <div className="secret-note">
        <span>
          <b>Keep it secret.</b> Give it to the operator of <b>{client}</b>: in the agent GUI, Services → Edit {service} → this server → Service
          token. {renewed ? 'The previous token stopped working.' : 'Until it is entered, the service carries no traffic from this client.'} You can
          copy it again later from the service's Granted clients.
        </span>
      </div>
      <CopyField value={token} />
      <p className="help" style={{ margin: 0 }}>
        Agent command line: <code>tunnellb-agent service set -name {service} -service-token {'<token>'}</code>. The token never crosses the
        tunnel: agent and server only exchange proofs of it, so each checks the other.
      </p>
    </Modal>
  )
}

export function Confirm({ title, text, danger, onYes, onClose }: { title: string; text: ReactNode; danger?: boolean; onYes: () => void; onClose: () => void }) {
  return (
    <Modal
      title={title}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className={danger ? 'danger' : 'primary'} onClick={() => (onYes(), onClose())}>
            {title}
          </button>
        </>
      }
    >
      <p style={{ margin: 0 }}>{text}</p>
    </Modal>
  )
}

// ---- small pieces ----

export function Badge({ kind, children }: { kind: 'good' | 'warn' | 'bad' | 'neutral' | 'info'; children: ReactNode }) {
  return <span className={'badge ' + kind}>{children}</span>
}

export function StatusBadge({ status }: { status: string }) {
  const k = status === 'active' ? 'good' : status === 'pending' ? 'info' : status === 'disabled' ? 'warn' : 'bad'
  return <Badge kind={k}>{status}</Badge>
}

export function HealthBadge({ healthy, draining }: { healthy: boolean; draining?: boolean }) {
  if (draining) return <Badge kind="warn">draining</Badge>
  return healthy ? <Badge kind="good">healthy</Badge> : <Badge kind="bad">unhealthy</Badge>
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="panel stat">
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {hint && <div className="hint">{hint}</div>}
    </div>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>
}

export function PageHead({ title, sub, children }: { title: string; sub?: string; children?: ReactNode }) {
  return (
    <div className="topbar">
      <div>
        <h1>{title}</h1>
        {sub && <div className="page-sub">{sub}</div>}
      </div>
      <div className="topbar-right">
        {children && <div className="row">{children}</div>}
        <UserBox />
      </div>
    </div>
  )
}

// UserBox sits at the right end of every page header: account link + theme.
function UserBox() {
  const me = useMe()
  return (
    <div className="userbox">
      <NavLink to="/account" className="who-link" title="My account">
        <Icon name="users" />
        {me?.username} <span className="role">({me?.role})</span>
      </NavLink>
      <ThemeToggle />
    </div>
  )
}

export function ThemeToggle() {
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? '')
  const next = theme === 'dark' ? 'light' : theme === 'light' ? '' : 'dark'
  const label = theme === 'dark' ? 'Dark' : theme === 'light' ? 'Light' : 'Auto'
  return (
    <button
      className="small"
      title="Theme: auto → dark → light"
      onClick={() => {
        if (next) document.documentElement.dataset.theme = next
        else delete document.documentElement.dataset.theme
        try {
          if (next) localStorage.setItem('tlb-theme', next)
          else localStorage.removeItem('tlb-theme')
        } catch {
          /* ignore */
        }
        setTheme(next)
      }}
    >
      Theme: {label}
    </button>
  )
}


export function Copy({ text }: { text: string }) {
  const [ok, setOk] = useState(false)
  return (
    <button
      className="small"
      onClick={() => navigator.clipboard?.writeText(text).then(() => (setOk(true), window.setTimeout(() => setOk(false), 1500)))}
    >
      {ok ? 'Copied' : 'Copy'}
    </button>
  )
}

// ---- icons (inline, stroke) ----

const paths: Record<string, string> = {
  dashboard: 'M3.5 18a9 9 0 1 1 17 0zM12 14l4-4M12 14a1 1 0 1 0 0 .01',
  overview: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z',
  clients: 'M4 5h16v10H4zM8 19h8M12 15v4',
  services: 'M4 6h16M4 12h16M4 18h16M7 6v0M7 12v0M7 18v0',
  requests: 'M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9',
  view: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  edit: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z',
  routes: 'M5 19V9a4 4 0 0 1 4-4h10M15 1l4 4-4 4M5 19l-2-2m2 2 2-2',
  traffic: 'M3 17l6-6 4 4 8-8M15 7h6v6',
  transactions: 'M4 6h16M4 10h10M4 14h16M4 18h10',
  security: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z',
  system: 'M4 4h16v6H4zM4 14h16v6H4zM8 7h0M8 17h0',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  users: 'M16 19v-1a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v1M9 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm13 9v-1a4 4 0 0 0-3-3.9M16 4.1a3 3 0 0 1 0 5.8'
}

/** IconBtn is a small square icon button for table rows (view, edit). */
export function IconBtn({ icon, label, onClick }: { icon: 'view' | 'edit'; label: string; onClick: () => void }) {
  return (
    <button
      className="icon-btn"
      title={label}
      aria-label={label}
      onClick={(e) => {
        e.stopPropagation()
        onClick()
      }}
    >
      <Icon name={icon} />
    </button>
  )
}

export function Icon({ name }: { name: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  )
}

export const RANGES = ['15m', '1h', '6h', '24h', '7d', '30d']

export function RangeSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="row" role="group" aria-label="Time range" style={{ gap: 4 }}>
      {RANGES.map((r) => (
        <button key={r} className={'small' + (r === value ? ' primary' : '')} aria-pressed={r === value} onClick={() => onChange(r)}>
          {r}
        </button>
      ))}
    </div>
  )
}
