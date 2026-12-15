// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { get, post, setCSRF, setUnauthorizedHandler, type Me } from './api'
import { AuthCtx, Icon, ToastProvider, useCan, usePoll } from './components/ui'
import { infoDialog } from './components/Dialog'
import { IDLE_MINUTES, useIdleSignOut } from './idle'
import { setPublicHost } from './pages/Routes'
import Login, { AuthLayout } from './pages/Login'
import Overview from './pages/Overview'
import Clients from './pages/Clients'
import Services from './pages/Services'
import ServiceDetail from './pages/ServiceDetail'
import RoutesPage from './pages/Routes'
import Traffic from './pages/Traffic'
import Transactions from './pages/Transactions'
import Security from './pages/Security'
import AuditLog from './pages/AuditLog'
import System from './pages/System'
import Users from './pages/Users'
import Account, { ChangePassword } from './pages/Account'
import Settings from './pages/Settings'
import Requests from './pages/Requests'

export default function App() {
  const [me, setMe] = useState<Me | null>(null)
  const [checked, setChecked] = useState(false)

  const signedIn = useCallback((m: Me) => {
    if (m.csrf) setCSRF(m.csrf)
    setMe(m)
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null))
    get<Me>('/tlb_api/v1/auth/me')
      .then(signedIn)
      .catch(() => setMe(null))
      .finally(() => setChecked(true))
  }, [signedIn])

  const logout = useCallback(() => {
    post('/tlb_api/v1/auth/logout').finally(() => {
      setCSRF('')
      setMe(null)
    })
  }, [])

  if (!checked) return null
  return (
    <ToastProvider>
      <AuthCtx.Provider value={{ me, logout }}>
        {!me ? (
          <Login onLogin={signedIn} />
        ) : me.must_change ? (
          <AuthLayout>
            <div className="auth-form">
              <div>
                <h1>Set Your Password</h1>
                <p className="auth-sub">One more step before the console opens</p>
              </div>
              <p className="notice">
                {me.username}, you signed in with a default or administrator-set password. Choose your own before continuing.
              </p>
              <ChangePassword onDone={() => setMe({ ...me, must_change: false })} />
              <button className="small" style={{ alignSelf: 'center' }} onClick={logout}>
                Sign out
              </button>
            </div>
          </AuthLayout>
        ) : (
          <Shell />
        )}
      </AuthCtx.Provider>
    </ToastProvider>
  )
}

function Shell() {
  const admin = useCan('admin')
  const { logout } = useContext(AuthCtx)
  useEffect(() => {
    get<{ public_host?: string }>('/tlb_api/v1/status')
      .then((st) => st.public_host && setPublicHost(st.public_host))
      .catch(() => {})
  }, [])
  useIdleSignOut(() => {
    logout()
    infoDialog(`You were signed out after ${IDLE_MINUTES} minutes without activity.`, 'Signed Out')
  })
  const waiting =
    (usePoll<unknown[]>('/tlb_api/v1/requests?status=pending', 10000).data?.length ?? 0) +
    (usePoll<unknown[]>('/tlb_api/v1/join-requests?status=pending', 10000).data?.length ?? 0)
  const dashboard = [
    ['/', 'Overview', 'overview'],
    ['/traffic', 'Traffic', 'traffic'],
    ['/security', 'Security', 'security'],
    ['/system', 'System', 'system']
  ]
  // Full data grids live under Logs; the dashboard pages show charts and top-N lists.
  const logs = [
    ['/transactions', 'Transactions', 'transactions'],
    ['/audit', 'Audit log', 'audit']
  ]
  const nav = [
    ['/clients', 'Clients', 'clients'],
    ['/services', 'Services', 'services'],
    ['/requests', 'Requests', 'requests'],
    ['/routes', 'Public ports', 'routes'],
    ...(admin ? [['/users', 'Users', 'users'], ['/settings', 'Settings', 'settings']] : [])
  ]
  const link = ([to, label, icon]: string[]) => (
    <NavLink key={to} to={to} end={to === '/'}>
      <Icon name={icon} />
      {label}
      {to === '/requests' && waiting > 0 && <span className="nav-count">{waiting}</span>}
    </NavLink>
  )
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <img src="/logo.svg" alt="" />
          <div>
            TLB Server
            <small>Data in Peta</small>
          </div>
        </div>
        <nav className="nav">
          <NavGroup label="Dashboard" icon="dashboard" paths={dashboard.map((d) => d[0])}>
            {dashboard.map(link)}
          </NavGroup>
          <NavGroup label="Logs" icon="logs" paths={logs.map((d) => d[0])}>
            {logs.map(link)}
          </NavGroup>
          {nav.map(link)}
        </nav>
      </aside>
      <main className="main">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/clients" element={<Clients />} />
          <Route path="/services" element={<Services />} />
          <Route path="/services/:id" element={<ServiceDetail />} />
          <Route path="/routes" element={<RoutesPage />} />
          <Route path="/requests" element={<Requests />} />
          <Route path="/traffic" element={<Traffic />} />
          <Route path="/transactions" element={<Transactions />} />
          <Route path="/security" element={<Security />} />
          <Route path="/audit" element={<AuditLog />} />
          <Route path="/system" element={<System />} />
          <Route path="/users" element={<Users />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/account" element={<Account />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  )
}

/** NavGroup is a collapsible sidebar group. It opens by itself when one of
 * its pages is shown; the open/closed choice is remembered. */
function NavGroup({ label, icon, paths, children }: { label: string; icon: string; paths: string[]; children: ReactNode }) {
  const { pathname } = useLocation()
  const here = paths.some((p) => (p === '/' ? pathname === '/' : pathname.startsWith(p)))
  const key = 'tlb-nav-' + label.toLowerCase()
  const [open, setOpen] = useState(() => {
    try {
      return localStorage.getItem(key) !== 'closed'
    } catch {
      return true
    }
  })
  // Opening a page of the group opens the group.
  useEffect(() => {
    if (here) setOpen(true)
  }, [here, pathname])
  const toggle = () => {
    setOpen(!open)
    try {
      localStorage.setItem(key, open ? 'closed' : 'open')
    } catch {
      /* storage unavailable */
    }
  }
  const shown = open
  return (
    <div className={'nav-group' + (shown ? ' open' : '') + (here ? ' here' : '')}>
      <button type="button" className="nav-group-head" aria-expanded={shown} onClick={toggle}>
        <Icon name={icon} />
        {label}
        <svg className="chev" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M9 6l6 6-6 6" />
        </svg>
      </button>
      {shown && <div className="nav-group-items">{children}</div>}
    </div>
  )
}
