// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useEffect, useState } from 'react'
import { post, put, when } from '../api'
import { Badge, Confirm, PageHead, useAction, useCan, usePoll, useToast } from '../components/ui'

interface Listeners {
  tunnel_listen: string
  plain_listen: string
  http_listen: string
  https_listen: string
  api_listen: string
}

interface Comp {
  name: 'tunnel' | 'gateway' | 'api'
  state: string
  error?: string
  since: number
  restart_needed: boolean
  listening_on: string
  configured: string
}

interface ListenerSettings {
  listeners: Listeners
  file: Listeners
  overridden: boolean
  components: Comp[]
  server_restart_available: boolean
}

const FIELDS: { key: keyof Listeners; label: string; help: string; optional?: boolean; comp: Comp['name'] }[] = [
  { key: 'tunnel_listen', label: 'Tunnel (agents)', help: 'Agents connect here, TLS over TCP and QUIC over UDP on the same port.', comp: 'tunnel' },
  { key: 'plain_listen', label: 'Plain data', help: 'Unencrypted data connections for services in mode "none". Empty turns it off.', optional: true, comp: 'tunnel' },
  { key: 'http_listen', label: 'Public HTTP', help: 'Shared by all HTTP routes. Empty turns it off.', optional: true, comp: 'gateway' },
  { key: 'https_listen', label: 'Public HTTPS', help: 'Shared by all HTTPS routes. Empty turns it off.', optional: true, comp: 'gateway' },
  { key: 'api_listen', label: 'GUI and API', help: 'This web GUI and the management API (HTTPS).', comp: 'api' }
]

const COMP_LABEL: Record<Comp['name'], string> = { tunnel: 'Tunnel listeners', gateway: 'Public gateway (HTTP / HTTPS)', api: 'GUI and API' }

const portOf = (a: string) => a.slice(a.lastIndexOf(':') + 1)

export default function Settings() {
  const admin = useCan('admin')
  const { data, reload } = usePoll<ListenerSettings>(admin ? '/tlb_api/v1/settings/listeners' : null, 5000)
  const run = useAction()
  const [v, setV] = useState<Listeners | null>(null)
  const [confirm, setConfirm] = useState<string | null>(null)
  const [moving, setMoving] = useState('')

  useEffect(() => {
    if (data && !v) setV(data.listeners)
  }, [data, v])

  if (!admin) return <p>Only administrators can change server settings.</p>
  if (!data || !v) return null

  const dirty = JSON.stringify(v) !== JSON.stringify(data.listeners)
  const save = () => run(() => put('/tlb_api/v1/settings/listeners', v), 'Saved. Restart the groups marked below to apply.', () => (setV(null), reload()))

  const restart = (name: string) => {
    if (name === 'api') {
      const target = data.listeners.api_listen
      run(
        () => post('/tlb_api/v1/system/restart/api'),
        'Restarting the GUI and API…',
        () => {
          // Follow the GUI to its new port if it changed.
          const newPort = portOf(target)
          const url = `${location.protocol}//${location.hostname}:${newPort}${location.pathname}`
          setMoving(newPort !== location.port ? url : '')
          setTimeout(() => (newPort !== location.port ? location.assign(url) : location.reload()), 3000)
        }
      )
      return
    }
    if (name === 'server') {
      run(() => post('/tlb_api/v1/system/restart/server'), 'Restarting the whole server…', () => setTimeout(() => location.reload(), 6000))
      return
    }
    run(() => post(`/tlb_api/v1/system/restart/${name}`), `${COMP_LABEL[name as Comp['name']]} restarted`, reload)
  }

  const warnings: Record<string, string> = {
    tunnel:
      'Restart the tunnel listeners? Connected agents stay connected. If the port changed, every agent must be told the new server address (agent Settings / tunnellb-agent settings) before it reconnects.',
    gateway: 'Restart the public HTTP/HTTPS gateway and TCP route listeners? Open public connections are closed; clients reconnect.',
    api: 'Restart the GUI and API? This page reloads, on the new port if it changed. If the new address cannot be used, the server keeps the old one.',
    server: 'Restart the whole server? Every tunnel and public connection drops for a few seconds; agents reconnect on their own.'
  }

  return (
    <div className="stack">
      <PageHead title="Settings" sub="Where the server listens. Saved values override /etc/tunnellb/server.yaml." />
      {moving && <div className="notice">The GUI is moving to {moving} …</div>}

      <div className="panel stack">
        <div className="between">
          <h2 style={{ margin: 0 }}>Listeners</h2>
          {data.overridden ? <Badge kind="info">set from the GUI</Badge> : <Badge kind="neutral">from server.yaml</Badge>}
        </div>
        <div className="form">
          {FIELDS.map((f) => (
            <label key={f.key} className={f.key === 'api_listen' ? 'full' : ''}>
              {f.label}
              <input
                className="mono"
                value={v[f.key]}
                placeholder={f.optional ? 'off' : ':PORT'}
                onChange={(e) => setV({ ...v, [f.key]: e.target.value.trim() })}
              />
              <span className="help">
                {f.help} File value: <code>{data.file[f.key] || 'off'}</code>
              </span>
            </label>
          ))}
        </div>
        <p className="help" style={{ margin: 0 }}>
          Use <code>:PORT</code> or <code>0.0.0.0:PORT</code> for all addresses, or <code>IP:PORT</code> for one. Ports below 1024 are allowed.
          Changing the GUI port moves this page; open the new port in your firewall first.
        </p>
        <div className="row end">
          {data.overridden && (
            <button onClick={() => run(() => post('/tlb_api/v1/settings/listeners/reset'), 'Back to server.yaml values', () => (setV(null), reload()))}>
              Reset to server.yaml
            </button>
          )}
          <button onClick={() => setV(data.listeners)} disabled={!dirty}>
            Undo changes
          </button>
          <button className="primary" onClick={save} disabled={!dirty}>
            Save
          </button>
        </div>
      </div>

      <div className="panel">
        <div className="between">
          <h2 style={{ margin: 0 }}>Services</h2>
          {data.server_restart_available && (
            <button className="danger" onClick={() => setConfirm('server')}>
              Restart whole server
            </button>
          )}
        </div>
        <div className="table-wrap" style={{ marginTop: 10 }}>
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th>State</th>
                <th>Listening on</th>
                <th>Since</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.components.map((c) => (
                <tr key={c.name}>
                  <td>
                    <b>{COMP_LABEL[c.name]}</b>
                  </td>
                  <td>
                    {c.state === 'running' ? <Badge kind="good">running</Badge> : c.state === 'restarting' ? <Badge kind="info">restarting</Badge> : <Badge kind="bad">{c.state}</Badge>}{' '}
                    {c.restart_needed && <Badge kind="warn">restart to apply</Badge>}
                    {c.error && <div className="help">{c.error}</div>}
                  </td>
                  <td className="mono">
                    {c.listening_on}
                    {c.restart_needed && <div className="help">saved: {c.configured}</div>}
                  </td>
                  <td>{when(c.since)}</td>
                  <td>
                    <div className="row end">
                      <button className={c.restart_needed ? 'primary small' : 'small'} onClick={() => setConfirm(c.name)}>
                        Restart
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!data.server_restart_available && (
          <p className="help">The whole-server restart is available when the server runs as the systemd service.</p>
        )}
      </div>

      <LogStorePanel />

      {confirm && (
        <Confirm
          title={confirm === 'server' ? 'Restart server' : 'Restart'}
          danger={confirm === 'server'}
          text={warnings[confirm]}
          onYes={() => restart(confirm)}
          onClose={() => setConfirm(null)}
        />
      )}
    </div>
  )
}

// ---- log data store ----------------------------------------------------------------

interface LogStore {
  mode: 'clickhouse' | 'csv'
  url: string
  database: string
  user: string
  password?: string
  password_set: boolean
  password_file: string
  dir: string
  transactions_days: number
  audit_days: number
  health_days: number
}

interface LogStatus {
  mode: string
  url?: string
  database?: string
  dir?: string
  healthy: boolean
  queued: number
  written: number
  dropped: number
  last_error?: string
}

interface LogStoreView {
  settings: LogStore
  file: LogStore
  overridden: boolean
  status?: LogStatus
}

const MODES: { id: LogStore['mode']; title: string; text: string }[] = [
  { id: 'clickhouse', title: 'ClickHouse', text: 'Fast queries over long periods; needs a ClickHouse server (local or remote).' },
  { id: 'csv', title: 'CSV files', text: 'No database needed: one file per day and table on this server. Good for small installations.' }
]

function LogStorePanel() {
  const { data, reload } = usePoll<LogStoreView>('/tlb_api/v1/settings/logstore', 10000)
  const run = useAction()
  const toast = useToast()
  const [v, setV] = useState<LogStore | null>(null)
  const [test, setTest] = useState<{ ok: boolean; error?: string } | null>(null)
  const [confirm, setConfirm] = useState<'save' | 'reset' | null>(null)
  useEffect(() => {
    if (data && !v) setV({ ...data.settings, password: '' })
  }, [data, v])
  if (!data || !v) return null
  const set = (k: keyof LogStore, val: unknown) => (setV({ ...v, [k]: val }), setTest(null))
  const num = (k: keyof LogStore) => (e: React.ChangeEvent<HTMLInputElement>) => set(k, Number(e.target.value.replace(/\D/g, '') || 0))
  const body = () => ({ ...v, password: v.password || undefined, password_set: undefined })
  const st = data.status
  const changed = JSON.stringify({ ...v, password: '' }) !== JSON.stringify({ ...data.settings, password: '' }) || !!v.password
  const runTest = () =>
    run(async () => {
      const r = await post<{ ok: boolean; error?: string }>('/tlb_api/v1/settings/logstore/test', body())
      setTest(r)
      if (r.ok) toast('Connection works')
    })
  return (
    <div className="panel stack">
      <div className="between">
        <h2 style={{ margin: 0 }}>Log data store</h2>
        {data.overridden ? <Badge kind="info">set from the GUI</Badge> : <Badge kind="neutral">from server.yaml</Badge>}
      </div>
      <p className="help" style={{ margin: 0 }}>
        Where transactions, the audit trail and server health are recorded. Configuration always stays in the server database.
      </p>
      {st && (
        <div className="row" style={{ gap: 8 }}>
          <span className="help">In use:</span>
          <Badge kind={st.healthy ? 'good' : 'bad'}>
            {st.mode === 'clickhouse' ? 'ClickHouse' : 'CSV'} · {st.healthy ? 'healthy' : 'failing'}
          </Badge>
          <span className="help mono">{st.mode === 'clickhouse' ? `${st.url} / ${st.database}` : st.dir}</span>
          <span className="help">
            written {st.written.toLocaleString()} · queued {st.queued} · dropped {st.dropped}
          </span>
          {st.last_error && <span className="help bad-text">{st.last_error}</span>}
        </div>
      )}
      <div className="mode-cards">
        {MODES.map((m) => (
          <label key={m.id} className={'mode-card' + (v.mode === m.id ? ' on' : '')}>
            <input type="radio" name="logmode" checked={v.mode === m.id} onChange={() => set('mode', m.id)} />
            <span>
              <b>{m.title}</b>
              <span className="help">{m.text}</span>
            </span>
          </label>
        ))}
      </div>
      <div className="form">
        {v.mode === 'clickhouse' ? (
          <>
            <label className="full">
              ClickHouse URL
              <input className="mono" value={v.url} onChange={(e) => set('url', e.target.value)} placeholder="http://127.0.0.1:8123" />
              <span className="help">HTTP interface of ClickHouse. Use https:// for a remote server.</span>
            </label>
            <label>
              Database
              <input className="mono" value={v.database} onChange={(e) => set('database', e.target.value)} placeholder="dip_tunnellb" />
            </label>
            <label>
              User
              <input className="mono" value={v.user} onChange={(e) => set('user', e.target.value)} placeholder="tunnellb" autoComplete="off" />
            </label>
            <label>
              Password
              <input
                type="password"
                value={v.password ?? ''}
                onChange={(e) => set('password', e.target.value)}
                autoComplete="new-password"
                placeholder={data.settings.password_set ? 'unchanged' : 'from the password file below'}
              />
            </label>
            <label>
              Password file (alternative)
              <input className="mono" value={v.password_file} onChange={(e) => set('password_file', e.target.value)} placeholder="/etc/tunnellb/logdb.password" />
            </label>
            <span className="help full">
              The database and tables are created on first use; the user needs CREATE, INSERT and SELECT on the database
              (<code>server/deploy/setup_logdb.sh</code> creates such a user).
            </span>
          </>
        ) : (
          <label className="full">
            CSV folder
            <input className="mono" value={v.dir} onChange={(e) => set('dir', e.target.value)} placeholder="/var/lib/tunnellb/logs" />
            <span className="help">Absolute path on the server, writable by the tunnellb user. One file per table and day.</span>
          </label>
        )}
        <label>
          Keep transactions (days)
          <input value={v.transactions_days} onChange={num('transactions_days')} inputMode="numeric" />
        </label>
        <label>
          Keep audit trail (days)
          <input value={v.audit_days} onChange={num('audit_days')} inputMode="numeric" />
        </label>
        <label>
          Keep server health (days)
          <input value={v.health_days} onChange={num('health_days')} inputMode="numeric" />
        </label>
      </div>
      {test && (test.ok ? <div className="notice">The connection works; the tables are ready.</div> : <div className="error">{test.error}</div>)}
      <p className="help" style={{ margin: 0 }}>
        Switching takes effect at once, without a restart. Records already written stay in the previous store; they are not copied.
      </p>
      <div className="row end">
        {data.overridden && <button onClick={() => setConfirm('reset')}>Reset to server.yaml</button>}
        <button onClick={() => (setV({ ...data.settings, password: '' }), setTest(null))} disabled={!changed}>
          Undo changes
        </button>
        <button onClick={runTest}>Test</button>
        <button className="primary" onClick={() => setConfirm('save')} disabled={!changed}>
          Save and switch
        </button>
      </div>
      {confirm && (
        <Confirm
          title={confirm === 'save' ? 'Switch' : 'Reset'}
          text={
            confirm === 'save'
              ? `Record new logs in ${v.mode === 'clickhouse' ? 'ClickHouse at ' + v.url : 'CSV files in ' + v.dir}? The server tests it first; if it cannot be used, nothing changes. Earlier records stay where they are.`
              : 'Go back to the log store configured in server.yaml? Earlier records stay where they are.'
          }
          onYes={() =>
            run(
              () => (confirm === 'save' ? put('/tlb_api/v1/settings/logstore', body()) : post('/tlb_api/v1/settings/logstore/reset')),
              confirm === 'save' ? 'Log store switched' : 'Back to the server.yaml log store',
              () => (setV(null), setTest(null), reload())
            )
          }
          onClose={() => setConfirm(null)}
        />
      )}
    </div>
  )
}
