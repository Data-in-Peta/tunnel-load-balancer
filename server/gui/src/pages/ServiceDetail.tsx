// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ALGORITHMS, ago, bytes, del, enc, get, patch, post, put, type Client, type Grant, type Route, type Service } from '../api'
import { endpointHref, endpointLink, PortState } from './Routes'
import { Badge, Confirm, Empty, HealthBadge, CopyAddr, IconBtn, Ident, Modal, PageHead, TokenDialog, copyText, useAction, useCan, usePoll, useToast } from '../components/ui'

export default function ServiceDetail() {
  const { id = '' } = useParams()
  const { data, error, reload } = usePoll<{ service: Service; grants: Grant[]; ssh: SSHLogin }>(`/tlb_api/v1/services/${enc(id)}`)
  const clients = usePoll<Client[]>('/tlb_api/v1/clients', 30000).data ?? []
  const admin = useCan('admin')
  const operator = useCan('operator')
  const run = useAction()
  const nav = useNavigate()
  const [granting, setGranting] = useState(false)
  const scrolled = useRef(false)
  const [deleting, setDeleting] = useState(false)
  const [shown, setShown] = useState<{ token: string; client: string; renewed?: boolean } | null>(null)
  const [renewing, setRenewing] = useState<Grant | null>(null)
  const toast = useToast()
  // Copy the current token; if the browser blocks the clipboard, show it.
  const copyToken = (g: Grant) =>
    run(async () => {
      const r = await get<{ service_token: string }>(`/tlb_api/v1/services/${enc(data!.service.id)}/grants/${enc(g.client_id)}/token`)
      if (await copyText(r.service_token)) toast(`Service token for ${clientName(g.client_id) || g.client_id} copied`)
      else setShown({ token: r.service_token, client: clientName(g.client_id) || g.client_id })
    })

  if (error) return <div className="error">{error}</div>
  if (!data) return null
  if (location.hash === '#settings' && !scrolled.current) {
    scrolled.current = true
    setTimeout(() => {
      const el = document.getElementById('settings')
      el?.scrollIntoView({ behavior: 'smooth', block: 'start' })
      el?.querySelector<HTMLElement>('select, input')?.focus({ preventScroll: true })
    }, 50)
  }
  const s = data.service
  const clientName = (cid: string) => clients.find((c) => c.id === cid)?.name ?? ''
  const sp = `/tlb_api/v1/services/${enc(s.id)}`

  return (
    <div className="stack">
      <PageHead title={s.name} sub={`${s.protocol.toUpperCase()} service · ${s.algorithm}${s.enabled ? '' : ' · disabled'}`}>
        <Link to="/services">All services</Link>
        {admin && (
          <>
            <button onClick={() => run(() => patch(sp, { enabled: !s.enabled }), s.enabled ? 'Service disabled' : 'Service enabled', reload)}>
              {s.enabled ? 'Disable' : 'Enable'}
            </button>
            <button className="danger" onClick={() => setDeleting(true)}>
              Delete
            </button>
          </>
        )}
      </PageHead>

      <RoutesPanel service={s} ssh={data.ssh} admin={admin} onSaved={reload} />

      <div className="panel">
        <h2>Instances</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Client</th>
                <th>Target</th>
                <th>Encryption</th>
                <th>Health</th>
                <th>In rotation</th>
                <th className="num">Weight</th>
                <th className="num">Active</th>
                <th className="num">Total</th>
                <th className="num">Failures</th>
                <th className="num">In / Out</th>
                <th>Last check</th>
              </tr>
            </thead>
            <tbody>
              {s.instances.map((i) => (
                <tr key={i.id}>
                  <td>
                    <Ident name={i.client_name} id={i.client_id} />
                  </td>
                  <td className="mono">{i.target}</td>
                  <td>{i.data_mode === 'none' ? <Badge kind="warn">unencrypted</Badge> : <Badge kind="good">encrypted</Badge>}</td>
                  <td>
                    <HealthBadge healthy={i.healthy} draining={i.draining} />
                    {i.last_error && <div className="help">{i.last_error}</div>}
                  </td>
                  <td>{i.eligible ? <Badge kind="good">yes</Badge> : <Badge kind="neutral">no</Badge>}</td>
                  <td className="num">{i.weight}</td>
                  <td className="num">{i.active_connections}</td>
                  <td className="num">{i.total_connections}</td>
                  <td className="num">{i.failures}</td>
                  <td className="num">
                    {bytes(i.bytes_in)} / {bytes(i.bytes_out)}
                  </td>
                  <td>{ago(i.last_check)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {s.instances.length === 0 && <Empty>No agent has registered this service yet.</Empty>}
        </div>
      </div>

      <div className="panel">
          <div className="between">
            <h2>Granted Clients</h2>
            {admin && (
              <button className="small" onClick={() => setGranting(true)}>
                Grant client
              </button>
            )}
          </div>
          <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Client</th>
                <th>Service token</th>
                <th className="num" title="0 = the weight the agent asks for (default 1)">Weight</th>
                <th className="num">Max conns</th>
                <th>State</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(data.grants ?? []).map((g) => {
                const gp = `${sp}/grants/${enc(g.client_id)}`
                return (
                  <tr key={g.client_id}>
                    <td>
                      <Ident name={clientName(g.client_id)} id={g.client_id} />
                    </td>
                    <td>
                      {g.token_created_at ? <Badge kind="good">set</Badge> : <Badge kind="bad">none</Badge>}
                      <div className="help">{g.token_created_at ? 'created ' + new Date(g.token_created_at * 1000).toLocaleString() : ''}</div>
                    </td>
                    <td className="num">
                      {admin ? (
                        <input
                          style={{ width: 70, textAlign: 'right' }}
                          type="number"
                          min={0}
                          max={1000}
                          title="0 = the weight the agent asks for"
                          defaultValue={g.weight}
                          onBlur={(e) => Number(e.target.value) !== g.weight && run(() => put(gp, { weight: Number(e.target.value) }), 'Weight saved', reload)}
                        />
                      ) : g.weight ? (
                        g.weight
                      ) : (
                        'agent'
                      )}
                    </td>
                    <td className="num">{g.max_conns || '∞'}</td>
                    <td>{!g.enabled ? <Badge kind="neutral">disabled</Badge> : g.draining ? <Badge kind="warn">draining</Badge> : <Badge kind="good">active</Badge>}</td>
                    <td>
                      <span className="row-icons">
                        {admin && !!g.token_created_at && <IconBtn icon="copy" label="Copy this client's current service token" onClick={() => copyToken(g)} />}
                        {admin && <IconBtn icon="key" label="New service token (the old one stops working)" onClick={() => setRenewing(g)} />}
                        {operator && (
                          <IconBtn
                            icon={g.draining ? 'play' : 'pause'}
                            label={g.draining ? 'Undrain: send new connections of this service to this client again' : 'Drain: no new connections of this service to this client; open ones finish'}
                            onClick={() => run(() => post(`${gp}/${g.draining ? 'undrain' : 'drain'}`), g.draining ? 'Undrained' : 'Draining', reload)}
                          />
                        )}
                        {admin && <IconBtn icon="trash" label={`Remove the grant of ${clientName(g.client_id) || g.client_id}`} onClick={() => run(() => del(gp), 'Grant removed', reload)} />}
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          </div>
          {(data.grants ?? []).length === 0 && <Empty>No client is granted yet.</Empty>}
      </div>


      <div className="grid cols-2" id="settings">
        <LBPolicy s={s} onSaved={reload} readOnly={!admin} />
        <HealthPolicy s={s} onSaved={reload} readOnly={!admin} />
      </div>

      {granting && (
        <GrantForm
          clients={clients.filter((c) => !(data.grants ?? []).some((g) => g.client_id === c.id))}
          onClose={() => setGranting(false)}
          onSave={(client, weight, maxConns) =>
            run(
              async () => {
                const g = await put<Grant>(`${sp}/grants/${enc(client)}`, { weight, max_conns: maxConns, enabled: true })
                if (g.service_token) setShown({ token: g.service_token, client: clientName(client) || client })
              },
              'Client granted',
              () => (reload(), setGranting(false))
            )
          }
        />
      )}
      {renewing && (
        <Confirm
          title="New Token"
          text={`Create a new service token for ${clientName(renewing.client_id) || renewing.client_id}? Its current token stops working at once, so ${s.name} stops on that client until the new one is entered at the agent.`}
          onYes={() =>
            run(
              async () => {
                const g = await post<Grant>(`${sp}/grants/${enc(renewing.client_id)}/token`)
                if (g.service_token) setShown({ token: g.service_token, client: clientName(renewing.client_id) || renewing.client_id, renewed: true })
              },
              undefined,
              reload
            )
          }
          onClose={() => setRenewing(null)}
        />
      )}
      {shown && <TokenDialog token={shown.token} service={s.name} client={shown.client} renewed={shown.renewed} onClose={() => setShown(null)} />}
      {deleting && (
        <Confirm
          title="Delete"
          danger
          text={`Delete service ${s.name} with its public ports and grants? Connected agents' instances are removed.`}
          onYes={() => run(() => del(sp), 'Service deleted', () => nav('/services'))}
          onClose={() => setDeleting(false)}
        />
      )}
    </div>
  )
}

interface SSHLogin {
  user: string
  password_set: boolean
  host_key: string
}

function RoutesPanel({ service, ssh, admin, onSaved }: { service: Service; ssh?: SSHLogin; admin: boolean; onSaved: () => void }) {
  const all = usePoll<Route[]>('/tlb_api/v1/routes', 10000).data
  const routes = (all ?? []).filter((r) => r.service_id === service.id).sort((a, b) => a.port - b.port)
  const hasSSH = routes.some((r) => r.listener === 'ssh')
  const [editing, setEditing] = useState(false)
  return (
    <div className="panel stack">
      <div className="between">
        <h2 style={{ margin: 0 }}>Public Ports</h2>
        <Link to="/routes">Manage ports</Link>
      </div>
      <table>
        <tbody>
          {routes.map((r) => (
            <tr key={r.id}>
              <td className="mono">
                <b>{r.port}</b> {r.protocol}
              </td>
              <td>
                <CopyAddr value={endpointLink(r, service.name).replace('USER', ssh?.user || 'USER')} href={endpointHref(r)} />
              </td>
              <td>
                <PortState r={r} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {all && routes.length === 0 && <Empty>No public port yet: the service is not reachable from outside.</Empty>}
      {hasSSH && (
        <div className="stack" style={{ gap: 4 }}>
          <div className="between">
            <b>SSH gateway login</b>
            {admin && (
              <button className="small" onClick={() => setEditing(true)}>
                Change
              </button>
            )}
          </div>
          <div className="help">
            User <code>{ssh?.user || 'not set'}</code>, password {ssh?.password_set ? 'set' : <b className="bad-text">not set: nobody can log in</b>}. Host key{' '}
            <code>{ssh?.host_key}</code>
          </div>
        </div>
      )}
      {editing && <SSHForm service={service} user={ssh?.user ?? ''} onClose={() => setEditing(false)} onSaved={onSaved} />}
    </div>
  )
}

function SSHForm({ service, user, onClose, onSaved }: { service: Service; user: string; onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [u, setU] = useState(user)
  const [pw, setPw] = useState('')
  const ok = /^[a-zA-Z0-9._-]{1,32}$/.test(u) && (pw === '' ? !!user : pw.length >= 8)
  return (
    <Modal
      title={`SSH Gateway Login Of ${service.name}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!ok} onClick={() => run(() => put(`/tlb_api/v1/services/${enc(service.id)}/ssh`, { user: u, password: pw }), 'SSH login saved', () => (onSaved(), onClose()))}>
            Save
          </button>
        </>
      }
    >
      <div className="form">
        <label>
          User
          <input value={u} onChange={(e) => setU(e.target.value.trim())} autoComplete="off" />
        </label>
        <label>
          Password
          <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" placeholder={user ? 'unchanged' : 'at least 8 characters'} />
        </label>
        <span className="help full">The agent that defined the service set this login. A change here holds until that agent saves a new login in its own GUI.</span>
      </div>
    </Modal>
  )
}

function useForm<T extends object>(init: T) {
  const [v, setV] = useState(init)
  useEffect(() => setV(init), [JSON.stringify(init)]) // eslint-disable-line react-hooks/exhaustive-deps
  const set = (k: keyof T) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setV((x) => ({ ...x, [k]: e.target.type === 'number' ? Number(e.target.value) : e.target.value }))
  return [v, set] as const
}

function LBPolicy({ s, onSaved, readOnly }: { s: Service; onSaved: () => void; readOnly: boolean }) {
  const run = useAction()
  const [v, set] = useForm({ algorithm: s.algorithm, hash_key: s.hash_key, retry_budget: s.retry_budget, slow_start_s: s.slow_start_s, max_conns: s.max_conns })
  return (
    <div className="panel">
      <h2>Load Balancing</h2>
      <fieldset disabled={readOnly} style={{ border: 0, padding: 0, margin: 0 }}>
        <div className="form">
          <label>
            Algorithm
            <select value={v.algorithm} onChange={set('algorithm')}>
              {ALGORITHMS.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          </label>
          <label>
            Affinity key
            <input value={v.hash_key} onChange={set('hash_key')} disabled={v.algorithm !== 'consistent-hash'} />
            <span className="help">source-ip, header:Name or cookie:Name</span>
          </label>
          {s.protocol === 'http' && v.algorithm === 'ip-port-modulo' && (
            <p className="notice" style={{ gridColumn: '1 / -1', margin: 0 }}>
              Per connection: a browser&apos;s requests all reach one instance. Round-robin spreads each request.
            </p>
          )}
          <label title="Other instances tried when a stream cannot open">
            Retry budget
            <input type="number" min={0} max={10} value={v.retry_budget} onChange={set('retry_budget')} />
          </label>
          <label>
            Slow start (s)
            <input type="number" min={0} value={v.slow_start_s} onChange={set('slow_start_s')} />
          </label>
          <label>
            Connection limit
            <input type="number" min={0} value={v.max_conns} onChange={set('max_conns')} placeholder="0 = no limit" title="0 = no limit" />
          </label>
        </div>
        {!readOnly && (
          <div className="row end" style={{ marginTop: 12 }}>
            <button className="primary" onClick={() => run(() => patch(`/tlb_api/v1/services/${enc(s.id)}`, v), 'Load-balancing policy saved', onSaved)}>
              Save
            </button>
          </div>
        )}
      </fieldset>
    </div>
  )
}

function HealthPolicy({ s, onSaved, readOnly }: { s: Service; onSaved: () => void; readOnly: boolean }) {
  const run = useAction()
  const [v, set] = useForm({
    health_type: s.health_type,
    health_path: s.health_path,
    health_expect: s.health_expect,
    health_interval_ms: s.health_interval_ms,
    health_timeout_ms: s.health_timeout_ms,
    health_rise: s.health_rise,
    health_fall: s.health_fall
  })
  return (
    <div className="panel">
      <h2>Health Check</h2>
      <fieldset disabled={readOnly} style={{ border: 0, padding: 0, margin: 0 }}>
        <div className="form">
          <label>
            Type
            <select value={v.health_type} onChange={set('health_type')}>
              <option value="tcp">tcp: connect through the tunnel</option>
              <option value="http">http: GET through the tunnel</option>
              <option value="agent">agent: agent reports</option>
              <option value="none">none: tunnel only</option>
            </select>
          </label>
          <label>
            HTTP path / expected status
            <div className="row" style={{ flexWrap: 'nowrap' }}>
              <input value={v.health_path} onChange={set('health_path')} disabled={v.health_type !== 'http'} style={{ flex: 2, minWidth: 0 }} />
              <input value={v.health_expect} onChange={set('health_expect')} disabled={v.health_type !== 'http'} style={{ flex: 1, minWidth: 0 }} />
            </div>
          </label>
          <label>
            Interval (ms)
            <input type="number" min={500} value={v.health_interval_ms} onChange={set('health_interval_ms')} />
          </label>
          <label>
            Timeout (ms)
            <input type="number" min={100} value={v.health_timeout_ms} onChange={set('health_timeout_ms')} />
          </label>
          <label>
            Healthy after (successes)
            <input type="number" min={1} value={v.health_rise} onChange={set('health_rise')} />
          </label>
          <label>
            Unhealthy after (failures)
            <input type="number" min={1} value={v.health_fall} onChange={set('health_fall')} />
          </label>
        </div>
        {v.health_type === 'none' && <p className="notice">With “none”, an instance counts as healthy whenever its tunnel is up.</p>}
        {!readOnly && (
          <div className="row end" style={{ marginTop: 12 }}>
            <button className="primary" onClick={() => run(() => patch(`/tlb_api/v1/services/${enc(s.id)}`, v), 'Health check saved', onSaved)}>
              Save
            </button>
          </div>
        )}
      </fieldset>
    </div>
  )
}

function GrantForm({ clients, onClose, onSave }: { clients: Client[]; onClose: () => void; onSave: (client: string, weight: number, maxConns: number) => void }) {
  const [client, setClient] = useState(clients[0]?.id ?? '')
  const [weight, setWeight] = useState(0)
  const [maxConns, setMaxConns] = useState(0)
  return (
    <Modal
      title="Grant A Client"
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!client} onClick={() => onSave(client, weight, maxConns)}>
            Grant
          </button>
        </>
      }
    >
      {clients.length === 0 ? (
        <p>Every client is already granted.</p>
      ) : (
        <div className="form">
          <label className="full">
            Client
            <select value={client} onChange={(e) => setClient(e.target.value)}>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.status})
                </option>
              ))}
            </select>
          </label>
          <label>
            Weight
            <input type="number" min={0} max={1000} value={weight} onChange={(e) => setWeight(Number(e.target.value))} />
            <span className="help">0 = the weight the agent asks for (default 1); 1..1000 overrides it</span>
          </label>
          <label>
            Max connections
            <input type="number" min={0} value={maxConns} onChange={(e) => setMaxConns(Number(e.target.value))} title="0 = no limit" />
          </label>
        </div>
      )}
    </Modal>
  )
}
