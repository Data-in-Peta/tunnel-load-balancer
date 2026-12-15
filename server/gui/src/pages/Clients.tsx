// Organization: Data in Peta
// Author: Arpana Shrivastva

import { Fragment, useState } from 'react'
import { ago, bytes, del, enc, patch, post, when, type Client, type Status } from '../api'
import { Badge, Confirm, Copy, Empty, IconBtn, Modal, PageHead, StatusBadge, useAction, useCan, usePoll } from '../components/ui'

export default function Clients() {
  const { data, error, reload } = usePoll<Client[]>('/tlb_api/v1/clients')
  const status = usePoll<Status>('/tlb_api/v1/status', 60000).data
  const admin = useCan('admin')
  const operator = useCan('operator')
  const run = useAction()
  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState<Client | null>(null)
  const [token, setToken] = useState<{ client: string; token: string; expires_at: number } | null>(null)
  const [confirm, setConfirm] = useState<{ c: Client; action: string } | null>(null)
  const [open, setOpen] = useState<string | null>(null)

  const enroll = (c: Client) =>
    run(async () => setToken(await post('/tlb_api/v1/enrollments', { client: c.name, ttl: '30m' })), undefined, reload)
  const action = (c: Client, a: string) =>
    a === 'delete'
      ? run(() => del(`/tlb_api/v1/clients/${enc(c.id)}`), `Client ${c.name} deleted`, reload)
      : run(() => post(`/tlb_api/v1/clients/${enc(c.id)}/${a}`), `Client ${c.name}: ${a}`, reload)

  const server = status?.public_names?.[0] ?? location.hostname
  const port = status?.tunnel_listen?.split(':').pop() ?? '7443'

  return (
    <div className="stack">
      <PageHead title="Clients">
        {admin && (
          <button className="primary" onClick={() => setCreating(true)}>
            New client
          </button>
        )}
      </PageHead>
      {error && <div className="error">{error}</div>}
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Client (name / ID)</th>
              <th>Status</th>
              <th>Tunnel</th>
              <th>Peer</th>
              <th className="num">RTT</th>
              <th className="num">Traffic</th>
              <th>Agent</th>
              <th>Last seen</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((c) => (
              <Fragment key={c.id}>
                <tr className="click" onClick={() => setOpen(open === c.id ? null : c.id)}>
                  <td>
                    <span className="ident">
                      <span className="name">{c.name}</span>
                      <span className="id">{c.id}</span>
                    </span>
                    <div className="help">{c.platform || c.os || '—'}</div>
                  </td>
                  <td>
                    <StatusBadge status={c.status} /> {c.draining && <Badge kind="warn">draining</Badge>}
                  </td>
                  <td>
                    {c.online ? (
                      <>
                        <Badge kind="good">online</Badge>{' '}
                        <span className="help">
                          {c.tunnel?.transport} · {c.tunnel?.data_mode}
                        </span>
                      </>
                    ) : (
                      <Badge kind="neutral">offline</Badge>
                    )}
                  </td>
                  <td className="mono">{c.tunnel?.peer ?? c.last_peer ?? '—'}</td>
                  <td className="num">{c.tunnel ? `${c.tunnel.rtt_ms.toFixed(1)} ms` : '—'}</td>
                  <td className="num">{c.tunnel ? bytes(c.tunnel.bytes_in + c.tunnel.bytes_out) : '—'}</td>
                  <td>{c.agent_version || '—'}</td>
                  <td>{c.online ? 'now' : ago(c.last_seen)}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="row end">
                      {operator && c.status !== 'disabled' && (
                        <button className="small" title="Create a one-time enrollment token for this client's agent" onClick={() => enroll(c)}>
                          {c.status === 'pending' ? 'Enroll' : 'Re-enroll'}
                        </button>
                      )}
                      {operator && c.status === 'active' && (
                        <button
                          className="small"
                          title={
                            c.draining
                              ? 'Send new connections to this client again'
                              : 'Stop sending new connections to this client (all its services); open connections finish normally. Use before maintenance.'
                          }
                          onClick={() => action(c, c.draining ? 'undrain' : 'drain')}
                        >
                          {c.draining ? 'Undrain' : 'Drain'}
                        </button>
                      )}
                      <span className="row-icons">
                        <IconBtn icon="view" label={open === c.id ? `Hide ${c.name} details` : `View ${c.name}`} onClick={() => setOpen(open === c.id ? null : c.id)} />
                        {admin && <IconBtn icon="edit" label={`Edit ${c.name} policy`} onClick={() => setEditing(c)} />}
                      </span>
                    </div>
                  </td>
                </tr>
                {open === c.id && (
                  <tr>
                    <td colSpan={9} style={{ background: 'var(--panel-2)' }}>
                      <div className="grid cols-3" style={{ padding: '6px 0' }}>
                        <div>
                          <h3>Identity</h3>
                          <div className="mono">{c.id}</div>
                          <div className="help">created {when(c.created_at)}</div>
                          <div className="help">certificate until {when(c.cert_not_after)}</div>
                        </div>
                        <div>
                          <h3>Policy</h3>
                          <div>modes: {(c.allowed_modes ?? []).join(', ')}</div>
                          <div>bandwidth: {c.bandwidth_bps ? `${bytes(c.bandwidth_bps)}/s` : 'unlimited'}</div>
                          <div>max streams: {c.max_streams || 'server default'}</div>
                          <div>auto-approve ports: {c.auto_ports || 'none (always ask)'}</div>
                          <div>tags: {Object.entries(c.tags).map(([k, v]) => `${k}=${v}`).join(', ') || '—'}</div>
                        </div>
                        <div>
                          <h3>Host</h3>
                          <div>{c.tunnel?.hostname || c.hostname || '—'}</div>
                          <div className="help">
                            {c.os}/{c.arch}
                          </div>
                          {admin && (
                            <div className="row" style={{ marginTop: 10 }}>
                              <button className="small" onClick={() => setEditing(c)}>
                                Edit policy
                              </button>
                              {c.status === 'disabled' ? (
                                <button className="small" onClick={() => action(c, 'enable')}>
                                  Enable
                                </button>
                              ) : (
                                <button className="small" onClick={() => setConfirm({ c, action: 'disable' })}>
                                  Disable
                                </button>
                              )}
                              {c.status !== 'revoked' && (
                                <button className="small danger" onClick={() => setConfirm({ c, action: 'revoke' })}>
                                  Revoke
                                </button>
                              )}
                              <button className="small danger" onClick={() => setConfirm({ c, action: 'delete' })}>
                                Delete
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <Empty>No clients yet. Create one, then enroll its agent with the one-time token.</Empty>}
      </div>

      {creating && <ClientForm onClose={() => setCreating(false)} onSaved={reload} />}
      {editing && <ClientForm client={editing} onClose={() => setEditing(null)} onSaved={reload} />}
      {confirm && (
        <Confirm
          title={confirm.action[0].toUpperCase() + confirm.action.slice(1)}
          danger
          text={
            confirm.action === 'revoke'
              ? `Revoke ${confirm.c.name}? Its certificates stop working at once and its tunnel is closed. It can only come back with a new enrollment token.`
              : confirm.action === 'delete'
                ? `Delete ${confirm.c.name}? Its certificates are revoked and its grants removed.`
                : `Disable ${confirm.c.name}? Its tunnel is closed until it is enabled again.`
          }
          onYes={() => action(confirm.c, confirm.action)}
          onClose={() => setConfirm(null)}
        />
      )}
      {token && (
        <Modal title={`Enrollment token for ${token.client}`} onClose={() => setToken(null)} actions={<button onClick={() => setToken(null)}>Done</button>}>
          <p className="help">Single use, valid until {when(token.expires_at)}. It is shown only now.</p>
          <div className="token">{token.token}</div>
          <div className="row" style={{ marginTop: 8 }}>
            <Copy text={token.token} />
          </div>
          <h3 style={{ marginTop: 16 }}>On the service host</h3>
          <div className="token">
            tunnellb-agent enroll -server {server}:{port} -token {token.token}
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <Copy text={`tunnellb-agent enroll -server ${server}:${port} -token ${token.token}`} />
          </div>
        </Modal>
      )}
    </div>
  )
}

function ClientForm({ client, onClose, onSaved }: { client?: Client; onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [name, setName] = useState(client?.name ?? '')
  const [platform, setPlatform] = useState(client?.platform ?? 'linux')
  const [modes, setModes] = useState<string[]>(client?.allowed_modes ?? ['encrypt'])
  const [bw, setBw] = useState(client ? String(client.bandwidth_bps / 1e6 || '') : '')
  const [streams, setStreams] = useState(client?.max_streams ? String(client.max_streams) : '')
  const [auto, setAuto] = useState(client?.auto_ports ?? '')
  const toggle = (m: string) => setModes((x) => (x.includes(m) ? x.filter((y) => y !== m) : [...x, m]))
  const save = () => {
    const body = {
      name,
      platform,
      allowed_modes: modes,
      bandwidth_bps: Math.round(Number(bw || 0) * 1e6),
      max_streams: Number(streams || 0),
      auto_ports: auto.trim()
    }
    run(
      () => (client ? patch(`/tlb_api/v1/clients/${enc(client.id)}`, body) : post('/tlb_api/v1/clients', body)),
      client ? 'Client updated' : `Client ${name} created`,
      () => (onSaved(), onClose())
    )
  }
  return (
    <Modal
      title={client ? `Edit ${client.name}` : 'New client'}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" onClick={save} disabled={!name || modes.length === 0}>
            Save
          </button>
        </>
      }
    >
      <div className="form">
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="branch-a" />
        </label>
        <label>
          Platform
          <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
            <option value="ios">iOS</option>
          </select>
        </label>
        <div className="full">
          <label>Allowed data modes</label>
          <div className="row" style={{ marginTop: 6 }}>
            {['encrypt', 'none'].map((m) => (
              <label key={m} className="check">
                <input type="checkbox" checked={modes.includes(m)} onChange={() => toggle(m)} />
                {m === 'none' ? 'none (unencrypted data; needs plain_listen)' : 'encrypt'}
              </label>
            ))}
          </div>
        </div>
        <label>
          Bandwidth limit (MB/s)
          <input value={bw} onChange={(e) => setBw(e.target.value)} placeholder="unlimited" inputMode="decimal" />
        </label>
        <label>
          Max concurrent streams
          <input value={streams} onChange={(e) => setStreams(e.target.value)} placeholder="server default" inputMode="numeric" />
        </label>
        <label className="full">
          Auto-approve public ports
          <input className="mono" value={auto} onChange={(e) => setAuto(e.target.value.replace(/[^0-9,*\- ]/g, ''))} placeholder="always ask (e.g. 10000-10999,2222 or * for any)" />
          <span className="help">Services this client's agent defines on these ports open without a request under Requests.</span>
        </label>
      </div>
    </Modal>
  )
}
