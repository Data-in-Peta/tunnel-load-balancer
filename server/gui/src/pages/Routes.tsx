// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { del, enc, patch, post, type Protocol, type Route, type Service } from '../api'
import { Badge, Confirm, CopyAddr, Empty, IconBtn, Modal, PageHead, useAction, useCan, usePoll } from '../components/ui'

let publicHost = ''
/** setPublicHost: the server's public name (status public_host), used for the addresses users reach. */
export const setPublicHost = (h: string) => (publicHost = h)
export const host = () => publicHost || location.hostname

/** How users reach an endpoint. */
export function endpointLink(r: { listener: string; port: number }, svc?: string) {
  const h = host()
  switch (r.listener) {
    case 'http':
      return `http://${h}:${r.port}/`
    case 'https':
      return `https://${h}:${r.port}/`
    case 'ssh':
      return `ssh -J USER@${h}:${r.port} you@${svc ?? 'service'}`
    default:
      return `${h}:${r.port}`
  }
}

/** The URL to open an endpoint in a browser (http/https only). */
export function endpointHref(r: { listener: string; port: number }): string | undefined {
  return r.listener === 'http' || r.listener === 'https' ? endpointLink(r) : undefined
}

export function PortState({ r }: { r: Route }) {
  const st = r.status
  if (!r.enabled) return <Badge kind="neutral">disabled</Badge>
  if (!st || st.state === 'off') return <Badge kind="neutral">not open</Badge>
  if (st.state === 'listening') return <Badge kind="good">listening</Badge>
  return (
    <span title={st.error}>
      <Badge kind="bad">cannot open</Badge>
      {st.error && <div className="help">{st.error}</div>}
    </span>
  )
}

export default function RoutesPage() {
  const { data, error, reload } = usePoll<Route[]>('/tlb_api/v1/routes', 10000)
  const services = usePoll<Service[]>('/tlb_api/v1/services', 30000).data ?? []
  const protocols = usePoll<Protocol[]>('/tlb_api/v1/protocols', 3600000).data ?? []
  const admin = useCan('admin')
  const run = useAction()
  const [adding, setAdding] = useState(false)
  const [deleting, setDeleting] = useState<Route | null>(null)
  const [editing, setEditing] = useState<Route | null>(null)
  const nav = useNavigate()
  const label = (p: string) => protocols.find((x) => x.name === p)?.label ?? p
  const rows = [...(data ?? [])].sort((a, b) => a.port - b.port)

  return (
    <div className="stack">
      <PageHead title="Public Ports">
        {admin && (
          <button className="primary" onClick={() => setAdding(true)} disabled={services.length === 0}>
            Add public port
          </button>
        )}
      </PageHead>
      {error && <div className="error">{error}</div>}
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Port</th>
              <th>Protocol</th>
              <th>Service</th>
              <th>Reach it with</th>
              <th>State</th>
              <th>Enabled</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td className="mono">
                  <b>{r.port}</b>
                </td>
                <td>
                  {label(r.protocol)}
                  {r.listener === 'https' && <div className="help">{r.tls_cert_file ? 'certificate file' : 'server CA certificate'}</div>}
                  {r.listener === 'ssh' && <div className="help">jump host with gateway login</div>}
                </td>
                <td>{r.service}</td>
                <td>
                  <CopyAddr value={endpointLink(r, r.service)} href={endpointHref(r)} />
                </td>
                <td>
                  <PortState r={r} />
                </td>
                <td>
                  {admin ? (
                    <input type="checkbox" checked={r.enabled} aria-label="enabled" onChange={() => run(() => patch(`/tlb_api/v1/routes/${enc(r.id)}`, { enabled: !r.enabled }), 'Port updated', reload)} />
                  ) : r.enabled ? (
                    'yes'
                  ) : (
                    'no'
                  )}
                </td>
                <td>
                  <div className="row-icons">
                    <IconBtn icon="view" label={`View service ${r.service}`} onClick={() => nav(`/services/${r.service_id}`)} />
                    {admin && <IconBtn icon="edit" label={`Edit port ${r.port}`} onClick={() => setEditing(r)} />}
                    {admin && <IconBtn icon="trash" label={`Delete port ${r.port}`} onClick={() => setDeleting(r)} />}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <Empty>No public ports yet. Agents ask for them when they add a service; approve them under Requests.</Empty>}
      </div>
      {adding && <PortForm services={services} protocols={protocols} onClose={() => setAdding(false)} onSaved={reload} />}
      {editing && <PortForm route={editing} services={services} protocols={protocols} onClose={() => setEditing(null)} onSaved={reload} />}
      {deleting && (
        <Confirm
          title="Delete"
          danger
          text={`Close public port ${deleting.port} (${label(deleting.protocol)}) of ${deleting.service}? Open connections on it are dropped.`}
          onYes={() => run(() => del(`/tlb_api/v1/routes/${enc(deleting.id)}`), 'Port deleted', reload)}
          onClose={() => setDeleting(null)}
        />
      )}
    </div>
  )
}

export function ProtocolSelect({ protocols, value, onChange }: { protocols: Protocol[]; value: string; onChange: (v: string) => void }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="" disabled>
        Protocol…
      </option>
      {protocols.map((p) => (
        <option key={p.name} value={p.name} disabled={!p.supported} title={p.note}>
          {p.label}
          {p.supported ? '' : ` (not supported: ${p.note})`}
        </option>
      ))}
    </select>
  )
}

function PortForm({ route, services, protocols, onClose, onSaved }: { route?: Route; services: Service[]; protocols: Protocol[]; onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [service, setService] = useState(route?.service ?? services[0]?.name ?? '')
  const [protocol, setProtocol] = useState(route?.protocol ?? '')
  const [port, setPort] = useState(route ? String(route.port) : '')
  const [cert, setCert] = useState(route?.tls_cert_file ?? '')
  const [key, setKey] = useState(route?.tls_key_file ?? '')
  const p = protocols.find((x) => x.name === protocol)
  const ok = service && p?.supported && /^\d{1,5}$/.test(port) && Number(port) > 0 && Number(port) < 65536 && !cert === !key
  const body = { service, protocol, port: Number(port), tls_cert_file: cert, tls_key_file: key }
  const save = () =>
    run(
      () => (route ? patch(`/tlb_api/v1/routes/${enc(route.id)}`, body) : post('/tlb_api/v1/routes', body)),
      route ? `Port ${port} saved` : `Port ${port} opened`,
      () => (onSaved(), onClose())
    )
  return (
    <Modal
      title={route ? `Edit public port ${route.port}` : 'Add a public port'}
      sub={route ? `${route.service} · a new port or protocol takes effect at once; the old port stops accepting connections` : undefined}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" onClick={save} disabled={!ok}>
            {route ? 'Save' : 'Add'}
          </button>
        </>
      }
    >
      <div className="form">
        <label className="full">
          Service
          <select value={service} onChange={(e) => setService(e.target.value)} disabled={!!route}>
            {services.map((s) => (
              <option key={s.id}>{s.name}</option>
            ))}
          </select>
        </label>
        <label>
          Protocol
          <ProtocolSelect protocols={protocols} value={protocol} onChange={setProtocol} />
          {p?.note && <span className="help">{p.note}</span>}
        </label>
        <label>
          Public port
          <input value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder={p?.default_port ? String(p.default_port) : 'port'} />
        </label>
        {p?.kind === 'https' && (
          <>
            <label>
              Certificate file (optional)
              <input value={cert} onChange={(e) => setCert(e.target.value)} placeholder="/etc/tunnellb/certs/app.crt" />
            </label>
            <label>
              Key file
              <input value={key} onChange={(e) => setKey(e.target.value)} placeholder="/etc/tunnellb/certs/app.key" />
            </label>
            <span className="help full">Without files the server's own CA issues the certificate (browsers will warn).</span>
          </>
        )}
        {p?.kind === 'ssh' && <span className="help full">Set the gateway login on the service's page (or let the agent set it).</span>}
      </div>
    </Modal>
  )
}
