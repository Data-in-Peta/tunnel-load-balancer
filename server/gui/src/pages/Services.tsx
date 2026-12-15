// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ALGORITHMS, post, type Service } from '../api'
import { Badge, Empty, IconBtn, Modal, PageHead, useAction, useCan, usePoll } from '../components/ui'

export default function Services() {
  const { data, error, reload } = usePoll<Service[]>('/tlb_api/v1/services')
  const admin = useCan('admin')
  const [creating, setCreating] = useState(false)
  const nav = useNavigate()

  return (
    <div className="stack">
      <PageHead title="Services">
        {admin && (
          <button className="primary" onClick={() => setCreating(true)}>
            New service
          </button>
        )}
      </PageHead>
      {error && <div className="error">{error}</div>}
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Service</th>
              <th>Public ports</th>
              <th>Algorithm</th>
              <th>Health check</th>
              <th>Instances</th>
              <th className="num">Active</th>
              <th className="num">Total</th>
              <th className="num">Failures</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((s) => (
              <tr key={s.id} className="click" onClick={() => nav(`/services/${s.id}`)}>
                <td>
                  <Link to={`/services/${s.id}`} onClick={(e) => e.stopPropagation()}>
                    <b>{s.name}</b>
                  </Link>
                  <div className="help">
                    {s.protocol}
                    {!s.enabled && ' · disabled'}
                  </div>
                </td>
                <td>
                  {s.routes?.map((r) => (
                    <div key={r.id} className="mono">
                      {r.protocol || r.listener} :{r.port}
                      {!r.enabled && <span className="help"> (disabled)</span>}
                    </div>
                  )) ?? <span className="help">none</span>}
                </td>
                <td>{s.algorithm}</td>
                <td>
                  {s.health_type}
                  {s.health_type === 'http' && <span className="help"> {s.health_path}</span>}
                </td>
                <td>
                  {s.instances.length === 0 ? (
                    <Badge kind="neutral">none</Badge>
                  ) : (
                    <Badge kind={s.healthy_instances === s.instances.length ? 'good' : s.healthy_instances ? 'warn' : 'bad'}>
                      {s.healthy_instances}/{s.instances.length} healthy
                    </Badge>
                  )}
                </td>
                <td className="num">{s.active_connections}</td>
                <td className="num">{s.total_connections}</td>
                <td className="num">{s.failures + s.no_backend}</td>
                <td>
                  <div className="row-icons">
                    <IconBtn icon="view" label={`View ${s.name}`} onClick={() => nav(`/services/${s.id}`)} />
                    {admin && <IconBtn icon="edit" label={`Edit ${s.name} settings`} onClick={() => nav(`/services/${s.id}#settings`)} />}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <Empty>No services. Create one, grant clients, then add a route.</Empty>}
      </div>
      {creating && <NewService onClose={() => setCreating(false)} onSaved={reload} />}
    </div>
  )
}

function NewService({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const nav = useNavigate()
  const [name, setName] = useState('')
  const [protocol, setProtocol] = useState('http')
  const [algorithm, setAlgorithm] = useState('ip-port-modulo')
  const save = () =>
    run(
      async () => {
        const s = await post<Service>('/tlb_api/v1/services', { name, protocol, algorithm })
        onSaved()
        nav(`/services/${s.id}`)
      },
      `Service ${name} created`
    )
  return (
    <Modal
      title="New service"
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!name} onClick={save}>
            Create
          </button>
        </>
      }
    >
      <div className="form">
        <label className="full">
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="web" />
          <span className="help">Agents register under this name.</span>
        </label>
        <label>
          Protocol
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            <option value="http">HTTP (health check: HTTP GET)</option>
            <option value="tcp">TCP (health check: connect)</option>
          </select>
        </label>
        <label>
          Algorithm
          <select value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
            {ALGORITHMS.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
        </label>
      </div>
    </Modal>
  )
}
