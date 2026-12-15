// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { del, enc, post, when, type JoinRequest, type Protocol, type ServiceRequest } from '../api'
import { Badge, Confirm, Empty, Ident, Modal, PageHead, TokenDialog, useAction, useCan, usePoll } from '../components/ui'

export default function Requests() {
  const [filter, setFilter] = useState<'pending' | ''>('pending')
  const { data, error, reload } = usePoll<ServiceRequest[]>(`/tlb_api/v1/requests${filter ? '?status=' + filter : ''}`, 5000)
  const protocols = usePoll<Protocol[]>('/tlb_api/v1/protocols', 3600000).data ?? []
  const admin = useCan('admin')
  const run = useAction()
  const [rejecting, setRejecting] = useState<ServiceRequest | null>(null)
  const [forgetting, setForgetting] = useState<ServiceRequest | null>(null)
  const [shown, setShown] = useState<{ token: string; service: string; client: string } | null>(null)
  const approve = (q: ServiceRequest) =>
    run(
      async () => {
        const r = await post<{ service_token?: string; token_auto?: boolean }>(`/tlb_api/v1/requests/${enc(q.id)}/approve`)
        if (r.service_token && !r.token_auto) setShown({ token: r.service_token, service: q.service_name, client: q.client_name || q.client_id })
      },
      `${q.service_name} approved; its service token goes to the agent automatically`,
      reload
    )
  const label = (p: string) => protocols.find((x) => x.name === p)?.label ?? p

  return (
    <div className="stack">
      <PageHead title="Requests">
        <select value={filter} onChange={(e) => setFilter(e.target.value as 'pending' | '')} aria-label="Show">
          <option value="pending">Waiting for approval</option>
          <option value="">All requests</option>
        </select>
      </PageHead>
      {error && <div className="error">{error}</div>}
      <div className="stack req-cols">
        <div className="stack req-col">
          <JoinRequests filter={filter} />
        </div>
        <div className="stack req-col">
      <h2 style={{ margin: '8px 0 0' }}>Services And Ports</h2>
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Client</th>
              <th>Asks for</th>
              <th>Public ports</th>
              <th>Local target</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((q) => (
              <tr key={q.id}>
                <td>
                  <Ident name={q.client_name} id={q.client_id} />
                  <div className="help">{when(q.updated_at)}</div>
                </td>
                <td>
                  {q.kind === 'ports' ? (
                    <>
                      Change ports of <b>{q.service_name}</b>
                      <div className="help">now {q.current?.length ? q.current.map((p) => `${label(p.protocol)} :${p.port}`).join(', ') : 'none'}</div>
                    </>
                  ) : q.kind === 'service' ? (
                    <>
                      New service <b>{q.service_name}</b>
                    </>
                  ) : (
                    <>
                      Join <b>{q.service_name}</b>
                    </>
                  )}
                  {q.ssh_user && <div className="help">SSH gateway user: {q.ssh_user}</div>}
                </td>
                <td>
                  <div className="row" style={{ gap: 4 }}>
                    {q.ports.map((p) => (
                      <span key={p.port} className="chip mono">
                        {label(p.protocol)} :{p.port}
                      </span>
                    ))}
                  </div>
                  {q.problem && <div className="help bad-text">{q.problem}</div>}
                </td>
                <td className="mono">{q.target}</td>
                <td>
                  {q.status === 'pending' ? <Badge kind="warn">waiting</Badge> : q.status === 'approved' ? <Badge kind="good">approved</Badge> : <Badge kind="bad">rejected</Badge>}
                  {q.detail && <div className="help">{q.detail}</div>}
                </td>
                <td>
                  {admin && (
                    <div className="row end" style={{ flexWrap: 'nowrap' }}>
                      {q.status === 'pending' && (
                        <>
                          <button className="small primary" disabled={!!q.problem} title={q.problem} onClick={() => approve(q)}>
                            Approve
                          </button>
                          <button className="small danger" onClick={() => setRejecting(q)}>
                            Reject
                          </button>
                        </>
                      )}
                      {q.status !== 'pending' && (
                        <button className="small" title="Forget it; the agent's next registration asks again" onClick={() => setForgetting(q)}>
                          Forget
                        </button>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <Empty>{filter ? 'Nothing is waiting for approval.' : 'No requests yet.'}</Empty>}
      </div>
        </div>
      </div>
      {shown && <TokenDialog token={shown.token} service={shown.service} client={shown.client} onClose={() => setShown(null)} />}
      {rejecting && <RejectForm q={rejecting} onClose={() => setRejecting(null)} onDone={reload} />}
      {forgetting && (
        <Confirm
          title="Forget Request"
          text={`Forget this request from ${forgetting.client_name}? If the agent still offers ${forgetting.service_name}, it asks again.`}
          onYes={() => run(() => del(`/tlb_api/v1/requests/${enc(forgetting.id)}`), 'Request forgotten', reload)}
          onClose={() => setForgetting(null)}
        />
      )}
    </div>
  )
}

function RejectForm({ q, onClose, onDone }: { q: ServiceRequest; onClose: () => void; onDone: () => void }) {
  const run = useAction()
  const [reason, setReason] = useState('')
  return (
    <Modal
      title={`Reject ${q.service_name}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="danger" onClick={() => run(() => post(`/tlb_api/v1/requests/${enc(q.id)}/reject`, { reason }), 'Rejected', () => (onDone(), onClose()))}>
            Reject
          </button>
        </>
      }
    >
      <label className="full">
        Reason shown at the agent (optional)
        <input value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} placeholder="e.g. use port 10443 instead" />
      </label>
    </Modal>
  )
}

/** JoinRequests: agents asking to join this server without a token. */
function JoinRequests({ filter }: { filter: 'pending' | '' }) {
  const { data, reload } = usePoll<JoinRequest[]>(`/tlb_api/v1/join-requests${filter ? '?status=' + filter : ''}`, 5000)
  const admin = useCan('admin')
  const run = useAction()
  const [approving, setApproving] = useState<JoinRequest | null>(null)
  const [rejecting, setRejecting] = useState<JoinRequest | null>(null)
  return (
    <>
      <h2 style={{ margin: '8px 0 0' }}>Agents Asking To Join</h2>
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Machine</th>
              <th>From</th>
              <th>Pairing code</th>
              <th>Status</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((j) => (
              <tr key={j.id}>
                <td>
                  <b>{j.hostname || '(no host name)'}</b>
                  <div className="help">
                    {j.os}/{j.arch} · asked {when(j.created_at)}
                  </div>
                </td>
                <td className="mono">{j.peer}</td>
                <td>
                  <b className="mono" style={{ fontSize: '1.1em', letterSpacing: '.08em' }}>
                    {j.code}
                  </b>
                </td>
                <td>
                  {j.status === 'pending' ? (
                    <Badge kind="warn">waiting</Badge>
                  ) : j.status === 'approved' ? (
                    <Badge kind="good">approved{j.client_name ? ` as ${j.client_name}` : ''}</Badge>
                  ) : (
                    <Badge kind="bad">rejected</Badge>
                  )}
                  {j.detail && <div className="help">{j.detail}</div>}
                </td>
                <td>
                  {admin && (
                    <div className="row end" style={{ flexWrap: 'nowrap' }}>
                      {j.status === 'pending' && (
                        <>
                          <button className="small primary" onClick={() => setApproving(j)}>
                            Approve
                          </button>
                          <button className="small danger" onClick={() => setRejecting(j)}>
                            Reject
                          </button>
                        </>
                      )}
                      {j.status !== 'pending' && (
                        <button className="small" title="Forget it" onClick={() => run(() => del(`/tlb_api/v1/join-requests/${enc(j.id)}`), 'Request forgotten', reload)}>
                          Forget
                        </button>
                      )}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {data?.length === 0 && <Empty>{filter ? 'No agent is waiting to join.' : 'No agent has asked to join.'}</Empty>}
      </div>
      {approving && <ApproveJoin j={approving} onClose={() => setApproving(null)} onDone={reload} />}
      {rejecting && (
        <RejectJoin
          j={rejecting}
          onClose={() => setRejecting(null)}
          onDone={reload}
        />
      )}
    </>
  )
}

function ApproveJoin({ j, onClose, onDone }: { j: JoinRequest; onClose: () => void; onDone: () => void }) {
  const run = useAction()
  const [name, setName] = useState(j.suggested_name)
  const [replace, setReplace] = useState(false)
  const [autoPorts, setAutoPorts] = useState('')
  const [checked, setChecked] = useState(false)
  const nameOK = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(name)
  const sameName = name === j.suggested_name && j.exists
  return (
    <Modal
      title={`Approve ${j.hostname || 'agent'}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button
            className="primary"
            disabled={!nameOK || !checked}
            onClick={() =>
              run(
                () => post(`/tlb_api/v1/join-requests/${enc(j.id)}/approve`, { name, replace, auto_ports: autoPorts }),
                `${name} approved; the agent connects within seconds`,
                () => (onDone(), onClose())
              )
            }
          >
            Approve
          </button>
        </>
      }
    >
      <div className="form">
        <label className="full">
          <span>
            Pairing code <b className="mono" style={{ fontSize: '1.2em', letterSpacing: '.08em' }}>{j.code}</b>
          </span>
          <span className="row" style={{ gap: 8 }}>
            <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} style={{ width: 'auto' }} />
            The agent on {j.hostname || 'that machine'} shows the same code
          </span>
        </label>
        <label>
          Client name
          <input value={name} onChange={(e) => setName(e.target.value)} />
          <span className="help">How this agent appears on this server.</span>
        </label>
        <label>
          Auto-approve ports (optional)
          <input value={autoPorts} onChange={(e) => setAutoPorts(e.target.value)} placeholder="e.g. 10000-10999" className="mono" />
          <span className="help">Ports its services may open without asking.</span>
        </label>
        {(sameName || replace) && (
          <label className="full">
            <span className="row" style={{ gap: 8 }}>
              <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} style={{ width: 'auto' }} />
              A client named {name} exists: give it this machine's new identity (its old certificate stops working)
            </span>
          </label>
        )}
      </div>
    </Modal>
  )
}

function RejectJoin({ j, onClose, onDone }: { j: JoinRequest; onClose: () => void; onDone: () => void }) {
  const run = useAction()
  const [reason, setReason] = useState('')
  return (
    <Modal
      title={`Reject ${j.hostname || 'agent'}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="danger" onClick={() => run(() => post(`/tlb_api/v1/join-requests/${enc(j.id)}/reject`, { reason }), 'Rejected', () => (onDone(), onClose()))}>
            Reject
          </button>
        </>
      }
    >
      <label className="full">
        Reason shown at the agent (optional)
        <input value={reason} maxLength={200} onChange={(e) => setReason(e.target.value)} placeholder="e.g. unknown machine" />
      </label>
    </Modal>
  )
}
