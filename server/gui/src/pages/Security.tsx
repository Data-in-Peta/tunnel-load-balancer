// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useMemo, useState } from 'react'
import { del, enc, post, when, type AuditEvent, type Client, type Enrollment, type IPRule, type Status } from '../api'
import { Badge, Empty, Modal, PageHead, Stat, StatusBadge, useAction, useCan, usePoll } from '../components/ui'

export default function Security() {
  const operator = useCan('operator')
  const admin = useCan('admin')
  const run = useAction()
  const status = usePoll<Status>('/tlb_api/v1/status').data
  const clients = usePoll<Client[]>('/tlb_api/v1/clients', 15000).data ?? []
  const enrollments = usePoll<Enrollment[]>(operator ? '/tlb_api/v1/enrollments' : null, 15000)
  const rules = usePoll<IPRule[]>('/tlb_api/v1/ip-rules', 30000)
  const [since, setSince] = useState('24h')
  const audit = usePoll<AuditEvent[]>(operator ? `/tlb_api/v1/audit?since=${since}&limit=500` : null, 15000).data ?? []
  const [filter, setFilter] = useState('')
  const [onlyDenied, setOnlyDenied] = useState(false)
  const [addingRule, setAddingRule] = useState(false)
  const name = (id: string) => clients.find((c) => c.id === id)?.name ?? id
  const blocked = clients.filter((c) => c.status === 'revoked' || c.status === 'disabled')
  const pending = (enrollments.data ?? []).filter((e) => e.uses < e.max_uses && e.expires_at > Date.now() / 1000)
  const shown = useMemo(
    () => audit.filter((e) => (!onlyDenied || e.result !== 'ok') && (!filter || `${e.actor} ${e.action} ${e.object_id} ${e.source_ip} ${e.detail}`.toLowerCase().includes(filter.toLowerCase()))),
    [audit, filter, onlyDenied]
  )

  return (
    <div className="stack">
      <PageHead title="Security" />
      <div className="grid cols-4">
        <Stat label="Failed authentications" value={status?.auth_failures ?? '—'} hint="since server start" />
        <Stat label="Open enrollment tokens" value={operator ? pending.length : '—'} hint="unused and unexpired" />
        <Stat label="Revoked / disabled clients" value={blocked.length} />
        <Stat label="CA fingerprint" value={<span className="mono" style={{ fontSize: 12, wordBreak: 'break-all', fontWeight: 500 }}>{status?.ca_pin ?? '—'}</span>} hint="pinned by every enrollment token" />
      </div>

      <div className="grid cols-2">
        {operator && (
          <div className="panel table-wrap">
            <h2>Open enrollment tokens</h2>
            <table>
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Created by</th>
                  <th>Expires</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {pending.map((e) => (
                  <tr key={e.id}>
                    <td>{name(e.client_id)}</td>
                    <td>{e.created_by}</td>
                    <td>{when(e.expires_at)}</td>
                    <td>
                      <button className="small danger" onClick={() => run(() => del(`/tlb_api/v1/enrollments/${enc(e.id)}`), 'Token withdrawn', enrollments.reload)}>
                        Withdraw
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {pending.length === 0 && <Empty>No open tokens.</Empty>}
          </div>
        )}
        <div className="panel table-wrap">
          <h2>Revoked and disabled clients</h2>
          <table>
            <tbody>
              {blocked.map((c) => (
                <tr key={c.id}>
                  <td>{c.name}</td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                  <td className="help">last seen {when(c.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {blocked.length === 0 && <Empty>None.</Empty>}
        </div>
      </div>

      <div className="panel table-wrap">
        <div className="between">
          <h2>IP access rules</h2>
          {admin && (
            <button className="small" onClick={() => setAddingRule(true)}>
              Add rule
            </button>
          )}
        </div>
        <p className="help" style={{ marginTop: 0 }}>
          Deny rules always apply. Once a scope has an allow rule, only allowed addresses reach it.
        </p>
        <table>
          <thead>
            <tr>
              <th>Scope</th>
              <th>Action</th>
              <th>Address</th>
              <th>Note</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rules.data?.map((r) => (
              <tr key={r.id}>
                <td>{r.scope}</td>
                <td>{r.action === 'allow' ? <Badge kind="good">allow</Badge> : <Badge kind="bad">deny</Badge>}</td>
                <td className="mono">{r.cidr}</td>
                <td>{r.note}</td>
                <td>
                  {admin && (
                    <button className="small danger" onClick={() => run(() => del(`/tlb_api/v1/ip-rules/${enc(r.id)}`), 'Rule removed', rules.reload)}>
                      Remove
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {rules.data?.length === 0 && <Empty>No rules: every address may connect.</Empty>}
      </div>

      {operator && (
        <div className="panel">
          <div className="between">
            <h2>Audit log</h2>
            <div className="row">
              <input placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter audit log" />
              <select value={since} onChange={(e) => setSince(e.target.value)} aria-label="Time range">
                <option value="1h">Last hour</option>
                <option value="24h">Last 24 hours</option>
                <option value="168h">Last 7 days</option>
                <option value="720h">Last 30 days</option>
              </select>
              <label className="check">
                <input type="checkbox" checked={onlyDenied} onChange={(e) => setOnlyDenied(e.target.checked)} />
                Denied only
              </label>
            </div>
          </div>
          <div className="table-wrap" style={{ maxHeight: 520, overflowY: 'auto' }}>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Object</th>
                  <th>Source</th>
                  <th>Result</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((e) => (
                  <tr key={e.id}>
                    <td style={{ whiteSpace: 'nowrap' }}>{when(e.ts)}</td>
                    <td>{e.actor}</td>
                    <td className="mono">{e.action}</td>
                    <td className="mono">{e.object_id}</td>
                    <td className="mono">{e.source_ip}</td>
                    <td>{e.result === 'ok' ? <Badge kind="good">ok</Badge> : <Badge kind="bad">{e.result}</Badge>}</td>
                    <td className="help">{e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length === 0 && <Empty>No events.</Empty>}
          </div>
        </div>
      )}
      {addingRule && <RuleForm onClose={() => setAddingRule(false)} onSaved={rules.reload} />}
    </div>
  )
}

function RuleForm({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [v, setV] = useState({ cidr: '', action: 'deny', scope: 'public', note: '' })
  return (
    <Modal
      title="Add IP rule"
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!v.cidr} onClick={() => run(() => post('/tlb_api/v1/ip-rules', v), 'Rule added', () => (onSaved(), onClose()))}>
            Add
          </button>
        </>
      }
    >
      <div className="form">
        <label>
          Address or CIDR
          <input value={v.cidr} onChange={(e) => setV({ ...v, cidr: e.target.value })} placeholder="203.0.113.0/24" />
        </label>
        <label>
          Action
          <select value={v.action} onChange={(e) => setV({ ...v, action: e.target.value })}>
            <option value="deny">deny</option>
            <option value="allow">allow</option>
          </select>
        </label>
        <label>
          Scope
          <select value={v.scope} onChange={(e) => setV({ ...v, scope: e.target.value })}>
            <option value="public">public: gateway listeners</option>
            <option value="tunnel">tunnel: agent connections</option>
            <option value="api">api: this management interface</option>
          </select>
        </label>
        <label>
          Note
          <input value={v.note} onChange={(e) => setV({ ...v, note: e.target.value })} />
        </label>
      </div>
    </Modal>
  )
}
