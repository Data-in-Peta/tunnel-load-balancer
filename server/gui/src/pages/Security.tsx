// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { del, enc, post, when, type AuditEvent, type AuditSummary, type Client, type Enrollment, type IPRule, type Status } from '../api'
import { Badge, Empty, IconBtn, Modal, PageHead, RangeSelect, StatusBadge, TopOf, useAction, useCan, usePoll } from '../components/ui'
import { Donut, HBars, Kpi, SERIES, Widget } from '../components/Charts'
import { LineChart } from '../components/LineChart'

// Security dashboard: what the audit trail says (charts and the latest ten
// of each kind), plus the security state. The full trail is the Audit log
// page (Logs > Audit log).

const RANGE_KEY = 'tlb.security.range'
const RANGE_SECS: Record<string, number> = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000 }
const TOP = 10
const num = (v: number) => Math.round(v).toLocaleString()
const KIND_COLOR: Record<string, string> = { person: SERIES[0], automatic: SERIES[1], agent: SERIES[2] }
const KIND_LABEL: Record<string, string> = { person: 'People (GUI / API / CLI)', automatic: 'Automatic (policy approvals)', agent: 'Agents' }

function savedRange(): string {
  try {
    return localStorage.getItem(RANGE_KEY) || '24h'
  } catch {
    return '24h'
  }
}

/** Even x-axis with empty buckets filled. */
function axisOf(step: number, secs: number): number[] {
  const end = Math.floor(Date.now() / 1000 / step) * step
  const out: number[] = []
  for (let t = end - Math.floor(secs / step) * step + step; t <= end; t += step) out.push(t)
  return out
}

export default function Security() {
  const operator = useCan('operator')
  const admin = useCan('admin')
  const run = useAction()
  const [range, setRangeState] = useState(savedRange)
  const [nonce, setNonce] = useState(0)
  const setRange = (r: string) => {
    setRangeState(r)
    try {
      localStorage.setItem(RANGE_KEY, r)
    } catch {
      /* ignore */
    }
  }
  const status = usePoll<Status>('/tlb_api/v1/status').data
  const clients = usePoll<Client[]>('/tlb_api/v1/clients', 15000).data ?? []
  const enrollments = usePoll<Enrollment[]>(operator ? '/tlb_api/v1/enrollments' : null, 15000)
  const rules = usePoll<IPRule[]>('/tlb_api/v1/ip-rules', 30000)
  const sumQ = usePoll<AuditSummary>(operator ? `/tlb_api/v1/audit/summary?range=${range}&n=${nonce}` : null, 30000)
  const sum = sumQ.data
  const [addingRule, setAddingRule] = useState(false)
  const [allRules, setAllRules] = useState(false)

  const name = (id: string) => clients.find((c) => c.id === id)?.name ?? id
  const blocked = clients.filter((c) => c.status === 'revoked' || c.status === 'disabled')
  const pending = (enrollments.data ?? []).filter((e) => e.uses < e.max_uses && e.expires_at > Date.now() / 1000)

  const step = sum?.step ?? 300
  const axis = useMemo(() => axisOf(step, RANGE_SECS[range] ?? 86400), [step, range, sum])
  const byTs = useMemo(() => new Map((sum?.series ?? []).map((b) => [b.ts, b])), [sum])
  const ser = (f: (b: AuditSummary['series'][number]) => number) => axis.map((ts) => {
    const b = byTs.get(ts)
    return b ? f(b) : 0
  })
  const t = sum?.totals
  const ruleRows = rules.data ?? []

  return (
    <div className="stack">
      <PageHead title="Security">
        {operator && (
          <>
            <RangeSelect value={range} onChange={setRange} />
            <button className="small" onClick={() => setNonce((n) => n + 1)}>
              Refresh
            </button>
            <Link to="/audit">Open audit log</Link>
          </>
        )}
      </PageHead>
      {sumQ.error && <div className="panel mini-note">Audit summary unavailable: {sumQ.error}</div>}
      {sum?.truncated && <div className="panel mini-note">More events than one summary reads: the numbers cover the newest 500 000 events of this range.</div>}

      <div className="board">
        <Kpi label="Changes" value={t ? num(t.changes) : '—'} hint={`last ${range}`} spark={ser((b) => b.changes)} title="Configuration changes: clients, services, grants, requests, settings" />
        <Kpi
          label="Refused / Failed"
          value={t ? num(t.denied) : '—'}
          tone={t && t.denied ? 'bad' : undefined}
          hint={t ? (t.denied ? `${((t.denied / Math.max(1, t.events)) * 100).toFixed(2)} % of all events` : 'nothing refused') : ''}
          spark={ser((b) => b.denied)}
        />
        <Kpi label="Sign-ins" value={t ? num(t.logins) : '—'} hint={t ? (t.failed_logins ? `${num(t.failed_logins)} failed` : 'no failed sign-ins') : ''} tone={t && t.failed_logins ? 'warn' : undefined} spark={ser((b) => b.logins)} />
        <Kpi label="Agent Connects" value={t ? num(t.connects) : '—'} hint={t ? `${num(t.disconnects)} disconnects` : ''} spark={ser((b) => b.connects)} title="Agent tunnels opened (each reconnect counts)" />
        <Kpi label="Auth Failures" value={status?.auth_failures ?? '—'} hint="since server start" tone={status?.auth_failures ? 'warn' : undefined} />
        <Kpi label="Open Tokens" value={operator ? pending.length : '—'} hint={`${blocked.length} revoked / disabled`} title="Unused enrollment tokens; clients revoked or disabled" />

        {operator && (
          <>
            <LineChart
              className="w8"
              title="Changes, Sign-Ins And Refusals"
              sub={`per ${step >= 3600 ? `${step / 3600} h` : `${Math.round(step / 60)} min`}`}
              times={axis}
              series={[
                { name: 'Changes', color: 'var(--series-1)', values: ser((b) => b.changes) },
                { name: 'Sign-ins', color: 'var(--series-2)', values: ser((b) => b.logins) },
                { name: 'Refused / failed', color: 'var(--bad)', values: ser((b) => b.denied) }
              ]}
              format={num}
              height={210}
              integer
              emptyText="No audit events in this time range."
            />
            <Widget className="w4" title="Who Acted" sub={t ? `${num(t.events)} events · ${t.actors} actors` : undefined}>
              <Donut
                items={(sum?.by_actor_kind ?? []).map((g) => ({ key: g.key, label: KIND_LABEL[g.key] ?? g.key, value: g.count, color: KIND_COLOR[g.key] ?? 'var(--muted)' }))}
                format={num}
                centerSub="events"
              />
            </Widget>

            <Widget className="w4" title="What Was Changed" right={<Link to="/audit?kind=changes">All changes</Link>}>
              <HBars items={(sum?.by_change ?? []).map((g) => ({ key: g.key, value: g.count, hint: `${g.key}: ${num(g.count)}${g.denied ? ` (${num(g.denied)} refused)` : ''}` }))} format={num} empty="No changes in this time range." />
            </Widget>
            <Widget className="w4" title="Refused Actions" right={<Link to="/audit?result=denied">All refusals</Link>}>
              <HBars items={(sum?.by_denied_action ?? []).map((g) => ({ key: g.key, value: g.denied, color: 'var(--bad)' }))} format={num} empty="Nothing was refused." />
            </Widget>
            <Widget className="w4" title="Refused From" sub="source address">
              <HBars items={(sum?.by_denied_source ?? []).map((g) => ({ key: g.key, label: <span className="mono">{g.key}</span>, value: g.denied, color: 'var(--bad)' }))} format={num} empty="Nothing was refused." />
            </Widget>

            <LineChart
              className="w8"
              title="Agent Sessions"
              sub="tunnels opened and closed; spikes mean restarts or unstable links"
              times={axis}
              series={[
                { name: 'Connects', color: 'var(--series-1)', values: ser((b) => b.connects) },
                { name: 'Disconnects', color: 'var(--series-3)', values: ser((b) => b.disconnects) }
              ]}
              format={num}
              height={190}
              integer
              emptyText="No agent sessions in this time range."
            />
            <Widget className="w4" title="Agents Reconnecting Most" sub="tunnels opened">
              <HBars items={(sum?.by_reconnects ?? []).map((g) => ({ key: g.key, value: g.count }))} format={num} empty="No agent connected in this time range." />
            </Widget>

            <Widget className="w6" title="Latest Refusals" right={<Link to="/audit?result=denied">Audit log</Link>}>
              <EventTable rows={sum?.recent_denied ?? []} empty="Nothing was refused in this time range." />
            </Widget>
            <Widget className="w6" title="Latest Changes" right={<Link to="/audit?kind=changes">Audit log</Link>}>
              <EventTable rows={sum?.recent_changes ?? []} empty="No changes in this time range." />
            </Widget>
          </>
        )}

        {operator && (
          <Widget className="w4" title="Open Enrollment Tokens">
            <table>
              <tbody>
                {pending.slice(0, TOP).map((e) => (
                  <tr key={e.id}>
                    <td>{name(e.client_id)}</td>
                    <td className="help">expires {when(e.expires_at)}</td>
                    <td>
                      <span className="row-icons">
                        <IconBtn icon="trash" label={`Withdraw the enrollment token for ${name(e.client_id)}`} onClick={() => run(() => del(`/tlb_api/v1/enrollments/${enc(e.id)}`), 'Token withdrawn', enrollments.reload)} />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {pending.length === 0 ? <Empty>No open tokens.</Empty> : pending.length > TOP && <TopOf shown={TOP} total={pending.length} to="/clients" label="Clients" />}
          </Widget>
        )}
        <Widget className={operator ? 'w4' : 'w6'} title="Revoked And Disabled Clients">
          <table>
            <tbody>
              {blocked.slice(0, TOP).map((c) => (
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
          {blocked.length === 0 ? <Empty>None.</Empty> : blocked.length > TOP && <TopOf shown={TOP} total={blocked.length} to="/clients" label="All clients" />}
        </Widget>
        <Widget
          className={operator ? 'w4' : 'w6'}
          title="IP Access Rules"
          right={
            admin ? (
              <button className="small" onClick={() => setAddingRule(true)}>
                Add rule
              </button>
            ) : undefined
          }
        >
          <table>
            <tbody>
              {(allRules ? ruleRows : ruleRows.slice(0, TOP)).map((r) => (
                <tr key={r.id}>
                  <td>{r.scope}</td>
                  <td>{r.action === 'allow' ? <Badge kind="good">allow</Badge> : <Badge kind="bad">deny</Badge>}</td>
                  <td className="mono" title={r.note}>
                    {r.cidr}
                  </td>
                  <td>
                    {admin && (
                      <span className="row-icons">
                        <IconBtn icon="trash" label={`Remove rule ${r.cidr}`} onClick={() => run(() => del(`/tlb_api/v1/ip-rules/${enc(r.id)}`), 'Rule removed', rules.reload)} />
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rules.data?.length === 0 && <Empty>No rules: every address may connect.</Empty>}
          {ruleRows.length > TOP && (
            <button className="small" style={{ marginTop: 8 }} onClick={() => setAllRules(!allRules)}>
              {allRules ? `Show the first ${TOP}` : `Show all ${ruleRows.length}`}
            </button>
          )}
        </Widget>
        <div className="panel kpi w12">
          <div className="label">CA fingerprint</div>
          <div className="mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
            {status?.ca_pin ?? '—'}
          </div>
          <div className="hint">pinned by every enrollment token</div>
        </div>
      </div>
      {addingRule && <RuleForm onClose={() => setAddingRule(false)} onSaved={rules.reload} />}
    </div>
  )
}

function EventTable({ rows, empty }: { rows: AuditEvent[]; empty: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Actor</th>
            <th>Action</th>
            <th>Source</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((e, i) => (
            <tr key={`${e.ts}-${i}`} title={e.detail}>
              <td style={{ whiteSpace: 'nowrap' }}>{when(e.ts)}</td>
              <td>{e.actor}</td>
              <td className="mono">
                {e.action}
                {e.object_id && <div className="help">{e.object_id}</div>}
              </td>
              <td className="mono">{e.source_ip}</td>
              <td>{e.result === 'ok' ? <Badge kind="good">ok</Badge> : <Badge kind="bad">{e.result}</Badge>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function RuleForm({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [v, setV] = useState({ cidr: '', action: 'deny', scope: 'public', note: '' })
  return (
    <Modal
      title="Add IP Rule"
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
