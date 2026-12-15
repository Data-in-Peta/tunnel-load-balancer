// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { bytes, enc, type Service } from '../api'
import { Badge, Empty, PageHead, RangeSelect, Stat, useCan, usePoll } from '../components/ui'

interface Tx {
  ts_ms: number
  kind: string
  service: string
  host: string
  method: string
  path: string
  status: number
  client_ip: string
  client_port: number
  backend: string
  target: string
  result: string
  error: string
  attempts: number
  open_ms: number
  duration_ms: number
  bytes_in: number
  bytes_out: number
}

interface Group {
  key: string
  count: number
  failed: number
  bytes_in: number
  bytes_out: number
  p50_ms: number
  p95_ms: number
}

const RESULTS = ['ok', 'failed', 'http_error', 'no_backend', 'open_failed', 'no_route', 'rejected', 'error', 'redirect']

export function ResultBadge({ r }: { r: string }) {
  const kind = r === 'ok' ? 'good' : r === 'redirect' ? 'neutral' : r === 'http_error' || r === 'rejected' ? 'warn' : 'bad'
  return <Badge kind={kind}>{r.replace('_', ' ')}</Badge>
}

const ms = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${v.toFixed(v < 10 ? 1 : 0)} ms`)

export default function Transactions() {
  const operator = useCan('operator')
  const services = usePoll<Service[]>('/tlb_api/v1/services', 60000).data ?? []
  const [range, setRange] = useState('1h')
  const [service, setService] = useState('')
  const [result, setResult] = useState('')
  const [ip, setIp] = useState('')
  const [q, setQ] = useState('')
  const params = `range=${range}&service=${enc(service)}&result=${enc(result)}&client_ip=${enc(ip.trim())}&q=${enc(q.trim())}`
  const sum = usePoll<Record<string, Group[]>>(`/tlb_api/v1/transactions/summary?${params}`, 10000)
  const list = usePoll<Tx[]>(operator ? `/tlb_api/v1/transactions?${params}&limit=500` : null, 10000)
  const byResult = sum.data?.by_result ?? []
  const total = byResult.reduce((n, g) => n + g.count, 0)
  const failed = byResult.reduce((n, g) => n + g.failed, 0)

  return (
    <div className="stack">
      <PageHead title="Transactions">
        <RangeSelect value={range} onChange={setRange} />
      </PageHead>
      {sum.error && <div className="error">{sum.error}</div>}
      <div className="grid cols-4">
        <Stat label="Transactions" value={total.toLocaleString()} hint={`in the last ${range}`} />
        <Stat label="Failed" value={failed.toLocaleString()} hint={total ? `${((failed / total) * 100).toFixed(2)} % of all` : '—'} />
        <Stat label="Median Duration" value={byResult.length ? ms(weighted(byResult, 'p50_ms')) : '—'} hint="weighted by result" />
        <Stat label="Traffic" value={bytes(byResult.reduce((n, g) => n + g.bytes_in + g.bytes_out, 0))} hint="in + out" />
      </div>

      <div className="grid cols-3">
        <GroupTable title="By Result" rows={byResult} render={(k) => <ResultBadge r={k} />} onPick={(k) => setResult(k)} />
        <GroupTable title="By Service" rows={sum.data?.by_service ?? []} render={(k) => k || <span className="help">(no route)</span>} onPick={(k) => setService(k)} />
        <GroupTable title="By Backend Client" rows={sum.data?.by_backend ?? []} render={(k) => k || <span className="help">(none)</span>} />
      </div>

      <div className="panel">
        <div className="row" style={{ marginBottom: 12 }}>
          <select value={service} onChange={(e) => setService(e.target.value)} aria-label="Service">
            <option value="">All services</option>
            {services.map((s) => (
              <option key={s.id}>{s.name}</option>
            ))}
          </select>
          <select value={result} onChange={(e) => setResult(e.target.value)} aria-label="Result">
            <option value="">All results</option>
            {RESULTS.map((r) => (
              <option key={r} value={r}>
                {r === 'failed' ? 'any failure' : r.replace('_', ' ')}
              </option>
            ))}
          </select>
          <input placeholder="Client IP" value={ip} onChange={(e) => setIp(e.target.value)} aria-label="Client IP" style={{ width: 150 }} />
          <input placeholder="Search host, path, error…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search" style={{ flex: 1, minWidth: 180 }} />
          {(service || result || ip || q) && (
            <button className="small" onClick={() => (setService(''), setResult(''), setIp(''), setQ(''))}>
              Clear
            </button>
          )}
        </div>
        {!operator ? (
          <Empty>Operators and administrators can see individual transactions.</Empty>
        ) : (
          <div className="table-wrap" style={{ maxHeight: 640, overflowY: 'auto' }}>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Kind</th>
                  <th>Service</th>
                  <th>Request</th>
                  <th>Result</th>
                  <th>Client</th>
                  <th>Backend</th>
                  <th className="num">Open</th>
                  <th className="num">Duration</th>
                  <th className="num">In / Out</th>
                </tr>
              </thead>
              <tbody>
                {list.data?.map((t, i) => (
                  <tr key={i}>
                    <td style={{ whiteSpace: 'nowrap' }}>{new Date(t.ts_ms).toLocaleTimeString()}</td>
                    <td>{t.kind}</td>
                    <td>{t.service || '—'}</td>
                    <td className="mono" style={{ maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={`${t.method} ${t.host}${t.path}`}>
                      {t.method ? `${t.method} ${t.host}${t.path}` : t.host || '—'}
                    </td>
                    <td>
                      <ResultBadge r={t.result} /> {t.status > 0 && <span className="help">{t.status}</span>}
                      {t.error && (
                        <div className="help" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={t.error}>
                          {t.error}
                        </div>
                      )}
                    </td>
                    <td className="mono">{t.client_ip}</td>
                    <td>
                      {t.backend || '—'}
                      {t.attempts > 1 && <div className="help">{t.attempts} attempts</div>}
                    </td>
                    <td className="num">{t.open_ms ? ms(t.open_ms) : '—'}</td>
                    <td className="num">{ms(t.duration_ms)}</td>
                    <td className="num">
                      {bytes(t.bytes_in)} / {bytes(t.bytes_out)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {list.error && <div className="error">{list.error}</div>}
            {list.data?.length === 0 && <Empty>No transactions match.</Empty>}
            {list.data?.length === 500 && <p className="help">Showing the newest 500. Narrow the filters to see more.</p>}
          </div>
        )}
      </div>
    </div>
  )
}

function weighted(rows: Group[], k: 'p50_ms' | 'p95_ms') {
  const n = rows.reduce((a, g) => a + g.count, 0)
  return n ? rows.reduce((a, g) => a + g[k] * g.count, 0) / n : 0
}

function GroupTable({ title, rows, render, onPick }: { title: string; rows: Group[]; render: (k: string) => React.ReactNode; onPick?: (k: string) => void }) {
  const [all, setAll] = useState(false)
  const TOP = 10
  const sorted = [...rows].sort((a, b) => b.count - a.count)
  return (
    <div className="panel table-wrap">
      <h2>{title}</h2>
      <table>
        <thead>
          <tr>
            <th />
            <th className="num">Count</th>
            <th className="num">Failed</th>
            <th className="num">p95</th>
          </tr>
        </thead>
        <tbody>
          {(all ? sorted : sorted.slice(0, TOP)).map((g) => (
            <tr key={g.key} className={onPick ? 'click' : ''} onClick={() => onPick?.(g.key)}>
              <td>{render(g.key)}</td>
              <td className="num">{g.count.toLocaleString()}</td>
              <td className="num">{g.failed.toLocaleString()}</td>
              <td className="num">{ms(g.p95_ms)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <Empty>No data.</Empty>}
      {rows.length > TOP && (
        <button className="small" style={{ marginTop: 8 }} onClick={() => setAll(!all)}>
          {all ? `Top ${TOP} only` : `Show all ${rows.length}`}
        </button>
      )}
    </div>
  )
}
