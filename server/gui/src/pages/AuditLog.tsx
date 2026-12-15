// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { actorKind, when, type AuditEvent } from '../api'
import { Badge, Empty, PageHead, useCan, usePoll } from '../components/ui'

// The full audit trail as a data grid: server-side time range, result,
// actor and action filters; text search, actor kind, sorting, paging and
// CSV export in the browser (up to the newest 10 000 matching events).

const LIMIT = 10000
const PAGE_SIZES = [25, 50, 100, 250]
type SortKey = 'ts' | 'actor' | 'action' | 'object_id' | 'source_ip' | 'result'

const isChange = (e: AuditEvent) => actorKind(e.actor) !== 'agent' && !e.action.startsWith('auth.') && e.action !== 'api.denied'

export default function AuditLog() {
  const operator = useCan('operator')
  const [params, setParams] = useSearchParams()
  const since = params.get('since') || '24h'
  const result = params.get('result') || ''
  const action = params.get('action') || ''
  const kind = params.get('kind') || ''
  const [text, setText] = useState(params.get('q') || '')
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: 'ts', desc: true })
  const [size, setSize] = useState(50)
  const [page, setPage] = useState(0)
  const setParam = (k: string, v: string) => {
    const p = new URLSearchParams(params)
    if (v) p.set(k, v)
    else p.delete(k)
    setParams(p, { replace: true })
    setPage(0)
  }
  const q = new URLSearchParams({ since, limit: String(LIMIT) })
  if (result) q.set('result', result)
  if (action) q.set('action', action)
  const { data, error, reload } = usePoll<AuditEvent[]>(operator ? `/tlb_api/v1/audit?${q}` : null, 30000)
  const all = data ?? []

  const rows = useMemo(() => {
    const t = text.trim().toLowerCase()
    const out = all.filter(
      (e) =>
        (kind === '' || (kind === 'changes' ? isChange(e) : actorKind(e.actor) === kind)) &&
        (!t || `${e.actor} ${e.action} ${e.object_type} ${e.object_id} ${e.source_ip} ${e.result} ${e.detail}`.toLowerCase().includes(t))
    )
    const dir = sort.desc ? -1 : 1
    return out.sort((a, b) => {
      const x = a[sort.key]
      const y = b[sort.key]
      return (x < y ? -1 : x > y ? 1 : 0) * dir || (b.ts - a.ts)
    })
  }, [all, text, kind, sort])
  useEffect(() => setPage(0), [text])
  const pages = Math.max(1, Math.ceil(rows.length / size))
  const cur = Math.min(page, pages - 1)
  const shown = rows.slice(cur * size, cur * size + size)

  const head = (key: SortKey, label: string) => (
    <th className="sortable" onClick={() => setSort({ key, desc: sort.key === key ? !sort.desc : key === 'ts' })} aria-sort={sort.key === key ? (sort.desc ? 'descending' : 'ascending') : 'none'}>
      {label}
      {sort.key === key ? (sort.desc ? ' ↓' : ' ↑') : ''}
    </th>
  )

  const exportCSV = () => {
    const cols: (keyof AuditEvent)[] = ['ts', 'actor', 'action', 'object_type', 'object_id', 'source_ip', 'result', 'detail']
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`
    const lines = [['time', ...cols.slice(1)].join(','), ...rows.map((e) => [new Date(e.ts * 1000).toISOString(), ...cols.slice(1).map((c) => e[c])].map(esc).join(','))]
    const url = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `tlb-audit-${since}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '')}.csv`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  if (!operator) return <div className="error">The audit log needs the operator role.</div>
  return (
    <div className="stack">
      <PageHead title="Audit Log">
        <button className="small" onClick={reload}>
          Refresh
        </button>
        <button className="small" disabled={!rows.length} onClick={exportCSV}>
          Export CSV
        </button>
      </PageHead>
      <div className="panel">
        <div className="datagrid-bar">
          <input type="search" placeholder="Search actor, action, object, address, detail…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search" />
          <select value={since} onChange={(e) => setParam('since', e.target.value)} aria-label="Time range">
            <option value="1h">Last hour</option>
            <option value="6h">Last 6 hours</option>
            <option value="24h">Last 24 hours</option>
            <option value="168h">Last 7 days</option>
            <option value="720h">Last 30 days</option>
          </select>
          <select value={result} onChange={(e) => setParam('result', e.target.value)} aria-label="Result">
            <option value="">Any result</option>
            <option value="ok">ok</option>
            <option value="denied">Refused / failed</option>
          </select>
          <select value={kind} onChange={(e) => setParam('kind', e.target.value)} aria-label="Who">
            <option value="">Anyone</option>
            <option value="changes">Changes only</option>
            <option value="person">People</option>
            <option value="automatic">Automatic</option>
            <option value="agent">Agents</option>
          </select>
          <input placeholder="Action prefix, e.g. client." value={action} onChange={(e) => setParam('action', e.target.value.trim())} aria-label="Action prefix" style={{ width: 190 }} />
          <span className="help" style={{ marginLeft: 'auto' }}>
            {data ? `${rows.length.toLocaleString()} event${rows.length === 1 ? '' : 's'}${all.length >= LIMIT ? ` (newest ${LIMIT.toLocaleString()} read: narrow the range or filters)` : ''}` : 'loading…'}
          </span>
        </div>
        {error && <div className="error">{error}</div>}
        <div className="table-wrap" style={{ marginTop: 10 }}>
          <table className="datagrid">
            <thead>
              <tr>
                {head('ts', 'Time')}
                {head('actor', 'Actor')}
                {head('action', 'Action')}
                {head('object_id', 'Object')}
                {head('source_ip', 'Source')}
                {head('result', 'Result')}
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((e, i) => (
                <tr key={`${e.ts}-${e.id}-${i}`}>
                  <td style={{ whiteSpace: 'nowrap' }} title={new Date(e.ts * 1000).toLocaleString()}>
                    {when(e.ts)}
                  </td>
                  <td>
                    {e.actor}
                    <div className="help">{actorKind(e.actor)}</div>
                  </td>
                  <td className="mono">{e.action}</td>
                  <td className="mono">
                    {e.object_id}
                    {e.object_type && <div className="help">{e.object_type}</div>}
                  </td>
                  <td className="mono">{e.source_ip}</td>
                  <td>{e.result === 'ok' ? <Badge kind="good">ok</Badge> : <Badge kind="bad">{e.result}</Badge>}</td>
                  <td className="help detail">{e.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data && rows.length === 0 && <Empty>No events match.</Empty>}
        </div>
        <div className="pager">
          <span>
            Rows per page{' '}
            <select value={size} onChange={(e) => (setSize(Number(e.target.value)), setPage(0))} aria-label="Rows per page">
              {PAGE_SIZES.map((n) => (
                <option key={n}>{n}</option>
              ))}
            </select>
          </span>
          <span>
            {rows.length ? `${(cur * size + 1).toLocaleString()}–${Math.min(rows.length, cur * size + size).toLocaleString()} of ${rows.length.toLocaleString()}` : '0 of 0'}
          </span>
          <button className="small" disabled={cur === 0} onClick={() => setPage(0)} aria-label="First page">
            «
          </button>
          <button className="small" disabled={cur === 0} onClick={() => setPage(cur - 1)} aria-label="Previous page">
            ‹
          </button>
          <span>
            page {cur + 1} / {pages}
          </span>
          <button className="small" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} aria-label="Next page">
            ›
          </button>
          <button className="small" disabled={cur >= pages - 1} onClick={() => setPage(pages - 1)} aria-label="Last page">
            »
          </button>
        </div>
      </div>
    </div>
  )
}
