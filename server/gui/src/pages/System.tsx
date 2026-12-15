// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useMemo, useState } from 'react'
import { ago, bytes, dur, post, type Status } from '../api'
import { LineChart } from '../components/LineChart'
import { EncryptionPanel, type CryptoInfo } from './FastPath'
import { Badge, Empty, PageHead, RangeSelect, Stat, useAction, useCan, usePoll } from '../components/ui'

interface LogDB {
  mode: 'clickhouse' | 'csv'
  url?: string
  database?: string
  dir?: string
  healthy: boolean
  queued: number
  written: number
  dropped: number
  last_error?: string
}

interface Sys {
  crypto?: CryptoInfo
  go_goroutines?: number
  go_heap_bytes?: number
  open_fds?: number
  uptime_seconds?: number
  db_bytes?: number
  last_backup?: string
  data_dir?: string
  loadavg?: string
  node?: string
  logdb?: LogDB
}

interface HP {
  ts: number
  cpu_pct: number
  rss_bytes: number
  heap_bytes: number
  goroutines: number
  open_fds: number
  load1: number
  disk_free_bytes: number
  logdb_queued: number
}

interface IEv {
  ts_ms: number
  service: string
  client: string
  state: string
  detail: string
}

const pct = (v: number) => `${v.toFixed(v < 10 ? 1 : 0)} %`
const count = (v: number) => v.toFixed(0)
const load = (v: number) => v.toFixed(2)

export default function System() {
  const sys = usePoll<Sys>('/tlb_api/v1/system').data
  const status = usePoll<Status>('/tlb_api/v1/status', 30000).data
  const [range, setRange] = useState('1h')
  const hasLog = !!sys?.logdb
  const health = usePoll<HP[]>(hasLog ? `/tlb_api/v1/health/history?range=${range}` : null, 15000).data ?? []
  const evRange = range === '15m' || range === '1h' ? '24h' : range
  const events = usePoll<IEv[]>(hasLog ? `/tlb_api/v1/health/instances?range=${evRange}` : null, 30000).data ?? []
  // Per instance: how often it changed (flapping first) and its state now.
  const unstable = useMemo(() => {
    const m = new Map<string, { service: string; client: string; changes: number; downs: number; last: IEv }>()
    for (const e of events) {
      const k = e.service + '\u0000' + e.client
      const x = m.get(k) ?? { service: e.service, client: e.client, changes: 0, downs: 0, last: e }
      x.changes++
      if (e.state !== 'healthy') x.downs++
      if (e.ts_ms > x.last.ts_ms) x.last = e
      m.set(k, x)
    }
    return [...m.values()].sort((a, b) => b.changes - a.changes || b.last.ts_ms - a.last.ts_ms)
  }, [events])
  const admin = useCan('admin')
  const operator = useCan('operator')
  const run = useAction()
  const times = health.map((h) => h.ts)
  const ldb = sys?.logdb

  return (
    <div className="stack">
      <PageHead title="System">
        {operator && <button onClick={() => run(() => post('/tlb_api/v1/reload'), 'Configuration reloaded')}>Reload configuration</button>}
        {admin && (
          <button className="primary" onClick={() => run(() => post('/tlb_api/v1/system/backup'), 'Backup written')}>
            Back up now
          </button>
        )}
      </PageHead>
      <div className="grid cols-4">
        <Stat label="Uptime" value={sys?.uptime_seconds ? dur(sys.uptime_seconds) : '—'} hint={status ? `version ${status.version}` : ''} />
        <Stat label="CPU (This Process)" value={health.length ? pct(health[health.length - 1].cpu_pct) : '—'} hint="100 % = one core" />
        <Stat label="Memory (RSS)" value={health.length ? bytes(health[health.length - 1].rss_bytes) : sys?.go_heap_bytes ? bytes(sys.go_heap_bytes) : '—'} hint={`${sys?.go_goroutines ?? '—'} goroutines`} />
        <Stat
          label="Disk Free (Data Dir)"
          value={health.length ? bytes(health[health.length - 1].disk_free_bytes) : '—'}
          hint={`load ${sys?.loadavg?.split(' ').slice(0, 3).join(' / ') ?? '—'}`}
        />
      </div>

      <div className="panel">
        <div className="between">
          <h2 style={{ margin: 0 }}>Log Store{ldb ? (ldb.mode === 'csv' ? ' (CSV Files)' : ' (ClickHouse)') : ''}</h2>
          {ldb ? ldb.healthy ? <Badge kind="good">writing</Badge> : <Badge kind="bad">not writable, queueing</Badge> : <Badge kind="warn">off</Badge>}
        </div>
        {ldb ? (
          <table style={{ marginTop: 10 }}>
            <tbody>
              {ldb.mode === 'csv' ? (
                <tr>
                  <td>Directory</td>
                  <td className="mono">{ldb.dir}/&lt;table&gt;/&lt;table&gt;-&lt;partition&gt;.csv</td>
                </tr>
              ) : (
                <tr>
                  <td>Server / database</td>
                  <td className="mono">
                    {ldb.url} · {ldb.database}
                  </td>
                </tr>
              )}
              <tr>
                <td>Records written</td>
                <td>{ldb.written.toLocaleString()} since start</td>
              </tr>
              <tr>
                <td>Waiting in queue</td>
                <td>{ldb.queued.toLocaleString()}</td>
              </tr>
              <tr>
                <td>Overflowed to the journal</td>
                <td>{ldb.dropped > 0 ? <Badge kind="bad">{ldb.dropped.toLocaleString()}</Badge> : '0'}</td>
              </tr>
              {ldb.last_error && (
                <tr>
                  <td>Last error</td>
                  <td className="help">{ldb.last_error}</td>
                </tr>
              )}
            </tbody>
          </table>
        ) : (
          <p className="notice">
            The log store is off (<code>log_db.mode: off</code>): transactions and health are not recorded and the audit trail stays in the
            local database. Use <code>mode: csv</code> or ClickHouse (build/setup_logdb.sh).
          </p>
        )}
      </div>

      {sys?.crypto && <EncryptionPanel c={sys.crypto} />}

      {hasLog && (
        <>
          <div className="between">
            <h2 style={{ margin: 0 }}>Server Health History</h2>
            <RangeSelect value={range} onChange={setRange} />
          </div>
          <div className="grid cols-2">
            <LineChart title="CPU (This Process)" times={times} series={[{ name: 'CPU', color: 'var(--series-1)', values: health.map((h) => h.cpu_pct) }]} format={pct} height={170} />
            <LineChart title="Memory (RSS)" times={times} series={[{ name: 'RSS', color: 'var(--series-1)', values: health.map((h) => h.rss_bytes) }]} format={bytes} height={170} />
            <LineChart title="Open File Descriptors" times={times} series={[{ name: 'FDs', color: 'var(--series-1)', values: health.map((h) => h.open_fds) }]} format={count} height={170} integer />
            <LineChart title="Host Load (1 Min)" times={times} series={[{ name: 'Load', color: 'var(--series-1)', values: health.map((h) => h.load1) }]} format={load} height={170} />
          </div>
          <div className="panel table-wrap">
            <div className="between">
              <h2 style={{ margin: 0 }}>Least Stable Instances</h2>
              <span className="help">
                last {evRange}
                {unstable.length > 10 ? ` · top 10 of ${unstable.length}` : ''}
              </span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Client</th>
                  <th>Changes</th>
                  <th>Now</th>
                  <th>Last change</th>
                  <th>Last detail</th>
                </tr>
              </thead>
              <tbody>
                {unstable.slice(0, 10).map((x) => (
                  <tr key={x.service + '/' + x.client}>
                    <td>{x.service}</td>
                    <td>{x.client}</td>
                    <td>
                      <b>{x.changes}</b>
                      {x.downs > 0 && <span className="help"> · {x.downs} down</span>}
                    </td>
                    <td>{x.last.state === 'healthy' ? <Badge kind="good">healthy</Badge> : <Badge kind="bad">unhealthy</Badge>}</td>
                    <td style={{ whiteSpace: 'nowrap' }} title={new Date(x.last.ts_ms).toLocaleString()}>
                      {ago(Math.floor(x.last.ts_ms / 1000))}
                    </td>
                    <td className="help">{x.last.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {unstable.length === 0 && <Empty>No health changes in this period.</Empty>}
          </div>
        </>
      )}

      <div className="grid cols-2">
        <div className="panel">
          <h2>Listeners</h2>
          <table>
            <tbody>
              <tr>
                <td>Tunnel (agents)</td>
                <td className="mono">
                  {status?.tunnel_listen} TCP{status?.quic ? ' + UDP (QUIC)' : ''}
                </td>
              </tr>
              <tr>
                <td>Plain data (mode none)</td>
                <td className="mono">{status?.plain_listen || 'disabled'}</td>
              </tr>
              <tr>
                <td>Public names</td>
                <td className="mono">{status?.public_names?.join(', ') || '—'}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div className="panel">
          <h2>Configuration Store</h2>
          <table>
            <tbody>
              <tr>
                <td>Data directory</td>
                <td className="mono">{sys?.data_dir}</td>
              </tr>
              <tr>
                <td>Database size</td>
                <td>{sys?.db_bytes ? bytes(sys.db_bytes) : '—'}</td>
              </tr>
              <tr>
                <td>Last backup</td>
                <td className="mono">{sys?.last_backup || 'never'}</td>
              </tr>
              <tr>
                <td>Open file descriptors</td>
                <td>{sys?.open_fds ?? '—'}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
