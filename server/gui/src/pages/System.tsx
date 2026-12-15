// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { bytes, dur, post, type Status } from '../api'
import { LineChart } from '../components/LineChart'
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
  const events = usePoll<IEv[]>(hasLog ? `/tlb_api/v1/health/instances?range=${range === '15m' || range === '1h' ? '24h' : range}` : null, 30000).data ?? []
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
        <Stat label="CPU (this process)" value={health.length ? pct(health[health.length - 1].cpu_pct) : '—'} hint="100 % = one core" />
        <Stat label="Memory (RSS)" value={health.length ? bytes(health[health.length - 1].rss_bytes) : sys?.go_heap_bytes ? bytes(sys.go_heap_bytes) : '—'} hint={`${sys?.go_goroutines ?? '—'} goroutines`} />
        <Stat
          label="Disk free (data dir)"
          value={health.length ? bytes(health[health.length - 1].disk_free_bytes) : '—'}
          hint={`load ${sys?.loadavg?.split(' ').slice(0, 3).join(' / ') ?? '—'}`}
        />
      </div>

      <div className="panel">
        <div className="between">
          <h2 style={{ margin: 0 }}>Log store{ldb ? (ldb.mode === 'csv' ? ' (CSV files)' : ' (ClickHouse)') : ''}</h2>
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

      {hasLog && (
        <>
          <div className="between">
            <h2 style={{ margin: 0 }}>Server health history</h2>
            <RangeSelect value={range} onChange={setRange} />
          </div>
          <div className="grid cols-2">
            <LineChart title="CPU (this process)" times={times} series={[{ name: 'CPU', color: 'var(--series-1)', values: health.map((h) => h.cpu_pct) }]} format={pct} height={170} />
            <LineChart title="Memory (RSS)" times={times} series={[{ name: 'RSS', color: 'var(--series-1)', values: health.map((h) => h.rss_bytes) }]} format={bytes} height={170} />
            <LineChart title="Open file descriptors" times={times} series={[{ name: 'FDs', color: 'var(--series-1)', values: health.map((h) => h.open_fds) }]} format={count} height={170} integer />
            <LineChart title="Host load (1 min)" times={times} series={[{ name: 'Load', color: 'var(--series-1)', values: health.map((h) => h.load1) }]} format={load} height={170} />
          </div>
          <div className="panel table-wrap">
            <h2>Instance health changes</h2>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Service</th>
                  <th>Client</th>
                  <th>State</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 200).map((e, i) => (
                  <tr key={i}>
                    <td style={{ whiteSpace: 'nowrap' }}>{new Date(e.ts_ms).toLocaleString()}</td>
                    <td>{e.service}</td>
                    <td>{e.client}</td>
                    <td>{e.state === 'healthy' ? <Badge kind="good">healthy</Badge> : <Badge kind="bad">unhealthy</Badge>}</td>
                    <td className="help">{e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.length === 0 && <Empty>No health changes in this period.</Empty>}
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
          <h2>Configuration store</h2>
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
