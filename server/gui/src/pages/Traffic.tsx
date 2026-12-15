// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { bytes, rate, type Point, type Service, type Tunnel } from '../api'
import { LineChart } from '../components/LineChart'
import { Empty, PageHead, RangeSelect, TopOf, usePoll } from '../components/ui'
import { rates } from './rates'

const perSec = (v: number) => `${v === 0 ? '0' : v < 1 ? v.toFixed(2) : v < 10 ? v.toFixed(1) : v.toFixed(0)}/s`
const count = (v: number) => v.toFixed(0)
const ms = (v: number) => `${v.toFixed(v < 10 ? 1 : 0)} ms`

export default function Traffic() {
  const [range, setRange] = useState('1h')
  const hist = usePoll<Point[]>(`/tlb_api/v1/stats/history?range=${range}`, 10000).data ?? []
  const services = usePoll<Service[]>('/tlb_api/v1/services').data ?? []
  const tunnels = usePoll<Tunnel[]>('/tlb_api/v1/tunnels').data ?? []
  const r = rates(hist)
  const pts = hist.slice(1)

  return (
    <div className="stack">
      <PageHead title="Traffic">
        <RangeSelect value={range} onChange={setRange} />
      </PageHead>
      <LineChart
        title="Throughput"
        times={r.times}
        series={[
          { name: 'Inbound (users → services)', color: 'var(--series-1)', values: r.inB },
          { name: 'Outbound (services → users)', color: 'var(--series-2)', values: r.outB }
        ]}
        format={rate}
      />
      <div className="grid cols-2">
        <LineChart title="New Connections / Requests Per Second" times={r.times} series={[{ name: 'Connections', color: 'var(--series-1)', values: r.conns }]} format={perSec} height={170} />
        <LineChart title="Active Connections" times={r.times} series={[{ name: 'Active', color: 'var(--series-1)', values: pts.map((p) => p.active_connections) }]} format={count} height={170} integer />
        <LineChart title="Stream Open Latency (Average)" times={r.times} series={[{ name: 'Latency', color: 'var(--series-1)', values: pts.map((p) => p.stream_open_avg_ms) }]} format={ms} height={170} />
        <LineChart title="Failed Opens And No-Backend Rejections Per Second" times={r.times} series={[{ name: 'Errors', color: 'var(--series-1)', values: r.fails }]} format={perSec} height={170} />
      </div>
      <div className="grid cols-2">
        <div className="panel table-wrap">
          <h2>Busiest Services</h2>
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th className="num">Active</th>
                <th className="num">Total</th>
                <th className="num">In</th>
                <th className="num">Out</th>
                <th className="num">Errors</th>
              </tr>
            </thead>
            <tbody>
              {topBy(services, (s) => s.instances.reduce((n, i) => n + i.bytes_in + i.bytes_out, 0) || s.total_connections).map((s) => (
                <tr key={s.id}>
                  <td>{s.name}</td>
                  <td className="num">{s.active_connections}</td>
                  <td className="num">{s.total_connections}</td>
                  <td className="num">{bytes(s.instances.reduce((n, i) => n + i.bytes_in, 0))}</td>
                  <td className="num">{bytes(s.instances.reduce((n, i) => n + i.bytes_out, 0))}</td>
                  <td className="num">{s.failures + s.no_backend}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {services.length === 0 ? <Empty>No services.</Empty> : <TopOf shown={Math.min(TOP, services.length)} total={services.length} to="/services" label="All services" />}
        </div>
        <div className="panel table-wrap">
          <h2>Busiest Tunnels</h2>
          <table>
            <thead>
              <tr>
                <th>Client</th>
                <th className="num">RTT</th>
                <th className="num">Streams</th>
                <th className="num">In</th>
                <th className="num">Out</th>
              </tr>
            </thead>
            <tbody>
              {topBy(tunnels, (t) => t.bytes_in + t.bytes_out || t.streams).map((t) => (
                <tr key={t.session_id}>
                  <td>{t.client_name}</td>
                  <td className="num">{t.rtt_ms.toFixed(1)} ms</td>
                  <td className="num">{t.streams}</td>
                  <td className="num">{bytes(t.bytes_in)}</td>
                  <td className="num">{bytes(t.bytes_out)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {tunnels.length === 0 ? <Empty>No tunnels.</Empty> : <TopOf shown={Math.min(TOP, tunnels.length)} total={tunnels.length} to="/clients" label="All clients" />}
        </div>
      </div>
    </div>
  )
}

const TOP = 10
/** topBy: the TOP rows with the largest value (dashboard lists show only these). */
function topBy<T>(rows: T[], value: (r: T) => number): T[] {
  return [...rows].sort((a, b) => value(b) - value(a)).slice(0, TOP)
}
