// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { ago, bytes, dur, maxOf, rate, type Client, type Point, type Service, type ServiceRequest, type Status, type Tunnel } from '../api'
import { colorFor, Donut, HBars, Heatmap, Kpi, OTHER, SERIES, Widget } from '../components/Charts'
import { LineChart } from '../components/LineChart'
import { Badge, CopyAddr, Empty, HealthBadge, Ident, PageHead, RangeSelect, TopOf, tunnelAddrs, usePoll } from '../components/ui'
import { ResultBadge } from './Transactions'
import { rates } from './rates'

// The Overview dashboard, laid out like the EasySDWAN system dashboards:
// a toolbar (time range, source, refresh), two rows of six KPI tiles, then
// trend charts, shares, top-N lists, a heatmap and the live tables.

interface Group {
  key: string
  count: number
  failed: number
  bytes_in: number
  bytes_out: number
  p50_ms: number
  p95_ms: number
}
interface Bucket {
  ts: number
  count: number
  failed: number
  bytes_in: number
  bytes_out: number
  p50_ms: number
  p95_ms: number
}
interface KeyBucket {
  ts: number
  key: string
  count: number
  failed: number
  bytes: number
}
interface Dash {
  step: number
  totals: { count: number; failed: number; bytes_in: number; bytes_out: number; client_ips: number; hosts: number; p50_ms: number; p95_ms: number; open_avg_ms: number }
  series: Bucket[]
  by_service_time: KeyBucket[]
  by_service: Group[]
  by_result: Group[]
  by_backend: Group[]
  by_kind: Group[]
  by_client_ip: Group[]
  by_host: Group[]
  by_status: Group[]
}

// Fixed orders so a result / kind keeps its color whatever the data holds.
const RESULT_ORDER = ['ok', 'http_error', 'no_backend', 'open_failed', 'rejected', 'no_route', 'error', 'redirect']
const KIND_ORDER = ['https', 'http', 'tcp', 'ssh', 'passthrough']
const RANGE_KEY = 'tlb.overview.range'
const TOP = 10 // rows in dashboard lists; the full lists are on their own pages
const TOP_SERIES = 8 // services drawn in the stacked chart and the heatmap

const num = (v: number) => Math.round(v).toLocaleString()
const ms = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${v.toFixed(v < 10 ? 1 : 0)} ms`)
const pct = (a: number, b: number) => (b ? (a / b) * 100 : 0)
const pctText = (v: number) => `${v.toFixed(v > 0 && v < 10 ? 1 : 0)} %`

function savedRange(): string {
  try {
    return localStorage.getItem(RANGE_KEY) || '24h'
  } catch {
    return '24h'
  }
}

/** Fill empty buckets so time series and heatmaps have an even x-axis. */
function timeline(step: number, secs: number): number[] {
  const now = Math.floor(Date.now() / 1000)
  const end = Math.floor(now / step) * step
  const out: number[] = []
  for (let t = end - Math.floor(secs / step) * step + step; t <= end; t += step) out.push(t)
  return out
}

const RANGE_SECS: Record<string, number> = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000 }

export default function Overview() {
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
  const q = `range=${range}&n=${nonce}`
  const status = usePoll<Status>('/tlb_api/v1/status').data
  const services = usePoll<Service[]>('/tlb_api/v1/services').data
  const tunnels = usePoll<Tunnel[]>('/tlb_api/v1/tunnels').data
  const clients = usePoll<Client[]>('/tlb_api/v1/clients', 15000).data
  const requests = usePoll<ServiceRequest[]>('/tlb_api/v1/requests?status=pending', 15000).data
  const hist = usePoll<Point[]>(`/tlb_api/v1/stats/history?${q}`, 10000).data ?? []
  const dashQ = usePoll<Dash>(`/tlb_api/v1/dashboard?${q}`, 15000)
  const dash = dashQ.data
  const noLog = !!dashQ.error && !dash

  const r = rates(hist)
  const lastIn = r.inB.at(-1) ?? 0
  const lastOut = r.outB.at(-1) ?? 0
  const peak = Math.max(0, ...r.inB.map((v, i) => v + (r.outB[i] ?? 0)))

  // Stable service colors: alphabetical over configured and logged services.
  const svcNames = useMemo(
    () => [...new Set([...(services ?? []).map((s) => s.name), ...(dash?.by_service ?? []).map((g) => g.key)])].filter((k) => k !== 'Other').sort(),
    [services, dash]
  )
  const svcColor = (k: string) => colorFor(svcNames, k)

  const t = dash?.totals
  const traffic = t ? t.bytes_in + t.bytes_out : 0
  const failPct = t ? pct(t.failed, t.count) : 0

  // Time series from the transaction log, with empty buckets filled.
  const step = dash?.step ?? 60
  const axis = useMemo(() => timeline(step, RANGE_SECS[range] ?? 3600), [step, range, dash])
  const byTs = useMemo(() => new Map((dash?.series ?? []).map((b) => [b.ts, b])), [dash])
  const svcKeys = useMemo(() => {
    const tot = new Map<string, number>()
    for (const c of dash?.by_service_time ?? []) tot.set(c.key, (tot.get(c.key) ?? 0) + c.count)
    return [...tot.entries()]
      .sort((a, b) => (a[0] === 'Other' ? 1 : b[0] === 'Other' ? -1 : b[1] - a[1]))
      .map(([k]) => k)
      .slice(0, TOP_SERIES)
  }, [dash])
  const cell = useMemo(() => {
    const m = new Map<string, KeyBucket>()
    for (const c of dash?.by_service_time ?? []) m.set(`${c.ts}|${c.key}`, c)
    return m
  }, [dash])

  // Heatmap: at most 36 columns, merging buckets on long ranges.
  const merge = Math.max(1, Math.ceil(axis.length / 36))
  const heatTimes = axis.filter((_, i) => i % merge === 0)
  const heatValue = (row: string, ts: number) => {
    let v = 0
    for (let i = 0; i < merge; i++) v += cell.get(`${ts + i * step}|${row}`)?.count ?? 0
    return v
  }
  const longRange = (RANGE_SECS[range] ?? 0) > 86400
  const timeLabel = (ts: number) =>
    new Date(ts * 1000).toLocaleString([], longRange ? { month: 'short', day: 'numeric', hour: '2-digit' } : { hour: '2-digit', minute: '2-digit' })

  // Live state.
  const insts = (services ?? []).flatMap((s) => s.instances)
  const healthy = insts.filter((i) => i.healthy).length
  const ports = (services ?? []).flatMap((s) => s.routes ?? [])
  const listening = ports.filter((p) => p.status?.state === 'listening').length
  const encrypted = (tunnels ?? []).filter((x) => x.data_mode !== 'none').length
  const rtts = (tunnels ?? []).map((x) => x.rtt_ms)
  const pendingClients = (clients ?? []).filter((c) => c.status === 'pending').length
  const pending = (requests ?? []).length
  const topServices = [...(services ?? [])].sort((a, b) => b.total_connections - a.total_connections || a.name.localeCompare(b.name)).slice(0, TOP)
  const topTunnels = [...(tunnels ?? [])].sort((a, b) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out) || b.streams - a.streams).slice(0, TOP)
  const unhealthy = (services ?? []).flatMap((s) => s.instances.filter((i) => !i.healthy).map((i) => ({ s, i })))

  const result = (k: string) => (RESULT_ORDER.indexOf(k) >= 0 ? SERIES[RESULT_ORDER.indexOf(k)] : OTHER)
  const kind = (k: string) => (KIND_ORDER.indexOf(k) >= 0 ? SERIES[KIND_ORDER.indexOf(k)] : OTHER)
  const step1 = (b?: Bucket) => b?.count ?? 0

  return (
    <div className="stack">
      <PageHead
        title="Overview"
        sub={
          status ? (
            <span className="head-sub">
              TLB {status.version} · up {dur(status.uptime_s)} ·{' '}
              {tunnelAddrs(status.public_names, status.tunnel_listen).length ? (
                <>
                  agents:{' '}
                  {tunnelAddrs(status.public_names, status.tunnel_listen).map((a) => (
                    <CopyAddr key={a} value={a} title={`Tunnel listener (${status.quic ? 'TLS/TCP and QUIC/UDP' : 'TLS/TCP'}): enter this as the server address at the agent`} />
                  ))}
                </>
              ) : (
                'no public name'
              )}
            </span>
          ) : (
            ''
          )
        }
      >
        <RangeSelect value={range} onChange={setRange} />
        <span className="dash-src" title="Totals and breakdowns come from the transaction log; throughput from the server counters">
          Transaction log · last {range}
        </span>
        <button className="small" title={`Totals and breakdowns from the transaction log, last ${range}`} onClick={() => setNonce((n) => n + 1)}>
          Refresh
        </button>
      </PageHead>

      {noLog && (
        <div className="panel mini-note">
          Transaction breakdowns are unavailable: {dashQ.error}. Live state and throughput are still shown.
        </div>
      )}

      <div className="board">
        {/* Row 1: the selected time range */}
        <Kpi
          label="Total Traffic"
          value={t ? bytes(traffic) : '—'}
          hint={t ? `↓ ${bytes(t.bytes_in)} in · ↑ ${bytes(t.bytes_out)} out` : 'no log store'}
          spark={axis.map((ts) => (byTs.get(ts)?.bytes_in ?? 0) + (byTs.get(ts)?.bytes_out ?? 0))}
        />
        <Kpi
          label="Transactions"
          value={t ? num(t.count) : '—'}
          hint={t ? `${num(t.failed)} failed` : ''}
          tone={t && t.failed ? 'warn' : undefined}
          spark={axis.map((ts) => step1(byTs.get(ts)))}
        />
        <Kpi label="Peak Throughput" value={rate(peak)} hint={`now ${rate(lastIn + lastOut)}`} spark={r.inB.map((v, i) => v + (r.outB[i] ?? 0))} />
        <Kpi
          label="% Failed"
          value={t ? pctText(failPct) : '—'}
          hint={t ? (failPct === 0 ? 'no failures' : failPct > 5 ? 'above 5 %' : 'below 5 %') : ''}
          tone={!t ? undefined : failPct > 5 ? 'bad' : failPct > 1 ? 'warn' : 'good'}
          spark={axis.map((ts) => pct(byTs.get(ts)?.failed ?? 0, byTs.get(ts)?.count ?? 0))}
        />
        <Kpi
          label="Duration"
          title="Time from accept to close: one HTTP request, or a whole TCP / SSH session"
          value={t ? ms(t.p50_ms) : '—'}
          unit={t ? 'p50' : undefined}
          hint={t ? `p95 ${ms(t.p95_ms)} · tunnel open ${ms(t.open_avg_ms)}` : ''}
          spark={axis.map((ts) => byTs.get(ts)?.p95_ms ?? 0)}
        />
        <Kpi label="Client IPs" value={t ? num(t.client_ips) : '—'} hint={t ? `${num(t.hosts)} host names / SNI` : ''} />

        {/* Row 2: live state */}
        <Kpi
          label="Online Clients"
          value={status ? `${status.tunnels} / ${status.clients_total}` : '—'}
          hint={pendingClients ? `${pendingClients} waiting for enrollment` : 'tunnels / enrolled'}
          tone={status && status.clients_total > status.tunnels ? 'warn' : undefined}
        />
        <Kpi
          label="Published Services"
          value={status?.services ?? '—'}
          hint={`${ports.length} public ports · ${listening} listening`}
          tone={ports.length > listening ? 'warn' : undefined}
        />
        <Kpi
          label="Backend Availability"
          value={insts.length ? pctText(pct(healthy, insts.length)) : '—'}
          hint={`${healthy} of ${insts.length} instances healthy`}
          tone={!insts.length ? undefined : healthy === insts.length ? 'good' : healthy ? 'warn' : 'bad'}
        />
        <Kpi
          label="Encrypted Tunnels"
          value={tunnels?.length ? pctText(pct(encrypted, tunnels.length)) : '—'}
          hint={tunnels ? `${encrypted} of ${tunnels.length} · ${tunnels.reduce((n, x) => n + x.streams, 0)} streams` : ''}
          tone={tunnels && tunnels.length > encrypted ? 'warn' : undefined}
        />
        <Kpi
          label="Tunnel RTT"
          value={rtts.length ? ms(rtts.reduce((a, b) => a + b, 0) / rtts.length) : '—'}
          unit={rtts.length ? 'avg' : undefined}
          hint={rtts.length ? `max ${ms(maxOf(rtts))}` : 'no tunnel'}
        />
        <Kpi
          label="Pending Requests"
          value={requests ? pending : '—'}
          hint={status ? `${num(status.auth_failures)} auth failures since start` : ''}
          tone={pending ? 'warn' : undefined}
        />

        {/* Trends */}
        <LineChart
          className="w8"
          title="Throughput Over Time"
          times={r.times}
          stacked
          series={[
            { name: 'Inbound (users → services)', color: 'var(--series-1)', values: r.inB },
            { name: 'Outbound (services → users)', color: 'var(--series-2)', values: r.outB }
          ]}
          format={rate}
          height={220}
        />
        <Widget className="w4" title="Traffic By Service" sub={`last ${range}`}>
          <Donut
            items={(dash?.by_service ?? []).slice(0, 7).map((g) => ({ key: g.key, label: g.key || '(no route)', value: g.bytes_in + g.bytes_out, color: svcColor(g.key) }))}
            format={bytes}
          />
        </Widget>

        <LineChart
          className="w6"
          title="Transactions By Service"
          sub={`top ${TOP_SERIES} services`}
          times={axis}
          stacked
          series={svcKeys.map((k) => ({ name: k || '(no route)', color: svcColor(k), values: axis.map((ts) => cell.get(`${ts}|${k}`)?.count ?? 0) }))}
          format={num}
          height={190}
          integer
          emptyText="No transactions in this time range."
        />
        <LineChart
          className="w6"
          title="Transaction Duration"
          sub="HTTP requests and whole TCP / SSH sessions"
          times={axis}
          series={[
            { name: 'p50', color: 'var(--series-1)', values: axis.map((ts) => byTs.get(ts)?.p50_ms ?? 0) },
            { name: 'p95', color: 'var(--series-2)', values: axis.map((ts) => byTs.get(ts)?.p95_ms ?? 0) }
          ]}
          format={ms}
          height={190}
          emptyText="No transactions in this time range."
        />

        {/* Top-N */}
        <Widget className="w8" title="Top Client IPs" right={<Link to="/transactions">Transactions</Link>}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Client IP</th>
                  <th className="num">Transactions</th>
                  <th>Failed</th>
                  <th className="num">In</th>
                  <th className="num">Out</th>
                  <th className="num">p95</th>
                </tr>
              </thead>
              <tbody>
                {(dash?.by_client_ip ?? []).slice(0, 8).map((g) => (
                  <tr key={g.key}>
                    <td className="mono">{g.key || '—'}</td>
                    <td className="num">{num(g.count)}</td>
                    <td>{g.failed ? <Badge kind={pct(g.failed, g.count) > 5 ? 'bad' : 'warn'}>{pctText(pct(g.failed, g.count))}</Badge> : <span className="help">none</span>}</td>
                    <td className="num">{bytes(g.bytes_in)}</td>
                    <td className="num">{bytes(g.bytes_out)}</td>
                    <td className="num">{ms(g.p95_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {dash && dash.by_client_ip.length === 0 && <Empty>No transactions in this time range.</Empty>}
          </div>
        </Widget>
        <div className="w4 stack">
        <Widget className="" title="Traffic By Backend Client" sub={`top ${TOP}, served by agent`}>
          <HBars items={(dash?.by_backend ?? []).slice(0, TOP).map((g) => ({ key: g.key, label: g.key || '(none)', value: g.bytes_in + g.bytes_out, hint: `${g.key || '(none)'}: ${bytes(g.bytes_in + g.bytes_out)} · ${num(g.count)} transactions` }))} format={bytes} />
        </Widget>

        <Widget className="" title="Transaction Outcomes">
          <Donut
            items={(dash?.by_result ?? []).map((g) => ({ key: g.key, label: g.key.replace('_', ' '), value: g.count, color: result(g.key) }))}
            format={num}
            centerSub="transactions"
          />
        </Widget>

        </div>

        <Widget className="w8" title="Activity By Service" sub={`top ${TOP_SERIES} services, transactions per time bucket`}>
          <Heatmap rows={svcKeys} times={heatTimes} value={heatValue} format={num} timeLabel={timeLabel} />
        </Widget>
        <Widget className="w4" title="Traffic By Protocol">
          <Donut items={(dash?.by_kind ?? []).map((g) => ({ key: g.key, value: g.bytes_in + g.bytes_out, color: kind(g.key) }))} format={bytes} />
        </Widget>
        <Widget className="w6" title="Top Host Names / SNI">
          <HBars items={(dash?.by_host ?? []).slice(0, TOP).map((g) => ({ key: g.key, value: g.count, hint: `${g.key}: ${num(g.count)} · ${bytes(g.bytes_in + g.bytes_out)}` }))} format={num} empty="No HTTP or TLS host names." />
        </Widget>
        <Widget className="w6" title="HTTP Status Codes">
          <HBars
            items={(dash?.by_status ?? []).slice(0, TOP).map((g) => ({ key: g.key, value: g.count, color: g.key >= '500' ? 'var(--bad)' : g.key >= '400' ? 'var(--warn)' : undefined }))}
            format={num}
            empty="No HTTP requests."
          />
        </Widget>

        {/* Live tables */}
        <Widget className="w6" title="Services" sub="busiest first">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Health</th>
                  <th>Ports</th>
                  <th className="num">Active</th>
                  <th className="num">Total</th>
                  <th className="num">Errors</th>
                </tr>
              </thead>
              <tbody>
                {topServices.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <span className="nowrap" title={s.algorithm}>
                        <span className="sw-sq" style={{ background: svcColor(s.name), marginRight: 8 }} />
                        <Link to={`/services/${s.id}`}>{s.name}</Link>
                      </span>
                    </td>
                    <td>
                      {s.instances.length === 0 ? (
                        <Badge kind="neutral">no instances</Badge>
                      ) : (
                        <Badge kind={s.healthy_instances === s.instances.length ? 'good' : s.healthy_instances ? 'warn' : 'bad'}>
                          {s.healthy_instances}/{s.instances.length} healthy
                        </Badge>
                      )}
                    </td>
                    <td>
                      {(s.routes ?? []).map((p) => (
                        <span key={p.id} className={'badge ' + (p.status?.state === 'listening' ? 'neutral' : 'bad')} style={{ marginRight: 4 }} title={p.status?.error || p.status?.state}>
                          {p.protocol || p.listener} {p.port}
                        </span>
                      ))}
                      {!s.routes?.length && <span className="help">none</span>}
                    </td>
                    <td className="num">{s.active_connections}</td>
                    <td className="num">{num(s.total_connections)}</td>
                    <td className="num">{s.failures + s.no_backend}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {services?.length === 0 ? <Empty>No services yet.</Empty> : services && <TopOf shown={topServices.length} total={services.length} to="/services" label="All services" />}
          </div>
        </Widget>
        <Widget className="w6" title="Connected Tunnels" sub="most traffic first">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Transport</th>
                  <th className="num">RTT</th>
                  <th className="num">Streams</th>
                  <th className="num">In / Out</th>
                  <th>Since</th>
                </tr>
              </thead>
              <tbody>
                {topTunnels.map((x) => (
                  <tr key={x.session_id}>
                    <td title={`${x.hostname} · ${x.os}/${x.arch} · agent v${x.agent_version}`}>
                      <Ident name={x.client_name} id={x.client_id} />
                    </td>
                    <td title={x.key_exchange ? `Handshake ${x.key_exchange} · ${x.cipher} · ${x.offload}` : undefined}>
                      {x.transport} · {x.data_mode === 'none' ? <Badge kind="warn">data unencrypted</Badge> : x.data_mode}
                      {x.draining && <Badge kind="warn">draining</Badge>}
                      <div className="help">{x.peer}</div>
                    </td>
                    <td className="num">{x.rtt_ms.toFixed(1)} ms</td>
                    <td className="num">{x.streams}</td>
                    <td className="num">
                      {bytes(x.bytes_in)} / {bytes(x.bytes_out)}
                    </td>
                    <td title={new Date(x.connected_at * 1000).toLocaleString()}>{ago(x.connected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {tunnels?.length === 0 ? <Empty>No agent is connected.</Empty> : tunnels && <TopOf shown={topTunnels.length} total={tunnels.length} to="/clients" label="All clients" />}
          </div>
        </Widget>

        {unhealthy.length > 0 && (
          <Widget className="w12" title="Unhealthy Backends">
            <table>
              <tbody>
                {unhealthy.slice(0, TOP).map(({ s, i }) => (
                  <tr key={i.id}>
                    <td>{s.name}</td>
                    <td>
                      <Ident name={i.client_name} id={i.client_id} />
                    </td>
                    <td>
                      <HealthBadge healthy={false} />
                    </td>
                    <td style={{ color: 'var(--text-2)' }}>{i.last_error}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <TopOf shown={Math.min(TOP, unhealthy.length)} total={unhealthy.length} to="/services" label="All services" />
          </Widget>
        )}

        {(dash?.by_result ?? []).some((g) => g.key !== 'ok' && g.key !== 'redirect') && (
          <Widget className="w12" title="Failures By Result" right={<Link to="/transactions">Investigate</Link>}>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              {dash!.by_result
                .filter((g) => g.key !== 'ok' && g.key !== 'redirect')
                .map((g) => (
                  <span key={g.key}>
                    <ResultBadge r={g.key} /> <b>{num(g.count)}</b>
                  </span>
                ))}
            </div>
          </Widget>
        )}
      </div>
    </div>
  )
}
