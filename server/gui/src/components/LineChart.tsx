// Organization: Data in Peta
// Author: Arpana Shrivastva

import { maxOf } from '../api'
import { useEffect, useMemo, useRef, useState } from 'react'

// A small time-series line chart: one y-axis, 2px lines, recessive grid,
// crosshair + tooltip on hover, legend for 2+ series, optional table view.

export interface Series {
  name: string
  color: string // CSS value, e.g. var(--series-1)
  values: number[]
}

interface Props {
  title: string
  times: number[] // unix seconds
  series: Series[]
  format: (v: number) => string
  height?: number
  integer?: boolean // counts: whole-number ticks
  stacked?: boolean // stacked areas (series add up, e.g. traffic per service)
  area?: boolean // light fill under each line
  sub?: string // small note right of the title
  className?: string
  emptyText?: string
}

// Top of the y-axis: four equal "nice" steps (1, 1.5, 2, 2.5, 3, 4, 5, 6, 8 x 10^k).
function niceMax(v: number): number {
  if (v <= 0) return 1
  const raw = v / 4
  const p = Math.pow(10, Math.floor(Math.log10(raw)))
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= raw) return 4 * m * p
  return 40 * p
}

const PAD = { l: 64, r: 12, t: 10, b: 24 }

export function LineChart({ title, times, series, format, height = 200, integer, stacked, area, sub, className, emptyText }: Props) {
  const [hover, setHover] = useState<number | null>(null)
  const [asTable, setAsTable] = useState(false)
  const ref = useRef<SVGSVGElement>(null)
  const box = useRef<HTMLDivElement>(null)
  // Draw in real pixels so text stays 11px at any width.
  const [W, setW] = useState(640)
  useEffect(() => {
    const el = box.current
    if (!el) return
    const ro = new ResizeObserver(([e]) => setW(Math.max(240, Math.round(e.contentRect.width))))
    ro.observe(el)
    return () => ro.disconnect()
  }, [asTable, times.length >= 2])
  const H = height
  const n = times.length
  // Stacked: each series is drawn on top of the ones before it.
  const tops = useMemo(() => {
    if (!stacked) return series.map((s) => s.values)
    const acc = times.map(() => 0)
    return series.map((s) => times.map((_, i) => (acc[i] += s.values[i] ?? 0)))
  }, [series, times, stacked])
  const max = useMemo(() => {
    const m = niceMax(maxOf(tops.flat()))
    return integer ? Math.max(4, Math.ceil(m / 4) * 4) : m
  }, [tops, integer])
  const x = (i: number) => PAD.l + (n <= 1 ? 0 : (i / (n - 1)) * (W - PAD.l - PAD.r))
  const y = (v: number) => PAD.t + (1 - v / max) * (H - PAD.t - PAD.b)
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max)
  const longSpan = n > 1 && times[n - 1] - times[0] > 86400
  const timeLabel = (t: number) =>
    longSpan
      ? new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
      : new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  const onMove = (e: React.MouseEvent) => {
    const r = ref.current?.getBoundingClientRect()
    if (!r || n === 0) return
    const px = ((e.clientX - r.left) / r.width) * W
    const i = Math.round(((px - PAD.l) / (W - PAD.l - PAD.r)) * (n - 1))
    setHover(Math.max(0, Math.min(n - 1, i)))
  }

  return (
    <div className={'panel ' + (className ?? '')}>
      <div className="between">
        <h2 style={{ margin: 0 }}>
          {title}
          {sub && <span className="help" style={{ marginLeft: 8, fontWeight: 400 }}>{sub}</span>}
        </h2>
        <button className="small" onClick={() => setAsTable(!asTable)} aria-pressed={asTable}>
          {asTable ? 'Chart' : 'Table'}
        </button>
      </div>
      {series.length > 1 && (
        <div className="legend" style={{ marginTop: 8 }}>
          {series.map((s) => (
            <span key={s.name}>
              <span className="sw" style={{ background: s.color }} />
              {s.name}
            </span>
          ))}
        </div>
      )}
      {asTable ? (
        <div className="table-wrap" style={{ maxHeight: height + 40, overflowY: 'auto', marginTop: 8 }}>
          <table>
            <thead>
              <tr>
                <th>Time</th>
                {series.map((s) => (
                  <th key={s.name} className="num">
                    {s.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {times
                .map((t, i) => (
                  <tr key={t}>
                    <td>{timeLabel(t)}</td>
                    {series.map((s) => (
                      <td key={s.name} className="num">
                        {format(s.values[i] ?? 0)}
                      </td>
                    ))}
                  </tr>
                ))
                .reverse()}
            </tbody>
          </table>
        </div>
      ) : n < 2 ? (
        <div className="empty" style={{ height }}>
          {emptyText ?? 'Collecting data… (one sample every 10 s)'}
        </div>
      ) : (
        <div className="chart" ref={box} style={{ marginTop: 8 }}>
          <svg ref={ref} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={title} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
            <g className="axis">
              {ticks.map((v) => (
                <g key={v}>
                  <line className={v === 0 ? 'baseline' : 'gridline'} x1={PAD.l} x2={W - PAD.r} y1={y(v)} y2={y(v)} />
                  <text x={PAD.l - 8} y={y(v) + 4} textAnchor="end">
                    {format(v)}
                  </text>
                </g>
              ))}
              {[0, Math.floor((n - 1) / 2), n - 1].map((i) => (
                <text key={i} x={x(i)} y={H - 6} textAnchor={i === 0 ? 'start' : i === n - 1 ? 'end' : 'middle'}>
                  {timeLabel(times[i])}
                </text>
              ))}
            </g>
            {(area || stacked) &&
              series.map((s, k) => {
                const top = tops[k].map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('')
                const base =
                  stacked && k > 0
                    ? tops[k - 1].map((v, i) => `L${x(i).toFixed(1)},${y(v).toFixed(1)}`).reverse().join('')
                    : `L${x(n - 1).toFixed(1)},${y(0).toFixed(1)}L${x(0).toFixed(1)},${y(0).toFixed(1)}`
                return <path key={'a' + s.name} d={top + base + 'Z'} fill={s.color} fillOpacity={stacked ? 0.55 : 0.12} stroke="none" />
              })}
            {series.map((s, k) => (
              <path
                key={s.name}
                className="line"
                stroke={s.color}
                d={tops[k].map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('')}
              />
            ))}
            {hover !== null && (
              <g>
                <line className="cross" x1={x(hover)} x2={x(hover)} y1={PAD.t} y2={H - PAD.b} />
                {series.map((s, k) => (
                  <circle key={s.name} cx={x(hover)} cy={y(tops[k][hover] ?? 0)} r={4} fill={s.color} stroke="var(--panel)" strokeWidth={2} />
                ))}
              </g>
            )}
          </svg>
          {hover !== null && (
            <div className="tip" style={{ left: `${(x(hover) / W) * 100}%`, top: 4 }}>
              <div className="t">{new Date(times[hover] * 1000).toLocaleString()}</div>
              {series.map((s) => (
                <div key={s.name}>
                  <span className="sw" style={{ display: 'inline-block', width: 10, height: 3, background: s.color, marginRight: 6, verticalAlign: 'middle' }} />
                  {s.name}: <b>{format(s.values[hover] ?? 0)}</b>
                </div>
              ))}
              {stacked && series.length > 1 && (
                <div style={{ marginTop: 4, borderTop: '1px solid var(--border)', paddingTop: 4 }}>
                  Total: <b>{format(tops[tops.length - 1][hover] ?? 0)}</b>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
