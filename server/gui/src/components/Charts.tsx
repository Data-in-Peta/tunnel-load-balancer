// Organization: Data in Peta
// Author: Arpana Shrivastva

import { maxOf } from '../api'
import { useState, type ReactNode } from 'react'

// Dashboard widgets: KPI tile with sparkline, donut, horizontal bars and a
// heatmap. Colors come from the --series-N (identity) and --seq-N (magnitude)
// tokens, so light and dark mode are each their own validated steps.

/** SERIES gives the categorical colors in fixed order; never cycled. */
export const SERIES = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => `var(--series-${i})`)
/** OTHER is the neutral used for the folded "Other" slice. */
export const OTHER = 'var(--muted)'

/** colorFor gives a key a stable color by its position in a stable key list. */
export function colorFor(keys: string[], key: string): string {
  if (key === 'Other') return OTHER
  const i = keys.indexOf(key)
  return i < 0 || i >= SERIES.length ? OTHER : SERIES[i]
}

export function Widget({ title, sub, className, children, right }: { title: string; sub?: ReactNode; className?: string; children: ReactNode; right?: ReactNode }) {
  return (
    <div className={'panel widget ' + (className ?? '')}>
      <div className="wh">
        <h2>{title}</h2>
        {right ?? (sub && <span className="sub">{sub}</span>)}
      </div>
      {children}
    </div>
  )
}

export function Sparkline({ values, color = 'var(--series-1)' }: { values: number[]; color?: string }) {
  if (values.length < 2 || values.every((v) => !v)) return <div className="spark" />
  const W = 200
  const H = 26
  const max = Math.max(maxOf(values), 1e-9)
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * W).toFixed(1)},${(H - 2 - (v / max) * (H - 4)).toFixed(1)}`)
  return (
    <div className="spark">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
        <path d={`M0,${H}L${pts.join('L')}L${W},${H}Z`} fill={color} fillOpacity={0.12} />
        <path d={`M${pts.join('L')}`} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
      </svg>
    </div>
  )
}

export function Kpi({
  label,
  value,
  unit,
  hint,
  tone,
  spark,
  className,
  title
}: {
  label: string
  value: ReactNode
  unit?: string
  hint?: ReactNode
  tone?: 'good' | 'warn' | 'bad'
  spark?: number[]
  className?: string
  title?: string
}) {
  return (
    <div className={'panel kpi ' + (className ?? 'w2')} title={title}>
      <div className="label">{label}</div>
      <div className="value">
        {value}
        {unit && <small>{unit}</small>}
      </div>
      {hint !== undefined && <div className={'hint ' + (tone ?? '')}>{hint}</div>}
      {spark && <Sparkline values={spark} />}
    </div>
  )
}

export interface Slice {
  key: string
  label?: ReactNode
  value: number
  color: string
}

/** Donut: share of a whole, at most 8 slices (fold the rest into Other). */
export function Donut({ items, format, center, centerSub, size = 150 }: { items: Slice[]; format: (v: number) => string; center?: string; centerSub?: string; size?: number }) {
  const [on, setOn] = useState<string | null>(null)
  const total = items.reduce((n, s) => n + s.value, 0)
  if (!total) return <div className="empty">No data in this time range.</div>
  const r = size / 2 - 6
  const rin = r * 0.62
  const cx = size / 2
  let a0 = -Math.PI / 2
  const gap = items.length > 1 ? 0.012 : 0
  const arcs = items.map((s) => {
    const sweep = (s.value / total) * Math.PI * 2
    const a1 = a0 + sweep
    const [s0, s1] = [a0 + gap, Math.max(a0 + gap, a1 - gap)]
    a0 = a1
    const p = (rad: number, a: number) => `${(cx + rad * Math.cos(a)).toFixed(2)},${(cx + rad * Math.sin(a)).toFixed(2)}`
    const large = s1 - s0 > Math.PI ? 1 : 0
    const d =
      sweep >= Math.PI * 2 - 1e-6
        ? `M${p(r, 0)}A${r},${r} 0 1 1 ${p(r, Math.PI)}A${r},${r} 0 1 1 ${p(r, 0)}M${p(rin, 0)}A${rin},${rin} 0 1 0 ${p(rin, Math.PI)}A${rin},${rin} 0 1 0 ${p(rin, 0)}Z`
        : `M${p(r, s0)}A${r},${r} 0 ${large} 1 ${p(r, s1)}L${p(rin, s1)}A${rin},${rin} 0 ${large} 0 ${p(rin, s0)}Z`
    return { s, d }
  })
  const hot = items.find((s) => s.key === on)
  return (
    <div className="donut">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label="share chart">
        {arcs.map(({ s, d }) => (
          <path
            key={s.key}
            d={d}
            fill={s.color}
            fillRule="evenodd"
            opacity={on && on !== s.key ? 0.35 : 1}
            onMouseEnter={() => setOn(s.key)}
            onMouseLeave={() => setOn(null)}
          >
            <title>{`${typeof s.label === 'string' ? s.label : s.key}: ${format(s.value)} (${((s.value / total) * 100).toFixed(1)} %)`}</title>
          </path>
        ))}
        <text x={cx} y={cx + 2} textAnchor="middle" className="center">
          {hot ? `${((hot.value / total) * 100).toFixed(0)} %` : (center ?? format(total))}
        </text>
        <text x={cx} y={cx + 18} textAnchor="middle" className="center-sub">
          {hot ? (typeof hot.label === 'string' ? hot.label : hot.key).slice(0, 18) : (centerSub ?? 'total')}
        </text>
      </svg>
      <ul>
        {items.map((s) => (
          <li key={s.key} className={on === s.key ? 'on' : ''} onMouseEnter={() => setOn(s.key)} onMouseLeave={() => setOn(null)}>
            <span className="sw-sq" style={{ background: s.color }} />
            <span className="k" title={s.key}>
              {s.label ?? s.key}
            </span>
            <span className="v">{format(s.value)}</span>
            <span className="p">{((s.value / total) * 100).toFixed(1)} %</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

export interface BarItem {
  key: string
  label?: ReactNode
  value: number
  hint?: string
  color?: string
}

/** HBars: ranked magnitudes, one hue; the value is printed at the end. */
export function HBars({ items, format, empty = 'No data in this time range.' }: { items: BarItem[]; format: (v: number) => string; empty?: string }) {
  const max = Math.max(0, ...items.map((i) => i.value))
  if (!items.length || !max) return <div className="empty">{empty}</div>
  return (
    <div className="hbars">
      {items.map((i) => (
        <div className="hbar" key={i.key} title={i.hint ?? `${i.key}: ${format(i.value)}`}>
          <span className="k">{i.label ?? i.key}</span>
          <span className="track">
            <span className="fill" style={{ display: 'block', width: `${Math.max(1.5, (i.value / max) * 100)}%`, background: i.color }} />
          </span>
          <span className="v">{format(i.value)}</span>
        </div>
      ))}
    </div>
  )
}

/** Heatmap: rows x time buckets, one hue light (few) to dark (many). */
export function Heatmap({
  rows,
  times,
  value,
  format,
  timeLabel
}: {
  rows: string[]
  times: number[]
  value: (row: string, ts: number) => number
  format: (v: number) => string
  timeLabel: (ts: number) => string
}) {
  const [tip, setTip] = useState<{ x: number; y: number; text: string } | null>(null)
  if (!rows.length || !times.length) return <div className="empty">No data in this time range.</div>
  let max = 0
  for (const r of rows) for (const t of times) max = Math.max(max, value(r, t))
  const step = (v: number) => (v <= 0 ? 0 : 1 + Math.min(3, Math.floor((v / Math.max(max, 1)) * 4 - 1e-9)))
  const cols = `minmax(70px, 22%) repeat(${times.length}, minmax(0, 1fr))`
  return (
    <div style={{ position: 'relative' }} onMouseLeave={() => setTip(null)}>
      <div className="heat" style={{ gridTemplateColumns: cols }}>
        {rows.map((r) => (
          <Row key={r}>
            <span className="rowk" title={r}>
              {r || '(no route)'}
            </span>
            {times.map((t) => {
              const v = value(r, t)
              return (
                <span
                  key={t}
                  className="cell"
                  style={{ background: `var(--seq-${step(v)})` }}
                  onMouseEnter={(e) => {
                    const box = (e.currentTarget.parentElement as HTMLElement).getBoundingClientRect()
                    const c = e.currentTarget.getBoundingClientRect()
                    setTip({ x: c.left - box.left + c.width / 2, y: c.top - box.top, text: `${r || '(no route)'} · ${timeLabel(t)}: ${format(v)}` })
                  }}
                />
              )
            })}
          </Row>
        ))}
        <span />
        {times.map((t, i) => (
          <span key={t} className="ax" style={{ textAlign: 'center', visibility: i === 0 || i === times.length - 1 || i === Math.floor(times.length / 2) ? 'visible' : 'hidden', whiteSpace: 'nowrap' }}>
            {i === 0 || i === times.length - 1 || i === Math.floor(times.length / 2) ? timeLabel(t) : '.'}
          </span>
        ))}
      </div>
      <div className="heat-scale" style={{ marginTop: 8 }}>
        <span>fewer</span>
        {[1, 2, 3, 4].map((i) => (
          <span key={i} className="sw-sq" style={{ background: `var(--seq-${i})` }} />
        ))}
        <span>more (max {format(max)})</span>
      </div>
      {tip && (
        <div className="float-tip" style={{ left: tip.x, top: tip.y - 4 }}>
          {tip.text}
        </div>
      )}
    </div>
  )
}

function Row({ children }: { children: ReactNode }) {
  return <>{children}</>
}
