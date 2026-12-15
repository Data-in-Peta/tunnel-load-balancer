// Organization: Data in Peta
// Author: Arpana Shrivastva

import type { Point } from '../api'

// Per-second rates between consecutive history samples (counters are cumulative).
export function rates(pts: Point[]) {
  const times: number[] = []
  const inB: number[] = []
  const outB: number[] = []
  const conns: number[] = []
  const fails: number[] = []
  for (let i = 1; i < pts.length; i++) {
    const a = pts[i - 1]
    const b = pts[i]
    const dt = Math.max(1, b.ts - a.ts)
    const pos = (v: number) => Math.max(0, v) / dt // a server restart resets counters
    times.push(b.ts)
    inB.push(pos(b.bytes_in - a.bytes_in))
    outB.push(pos(b.bytes_out - a.bytes_out))
    conns.push(pos(b.connections_total - a.connections_total))
    fails.push(pos(b.failures_total - a.failures_total + (b.no_backend_total - a.no_backend_total)))
  }
  return { times, inB, outB, conns, fails }
}
