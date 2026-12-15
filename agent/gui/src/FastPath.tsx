// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { get, put, when } from './api'
import { Modal } from './Dialog'

// Same panel as the server GUI's Settings > Fast path (server/gui/src/pages/
// FastPath.tsx); the agent saves through its local API instead.

type Toast = (msg: string, err?: boolean) => void

function usePoll<T>(path: string, ms: number) {
  const [data, setData] = useState<T | null>(null)
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])
  useEffect(() => {
    let live = true
    const load = () => get<T>(path).then((d) => live && setData(d)).catch(() => {})
    load()
    const id = setInterval(() => !document.hidden && load(), ms)
    return () => {
      live = false
      clearInterval(id)
    }
  }, [path, ms, tick])
  return { data, reload }
}

function Badge({ kind, children }: { kind: 'good' | 'warn' | 'bad' | 'neutral' | 'info'; children: ReactNode }) {
  return <span className={'badge ' + kind}>{children}</span>
}

function useAction(toast: Toast) {
  return async (f: () => Promise<unknown>, ok?: string, after?: () => void) => {
    try {
      await f()
      if (ok) toast(ok)
      after?.()
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
}

function Confirm({ title, text, danger, onYes, onClose }: { title: string; text: ReactNode; danger?: boolean; onYes: () => void; onClose: () => void }) {
  return (
    <Modal
      title={title}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className={danger ? 'danger' : 'primary'} onClick={() => (onYes(), onClose())}>
            Confirm
          </button>
        </>
      }
    >
      <p>{text}</p>
    </Modal>
  )
}

// Settings > Fast path: which port VPP/DPDK takes, its address and gateway,
// on/off, worker (RX) threads and RX queues. The agent saves the choice; the
// fast-path package's root helper applies it and reports back.

export interface FPSettings {
  enabled: boolean
  pci: string
  interface: string
  address: string
  gateway: string
  workers: number
  rx_queues: number
  cpu_mode?: string
  crypto_offload?: string
  request_id?: string
  saved_at?: number
  saved_by?: string
}

export interface FPNic {
  pci: string
  name: string
  driver: string
  kernel_driver: string
  model: string
  mac: string
  link: string
  speed_mbps: number
  addresses: string[]
  gateway: string
  default_route: boolean
  rx_queues: number
  rx_queues_source?: string
  rx_queues_note?: string
  rx_interrupts?: string
  /** other ports of the same NIC: bound together with this one */
  siblings?: string[]
  in_fast_path: boolean
  tap_twin?: string
  dpdk: boolean
  dpdk_note?: string
  iommu_shared?: boolean
}

export interface FPStatus {
  state: 'applying' | 'running' | 'stopped' | 'failed' | string
  message: string
  request_id: string
  time: number
  applied?: FPSettings
}

export interface FPView {
  installed: boolean
  settings: FPSettings
  saved: boolean
  pending: boolean
  status?: FPStatus
  nics: FPNic[]
  cpus: number
  max_workers: number
  crypto?: CryptoInfo
}

/** CPU crypto instructions and accelerators of this host (common/cryptoinfo). */
export interface CryptoInfo {
  arch: string
  cpu_model?: string
  cpu_features: string[]
  aes_hardware: boolean
  accelerators: { kind: string; model: string; pci: string; id: string; function: string; driver?: string; vfs?: number; dpdk: boolean; note?: string }[]
  kernel_drivers?: string[]
  proxy_cipher: string
  proxy_offload: string
  fast_path_engine: string
}

/** EncryptionPanel: which hardware each tunnel type uses for encryption on this host. */
export function EncryptionPanel({ c }: { c: CryptoInfo }) {
  return (
    <div className="panel stack">
      <div className="panel-head">
        <div>
          <h2>Encryption Offload</h2>
          <span className="sub">{c.cpu_model || c.arch}</span>
        </div>
      </div>
      <table>
        <tbody>
          <tr>
            <td>Handshake / control</td>
            <td>Post-quantum TLS 1.3 (ML-KEM hybrid key exchange), always</td>
          </tr>
          <tr>
            <td>QUIC / TLS tunnels</td>
            <td>
              {c.proxy_offload} <span className="help">· prefers {c.proxy_cipher}</span>
            </td>
          </tr>
          <tr>
            <td>IPsec / ESP tunnels</td>
            <td>
              {c.fast_path_engine} <span className="help">· fast path</span>
            </td>
          </tr>
          <tr>
            <td>CPU instructions</td>
            <td>
              {c.cpu_features.length ? (
                <span className="row" style={{ gap: 6 }}>
                  {c.cpu_features.map((f) => (
                    <span key={f} className="chip">
                      {f}
                    </span>
                  ))}
                </span>
              ) : (
                <Badge kind="warn">no AES instructions</Badge>
              )}
            </td>
          </tr>
          <tr>
            <td>Accelerators</td>
            <td>
              {c.accelerators.length === 0 ? (
                <span className="help">none (no Intel QAT or AMD CCP on this host)</span>
              ) : (
                <span className="stack" style={{ gap: 4 }}>
                  {c.accelerators.map((a) => (
                    <span key={a.pci} title={a.note}>
                      <b>{a.kind}</b> {a.model} <span className="mono help">{a.pci}</span> {a.function === 'virtual' ? 'VF' : 'PF'}
                      {a.driver ? <span className="help"> · {a.driver}</span> : null}
                      {a.vfs ? <span className="help"> · {a.vfs} VFs</span> : null}{' '}
                      {a.dpdk ? <Badge kind="good">fast path</Badge> : <Badge kind="neutral">not for DPDK</Badge>}
                    </span>
                  ))}
                </span>
              )}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  )
}

const STATE_KIND: Record<string, 'good' | 'warn' | 'bad' | 'neutral' | 'info'> = {
  running: 'good',
  stopped: 'neutral',
  applying: 'info',
  failed: 'bad'
}

const speed = (n: FPNic) => (n.speed_mbps >= 1000 ? `${n.speed_mbps / 1000} Gb/s` : n.speed_mbps ? `${n.speed_mbps} Mb/s` : '')

export function FastPathPanel({ toast }: { toast: Toast }) {
  const { data, reload } = usePoll<FPView>('/tlb_api/v1/fastpath', 3000)
  const run = useAction(toast)
  const [v, setV] = useState<FPSettings | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [prepare, setPrepare] = useState(false)

  useEffect(() => {
    if (data && !v) setV(data.settings)
  }, [data, v])
  if (!data || !v) return null

  const nic = data.nics.find((n) => n.pci === v.pci)
  const st = data.status
  const changed = JSON.stringify(strip(v)) !== JSON.stringify(strip(data.settings))
  const set = (p: Partial<FPSettings>) => setV({ ...v, ...p })
  const pick = (n: FPNic) =>
    set({
      pci: n.pci,
      interface: n.name,
      address: n.addresses[0] ?? (n.pci === data.settings.pci ? data.settings.address : ''),
      gateway: n.gateway || (n.pci === data.settings.pci ? data.settings.gateway : ''),
      rx_queues: Math.min(v.rx_queues || 1, Math.max(n.rx_queues, 1))
    })
  const maxRx = Math.max(nic?.rx_queues ?? 1, 1)
  const balanced = (v.cpu_mode ?? 'balanced') === 'balanced'
  const save = () =>
    run(
      () => put('/tlb_api/v1/fastpath', strip(v)),
      v.enabled ? 'Saved; the fast path is being applied' : 'Saved; the fast path is being switched off',
      () => (setV(null), reload())
    )
  const showForm = data.installed || prepare || data.saved
  const state = data.pending ? { kind: 'info' as const, text: 'applying' } : !data.installed ? { kind: 'neutral' as const, text: 'not installed' } : st ? { kind: STATE_KIND[st.state] ?? 'neutral', text: st.state } : null

  return (
    <div className="panel stack fp">
      <div className="panel-head">
        <div>
          <h2>Fast Path</h2>
          <span className="sub">DPDK / VPP</span>
        </div>
        <div className="row" style={{ gap: 10 }}>
          {state && <Badge kind={state.kind}>{state.text}</Badge>}
          <label className="switch" title={v.enabled ? 'On: VPP takes the selected port' : 'Off: the port stays with the kernel'}>
            <input type="checkbox" checked={v.enabled} onChange={(e) => (set({ enabled: e.target.checked }), setPrepare(true))} aria-label="Use the fast path on this agent host" />
          </label>
        </div>
      </div>

      {st?.message && (
        <div className={st.state === 'failed' ? 'error' : 'notice'}>
          {st.message} <span className="help">· {when(st.time)}</span>
        </div>
      )}

      {!showForm ? (
        <div className="empty-state">
          <div>
            <b>Not installed on this agent host</b>
            <span>
              Install the <code>tlb-fastpath</code> bundle to hand a port to VPP.
            </span>
          </div>
          <button className="small" onClick={() => setPrepare(true)}>
            Prepare settings
          </button>
        </div>
      ) : (
        <>
          <div className="pick-grid" role="radiogroup" aria-label="Port">
            {data.nics.map((n) => {
              const usable = n.dpdk && !n.iommu_shared
              const why = n.iommu_shared ? 'shares its IOMMU group' : n.dpdk_note
              const on = v.pci === n.pci
              return (
                <button
                  key={n.pci}
                  type="button"
                  role="radio"
                  aria-checked={on}
                  className={'pick' + (on ? ' on' : '')}
                  disabled={!usable}
                  title={usable ? `${n.model} · ${n.in_fast_path ? `${n.driver} (VPP), kernel ${n.kernel_driver || '?'}` : n.driver || 'no driver'}` : `Not usable: ${why || 'no DPDK support'}`}
                  onClick={() => pick(n)}
                >
                  <span className="pick-top">
                    <span className={'dot ' + (n.link === 'up' ? 'good' : n.link === 'down' ? 'bad' : 'neutral')} />
                    <b>{n.name || n.pci}</b>
                    <span className="pick-meta">{speed(n) || n.link}</span>
                  </span>
                  <span className="pick-sub">{n.model}</span>
                  <span className="pick-sub mono">{n.addresses[0] || (n.name ? n.pci : 'no address')}</span>
                </button>
              )
            })}
          </div>
          {nic?.siblings?.length ? <p className="help" style={{ margin: 0 }}>Bound with it (same card): {nic.siblings.join(', ')}</p> : null}

          <div className="form cols-3">
            <label>
              Address
              <input className="mono" value={v.address} placeholder="203.0.113.10/29" onChange={(e) => set({ address: e.target.value.trim() })} />
            </label>
            <label>
              Gateway
              <input className="mono" value={v.gateway} placeholder="203.0.113.9" onChange={(e) => set({ gateway: e.target.value.trim() })} />
            </label>
            <label>
              CPU use
              <span className="seg" role="group" aria-label="CPU use">
                <button type="button" className={balanced ? 'on' : ''} title="RX threads rest when idle" onClick={() => set({ cpu_mode: 'balanced' })}>
                  Balanced
                </button>
                <button type="button" className={!balanced ? 'on' : ''} title="Always polling: one core at 100% per RX thread" onClick={() => set({ cpu_mode: 'performance' })}>
                  Performance
                </button>
              </span>
            </label>
            <label title={balanced && nic?.rx_interrupts === 'no' ? 'Not used in balanced mode: this port has no RX interrupts' : 'VPP worker threads that receive packets'}>
              RX threads
              <span className="with-suffix">
                <input type="number" min={0} max={data.max_workers} value={v.workers} onChange={(e) => set({ workers: Math.max(0, Math.min(data.max_workers, Number(e.target.value) || 0)) })} />
                <span>of {data.max_workers}</span>
              </span>
            </label>
            <label title={nic?.rx_queues_note ? 'No RSS on this port: only one queue is used' : nic?.rx_queues_source === 'dpdk' ? 'Receive queues of the port' : 'Receive queues (maximum is an estimate)'}>
              RX queues
              <span className="with-suffix">
                <input type="number" min={1} max={maxRx} value={v.rx_queues} onChange={(e) => set({ rx_queues: Math.max(1, Math.min(maxRx, Number(e.target.value) || 1)) })} />
                <span>of {maxRx}</span>
              </span>
            </label>
            <label title={`IPsec / ESP encryption engine. Auto now: ${data.crypto?.fast_path_engine ?? '?'}`}>
              Crypto offload
              <span className="seg" role="group" aria-label="Crypto offload">
                {[
                  ['auto', 'Auto', 'Accelerator (QAT / CCP) when present, else the CPU'],
                  ['qat', 'QAT', 'Intel QAT or AMD CCP through DPDK (async)'],
                  ['cpu', 'CPU', "VPP's native engine on AES-NI / VAES"],
                  ['software', 'Software', 'OpenSSL']
                ].map(([id, label, tip]) => (
                  <button
                    key={id}
                    type="button"
                    className={(v.crypto_offload || 'auto') === id ? 'on' : ''}
                    title={tip}
                    disabled={id === 'qat' && !data.crypto?.accelerators.some((a) => a.dpdk)}
                    onClick={() => set({ crypto_offload: id })}
                  >
                    {label}
                  </button>
                ))}
              </span>
            </label>
          </div>

          {v.enabled && nic?.default_route && <div className="notice">{nic.name || nic.pci} carries the default route: its connections pause for a few seconds while the fast path starts.</div>}

          <div className="panel-foot">
            <span className="help">{data.saved && data.settings.saved_at ? `Saved ${when(data.settings.saved_at)} by ${data.settings.saved_by}` : ''}</span>
            <div className="row">
              {changed && (
                <button className="ghost" onClick={() => setV(data.settings)}>
                  Undo
                </button>
              )}
              <button className="primary" onClick={() => setConfirm(true)} disabled={!changed && !(data.status?.state === 'failed')}>
                Save and apply
              </button>
            </div>
          </div>
        </>
      )}
      {confirm && (
        <Confirm
          title="Fast Path"
          danger={v.enabled}
          text={
            v.enabled
              ? `Give ${nic?.name || v.pci} to VPP with ${v.address}${v.gateway ? ` via ${v.gateway}` : ''}, ${v.workers} RX thread(s), ${v.rx_queues} RX queue(s)? Host services stay reachable through the tap twin.`
              : 'Switch the fast path off? The port goes back to the kernel and its normal network configuration.'
          }
          onYes={save}
          onClose={() => setConfirm(false)}
        />
      )}
    </div>
  )
}

function strip(s: FPSettings): FPSettings {
  return { enabled: s.enabled, pci: s.pci, interface: s.interface, address: s.address, gateway: s.gateway, workers: s.workers, rx_queues: s.rx_queues, cpu_mode: s.cpu_mode ?? 'balanced', crypto_offload: s.crypto_offload || 'auto' }
}
