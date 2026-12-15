// Organization: Data in Peta
// Author: Arpana Shrivastva

// API client for the TunnelLB management API. The browser session is an
// HttpOnly cookie; changes carry the CSRF token returned at login / by /auth/me.

export type Role = 'viewer' | 'operator' | 'admin'

export interface Me {
  id: string
  username: string
  role: Role
  csrf?: string
  expires_at?: number
  must_change?: boolean
}

let csrf = ''
let onUnauthorized: () => void = () => {}

export function setCSRF(token: string) {
  csrf = token
}

export function setUnauthorizedHandler(f: () => void) {
  onUnauthorized = f
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf
  const resp = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body)
  })
  if (resp.status === 401 && !path.endsWith('/auth/login')) onUnauthorized()
  if (resp.status === 204) return undefined as T
  const ct = resp.headers.get('content-type') ?? ''
  const data = ct.includes('json') ? await resp.json() : await resp.text()
  if (!resp.ok) {
    const msg = typeof data === 'object' && data && 'error' in data ? String((data as { error: string }).error) : String(data)
    throw new ApiError(resp.status, msg || resp.statusText)
  }
  return data as T
}

export const get = <T>(p: string) => api<T>('GET', p)
export const post = <T>(p: string, b?: unknown) => api<T>('POST', p, b ?? {})
export const patch = <T>(p: string, b: unknown) => api<T>('PATCH', p, b)
export const put = <T>(p: string, b: unknown) => api<T>('PUT', p, b)
export const del = <T>(p: string) => api<T>('DELETE', p)
export const enc = encodeURIComponent

// ---- types (subset of the API responses) ----

export interface Tunnel {
  cipher?: string
  offload?: string
  key_exchange?: string
  session_id: string
  client_id: string
  client_name: string
  transport: string
  data_mode: string
  data_ready: boolean
  peer: string
  connected_at: number
  last_heartbeat: number
  rtt_ms: number
  streams: number
  bytes_in: number
  bytes_out: number
  draining: boolean
  agent_version: string
  hostname: string
  os: string
  arch: string
}

export interface Client {
  id: string
  name: string
  platform: string
  status: 'pending' | 'active' | 'disabled' | 'revoked'
  tags: Record<string, string>
  allowed_modes: string[]
  bandwidth_bps: number
  max_streams: number
  auto_ports?: string
  draining: boolean
  cert_not_after?: number
  hostname: string
  os: string
  arch: string
  agent_version: string
  last_peer: string
  last_seen: number
  created_at: number
  online: boolean
  tunnel?: Tunnel
}

export interface Instance {
  id: string
  service: string
  client_id: string
  client_name: string
  target: string
  data_mode: string
  weight: number
  max_conns: number
  healthy: boolean
  healthy_since?: number
  last_check?: number
  last_error?: string
  draining: boolean
  eligible: boolean
  active_connections: number
  total_connections: number
  failures: number
  bytes_in: number
  bytes_out: number
}

export interface PortStatus {
  port: number
  kind: string
  service: string
  state: 'listening' | 'error' | 'off'
  error?: string
  since?: number
}

/** A public port of a service (stored as a route). */
export interface Route {
  id: string
  service_id: string
  service?: string
  /** how the gateway serves it */
  listener: 'http' | 'https' | 'tcp' | 'ssh'
  /** protocol from the catalog, e.g. rdp, mysql */
  protocol: string
  port: number
  tls_cert_file: string
  tls_key_file: string
  enabled: boolean
  created_at: number
  status?: PortStatus
}

export interface Protocol {
  name: string
  label: string
  kind: string
  default_port: number
  supported: boolean
  note?: string
}

/** An agent asking to join without an enrollment token. */
export interface JoinRequest {
  id: string
  code: string
  hostname: string
  os: string
  arch: string
  peer: string
  status: 'pending' | 'approved' | 'rejected'
  client_id?: string
  client_name?: string
  detail?: string
  decided_by?: string
  created_at: number
  seen_at: number
  suggested_name: string
  exists: boolean
}

export interface ServiceRequest {
  id: string
  client_id: string
  client_name: string
  service_name: string
  /** service: new service; grant: join an existing one; ports: move the service to new public ports */
  kind: 'service' | 'grant' | 'ports'
  /** kind ports: the service's public ports now */
  current?: { protocol: string; port: number }[]
  ports: { protocol: string; port: number }[]
  target: string
  ssh_user: string
  status: 'pending' | 'approved' | 'rejected'
  detail: string
  problem?: string
  created_at: number
  updated_at: number
}

export interface Service {
  id: string
  name: string
  protocol: 'tcp' | 'http'
  enabled: boolean
  algorithm: string
  hash_key: string
  retry_budget: number
  slow_start_s: number
  max_conns: number
  idle_timeout_s: number
  health_type: string
  health_path: string
  health_expect: string
  health_interval_ms: number
  health_timeout_ms: number
  health_rise: number
  health_fall: number
  created_at: number
  instances: Instance[]
  healthy_instances: number
  active_connections: number
  total_connections: number
  failures: number
  no_backend: number
  routes?: Route[]
}

export interface Grant {
  service_id: string
  client_id: string
  weight: number
  max_conns: number
  enabled: boolean
  draining: boolean
  /** when the grant's service token was created (unix seconds) */
  token_created_at: number
  /** only in the answer that created it */
  service_token?: string
}

export interface Status {
  version: string
  uptime_s: number
  ca_pin: string
  tunnel_listen: string
  quic: boolean
  plain_listen: string
  public_names: string[] | null
  clients_total: number
  tunnels: number
  services: number
  instances_healthy: number
  instances_unhealthy: number
  bytes_in: number
  bytes_out: number
  auth_failures: number
}

export interface Point {
  ts: number
  bytes_in: number
  bytes_out: number
  connections_total: number
  failures_total: number
  no_backend_total: number
  active_connections: number
  tunnels: number
  instances_healthy: number
  instances_unhealthy: number
  auth_failures_total: number
  stream_open_avg_ms: number
}

export interface AuditEvent {
  id: number
  ts: number
  actor: string
  action: string
  object_type: string
  object_id: string
  source_ip: string
  result: string
  detail: string
}

export interface AuditGroup {
  key: string
  count: number
  denied: number
}

export interface AuditBucket {
  ts: number
  changes: number
  denied: number
  logins: number
  connects: number
  disconnects: number
}

/** /tlb_api/v1/audit/summary: the Security dashboard. */
export interface AuditSummary {
  step: number
  since: number
  truncated: boolean
  totals: { events: number; changes: number; denied: number; logins: number; failed_logins: number; connects: number; disconnects: number; actors: number; source_ips: number }
  series: AuditBucket[]
  by_actor_kind: AuditGroup[]
  by_change: AuditGroup[]
  by_user: AuditGroup[]
  by_denied_action: AuditGroup[]
  by_denied_source: AuditGroup[]
  by_reconnects: AuditGroup[]
  recent_denied: AuditEvent[]
  recent_changes: AuditEvent[]
}

/** actorKind: person, automatic (approvals by policy) or agent. */
export const actorKind = (actor: string) =>
  actor.startsWith('agent:') ? 'agent' : actor === 'auto' || actor === 'system' || actor === '' || actor.startsWith('auto:') || actor.startsWith('system:') ? 'automatic' : 'person'

export interface User {
  id: string
  username: string
  role: Role
  disabled: boolean
  created_at: number
}

export interface Enrollment {
  id: string
  client_id: string
  expires_at: number
  max_uses: number
  uses: number
  created_by: string
  created_at: number
  consumed_at: number
}

export interface IPRule {
  id: string
  cidr: string
  action: 'allow' | 'deny'
  scope: 'public' | 'tunnel' | 'api'
  note: string
  created_at: number
}

export const ALGORITHMS = [
  'ip-port-modulo',
  'round-robin',
  'weighted-round-robin',
  'least-connections',
  'weighted-least-connections',
  'consistent-hash',
  'random',
  'p2c'
]

// ---- formatting ----

export function bytes(n: number): string {
  if (!n) return '0 B'
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024
    i++
  }
  return `${n >= 100 || i === 0 ? n.toFixed(0) : n.toFixed(1)} ${u[i]}`
}

export function rate(bps: number): string {
  const bits = bps * 8
  if (bits < 1000) return `${bits.toFixed(0)} bit/s`
  const u = ['kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s']
  let v = bits / 1000
  let i = 0
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000
    i++
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`
}

export function ago(unix?: number): string {
  if (!unix) return '—'
  const s = Math.max(0, Math.floor(Date.now() / 1000 - unix))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function dur(sec: number): string {
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d) return `${d}d ${h}h`
  if (h) return `${h}h ${m}m`
  return `${m}m ${Math.floor(sec % 60)}s`
}

export function when(unix?: number): string {
  if (!unix) return '—'
  return new Date(unix * 1000).toLocaleString()
}

export const rank: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }

/** maxOf is Math.max over an array without spreading it into arguments
 * (a spread of a long series overflows the call stack); 0 when empty. */
export function maxOf(xs: readonly number[]): number {
  let m = 0
  for (const x of xs) if (x > m) m = x
  return m
}
