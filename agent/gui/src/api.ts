// Organization: Data in Peta
// Author: Arpana Shrivastva

// Client for the agent's local API through the GUI server (session cookie + CSRF).

let csrf = ''
let onUnauthorized: () => void = () => {}

export const setCSRF = (t: string) => (csrf = t)
export const setUnauthorizedHandler = (f: () => void) => (onUnauthorized = f)

export class ApiError extends Error {
  status: number
  /** the JSON body of the error reply, when there was one */
  data?: Record<string, unknown>
  constructor(status: number, message: string, data?: Record<string, unknown>) {
    super(message)
    this.status = status
    this.data = data
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf
  const resp = await fetch(path, { method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body) })
  if (resp.status === 401 && !path.startsWith('/gui/')) onUnauthorized()
  if (resp.status === 204) return undefined as T
  const data = (resp.headers.get('content-type') ?? '').includes('json') ? await resp.json() : await resp.text()
  if (!resp.ok)
    throw new ApiError(
      resp.status,
      (typeof data === 'object' && data && 'error' in data ? String(data.error) : String(data)) || resp.statusText,
      typeof data === 'object' && data ? (data as Record<string, unknown>) : undefined
    )
  return data as T
}

export const get = <T>(p: string) => api<T>('GET', p)
export const post = <T>(p: string, b?: unknown) => api<T>('POST', p, b ?? {})
export const put = <T>(p: string, b: unknown) => api<T>('PUT', p, b)
export const del = <T>(p: string) => api<T>('DELETE', p)

export interface ServerStatus {
  name: string
  server: string
  state: string
  enrolled: boolean
  paused: boolean
  transport?: string
  cipher?: string
  offload?: string
  key_exchange?: string
  security?: string
  data_mode?: string
  session_id?: string
  client_name?: string
  /** this agent's client ID on that server */
  client_id?: string
  /** per service: verified | missing | mismatch | server_unproven | pending | n/a */
  token_states?: Record<string, string>
  connected_at?: number
  rtt_ms?: number
  last_error?: string
  draining: boolean
  plain_data: boolean
  services?: Record<string, string>
  active_streams: number
  cert_not_after?: number
  /** join request without a token: waiting | rejected */
  join?: string
  /** pairing code, shown on the server's Requests page too */
  pair_code?: string
}

/** The whole agent: overall state, every server; the top-level server
 * fields mirror the first server. */
export interface Status extends ServerStatus {
  state: string // connected | degraded | connecting | backoff | paused | stopped | unconfigured
  /** the agent's own name (Settings), or the host name */
  agent_name: string
  servers: ServerStatus[]
  active_streams: number
  version: string
}

export interface ServerView {
  name: string
  address: string
  transport?: string
  security?: string
  enrolled: boolean
  client_id?: string
  not_after?: number
  ca_pin?: string
  dir: string
  services: string[]
}

export interface Service {
  name: string
  target: string
  /** kept but not published: no registration, no traffic */
  disabled?: boolean
  weight?: number
  data_mode?: string
  health_report?: boolean
  labels?: Record<string, string>
  /** servers publishing it; empty = every server */
  servers?: string[]
  /** public ports asked of the server; empty = join the server's definition */
  endpoints?: Endpoint[]
  ssh_user?: string
  ssh_password?: string
  ssh_password_set?: boolean
  /** write-only: server name -> service token ("" removes it) */
  tokens?: Record<string, string>
  /** servers that have a service token for it */
  tokens_set?: string[]
  /** the agent's own periodic check of the local target */
  health?: { ok: boolean; ms: number; error?: string; checked: number; since: number }
}

export interface Endpoint {
  protocol: string
  port: number
}

export interface Protocol {
  name: string
  label: string
  kind: string
  default_port: number
  supported: boolean
  note?: string
}

export interface Settings {
  /** this agent's own name; "" = the host name */
  name?: string
  server: string
  transport: string
  data_mode: string
}

export interface Identity {
  enrolled: boolean
  client_id?: string
  not_after?: number
  ca_pin?: string
  state_dir: string
}

export interface Check {
  name: string
  ok: boolean
  detail?: string
}

export const when = (u?: number) => (u ? new Date(u * 1000).toLocaleString() : '—')

/** Tunnel encryption profiles (server/agent control channel is always post-quantum TLS). */
export const SECURITY: { id: string; label: string; note: string; disabled?: boolean }[] = [
  { id: 'none', label: 'Off · handshake only (fastest)', note: 'The handshake and control channel are always post-quantum encrypted; service data is sent unencrypted (lowest CPU).' },
  { id: 'fast', label: 'On · fast cipher', note: 'Service data encrypted: X25519 + ML-KEM-768 key exchange; AES-128-GCM on AES hardware, else ChaCha20-Poly1305.' },
  { id: 'pq1024', label: 'On · ML-KEM-1024', note: 'Service data encrypted with an ML-KEM-1024 key exchange (with P-384); same fast cipher.' },
  { id: 'pq1024-aes256', label: 'On · AES-256 + ML-KEM-1024 (IPsec, coming)', note: 'Needs the IPsec/ESP tunnel type of the fast path: not available yet.', disabled: true }
]
export const securityLabel = (id?: string) => SECURITY.find((x) => x.id === (id || 'none'))?.label ?? id ?? ''
