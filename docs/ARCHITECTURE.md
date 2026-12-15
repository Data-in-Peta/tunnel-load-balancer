# TunnelLB — Architecture (v1.1 addendum)

This document extends *TunnelLB Architecture & Product Requirements v1.0*
(9 November 2026). Everything in v1.0 still applies unless this document
changes it. v1.1 adds four requirements:

1. **One gateway, many services; one service, many clients.** Each service is
   load-balanced across several backend hosts (clients).
2. **Encryption is configurable.** A tunnel can run encrypted or unencrypted.
3. **DPDK is optional on both sides.** Server and client can move tunnel traffic
   over DPDK-owned NICs for high throughput.
4. **Target: 100 Gbps aggregate at the gateway**, on Intel, Mellanox/NVIDIA,
   Broadcom and virtio/cloud NICs, on a separate copy of EasySDWAN's DPDK/VPP
   stack.

---

## 1. Decisions at a glance

| Topic | Decision |
|---|---|
| Data planes | Two engines, selectable per service: a **proxy engine** (the v1.0 design) and a **fast-path engine** (packet-level, VPP/DPDK). |
| Proxy engine language | **Go**: server, agent and CLI. One codebase cross-compiles to Linux x86_64/ARM64 and Windows. |
| Fast-path language | **C, as a VPP plugin** (`tunnellb_plugin.so`) on TunnelLB's own VPP 26.02 build, linked to the **shared DiP DPDK** at `/usr/local/lib/dip/dpdk` (sources copied from EasySDWAN into this repo). |
| Fast-path tunnel | **ESP-in-UDP** (RFC 3948, NAT-T) for the encrypted and integrity modes; plain UDP encapsulation for `none`. No home-made crypto. |
| Fast-path keys | Derived from the client's mutual-TLS control session (TLS exporter, RFC 5705). No IKE daemon. |
| Encryption modes | `encrypt` (default), `integrity`, `none`. The server's policy decides which modes each client may use. |
| Control plane | Go. Programs VPP over its binary API with **GoVPP** (the FD.io Go binding). |
| Config store | SQLite on the gateway (v1.0). A storage interface allows Postgres/YugabyteDB later for multi-gateway HA. |
| Log store (LOG-DB) | **ClickHouse** (database `dip_tunnellb`) or **CSV files** (one per partition per table, same partitioning): every transaction (success and failure), the audit trail, server health and instance health changes. Batched, non-blocking writes; bounded queue while the store is unavailable. |
| Proxy multiplexing | QUIC streams (quic-go), or yamux over TLS/TCP or plain TCP. No custom stream protocol. |

---

## 2. Service and instance model

```
Gateway (one public IP)
├── Service "web"    app.example.com:443   engine: proxy      algorithm: least-conn
│     ├── instance → Client A  127.0.0.1:8080  weight 2
│     ├── instance → Client B  127.0.0.1:8080  weight 1
│     └── instance → Client D  127.0.0.1:9000  weight 1
├── Service "api"    api.example.com:443   engine: proxy      algorithm: round-robin
│     ├── instance → Client A  127.0.0.1:7000
│     └── instance → Client C  127.0.0.1:7000
└── Service "db-ro"  public :5433/tcp      engine: fastpath   algorithm: maglev
      ├── instance → Client C  127.0.0.1:5432
      └── instance → Client E  127.0.0.1:5432
```

- A **service** is the public side: a hostname, a path or a public port. It also
  owns the load-balancing policy, the health check and the engine.
- An **instance** is one client offering that service at its own local
  endpoint. Instances of one service may use different local ports.
- The model is **many-to-many**. One client can be an instance of many
  services, and it carries all of them over **one tunnel**.
- An instance exists only if the server's policy allows that client to join
  that service. Clients cannot add themselves to a service.

| Setting | Lives on | Why |
|---|---|---|
| Engine, algorithm, affinity, health check | Service | All instances of one service must behave the same |
| Weight, max connections, drain state | Instance | Capacity differs from host to host |
| Encryption mode, transport, I/O backend (kernel / AF_XDP / DPDK) | Tunnel (client) | A property of the link, shared by all services on it |

A fast-path service accepts only clients whose tunnel supports the fast path.
The server checks this when an instance registers.

**One agent, several servers (agent side, 2026-11-12).** An agent may keep a
tunnel to several independent servers (each with its own CA, store and
public address). It enrolls with each separately and keeps one identity per
server (`state_dir/servers/<name>/`; the older single server stays in
`state_dir` as `default`). Each service lists the servers that publish it
(empty = all): several servers give it several public entry points (HA via
DNS/GSLB), one server per service gives services separate public IPs. A
stream is only relayed to a service published through the server it came
from. Servers do not share state with each other; multi-gateway HA with a
shared store is still future work.

---

## 3. Why two engines

DPDK takes the NIC away from the kernel, and with it the kernel's TCP stack. A
reverse proxy needs TCP twice: to the internet user and to the local service.
Running the v1.0 proxy design on DPDK would mean a userspace TCP stack at both
ends, and QUIC/TLS processing would still be the bottleneck. So:

| | Proxy engine (default) | Fast-path engine |
|---|---|---|
| Works on | Connections and HTTP requests | IP packets of a flow |
| Features | Everything in v1.0: Host/SNI/path routing, TLS termination, every LB algorithm | Raw TCP/UDP services, L4 load balancing, client source IP preserved |
| Not available | — | HTTP routing, TLS termination (no TCP stack at the gateway) |
| I/O | Kernel sockets | VPP on DPDK (gateway); VPP, or kernel IPsec on the client |
| Platforms | Linux, Windows, later iOS | Linux |
| Throughput | A few Gbps per core | Designed for 100 Gbps aggregate |

---

## 4. Proxy engine

This is the v1.0 design, with these choices:

- **Transports:** QUIC (quic-go); TLS 1.3 over TCP + yamux as the fallback;
  plain TCP + yamux for `none`. QUIC cannot run unencrypted, so `none` always
  uses TCP. In the proxy engine, `integrity` is carried exactly like
  `encrypt` (TLS); its cheaper form exists only in the fast path.
- **Control stream:** stream 0 carries HELLO, REGISTER_SERVICE, HEARTBEAT,
  CONFIG_UPDATE, CERT_RENEW, HEALTH_REPORT and ERROR, as length-prefixed JSON
  envelopes (`common/proto`). Authentication is the mutual-TLS handshake
  itself, so there is no separate AUTH message. Each proxied
  connection opens a new stream with a short header naming the service ID. Flow
  control and backpressure come from QUIC or yamux.
- **Identity:** the server runs a small CA. During enrollment, the agent
  generates its private key on its own host and sends a CSR together with the
  one-time token, so the key never leaves the client. Revocation is a deny-list
  check during the handshake.
- **Unencrypted mode:** identity is still mandatory. The agent first
  authenticates on a mutual-TLS control connection, which issues a session
  ticket. The plain data connection then presents that ticket, bound to the
  session, and it expires with the session.

### 4.1 Implementation status (2026-11-09)

The proxy engine is implemented: `tunnellb-server`, the `tunnellb` CLI and
`tunnellb-agent`. The end-to-end tests (`server/api/e2e_test.go`) cover:

- Enrollment: single-use tokens; a wrong CA pin is refused.
- Transports: QUIC; automatic TLS fallback when UDP is blocked; the `none`
  data mode, and refusal of a mode the client is not allowed to use.
- Gateway: one public port per service endpoint (HTTP, HTTPS termination,
  SSH jump host, raw TCP / TLS pass-through); see "Per-service public
  ports" below. (Shared HTTP/HTTPS listeners with host routing were
  removed in 2026-11.)
- Load balancing: round-robin and weighted round-robin splits.
- Health: failover and recovery.
- Operations: drain, disconnect, revocation, rejection of unauthorized
  registrations, and audit records.

A first deployment on a public test server, with gateway ports 8080/8443
alongside an existing web server, passed the same checks from behind NAT.

Not yet built:

- The web GUI.
- Windows Service integration for the agent (the agent runs on Windows from
  the console today).
- The agent's local management API.
- The fast path (§5).

---

## 5. Fast-path engine (VPP)

### 5.1 Why VPP and not raw DPDK

EasySDWAN already ships VPP 26.02 on DPDK 25.11.2, and TunnelLB keeps its own
copy (§7). VPP provides the pieces a 100G tunnel gateway needs:

- Multi-core vector packet processing.
- IPsec with ESP-in-UDP and async crypto, including Intel QAT offload (through
  DPDK's QAT driver) and native AES-NI/VAES engines.
- NAT44-ED, and `linux-cp`, which lets the kernel keep using the same NIC.
- A Maglev load-balancer plugin (`lb`) to learn from.

Raw DPDK would mean rebuilding all of that. TunnelLB adds one VPP plugin, in
the same style as `sdwan-plugin`.

### 5.2 Packet walk (gateway)

```
 user U ──TCP SYN──▶ VIP:5433 (DPDK NIC, VPP)
                         │
                tunnellb-lb node (ip4-unicast feature arc)
                  1. 5-tuple lookup in flow table (bihash)
                  2. miss + SYN → service "db-ro" → Maglev table → client C, lane 3
                  3. insert flow, clamp TCP MSS for encap overhead
                         │
                ESP encrypt (SA of client C lane 3) ── async crypto / QAT
                         │
                outer IP/UDP to C's NAT-mapped address:port ──▶ internet ──▶ client C
```

The return path is the reverse. The gateway decrypts the client's ESP, checks
that the inner packet belongs to a known flow of *that* client, and sends it
out with source VIP:5433. Packets that are not for a fast-path service are
punted to the kernel through `linux-cp`. SSH, the GUI, the API and the proxy
engine therefore keep working on the same public IP.

### 5.3 Tunnel format and the three modes

| Mode | Wire format | Protects against |
|---|---|---|
| `encrypt` (default) | ESP-in-UDP, AES-256-GCM (or ChaCha20-Poly1305 where no AES hardware) | Eavesdropping, tampering, injection, replay |
| `integrity` | ESP-in-UDP, NULL encryption + AES-GMAC or HMAC-SHA-256-128 | Tampering, injection, replay (payload visible) |
| `none` | UDP + 8-byte TunnelLB header (session ID, lane, flags) + inner IP packet | Nothing; trusted private links only |

- `integrity` is recommended over `none` wherever confidentiality isn't needed.
  The check is nearly free with hardware AES, and without it anyone on the path
  can forge packets into a private service.
- Server policy lists the modes allowed per client. The GUI flags every tunnel
  running `integrity` or `none`.
- The control channel is **always** mutual TLS, whatever the data mode.

### 5.4 Keys and NAT traversal

- **Keys:** keying material comes from the client's authenticated control
  session through the TLS exporter (RFC 5705), with one label per lane and per
  rekey epoch. The control plane installs the SAs into VPP over the binary API
  and rekeys on a timer and on a byte limit.
- **NAT traversal:** the client sends first. Its NAT keepalives (RFC 3948) open
  the UDP mapping, and the gateway **learns** the client's public address and
  port. The gateway updates the learned address **only after a packet passes
  ESP authentication**, so an attacker cannot redirect a tunnel. In `none` mode
  the learned address cannot be verified, which is another reason to prefer
  `integrity`.

### 5.5 Reaching 100 Gbps

- **Lanes:** one SA on one UDP 5-tuple pins a tunnel to one RSS queue and one
  core. Each fast-path client therefore opens **K lanes**: separate UDP source
  ports, each with its own SA. K is configurable, with a default equal to the
  gateway's worker count, capped at 8. The gateway hashes flows to lanes, so
  even a single busy client spreads across cores.
- **Crypto:** use VPP async crypto with QAT where available, otherwise the
  native VAES engine. Expect roughly 8–16 worker cores for 100G encrypted
  without QAT. This is an estimate; benchmarks decide sizing (v1.0 §14).
- **Fragmentation:** clamp the TCP MSS on SYN by the encap overhead (up to 73
  bytes for ESP-in-UDP with GCM), so the tunnel never needs fragments.
- **Scope of the 100G target:** it applies to the **gateway's total**. One
  client delivers through its own host kernel (§5.6), so per-client throughput
  is bounded by that host.

### 5.6 Client side of the fast path

| Client I/O backend | How packets reach the local service | Notes |
|---|---|---|
| **Kernel** (default on Linux) | Agent sets up an xfrm interface with ESP-in-UDP, then nftables DNAT VIP:port → local endpoint; replies return through the tunnel by conntrack mark | No DPDK needed. `route_localnet` is enabled on the xfrm interface only, for 127.0.0.1 targets. |
| **VPP/DPDK** | VPP decrypts, NAT44-ED maps to the host's tap address, and `linux-cp` delivers to the kernel | For hosts with spare NICs; delivery to the service is bounded by the tap path |
| **Windows** | Not supported | Windows clients use the proxy engine |

### 5.7 Load balancing and health in the fast path

- **Flow pinning:** the backend is chosen on a flow's first packet (the SYN for
  TCP) and pinned in the flow table until FIN/RST or an idle timeout.
- **Algorithms:**
  - `maglev`: consistent hashing; removing a client only moves its own flows.
  - `wrr`: weighted round robin.
  - `least-conn`: from live flow counts in the plugin.
- **Health:** the agent probes its local service and reports over the control
  channel. The gateway also watches lane liveness (keepalives).
- **Health and drain changes:** the control plane pushes an instance's
  up/down/drain state into the plugin. A draining instance gets no new flows;
  its existing flows finish.

### 5.8 Host traffic on DPDK-owned ports (ARP, ICMP, DHCP, local services)

When the public and private interfaces are bound to DPDK, the kernel no
longer sees them; VPP owns them. Nothing on the host breaks, because VPP
handles the link-level protocols itself and hands everything else to the
kernel through a tap interface:

| Traffic | Handled by |
|---|---|
| ARP (IPv4) | VPP's neighbour code answers and resolves on the DPDK port. |
| ICMP echo / errors, PMTU | VPP (`ip4-icmp-*`); errors for tunnelled flows are generated by VPP. |
| ICMPv6 ND, RA, echo, PMTU | VPP (`ip6-nd`, `ip6-icmp`): neighbour discovery, router advertisements learnt for the default route. |
| DHCPv4 client | VPP's `dhcp` plugin on the DPDK port (`set dhcp client intfc …`); the lease is mirrored to the kernel (below). |
| DHCPv6 client (IA_NA, prefix delegation) | VPP's `dhcp6` client; or static addresses. |
| SSH to the host, the GUI/API on 22222, the proxy engine's ports, anything VPP does not consume | **punted** to the kernel via `linux-cp`: each DPDK port gets a kernel tap twin (`host-<if>`) with the same MAC/IP; `linux-nl` copies kernel address/route changes into VPP. |

The exception path is VPP's own **tapv2** (virtio over vhost-net,
multi-queue, GSO and checksum offload), not DPDK's `net_tap` PMD. `net_tap`
works for plain DPDK applications but is slower and has no linux-cp
integration; KNI was removed from DPDK (23.11). Both are fine for control
traffic, neither is the 100G data path.

**Agent side, services on localhost.** A fast-path agent receives ESP-in-UDP
on its DPDK port; VPP decrypts it and the inner packet must reach a socket.
VPP has no TCP stack for 127.0.0.1, so the packet goes to the kernel:
NAT44-ED maps VIP:port to the tap twin's address, and the kernel delivers it
to the service (listening on that address or on 0.0.0.0; for a service bound
to 127.0.0.1 only, an nftables DNAT with `route_localnet` on that tap). The
tap path, not the NIC, limits per-host throughput (a few tens of Gbps with
multi-queue vhost-net). That is why the **default agent backend is the
kernel** (xfrm ESP-in-UDP, §5.6): no DPDK on the agent at all. DPDK on the
agent only pays off with spare NICs.

**Checksums.**

- *Receive*: VPP enables the NIC's IPv4/TCP/UDP checksum validation; good
  packets carry `RTE_MBUF_F_RX_*_CKSUM_GOOD` and are not re-checked.
- *Transmit, plain packets*: VPP sets `RTE_MBUF_F_TX_IPV4 | TX_IP_CKSUM |
  TX_TCP_CKSUM/TX_UDP_CKSUM` with the header lengths and the NIC computes them.
- *Tunnelled packets*: the inner TCP/UDP checksum is fixed **before**
  encryption (incremental update, RFC 1624, after NAT or MSS clamping;
  software otherwise), since the NIC cannot see inside ESP. The outer UDP
  checksum is zero on IPv4 (allowed for ESP-in-UDP) and offloaded with
  `RTE_MBUF_F_TX_OUTER_UDP_CKSUM` on IPv6 where the NIC supports it,
  software otherwise. NICs with inline IPsec (e.g. ConnectX-6 Dx, E810 via
  `rte_security`) can take the ESP work itself; optional.
- *Tap path*: the virtio-net header carries the state: packets from the
  kernel with `NEEDS_CSUM` are completed by VPP or the NIC; packets to the
  kernel are marked `DATA_VALID` so it does not re-verify them.

**Parallelism.** Each VPP worker polls its own RX queues. The NIC's RSS
hashes the outer 5-tuple, so each client opens K lanes (§5.5) with different
UDP source ports, and the flow table is per worker. Crypto runs async
(QAT/VAES). Control (the TLB server process) and data (VPP) only talk over
the VPP binary API to install SAs, flows and health state.

**Status:** designed, not built. Today all traffic uses the proxy engine
(kernel sockets).

---

## 6. NIC support

TunnelLB uses the shared DiP DPDK (`/usr/local/lib/dip/dpdk`), like every
other DiP product. `server/dataplane/libs/install_dpdk.sh` builds it only on a host that
has none, and that build fails unless all of these drivers are present. On a
host that already has it, the script reports any missing driver and does not
rebuild it.

| Family | DPDK driver | Binding |
|---|---|---|
| Intel E810 / X710 / XL710 / 82599, and their VFs | `ice`, `i40e`, `ixgbe`, `iavf` | `vfio-pci` |
| Mellanox/NVIDIA ConnectX-4…7 | `mlx5` (needs rdma-core at build time; **missing from the current shared DPDK**, see §10) | None: bifurcated driver, stays on `mlx5_core` |
| Broadcom NetXtreme | `bnxt` | `vfio-pci` |
| virtio, AWS ENA, GCP gVNIC, Azure netvsc, VMware vmxnet3 | `virtio`, `ena`, `gve`, `netvsc`, `vmxnet3` | `vfio-pci` (no-IOMMU mode on VMs without a vIOMMU) |
| Intel QAT 4xxx (crypto) | `common_qat` | `vfio-pci` (VFs) |

`server/dataplane/bind_nics.sh` binds the ports listed in
`/etc/tunnellb/dataplane.conf`. It skips mlx5 ports and the management port.

For development without spare NICs, VPP runs on `af_packet` or `memif` inside
network namespaces.

---

## 7. Separate copy of EasySDWAN's data-plane stack

TunnelLB **copies** the sources and scripts it needs from EasySDWAN and
maintains the copy in this repo; the build never reads `../sdwan`. At runtime,
DPDK is the one shared DiP install; VPP is TunnelLB's own. Provenance and
checksums are in `server/dataplane/libs/SOURCES.md`.

| Copied | From | Into TunnelLB |
|---|---|---|
| DPDK 25.11.2 and VPP 26.02 source tarballs, VPP patches, QAT firmware | `sdwan/build/libs/` | `server/dataplane/libs/` |
| DPDK and VPP install scripts | `sdwan/build/libs/install_{dpdk,vpp}.sh` | `server/dataplane/libs/install_{dpdk,vpp}.sh`, adapted (below) |
| NIC binding and hugepages | `sdwan/edge/core/scripts/bind_nics.sh` | `server/dataplane/bind_nics.sh`, driven by `/etc/tunnellb/dataplane.conf` |
| Out-of-tree VPP plugin build | `sdwan/edge/core/Makefile`, `link_into_vpp.sh` | Adapted in F0 for `tunnellb_plugin.so` |
| Session/flow-table patterns | `sdwan-plugin/sdwan_session.c` | Design reference only |

How TunnelLB coexists with EasySDWAN, NDR and Protocol Analyzer on one host:

- **DPDK, shared:** `/usr/local/lib/dip/dpdk`, the same prefix and the same
  `/etc/ld.so.conf.d/dip_dpdk.conf` entry as the other products. If it exists,
  `install_dpdk.sh` never rebuilds it, because other products have it loaded.
  It only adds missing driver SDK headers. It accepts any 25.11.x (ABI 26).
- **VPP, own:** `/usr/local/lib/dip/tunnellb/vpp`. `install_vpp.sh` refuses
  EasySDWAN's `/usr/local/lib/vpp` and writes nothing to `/etc/ld.so.conf.d`
  or `/etc/profile.d`, since both VPPs use the same library sonames. VPP's
  libraries resolve through RUNPATH, and the install fails if any of them
  resolves to EasySDWAN's VPP.
- **Runtime:** TunnelLB runs its own VPP instance, with its own NICs, cores,
  API socket and hugepage share. `bind_nics.sh` never lowers the hugepage count.

---

## 8. Repository layout

```
tunnel-load-balancer/
├── server/
│   ├── api/                 Go: control plane, proxy engine, registry, health,
│   │                        gateway, management API; lb/, logdb/, store/
│   ├── cmd/                 tunnellb-server, tunnellb (admin CLI)
│   ├── gui/                 React/TypeScript dashboard (embedded in the server)
│   ├── dataplane/           libs/ (own DPDK/VPP sources + install scripts),
│   │                        bind_nics.sh; the VPP plugin goes in plugin/
│   └── deploy/              installers, server.yaml, systemd unit
├── agent/
│   ├── api/                 Go: enrollment, transports, relay, local API
│   ├── cmd/                 tunnellb-agent (Linux, Windows)
│   ├── gui/                 agent GUI (embedded in the agent)
│   ├── dataplane/           reserved for an agent fast path
│   └── deploy/              agent.yaml, systemd unit
├── common/                  Go shared by both: proto, transport, pki, webguard
├── tools/                   tlbbench
└── docs/                    this file
```

---

## 9. Revised roadmap

| Phase | Deliverables | Exit criteria |
|---|---|---|
| **P0** | Go proxy engine: QUIC + TLS/TCP + plain TCP; CA and enrollment; one raw TCP service; netns NAT lab | Client behind NAT publishes a TCP service in all three transports |
| **P1** | Multiple clients and services, HTTP Host/SNI routing, round robin / least-conn, health checks, drain, reconnect | v1.0 MVP data-plane criteria pass in the lab |
| **F0** | VPP plugin on the gateway: flow table, Maglev, ESP-in-UDP (`encrypt`/`integrity`) and `none`; kernel xfrm client; GoVPP control | Raw TCP fast-path service load-balanced across two NATed clients in the lab (af_packet/memif) |
| **F1** | Lanes, async crypto/QAT, MSS clamp, VPP client backend | Benchmark report on real NICs toward 100G |
| **P2** | REST API, GUI, CLI, systemd and Windows Service | v1.0 P2 criteria |
| **P3–P4** | As in v1.0 | As in v1.0 |

---

## 10. Open questions

1. **Hardware for F1:** which hosts and NICs can be used for 100G benchmarking,
   and is QAT available on them?
2. **mlx5 in the shared DPDK:** the current shared install (25.11.0) was
   built without rdma-core, so Mellanox NICs cannot be used until it is
   rebuilt. That rebuild affects every DiP product on the host, so it needs a
   planned window with the NDR, Protocol Analyzer and EasySDWAN data planes
   stopped.
3. **Deployment:** the first test gateway is a public test server, used
   once the server side is done.
4. **Co-location:** will a TunnelLB gateway ever run on the same box as an
   EasySDWAN edge? The libraries are already separate; NICs, cores and
   hugepages between the two VPP instances still need a plan.


## Per-service public ports (2026-11)

Services, their protocols and public ports are defined at the agent; the
server administrator approves them.

- **Endpoint** = protocol + public port. The protocol comes from a fixed
  catalog (`common/proto/protocols.go`): http, https, ssh, and protocols
  carried as TCP (rdp, vnc, mysql, postgresql, smtp, ...). ICMP, UDP-based
  protocols and FTP are listed as unsupported. The port decides the service;
  there are no shared HTTP/HTTPS listeners and no host or path routing.
- **Gateway kinds.** http: reverse proxy, per-request load balancing.
  https: TLS ends at the gateway (certificate files per endpoint, or the
  server CA's certificate for the requested name / IP), then HTTP. tcp:
  byte relay. ssh: an SSH jump host (`golang.org/x/crypto/ssh`, host key
  `ssh_host_ed25519_key` in the data dir). Users log in with the service's
  gateway user and password (bcrypt, made on the agent; failed logins are
  throttled per IP and account and logged as `auth_failed`), and only
  `direct-tcpip` channels are forwarded, always to the service's instances,
  never to an address the user chooses: `ssh -J user@server:port me@service`.
- **Requests.** An agent registering a service the server does not know,
  with endpoints, creates a `service` request; one registering an existing
  service it has no grant for creates a `grant` request. The administrator
  approves (service, endpoints and grant are created) or rejects them with a
  reason the agent shows. A client's `auto_ports` range (`10000-10999,2222`
  or `*`) approves requests whose ports all fall inside it.
- **First definition wins.** An agent asking for other endpoints than the
  existing service has is refused with both port lists in the message; an
  agent asking for none joins as defined.
- **Ports** must lie in `gateway.tcp_port_min..tcp_port_max`, must not be
  one of the server's own listeners, and each belongs to one service. A port
  that cannot be opened (e.g. already in use by another program) is shown
  as "cannot open" with the error in the GUI.


## Service tokens (2026-11)

Each grant (client × service) has a 256-bit pre-shared key, created with
the grant (approval, "Grant client", or migration for existing grants) and
shown to the administrator once as `tlbs1.<service>.<hex key>`; "New token"
replaces it. The key is stored in the grants table (`psk`, `psk_at`); the
API lists only the creation time.

The agent stores the token per service and server (`tokens:` in
agent.yaml, written 0600; write-only in the local API). Registration
carries `proof = HMAC-SHA256(key, "tunnellb-service-proof\0agent\0" +
session ID + "\0" + client ID + "\0" + service)`; the server checks it in
constant time and answers with the same construction for role "server".
The session ID is new for every tunnel session, so a proof cannot be
replayed, and the key never crosses the tunnel. Without a valid proof the
service is not registered ("token required" at the agent, audited once per
session and reason). The agent serves streams only for services whose
server proof it verified in the current session.
