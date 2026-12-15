# TLB fast path — F0 implementation plan (branch 1.0.1)

For: developers building the VPP/DPDK fast path. Design background is in
[ARCHITECTURE.md §5](ARCHITECTURE.md#5-fast-path-engine-vpp); this file
turns phase **F0** into buildable steps.

**F0 exit criterion:** a raw TCP fast-path service is load-balanced across
two clients behind NAT in a software lab (VPP with af_packet/memif, no NICs),
with `encrypt` (ESP-in-UDP) and `none`, programmed by the TLB server.

---

## 1. What runs where

```
                       TLB server host
  ┌──────────────────────────────────────────────────────────────────┐
  │ tunnellb-server (Go)                                             │
  │   control sessions (mutual TLS, as today) ── keys via TLS export │
  │   fastpath controller ── GoVPP over /run/tunnellb/vpp-api.sock ──┼──┐
  └──────────────────────────────────────────────────────────────────┘  │
  ┌──────────────────────────────────────────────────────────────────┐  │
  │ VPP (TLB's own, /usr/local/lib/dip/tunnellb/vpp)               ◀─┼──┘
  │   public port (DPDK or af_packet) ── VIP:port                    │
  │   tunnellb plugin: flow table + Maglev  ── per client lane:      │
  │      ipip tunnel + IPsec tunnel-protect (ESP-in-UDP) ───────────┼──▶ clients
  │   linux-cp: host traffic (SSH, GUI, proxy engine) to the kernel  │
  └──────────────────────────────────────────────────────────────────┘

  Client host (Linux)
    tunnellb-agent (Go): control session as today; installs kernel xfrm
    ESP-in-UDP SA pair + nftables DNAT VIP:port → local service; NAT-T keepalives
```

The proxy engine stays exactly as it is; fast-path services are an extra
kind of service (`engine: fastpath`) for raw TCP/UDP.

## 2. VPP pieces used (no new crypto or tunnel code)

| Need | VPP feature |
|---|---|
| Per client-lane tunnel | `ipip` tunnel interface (point-to-point), outer src = gateway public IP, outer dst = client's NAT-mapped address |
| Encryption (`encrypt`) | `ipsec tunnel protect` with an ESP SA using UDP encapsulation (NAT-T, port 4500 or the tunnel port), AES-256-GCM, async crypto |
| `integrity` | same, NULL encryption + AES-GMAC |
| `none` | the ipip tunnel inside UDP without ESP is not native: use an `ipip` tunnel only on trusted links in F0; the 8-byte TLB header comes in F1 |
| Load balancing | **tunnellb plugin** (new): flow table (bihash 16_8 on the 5-tuple) and a Maglev table per service, modeled on VPP's `lb` plugin |
| Host traffic on the same NIC | `linux-cp` (tap twin of the public interface) |

## 3. The tunnellb VPP plugin

Location: `server/dataplane/plugin/tunnellb/` (built out of tree against TLB's
VPP: `cmake -DVPP_INSTALL=/usr/local/lib/dip/tunnellb/vpp`).

**Nodes**

| Node | Arc | Job |
|---|---|---|
| `tunnellb-vip4` | `ip4-unicast`, on the public interface | Packets to a fast-path VIP:port: 5-tuple lookup; hit → backend lane; miss + TCP SYN (or any UDP) → Maglev pick among healthy, non-draining backends → insert flow; miss without SYN → drop. Clamp MSS on SYN. Forward to the lane's midchain adjacency (`ip4-midchain`). |
| `tunnellb-ret4` | `ip4-unicast`, on every lane tunnel interface | Reply packets from a client: allowed only if the reverse 5-tuple is a flow owned by that client lane (anti-spoof); refresh the flow's idle timer; FIN/RST shortens it. |

**Tables**

- Service: VIP, port, protocol, Maglev table (65537 entries), backend list.
- Backend: client ID, lanes (sw_if_index of each ipip tunnel), weight, state
  (healthy / draining / down).
- Flow: key = (src IP, dst IP, src port, dst port, proto), value = backend
  lane index + timestamps; per-worker bihash; idle timeout 300 s (TCP
  established), 10 s (SYN only), 60 s (UDP).

**Binary API** (`tunnellb.api`)

| Message | Purpose |
|---|---|
| `tunnellb_enable_disable` | turn the VIP node on for an interface |
| `tunnellb_service_add_del` | VIP, port, protocol, algorithm (maglev / wrr / least-conn) |
| `tunnellb_backend_add_del` | service, client ID, lane sw_if_index list, weight |
| `tunnellb_backend_set_state` | healthy / draining / down (from health and drain) |
| `tunnellb_flow_dump`, `tunnellb_stats_get` | counters for the GUI |

## 4. Control plane in tunnellb-server

New package `server/api/fastpath`:

- `vpp.go`: GoVPP connection (socket client), reconnect, API version check.
- `lanes.go`: per client lane, create the ipip tunnel and ESP SAs (in/out),
  `ipsec tunnel protect`; keys from the control session's TLS exporter
  (`EXPORTER-tunnellb-esp`, context = lane + epoch); rekey timer.
- `services.go`: mirrors fast-path services and grants into the plugin; health
  and drain changes call `tunnellb_backend_set_state`.
- `natt.go`: learns each client's UDP NAT mapping from its keepalives (punted
  from VPP), and moves the tunnel destination only after a packet on the new
  address passes ESP authentication.

Protocol: new control messages `FASTPATH_OFFER` (server → agent: gateway
public IP/port, lanes, SPI pairs, epoch) and `FASTPATH_READY` (agent →
server: its xfrm state is installed, keepalive source ports).

## 5. Agent side (kernel backend, Linux)

`agent/api/fastpath_linux.go`: on `FASTPATH_OFFER`, derive the same keys
from its TLS exporter, install `ip xfrm state`/`policy` (ESP-in-UDP, encap
`espinudp`), an `xfrm` interface, and nftables DNAT from VIP:port to the
service target (with `route_localnet` on that interface for 127.0.0.1
targets); send NAT-T keepalives every 20 s. Needs CAP_NET_ADMIN.

## 6. Milestones

| Step | Deliverable | Done when |
|---|---|---|
| M0 ✅ | TLB's VPP built and installed (`install_vpp.sh`) | `vpp -c` starts with af_packet/memif in a netns |
| M1 ✅ | Plugin skeleton: registration, binary API, CLI `show tunnellb` | plugin loads; `tunnellb service add` via vppctl |
| M2 ✅ | Maglev table + flow table + `tunnellb-vip4` forwarding to one ipip lane (no crypto) | lab: user → VIP:port reaches a client namespace over ipip |
| M3 ✅ | Two backends, Maglev spread, health/drain state, `tunnellb-ret4` anti-spoof | connections split ~50/50; drain moves no existing flows |
| M4 | ESP-in-UDP via tunnel protect; agent xfrm backend; keys from TLS exporter | lab with NAT namespaces, `encrypt` mode, traffic passes and is unreadable on the wire |
| M5 | Go control plane: services, grants, health, drain mirrored into VPP; GUI shows engine and flow counters | end-to-end from the GUI: approve a fast-path service, traffic flows |
| M6 | NAT-T learning, rekey, `integrity` mode | client NAT mapping change survives without dropping the service |

F1 (lanes > 1, async crypto/QAT, MSS clamp in hardware paths, VPP client
backend, 100G benchmark) follows on real NICs.

## 7. Lab (no NICs needed)

`server/dataplane/lab/` creates network namespaces: `user`, `gw` (VPP with
af_packet on veth pairs), `nat-a`/`nat-b` (Linux NAT), `client-a`/`client-b`
(agent + a TCP service). Run as root; tears down cleanly.

## 8. Status (2026-11-15)

M0–M3 done and verified in the lab (`make lab-up lab-test lab-down`):
200/200 requests over the VIP, split 114/86 between two clients (Maglev
50.0/50.0 of the table); while one client drains, 40/40 new connections go
to the other; a client opening a connection from the VIP is dropped by
`tunnellb-ret4`.

Notes from the lab:

- **Checksums.** Kernel endpoints on veths hand packets over with
  CHECKSUM_PARTIAL; VPP's af_packet input does not turn that into an offload
  flag, so the TCP checksum never gets completed and the receiver drops the
  segment. The lab turns tx checksum offload off on its veths (real NICs
  never deliver such packets). The plugin still completes any checksum that
  carries an offload flag (`tlb_fix_csum`) before encapsulation and after
  decapsulation, because those cannot be finished later by a NIC.
- The plugin is built out of tree with `make vpp-plugin`; its API headers are
  generated into `build/`.

Next: M4 (ESP-in-UDP via tunnel protect, agent xfrm backend, keys from the
TLS exporter), then the Go control plane (M5).

## Crypto offload (2026-11-19)

`CRYPTO_OFFLOAD` in dataplane.conf (GUI: Settings → Fast path → Crypto
offload) picks the engine VPP's IPsec/ESP uses: `auto` (default) gives the
host's QAT virtual functions / AMD CCP v5 (`CRYPTO_PCI`, found by
tunnellb-fastpath, bound to vfio-pci by bind_nics.sh) to DPDK and selects
`dpdk_cryptodev` with async dispatch (`set ipsec async mode on`); without a
crypto device it selects the native engine (AES-NI / VAES), and OpenSSL
when the CPU has no AES instructions. `qat`, `cpu`, `software` force one;
`qat` falls back to the CPU and says so. The choice is written to
`/var/lib/tunnellb-dataplane/crypto` and shown in the status. The bundled
DPDK has `common_qat` and `crypto_ccp`; VPP 26.02 here has the native and
OpenSSL engines (no intel-ipsec-mb). It takes effect for ESP traffic once
M4 (ESP-in-UDP) lands; `pq1024-aes256` (AES-256-GCM, keys from an
ML-KEM-1024 TLS exporter) is meant for that tunnel type.

