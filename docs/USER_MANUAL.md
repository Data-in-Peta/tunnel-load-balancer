# TLB (TunnelLB) — User Manual

For: the people who install and run a TLB server, and the operators of the
machines (agents) whose services it publishes.

TLB puts services that run on machines behind NAT or a firewall onto one
public IP. Each machine runs the **TLB agent**, which opens an outbound,
encrypted tunnel to the **TLB server**; nothing has to be opened inbound at
the machine. The server gives every service its own public port(s) and
spreads public connections over every healthy machine that serves it.

```
 internet users ──▶ TLB server (public IP)               machines behind NAT
                    ├─ :1080  http   ─┐                 ┌─ agent A ─▶ 127.0.0.1:8000
                    ├─ :10443 https  ─┼─ load balancer ─┼─ agent B ─▶ 127.0.0.1:8000
                    ├─ :1022  ssh    ─┘   (tunnels)     └─ agent C ─▶ 127.0.0.1:22
                    └─ :22222 TLB Server GUI / API
```

Contents

1. [Concepts](#1-concepts)
2. [Install the server](#2-install-the-server)
3. [Install an agent](#3-install-an-agent)
4. [Publish a service (the full flow)](#4-publish-a-service-the-full-flow)
5. [Protocols and public ports](#5-protocols-and-public-ports)
6. [Service tokens](#6-service-tokens)
7. [Load balancing, health and drain](#7-load-balancing-health-and-drain)
8. [Several servers (high availability)](#8-several-servers-high-availability)
9. [Encryption modes](#9-encryption-modes)
10. [Users, roles and access control](#10-users-roles-and-access-control)
11. [Monitoring and logs](#11-monitoring-and-logs)
12. [Day-to-day operations](#12-day-to-day-operations)
13. [Troubleshooting](#13-troubleshooting)
14. [Reference](#14-reference)

---

## 1. Concepts

| Term | Meaning |
|---|---|
| **Server** | `tunnellb-server` on a host with a public IP. Runs the tunnel listener, the public ports, the Server GUI and the management API. |
| **Agent** | `tunnellb-agent` on each machine that has services to publish (Linux or Windows). It can connect to several servers at once. |
| **Client** | The server's record of one agent identity: a name (e.g. `branch-mumbai`) and an ID (e.g. `cl_dc6eb245dee7e638`). Both GUIs show name and ID together. |
| **Service** | A named application, e.g. `shop`. One service can be served by many clients; the server load-balances between them. |
| **Endpoint / public port** | One protocol + port of a service on the server's public IP, e.g. `http :1080`. The port decides the service. |
| **Instance** | One client serving one service right now (a live tunnel + a healthy local target). |
| **Request** | An agent asking to create a service with its ports, or to join an existing service. Nothing opens until an administrator approves it. |
| **Service token** | A secret per client and service (`tlbs1.<service>.<64 hex>`), created by the server on approval and entered at the agent. Nothing is served without it. |
| **Enrollment token** | A single-use token (`tlb1.…`, valid 15–30 min) that lets a new agent obtain its certificate. |

Who does what:

| Task | Server administrator | Agent operator |
|---|---|---|
| Create clients and enrollment tokens | ✓ | |
| Enroll the agent with a server | | ✓ |
| Define services, local targets, public ports, SSH gateway login | | ✓ |
| Approve or reject requests | ✓ | |
| Hand out service tokens | ✓ | enters them |
| Load-balancing and health policy | ✓ | (weight hint) |

---

## 2. Install the server

Requirements: a Linux host (x86-64 or arm64) with a public IP, systemd.

From the offline bundle: `tar xzf tlb-server-<version>-linux-amd64.tar.gz`
(or `tlb-server-full-…`, which adds the fast path, §2.1), then
`sudo ./install.sh` inside it. Nothing has to be edited: on a first install
`public_names` (the certificate names agents dial) is filled with the host's
IPv4 addresses, the default-route one first, and its DNS name; listeners, the
log store and the fast path are set in the GUI under **Settings**. From a
source checkout:

```sh
make build                                   # or build/offline_build.sh for bundles
sudo server/deploy/install_server.sh         # installs, creates the database and CA, starts the service
```

Installed layout:

| Path | Contents |
|---|---|
| `/usr/local/bin/dip/tunnellb/` | `tunnellb-server`, `tunnellb` (CLI), `tunnellb-agent`; previous versions in `rollback/` |
| `/etc/tunnellb/server.yaml` | static settings |
| `/var/lib/tunnellb/` | `tunnellb.db` (configuration), `pki/` (CA and server certificate), `ssh_host_ed25519_key`, `backups/`, CSV logs |
| systemd unit | `tunnellb-server`, runs as the unprivileged user `tunnellb` |

Default listeners (change them in `server.yaml` or later in the GUI under **Settings**):

| Listener | Default | Purpose |
|---|---|---|
| Tunnel | `:7443` TCP **and** UDP | agents connect here (QUIC over UDP, TLS 1.3 over TCP) |
| Plain data | off | only for clients allowed the unencrypted mode |
| GUI / API | `0.0.0.0:22222` (HTTPS) | Server GUI and REST API |
| Metrics | `127.0.0.1:7901` | Prometheus, local only |
| Public ports | per service | opened when a service is approved |

Firewall: open the tunnel port on TCP and UDP, the GUI port for your
administrators only (see §10), and the public ports of your services.

**First sign-in.** Open `https://<server>:22222/`. The administrator is
`admin` with the default password `12345678`; you must choose a new password
(at least 10 characters, three character classes) before the console opens.
The certificate is issued by the server's own CA, so browsers warn until you
trust `/var/lib/tunnellb/pki/ca.crt`.

**Sessions.** Both GUIs (server and agent) sign you out after 60 minutes
without mouse, keyboard or touch activity; a closed or sleeping tab's session
ends after 60 minutes without requests. Sign out any time with the button
next to your user name. CLI and API tokens keep their own lifetime.

**Set the GUI admin password from the shell** (server or agent host, as root):

```sh
sudo tlb-set-gui-admin-password            # asks which GUI if both are installed, then the password twice
sudo tlb-set-gui-admin-password --default  # back to 12345678 (change at next sign-in)
```

`--server` / `--agent` pick one GUI; `TLB_GUI_PASSWORD` gives the password
without a prompt. On Windows run `tlb-set-gui-admin-password.cmd` from the
agent folder in an elevated Command Prompt.

**Command line.** On the server:

```sh
T=/usr/local/bin/dip/tunnellb/tunnellb
$T login -user admin            # trusts /var/lib/tunnellb/pki/ca.crt; asks for the password
$T server status
```

From another machine use `-api https://<server>:22222 -ca-pin <hex>`; the pin
is printed by `tunnellb-server ca-pin`.

### 2.1 Fast path (DPDK / VPP)

The `tlb-server-full-<version>-linux-amd64` bundle (and `tlb-agent-full-…`
for agents) also installs the fast path: DPDK (built for any x86-64 CPU), TunnelLB's
own VPP and the `tunnellb` VPP plugin. It is installed **off**; everything
else is done in the GUI, **Settings → Fast path** (agent GUI: **Settings**):

| Setting | Meaning |
|---|---|
| Use the fast path | on: VPP takes the port; off: the port goes back to the kernel |
| Port | the NIC VPP takes over. Ports DPDK has no driver for (e.g. Broadcom tg3, Realtek) or that share their IOMMU group are greyed out |
| IP address / prefix, Gateway | prefilled from the port's current configuration |
| RX threads | VPP worker threads, one busy-polling core each (0 = VPP's main thread polls). Core 0 stays with the OS, core 1 is VPP's main thread |
| RX queues | receive queues on the port, spread over the RX threads (NIC limit shown) |

**Host services keep working.** The port's address moves to a kernel tap
interface `tlb-pub` (VPP linux-cp) with the same MAC and IP. VPP answers ARP
and ping itself and hands everything else for the host to the tap, so SSH,
this GUI, the tunnel listeners and the public service ports stay reachable on
the same IP.

**Safety.** Applying it pauses traffic on that port for a few seconds. If VPP
does not come up, the helper switches the fast path off again, gives the
port back to its kernel driver and the network manager restores it; the
reason is shown in the panel. Keep a second way in (another port or a
console) when you first switch it on.

How it works: the server/agent only saves the choice
(`<data dir>/fastpath/settings.json`); `tunnellb-fastpath-apply.path` runs the
root helper `tunnellb-fastpath`, which checks it, writes
`/etc/tunnellb/dataplane.conf` and starts or stops `tunnellb-dataplane`
(binds the NIC to vfio-pci, runs VPP, creates the tap). Status:
`/var/lib/tunnellb-dataplane/status.json`; VPP CLI:
`sudo /usr/local/bin/dip/tunnellb/tlb-vppctl show lcp`.

---

## 3. Install an agent

### Linux

From the offline bundle (no internet needed on the machine):

```sh
tar xzf tlb-agent-<version>-linux-amd64.tar.gz
cd tlb-agent-<version>-linux-amd64 && sudo ./install.sh
```

or from a source checkout: `sudo agent/deploy/install_agent.sh` (after
`make build`). Both create the `tunnellb-agent` user, install the binaries
(the previous ones go to `rollback/`), write `/etc/tunnellb/agent.yaml` only
if it does not exist, and start the systemd service.

### Windows (elevated prompt)

```bat
tunnellb-agent service-install
tunnellb-agent service-start
```

The configuration is `%ProgramData%\TunnelLB\agent.yaml`; the service runs as
LocalService and restarts on failure.

### Agent GUI

The agent GUI is at `https://<machine>:11111/` (always HTTPS, own
certificate). Sign in as `admin` / `12345678` and set a new password, or run
`tunnellb-agent gui` as root/Administrator for a one-time login link.

The GUI listens on all addresses by default. Restrict it with
`gui_allow: [127.0.0.1, 10.0.0.0/8]` in `agent.yaml` (or `gui: 127.0.0.1:11111`).

The header shows the agent's **client name and client ID** (one per server;
hover for all of them) and the connection state.

### Connect the agent to a server (no token)

1. Agent GUI → **Servers** → **Add server**: a name for this server (e.g.
   `primary`) and its address `host:7443` → **Ask to join**. The agent shows
   a **pairing code** such as `K7Q2-9MXD`.

   or: `tunnellb-agent join -server <host>:7443 -server-name primary`
2. Server GUI → **Requests** → *Agents asking to join*: check the pairing
   code matches the one on the agent, then **Approve** (choose the client
   name, optionally an auto-approve port range). A different code means
   something between the two is not the real server or agent: reject it.
3. The agent collects its certificate and connects by itself within about
   10 seconds. That certificate is its credential from then on and renews
   itself; nothing has to be copied.

The agent trusts the server's CA the first time it asks and pins it from then
on. A rejected agent shows the reason; **Re-enroll** asks again. To accept
only agents with a token, set `tunnel.disable_join_requests: true` in
`server.yaml`.

**With an enrollment token instead** (no approval step, e.g. scripted
installs): Server GUI → **Clients** → **New client** → **Enroll**, copy the
token (single use, valid 30 minutes), and at the agent choose *I have an
enrollment token* in Add server, or run
`tunnellb-agent token import -server <host>:7443 -server-name primary -token tlb1.…`

The agent creates its private key locally; only a certificate request leaves
the machine. Certificates are valid 30 days and renew themselves.

---

## 4. Publish a service (the full flow)

```
 Agent operator                     Server administrator              Users
 ───────────────                    ────────────────────              ─────
 1. Services → Add service
    name, local target,
    public ports (+ SSH login)  ──▶  2. Requests → Approve
                                        (service token shown) ──┐
 3. Edit service → server row    ◀──────── token handed over ───┘
    → paste Service token
    Token health: verified      ──▶  ports open, instance healthy ──▶ 4. connect to
                                                                        <server>:<port>
```

**Step 1 — agent.** Agent GUI → **Services** → **Add service**:

| Field | Example | Notes |
|---|---|---|
| Service name | `shop` | A new name asks for a new service; an existing name joins it. |
| Local host / port | `127.0.0.1` / `8000` | Where the service runs, seen from the agent. Only these targets are ever reachable through the tunnel. |
| Public ports | `HTTP 1080`, `HTTPS 10443` | Pick the protocol from the list; ports must be free on the server. Leave empty to join an existing service as defined. |
| SSH gateway user / password | `jump` / … | Only for SSH ports (§5.2). Only a hash leaves the machine. |
| Servers | `primary` | Which servers publish it (§8). Each server row shows its address, state, client name and ID, and the service-token field. |
| Encryption | Agent default | `none` only if the server allows it for this client (§9). |

Command line: `tunnellb-agent service add -name shop -target 127.0.0.1:8000 -ports http:1080,https:10443`

The service shows **pending approval**.

**Step 2 — server.** Server GUI → **Requests** (the menu shows how many are
waiting) → **Approve**. The server creates the service, opens its ports,
grants the client and shows the **service token**. Copy it. If the request
cannot be approved (port in use, outside the allowed range, service already
defined with other ports), the reason is shown and Approve is disabled.
**Reject** sends a reason that the agent displays.

Command line: `tunnellb request list`, `tunnellb request approve <id>`.

A client with an **auto-approve port range** (Clients → edit → e.g.
`20000-20999`, or `*`) gets requests inside that range approved at once; get
its token with **Copy token** (Services → service → Granted clients).

**Step 3 — agent.** Services → **Edit** (pencil) → the server's row →
**Service token** → paste → **Save**. In the Services table, **Token health**
turns *verified* and **Service health** shows *up* with the response time.

`tunnellb-agent service set -name shop -service-token tlbs1.shop.…`

**Step 4 — users.** `http://<server>:1080/`, `https://<server>:10443/` …
The server's **Public ports** page lists every port with "Reach it with".

To add a second machine to the same service: on that machine add a service
with the **same name and no public ports**; approve its *join* request; give
it **its own** token (each client has a different one).

---

## 5. Protocols and public ports

The protocol is always chosen from a fixed list (`tunnellb-agent protocols`):

| How the server serves it | Protocols |
|---|---|
| **HTTP proxy** (per-request load balancing, `X-Forwarded-For`) | HTTP, WebSocket, Elasticsearch/OpenSearch |
| **HTTPS** (TLS ends at the server, HTTP to the service) | HTTPS |
| **SSH jump host** (gateway login first) | SSH |
| **TCP pass-through** (bytes unchanged) | TCP (other), RDP, VNC, Telnet, TLS pass-through, gRPC, MySQL/MariaDB, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, ClickHouse, MQTT(S), AMQP, SMTP/submission/SMTPS, IMAP(S), POP3(S), LDAP(S), Git, Modbus/TCP |
| **Not supported** (listed, cannot be chosen) | ICMP, UDP, DNS, SNMP, NTP, Syslog/UDP, SIP, TFTP, FTP |

Rules:

- One port belongs to one service. The **first agent** that defines a service
  decides its ports; another agent asking for different ports is refused with
  both lists in the message.
- Ports must lie in `gateway.tcp_port_min…tcp_port_max` (default 1–65535)
  and must not be one of the server's own listeners.
- Public ports page: the **eye** opens the service, the **pencil** edits the
  port (number, certificate files), the checkbox enables/disables it. A port
  that cannot be opened (e.g. used by another program) shows *cannot open*
  with the reason.

### 5.1 HTTPS certificates

By default the server's CA issues the certificate for the requested name (or
the IP the user connected to); browsers warn about it. For a trusted
certificate, edit the port and give a certificate and key file readable by
the `tunnellb` user (e.g. from your ACME client); changes are picked up
within 30 seconds.

### 5.2 SSH ports (jump host)

An `ssh` port is a gateway, not your SSH server: users log in to the gateway
with the service's **gateway user and password**, then to the machine's own
SSH server with their own account:

```sh
ssh -J jump@<server>:1022 me@anything
```

The gateway only forwards to the service's machines; repeated wrong
passwords are locked out per IP and account. For a direct connection to the
machine's sshd (`ssh -p 10022 me@<server>`), publish it as **TCP** instead —
then the machine's own sshd faces the internet; allow only key logins there.

---

## 6. Service tokens

Every grant (client × service) has a service token. It is a second factor on
top of the client certificate: a stolen certificate or a misused enrollment
token cannot serve a service without the matching token, and the agent
refuses traffic from a server that cannot prove the token.

| Where | Action |
|---|---|
| Server → Requests → Approve | token shown in a dialog (Copy) |
| Server → Services → service → Granted clients | **Copy token** (current token, audited), **New token** (replaces it; the old one stops working at once) |
| Server CLI | `tunnellb service token <service> -client <client>` (new token) |
| Agent → Services → Edit → server row | paste / replace / **Clear** |
| Agent CLI | `tunnellb-agent service set -name S -service-token tlbs1… [-server-name X]` |

Token health in the agent's Services table:

| State | Meaning |
|---|---|
| verified | agent and server proved the same token in this session |
| missing | no token entered for this server |
| does not match | the token was renewed on the server, or belongs to another client/service |
| server failed check | the server could not prove the token: nothing is served through it |
| after approval | the request is still waiting |

The token never crosses the network; only session-bound proofs do. Treat it
like a password: hand it over through a trusted channel.

---

## 7. Load balancing, health and drain

**Algorithm** (Services → service → Load balancing; `tunnellb lb set`):

| Algorithm | Picks |
|---|---|
| `ip-port-modulo` (default) | hash of (source IP:port, destination IP:port) mod the number of healthy instances: one connection always lands on the same instance, and connections spread evenly over all of them. It is per connection: a browser reuses one connection, so all its HTTP requests reach one instance |
| `round-robin`, `weighted-round-robin` | in turn (by weight), per HTTP request even on a reused connection |
| `least-connections`, `weighted-least-connections` | the instance with fewest active connections |
| `consistent-hash` | by source IP, a header or a cookie (sticky sessions) |
| `random`, `p2c` | random / best of two random choices |

Also: retry budget (another instance is tried when a stream cannot open),
slow start, per-instance and per-service connection limits.

**Default for new services**: Settings → Load balancing. `ip-port-modulo`
unless changed there; **Apply to all services** switches every existing
service too (e.g. to `round-robin`, so that each HTTP request of a browser
goes to the next instance).

**Weight** (used by the weighted algorithms): the agent asks for one per
service (`tunnellb-agent service set -name web -weight 3`, default 1). The
server administrator can override it per client in Services → service →
Clients (1..1000); 0 there means "use the agent's weight". The Instances
table shows the weight in effect.

**Health check** (Services → service → Health check): `tcp` (connect through
the tunnel, default), `http` (path and expected status), `agent` (the agent
reports), or `none`; interval, timeout, rise/fall thresholds. An instance
only receives traffic when healthy.

The agent also checks every local target itself every 10 seconds
(**Service health** column: *up* with response time, or *down* with the
error and since when).

**Drain** — stop sending *new* connections, let open ones finish:

- Clients → **Drain**: all services of that client (e.g. before maintenance).
- Services → service → Granted clients → **Drain**: one service on one client.

**Disable at the agent** — Services → **Disable**: the service stays
configured (with its tokens) but is unregistered from every server; Enable
publishes it again. `tunnellb-agent service disable -name S`.

---

## 8. Several servers (high availability)

An agent can be enrolled with several servers (Agent → Servers → Add
server). Per service, choose the servers that publish it:

- **every server**: each server is an independent public entry point (point
  DNS at both, or fail over);
- **selected servers**: e.g. different public IPs for different services.

Each server has its own client identity, approval and service token.

---

## 9. Encryption

**Handshake and control channel: always post-quantum.** Server and agent
accept only ML-KEM hybrid key exchanges (X25519 + ML-KEM-768 first, also
P-256 + ML-KEM-768, P-384 + ML-KEM-1024, ML-KEM-1024) for the tunnel,
enrollment and join; a peer offering only classical groups is refused.
Identity is mutual TLS 1.3 (certificates sign with ECDSA: Go's TLS has no
post-quantum signatures yet; signatures only matter at connect time).

**Service data: no encryption by default (tunnel only)**, the lowest CPU on
both ends. Encryption is chosen by the agent operator:

| Where | Setting |
|---|---|
| When the agent registers with a server | Servers → Add server → **Encryption** (`tunnellb-agent join/enroll/server set -security none\|fast\|pq1024`) |
| Per service | Services → service → **Encryption**: as the server's setting, no encryption, or encrypted |
| Agent default (servers / services without a setting) | Settings → Connection defaults (`data_mode` in agent.yaml; new agents: `none`) |

| Profile | Key exchange | Data cipher | Use |
|---|---|---|---|
| `none` (default) | X25519 + ML-KEM-768 (control) | none: data in clear on a separate connection bound to the session | trusted paths, lowest CPU |
| `fast` | X25519 + ML-KEM-768 | AES-128-GCM when both CPUs have AES instructions, else ChaCha20-Poly1305 | encrypted at the lowest CPU |
| `pq1024` | P-384 + ML-KEM-1024 (or ML-KEM-1024) | as `fast` | stronger key exchange (costs only at connect) |
| `pq1024-aes256` | ML-KEM-1024 | AES-256-GCM | IPsec/ESP tunnels of the fast path only (planned): TLS 1.3 in Go does not let a QUIC/TLS tunnel force AES-256 |

The server must allow mode `none` for the client (Clients → allowed modes;
new clients allow `encrypt` and `none`) and have `plain_listen` set (new
installs: `:7444`).

**Hardware offload is picked per tunnel type** (System → Encryption Offload
on the server, Diagnostics on the agent, shows what this host has):

| Tunnel type | Offload |
|---|---|
| QUIC / TLS | CPU AES instructions (AES-NI, VAES, PCLMULQDQ; ARM AES/PMULL) through Go's crypto; no AES instructions (e.g. a VM whose hypervisor hides them) = software, ChaCha20-Poly1305 preferred. Go has no QAT driver. |
| IPsec / ESP (fast path) | Settings → Fast path → **Crypto offload**: `auto` = an Intel QAT (VFs) or AMD CCP v5 through DPDK cryptodev (async) when present, else VPP's native engine on AES-NI / VAES; `qat`, `cpu`, `software` (OpenSSL) force one. The engine in use shows in the fast-path status. |

---

## 10. Users, roles and access control

| Role | Can |
|---|---|
| viewer | dashboards, clients, services, ports, requests (no transaction details, audit trail or secrets) |
| operator | + transaction details, audit trail, drain, enrollment tokens, reload |
| admin | + create/delete, approve requests, service tokens, users, IP rules, settings, backup |

- Users: Server GUI → **Users**. Passwords: 10+ characters, three character
  classes; 5 wrong attempts lock the account and the IP for 1 minute, longer
  on repeats.
- **IP rules** (Security, or `tunnellb iprule add`): allow/deny CIDRs for the
  scopes `api` (GUI/API), `tunnel` (agents) and `public` (service ports).
  Recommended: `tunnellb iprule add -scope api -action allow -cidr <your admin network>`.
- Per-IP limits for public ports (`gateway.max_conns_per_ip`,
  `conn_rate_per_ip` in `server.yaml`) are **off by default**; set them on
  internet-facing servers.

---

## 11. Monitoring and logs

Server GUI → **Dashboard**:

| Page | Shows |
|---|---|
| Overview | clients online, services, healthy backends, throughput; the busiest 10 services and tunnels |
| Traffic | throughput and connections over time; the busiest 10 services and tunnels |
| Security | charts from the audit trail: changes, sign-ins and refusals over time, who acted (people, automatic approvals, agents), what was changed, refused actions and their source addresses, agent connects/disconnects and the agents reconnecting most; the latest 10 refusals and changes; IP rules, enrollment tokens |
| System | version, uptime, log store state, CPU/memory |

Dashboard pages show charts and top-10 lists only. The full records are under
Server GUI → **Logs**:

| Page | Shows |
|---|---|
| Transactions | every public connection or HTTP request (success and failure) with client, service, instance, bytes, duration, result |
| Audit log | every audited event (who, what, object, source address, result, detail) with time range, result, who and action filters, search, sorting, paging and CSV export |

Where logs go: **ClickHouse** (database `dip_tunnellb`; a least-privilege
user is created by `server/deploy/setup_logdb.sh`) or **CSV** files (one per
table and day). Choose it in the Server GUI under **Settings → Log data
store**: pick the mode, enter the ClickHouse URL, database, user and password
(or a password file) or the CSV folder, set how many days to keep
transactions, audit trail and health, then **Test** and **Save and switch**.
The switch is live (no restart); if the new store cannot be used nothing
changes. Records already written stay in the previous store. **Reset to
server.yaml** returns to `log_db` from the file. Configuration always stays
in `tunnellb.db`.

Agent: **Logs** page or `tunnellb-agent logs`; **Diagnostics** checks
identity files, DNS, reachability and local targets.

Prometheus: `http://127.0.0.1:7901/metrics` on the server.

---

## 12. Day-to-day operations

| Task | How |
|---|---|
| Backup | GUI System → Backup, or `tunnellb server backup` (to `/var/lib/tunnellb/backups/`, owner-only) |
| Change listener ports | GUI **Settings** → Save → **Restart** the affected group (tunnel / gateway / GUI & API). A new address that cannot be used rolls back. |
| Restart the whole server | Settings → Restart whole server (systemd), or `systemctl restart tunnellb-server` |
| Upgrade | run `install_server.sh` with the new binaries; configuration and data are kept; the old binaries go to `rollback/` |
| Revoke a client | Clients → expand → Revoke (its certificates stop working at once; only a new enrollment brings it back) |
| Re-enroll a machine | Clients → **Re-enroll** → import the token at the agent |
| Rotate a service token | Granted clients → **New token** → enter it at the agent |
| Temporarily stop a service on one machine | Agent → Services → **Disable** (or server-side **Drain**) |

---

## 13. Troubleshooting

| Symptom | Check |
|---|---|
| Agent stays *connecting* | Tunnel port open on **TCP and UDP**? `tunnellb-agent diagnose`; with UDP blocked the agent falls back to TLS by itself. |
| Service *pending approval* | Server → Requests. |
| *token required* / Token health *missing* | Enter the service token for that server (§6). |
| Token health *does not match* | Token was renewed: get the current one with **Copy token**. |
| Public port *cannot open* | Another program uses the port, or it is outside the allowed range; see the error on Public ports. |
| 503 on an HTTP port | No healthy instance: Service health *down* at the agent, or health check failing on the server (Services → instances → last error). |
| Browser certificate warning on HTTPS ports | Expected with the server CA; configure certificate files (§5.1). |
| Locked out of the GUI | Wait 1 minute, or set a new password on the server: `sudo tlb-set-gui-admin-password`. |
| Agent GUI password lost | On the agent: `sudo tlb-set-gui-admin-password` (Windows: `tlb-set-gui-admin-password.cmd`, elevated). |
| Agent *Waiting for approval* | Server → Requests → Agents asking to join: approve it (compare the pairing code). |

---

## 14. Reference

### Server CLI (`tunnellb`)

```
login | logout
server     status | system | reload | backup | metrics
client     list | show | create | update | delete | drain | undrain | disable | enable | revoke
enrollment create -client N [-ttl 15m] | list | delete
service    list | show | create | update | delete | grant | ungrant | token | drain | undrain
lb set     -service S -algorithm A ...
health set -service S -type tcp|http|agent|none ...
port       list | add -service S -protocol P -port N [-cert f -key f] | delete
request    list [-all] | approve | reject [-reason] | forget
ssh-login  -service S -user U   (TUNNELLB_SSH_PASSWORD)
instance list | tunnel list | audit list | user ... | iprule ...
```

### Agent CLI (`tunnellb-agent`)

```
run | status | logs | diagnose | gui | gui-password [-reset] | version
token import -token tlb1… [-server host:port] [-server-name X]
server list | set | remove
service add | set | remove | enable | disable | list | test
        -name -target -ports proto:port,… -ssh-user -servers -data-mode -service-token
protocols
connect | disconnect | reconnect [-server-name X]
settings [-agent-name] [-transport auto|quic|tls] [-data-mode encrypt|none]
service-install | service-uninstall | service-start | service-stop   (Windows)
```

### Files

| Side | File | Notes |
|---|---|---|
| Server | `/etc/tunnellb/server.yaml` | static settings; GUI listener changes are stored in the database |
| Server | `/var/lib/tunnellb/tunnellb.db` | configuration, service-token keys (owner-only) |
| Server | `/var/lib/tunnellb/pki/ca.key` | the CA private key: protect and back up |
| Agent | `/etc/tunnellb/agent.yaml` | servers, services, service tokens (owner-only) |
| Agent | `/var/lib/tunnellb-agent/servers/<name>/` | client key and certificate per server |
