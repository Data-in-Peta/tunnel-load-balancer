# TunnelLB (Tunnel LB)

Open source by **Data in Peta**, under the [Apache License 2.0](LICENSE).

TunnelLB publishes services that run on machines behind NAT through one
public server. Each machine runs an agent that opens an outbound tunnel to
the server, so no inbound port-forward is needed. The server then load
balances public traffic across every healthy machine offering a service.

- **Tunnels:** QUIC, with an automatic fallback to TLS 1.3 over TCP when UDP
  is blocked. Clients authenticate with mutual TLS, using certificates from
  the server's own CA. Enrollment uses single-use tokens, and certificates
  rotate and can be revoked.
- **Encryption per client:** `encrypt` (default) or `none`. With `none`,
  identity still goes over mutual TLS and data uses a separate plain TCP
  connection; the server decides which clients may use it.
- **Routing:** HTTP by host and path (with optional prefix stripping), HTTPS
  terminated at the gateway or passed through by SNI, Let's Encrypt
  certificates, and raw TCP ports.
- **Load balancing:** round-robin, weighted round-robin, least-connections,
  weighted least-connections, consistent-hash (by source IP, header or
  cookie), random, and power-of-two choices. Also slow start, a retry budget,
  draining, and per-instance and per-service connection limits.
- **Health:** TCP and HTTP checks run through the tunnel, or the agent reports
  health itself, with rise/fall thresholds. A connected tunnel alone never
  makes an instance healthy.
- **Operations:** REST API (HTTPS, bearer tokens, admin/operator/viewer
  roles), the `tunnellb` CLI, an audit log, Prometheus metrics, IP allow and
  deny rules, per-IP rate limits, per-client bandwidth limits, and backups.

The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), a v1.1
addendum to the v1.0 requirements. The VPP/DPDK fast path (phase F0+) is not
built yet; this release is the proxy engine.

## Build

```sh
make gui       # web GUI into server/gui/dist (needs Node 20+), embedded by the next build
make build     # bin/tunnellb-server, bin/tunnellb (CLI), bin/tunnellb-agent
make test      # unit + end-to-end tests (real server, agents, QUIC/TLS, NAT-free loopback)
make cross     # agent + CLI for linux/arm64 and windows/amd64/arm64
```

Requires Go 1.27 or later. The binaries are static (`CGO_ENABLED=0`).

### Offline build and offline install bundles

`build/offline_build.sh` builds without internet access and produces bundles
that install without internet:

```sh
build/offline_build.sh fetch    # online, once: Go toolchain, Go modules, npm packages -> build/offline-cache/
build/offline_build.sh          # offline: GUIs, all binaries, bundles in dist/
build/offline_build.sh check    # the same inside a network namespace with no network (proves nothing is downloaded)
build/offline_build.sh source   # one tarball with sources + cache for an air-gapped build host
```

The build host needs Node.js 20+ but no Go (the toolchain pinned in `go.mod`
comes from the cache). Output in `dist/` with `SHA256SUMS`:

| Bundle | Contents | Install |
|---|---|---|
| `tlb-server-<v>-linux-{amd64,arm64}.tar.gz` | server, CLI, agent, systemd unit, log-store scripts, docs | `tar xzf …; sudo ./install.sh` |
| `tlb-agent-<v>-linux-{amd64,arm64}.tar.gz` | agent, CLI, systemd unit, sample config, docs | `tar xzf …; sudo ./install.sh` |
| `tlb-agent-<v>-windows-{amd64,arm64}.zip` | agent, CLI, sample config, `INSTALL.txt`, docs | see `INSTALL.txt` |

## Install the server

```sh
make build
sudo server/deploy/install_server.sh          # first run writes /etc/tunnellb/server.yaml
sudo $EDITOR /etc/tunnellb/server.yaml   # public_names, listeners
sudo server/deploy/install_server.sh          # creates the first admin (password printed once)
```

| Path | Contents |
|---|---|
| `/usr/local/bin/dip/tunnellb/` | binaries (previous versions in `rollback/`) |
| `/etc/tunnellb/server.yaml` | static settings ([example](server/deploy/server.yaml)) |
| `/var/lib/tunnellb/` | `tunnellb.db`, `pki/` (CA, server certificate), `ssh_host_ed25519_key` (SSH gateway), `backups/` |
| systemd unit | `tunnellb-server` (unprivileged user, may bind 80/443 only) |

Firewall: open the tunnel port (default 7443) on both **TCP and UDP**, and
the public ports of your services. The management API and GUI listen on `0.0.0.0:22222` (HTTPS);
limit who can reach it with `tunnellb iprule add -scope api -action allow -cidr <your network>`
or bind it to a management address (`api.listen`).

## Publish a service

Services, their public ports and protocols are defined at the agent. Each
service endpoint has its own public port on the server, for example:

| service  | public ports                     |
|----------|----------------------------------|
| service1 | http 1080, https 10443           |
| service2 | http 2080, https 20443           |
| service3 | http 8080, https 8443            |
| service4 | ssh 1022 (gateway user + password) |

On the server, create the clients and their enrollment tokens:

```sh
T=/usr/local/bin/dip/tunnellb/tunnellb
$T login -user admin                              # uses /var/lib/tunnellb/pki/ca.crt
$T client create -name branch-a -platform linux
$T client create -name branch-b -platform windows -auto-ports 10000-10999   # opens these without asking
$T enrollment create -client branch-a             # prints a single-use token (15 min)
```

On each Linux service host:

```sh
tunnellb-agent enroll -server tunnel.example.com:7443 -token tlb1....
tunnellb-agent service add -name service1 -target 127.0.0.1:8000 -ports http:1080,https:10443
TUNNELLB_SSH_PASSWORD='gateway secret' \
  tunnellb-agent service add -name service4 -target 127.0.0.1:22 -ports ssh:1022 -ssh-user jump
sudo systemctl enable --now tunnellb-agent        # agent/deploy/systemd/tunnellb-agent.service
tunnellb-agent status                             # "pending approval" until the administrator approves
```

Then approve the request in the server GUI (Requests) or with
`$T request list` and `$T request approve <id>`. Approving shows the
**service token** for that client and service, once (e.g.
`tlbs1.service1.<64 hex digits>`). Give it to the agent's operator, who
enters it in the agent GUI (Services → Edit → the server's row → Service
token) or with:

```sh
tunnellb-agent service set -name service1 -service-token tlbs1.service1.…   # add -server-name X with several servers
```

Nothing is served until the token is entered. The token never crosses the
tunnel: on every registration the agent sends an HMAC proof bound to the
tunnel session, and the server answers with its own proof, so each side
checks the other. A stolen client certificate alone cannot serve a
service, and the agent refuses streams from a server that cannot prove
the token. `$T service token <service> -client <client>` (or "New token" on
the service page) replaces a token; the old one stops working at once.
Auto-approved services also need their token: create it with "New token". The first agent that defines
a service decides its ports; another agent with the same service name and no
`-ports` joins it (also after approval) and the server load-balances between
them; an agent asking for different ports is refused. `tunnellb-agent
protocols` lists the protocols: HTTP, HTTPS, SSH, RDP, VNC, databases, mail
and others carried as TCP. ICMP and UDP-based protocols are listed but not
supported by the TCP tunnel.

SSH ports are a jump host: users log in to the server with the service's
gateway user and password, then to the service's own SSH server:
`ssh -J jump@tunnel.example.com:1022 me@service4`.

On Windows (elevated prompt; config in `%ProgramData%\TunnelLB\agent.yaml`):

```bat
tunnellb-agent enroll -server tunnel.example.com:7443 -token tlb1....
tunnellb-agent service add -name service1 -target 127.0.0.1:8000 -ports http:1080,https:10443
tunnellb-agent service-install && tunnellb-agent service-start
```

The service runs as LocalService, starts automatically and restarts on
failure. `tunnellb-agent status | logs | service add | disconnect | connect`
talk to the running agent over its local API (a Unix socket, or a named pipe
only Administrators can open), so service changes apply without a restart.

**Agent GUI and CLI.** Each agent has a local web GUI (only on
`127.0.0.1:7910`) for the Status, Services (local ports and per-service
encryption), Enrollment (import a token), Settings, Logs and Diagnostics.
Open it as root / Administrator with:

```sh
tunnellb-agent gui          # opens http://127.0.0.1:7910/ with a one-time login link
```

The same is available on the command line:

```sh
tunnellb-agent token import -token tlb1.... -server tunnel.example.com:7443
tunnellb-agent service add -name web -target 127.0.0.1:8080 -data-mode encrypt
tunnellb-agent service set -name backup -data-mode none     # unencrypted, if the server allows it
tunnellb-agent settings -transport auto
```

**Encryption per service.** A service with `data_mode: none` uses the
plain data connection; the others stay on the encrypted tunnel, all within
one agent. The server must allow `none` for that client (`client update
-modes encrypt,none`) and have `tunnel.plain_listen` set.

A raw TCP service needs its own public port:
`$T route add -service ssh-admin -port 2222`.

To allow unencrypted data for a client:

1. Set `tunnel.plain_listen` in `server.yaml` on the server.
2. Run `$T client update branch-a -modes encrypt,none`.
3. Set `data_mode: none` in the agent's configuration.

### One agent, several servers

An agent can keep a tunnel to more than one TunnelLB server at the same
time. Each server is independent (its own CA, database and public address),
so the agent enrolls with each one using that server's token, and keeps a
separate identity per server (`state_dir/servers/<name>/`).

- **High availability:** publish a service through two or more servers. Each
  server is a public entry point for it; point DNS (or a GSLB) at both. If
  one server or its path fails, the service stays reachable through the other.
- **Separate public IPs:** publish each service through its own server, e.g.
  `web` through `primary` and `api` through `mumbai`.

```sh
tunnellb-agent token import -server-name dr -server tunnel2.example.com:7443 -token tlb1....   # add a server
tunnellb-agent service set  -name web -servers primary,dr      # publish through both (or -servers all)
tunnellb-agent service add  -name api -target 127.0.0.1:9000 -servers dr
tunnellb-agent server list                                       # servers, identities, what each publishes
tunnellb-agent disconnect -server-name dr                        # pause one server's tunnel only
tunnellb-agent server remove -server-name dr                     # refused while a service is only on dr
```

The agent GUI has the same on its **Servers** page (add, edit, new token,
connect/disconnect, remove) and a **Publish through** choice per service.
A stream from a server is only ever relayed to a service published through
that server. The older single `server: host:port` configuration keeps
working; it is the server named `default`.

## Log store (ClickHouse or CSV)

All server-side logs go to the log store: ClickHouse (database
`dip_tunnellb`), or CSV files on hosts without ClickHouse. Both keep the
same four tables:

| Table | Contents | Kept |
|---|---|---|
| `tlb_transactions` | every public HTTP request and TCP/passthrough connection, successful or not: service, host/path, client IP, backend client, result (`ok`, `http_error`, `no_backend`, `open_failed`, `no_route`, `rejected`, `error`, `redirect`), status, attempts, open time, duration, bytes | 90 days |
| `tlb_audit` | the audit trail: logins, enrollments, tunnel connects/disconnects, registrations, every configuration change, denied actions | 365 days |
| `tlb_health` | server health every 10 s: CPU, memory, file descriptors, load, disk, tunnels, healthy/unhealthy backends, traffic counters, log queue | 30 days |
| `tlb_instance_health` | every backend health change with the reason | 30 days |

**CSV mode** (`log_db.mode: csv`, the default when no ClickHouse `url` is
set) writes one file per partition per table, partitioned like the
ClickHouse tables, each starting with a header row:

```
/var/lib/tunnellb/logs/tlb_transactions/tlb_transactions-20261110.csv   (one per day)
/var/lib/tunnellb/logs/tlb_audit/tlb_audit-202611.csv                   (one per month)
/var/lib/tunnellb/logs/tlb_health/tlb_health-202611.csv
/var/lib/tunnellb/logs/tlb_instance_health/tlb_instance_health-202611.csv
```

Expired partitions are deleted whole. The GUI and API work the same in both
modes. CSV suits small and moderate traffic; for heavy traffic or long
transaction ranges use ClickHouse.

**ClickHouse mode**: set it up once (needs the ClickHouse admin password,
which is not stored):

```sh
sudo server/deploy/setup_logdb.sh --url http://127.0.0.1:8123
sudo systemctl restart tunnellb-server
```

The script creates the database, a `tunnellb` user that may only create,
alter, insert into and read its own tables, and `/etc/tunnellb/logdb.password`.
On first start the existing audit trail moves from SQLite into the log store.

Writes are batched and never slow the gateway. While the store cannot be
written (ClickHouse unreachable, disk full), records wait in memory (`max_queue`) and are written when it
returns. Overflow goes to the system journal and shows as
`tunnellb_logdb_dropped_total` and on the GUI's System page. Transactions,
charts, server health and the audit log in the GUI and API read from the
log store.

## Web GUI

The GUI is built into `tunnellb-server` and served on the management API
address (default `https://<server>:22222/`). Sign in with a TunnelLB user;
administrators see everything, operators run day-to-day actions, viewers
read. Restrict who can reach port 22222 with an `api` IP allow rule (or a
firewall), or bind `api.listen` to a management address only. The certificate comes from the server's own CA
(`/var/lib/tunnellb/pki/ca.crt`); import it to avoid the browser warning.

Development: `cd gui && npm run dev` (proxies `/api` to `TLB_API`, default
`https://127.0.0.1:22222`). `make gui build` embeds a fresh build.

## Day-to-day operations

```sh
$T tunnel list        # connected agents: transport, data mode, peer, RTT, bytes
$T instance list      # per service and client: health, eligibility, connections, last error
$T client drain branch-a      # no new connections; existing ones finish
$T client revoke branch-a     # certificates revoked, tunnel closed at once
$T audit list -since 24h
$T server backup
curl -s 127.0.0.1:7901/metrics     # if api.metrics_listen is set
```

Static settings change with `systemctl reload tunnellb-server` (SIGHUP
re-reads the database state). Listener changes need a restart.

## Repository layout

| Path | Contents |
|---|---|
| `server/api` | tunnel listeners, registry, health, gateway, management API, metrics |
| `server/api/lb` | load-balancing algorithms |
| `server/api/logdb` | LOG-DB writer (ClickHouse / CSV) |
| `server/api/store` | SQLite configuration store |
| `server/cmd` | `tunnellb-server`, `tunnellb` (admin CLI) |
| `server/gui` | server web GUI (React, embedded in `tunnellb-server`) |
| `server/dataplane` | DPDK/VPP sources and install scripts, `bind_nics.sh` (fast path) |
| `server/deploy` | `install_server.sh`, `install_clickhouse.sh`, `setup_logdb.sh`, `server.yaml`, systemd unit |
| `agent/api` | agent: enrollment, transports, stream relay, local management API |
| `agent/cmd` | `tunnellb-agent` (Linux service, Windows service) |
| `agent/gui` | agent web GUI (embedded in `tunnellb-agent`) |
| `agent/dataplane` | reserved for an agent fast path |
| `agent/deploy` | `agent.yaml`, systemd unit |
| `common/` | shared by both: `proto` (control protocol), `transport` (QUIC / yamux relay), `pki` (CA, pinning), `webguard` |
| `tools/` | `tlbbench` load generator |

## License

Copyright 2026 Data in Peta. Author: Arpana Shrivastva.

Licensed under the [Apache License, Version 2.0](LICENSE): you may download,
use, change and share the source code and the programs. Anyone who shares
this software or work built from it, as source or as programs, must keep the
[NOTICE](NOTICE) file and give credit to **Data in Peta**. The DPDK and VPP
source archives and the QAT firmware in `server/dataplane/libs` keep their
own licenses.
