#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# TLB fast path lab, milestone M2/M3 (no NICs, no DPDK, no crypto yet).
#
#   ns tlbu (user 10.0.0.2) ─veth─ ns tlbgw (VPP, af_packet) ─veth─ ns tlba (client A 10.1.0.2)
#                                                             └─veth─ ns tlbb (client B 10.2.0.2)
#
# VPP owns the VIP 198.51.100.10:8080 (tcp); the tunnellb plugin pins each
# flow to client A or B (Maglev) and sends it through an ipip lane; each
# client holds the VIP on lo and answers through its lane.
#
#   sudo lab-m2.sh up | test [N] | cli "<vppctl command>" | down
# test: N requests split over A and B (M2), then drain and anti-spoof (M3)
set -euo pipefail
VPP_PREFIX=${VPP_PREFIX:-/usr/local/lib/dip/tunnellb/vpp}
PLUGIN_DIR=${PLUGIN_DIR:-$(cd "$(dirname "$0")/../plugin/tunnellb/build/lib/vpp_plugins" 2>/dev/null && pwd || true)}
RUN=/run/tunnellb-lab
VIP=198.51.100.10
PORT=8080
LIBDIR=$(ls -d "$VPP_PREFIX"/lib/*/ 2>/dev/null | head -1)
export LD_LIBRARY_PATH="${LIBDIR}:/usr/local/lib/dip/dpdk/lib/x86_64-linux-gnu"

vppctl() { "$VPP_PREFIX/bin/vppctl" -s "$RUN/cli.sock" "$@"; }

up() {
  [ -x "$VPP_PREFIX/bin/vpp" ] || { echo "VPP not installed at $VPP_PREFIX"; exit 1; }
  [ -f "$PLUGIN_DIR/tunnellb_plugin.so" ] || { echo "plugin not built ($PLUGIN_DIR)"; exit 1; }
  down >/dev/null 2>&1 || true
  mkdir -p "$RUN"
  for n in tlbu tlbgw tlba tlbb; do ip netns add $n; ip -n $n link set lo up; done
  ip link add tlbu0 type veth peer name gwu netns tlbgw; ip link set tlbu0 netns tlbu
  ip link add tlba0 type veth peer name gwa netns tlbgw; ip link set tlba0 netns tlba
  ip link add tlbb0 type veth peer name gwb netns tlbgw; ip link set tlbb0 netns tlbb
  for i in gwu gwa gwb; do ip -n tlbgw link set $i up; done
  # Kernel endpoints hand veth packets over with the TCP checksum left to
  # "hardware" (CHECKSUM_PARTIAL); VPP's af_packet input does not complete it.
  # Real NICs never deliver such packets, so the lab turns that off.
  ip netns exec tlbu ethtool -K tlbu0 tx off >/dev/null
  ip netns exec tlba ethtool -K tlba0 tx off >/dev/null
  ip netns exec tlbb ethtool -K tlbb0 tx off >/dev/null

  # user
  ip -n tlbu addr add 10.0.0.2/24 dev tlbu0; ip -n tlbu link set tlbu0 up
  ip -n tlbu route add 198.51.100.0/24 via 10.0.0.1
  # clients: ipip lane to the gateway, VIP on lo, replies to users via the lane
  for c in a b; do
    net=$([ $c = a ] && echo 1 || echo 2)
    ip -n tlb$c addr add 10.$net.0.2/24 dev tlb${c}0; ip -n tlb$c link set tlb${c}0 up
    ip -n tlb$c link add tlbl type ipip local 10.$net.0.2 remote 10.$net.0.1
    ip -n tlb$c link set tlbl up
    ip netns exec tlb$c ethtool -K tlbl tx off >/dev/null 2>&1 || true
    ip -n tlb$c addr add $VIP/32 dev lo
    ip -n tlb$c route add 10.0.0.0/24 dev tlbl
    ip netns exec tlb$c sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.tlbl.rp_filter=0
    # the service: answers with the client's name
    ip netns exec tlb$c setsid python3 -c "
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b=b'client-$c\n'; self.send_response(200); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
socketserver.ThreadingTCPServer.allow_reuse_address=True
socketserver.ThreadingTCPServer(('0.0.0.0',$PORT),H).serve_forever()" >/dev/null 2>&1 < /dev/null &
    echo $! > "$RUN/svc-$c.pid"
  done

  cat > "$RUN/startup.conf" <<EOF
unix { cli-listen $RUN/cli.sock log $RUN/vpp.log full-coredump }
api-segment { prefix tunnellb-lab }
socksvr { socket-name $RUN/api.sock }
memory { main-heap-size 512M main-heap-page-size 4k }
buffers { buffers-per-numa 16384 page-size 4k }
plugins {
  path ${LIBDIR}vpp_plugins:$PLUGIN_DIR
  plugin default { disable }
  plugin af_packet_plugin.so { enable }
  plugin ping_plugin.so { enable }
  plugin tunnellb_plugin.so { enable }
}
EOF
  ip netns exec tlbgw setsid "$VPP_PREFIX/bin/vpp" -c "$RUN/startup.conf" > "$RUN/vpp.out" 2>&1 < /dev/null &
  echo $! > "$RUN/vpp.pid"
  for i in $(seq 50); do [ -S "$RUN/cli.sock" ] && vppctl show version >/dev/null 2>&1 && break; sleep 0.2; done
  vppctl show version

  vppctl create host-interface name gwu
  vppctl create host-interface name gwa
  vppctl create host-interface name gwb
  vppctl set int ip address host-gwu 10.0.0.1/24
  vppctl set int ip address host-gwa 10.1.0.1/24
  vppctl set int ip address host-gwb 10.2.0.1/24
  for i in host-gwu host-gwa host-gwb; do vppctl set int state $i up; done
  vppctl create ipip tunnel src 10.1.0.1 dst 10.1.0.2   # ipip0: lane to A
  vppctl create ipip tunnel src 10.2.0.1 dst 10.2.0.2   # ipip1: lane to B
  vppctl set int unnumbered ipip0 use host-gwa
  vppctl set int unnumbered ipip1 use host-gwb
  vppctl set int state ipip0 up
  vppctl set int state ipip1 up

  vppctl tunnellb service id 1 vip $VIP port $PORT proto tcp
  vppctl tunnellb backend service 1 backend 101 lane ipip0 up
  vppctl tunnellb backend service 1 backend 102 lane ipip1 up
  vppctl tunnellb enable host-gwu
  vppctl show tunnellb
  echo "lab up: ip netns exec tlbu curl http://$VIP:$PORT/"
}

test_lb() {
  local n=${1:-200} a=0 b=0 f=0 r
  for i in $(seq "$n"); do
    r=$(ip netns exec tlbu curl -s -m 2 "http://$VIP:$PORT/" || true)
    case "$r" in client-a) a=$((a+1));; client-b) b=$((b+1));; *) f=$((f+1));; esac
  done
  echo "requests $n: client-a $a, client-b $b, failed $f"
  vppctl show tunnellb
  [ "$f" -eq 0 ] && [ "$a" -gt 0 ] && [ "$b" -gt 0 ]
}

test_m3() {
  local r a=0 b=0 f=0 before after
  # drain A: new flows go to B only; A keeps nothing new
  vppctl tunnellb backend service 1 backend 101 draining
  for i in $(seq 40); do
    r=$(ip netns exec tlbu curl -s -m 2 "http://$VIP:$PORT/" || true)
    case "$r" in client-a) a=$((a+1));; client-b) b=$((b+1));; *) f=$((f+1));; esac
  done
  echo "while A drains: client-a $a, client-b $b, failed $f"
  vppctl tunnellb backend service 1 backend 101 up
  [ "$a" -eq 0 ] && [ "$f" -eq 0 ] || { echo "FAIL drain"; return 1; }
  # anti-spoof: client A opens a connection *from the VIP* to the user;
  # no flow of A's lane matches, so the gateway must drop it
  before=$(vppctl show errors | awk '/tunnellb-ret4/ && /not a flow/ {print $1}'); before=${before:-0}
  ip netns exec tlba timeout 3 bash -c "exec 3<>/dev/tcp/10.0.0.2/9999" 2>/dev/null || true
  after=$(vppctl show errors | awk '/tunnellb-ret4/ && /not a flow/ {print $1}'); after=${after:-0}
  echo "spoofed packets dropped by the gateway: $((after - before))"
  [ "$after" -gt "$before" ] || { echo "FAIL anti-spoof"; return 1; }
  echo "M3 OK"
}

down() {
  # every process started inside the lab namespaces (VPP, test services)
  local n pids
  for n in tlbu tlbgw tlba tlbb; do
    pids=$(ip netns pids $n 2>/dev/null || true)
    [ -n "$pids" ] && kill $pids 2>/dev/null || true
  done
  for i in $(seq 50); do
    pids=$(for n in tlbu tlbgw tlba tlbb; do ip netns pids $n 2>/dev/null; done)
    [ -z "$pids" ] && break
    sleep 0.1
  done
  [ -n "$pids" ] && kill -9 $pids 2>/dev/null || true
  for n in tlbu tlbgw tlba tlbb; do ip netns del $n 2>/dev/null || true; done
  rm -rf "$RUN"
}

case "${1:-}" in
  up) up ;;
  test) shift; test_lb "${1:-200}" && test_m3 ;;
  cli) shift; vppctl "$@" ;;
  down) down ;;
  *) echo "usage: $0 up | test [N] | cli <cmd> | down"; exit 2 ;;
esac
