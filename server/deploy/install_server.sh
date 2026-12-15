#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# install_server.sh - install or upgrade the TunnelLB server on this host.
#
#   sudo server/deploy/install_server.sh [bin-dir]   (default: bin/ at the repo root)
#
# Layout (same convention as the other DiP products):
#   /usr/local/bin/dip/tunnellb/   tunnellb-server, tunnellb (CLI), tunnellb-agent
#   /etc/tunnellb/server.yaml      configuration (kept on upgrade)
#   /var/lib/tunnellb/             database, CA, ACME cache, backups (owner tunnellb)
#
# On first install it creates the first admin user and prints its password.
# Upgrades keep the previous binaries in /usr/local/bin/dip/tunnellb/rollback.
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${1:-${HERE}/../../bin}"
DEST=/usr/local/bin/dip/tunnellb
ETC=/etc/tunnellb
DATA=/var/lib/tunnellb

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root"; exit 1; }
for b in tunnellb-server tunnellb tunnellb-agent; do
  [ -x "${BIN}/${b}" ] || { echo "[ERROR] ${BIN}/${b} missing (run make build)"; exit 1; }
done

id tunnellb >/dev/null 2>&1 || useradd --system --home-dir "${DATA}" --shell /usr/sbin/nologin tunnellb
install -d -m 0755 "${DEST}" "${DEST}/rollback"
install -d -m 0750 -o root -g tunnellb "${ETC}"
install -d -m 0700 -o tunnellb -g tunnellb "${DATA}"

# Keep the running version for rollback.
for b in tunnellb-server tunnellb tunnellb-agent; do
  [ -f "${DEST}/${b}" ] && cp -p "${DEST}/${b}" "${DEST}/rollback/${b}"
  install -m 0755 "${BIN}/${b}" "${DEST}/${b}"
done

if [ ! -f "${ETC}/server.yaml" ]; then
  install -m 0640 -o root -g tunnellb "${HERE}/server.yaml" "${ETC}/server.yaml"
  echo "[INFO] wrote ${ETC}/server.yaml - set public_names and listeners, then re-run"
fi

# Larger UDP buffers for QUIC throughput (quic-go recommends >= 7.5 MB) and
# deep accept queues so bursts of new public connections are not dropped.
cat > /etc/sysctl.d/90-tunnellb.conf <<'EOF'
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 16384
EOF
sysctl -q -p /etc/sysctl.d/90-tunnellb.conf || true

install -m 0644 "${HERE}/systemd/tunnellb-server.service" /etc/systemd/system/tunnellb-server.service
systemctl daemon-reload

# First admin user (prints the password once; a no-op when users exist).
runuser -u tunnellb -- "${DEST}/tunnellb-server" init -config "${ETC}/server.yaml"

systemctl enable tunnellb-server >/dev/null
systemctl restart tunnellb-server
sleep 2
systemctl --no-pager --lines=0 status tunnellb-server | head -5
echo "[OK] TunnelLB server installed: ${DEST}  (CLI: ${DEST}/tunnellb login)"
