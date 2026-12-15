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
# /etc/tunnellb is shared by the server and the agent on one host: the
# directory stays root-owned and readable; each file has its own owner/mode.
install -d -m 0755 -o root -g root "${ETC}"
chgrp root "${ETC}" && chmod 0755 "${ETC}"
install -d -m 0700 -o tunnellb -g tunnellb "${DATA}"

# Keep the running version for rollback.
for b in tunnellb-server tunnellb tunnellb-agent; do
  [ -f "${DEST}/${b}" ] && cp -p "${DEST}/${b}" "${DEST}/rollback/${b}"
  install -m 0755 "${BIN}/${b}" "${DEST}/${b}"
done

# tlb-set-gui-admin-password on the PATH (also under sudo): GUI admin password.
SETPW="${BIN}/tlb-set-gui-admin-password"
[ -f "${SETPW}" ] || SETPW="${HERE}/../../common/deploy/tlb-set-gui-admin-password"
if [ -f "${SETPW}" ]; then
  install -m 0755 "${SETPW}" "${DEST}/tlb-set-gui-admin-password"
  ln -sfn "${DEST}/tlb-set-gui-admin-password" /usr/local/bin/tlb-set-gui-admin-password
fi

if [ ! -f "${ETC}/server.yaml" ]; then
  install -m 0640 -o root -g tunnellb "${HERE}/server.yaml" "${ETC}/server.yaml"
  # public_names (certificate SANs, the address agents dial): this host's
  # global IPv4 addresses, the default-route one first, then its FQDN.
  # Listeners, log store and the fast path are set later in the GUI.
  dev=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  names=$( { [ -n "${dev}" ] && ip -4 -o addr show dev "${dev}" scope global;
             ip -4 -o addr show scope global; } 2>/dev/null |
           awk '{split($4,a,"/"); print a[1]}' | awk '!seen[$0]++')
  fqdn=$(hostname -f 2>/dev/null || true)
  case "${fqdn}" in *.*) names="${names}"$'\n'"${fqdn}" ;; esac
  [ -n "${names}" ] || names=$(hostname)
  list=$(printf '%s\n' ${names} | sed 's/^/  - /')
  python3 - "${ETC}/server.yaml" "${list}" <<'PY'
import re, sys
p, lst = sys.argv[1], sys.argv[2]
s = open(p).read()
s = re.sub(r"(?m)^public_names:\n(?:  - .*\n)+", "public_names:\n" + lst + "\n", s, count=1)
open(p, "w").write(s)
PY
  echo "[INFO] wrote ${ETC}/server.yaml (public_names: $(echo ${names} | tr '\n' ' '))"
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
