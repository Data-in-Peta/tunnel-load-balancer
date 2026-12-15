#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# Install or upgrade the TLB agent on Linux (systemd). Works offline.
#
#   sudo agent/deploy/install_agent.sh [BIN_DIR]
#
# BIN_DIR holds tunnellb-agent (and optionally the tunnellb CLI); default:
# the repository's bin/ (make build), or bin/ next to an offline bundle.
# Configuration and identity are kept on upgrade; the previous binaries go
# to /usr/local/bin/dip/tunnellb/rollback/.
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${1:-${HERE}/../../bin}"
DEST=/usr/local/bin/dip/tunnellb
ETC=/etc/tunnellb
STATE=/var/lib/tunnellb-agent

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root"; exit 1; }
[ -x "${BIN}/tunnellb-agent" ] || { echo "[ERROR] ${BIN}/tunnellb-agent missing (run make build)"; exit 1; }
command -v systemctl >/dev/null || { echo "[ERROR] systemd is required"; exit 1; }

id tunnellb-agent >/dev/null 2>&1 ||
  useradd --system --home-dir "${STATE}" --shell /usr/sbin/nologin tunnellb-agent
install -d -m 0755 "${DEST}" "${DEST}/rollback"
# /etc/tunnellb is shared by the server and the agent on one host: the
# directory stays root-owned and readable; each file has its own owner/mode.
install -d -m 0755 -o root -g root "${ETC}"
chgrp root "${ETC}" && chmod 0755 "${ETC}"
install -d -m 0700 -o tunnellb-agent -g tunnellb-agent "${STATE}"

for b in tunnellb-agent tunnellb; do
  [ -x "${BIN}/${b}" ] || continue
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

if [ ! -f "${ETC}/agent.yaml" ]; then
  install -m 0640 -o tunnellb-agent -g tunnellb-agent "${HERE}/agent.yaml" "${ETC}/agent.yaml"
  NEW=1
else
  NEW=0
fi

# Larger UDP buffers for QUIC throughput (quic-go recommends >= 7.5 MB).
cat > /etc/sysctl.d/90-tunnellb-agent.conf <<'EOF'
net.core.rmem_max = 7500000
net.core.wmem_max = 7500000
EOF
sysctl -q -p /etc/sysctl.d/90-tunnellb-agent.conf || true

install -m 0644 "${HERE}/systemd/tunnellb-agent.service" /etc/systemd/system/tunnellb-agent.service
systemctl daemon-reload
systemctl enable tunnellb-agent >/dev/null
systemctl restart tunnellb-agent
sleep 2
systemctl --no-pager --lines=0 status tunnellb-agent | head -5

echo "[OK] TLB agent installed: ${DEST}/tunnellb-agent"
if [ "${NEW}" = 1 ]; then
  cat <<EOF
Next steps:
  1. On the TLB server: Clients -> New client -> Enroll, copy the enrollment token.
  2. Here:  sudo -u tunnellb-agent ${DEST}/tunnellb-agent token import \\
              -config ${ETC}/agent.yaml -server <server>:7443 -server-name primary -token tlb1....
  3. Agent GUI: https://<this host>:11111/  (admin / 12345678, change at first sign-in)
     or add services:  ${DEST}/tunnellb-agent service add -config ${ETC}/agent.yaml -name web \\
                         -target 127.0.0.1:8080 -ports http:1080
EOF
fi
