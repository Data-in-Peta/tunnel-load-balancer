#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# install_fastpath.sh - install the TunnelLB fast path from an offline bundle
# (built by build/fastpath_bundle.sh). Needs no internet.
#
#   sudo ./install_fastpath.sh            install/upgrade (nothing to edit afterwards)
#
# The fast path is configured in the GUI (server or agent: Settings > Fast
# path): port, IP/gateway, on/off, worker threads, RX queues. The GUI saves the
# choice; tunnellb-fastpath-apply.path runs the root helper tunnellb-fastpath,
# which writes /etc/tunnellb/dataplane.conf and starts/stops the data plane.
#
# Installs:
#   /usr/local/lib/dip/dpdk               shared DiP DPDK, only if the host has none
#   /usr/local/lib/dip/tunnellb/vpp       TunnelLB's own VPP (previous copy -> vpp.rollback)
#   /usr/local/lib/dip/tunnellb/plugins   tunnellb_plugin.so
#   /usr/local/bin/dip/tunnellb/          tunnellb-dataplane, tunnellb-fastpath, bind_nics.sh, tlb-vppctl
#   /etc/tunnellb/dataplane.conf          generated (fast path off until enabled in a GUI)
#   tunnellb-dataplane.service, tunnellb-fastpath-apply.{path,service}
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIBDIP=/usr/local/lib/dip
BIN=/usr/local/bin/dip/tunnellb

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root"; exit 1; }
[ -d "${HERE}/vpp" ] && [ -d "${HERE}/dpdk" ] || { echo "[ERROR] run from an unpacked tlb-fastpath bundle"; exit 1; }

# Running now? Then it is restarted on the new version at the end.
was_active=no
systemctl is-active --quiet tunnellb-dataplane 2>/dev/null && was_active=yes

# Runtime packages carried in the bundle, installed only where missing.
if ls "${HERE}"/debs/*.deb >/dev/null 2>&1; then
  missing=()
  for d in "${HERE}"/debs/*.deb; do
    p=$(dpkg-deb -f "$d" Package)
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || missing+=("$d")
  done
  [ ${#missing[@]} -eq 0 ] || dpkg -i "${missing[@]}"
fi

# DPDK: shared by every DiP product; never replaced when another product
# installed it. A copy from a tlb-fastpath bundle (marker file) is upgraded.
if [ -f "${LIBDIP}/dpdk/.tlb-fastpath-bundle" ]; then
  systemctl is-active --quiet tunnellb-dataplane 2>/dev/null && systemctl stop tunnellb-dataplane
  echo "[INFO] upgrading DPDK from an earlier tlb-fastpath bundle ($(cat "${LIBDIP}/dpdk/.tlb-fastpath-bundle"))"
  rm -rf "${LIBDIP}/dpdk"
fi
if [ -f "${LIBDIP}/dpdk/lib/x86_64-linux-gnu/pkgconfig/libdpdk.pc" ]; then
  have=$(sed -n 's/^Version: //p' "${LIBDIP}/dpdk/lib/x86_64-linux-gnu/pkgconfig/libdpdk.pc")
  echo "[INFO] shared DPDK ${have} already installed; kept"
  case "${have}" in 25.11.*) ;; *) echo "[WARN] VPP in this bundle needs DPDK 25.11.x (ABI 26)";; esac
  grep -q -- "-march=native" "${LIBDIP}/dpdk/lib/x86_64-linux-gnu/pkgconfig/libdpdk-libs.pc" 2>/dev/null &&
    echo "[WARN] that DPDK was compiled for its build host's CPU (-march=native); if the fast path fails with an unsupported-instruction error, it needs a rebuild on this host"
else
  echo "[INFO] installing shared DPDK -> ${LIBDIP}/dpdk"
  install -d "${LIBDIP}"
  cp -a "${HERE}/dpdk" "${LIBDIP}/dpdk"
  # Register it for other programs only if no other DPDK with the same
  # sonames is registered: an ld.so.conf entry would make that DPDK's users
  # (e.g. EasySDWAN's VPP in /usr/local/lib/vpp) load this copy instead.
  # TunnelLB's VPP and these libraries find each other through RUNPATH.
  other=$(ldconfig -p | awk '/librte_eal\.so\.26 /{print $NF}' | grep -v "^${LIBDIP}/dpdk/" || true)
  if [ -n "${other}" ]; then
    echo "[INFO] another DPDK (ABI 26) is registered (${other%/*}); not adding ${LIBDIP}/dpdk to ld.so.conf"
    rm -f /etc/ld.so.conf.d/dip_dpdk.conf
  else
    echo "${LIBDIP}/dpdk/lib/x86_64-linux-gnu" > /etc/ld.so.conf.d/dip_dpdk.conf
  fi
  ldconfig
fi

# VPP (TunnelLB's own). Stop the data plane first if it runs.
systemctl is-active --quiet tunnellb-dataplane 2>/dev/null && systemctl stop tunnellb-dataplane
install -d "${LIBDIP}/tunnellb"
if [ -d "${LIBDIP}/tunnellb/vpp" ]; then
  rm -rf "${LIBDIP}/tunnellb/vpp.rollback"
  mv "${LIBDIP}/tunnellb/vpp" "${LIBDIP}/tunnellb/vpp.rollback"
fi
cp -a "${HERE}/vpp" "${LIBDIP}/tunnellb/vpp"
install -m 0644 "${HERE}/env.sh" "${LIBDIP}/tunnellb/env.sh"
install -d "${LIBDIP}/tunnellb/plugins"
install -m 0755 "${HERE}/plugins/tunnellb_plugin.so" "${LIBDIP}/tunnellb/plugins/"

install -d -m 0755 "${BIN}"
install -m 0755 "${HERE}/sbin/tunnellb-dataplane" "${HERE}/sbin/tunnellb-fastpath" \
  "${HERE}/sbin/bind_nics.sh" "${HERE}/sbin/tlb-vppctl" "${BIN}/"

install -d -m 0755 /etc/tunnellb
install -d -m 0755 /var/lib/tunnellb-dataplane
if [ ! -f /etc/tunnellb/dataplane.conf ]; then
  # off until a GUI switches it on (Settings > Fast path)
  install -m 0644 "${HERE}/dataplane.conf" /etc/tunnellb/dataplane.conf
  sed -i 's/^FASTPATH_ENABLED=.*/FASTPATH_ENABLED=no/' /etc/tunnellb/dataplane.conf
fi
[ -f /var/lib/tunnellb-dataplane/status.json ] ||
  "${BIN}/tunnellb-fastpath" state stopped "installed; switch it on in Settings > Fast path"

# NetworkManager must leave the tap twin alone (tunnellb-dataplane configures it).
if [ -d /etc/NetworkManager/conf.d ]; then
  cat > /etc/NetworkManager/conf.d/90-tunnellb.conf <<'EOF'
[keyfile]
unmanaged-devices=interface-name:tlb-*
EOF
  systemctl reload NetworkManager 2>/dev/null || true
fi

install -m 0644 "${HERE}/tunnellb-dataplane.service" "${HERE}/tunnellb-fastpath-apply.path" \
  "${HERE}/tunnellb-fastpath-apply.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tunnellb-fastpath-apply.path >/dev/null

# Check that VPP, its plugins and DPDK resolve every library, and only from
# TunnelLB's own VPP and the DPDK it was installed with (never another
# product's VPP/DPDK with the same sonames).
dpdk_dir="$(cd "${LIBDIP}/dpdk" && pwd -P)"
bad=$(find "${LIBDIP}/tunnellb/vpp/bin/vpp" "${LIBDIP}/tunnellb/vpp/lib" "${LIBDIP}/tunnellb/plugins" \
           "${dpdk_dir}/lib" -type f -name '*.so*' -o -type f -name vpp |
  while read -r f; do
    LD_LIBRARY_PATH= ldd "$f" 2>/dev/null | awk -v f="$f" '
      /not found/ {print f ": " $1 " not found"; next}
      /=>/ && ($1 ~ /^(librte_|libvpp|libvnet|libvlib|libsvm|libvat|libvcl|liblcp)/) &&
        $3 !~ /^\/usr\/local\/lib\/dip\// {print f ": " $1 " -> " $3}'
  done | sort -u | head -20)
[ -z "${bad}" ] || { echo "[ERROR] VPP/DPDK libraries resolve outside ${LIBDIP}:"; echo "${bad}"; exit 1; }
"${LIBDIP}/tunnellb/vpp/bin/vpp" --version

if [ "${was_active}" = yes ]; then
  systemctl restart tunnellb-dataplane
  sleep 3
  systemctl --no-pager --lines=5 status tunnellb-dataplane | head -12
fi
echo "[OK] TunnelLB fast path installed. Switch it on in the GUI: Settings > Fast path (CLI: ${BIN}/tlb-vppctl)"
