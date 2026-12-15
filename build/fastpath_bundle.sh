#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# fastpath_bundle.sh - package the TunnelLB fast path (DPDK + VPP + tunnellb
# plugin + scripts) as an offline install bundle for Debian 13 / amd64.
#
#   build/fastpath_bundle.sh [version]  -> dist/tlb-fastpath-<v>-linux-amd64.tar.gz
#   (build/offline_build.sh runs it and also makes the tlb-{server,agent}-full bundles)
#
# DPDK is built here for a generic x86-64 CPU (cpu_instruction_set=generic)
# from server/dataplane/libs/dpdk-*.tar.xz into build/fastpath-cache/ (once,
# reused): the shared DPDK on a build host is compiled for that host's CPU
# (-march=native) and would stop with "does not support VPCLMULQDQ" or
# similar on older CPUs. VPP is taken from this host
# (/usr/local/lib/dip/tunnellb/vpp, server/dataplane/libs/install_vpp.sh): it
# is portable already (corei7 baseline plus per-CPU variants chosen at run
# time), as is the plugin built in server/dataplane/plugin/tunnellb/build.
# Debug info and static libraries are left out; DPDK's test programs too,
# except dpdk-testpmd.
# Runtime .debs that VPP/DPDK link against are added so the target needs no
# internet (installed there only when missing).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DPDK=/usr/local/lib/dip/dpdk
VPP=/usr/local/lib/dip/tunnellb/vpp
PLUGIN="${ROOT}/server/dataplane/plugin/tunnellb/build/lib/vpp_plugins/tunnellb_plugin.so"
V="${1:-$(git -C "${ROOT}" describe --tags --always --dirty 2>/dev/null || echo dev)}"
NAME="tlb-fastpath-${V}-linux-amd64"
DIST="${ROOT}/dist"
log() { echo "[fastpath] $*"; }

[ -x "${VPP}/bin/vpp" ] || { echo "VPP not installed at ${VPP}"; exit 1; }

# ---- portable DPDK (generic x86-64), cached --------------------------------------
LIBS="${ROOT}/server/dataplane/libs"
DPDK_VERSION=$(sed -n 's/^DPDK_VERSION="\(.*\)"/\1/p' "${LIBS}/install_dpdk.sh")
DPDK_SHA256=$(sed -n 's/^DPDK_SHA256="\(.*\)"/\1/p' "${LIBS}/install_dpdk.sh")
FPC="${ROOT}/build/fastpath-cache"
# r2: RUNPATH on every DPDK library, so its librte_* dependencies come from
# this prefix even where another DPDK with the same sonames is in ld.so.conf
# (e.g. EasySDWAN's /usr/local/lib/dpdk, also ABI 26)
DPDK_STAGE="${FPC}/dpdk-${DPDK_VERSION}-generic-r2"   # DESTDIR: <stage>/usr/local/lib/dip/dpdk
if [ ! -f "${DPDK_STAGE}/.done" ]; then
  log "building DPDK ${DPDK_VERSION} for a generic x86-64 CPU (once; cached in ${DPDK_STAGE})"
  echo "${DPDK_SHA256}  ${LIBS}/dpdk-${DPDK_VERSION}.tar.xz" | sha256sum -c --quiet -
  rm -rf "${FPC}/dpdk-src" "${DPDK_STAGE}"; mkdir -p "${FPC}/dpdk-src"
  tar -xJf "${LIBS}/dpdk-${DPDK_VERSION}.tar.xz" -C "${FPC}/dpdk-src"
  src=$(ls -d "${FPC}"/dpdk-src/dpdk-*)
  # same options as install_dpdk.sh (the other DiP products), plus generic CPU
  (cd "${src}" && meson setup build --prefix="${DPDK}" --buildtype=release \
      -Dcpu_instruction_set=generic -Dplatform=generic \
      -Ddisable_drivers=crypto/openssl -Ddisable_libs=telemetry \
      -Denable_driver_sdk=true -Dtests=false \
      -Dc_link_args="-Wl,-rpath,${DPDK}/lib/x86_64-linux-gnu -Wl,--enable-new-dtags" >/dev/null &&
    ninja -C build >/dev/null && DESTDIR="${DPDK_STAGE}" ninja -C build install >/dev/null)
  rm -rf "${FPC}/dpdk-src"
  touch "${DPDK_STAGE}/.done"
fi
DPDK_BUILT="${DPDK_STAGE}${DPDK}"
grep -q -- "-march=native" "${DPDK_BUILT}/lib/x86_64-linux-gnu/pkgconfig/libdpdk-libs.pc" &&
  { echo "portable DPDK was built for the native CPU"; exit 1; }
readelf -d "${DPDK_BUILT}/lib/x86_64-linux-gnu/librte_net_ice.so" | grep -q "RUNPATH.*${DPDK}" ||
  { echo "portable DPDK libraries have no RUNPATH"; exit 1; }
log "plugin"
ninja -C "${ROOT}/server/dataplane/plugin/tunnellb/build" >/dev/null
[ -f "${PLUGIN}" ] || { echo "plugin not built: ${PLUGIN}"; exit 1; }

TMP="$(mktemp -d)"; trap 'rm -rf "${TMP}"' EXIT
B="${TMP}/${NAME}"; mkdir -p "${B}"/{plugins,sbin,debs}

log "DPDK $(sed -n 's/^Version: //p' "${DPDK_BUILT}/lib/x86_64-linux-gnu/pkgconfig/libdpdk.pc") (generic x86-64)"
mkdir -p "${B}/dpdk/bin"
(cd "${DPDK_BUILT}" && tar --exclude='*.a' -cf - lib share include 2>/dev/null) | tar -xf - -C "${B}/dpdk"
[ -f "${DPDK}/ice.pkg" ] && cp -a "${DPDK}/ice.pkg" "${B}/dpdk/"
cp -a "${DPDK_BUILT}"/bin/*.py "${B}/dpdk/bin/"
[ -f "${DPDK_BUILT}/bin/dpdk-testpmd" ] && cp -a "${DPDK_BUILT}/bin/dpdk-testpmd" "${B}/dpdk/bin/"
echo "${DPDK_VERSION} generic" > "${B}/dpdk/.tlb-fastpath-bundle"

log "VPP $("${VPP}/bin/vpp" --version | awk '{print $2}')"
(cd "${VPP}" && tar --exclude='*.a' --exclude='./include' -cf - .) | tar -xf - -C "${TMP}" --one-top-level=vpp
mv "${TMP}/vpp" "${B}/vpp"
find "${B}/vpp" "${B}/dpdk" -type f \( -name '*.so*' -o -perm -u+x \) -print0 |
  while IFS= read -r -d '' f; do
    file -b "$f" | grep -q '^ELF' && strip --strip-debug "$f" 2>/dev/null || true
  done
install -m 0755 "${PLUGIN}" "${B}/plugins/"
strip --strip-debug "${B}/plugins/tunnellb_plugin.so"
cp /usr/local/lib/dip/tunnellb/env.sh "${B}/env.sh"

D="${ROOT}/server/dataplane"
install -m 0755 "${D}/deploy/tunnellb-dataplane" "${D}/deploy/tunnellb-fastpath" "${D}/bind_nics.sh" "${D}/deploy/tlb-vppctl" "${B}/sbin/"
install -m 0755 "${D}/deploy/install_fastpath.sh" "${B}/"
install -m 0644 "${D}/deploy/dataplane.conf" "${D}/deploy/tunnellb-dataplane.service" \
  "${D}/deploy/tunnellb-fastpath-apply.path" "${D}/deploy/tunnellb-fastpath-apply.service" "${B}/"

log "runtime .debs"
pkgs=$(find "${VPP}/bin" "${VPP}/lib" "${DPDK_BUILT}/lib" -type f -name '*.so*' -o -type f -path "${VPP}/bin/*" |
  while read -r f; do file -b "$f" | grep -q '^ELF' && ldd "$f" 2>/dev/null; done |
  awk '/=>/ && $3 ~ /^\// {print $3}' | grep -vE "^(${VPP}|${DPDK}|${DPDK_STAGE})" | sort -u |
  while read -r l; do dpkg -S "$(readlink -f "$l")" 2>/dev/null || dpkg -S "$l" 2>/dev/null || true; done |
  cut -d: -f1 | sort -u | grep -vE '^(libc6|libgcc-s1|libstdc\+\+6)$' || true)
pkgs="${pkgs} ethtool"
(cd "${B}/debs" && apt-get download ${pkgs} >/dev/null 2>&1) || log "WARN: some .debs not downloaded"
ls "${B}/debs" | sed 's/^/[fastpath]   /'

echo "${V}" > "${B}/VERSION"
cat > "${B}/README.txt" <<EOF
TunnelLB fast path ${V} (Debian 13 / amd64), offline bundle.

  sudo ./install_fastpath.sh

Nothing else to configure here: open the server or agent GUI, Settings >
Fast path, choose the port, its IP/gateway, RX threads and RX queues, tick
"Use the fast path" and save. The port moves to VPP; its address moves to
the kernel tap twin (tlb-pub), so SSH and the TunnelLB GUI stay reachable on
it. Unticking it gives the port back to the kernel.
EOF
(cd "${B}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
mkdir -p "${DIST}"
tar -C "${TMP}" -czf "${DIST}/${NAME}.tar.gz" "${NAME}"
log "done: $(du -h "${DIST}/${NAME}.tar.gz" | cut -f1) ${DIST}/${NAME}.tar.gz"
