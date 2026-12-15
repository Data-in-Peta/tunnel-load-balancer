#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# install_vpp.sh - build TunnelLB's own VPP 26.02 against TunnelLB's own DPDK.
#
# Copied from EasySDWAN (sdwan/build/libs/install_vpp.sh) and made separate:
#   * prefix /usr/local/lib/dip/tunnellb/vpp, not EasySDWAN's /usr/local/lib/vpp.
#   * links the shared DiP DPDK (/usr/local/lib/dip/dpdk, see install_dpdk.sh),
#     the same DPDK every other DiP product uses.
#   * installs straight into the prefix (CMAKE_INSTALL_PREFIX), so VPP's own
#     RUNPATH points at it; no /etc/ld.so.conf.d or /etc/profile.d entries,
#     which would clash with EasySDWAN's VPP (same sonames) on a shared host.
#   * applies the same VPP patches (vpp-patches/), copied from EasySDWAN.
#
# Usage: sudo ./install_vpp.sh [--no-deps]
#   PREFIX=... DPDK_PREFIX=... ./install_vpp.sh --no-deps   (test build)
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VPP_VERSION="26.02"
VPP_TAR="${HERE}/vpp-${VPP_VERSION}.tar.gz"
VPP_SHA256="fc020bf6f64694a25441f2e895158c33e32ab96754db4a8960d4bb5d73526447"
PATCH_DIR="${HERE}/vpp-patches"
PREFIX="${PREFIX:-/usr/local/lib/dip/tunnellb/vpp}"
DPDK_PREFIX="${DPDK_PREFIX:-/usr/local/lib/dip/dpdk}"
BUILD_DIR="${BUILD_DIR:-/tmp/tunnellb-vpp-build}"
MULTIARCH="$(gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)"
DPDK_LIBDIR="${DPDK_PREFIX}/lib/${MULTIARCH}"
SHARED_VPP="/usr/local/lib/vpp"

DEPS=1
[ "${1:-}" = "--no-deps" ] && DEPS=0

# Plugins and crypto engines the TunnelLB fast path needs at runtime.
REQUIRED=(
  dpdk_plugin.so          # NIC I/O and cryptodev (QAT) async crypto
  af_packet_plugin.so     # lab / development
  memif_plugin.so         # lab / development
  tap_plugin.so           # host delivery (client side)
  linux_cp_plugin.so      # share the public NIC with the kernel
  nat_plugin.so           # NAT44-ED on the client side
  ping_plugin.so
  lb_plugin.so            # Maglev reference implementation
  native_crypto_engine.so # AES-NI / VAES
  openssl_crypto_engine.so
)

[ -f "${VPP_TAR}" ] || { echo "[ERROR] missing ${VPP_TAR}"; exit 1; }
echo "${VPP_SHA256}  ${VPP_TAR}" | sha256sum -c --quiet - ||
  { echo "[ERROR] ${VPP_TAR}: checksum mismatch"; exit 1; }

case "${PREFIX}" in
  "${SHARED_VPP}"|"${SHARED_VPP}/"*)
    echo "[ERROR] ${PREFIX} is EasySDWAN's VPP; TunnelLB must use its own."
    exit 1 ;;
esac

DPDK_PC="${DPDK_LIBDIR}/pkgconfig/libdpdk.pc"
[ -f "${DPDK_PC}" ] || { echo "[ERROR] ${DPDK_PC} not found; run install_dpdk.sh first."; exit 1; }

if [ "${DEPS}" = 1 ]; then
  [ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root (or use --no-deps)."; exit 1; }
  echo "[INFO] Installing build dependencies..."
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential cmake ninja-build meson pkg-config python3 python3-pip \
    python3-setuptools python3-ply python3-jsonschema python3-yaml clang nasm \
    patch tar gzip xz-utils libnuma-dev numactl libssl-dev libelf-dev \
    libpcap-dev libarchive-dev libbpf-dev libmnl-dev libnl-3-dev libnl-route-3-dev
fi

export PKG_CONFIG_PATH="${DPDK_LIBDIR}/pkgconfig"
echo "[INFO] DPDK for VPP: $(pkg-config --modversion libdpdk) at ${DPDK_PREFIX}"

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
tar -xzf "${VPP_TAR}" -C "${BUILD_DIR}"
SRC="${BUILD_DIR}/vpp-${VPP_VERSION}"
cd "${SRC}"

for p in "${PATCH_DIR}"/*.patch; do
  [ -f "${p}" ] || continue
  echo "[INFO] Applying $(basename "${p}")"
  patch -p1 --forward < "${p}"
done

# A tarball is not a git repo, so VPP's version script fails without this
# file and CMake aborts. "v<tag>-0" yields "<tag>-release".
echo "v${VPP_VERSION}-0" > src/scripts/.version

# Without libxdp headers VPP never registers af_xdp, and excluding an unknown
# plugin is a CMake error.
EXCLUDE_ARGS=()
[ -f /usr/include/xdp/xsk.h ] && EXCLUDE_ARGS+=(-DVPP_EXCLUDED_PLUGINS=af_xdp)

# VPP sets RUNPATH to ${PREFIX}/lib/<multiarch>; the extra rpath makes its
# DPDK plugin find DPDK_PREFIX even on a host without the dip_dpdk.conf entry.
cmake -S src -B build-root/build-vpp-native -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
  -DVPP_VERSION="${VPP_VERSION}-release" \
  -DVPP_EXCLUDE_EXT_DEPS=ON \
  -DVPP_USE_SYSTEM_DPDK=ON \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,-rpath,${DPDK_LIBDIR} -Wl,--enable-new-dtags" \
  -DCMAKE_EXE_LINKER_FLAGS="-Wl,-rpath,${DPDK_LIBDIR} -Wl,--enable-new-dtags" \
  -DCMAKE_MODULE_LINKER_FLAGS="-Wl,-rpath,${DPDK_LIBDIR} -Wl,--enable-new-dtags" \
  "${EXCLUDE_ARGS[@]}"

echo "[INFO] Building VPP ${VPP_VERSION}..."
# JOBS limits parallel compile jobs (VPP needs ~1 GB per job; default: ninja's).
ninja -C build-root/build-vpp-native ${JOBS:+-j "${JOBS}"}
ninja -C build-root/build-vpp-native install

# ---- verify ---------------------------------------------------------------
missing=()
for so in "${REQUIRED[@]}"; do
  find "${PREFIX}" -name "${so}" -print -quit | grep -q . || missing+=("${so}")
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "[ERROR] not built: ${missing[*]}"
  exit 1
fi

bad=0
while IFS= read -r f; do
  if ldd "${f}" 2>/dev/null | grep -Eq "${SHARED_VPP}/|not found"; then
    echo "[ERROR] ${f} resolves libraries from EasySDWAN's VPP or not at all:"
    ldd "${f}" | grep -E "${SHARED_VPP}/|not found" | sed 's/^/        /'
    bad=1
  fi
done < <(find "${PREFIX}/bin" "${PREFIX}/lib" -type f \( -name '*.so' -o -perm -u+x \) 2>/dev/null |
           xargs -r file | grep ELF | cut -d: -f1)
[ "${bad}" = 0 ] || exit 1

ENV_SH="$(dirname "${PREFIX}")/env.sh"
cat > "${ENV_SH}" <<EOF
# TunnelLB data-plane environment. Source it in a shell; systemd units set
# the same values. Not installed into /etc/profile.d on purpose.
export TUNNELLB_VPP=${PREFIX}
export TUNNELLB_DPDK=${DPDK_PREFIX}
export PATH=${PREFIX}/bin:${DPDK_PREFIX}/bin:\$PATH
EOF

rm -rf "${BUILD_DIR}"
echo "[OK] VPP ${VPP_VERSION} installed in ${PREFIX} (DPDK: ${DPDK_PREFIX})"
echo "     ${PREFIX}/bin/vpp -v      env: ${ENV_SH}"
