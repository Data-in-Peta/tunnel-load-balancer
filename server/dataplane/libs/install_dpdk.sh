#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# install_dpdk.sh - DPDK for TunnelLB, in the prefix shared by every DiP product
# (EasySDWAN, NDR, Protocol Analyzer): /usr/local/lib/dip/dpdk.
#
# Source copied from EasySDWAN (sdwan/build/libs/), maintained in this repo.
#
# Shared install: if DPDK already exists there it is never rebuilt or removed,
# because other products' probes have its libraries loaded. Only the driver
# SDK headers VPP's dpdk plugin needs are added when missing, and any TunnelLB
# NIC driver the shared build lacks is reported. On a host without DPDK it is
# built from the vendored 25.11.2 tarball, with rdma-core so mlx5 is included.
#
# Usage: sudo ./install_dpdk.sh [--no-deps]
#   PREFIX=/some/dir ./install_dpdk.sh --no-deps   (test build, no root needed)
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DPDK_VERSION="25.11.2"
DPDK_SERIES="25.11"          # any 25.11.x shares ABI 26 with this tarball
DPDK_TAR="${HERE}/dpdk-${DPDK_VERSION}.tar.xz"
DPDK_SHA256="418bfe3212640ee95a1cb10af6ed360cad2387686fe2721f8a3a9cd02d5ef4f2"
PREFIX="${PREFIX:-/usr/local/lib/dip/dpdk}"
BUILD_DIR="${BUILD_DIR:-/tmp/tunnellb-dpdk-build}"
LIBDIR="${PREFIX}/lib/$(gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)"

DEPS=1
[ "${1:-}" = "--no-deps" ] && DEPS=0

# NIC/crypto drivers TunnelLB supports.
REQUIRED_PMDS=(
  net_ice net_i40e net_iavf net_ixgbe     # Intel E810, X710/XL710, VFs, 82599
  net_mlx5                                # Mellanox/NVIDIA ConnectX-4..7
  net_bnxt                                # Broadcom NetXtreme
  net_virtio net_ena net_gve net_netvsc net_vmxnet3   # KVM, AWS, GCP, Azure, VMware
  net_af_packet net_memif                 # development / lab without spare NICs
  common_qat                              # Intel QAT (crypto) offload for IPsec
)

[ -f "${DPDK_TAR}" ] || { echo "[ERROR] missing ${DPDK_TAR}"; exit 1; }
echo "${DPDK_SHA256}  ${DPDK_TAR}" | sha256sum -c --quiet - ||
  { echo "[ERROR] ${DPDK_TAR}: checksum mismatch"; exit 1; }

if [ "${DEPS}" = 1 ]; then
  [ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root (or use --no-deps)."; exit 1; }
  echo "[INFO] Installing build dependencies..."
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    build-essential meson ninja-build pkg-config python3-pyelftools \
    python3-setuptools libnuma-dev libssl-dev libpcap-dev numactl tar xz-utils \
    libibverbs-dev rdma-core libelf-dev zlib1g-dev
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${BUILD_DIR}"
tar -xJf "${DPDK_TAR}" -C "${BUILD_DIR}"
SRC="${BUILD_DIR}/dpdk-stable-${DPDK_VERSION}"
[ -f "${SRC}/meson.build" ] || { echo "[ERROR] no meson.build in ${SRC}"; exit 1; }
cd "${SRC}"

# Same options as the other DiP products' DPDK build.
meson setup build \
  --prefix="${PREFIX}" \
  --buildtype=release \
  -Ddisable_drivers=crypto/openssl \
  -Ddisable_libs=telemetry \
  -Denable_driver_sdk=true \
  -Dtests=false >/dev/null

if [ -f "${PREFIX}/include/rte_eal.h" ]; then
  INSTALLED="$(PKG_CONFIG_PATH=${LIBDIR}/pkgconfig pkg-config --modversion libdpdk)"
  case "${INSTALLED}" in
    ${DPDK_SERIES}|${DPDK_SERIES}.*) ;;
    *)
      echo "[ERROR] Shared DPDK at ${PREFIX} is ${INSTALLED}; TunnelLB needs ${DPDK_SERIES}.x."
      exit 1 ;;
  esac
  echo "[INFO] Shared DPDK ${INSTALLED} found; not rebuilding (other products use it)."
  echo "[INFO] Adding missing driver SDK headers only..."
  meson introspect build --installed | python3 -c '
import json, os, shutil, sys
prefix = sys.argv[1] + "/include/"
added = 0
for src, dest in json.load(sys.stdin).items():
    if dest.startswith(prefix) and os.path.isfile(src) and not os.path.exists(dest):
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(src, dest)
        os.chmod(dest, 0o644)
        added += 1
print(f"[INFO] Added {added} header(s).")
' "${PREFIX}"
  STRICT=0
else
  # mlx5 is only built when rdma-core's pkg-config files are present.
  pkg-config --exists libmlx5 libibverbs ||
    { echo "[ERROR] libibverbs-dev (rdma-core) not found; mlx5 would be skipped."; exit 1; }
  echo "[INFO] Building DPDK ${DPDK_VERSION} -> ${PREFIX}"
  ninja -C build
  ninja -C build install
  STRICT=1
fi

rm -rf "${BUILD_DIR}"

[ -f "${PREFIX}/include/bus_pci_driver.h" ] ||
  { echo "[ERROR] Driver SDK headers missing from ${PREFIX}/include."; exit 1; }

# ---- drivers --------------------------------------------------------------
PMD_DIR="$(find "${LIBDIR}/dpdk" -maxdepth 1 -type d -name 'pmds-*' | head -n1)"
missing=()
for pmd in "${REQUIRED_PMDS[@]}"; do
  [ -e "${PMD_DIR}/librte_${pmd}.so" ] || missing+=("${pmd}")
done
if [ "${#missing[@]}" -gt 0 ]; then
  if [ "${STRICT}" = 1 ]; then
    echo "[ERROR] drivers not built: ${missing[*]}"
    exit 1
  fi
  echo "[WARN] The shared DPDK lacks: ${missing[*]}"
  echo "       NICs needing these drivers cannot be used by the TunnelLB fast path"
  echo "       until the shared DPDK is rebuilt (stop NDR/PA/EasySDWAN data planes first)."
fi

# Same loader entry as NDR's, the Protocol Analyzer's and EasySDWAN's installers.
if [ "${DEPS}" = 1 ] && [ ! -f /etc/ld.so.conf.d/dip_dpdk.conf ]; then
  printf '%s/\n%s/lib/\n' "${LIBDIR}" "${PREFIX}" > /etc/ld.so.conf.d/dip_dpdk.conf
fi
[ "${DEPS}" = 1 ] && ldconfig

echo "[OK] DPDK ready at ${PREFIX} (drivers: ${PMD_DIR})"
