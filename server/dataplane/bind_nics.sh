#!/bin/bash
# Organization: Data in Peta
# Author: Arpana Shrivastva
# bind_nics.sh - prepare a TunnelLB fast-path host for DPDK: hugepages, then
# bind the configured data NICs (and QAT crypto VFs) to vfio-pci.
#
# Adapted from EasySDWAN (sdwan/edge/core/scripts/bind_nics.sh). The ports come
# from /etc/tunnellb/dataplane.conf instead of the EasySDWAN GUI assignment:
#
#   DATA_PCI="0000:3b:00.0 0000:3b:00.1"   # NICs VPP takes over
#   CRYPTO_PCI="0000:6b:00.1"              # QAT VFs (optional)
#   HUGEPAGES_2M=4096                      # 4096 x 2 MB = 8 GB
#   PUB_PCI="0000:00:1f.6"                 # public port (see below)
#
# Mellanox/NVIDIA (mlx5) NICs are never bound: their DPDK driver works on top
# of the kernel driver (bifurcated), so they stay on mlx5_core.
#
# WARNING: binding a NIC removes it from the kernel. The management/SSH port
# (any netdev with an IPv4 address or the default route) is always skipped.
#
# PUB_PCI is the exception: the public port is taken over on purpose even
# though it has an address. tunnellb-dataplane moves that address to the
# linux-cp tap twin and gives the port back to its kernel driver on stop
# (recorded in ${STATE}/pub.driver).
set -euo pipefail
export PATH=$PATH:/sbin:/usr/sbin

CONF="${TUNNELLB_DATAPLANE_CONF:-/etc/tunnellb/dataplane.conf}"
DPDK_PREFIX="${TUNNELLB_DPDK:-/usr/local/lib/dip/dpdk}"
STATE="${TUNNELLB_DP_STATE:-/var/lib/tunnellb-dataplane}"
DATA_PCI=""
CRYPTO_PCI=""
PUB_PCI=""
HUGEPAGES_2M=4096

[ "$(id -u)" -eq 0 ] || { echo "[ERROR] run as root."; exit 1; }
# shellcheck source=/dev/null
[ -f "${CONF}" ] && . "${CONF}"
[ -n "${DATA_PCI}${PUB_PCI}" ] || { echo "[ERROR] no PUB_PCI or DATA_PCI in ${CONF}"; exit 1; }

DEVBIND="${DPDK_PREFIX}/bin/dpdk-devbind.py"
[ -f "${DEVBIND}" ] || { echo "[ERROR] ${DEVBIND} not found; run server/dataplane/libs/install_dpdk.sh"; exit 1; }

echo "[INFO] Reserving ${HUGEPAGES_2M} x 2MB hugepages"
cur="$(cat /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages)"
# Never lower the count: another DPDK product on this host may be using them.
[ "${cur}" -ge "${HUGEPAGES_2M}" ] ||
  echo "${HUGEPAGES_2M}" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
mkdir -p /dev/hugepages
mountpoint -q /dev/hugepages || mount -t hugetlbfs nodev /dev/hugepages

modprobe vfio-pci
# vfio-pci needs an IOMMU; without one (VMs without a virtual IOMMU) use
# no-IOMMU mode, else uio_pci_generic. Neither isolates the NIC's DMA.
pick_nic_driver() {
  if [ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]; then
    echo vfio-pci
  elif [ -w /sys/module/vfio/parameters/enable_unsafe_noiommu_mode ]; then
    echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
    echo vfio-pci
  elif modprobe uio_pci_generic 2>/dev/null; then
    echo uio_pci_generic
  else
    echo vfio-pci
  fi
}
NIC_DRIVER="$(pick_nic_driver)"
[ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ] ||
  echo "[WARN] no IOMMU: data NICs use ${NIC_DRIVER} without DMA isolation"

for pci in ${DATA_PCI}; do
  dev="/sys/bus/pci/devices/${pci}"
  [ -d "${dev}" ] || { echo "[WARN] skip ${pci}: no such PCI device"; continue; }
  drv="$(basename "$(readlink -f "${dev}/driver" 2>/dev/null)" 2>/dev/null || true)"
  if [ "${drv}" = "mlx5_core" ]; then
    echo "[INFO] ${pci}: mlx5 (bifurcated), stays on mlx5_core"
    continue
  fi
  ifname="$(ls "${dev}/net" 2>/dev/null | head -n1 || true)"
  if [ -n "${ifname}" ] && {
       [ -n "$(ip -4 -o addr show dev "${ifname}" 2>/dev/null)" ] ||
       ip -4 route show default 2>/dev/null | grep -qw "dev ${ifname}"; }; then
    echo "[WARN] skip ${pci} (${ifname}): has an IPv4 address / default route (management port)"
    continue
  fi
  [ -n "${ifname}" ] && ip link set "${ifname}" down 2>/dev/null || true
  echo "[INFO] Binding ${pci} -> ${NIC_DRIVER}"
  python3 "${DEVBIND}" --bind="${NIC_DRIVER}" "${pci}"
done

# The public port: no management check (it is meant to be taken over).
if [ -n "${PUB_PCI}" ]; then
  dev="/sys/bus/pci/devices/${PUB_PCI}"
  [ -d "${dev}" ] || { echo "[ERROR] PUB_PCI ${PUB_PCI}: no such PCI device"; exit 1; }
  drv="$(basename "$(readlink -f "${dev}/driver" 2>/dev/null)" 2>/dev/null || true)"
  mkdir -p "${STATE}"
  case "${drv}" in
    vfio-pci|uio_pci_generic|igb_uio)
      echo "[INFO] ${PUB_PCI}: already on ${drv}"
      # bound before (by us or another tool): forget a kernel driver recorded
      # for a different port; on stop it stays on ${drv}
      [ "$(cat "${STATE}/pub.pci" 2>/dev/null)" = "${PUB_PCI}" ] || rm -f "${STATE}/pub.driver" "${STATE}/pub.ifname"
      echo "${PUB_PCI}" > "${STATE}/pub.pci" ;;
    mlx5_core) echo "[INFO] ${PUB_PCI}: mlx5 (bifurcated), stays on mlx5_core" ;;
    *)
      rm -f "${STATE}/pub.driver" "${STATE}/pub.ifname"
      echo "${PUB_PCI}" > "${STATE}/pub.pci"
      [ -n "${drv}" ] && echo "${drv}" > "${STATE}/pub.driver"
      ifname="$(ls "${dev}/net" 2>/dev/null | head -n1 || true)"
      [ -n "${ifname}" ] && echo "${ifname}" > "${STATE}/pub.ifname"
      [ -n "${ifname}" ] && ip link set "${ifname}" down 2>/dev/null || true
      echo "[INFO] Binding public port ${PUB_PCI} (${ifname:-?}, ${drv:-no driver}) -> ${NIC_DRIVER}"
      python3 "${DEVBIND}" --bind="${NIC_DRIVER}" "${PUB_PCI}"
      ;;
  esac
fi

for pci in ${CRYPTO_PCI}; do
  [ -d "/sys/bus/pci/devices/${pci}" ] || { echo "[WARN] skip crypto ${pci}: no such device"; continue; }
  echo "[INFO] Binding crypto accelerator ${pci} -> vfio-pci"
  python3 "${DEVBIND}" --bind=vfio-pci "${pci}" || echo "[WARN] could not bind ${pci}"
done

python3 "${DEVBIND}" --status-dev net
echo "[OK] NICs bound."
