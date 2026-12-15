# Vendored sources

TunnelLB keeps its **own copy** of the data-plane libraries. They were copied
from EasySDWAN (`sdwan/build/libs/`, commit `f6259ec`, 2026-11-06) on
2026-11-09, and from then on they are maintained independently. An EasySDWAN
upgrade does not change TunnelLB, and the reverse is also true.

| File | Version | SHA-256 |
|---|---|---|
| `dpdk-25.11.2.tar.xz` | DPDK 25.11.2 (stable) | `418bfe3212640ee95a1cb10af6ed360cad2387686fe2721f8a3a9cd02d5ef4f2` |
| `vpp-26.02.tar.gz` | VPP 26.02 | `fc020bf6f64694a25441f2e895158c33e32ab96754db4a8960d4bb5d73526447` |
| `vpp-patches/0001-linux-cp-tap-pair-create.patch` | linux-cp tap pair fix (from EasySDWAN) | `ed849eb4dbb25dca9f3e48f2cdbfcc74c473b63d85117a89f397781992fe73bb` |
| `vpp-patches/0002-dhcp-client-bind-on-ack-only.patch` | DHCP client fix (from EasySDWAN) | `b8950a67e185dd62d797cc87567bee434e89f78e03ef7ca2c0455c0a4fa1a51d` |
| `firmware/qat/` | Intel QAT 4xxx firmware (linux-firmware `91b429a`) | see `firmware/qat/SHA256SUMS` |

## Install locations

| Component | Prefix | Script |
|---|---|---|
| DPDK | `/usr/local/lib/dip/dpdk`, **shared** with EasySDWAN, NDR and Protocol Analyzer | `install_dpdk.sh` |
| VPP | `/usr/local/lib/dip/tunnellb/vpp`, TunnelLB's own | `install_vpp.sh` |
| Environment | `/usr/local/lib/dip/tunnellb/env.sh` | written by `install_vpp.sh` |

- **DPDK:** follows the same convention as the other DiP products. If the
  shared install exists, it is never rebuilt, because other products have it
  loaded. Only missing driver SDK headers are added, and any TunnelLB driver it
  lacks is reported. On a host without it, DPDK 25.11.2 is built there and gets
  the usual `/etc/ld.so.conf.d/dip_dpdk.conf` entry.
- **VPP:** kept apart from EasySDWAN's `/usr/local/lib/vpp`. Both VPPs use the
  same library sonames, so it writes no `/etc/ld.so.conf.d` or
  `/etc/profile.d` entries and relies on RUNPATH. The install fails if any
  library resolves to EasySDWAN's VPP.

## Differences from the EasySDWAN copy

- **DPDK version:** the tarball is 25.11.2. EasySDWAN's script builds from
  25.11. The shared install on the dev host is 25.11.0, and any 25.11.x is
  accepted (ABI 26).
- **Fresh builds:** they use rdma-core, so the Mellanox/NVIDIA `mlx5` driver
  is included, and they fail unless every supported NIC driver was built:
  Intel ice/i40e/iavf/ixgbe, mlx5, Broadcom bnxt, virtio, ENA, gVNIC, netvsc,
  vmxnet3, af_packet, memif, and QAT. The current shared install lacks mlx5.
- **VPP plugin check:** the required list is TunnelLB's. It adds memif and lb,
  and drops EasySDWAN-only plugins such as ikev2 and dhcp.
- **Not copied:**
  - FRR and dnsmasq: EasySDWAN-only.
  - `install_qat.sh`: it builds EasySDWAN's TLS-proxy OpenSSL provider.
    TunnelLB uses DPDK's QAT driver instead.
  - The E810 NVM update package and `ice` kernel driver.
