# Server data plane

The fast path of the TunnelLB server (DPDK + VPP, see `docs/ARCHITECTURE.md`).

| Path | What |
|---|---|
| `libs/` | DPDK and VPP source tarballs, VPP patches, firmware, `install_dpdk.sh`, `install_vpp.sh` (`libs/SOURCES.md` has versions and checksums) |
| `bind_nics.sh` | binds the ports in `/etc/tunnellb/dataplane.conf` to DPDK and sets hugepages |

DPDK installs to the shared `/usr/local/lib/dip/dpdk`; TunnelLB's own VPP to
`/usr/local/lib/dip/tunnellb/vpp`. The VPP plugin will live here as `plugin/`.
