# Agent data plane

Reserved for an agent fast path. Today the agent relays streams in user space
(`agent/api`, over `common/transport`), which runs on Linux, Windows and macOS
without DPDK.
