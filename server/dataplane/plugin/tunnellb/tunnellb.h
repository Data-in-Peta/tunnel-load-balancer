/*
 * Organization: Data in Peta
 * Author: Arpana Shrivastva
 */
/*
 * TLB fast path: L4 load balancer for fast-path services.
 *
 * Packets to a service VIP:port arriving on the public interface are pinned
 * per flow (5-tuple) to one backend lane, chosen with Maglev among healthy,
 * non-draining backends, and forwarded into that lane's tunnel (an ipip
 * interface, protected by IPsec for the encrypted modes). Replies coming
 * back on a lane are accepted only for flows that lane owns.
 */
#ifndef __included_tunnellb_h__
#define __included_tunnellb_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/adj/adj.h>
#include <vnet/interface_output.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bihash_16_8.h>

/* Maglev lookup table size: a prime, much larger than the backend count. */
#define TLB_MAGLEV_SIZE 65537

/* Flow idle timeouts (seconds). */
#define TLB_TIMEOUT_SYN	   10
#define TLB_TIMEOUT_TCP	   300
#define TLB_TIMEOUT_UDP	   60
#define TLB_TIMEOUT_CLOSED 10

typedef enum
{
  TLB_BACKEND_DOWN = 0,
  TLB_BACKEND_UP = 1,
  TLB_BACKEND_DRAINING = 2,
} tlb_backend_state_t;

typedef struct
{
  u32 backend_id;	/* control-plane ID (client/lane) */
  u32 lane_sw_if_index; /* tunnel interface of this lane */
  u32 weight;
  u8 state;		/* tlb_backend_state_t */
  adj_index_t adj;	/* midchain adjacency on the lane */
  u64 flows_created;
} tlb_backend_t;

typedef struct
{
  u32 service_id; /* control-plane ID */
  ip4_address_t vip;
  u16 port; /* host byte order */
  u8 proto; /* IP_PROTOCOL_TCP / IP_PROTOCOL_UDP */
  tlb_backend_t *backends; /* pool: indices stay stable */
  u16 *maglev;		   /* vec, TLB_MAGLEV_SIZE entries: backend index or ~0 */
  u32 n_usable;		   /* backends in the Maglev table */
  u64 packets, no_backend, no_flow_drops;
} tlb_service_t;

/*
 * Flow value (8 bytes): service pool index (16 bits), backend index
 * (16 bits), last-seen time in seconds (24 bits), state (8 bits).
 */
#define TLB_FLOW_SYN	1
#define TLB_FLOW_EST	2
#define TLB_FLOW_CLOSING 3

static_always_inline u64
tlb_flow_value (u32 svc, u32 be, u32 now, u8 st)
{
  return ((u64) (svc & 0xffff) << 48) | ((u64) (be & 0xffff) << 32) |
	 ((u64) (now & 0xffffff) << 8) | st;
}
#define tlb_flow_svc(v)	  ((u32) ((v) >> 48))
#define tlb_flow_be(v)	  ((u32) (((v) >> 32) & 0xffff))
#define tlb_flow_seen(v)  ((u32) (((v) >> 8) & 0xffffff))
#define tlb_flow_state(v) ((u8) ((v) &0xff))

typedef struct
{
  tlb_service_t *services;	/* pool */
  uword *service_by_id;		/* service_id -> pool index */
  clib_bihash_8_8_t vip_table;	/* (vip, port, proto) -> pool index */
  clib_bihash_16_8_t flow_table; /* 5-tuple -> flow value */
  u32 *public_sw_if_indices;	/* interfaces with the VIP node enabled */

  /* counters */
  u64 flows_expired;

  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} tlb_main_t;

extern tlb_main_t tlb_main;
extern vlib_node_registration_t tlb_vip4_node;
extern vlib_node_registration_t tlb_ret4_node;
extern vlib_node_registration_t tlb_aging_node;

/* key helpers */
static_always_inline u64
tlb_vip_key (ip4_address_t vip, u16 port_host, u8 proto)
{
  return ((u64) vip.as_u32 << 32) | ((u64) port_host << 8) | proto;
}

static_always_inline void
tlb_flow_key (clib_bihash_kv_16_8_t *kv, u32 src, u32 dst, u16 sport,
	      u16 dport, u8 proto)
{
  kv->key[0] = ((u64) src << 32) | dst;
  kv->key[1] = ((u64) sport << 32) | ((u64) dport << 16) | proto;
  kv->value = 0;
}

static_always_inline u32
tlb_now (vlib_main_t *vm)
{
  return ((u32) vlib_time_now (vm)) & 0xffffff;
}

static_always_inline u32
tlb_flow_timeout (u8 proto, u8 st)
{
  if (proto == IP_PROTOCOL_UDP)
    return TLB_TIMEOUT_UDP;
  if (st == TLB_FLOW_SYN)
    return TLB_TIMEOUT_SYN;
  if (st == TLB_FLOW_CLOSING)
    return TLB_TIMEOUT_CLOSED;
  return TLB_TIMEOUT_TCP;
}

/*
 * Complete checksums that were left for offload (CHECKSUM_PARTIAL from a
 * kernel, or NIC offload requested upstream). Packets crossing a lane
 * cannot have them filled in later: the inner header is inside the tunnel
 * on the way in, and already decapsulated (with stale offsets that still
 * point at the outer header) on the way out. Offsets are set to the inner
 * IP/L4 headers first.
 */
static_always_inline void
tlb_fix_csum (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip)
{
  if (PREDICT_TRUE (!(b->flags & VNET_BUFFER_F_OFFLOAD)))
    return;
  i16 l3 = (u8 *) ip - b->data;
  vnet_buffer (b)->l3_hdr_offset = l3;
  vnet_buffer (b)->l4_hdr_offset = l3 + ip4_header_bytes (ip);
  b->flags |=
    VNET_BUFFER_F_L3_HDR_OFFSET_VALID | VNET_BUFFER_F_L4_HDR_OFFSET_VALID;
  vnet_calc_checksums_inline (vm, b, 1 /* ip4 */, 0);
}

/* control (tunnellb.c) */
clib_error_t *tlb_service_add_del (u32 service_id, ip4_address_t vip,
				   u16 port, u8 proto, int is_add);
clib_error_t *tlb_backend_add_del (u32 service_id, u32 backend_id,
				   u32 lane_sw_if_index, u32 weight,
				   int is_add);
clib_error_t *tlb_backend_set_state (u32 service_id, u32 backend_id,
				     u8 state);
clib_error_t *tlb_enable_disable (u32 sw_if_index, int enable);
void tlb_maglev_build (tlb_service_t *s);

#endif /* __included_tunnellb_h__ */
