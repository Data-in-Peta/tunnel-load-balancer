/*
 * Organization: Data in Peta
 * Author: Arpana Shrivastva
 */
/*
 * TLB fast path: packet nodes.
 *
 *  tunnellb-vip4  (ip4-unicast, public interface)
 *     VIP:port packets -> flow lookup -> Maglev on miss -> lane midchain
 *  tunnellb-ret4  (ip4-unicast, lane tunnel interfaces)
 *     replies from a client lane pass only for flows that lane owns
 *  tunnellb-aging (process)
 *     deletes idle flows
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <tunnellb/tunnellb.h>

typedef enum
{
  TLB_VIP_NEXT_DROP,
  TLB_VIP_NEXT_MIDCHAIN,
  TLB_VIP_N_NEXT,
} tlb_vip_next_t;

#define foreach_tlb_vip_error                                                 \
  _ (FORWARDED, "forwarded to a backend lane")                                \
  _ (NEW_FLOW, "new flows")                                                   \
  _ (NO_BACKEND, "no usable backend")                                         \
  _ (NO_FLOW, "non-SYN TCP packet without a flow")                            \
  _ (FRAGMENT, "fragment (not supported)")

typedef enum
{
#define _(sym, str) TLB_VIP_ERROR_##sym,
  foreach_tlb_vip_error
#undef _
    TLB_VIP_N_ERROR,
} tlb_vip_error_t;

static char *tlb_vip_error_strings[] = {
#define _(sym, string) string,
  foreach_tlb_vip_error
#undef _
};

#define foreach_tlb_ret_error                                                 \
  _ (PASSED, "replies of a known flow")                                       \
  _ (SPOOFED, "not a flow of this lane (dropped)")

typedef enum
{
#define _(sym, str) TLB_RET_ERROR_##sym,
  foreach_tlb_ret_error
#undef _
    TLB_RET_N_ERROR,
} tlb_ret_error_t;

static char *tlb_ret_error_strings[] = {
#define _(sym, string) string,
  foreach_tlb_ret_error
#undef _
};

typedef struct
{
  u32 service_id;
  u32 backend_id;
  u8 new_flow;
} tlb_vip_trace_t;

static u8 *
format_tlb_vip_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  tlb_vip_trace_t *t = va_arg (*args, tlb_vip_trace_t *);
  return format (s, "tunnellb: service %u backend %u%s", t->service_id,
		 t->backend_id, t->new_flow ? " (new flow)" : "");
}

/* The L4 ports start right after the IP header (no options assumed beyond
 * the IHL). Returns 0 for packets the node does not handle. */
static_always_inline int
tlb_l4 (ip4_header_t *ip, u16 *sport, u16 *dport, u8 *tcp_flags)
{
  u8 *l4 = (u8 *) ip + ip4_header_bytes (ip);
  *tcp_flags = 0;
  if (ip->protocol == IP_PROTOCOL_TCP)
    {
      tcp_header_t *t = (tcp_header_t *) l4;
      *sport = t->src_port;
      *dport = t->dst_port;
      *tcp_flags = t->flags;
      return 1;
    }
  if (ip->protocol == IP_PROTOCOL_UDP)
    {
      udp_header_t *u = (udp_header_t *) l4;
      *sport = u->src_port;
      *dport = u->dst_port;
      return 1;
    }
  return 0;
}

static_always_inline u8
tlb_next_state (u8 proto, u8 cur, u8 tcp_flags)
{
  if (proto != IP_PROTOCOL_TCP)
    return TLB_FLOW_EST;
  if (tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST))
    return TLB_FLOW_CLOSING;
  if (cur == TLB_FLOW_SYN && (tcp_flags & TCP_FLAG_ACK))
    return TLB_FLOW_EST;
  return cur;
}

VLIB_NODE_FN (tlb_vip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  tlb_main_t *tm = &tlb_main;
  u32 n_left = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  u32 now = tlb_now (vm);
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 n_fwd = 0, n_new = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left > 0)
    {
      ip4_header_t *ip = vlib_buffer_get_current (b[0]);
      clib_bihash_kv_8_8_t vkv;
      clib_bihash_kv_16_8_t fkv;
      tlb_service_t *s;
      tlb_backend_t *be = 0;
      u16 sport, dport;
      u8 flags, new_flow = 0;
      u32 next0;

      /* Not ours: continue on the arc (ip4-lookup etc.). */
      if (!tlb_l4 (ip, &sport, &dport, &flags))
	goto pass;
      vkv.key = tlb_vip_key (ip->dst_address,
			     clib_net_to_host_u16 (dport), ip->protocol);
      if (clib_bihash_search_8_8 (&tm->vip_table, &vkv, &vkv))
	goto pass;
      s = pool_elt_at_index (tm->services, vkv.value);
      s->packets++;

      if (ip4_is_fragment (ip))
	{
	  b[0]->error = node->errors[TLB_VIP_ERROR_FRAGMENT];
	  next0 = TLB_VIP_NEXT_DROP;
	  goto enq;
	}

      tlb_flow_key (&fkv, ip->src_address.as_u32, ip->dst_address.as_u32,
		    sport, dport, ip->protocol);
      if (clib_bihash_search_16_8 (&tm->flow_table, &fkv, &fkv) == 0)
	{
	  u64 v = fkv.value;
	  u32 bi = tlb_flow_be (v);
	  u8 st = tlb_flow_state (v);
	  u32 age = (now - tlb_flow_seen (v)) & 0xffffff;
	  if (tlb_flow_svc (v) == (vkv.value & 0xffff) &&
	      !pool_is_free_index (s->backends, bi) &&
	      s->backends[bi].state != TLB_BACKEND_DOWN &&
	      age <= tlb_flow_timeout (ip->protocol, st))
	    {
	      u8 nst = tlb_next_state (ip->protocol, st, flags);
	      be = pool_elt_at_index (s->backends, bi);
	      /* refresh at most once a second (writers take a lock) */
	      if (age || nst != st)
		{
		  fkv.value = tlb_flow_value (vkv.value, bi, now, nst);
		  clib_bihash_add_del_16_8 (&tm->flow_table, &fkv, 1);
		}
	      goto forward;
	    }
	}

      /* New flow: TCP must start with a SYN (no mid-stream pick-up). */
      if (ip->protocol == IP_PROTOCOL_TCP &&
	  ((flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) != TCP_FLAG_SYN))
	{
	  s->no_flow_drops++;
	  b[0]->error = node->errors[TLB_VIP_ERROR_NO_FLOW];
	  next0 = TLB_VIP_NEXT_DROP;
	  goto enq;
	}
      if (!s->n_usable)
	{
	  s->no_backend++;
	  b[0]->error = node->errors[TLB_VIP_ERROR_NO_BACKEND];
	  next0 = TLB_VIP_NEXT_DROP;
	  goto enq;
	}
      {
	u32 h = clib_crc32c ((u8 *) fkv.key, sizeof (fkv.key));
	u16 bi = s->maglev[h % TLB_MAGLEV_SIZE];
	be = pool_elt_at_index (s->backends, bi);
	tlb_flow_key (&fkv, ip->src_address.as_u32, ip->dst_address.as_u32,
		      sport, dport, ip->protocol);
	fkv.value = tlb_flow_value (
	  vkv.value, bi, now,
	  ip->protocol == IP_PROTOCOL_TCP ? TLB_FLOW_SYN : TLB_FLOW_EST);
	clib_bihash_add_del_16_8 (&tm->flow_table, &fkv, 1);
	be->flows_created++;
	new_flow = 1;
	n_new++;
      }

    forward:
      tlb_fix_csum (vm, b[0], ip);
      vnet_buffer (b[0])->ip.adj_index[VLIB_TX] = be->adj;
      next0 = TLB_VIP_NEXT_MIDCHAIN;
      n_fwd++;
      if (PREDICT_FALSE (b[0]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  tlb_vip_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->service_id = s->service_id;
	  t->backend_id = be->backend_id;
	  t->new_flow = new_flow;
	}
      goto enq;

    pass:
      vnet_feature_next (&next0, b[0]);

    enq:
      next[0] = next0;
      b++;
      next++;
      n_left--;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index, TLB_VIP_ERROR_FORWARDED,
			       n_fwd);
  vlib_node_increment_counter (vm, node->node_index, TLB_VIP_ERROR_NEW_FLOW,
			       n_new);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (tlb_vip4_node) = {
  .name = "tunnellb-vip4",
  .vector_size = sizeof (u32),
  .format_trace = format_tlb_vip_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = TLB_VIP_N_ERROR,
  .error_strings = tlb_vip_error_strings,
  .n_next_nodes = TLB_VIP_N_NEXT,
  .next_nodes = {
    [TLB_VIP_NEXT_DROP] = "error-drop",
    [TLB_VIP_NEXT_MIDCHAIN] = "ip4-midchain",
  },
};

/* Replies from a lane: the forward flow is (user -> VIP), the reply is
 * (VIP -> user). Only flows pinned to this lane may come back on it, so a
 * client cannot inject traffic for flows it does not serve. */
VLIB_NODE_FN (tlb_ret4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  tlb_main_t *tm = &tlb_main;
  u32 n_left = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u32 n_ok = 0, n_bad = 0;

  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left > 0)
    {
      ip4_header_t *ip = vlib_buffer_get_current (b[0]);
      clib_bihash_kv_16_8_t fkv;
      u16 sport, dport;
      u8 flags;
      u32 next0, rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      int ok = 0;

      if (tlb_l4 (ip, &sport, &dport, &flags))
	{
	  tlb_flow_key (&fkv, ip->dst_address.as_u32, ip->src_address.as_u32,
			dport, sport, ip->protocol);
	  if (clib_bihash_search_16_8 (&tm->flow_table, &fkv, &fkv) == 0)
	    {
	      u32 si = tlb_flow_svc (fkv.value), bi = tlb_flow_be (fkv.value);
	      if (!pool_is_free_index (tm->services, si))
		{
		  tlb_service_t *s = pool_elt_at_index (tm->services, si);
		  ok = !pool_is_free_index (s->backends, bi) &&
		       s->backends[bi].lane_sw_if_index == rx;
		}
	    }
	}
      if (ok)
	{
	  tlb_fix_csum (vm, b[0], ip);
	  vnet_feature_next (&next0, b[0]);
	  n_ok++;
	}
      else
	{
	  next0 = 0; /* error-drop */
	  b[0]->error = node->errors[TLB_RET_ERROR_SPOOFED];
	  n_bad++;
	}
      next[0] = next0;
      b++;
      next++;
      n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  vlib_node_increment_counter (vm, node->node_index, TLB_RET_ERROR_PASSED,
			       n_ok);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (tlb_ret4_node) = {
  .name = "tunnellb-ret4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = TLB_RET_N_ERROR,
  .error_strings = tlb_ret_error_strings,
  .n_next_nodes = 1,
  .next_nodes = {
    [0] = "error-drop",
  },
};

/* ---- flow aging --------------------------------------------------------------- */

typedef struct
{
  clib_bihash_kv_16_8_t *expired;
  u32 now;
} tlb_aging_ctx_t;

static int
tlb_aging_cb (clib_bihash_kv_16_8_t *kv, void *arg)
{
  tlb_aging_ctx_t *c = arg;
  u8 proto = kv->key[1] & 0xff;
  u32 age = (c->now - tlb_flow_seen (kv->value)) & 0xffffff;
  if (age > tlb_flow_timeout (proto, tlb_flow_state (kv->value)))
    vec_add1 (c->expired, *kv);
  return BIHASH_WALK_CONTINUE;
}

static uword
tlb_aging_fn (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  tlb_main_t *tm = &tlb_main;
  tlb_aging_ctx_t c = { 0 };
  while (1)
    {
      clib_bihash_kv_16_8_t *kv;
      vlib_process_suspend (vm, 5.0);
      c.now = tlb_now (vm);
      vec_reset_length (c.expired);
      clib_bihash_foreach_key_value_pair_16_8 (&tm->flow_table, tlb_aging_cb,
					       &c);
      vec_foreach (kv, c.expired)
	{
	  /* a worker may have refreshed it since the walk: check again */
	  clib_bihash_kv_16_8_t cur = *kv;
	  if (clib_bihash_search_16_8 (&tm->flow_table, &cur, &cur))
	    continue;
	  u32 age = (c.now - tlb_flow_seen (cur.value)) & 0xffffff;
	  if (age <= tlb_flow_timeout (cur.key[1] & 0xff,
				       tlb_flow_state (cur.value)))
	    continue;
	  clib_bihash_add_del_16_8 (&tm->flow_table, kv, 0);
	  tm->flows_expired++;
	}
    }
  return 0;
}

VLIB_REGISTER_NODE (tlb_aging_node) = {
  .function = tlb_aging_fn,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "tunnellb-aging",
};
