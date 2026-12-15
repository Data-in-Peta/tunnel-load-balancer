/*
 * Organization: Data in Peta
 * Author: Arpana Shrivastva
 */
/*
 * TLB fast path: plugin registration, control and CLI.
 */
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/fib_types.h>
#include <tunnellb/tunnellb.h>

#include <vppinfra/bihash_template.c>

tlb_main_t tlb_main;

/* Lanes may carry several services: the return node is enabled once per
 * interface and counted. */
static u32 *tlb_lane_refs; /* vec indexed by sw_if_index */

static tlb_service_t *
tlb_service_get (u32 service_id)
{
  tlb_main_t *tm = &tlb_main;
  uword *p = hash_get (tm->service_by_id, service_id);
  return p ? pool_elt_at_index (tm->services, p[0]) : 0;
}

static int
tlb_backend_index (tlb_service_t *s, u32 backend_id)
{
  tlb_backend_t *b;
  pool_foreach (b, s->backends)
    if (b->backend_id == backend_id)
      return b - s->backends;
  return -1;
}

/*
 * Maglev (Eisenbud et al., NSDI'16): each backend walks the table in its own
 * permutation (offset, skip) and claims the next free slot in turn, weighted
 * by taking `weight` turns per round. Removing a backend moves only its own
 * slots; flows already pinned in the flow table never move.
 */
void
tlb_maglev_build (tlb_service_t *s)
{
  u32 i, filled = 0;
  u32 *offset = 0, *skip = 0, *next = 0, *usable = 0;
  tlb_backend_t *b;

  vec_validate_init_empty (s->maglev, TLB_MAGLEV_SIZE - 1, (u16) ~0);
  for (i = 0; i < TLB_MAGLEV_SIZE; i++)
    s->maglev[i] = (u16) ~0;

  pool_foreach (b, s->backends)
    if (b->state == TLB_BACKEND_UP && b->weight)
      vec_add1 (usable, b - s->backends);
  s->n_usable = vec_len (usable);
  if (!s->n_usable)
    goto done;

  vec_validate (offset, s->n_usable - 1);
  vec_validate (skip, s->n_usable - 1);
  vec_validate (next, s->n_usable - 1);
  for (i = 0; i < s->n_usable; i++)
    {
      u32 id = s->backends[usable[i]].backend_id;
      u64 h1 = clib_xxhash ((u64) id ^ 0x9e3779b97f4a7c15ULL);
      u64 h2 = clib_xxhash ((u64) id ^ 0xc2b2ae3d27d4eb4fULL);
      offset[i] = h1 % TLB_MAGLEV_SIZE;
      skip[i] = (h2 % (TLB_MAGLEV_SIZE - 1)) + 1;
      next[i] = 0;
    }

  while (filled < TLB_MAGLEV_SIZE)
    {
      for (i = 0; i < s->n_usable && filled < TLB_MAGLEV_SIZE; i++)
	{
	  u32 w = s->backends[usable[i]].weight, t;
	  for (t = 0; t < w && filled < TLB_MAGLEV_SIZE; t++)
	    {
	      u32 c;
	      do
		{
		  c = (offset[i] + (u64) next[i] * skip[i]) % TLB_MAGLEV_SIZE;
		  next[i]++;
		}
	      while (s->maglev[c] != (u16) ~0);
	      s->maglev[c] = (u16) usable[i];
	      filled++;
	    }
	}
    }

done:
  vec_free (offset);
  vec_free (skip);
  vec_free (next);
  vec_free (usable);
}

clib_error_t *
tlb_service_add_del (u32 service_id, ip4_address_t vip, u16 port, u8 proto,
		     int is_add)
{
  tlb_main_t *tm = &tlb_main;
  tlb_service_t *s = tlb_service_get (service_id);
  clib_bihash_kv_8_8_t kv;

  if (proto != IP_PROTOCOL_TCP && proto != IP_PROTOCOL_UDP)
    return clib_error_return (0, "protocol must be tcp or udp");

  if (is_add)
    {
      if (s)
	return clib_error_return (0, "service %u exists", service_id);
      kv.key = tlb_vip_key (vip, port, proto);
      if (clib_bihash_search_8_8 (&tm->vip_table, &kv, &kv) == 0)
	return clib_error_return (0, "%U:%u is already a service VIP",
				  format_ip4_address, &vip, port);
      pool_get_zero (tm->services, s);
      s->service_id = service_id;
      s->vip = vip;
      s->port = port;
      s->proto = proto;
      tlb_maglev_build (s);
      hash_set (tm->service_by_id, service_id, s - tm->services);
      kv.key = tlb_vip_key (vip, port, proto);
      kv.value = s - tm->services;
      clib_bihash_add_del_8_8 (&tm->vip_table, &kv, 1 /* add */);
      return 0;
    }

  if (!s)
    return clib_error_return (0, "no service %u", service_id);
  {
    u32 *ids = 0, *id;
    tlb_backend_t *b;
    pool_foreach (b, s->backends)
      vec_add1 (ids, b->backend_id);
    vec_foreach (id, ids)
      tlb_backend_add_del (service_id, *id, 0, 0, 0);
    vec_free (ids);
  }
  kv.key = tlb_vip_key (s->vip, s->port, s->proto);
  clib_bihash_add_del_8_8 (&tm->vip_table, &kv, 0 /* del */);
  hash_unset (tm->service_by_id, service_id);
  pool_free (s->backends);
  vec_free (s->maglev);
  pool_put (tm->services, s);
  /* Flows of the deleted service expire on their own: the VIP node drops
   * packets whose flow points to a service that no longer matches. */
  return 0;
}

static void
tlb_lane_ref (u32 sw_if_index, int add)
{
  vec_validate_init_empty (tlb_lane_refs, sw_if_index, 0);
  if (add)
    {
      if (tlb_lane_refs[sw_if_index]++ == 0)
	vnet_feature_enable_disable ("ip4-unicast", "tunnellb-ret4",
				     sw_if_index, 1, 0, 0);
    }
  else if (tlb_lane_refs[sw_if_index] && --tlb_lane_refs[sw_if_index] == 0)
    vnet_feature_enable_disable ("ip4-unicast", "tunnellb-ret4", sw_if_index,
				 0, 0, 0);
}

clib_error_t *
tlb_backend_add_del (u32 service_id, u32 backend_id, u32 lane_sw_if_index,
		     u32 weight, int is_add)
{
  vnet_main_t *vnm = vnet_get_main ();
  tlb_service_t *s = tlb_service_get (service_id);
  int i;

  if (!s)
    return clib_error_return (0, "no service %u", service_id);
  i = tlb_backend_index (s, backend_id);

  if (is_add)
    {
      tlb_backend_t *b;
      ip46_address_t zero = { 0 };
      if (i >= 0)
	return clib_error_return (0, "backend %u exists", backend_id);
      if (!vnet_sw_interface_is_valid (vnm, lane_sw_if_index))
	return clib_error_return (0, "invalid lane interface");
      if (pool_elts (s->backends) >= 0xfffe)
	return clib_error_return (0, "too many backends");
      pool_get_zero (s->backends, b);
      b->backend_id = backend_id;
      b->lane_sw_if_index = lane_sw_if_index;
      b->weight = weight ? weight : 1;
      b->state = TLB_BACKEND_DOWN; /* up after the first health report */
      /* p2p tunnel: the neighbour adjacency is a midchain */
      b->adj = adj_nbr_add_or_lock (FIB_PROTOCOL_IP4, VNET_LINK_IP4, &zero,
				    lane_sw_if_index);
      tlb_lane_ref (lane_sw_if_index, 1);
      tlb_maglev_build (s);
      return 0;
    }

  if (i < 0)
    return clib_error_return (0, "no backend %u", backend_id);
  adj_unlock (s->backends[i].adj);
  tlb_lane_ref (s->backends[i].lane_sw_if_index, 0);
  /* Backends live in a pool, so other backends keep their index; flows of
   * the removed one find a free index and are re-balanced by the VIP node. */
  pool_put_index (s->backends, i);
  tlb_maglev_build (s);
  return 0;
}

clib_error_t *
tlb_backend_set_state (u32 service_id, u32 backend_id, u8 state)
{
  tlb_service_t *s = tlb_service_get (service_id);
  int i;
  if (!s)
    return clib_error_return (0, "no service %u", service_id);
  if (state > TLB_BACKEND_DRAINING)
    return clib_error_return (0, "state must be down, up or draining");
  i = tlb_backend_index (s, backend_id);
  if (i < 0)
    return clib_error_return (0, "no backend %u", backend_id);
  if (s->backends[i].state != state)
    {
      s->backends[i].state = state;
      tlb_maglev_build (s);
    }
  return 0;
}

clib_error_t *
tlb_enable_disable (u32 sw_if_index, int enable)
{
  tlb_main_t *tm = &tlb_main;
  u32 *p;
  vec_foreach (p, tm->public_sw_if_indices)
    if (*p == sw_if_index)
      {
	if (enable)
	  return 0;
	vec_del1 (tm->public_sw_if_indices, p - tm->public_sw_if_indices);
	vnet_feature_enable_disable ("ip4-unicast", "tunnellb-vip4",
				     sw_if_index, 0, 0, 0);
	return 0;
      }
  if (!enable)
    return 0;
  vec_add1 (tm->public_sw_if_indices, sw_if_index);
  vnet_feature_enable_disable ("ip4-unicast", "tunnellb-vip4", sw_if_index, 1,
			      0, 0);
  return 0;
}

/* ---- CLI ---------------------------------------------------------------- */

static uword
unformat_tlb_proto (unformat_input_t *i, va_list *args)
{
  u8 *p = va_arg (*args, u8 *);
  if (unformat (i, "tcp"))
    *p = IP_PROTOCOL_TCP;
  else if (unformat (i, "udp"))
    *p = IP_PROTOCOL_UDP;
  else
    return 0;
  return 1;
}

static clib_error_t *
tlb_service_cli (vlib_main_t *vm, unformat_input_t *input,
		 vlib_cli_command_t *cmd)
{
  u32 id = ~0, port = 0;
  ip4_address_t vip = { 0 };
  u8 proto = IP_PROTOCOL_TCP;
  int is_add = 1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "id %u", &id))
	;
      else if (unformat (input, "vip %U", unformat_ip4_address, &vip))
	;
      else if (unformat (input, "port %u", &port))
	;
      else if (unformat (input, "proto %U", unformat_tlb_proto, &proto))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (id == ~0 || (is_add && (!vip.as_u32 || !port || port > 65535)))
    return clib_error_return (0, "need id, vip and port");
  return tlb_service_add_del (id, vip, (u16) port, proto, is_add);
}

VLIB_CLI_COMMAND (tlb_service_cmd, static) = {
  .path = "tunnellb service",
  .short_help = "tunnellb service [del] id <n> vip <ip4> port <n> "
		"[proto tcp|udp]",
  .function = tlb_service_cli,
};

static clib_error_t *
tlb_backend_cli (vlib_main_t *vm, unformat_input_t *input,
		 vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 svc = ~0, be = ~0, lane = ~0, weight = 1;
  int is_add = 1, set_state = -1;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "service %u", &svc))
	;
      else if (unformat (input, "backend %u", &be))
	;
      else if (unformat (input, "lane %U", unformat_vnet_sw_interface, vnm,
			 &lane))
	;
      else if (unformat (input, "weight %u", &weight))
	;
      else if (unformat (input, "up"))
	set_state = TLB_BACKEND_UP;
      else if (unformat (input, "down"))
	set_state = TLB_BACKEND_DOWN;
      else if (unformat (input, "draining"))
	set_state = TLB_BACKEND_DRAINING;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (svc == ~0 || be == ~0)
    return clib_error_return (0, "need service and backend");
  if (set_state >= 0 && lane == ~0)
    return tlb_backend_set_state (svc, be, (u8) set_state);
  if (is_add && lane == ~0)
    return clib_error_return (0, "need lane <interface>");
  {
    clib_error_t *e = tlb_backend_add_del (svc, be, lane, weight, is_add);
    if (!e && is_add && set_state >= 0)
      e = tlb_backend_set_state (svc, be, (u8) set_state);
    return e;
  }
}

VLIB_CLI_COMMAND (tlb_backend_cmd, static) = {
  .path = "tunnellb backend",
  .short_help = "tunnellb backend [del] service <n> backend <n> "
		"[lane <interface>] [weight <n>] [up|down|draining]",
  .function = tlb_backend_cli,
};

static clib_error_t *
tlb_enable_cli (vlib_main_t *vm, unformat_input_t *input,
		vlib_cli_command_t *cmd)
{
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = ~0;
  int enable = 1;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, vnm,
			 &sw_if_index))
	;
      else
	return clib_error_return (0, "unknown input '%U'",
				  format_unformat_error, input);
    }
  if (sw_if_index == ~0)
    return clib_error_return (0, "need an interface");
  return tlb_enable_disable (sw_if_index, enable);
}

VLIB_CLI_COMMAND (tlb_enable_cmd, static) = {
  .path = "tunnellb enable",
  .short_help = "tunnellb enable <interface> [disable]",
  .function = tlb_enable_cli,
};

static u8 *
format_tlb_state (u8 *s, va_list *args)
{
  u32 st = va_arg (*args, u32);
  return format (s, "%s",
		 st == TLB_BACKEND_UP	    ? "up" :
		 st == TLB_BACKEND_DRAINING ? "draining" :
					      "down");
}

static clib_error_t *
tlb_show_cli (vlib_main_t *vm, unformat_input_t *input,
	      vlib_cli_command_t *cmd)
{
  tlb_main_t *tm = &tlb_main;
  vnet_main_t *vnm = vnet_get_main ();
  tlb_service_t *s;
  int flows = unformat (input, "flows");

  pool_foreach (s, tm->services)
    {
      tlb_backend_t *b;
      u32 share[1024] = { 0 }, i;
      for (i = 0; i < TLB_MAGLEV_SIZE; i++)
	if (s->maglev[i] != (u16) ~0 && s->maglev[i] < 1024)
	  share[s->maglev[i]]++;
      vlib_cli_output (vm,
		       "service %u %U:%u %s  packets %lu  no-backend %lu  "
		       "dropped-no-flow %lu",
		       s->service_id, format_ip4_address, &s->vip, s->port,
		       s->proto == IP_PROTOCOL_TCP ? "tcp" : "udp", s->packets,
		       s->no_backend, s->no_flow_drops);
      pool_foreach (b, s->backends)
	vlib_cli_output (vm,
			 "  backend %u  lane %U  weight %u  %U  table %.1f%%  "
			 "flows %lu",
			 b->backend_id, format_vnet_sw_if_index_name, vnm,
			 b->lane_sw_if_index, b->weight, format_tlb_state,
			 (u32) b->state,
			 100.0 * share[b - s->backends] / TLB_MAGLEV_SIZE,
			 b->flows_created);
    }
  vlib_cli_output (vm, "flows expired %lu", tm->flows_expired);
  if (flows)
    vlib_cli_output (vm, "%U", format_bihash_16_8, &tm->flow_table,
		     0 /* verbose */);
  return 0;
}

VLIB_CLI_COMMAND (tlb_show_cmd, static) = {
  .path = "show tunnellb",
  .short_help = "show tunnellb [flows]",
  .function = tlb_show_cli,
};

/* ---- init ------------------------------------------------------------------ */

clib_error_t *tlb_api_init (vlib_main_t *vm);

static clib_error_t *
tlb_init (vlib_main_t *vm)
{
  tlb_main_t *tm = &tlb_main;
  tm->vlib_main = vm;
  tm->vnet_main = vnet_get_main ();
  tm->service_by_id = hash_create (0, sizeof (uword));
  clib_bihash_init_8_8 (&tm->vip_table, "tunnellb vips", 1024, 1 << 20);
  clib_bihash_init_16_8 (&tm->flow_table, "tunnellb flows", 1 << 16,
			 (uword) 512 << 20);
  return tlb_api_init (vm);
}

VLIB_INIT_FUNCTION (tlb_init);

VNET_FEATURE_INIT (tlb_vip4_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "tunnellb-vip4",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (tlb_ret4_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "tunnellb-ret4",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "TLB fast path: Maglev L4 load balancer over client lanes",
};
