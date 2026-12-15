/*
 * Organization: Data in Peta
 * Author: Arpana Shrivastva
 */
/*
 * TLB fast path: binary API handlers.
 */
#include <vnet/vnet.h>
#include <vnet/ip/ip_types_api.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <tunnellb/tunnellb.h>

#include <vnet/format_fns.h>
#include <tunnellb/tunnellb.api_enum.h>
#include <tunnellb/tunnellb.api_types.h>

#define REPLY_MSG_ID_BASE tlb_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static int
tlb_err (clib_error_t *e)
{
  if (!e)
    return 0;
  clib_error_report (e);
  return VNET_API_ERROR_INVALID_VALUE;
}

static void
vl_api_tunnellb_enable_disable_t_handler (vl_api_tunnellb_enable_disable_t *mp)
{
  vl_api_tunnellb_enable_disable_reply_t *rmp;
  int rv;
  VALIDATE_SW_IF_INDEX (mp);
  rv = tlb_err (tlb_enable_disable (ntohl (mp->sw_if_index), mp->enable));
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_TUNNELLB_ENABLE_DISABLE_REPLY);
}

static void
vl_api_tunnellb_service_add_del_t_handler (
  vl_api_tunnellb_service_add_del_t *mp)
{
  vl_api_tunnellb_service_add_del_reply_t *rmp;
  ip4_address_t vip;
  int rv;
  ip4_address_decode (mp->vip, &vip);
  rv = tlb_err (tlb_service_add_del (ntohl (mp->service_id), vip,
				     ntohs (mp->port), mp->protocol,
				     mp->is_add));
  REPLY_MACRO (VL_API_TUNNELLB_SERVICE_ADD_DEL_REPLY);
}

static void
vl_api_tunnellb_backend_add_del_t_handler (
  vl_api_tunnellb_backend_add_del_t *mp)
{
  vl_api_tunnellb_backend_add_del_reply_t *rmp;
  int rv;
  if (mp->is_add &&
      !vnet_sw_if_index_is_api_valid (ntohl (mp->lane_sw_if_index)))
    {
      rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
      goto bad_sw_if_index;
    }
  rv = tlb_err (tlb_backend_add_del (
    ntohl (mp->service_id), ntohl (mp->backend_id),
    ntohl (mp->lane_sw_if_index), ntohl (mp->weight), mp->is_add));
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_TUNNELLB_BACKEND_ADD_DEL_REPLY);
}

static void
vl_api_tunnellb_backend_set_state_t_handler (
  vl_api_tunnellb_backend_set_state_t *mp)
{
  vl_api_tunnellb_backend_set_state_reply_t *rmp;
  int rv = tlb_err (tlb_backend_set_state (
    ntohl (mp->service_id), ntohl (mp->backend_id), mp->state));
  REPLY_MACRO (VL_API_TUNNELLB_BACKEND_SET_STATE_REPLY);
}

#include <tunnellb/tunnellb.api.c>

clib_error_t *
tlb_api_init (vlib_main_t *vm)
{
  tlb_main.msg_id_base = setup_message_id_table ();
  return 0;
}
