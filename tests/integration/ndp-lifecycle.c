/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../../src/ndp-internal.h"

struct avl_tree interfaces;
static uint8_t mac[6] = { 2, 1 };
static bool unreadable;

int odhcpd_get_mac(const struct interface *iface, uint8_t out[6])
{
	(void)iface;
	memcpy(out, mac, sizeof(mac));
	return unreadable ? -1 : 0;
}

time_t odhcpd_time(void)
{
	return 100;
}

static int compare(const void *a, const void *b, void *priv)
{
	(void)priv;
	return strcmp(a, b);
}

int main(void)
{
	struct prime_observer obs = {};
	struct interface lan = { .prime = &obs, .ifindex = 2 };
	struct wan_ns w = {};
	struct interface master = { .wan_ns = &w, .master = true, .ifindex = 5 };
	struct in6_addr a = {}, b = {};
	uint64_t now = ndp_flight_ms();

	obs.iface = &lan;
	lan.avl.key = "lan";
	avl_init(&interfaces, compare, false, NULL);
	assert(!avl_insert(&interfaces, &lan.avl));
	a.s6_addr[15] = 1;
	b.s6_addr[15] = 2;
	ndp_update_master(&master, 0, true);
	ndp_flight_start(&obs.flights, 5, &a, now);
	ndp_flight_start(&obs.flights, 7, &b, now);
	ndp_update_master(&master, 5, true);
	assert(!lan.flight_resets.entries);
	mac[1]++;
	ndp_update_master(&master, 5, true);
	assert(lan.flight_resets.entries == 1 && ndp_flight_active(&obs.flights, now) == 1);
	ndp_flight_start(&obs.flights, 5, &a, now);
	unreadable = true;
	ndp_update_master(&master, 5, true);
	assert(!w.mac_valid && lan.flight_resets.entries == 2);
	unreadable = false;
	ndp_flight_start(&obs.flights, 5, &a, now);
	master.ifindex = 7;
	ndp_update_master(&master, 5, true);
	assert(lan.flight_resets.entries == 3 && ndp_flight_active(&obs.flights, now) == 1);
	master.master = false;
	ndp_update_master(&master, 7, true);
	assert(lan.flight_resets.entries == 4 && !ndp_flight_active(&obs.flights, now));
	prime_netlink_loss();
	assert(!lan.flight_resets.by_reason[NDP_RESET_NETLINK]);
	return 0;
}
