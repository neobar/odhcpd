/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <net/if.h>
#include "../../src/ndp-internal.h"

/* An absent loopback peer must not suppress probes. Repeat after the
 * socket was closed on the first failed exact RTM_GETNEIGH request. */
int main(void)
{
	struct in6_addr target = { .s6_addr = { 0x20, 1, 0x0d, 0xb8 } };
	int index = if_nametoindex("lo");
	struct ndp_flights f = {};

	assert(index > 0);
	for (unsigned i = 0; i < 2; i++) {
		ndp_flight_start(&f, 5, &target, 1000);
		assert(!ndp_flight_join(&f, index, 5, &target, 1800, netlink_incomplete));
		assert(!ndp_flight_active(&f, 1800));
	}
	assert(!f.merged && f.uncertain == 2);
	return 0;
}
