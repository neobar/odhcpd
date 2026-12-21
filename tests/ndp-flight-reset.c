/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-flight.h"

/* Simulate a master with two preferred prefixes, then withdraw one. */
struct interface {
	struct in6_addr prefixes[2];
	unsigned count;
};

static bool covered(const struct interface *link, const struct in6_addr *target)
{
	for (unsigned i = 0; i < link->count; i++)
		if (!memcmp(&link->prefixes[i], target, 8))
			return true;
	return false;
}

static int incomplete(int index, const struct in6_addr *target)
{
	assert(index == 2 && target->s6_addr[0] == 0x20);
	return 1;
}

int main(void)
{
	struct ndp_flights f = {}, other = {};
	struct ndp_reset_stats r = {}, r2 = {};
	struct in6_addr a = {}, b, c, d, stale;
	a.s6_addr[0] = 0x20;
	b = c = d = stale = a;
	b.s6_addr[7] = c.s6_addr[7] = d.s6_addr[7] = stale.s6_addr[7] = 1;
	c.s6_addr[15] = 1;
	d.s6_addr[15] = 2;
	stale.s6_addr[15] = 3;
	struct interface link = { .prefixes = { a, b }, .count = 2 };

	ndp_flight_start(&f, 5, &stale, 1000);
	ndp_flight_start(&f, 5, &a, 3500);
	ndp_flight_start(&f, 5, &b, 3500);
	ndp_flight_start(&f, 5, &c, 3500);
	ndp_flight_start(&f, 6, &d, 3500);
	ndp_flight_start(&other, 6, &b, 3500);
	assert(ndp_flight_join(&f, 2, 5, &a, 4300, incomplete));
	assert(ndp_flight_join(&f, 2, 5, &b, 4300, incomplete));

	/* A renewal or change of the host part is still the same /64. */
	link.prefixes[0].s6_addr[15] = 8;
	ndp_flight_reset(&f, &r, NDP_RESET_PREFIX, 4400, 5, covered, &link);
	assert(!r.entries && !r.by_reason[NDP_RESET_PREFIX]);
	link.count = 1;
	ndp_flight_reset(&f, &r, NDP_RESET_PREFIX, 4500, 5, covered, &link);
	ndp_flight_reset(&f, &r, NDP_RESET_PREFIX, 4500, 5, covered, &link);
	assert(r.entries == 2 && r.by_reason[NDP_RESET_PREFIX] == 1);
	assert(ndp_flight_active(&f, 4500) == 2 && f.high_watermark == 5);
	assert(!ndp_flight_end(&f, &b, 4501, true));
	assert(ndp_flight_end(&f, &a, 4501, true) == 5);
	assert(ndp_flight_join(&f, 2, 6, &d, 4501, incomplete));

	/* Only the previous master can cancel the surviving wait. */
	ndp_flight_reset(&f, &r, NDP_RESET_INTERFACE, 4600, 5, NULL, NULL);
	assert(!r.by_reason[NDP_RESET_INTERFACE]);
	ndp_flight_reset(&f, &r, NDP_RESET_INTERFACE, 4600, 6, NULL, NULL);
	assert(r.entries == 3 && r.by_reason[NDP_RESET_INTERFACE] == 1);
	assert(!ndp_flight_end(&f, &d, 4601, true));

	ndp_flight_start(&f, 5, &a, 4700);
	ndp_flight_reset(&f, &r, NDP_RESET_SOCKET, 4800, 0, NULL, NULL);
	assert(r.entries == 4 && r.by_reason[NDP_RESET_SOCKET] == 1);
	assert(ndp_flight_join(&other, 2, 6, &b, 4900, incomplete));
	ndp_flight_reset(&other, &r2, NDP_RESET_NETLINK, 5000, 0, NULL, NULL);
	assert(r2.entries == 1 && r2.by_reason[NDP_RESET_NETLINK] == 1);
	ndp_flight_start(&f, 6, &b, 5000);
	ndp_flight_reset(&f, &r, NDP_RESET_CONFIG, 5100, 0, NULL, NULL);
	assert(r.entries == 5 && r.by_reason[NDP_RESET_CONFIG] == 1);
	return 0;
}
