/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-flight.h"

static int answer = 1;
static unsigned calls;
static int query(int index, const struct in6_addr *target)
{
	assert(index == 2 && target->s6_addr[0] == 0x20);
	calls++;
	return answer;
}

int main(void)
{
	struct ndp_flights lan = {}, other = {};
	struct ndp_ns ns = { .multicast = true };
	struct in6_addr *a = &ns.target;
	a->s6_addr[0] = 0x20;
	assert(ndp_flight_candidate(&ns, true, false));
	assert(!ndp_flight_candidate(&ns, true, true));
	assert(!ndp_flight_candidate(&ns, false, false));
	ns.multicast = false;
	assert(!ndp_flight_candidate(&ns, true, false));
	ns.multicast = true;
	ns.is_dad = true;
	assert(!ndp_flight_candidate(&ns, true, false));
	ns.is_dad = false;
	a->s6_addr[0] = 0xfd;
	assert(!ndp_flight_candidate(&ns, true, false));
	a->s6_addr[0] = 0x20;

	/* First request, a new temporary address and a new prefix never join. */
	assert(!ndp_flight_join(&lan, 2, 5, a, 1000, query));
	ndp_flight_start(&lan, 5, a, 1000);
	struct in6_addr rotated = *a, prefix = *a;
	rotated.s6_addr[15]++;
	prefix.s6_addr[7]++;
	assert(!ndp_flight_join(&other, 3, 5, a, 1800, query));
	assert(!ndp_flight_join(&lan, 2, 5, &rotated, 1800, query));
	assert(!ndp_flight_join(&lan, 2, 5, &prefix, 1800, query));
	assert(!calls);
	assert(ndp_flight_join(&lan, 2, 5, a, 1800, query));
	assert(calls == 1 && lan.merged == 1);
	/* Evidence cancels the wait, including any deferred retry. */
	assert(!ndp_flight_end(&lan, a, 1900, false));
	assert(lan.evidence == 1 && !ndp_flight_end(&lan, a, 1910, true));
	assert(!ndp_flight_join(&lan, 2, 5, a, 1920, query));

	ndp_flight_start(&lan, 5, a, 2000);
	assert(ndp_flight_join(&lan, 2, 5, a, 3000, query));
	assert(ndp_flight_end(&lan, a, 3200, true) == 5);
	assert(!ndp_flight_end(&lan, a, 3201, true));
	assert(!ndp_flight_join(&lan, 2, 5, a, 3201, query));
	ndp_flight_start(&lan, 5, a, 3201);
	assert(ndp_flight_join(&lan, 2, 5, a, 4100, query));
	assert(!ndp_flight_end(&lan, a, 4100 + WAN_IN_MS, true));

	for (answer = -1; answer <= 0; answer++) {
		ndp_flight_start(&lan, 5, a, 5000);
		assert(!ndp_flight_join(&lan, 2, 5, a, 5800, query));
		assert(!ndp_flight_end(&lan, a, 5801, true));
	}
	assert(lan.uncertain == 1);
	answer = 1;
	ndp_flight_start(&lan, 5, a, 6000);
	assert(!ndp_flight_join(&lan, 2, 6, a, 6800, query));
	ndp_flight_start(&lan, 5, a, 7000);
	assert(ndp_flight_join(&lan, 2, 5, a, 7000 + NDP_FLIGHT_MS - 1, query));
	assert(!ndp_flight_join(&lan, 2, 5, a, 7000 + NDP_FLIGHT_MS, query));
	assert(lan.expired == 1);
	assert(NDP_FLIGHT_MAX == 512 && lan.high_watermark == 1);
	assert(!other.high_watermark && !ndp_flight_active(&other, 11000));
	for (unsigned i = 0; i < NDP_FLIGHT_MAX; i++) {
		a->s6_addr[14] = i >> 8;
		a->s6_addr[15] = i;
		ndp_flight_start(&lan, 5, a, 11000);
	}
	ndp_flight_start(&lan, 5, &prefix, 11000);
	assert(lan.full == 1 && !ndp_flight_join(&lan, 2, 5, &prefix, 11800, query));
	assert(ndp_flight_active(&lan, 11800) == 512 && lan.high_watermark == 512);
	struct ndp_reset_stats stats = {};
	ndp_flight_reset(&lan, &stats, NDP_RESET_NETLINK, 11800, 0, NULL, NULL);
	assert(stats.by_reason[NDP_RESET_NETLINK] == 1 && stats.entries == NDP_FLIGHT_MAX);
	assert(!ndp_flight_join(&lan, 2, 5, a, 11800, query));
	assert(!ndp_flight_active(&lan, 11800) && lan.high_watermark == 512);

	/* Unobserved expiry must not inflate the next peak or change counters. */
	ndp_flight_start(&other, 5, a, 12000);
	ndp_flight_start(&other, 5, &prefix, 12000);
	assert(ndp_flight_active(&other, 15499) == 2);
	assert(!ndp_flight_active(&other, 15500) && !other.expired);
	ndp_flight_start(&other, 5, &rotated, 15500);
	assert(ndp_flight_active(&other, 15500) == 1 && other.high_watermark == 2);
	assert(!other.expired && other.started == 3);
	return 0;
}
