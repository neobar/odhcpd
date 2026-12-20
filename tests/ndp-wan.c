/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-wan.h"

static struct in6_addr target(unsigned id)
{
	struct in6_addr a = { .s6_addr = { 0x20, 1, 0xd, 0xb8 } };
	uint32_t suffix = htonl(id);

	memcpy(a.s6_addr + 12, &suffix, sizeof(suffix));
	return a;
}

int main(void)
{
	struct wan_ns w = {};
	struct in6_addr a = target(1), b = target(2), group;

	assert(inet_pton(AF_INET6, "ff02::1:ff00:1", &group) == 1);
	assert(wan_ns_destination(&group, &a));
	assert(wan_ns_destination(&a, &a));
	assert(!wan_ns_destination(&group, &b));
	assert(!wan_ns_destination(&b, &a));
	assert(wan_admit(&w, true, &a, 0));
	assert(wan_admit(&w, false, &a, 0));
	assert(wan_admit(&w, true, &b, 0));
	assert(!wan_admit(&w, true, &a, WAN_OUT_MS - 1));
	assert(wan_admit(&w, true, &a, WAN_OUT_MS));
	assert(!wan_admit(&w, false, &a, WAN_IN_MS - 1));
	assert(wan_admit(&w, false, &a, WAN_IN_MS));
	assert(w.in.duplicate == 1 && w.out.duplicate == 1);

	w = (struct wan_ns){};
	for (unsigned i = 1; i <= WAN_OUT_BURST; i++) {
		a = target(i);
		assert(wan_admit(&w, true, &a, 0));
	}
	b = target(100);
	assert(!wan_admit(&w, true, &b, 124));
	assert(wan_admit(&w, true, &b, 125));
	assert(wan_admit(&w, false, &b, 125));
	assert(w.out.limited == 1);
	for (unsigned i = 1; i <= 10000; i++) {
		a = target(100 + i);
		wan_admit(&w, false, &a, 125 + i);
	}
	assert(w.in.admitted == WAN_IN_BURST + 10 * WAN_IN_RATE);
	assert(w.in.admitted + w.in.limited == 10001);
	assert(wan_admit(&w, true, &a, 10125));
	assert(!wan_admit(&w, false, &a, 10126));
	assert(w.in.duplicate == 1);
	struct dad_limit lan = {}, wan = {};
	for (unsigned i = 0; i < DAD_BURST; i++) {
		a = target(i);
		assert(dad_admit(&wan, &a, 0));
	}
	assert(!dad_admit(&wan, &a, DAD_MS - 1));
	assert(dad_admit(&lan, &a, 0));
	assert(!dad_admit(&lan, &a, 1));
	assert(dad_admit(&wan, &a, DAD_MS));
	wan = (struct dad_limit){};
	for (unsigned i = 0; i < 1000; i++) {
		a = target(i);
		dad_admit(&wan, &a, 0);
	}
	assert(wan.budget.admitted == DAD_BURST && wan.budget.limited == 1000 - DAD_BURST);
	assert(dad_admit(&wan, &a, 63));
	struct lan_limit downstream = {}, other = {};
	for (unsigned i = 0; i < LAN_NS_BURST; i++) {
		a = target(i);
		assert(lan_admit(&downstream, &a, 0));
	}
	assert(lan_admit(&other, &a, 0));
	assert(!lan_admit(&downstream, &a, LAN_NS_MS - 1));
	assert(lan_admit(&downstream, &a, LAN_NS_MS));
	b = target(500);
	struct lan_limit full = {};
	for (unsigned i = 0; i < 1000; i++) {
		a = target(i);
		lan_admit(&full, &a, 0);
	}
	assert(full.budget.admitted == LAN_NS_BURST && full.budget.limited == 1000 - LAN_NS_BURST);
	assert(!lan_admit(&full, &b, 31));
	assert(lan_admit(&full, &b, 32));
	return 0;
}
