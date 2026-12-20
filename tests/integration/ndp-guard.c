/* SPDX-License-Identifier: GPL-2.0-only */
/* Build with the daemon headers and -ffunction-sections -Wl,--gc-sections.
 * Exercise the actual final guard without opening a kernel socket. */
#include <assert.h>
#include "../../src/ndp-integrity.c"

static unsigned calls;
static bool valid;

bool prime_repair_context(int lan, int wan, const struct in6_addr *gw, const struct in6_addr *addr)
{
	(void)gw;
	(void)addr;
	return valid && lan == 11 && wan == 5;
}

int netlink_relay_create(const struct in6_addr *addr, const uint8_t *mac, int index, unsigned part)
{
	(void)addr;
	(void)mac;
	assert(index == 11 && part == RELAY_LAN);
	calls++;
	return 0;
}

int main(void)
{
	struct relay_audit a = { .lan = 11, .wan = 5, .repair = true, .events = 1 };
	struct prime_entry e = { .evidence = 1U << PRIME_SOURCE, .last_client_activity = 100 };
	struct relay_event ev = { .decision = REPAIR_APPLY, .part = RELAY_LAN };

	e.addr.s6_addr[15] = 2;
	relay_sample(&e.relay, RELAY_PROXY | RELAY_ROUTE, 100);
	e.relay.reply = 101;
	relay_sample(&e.relay, RELAY_PROXY | RELAY_ROUTE, 102);
	apply_step(&a, &e, &ev, 102);
	assert(ev.decision == REPAIR_APPLY && ev.result == RESULT_SKIPPED);
	assert(ev.part == RELAY_LAN && !strcmp(ev.reason, "context_changed"));
	assert(a.guard_blocked == 1 && !a.blocked && !a.attempts && !calls);
	assert(!e.relay.attempted && !a.pending_id);

	valid = true;
	ev = (struct relay_event){ .decision = REPAIR_APPLY, .part = RELAY_LAN };
	apply_step(&a, &e, &ev, 103);
	assert(!ev.reason && ev.result == RESULT_PENDING && a.pending_id == 1);
	assert(calls == 1 && a.attempts == 1 && a.acks == 1 && a.guard_blocked == 1);
	return 0;
}
