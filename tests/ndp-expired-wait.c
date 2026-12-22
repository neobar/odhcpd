/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr addr;
	uint8_t mac[] = { 2, 1, 2, 3, 4, 5 };
	struct prime_entry *e = cache.entries;
	struct relay_state *s = &e->relay;
	const time_t idle = 10 + PRIME_CLIENT_IDLE;
	unsigned part;

	assert(inet_pton(AF_INET6, "2001:db8::2", &addr) == 1);
	assert(!prime_record(&cache, &addr, mac, PRIME_SOURCE, 10));
	assert(relay_sample(s, RELAY_LAN, 11) == RELAY_GAP);
	assert(!prime_expired_wait(e, idle - 1)); /* No wait decision (e.g. blocked). */
	assert(repair_plan(s, 11, true, false, false, &part) == REPAIR_WAIT);
	assert(!prime_record(&cache, &addr, mac, PRIME_NEIGHBOR, idle - 1));
	assert(!prime_expired_wait(e, idle - 1));
	assert(prime_expired_wait(e, idle) == (RELAY_ROUTE | RELAY_PROXY));

	/* A new DAD can arrive just before the inactivity tick. */
	assert(prime_record(&cache, &addr, mac, PRIME_DAD, idle) == (RELAY_ROUTE | RELAY_PROXY));
	assert(!prime_expired_wait(e, idle));
	assert(!prime_record(&cache, &addr, mac, PRIME_SOURCE, idle + 1));
	assert(!s->known && s->last_decision == REPAIR_NONE);

	const time_t next_idle = idle + 1 + PRIME_CLIENT_IDLE;
	assert(relay_sample(s, 0, idle + 2) == RELAY_GAP);
	assert(repair_plan(s, idle + 2, true, false, false, &part) == REPAIR_WAIT);
	s->reply = next_idle - 1;
	assert(!prime_expired_wait(e, next_idle));
	assert(relay_sample(s, 0, next_idle) == RELAY_NEEDED);
	s->reply = 0;
	assert(!prime_expired_wait(e, next_idle));
	assert(relay_sample(s, RELAY_ALL, next_idle + 1) == RELAY_RESTORED);
	assert(!prime_expired_wait(e, next_idle + 1));

	assert(relay_sample(s, 0, next_idle + 2) == RELAY_GAP);
	assert(repair_plan(s, next_idle + 2, true, false, false, &part) == REPAIR_WAIT);
	e->conflict = true;
	assert(!prime_expired_wait(e, next_idle + 3));
	e->conflict = false;
	assert(prime_prefix_update(e, false, next_idle + 3));
	assert(!prime_expired_wait(e, next_idle + 3));
	return 0;
}
