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
	unsigned part;

	assert(inet_pton(AF_INET6, "2001:db8::2", &addr) == 1);
	assert(!prime_record(&cache, &addr, mac, PRIME_SOURCE, 10));
	assert(relay_sample(s, RELAY_LAN, 11) == RELAY_GAP);
	assert(!prime_expired_wait(e, 190)); /* No wait decision (e.g. blocked). */
	assert(repair_plan(s, 11, true, false, false, &part) == REPAIR_WAIT);
	assert(!prime_record(&cache, &addr, mac, PRIME_NEIGHBOR, 189));
	assert(!prime_expired_wait(e, 189));
	assert(prime_expired_wait(e, 190) == (RELAY_ROUTE | RELAY_PROXY));

	/* A new DAD can arrive just before the inactivity tick. */
	assert(prime_record(&cache, &addr, mac, PRIME_DAD, 190) == (RELAY_ROUTE | RELAY_PROXY));
	assert(!prime_expired_wait(e, 190));
	assert(!prime_record(&cache, &addr, mac, PRIME_SOURCE, 191));
	assert(!s->known && s->last_decision == REPAIR_NONE);

	assert(relay_sample(s, 0, 192) == RELAY_GAP);
	assert(repair_plan(s, 192, true, false, false, &part) == REPAIR_WAIT);
	s->reply = 370;
	assert(!prime_expired_wait(e, 371));
	assert(relay_sample(s, 0, 371) == RELAY_NEEDED);
	s->reply = 0;
	assert(!prime_expired_wait(e, 371));
	assert(relay_sample(s, RELAY_ALL, 372) == RELAY_RESTORED);
	assert(!prime_expired_wait(e, 372));

	assert(relay_sample(s, 0, 373) == RELAY_GAP);
	assert(repair_plan(s, 373, true, false, false, &part) == REPAIR_WAIT);
	e->conflict = true;
	assert(!prime_expired_wait(e, 374));
	e->conflict = false;
	assert(prime_prefix_update(e, false, 374));
	assert(!prime_expired_wait(e, 374));
	return 0;
}
