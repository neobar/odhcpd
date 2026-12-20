/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr addr = { .s6_addr = { 0x20, 1 } };
	uint8_t mac[] = { 2, 3, 4, 5, 6, 7 };

	prime_record(&cache, &addr, mac, PRIME_SOURCE, 10);
	struct prime_entry *e = &cache.entries[0];
	e->check.stage = VERIFIED;
	e->last_verified = 15;
	e->relay.reply = 16;
	e->relay.missing = RELAY_ROUTE;
	assert(prime_prefix_update(e, false, 20));
	assert(!prime_active(e, 20) && !e->relay.reply && !e->relay.missing);
	assert(e->check.stage == VERIFY_IDLE && e->last_verified == 15);
	assert(prime_prefix_update(e, false, 35) && e->prefix_deadline == 50);
	assert(prime_prefix_update(e, true, 49) && prime_active(e, 49));
	assert(!e->check.gateway_at && e->last_client_activity == 10);
	assert(prime_prefix_update(e, false, 50));
	assert(!prime_prefix_update(e, true, 80));
	prime_record(&cache, &addr, mac, PRIME_NEIGHBOR, 81);
	assert(cache.count == 1 && cache.expired == 1 && !prime_active(e, 81));
	assert(!e->last_verified && !e->prefix_deadline);
	return 0;
}
