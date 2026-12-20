/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr addr = { .s6_addr = { 0x20, 1 } };
	uint8_t original[6] = { 2, 1 }, other[6] = { 2, 2 };
	struct prime_entry *e = &cache.entries[0];

	prime_record(&cache, &addr, original, PRIME_SOURCE, 0);
	e->check.stage = VERIFIED;
	e->relay.known = true;
	prime_record(&cache, &addr, other, PRIME_SOURCE, 10);
	prime_record(&cache, &addr, original, PRIME_SOURCE, 11);
	prime_record(&cache, &addr, original, PRIME_SOURCE, 40);
	assert(e->conflict && !prime_active(e, 40));
	prime_record(&cache, &addr, original, PRIME_NEIGHBOR, 41);
	assert(e->conflict && !e->neighbor);
	prime_record(&cache, &addr, original, PRIME_SOURCE, 42);
	assert(prime_active(e, 42) && e->first == 42);
	assert(!e->relay.known && e->check.stage == VERIFY_IDLE && !e->neighbor);

	/* A genuine MAC change can also settle. */
	prime_record(&cache, &addr, other, PRIME_DAD, 50);
	prime_record(&cache, &addr, other, PRIME_NEIGHBOR, 79);
	prime_record(&cache, &addr, other, PRIME_DAD, 80);
	assert(prime_active(e, 80) && !memcmp(e->mac, other, 6));

	/* Never promote either claimant while the MAC keeps changing. */
	for (int t = 100; t <= 1100; t += 10) {
		prime_record(&cache, &addr, t % 20 ? other : original, PRIME_SOURCE, t);
		prime_expire(&cache, t);
		assert(cache.count == 1 && e->conflict && !prime_active(e, t));
	}
	prime_expire(&cache, 1100 + PRIME_CACHE_IDLE);
	assert(!cache.count && cache.conflicts == 3);
	return 0;
}
