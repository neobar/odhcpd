/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr addr;
	uint8_t mac_a[] = { 2, 1, 2, 3, 4, 5 };
	uint8_t mac_b[] = { 2, 1, 2, 3, 4, 6 };
	time_t conflict;

	assert(inet_pton(AF_INET6, "2001:db8::2", &addr) == 1);
	prime_record(&cache, &addr, mac_a, PRIME_SOURCE, 100);
	conflict = 100 + PRIME_CACHE_IDLE - 1;
	prime_record(&cache, &addr, mac_b, PRIME_SOURCE, conflict);
	assert(cache.count == 1 && cache.entries[0].conflict);

	/* The old observation is about to expire; the quiet period must remain. */
	prime_expire(&cache, conflict + 1);
	assert(cache.count == 1 && cache.entries[0].conflict);
	prime_record(&cache, &addr, mac_b, PRIME_SOURCE, conflict + 2);
	assert(cache.entries[0].conflict && !prime_active(&cache.entries[0], conflict + 2));

	/* Once the quiet period is over, a stale conflict entry may be forgotten. */
	prime_expire(&cache, conflict + PRIME_CONFLICT_QUIET);
	assert(!cache.count);
	return 0;
}
