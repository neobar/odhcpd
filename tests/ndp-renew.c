/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr addr;
	uint8_t mac[] = { 2, 1, 2, 3, 4, 5 };
	time_t renew;

	assert(inet_pton(AF_INET6, "2001:db8::2", &addr) == 1);
	prime_record(&cache, &addr, mac, PRIME_SOURCE, 10);
	struct prime_entry *e = &cache.entries[0];

	renew = 10 + PRIME_CLIENT_IDLE;
	assert(prime_active(e, renew - 1));
	assert(!prime_active(e, renew));
	prime_renew(e, renew);
	assert(e->last_client_activity == renew);
	assert(e->last_observation == renew);
	assert(prime_active(e, renew + PRIME_CLIENT_IDLE - 1));
	assert(!prime_active(e, renew + PRIME_CLIENT_IDLE));

	prime_expire(&cache, renew + PRIME_CACHE_IDLE - 1);
	assert(cache.count == 1);
	prime_expire(&cache, renew + PRIME_CACHE_IDLE);
	assert(!cache.count);
	return 0;
}
