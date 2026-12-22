/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-ns.h"
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct ndp_ns ns;
	struct prime_cache c = {0};
	struct in6_addr a, b;
	uint8_t mac[6] = { 2, 1, 2, 3, 4, 5 };
	uint8_t other[6] = { 2, 1, 2, 3, 4, 6 };

	uint8_t dad[64] = { [0] = 0x60, [5] = 24, [6] = 58, [7] = 255,
		[24] = 0xff, [25] = 2, [35] = 1, [36] = 0xff, [39] = 1,
		[40] = 135, [42] = 76, [43] = 237,
		[48] = 0x20, [49] = 1, [50] = 0xd, [51] = 0xb8, [63] = 1 };
	assert(ndp_ns_parse(dad, sizeof(dad), &ns) == NS_OK && ns.is_dad && ns.multicast);
	assert(ndp_ns_parse(dad, sizeof(dad) - 1, &ns) != NS_OK);
	for (unsigned i = 4; i < sizeof(dad); i++) {
		dad[i] ^= 1;
		assert(ndp_ns_parse(dad, sizeof(dad), &ns) != NS_OK);
		dad[i] ^= 1;
	}
	dad[42] ^= 1;
	assert(ndp_ns_parse(dad, sizeof(dad), &ns) != NS_OK);

	assert(inet_pton(AF_INET6, "fe80::1", &a) == 1);
	prime_record(&c, &a, mac, PRIME_SOURCE, 0);
	assert(inet_pton(AF_INET6, "2001:db8::1", &a) == 1);
	assert(inet_pton(AF_INET6, "2001:db8::2", &b) == 1);
	prime_record(&c, &a, NULL, PRIME_LOST, 0);
	prime_record(&c, &a, (uint8_t[6]){0}, PRIME_NEIGHBOR, 0);
	prime_record(&c, &a, (uint8_t[6]){1}, PRIME_DAD, 0);
	assert(!c.count);

	prime_record(&c, &a, mac, PRIME_DAD, 1);
	prime_record(&c, &a, mac, PRIME_SOURCE, 2);
	assert(c.count == 1 && !c.entries[0].neighbor && c.entries[0].evidence == 3);
	prime_record(&c, &a, mac, PRIME_NEIGHBOR, 3);
	prime_record(&c, &a, mac, PRIME_NEIGHBOR, 4);
	assert(c.learned == 1 && c.entries[0].neighbor);
	prime_record(&c, &a, NULL, PRIME_LOST, 5);
	prime_record(&c, &a, NULL, PRIME_LOST, 6);
	assert(c.lost == 1 && !c.entries[0].neighbor);
	prime_record(&c, &b, mac, PRIME_SOURCE, 7);
	assert(c.count == 2);
	prime_record(&c, &a, other, PRIME_SOURCE, 8);
	prime_record(&c, &a, other, PRIME_NEIGHBOR, 9);
	assert(c.conflicts == 1 && c.entries[0].conflict && !c.entries[0].neighbor);
	assert(!memcmp(c.entries[0].mac, mac, 6));
	assert(!prime_active(&c.entries[0], 9));
	prime_expire(&c, PRIME_CACHE_IDLE + 4);
	assert(c.count == 1 && IN6_ARE_ADDR_EQUAL(&c.entries[0].addr, &b));
	prime_expire(&c, PRIME_CACHE_IDLE + 7);
	assert(!c.count && c.expired == 2);
	for (unsigned int i = 0; i <= PRIME_CAPACITY; i++) {
		a.s6_addr[15] = i;
		prime_record(&c, &a, mac, PRIME_SOURCE, 1000);
	}
	assert(c.count == PRIME_CAPACITY && c.full == 1);
	prime_expire(&c, 1000 + PRIME_CACHE_IDLE);
	assert(!c.count);
	/* Replaying a dump does not manufacture client evidence. */
	prime_record(&c, &a, mac, PRIME_NEIGHBOR, 0);
	assert(!prime_active(&c.entries[0], 0));
	prime_record(&c, &a, mac, PRIME_DAD, 0);
	assert(prime_active(&c.entries[0], 0));
	for (int t = 15; t <= 600; t += 15) {
		prime_record(&c, &a, mac, PRIME_NEIGHBOR, t);
		assert(c.entries[0].last_client_activity == 0);
		assert(prime_active(&c.entries[0], t) == (t < PRIME_CLIENT_IDLE));
	}
	prime_expire(&c, 601);
	assert(c.count == 1 && c.entries[0].last_neighbor_update == 600);
	prime_record(&c, &a, mac, PRIME_SOURCE, 602);
	prime_record(&c, &a, NULL, PRIME_LOST, 615);
	assert(c.entries[0].last_neighbor_update == 615 && !c.entries[0].neighbor);
	assert(prime_active(&c.entries[0], 602 + PRIME_CLIENT_IDLE - 1));
	assert(!prime_active(&c.entries[0], 602 + PRIME_CLIENT_IDLE));
	prime_expire(&c, 1081);
	assert(c.count == 1);
	prime_expire(&c, 1082);
	assert(!c.count);
	return 0;
}
